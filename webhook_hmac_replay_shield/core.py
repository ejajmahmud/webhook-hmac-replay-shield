"""Core constant-time HMAC-SHA256 webhook verification and sliding-window replay cache."""
import hashlib
import hmac
import threading
import time
from collections import OrderedDict
from dataclasses import dataclass
from typing import Any, Dict, Optional, Sequence, Tuple, Union


class WebhookSecurityError(ValueError):
    """Raised when webhook verification inputs or configuration are malformed."""


@dataclass(frozen=True)
class WebhookVerificationResult:
    """Outcome of authenticating and replay-checking an incoming webhook request."""

    verified: bool
    delivery_id: str
    timestamp: Optional[int]
    skew_seconds: Optional[int]
    matched_key_index: Optional[int]
    reason_code: str
    message: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "verified": self.verified,
            "delivery_id": self.delivery_id,
            "timestamp": self.timestamp,
            "skew_seconds": self.skew_seconds,
            "matched_key_index": self.matched_key_index,
            "reason_code": self.reason_code,
            "message": self.message,
        }


class ReplayCache:
    """Thread-safe, bounded sliding-window nonce/delivery-ID replay cache."""

    def __init__(self, ttl_seconds: int = 300, max_entries: int = 10000) -> None:
        if ttl_seconds <= 0 or max_entries <= 0:
            raise WebhookSecurityError("ttl_seconds and max_entries must be positive")
        self.ttl_seconds = int(ttl_seconds)
        self.max_entries = int(max_entries)
        self._entries: "OrderedDict[str, int]" = OrderedDict()
        self._lock = threading.Lock()

    def _evict_expired(self, now: int) -> None:
        cutoff = now - self.ttl_seconds
        expired_keys = [k for k, seen_at in self._entries.items() if seen_at < cutoff]
        for k in expired_keys:
            self._entries.pop(k, None)

    def check_and_record(self, nonce: str, now: int) -> bool:
        """Return True if nonce is fresh and recorded; False if already seen within TTL."""
        if not nonce:
            return False
        with self._lock:
            self._evict_expired(now)
            if nonce in self._entries:
                return False
            self._entries[nonce] = now
            self._entries.move_to_end(nonce)
            while len(self._entries) > self.max_entries:
                self._entries.popitem(last=False)
            return True

    def __len__(self) -> int:
        with self._lock:
            return len(self._entries)


def _body_to_bytes(body: Union[str, bytes]) -> bytes:
    if isinstance(body, bytes):
        return body
    if isinstance(body, str):
        return body.encode("utf-8")
    raise WebhookSecurityError("Webhook body must be str or bytes")


def _compute_hmac_hex(secret: str, timestamp: int, body_bytes: bytes) -> str:
    signed_msg = f"{timestamp}.".encode("utf-8") + body_bytes
    return hmac.new(secret.encode("utf-8"), signed_msg, hashlib.sha256).hexdigest()


def sign_webhook_payload(
    body: Union[str, bytes],
    secret: str,
    timestamp: Optional[int] = None,
    delivery_id: str = "wh_evt_001",
) -> Dict[str, str]:
    """Produce canonical X-Signature-256, X-Webhook-Timestamp, and X-Webhook-Id headers."""
    if not secret:
        raise WebhookSecurityError("Signing secret must be non-empty")
    ts = int(time.time()) if timestamp is None else int(timestamp)
    digest = _compute_hmac_hex(secret, ts, _body_to_bytes(body))
    return {
        "X-Signature-256": f"sha256={digest}",
        "X-Webhook-Timestamp": str(ts),
        "X-Webhook-Id": delivery_id,
    }


def _parse_signature_header(raw_sig: str) -> Tuple[Optional[int], str]:
    """Parse 'sha256=<hex>' or 't=<ts>,v1=<hex>' signature header formats."""
    cleaned = raw_sig.strip()
    if "," in cleaned and "v1=" in cleaned:
        ts_val: Optional[int] = None
        v1_hex = ""
        for part in cleaned.split(","):
            k, _, v = part.strip().partition("=")
            if k == "t" and v.isdigit():
                ts_val = int(v)
            elif k == "v1":
                v1_hex = v.strip().lower()
        return ts_val, v1_hex
    if cleaned.lower().startswith("sha256="):
        return None, cleaned.split("=", 1)[1].strip().lower()
    return None, cleaned.lower()


def verify_webhook_request(
    headers: Dict[str, str],
    body: Union[str, bytes],
    secrets: Sequence[str],
    cache: Optional[ReplayCache] = None,
    now: Optional[int] = None,
    max_skew_seconds: int = 300,
) -> WebhookVerificationResult:
    """Verify incoming webhook HMAC-SHA256 signature, timestamp skew, and replay nonce."""
    if not isinstance(headers, dict):
        raise WebhookSecurityError("headers must be a dict")
    if not secrets or not any(str(s) for s in secrets):
        raise WebhookSecurityError("At least one non-empty signing secret is required")

    norm_headers = {str(k).lower(): str(v) for k, v in headers.items()}
    sig_header = norm_headers.get("x-signature-256") or norm_headers.get("x-webhook-signature") or ""
    delivery_id = (norm_headers.get("x-webhook-id") or norm_headers.get("x-delivery-id") or "").strip()
    raw_ts = (norm_headers.get("x-webhook-timestamp") or "").strip()

    if not sig_header:
        return WebhookVerificationResult(False, delivery_id, None, None, None, "MISSING_SIGNATURE", "Missing X-Signature-256 header")

    embedded_ts, sig_hex = _parse_signature_header(sig_header)
    if len(sig_hex) != 64 or any(c not in "0123456789abcdef" for c in sig_hex):
        return WebhookVerificationResult(False, delivery_id, None, None, None, "MALFORMED_SIGNATURE", "Signature must be 64-char hex SHA-256")

    ts: Optional[int] = embedded_ts
    if raw_ts:
        try:
            ts = int(raw_ts)
        except ValueError:
            return WebhookVerificationResult(False, delivery_id, None, None, None, "INVALID_TIMESTAMP", "Timestamp header must be integer epoch seconds")

    if ts is None:
        return WebhookVerificationResult(False, delivery_id, None, None, None, "MISSING_TIMESTAMP", "Missing webhook timestamp")

    current_now = int(time.time()) if now is None else int(now)
    skew = abs(current_now - ts)
    if skew > int(max_skew_seconds):
        return WebhookVerificationResult(
            False,
            delivery_id,
            ts,
            skew,
            None,
            "TIMESTAMP_SKEW_EXCEEDED",
            f"Timestamp skew {skew}s exceeds max_skew_seconds={max_skew_seconds}",
        )

    body_bytes = _body_to_bytes(body)
    matched_idx: Optional[int] = None
    for idx, secret in enumerate(secrets):
        if not secret:
            continue
        expected_hex = _compute_hmac_hex(str(secret), ts, body_bytes)
        if hmac.compare_digest(expected_hex, sig_hex):
            matched_idx = idx
            break

    if matched_idx is None:
        return WebhookVerificationResult(
            False, delivery_id, ts, skew, None, "SIGNATURE_MISMATCH", "HMAC-SHA256 signature verification failed"
        )

    if cache is not None:
        if not delivery_id:
            return WebhookVerificationResult(
                False, delivery_id, ts, skew, matched_idx, "MISSING_DELIVERY_ID", "Delivery ID nonce required when ReplayCache is enabled"
            )
        if not cache.check_and_record(delivery_id, current_now):
            return WebhookVerificationResult(
                False,
                delivery_id,
                ts,
                skew,
                matched_idx,
                "REPLAY_DETECTED",
                f"Duplicate delivery_id '{delivery_id}' rejected by replay cache",
            )

    return WebhookVerificationResult(
        True, delivery_id, ts, skew, matched_idx, "VERIFIED", "Webhook signature and replay check passed"
    )
