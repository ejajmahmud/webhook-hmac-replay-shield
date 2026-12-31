import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from webhook_hmac_replay_shield import (
    ReplayCache,
    WebhookSecurityError,
    sign_webhook_payload,
    verify_webhook_request,
)
from webhook_hmac_replay_shield.cli import main


class TestWebhookHmacReplayShield(unittest.TestCase):
    def test_valid_signed_webhook_passes_and_supports_rotation(self):
        cache = ReplayCache(ttl_seconds=300)
        body = '{"ok":true}'
        hdrs = sign_webhook_payload(body, secret="new-key", timestamp=1000, delivery_id="d-1")
        res = verify_webhook_request(hdrs, body, secrets=["old-key", "new-key"], cache=cache, now=1010)
        self.assertTrue(res.verified)
        self.assertEqual(res.matched_key_index, 1)
        self.assertEqual(res.skew_seconds, 10)
        self.assertEqual(res.reason_code, "VERIFIED")

    def test_replay_detected_and_evicted_after_ttl(self):
        cache = ReplayCache(ttl_seconds=60)
        body = '{"event":"ping"}'
        hdrs = sign_webhook_payload(body, secret="k1", timestamp=1000, delivery_id="d-dup")
        first = verify_webhook_request(hdrs, body, secrets=["k1"], cache=cache, now=1005)
        second = verify_webhook_request(hdrs, body, secrets=["k1"], cache=cache, now=1010)
        self.assertTrue(first.verified)
        self.assertFalse(second.verified)
        self.assertEqual(second.reason_code, "REPLAY_DETECTED")

        # After TTL expires, cache evicts old nonce
        hdrs2 = sign_webhook_payload(body, secret="k1", timestamp=1100, delivery_id="d-dup")
        later = verify_webhook_request(hdrs2, body, secrets=["k1"], cache=cache, now=1100)
        self.assertTrue(later.verified)

    def test_timestamp_skew_window_enforced(self):
        body = '{"event":"late"}'
        hdrs = sign_webhook_payload(body, secret="k1", timestamp=1000, delivery_id="d-late")
        res = verify_webhook_request(hdrs, body, secrets=["k1"], now=1500, max_skew_seconds=300)
        self.assertFalse(res.verified)
        self.assertEqual(res.reason_code, "TIMESTAMP_SKEW_EXCEEDED")

    def test_tampered_body_and_stripe_style_header(self):
        body = '{"amount":10}'
        hdrs = sign_webhook_payload(body, secret="k1", timestamp=2000, delivery_id="d-2")
        bad = verify_webhook_request(hdrs, '{"amount":99}', secrets=["k1"], now=2005)
        self.assertFalse(bad.verified)
        self.assertEqual(bad.reason_code, "SIGNATURE_MISMATCH")

        sig_hex = hdrs["X-Signature-256"].split("=", 1)[1]
        svix_hdrs = {"X-Signature-256": f"t=2000,v1={sig_hex}", "X-Webhook-Id": "d-3"}
        ok = verify_webhook_request(svix_hdrs, body, secrets=["k1"], now=2005)
        self.assertTrue(ok.verified)

    def test_invalid_inputs_raise(self):
        with self.assertRaises(WebhookSecurityError):
            ReplayCache(ttl_seconds=0)
        with self.assertRaises(WebhookSecurityError):
            verify_webhook_request({}, "{}", secrets=[])

    def test_cli_demo_and_input(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = main(["--demo", "--json"])
        self.assertEqual(rc, 0)
        data = json.loads(buf.getvalue())
        self.assertTrue(data["results"][0]["verified"])
        self.assertEqual(data["results"][1]["reason_code"], "REPLAY_DETECTED")
        self.assertEqual(data["results"][2]["reason_code"], "SIGNATURE_MISMATCH")

        with tempfile.TemporaryDirectory() as tmp:
            body = '{"hello":"world"}'
            hdrs = sign_webhook_payload(body, secret="s1", timestamp=5000, delivery_id="d-cli")
            p = Path(tmp) / "hook.json"
            p.write_text(
                json.dumps({"headers": hdrs, "body": body, "secrets": ["s1"], "now": 5005}),
                encoding="utf-8",
            )
            out = io.StringIO()
            with redirect_stdout(out):
                rc2 = main(["--input", str(p), "--json"])
            self.assertEqual(rc2, 0)
            self.assertTrue(json.loads(out.getvalue())["verified"])
