"""CLI entrypoint for webhook-hmac-replay-shield."""
import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

from .core import ReplayCache, WebhookSecurityError, sign_webhook_payload, verify_webhook_request


def _demo_sequence() -> List[Dict[str, Any]]:
    cache = ReplayCache(ttl_seconds=300)
    body = '{"event":"agent.task.completed","task_id":"tsk-77"}'
    secret = "whsec_demo_rotation_key"
    headers = sign_webhook_payload(body, secret=secret, timestamp=1767139200, delivery_id="deliv-101")
    first = verify_webhook_request(headers, body, secrets=[secret], cache=cache, now=1767139205).to_dict()
    replay = verify_webhook_request(headers, body, secrets=[secret], cache=cache, now=1767139206).to_dict()
    tampered = verify_webhook_request(headers, body + " ", secrets=[secret], cache=cache, now=1767139207).to_dict()
    return [first, replay, tampered]


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="webhook-hmac-replay-shield",
        description="Verify webhook X-Signature-256 HMAC-SHA256 signatures, skew windows, and replay nonces.",
    )
    parser.add_argument("--demo", action="store_true", help="Run built-in valid, replay, and tampered webhook demos")
    parser.add_argument("--input", type=str, help="Path to JSON webhook request payload")
    parser.add_argument("--json", action="store_true", help="Emit JSON output")
    args = parser.parse_args(argv)

    if args.demo:
        results = _demo_sequence()
        if args.json:
            print(json.dumps({"demo": True, "results": results}, indent=2))
        else:
            for idx, r in enumerate(results, start=1):
                print(f"demo[{idx}] verified={r['verified']} reason={r['reason_code']} skew={r['skew_seconds']}")
        return 0

    if not args.input:
        parser.error("Provide --input <path> or --demo")

    try:
        payload = json.loads(Path(args.input).read_text(encoding="utf-8"))
        cache = ReplayCache(ttl_seconds=int(payload.get("ttl_seconds", 300)))
        result = verify_webhook_request(
            headers=payload.get("headers") or {},
            body=payload.get("body", ""),
            secrets=payload.get("secrets") or [],
            cache=cache,
            now=payload.get("now"),
            max_skew_seconds=int(payload.get("max_skew_seconds", 300)),
        )
    except (OSError, json.JSONDecodeError, WebhookSecurityError) as exc:
        print(json.dumps({"error": str(exc)}), file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(result.to_dict(), indent=2))
    else:
        print(f"verified={result.verified} reason={result.reason_code} message={result.message}")
    return 0 if result.verified else 1


if __name__ == "__main__":
    raise SystemExit(main())
