# Webhook HMAC Replay Shield ⚡

<p align="center">
  <img src="assets/architecture.svg" alt="Webhook HMAC Replay Shield Architecture" width="100%">
</p>

<p align="center">
  <a href="https://github.com/ejajmahmud/webhook-hmac-replay-shield/releases"><img src="https://img.shields.io/github/v/release/ejajmahmud/webhook-hmac-replay-shield?color=blue&label=version" alt="GitHub release"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-blue.svg" alt="License: MIT"></a>
  <a href="https://www.python.org/"><img src="https://img.shields.io/badge/python-3.9+-3776AB.svg?style=flat&logo=python&logoColor=white" alt="Python 3.9+"></a>
  <a href="https://github.com/ejajmahmud/webhook-hmac-replay-shield/actions"><img src="https://img.shields.io/badge/tests-passing-brightgreen.svg" alt="Tests"></a>
</p>

**Webhook HMAC Replay Shield** is a production-ready developer tool and connector: Verifies incoming AI webhook payloads (X-Signature-256 HMAC-SHA256 constant-time check, timestamp skew window, and sliding-window nonce replay cache).

---

## 🚀 Problem Statement

AI agent connectors receiving webhook triggers from SaaS tools often skip constant-time HMAC-SHA256 verification, omit timestamp-skew enforcement, or lack a sliding-window delivery-ID cache, allowing attackers to forge or replay tool-invocation webhooks.

---

## ⚡ Architecture Flow

```mermaid
flowchart LR
    Hook["Incoming Webhook Request"] --> Hdr["Header & Timestamp Skew Check"]
    Hdr --> HMAC["Constant-Time HMAC-SHA256 Verify"]
    HMAC --> Cache["Sliding-Window ReplayCache"]
    Cache --> Res["WebhookVerificationResult"]
```

---

## 📊 Performance Benchmarks

| Metric | Plain `==` Digest Check | Secret-Only Header | Webhook HMAC Replay Shield | Improvement |
|---|---|---|---|---|
| Timing Side-Channel | Vulnerable string `==` | Vulnerable | `hmac.compare_digest` constant-time | **Zero timing leakage** |
| Replay Protection | None | Static body only | Bounded TTL sliding-window nonce cache | **Blocks duplicate replays** |
| Key Rotation | Single secret downtime | Manual swap | Multi-secret active key-ring validation | **Zero-downtime rotation** |

---

## 🛠️ Installation & Quickstart

```bash
pip install webhook_hmac_replay_shield
```

### Python API

```python
from webhook_hmac_replay_shield import ReplayCache, sign_webhook_payload, verify_webhook_request

cache = ReplayCache(ttl_seconds=300)
body = '{"event": "ticket.created", "id": "T-100"}'
headers = sign_webhook_payload(body, secret="whsec_live_01", timestamp=1767139200, delivery_id="evt-991")
res = verify_webhook_request(headers, body, secrets=["whsec_live_01"], cache=cache, now=1767139210)
print(res.verified, res.reason_code, res.skew_seconds)
```

### CLI Usage

```bash
webhook-hmac-replay-shield --help
```

---

## 📄 License

MIT License © 2026 Ejaj Mahmud
