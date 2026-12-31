"""HMAC-SHA256 signature, timestamp-skew, and sliding-window replay shield for AI webhooks."""
from .core import (
    ReplayCache,
    WebhookSecurityError,
    WebhookVerificationResult,
    sign_webhook_payload,
    verify_webhook_request,
)

__version__ = "0.1.0"
__all__ = [
    "ReplayCache",
    "WebhookSecurityError",
    "WebhookVerificationResult",
    "sign_webhook_payload",
    "verify_webhook_request",
]
