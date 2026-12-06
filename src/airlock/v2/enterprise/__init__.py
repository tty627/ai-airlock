"""Enterprise Control Plane for AI Airlock v2.0.

Provides:
- SIEM & ChatOps metadata-only alert webhook dispatching (Generic JSON, Splunk HEC,
  Slack Block Kit, Feishu Interactive Card, DingTalk Markdown) with HMAC-SHA256 signing
- Multi-tenant attribution (SHA-256 API-key lookup & headers), cross-tenant session
  scoping, telemetry, and deterministic token-bucket rate limiting
- Human-in-the-loop digest-bound, one-time-use approval queue for 409 confirmation flows
"""

from __future__ import annotations

from airlock.v2.enterprise.approvals import (
    ApprovalQueue,
    ApprovalRecord,
    ApprovalStatus,
    compute_request_digest,
)
from airlock.v2.enterprise.tenants import (
    TenantConfig,
    TenantDecision,
    TenantRegistry,
    hash_api_key,
)
from airlock.v2.enterprise.webhooks import (
    AlertEvent,
    DeliveryResult,
    WebhookDispatcher,
    WebhookFormat,
    WebhookTarget,
    format_webhook_payload,
    sign_payload,
    verify_signature,
)

__all__ = [
    "AlertEvent",
    "ApprovalQueue",
    "ApprovalRecord",
    "ApprovalStatus",
    "DeliveryResult",
    "TenantConfig",
    "TenantDecision",
    "TenantRegistry",
    "WebhookDispatcher",
    "WebhookFormat",
    "WebhookTarget",
    "compute_request_digest",
    "format_webhook_payload",
    "hash_api_key",
    "sign_payload",
    "verify_signature",
]
