"""AI Airlock v2 — Commercial Privacy Firewall, Context Compiler & MCP Gateway."""

from __future__ import annotations

from airlock.v2.compiler import (
    ArchiveSecurityLimits,
    extract_archive,
    extract_rich_document,
)
from airlock.v2.contracts import (
    AuditEvent,
    CaseOverview,
    CaseSnapshot,
    CustomEntityRule,
    Decision,
    EntityCategory,
    EvidenceChunk,
    Finding,
    IngestionReport,
    PolicyAction,
    PolicyConfig,
    RehydrationPolicy,
    RiskLevel,
    SanitizeResult,
    Span,
)
from airlock.v2.engine import AirlockEngine
from airlock.v2.enterprise import (
    AlertEvent,
    ApprovalQueue,
    ApprovalRecord,
    ApprovalStatus,
    TenantConfig,
    TenantDecision,
    TenantRegistry,
    WebhookDispatcher,
    WebhookFormat,
    WebhookTarget,
)

__version__ = "2.0.0"

__all__ = [
    "AirlockEngine",
    "AlertEvent",
    "ApprovalQueue",
    "ApprovalRecord",
    "ApprovalStatus",
    "ArchiveSecurityLimits",
    "AuditEvent",
    "CaseOverview",
    "CaseSnapshot",
    "CustomEntityRule",
    "Decision",
    "EntityCategory",
    "EvidenceChunk",
    "Finding",
    "IngestionReport",
    "PolicyAction",
    "PolicyConfig",
    "RehydrationPolicy",
    "RiskLevel",
    "SanitizeResult",
    "Span",
    "TenantConfig",
    "TenantDecision",
    "TenantRegistry",
    "WebhookDispatcher",
    "WebhookFormat",
    "WebhookTarget",
    "__version__",
    "extract_archive",
    "extract_rich_document",
]
