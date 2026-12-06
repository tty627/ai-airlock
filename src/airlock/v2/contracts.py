"""Frozen v2 shared contracts, data structures, and component protocols.

Every parallel module (detectors, policy, vault, audit, proxy, compiler, MCP)
codes exclusively against these types so components integrate without friction.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Protocol, runtime_checkable

V2_SCHEMA_VERSION = "2.0"


class EntityCategory(str, Enum):
    """High-level sensitivity classification."""

    SECRET = "secret"
    PII = "pii"
    INTERNAL_INFRA = "internal_infra"
    CUSTOM = "custom"
    UNTRUSTED_INSTRUCTION = "untrusted_instruction"


class PolicyAction(str, Enum):
    """Action applied to a detected span or request."""

    ALLOW = "allow"
    REDACT = "redact"
    PSEUDONYMIZE = "pseudonymize"
    ISOLATE = "isolate"
    REQUIRE_CONFIRMATION = "require_confirmation"
    BLOCK = "block"


class Decision(str, Enum):
    """Top-level policy decision for an analyzed request/workspace."""

    ALLOW = "ALLOW"
    ALLOW_WITH_TRANSFORM = "ALLOW_WITH_TRANSFORM"
    REQUIRE_CONFIRMATION = "REQUIRE_CONFIRMATION"
    BLOCK = "BLOCK"


class RiskLevel(str, Enum):
    """Aggregated risk severity."""

    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


@dataclass(frozen=True, slots=True)
class Span:
    """Half-open character span [start, end) inside a document."""

    start: int
    end: int

    def __post_init__(self) -> None:
        if self.start < 0 or self.end <= self.start:
            raise ValueError(f"invalid span [{self.start}, {self.end})")

    @property
    def length(self) -> int:
        return self.end - self.start

    def overlaps(self, other: Span) -> bool:
        return self.start < other.end and other.start < self.end

    def contains(self, other: Span) -> bool:
        return self.start <= other.start and self.end >= other.end


@dataclass(frozen=True, slots=True, repr=False)
class Finding:
    """Value-free detection record. Raw matched values are NEVER stored here."""

    entity_type: str
    category: EntityCategory
    severity: RiskLevel
    source: str
    line: int
    span: Span
    detector: str
    confidence: float = 1.0
    rule_id: str = ""
    signals: tuple[str, ...] = ()

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "entity_type": self.entity_type,
            "category": self.category.value,
            "severity": self.severity.value,
            "source": self.source,
            "line": self.line,
            "detector": self.detector,
            "confidence": round(self.confidence, 4),
            "rule_id": self.rule_id,
            "signals": list(self.signals),
        }

    def __repr__(self) -> str:
        return (
            f"Finding(entity_type={self.entity_type!r}, category={self.category.value!r}, "
            f"severity={self.severity.value!r}, line={self.line}, span={self.span!r}, "
            f"rule_id={self.rule_id!r})"
        )


@dataclass(frozen=True, slots=True)
class CustomEntityRule:
    """Enterprise-defined custom regex/keyword entity rule."""

    name: str
    pattern: str
    category: EntityCategory = EntityCategory.CUSTOM
    severity: RiskLevel = RiskLevel.HIGH
    action: PolicyAction = PolicyAction.PSEUDONYMIZE
    rehydratable: bool = True
    case_sensitive: bool = False


@dataclass(frozen=True, slots=True)
class RehydrationPolicy:
    """Controls which categories may be transparently restored on inbound responses."""

    allow_pii: bool = True
    allow_internal_infra: bool = True
    allow_custom: bool = True
    # Secrets remain strictly one-way redacted unless explicitly opted in.
    allow_secrets: bool = False


@dataclass(frozen=True, slots=True)
class PolicyConfig:
    """Complete, actually-enforced v2 policy specification."""

    name: str = "enterprise-default"
    # Per-category default transform action.
    secret_action: PolicyAction = PolicyAction.REDACT
    pii_action: PolicyAction = PolicyAction.PSEUDONYMIZE
    internal_infra_action: PolicyAction = PolicyAction.PSEUDONYMIZE
    custom_action: PolicyAction = PolicyAction.PSEUDONYMIZE
    injection_action: PolicyAction = PolicyAction.ISOLATE

    # Hard block / confirmation policy switches (actually enforced!).
    block_on_private_key: bool = False
    block_on_prompt_injection: bool = False
    block_on_exfiltration_task: bool = True
    injection_block_threshold: float = 0.85
    confirmation_risk_threshold: RiskLevel | None = None

    # Entropy & detector knobs.
    enable_entropy_detection: bool = True
    min_entropy_threshold: float = 4.2
    min_entropy_length: int = 20

    # Re-hydration & vault TTL.
    rehydration: RehydrationPolicy = field(default_factory=RehydrationPolicy)
    vault_ttl_seconds: int = 3600

    # Ingestion, context compiler, and MCP multi-round limits.
    max_files: int = 2000
    max_file_bytes: int = 10 * 1024 * 1024
    max_total_bytes: int = 100 * 1024 * 1024
    max_capsule_tokens: int = 8000
    max_evidence_rounds: int = 4
    max_round_tokens: int = 4000
    strict_complete: bool = False

    # Custom enterprise entities and allowlists.
    custom_entities: tuple[CustomEntityRule, ...] = ()
    allowlisted_domains: tuple[str, ...] = ()
    allowlisted_values: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True, repr=False)
class SanitizeResult:
    """Result of scanning and transforming one text or structured payload."""

    sanitized_text: str
    decision: Decision
    risk_level: RiskLevel
    findings: tuple[Finding, ...]
    counts_by_type: Mapping[str, int]
    counts_by_category: Mapping[str, int]
    placeholder_count: int
    blocked_reason: str | None = None
    injection_score: float = 0.0
    # Opaque protected originals for final leak verification; never serialized.
    protected_values: frozenset[str] = field(default_factory=frozenset)

    def __repr__(self) -> str:
        return (
            f"SanitizeResult(decision={self.decision.value!r}, "
            f"risk_level={self.risk_level.value!r}, "
            f"findings={len(self.findings)}, placeholders={self.placeholder_count}, "
            f"protected={len(self.protected_values)})"
        )


@dataclass(frozen=True, slots=True)
class AuditEvent:
    """Metadata-only, tamper-evident audit entry."""

    seq: int
    timestamp: str
    session_id: str
    operation: str
    decision: str
    risk_level: str
    counts_by_category: Mapping[str, int]
    counts_by_type: Mapping[str, int]
    duration_ms: int
    prev_hash: str
    entry_hash: str
    schema_version: str = V2_SCHEMA_VERSION
    metadata: Mapping[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "seq": self.seq,
            "timestamp": self.timestamp,
            "session_id": self.session_id,
            "operation": self.operation,
            "decision": self.decision,
            "risk_level": self.risk_level,
            "counts_by_category": dict(self.counts_by_category),
            "counts_by_type": dict(self.counts_by_type),
            "duration_ms": self.duration_ms,
            "metadata": dict(self.metadata),
            "prev_hash": self.prev_hash,
            "entry_hash": self.entry_hash,
        }


@dataclass(frozen=True, slots=True)
class LoadedDocument:
    """One loaded workspace document with encoding provenance."""

    relative_path: str
    text: str
    byte_size: int
    encoding: str = "utf-8"
    line_count: int = 0


@dataclass(frozen=True, slots=True)
class SkippedEntry:
    """Record of a file intentionally or gracefully skipped during ingestion."""

    relative_path: str
    reason: str


@dataclass(frozen=True, slots=True)
class IngestionReport:
    """Workspace ingestion output with explicit coverage visibility."""

    root_label: str
    documents: tuple[LoadedDocument, ...]
    skipped: tuple[SkippedEntry, ...]
    total_bytes: int


@dataclass(frozen=True, slots=True)
class EvidenceChunk:
    """One traceable, sanitized evidence unit for Capsule / MCP retrieval."""

    evidence_id: str
    source: str
    local_ref: str
    text: str
    kind: str  # "log_cluster" | "stack_trace" | "code_block" | "config_block" | "text_window"
    score: float
    tokens_estimated: int
    metadata: Mapping[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "evidence_id": self.evidence_id,
            "source": self.source,
            "local_ref": self.local_ref,
            "text": self.text,
            "kind": self.kind,
            "score": round(self.score, 6),
            "tokens_estimated": self.tokens_estimated,
            "metadata": dict(self.metadata),
        }


@dataclass(frozen=True, slots=True)
class CaseOverview:
    """High-level sanitized map of an authorized workspace snapshot."""

    case_id: str
    file_count: int
    skipped_count: int
    total_bytes: int
    files_by_extension: Mapping[str, int]
    top_log_clusters: tuple[Mapping[str, Any], ...]
    security_counts: Mapping[str, int]
    risk_level: RiskLevel
    budget_remaining_tokens: int
    rounds_remaining: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "case_id": self.case_id,
            "file_count": self.file_count,
            "skipped_count": self.skipped_count,
            "total_bytes": self.total_bytes,
            "files_by_extension": dict(self.files_by_extension),
            "top_log_clusters": [dict(item) for item in self.top_log_clusters],
            "security_counts": dict(self.security_counts),
            "risk_level": self.risk_level.value,
            "budget_remaining_tokens": self.budget_remaining_tokens,
            "rounds_remaining": self.rounds_remaining,
        }


@dataclass(frozen=True, slots=True)
class CaseSnapshot:
    """Immutable sanitized snapshot managed by CaseStore."""

    case_id: str
    version: int
    overview: CaseOverview
    evidence_pool: tuple[EvidenceChunk, ...]


# ---------------------------------------------------------------------------
# Component Protocols (for clean decoupling across parallel worker lanes)
# ---------------------------------------------------------------------------


@runtime_checkable
class VaultProtocol(Protocol):
    """Bidirectional session-scoped pseudonymization vault."""

    session_id: str

    def register(
        self,
        entity_type: str,
        category: EntityCategory,
        original_value: str,
        *,
        rehydratable: bool,
    ) -> str:
        """Return a stable placeholder such as ``[EMAIL_001]`` or ``[API_KEY_REDACTED]``."""
        ...

    def lookup(self, placeholder: str) -> str | None:
        """Return original value ONLY if placeholder is registered AND rehydratable."""
        ...

    def rehydrate_text(self, text: str) -> str:
        """Replace all rehydratable placeholders in *text* with original values."""
        ...

    def rehydratable_map(self) -> Mapping[str, str]:
        """Return snapshot mapping of rehydratable placeholders -> original values."""
        ...


@runtime_checkable
class StreamingRehydratorProtocol(Protocol):
    """Chunk-boundary-safe streaming placeholder re-hydrator for SSE deltas."""

    def feed(self, chunk: str) -> str:
        """Consume an arbitrary stream delta and emit safe output immediately."""
        ...

    def flush(self) -> str:
        """Flush any buffered partial prefix when the stream terminates."""
        ...


@runtime_checkable
class SanitizerProtocol(Protocol):
    """Text sanitization and policy evaluation boundary used by Proxy & Compiler."""

    def sanitize(
        self,
        text: str,
        *,
        source: str = "<input>",
        vault: VaultProtocol | None = None,
        is_user_task: bool = False,
    ) -> SanitizeResult: ...


@runtime_checkable
class AuditChainProtocol(Protocol):
    """Tamper-evident append-only audit logger."""

    def record(
        self,
        *,
        session_id: str,
        operation: str,
        decision: Decision,
        risk_level: RiskLevel,
        counts_by_category: Mapping[str, int],
        counts_by_type: Mapping[str, int],
        duration_ms: int,
        metadata: Mapping[str, Any] | None = None,
    ) -> AuditEvent: ...

    def recent_events(self, limit: int = 50) -> Sequence[AuditEvent]: ...

    def verify(self) -> tuple[bool, str | None]: ...


@runtime_checkable
class InjectionClassifierProtocol(Protocol):
    """Optional semantic ML classifier seam (e.g., OpenVINO/ONNX PromptGuard)."""

    def score(self, text: str) -> float:
        """Return prompt-injection probability in [0.0, 1.0]."""
        ...


def normalize_findings_counts(
    findings: Iterable[Finding],
) -> tuple[dict[str, int], dict[str, int]]:
    """Deterministic summary counters by entity type and category."""

    by_type: dict[str, int] = {}
    by_category: dict[str, int] = {}
    for item in findings:
        by_type[item.entity_type] = by_type.get(item.entity_type, 0) + 1
        key = item.category.value
        by_category[key] = by_category.get(key, 0) + 1
    return by_type, by_category
