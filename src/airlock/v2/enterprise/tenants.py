"""Multi-tenant attribution, session isolation, quotas & token-bucket rate limiting.

All API key lookups use SHA-256 hex digests — plaintext API keys are NEVER stored,
logged, or exposed in telemetry.
"""

from __future__ import annotations

import hashlib
import threading
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from airlock.v2.contracts import Decision, RiskLevel

DEFAULT_TENANT_ID = "default"


def hash_api_key(raw_api_key: str) -> str:
    """Return the canonical lowercase SHA-256 hex digest of an API key."""
    return hashlib.sha256(raw_api_key.strip().encode("utf-8")).hexdigest()


def _clean_tenant_id(raw: str) -> str:
    cleaned = raw.replace("\r", "").replace("\n", "").strip()
    if not cleaned:
        raise ValueError("tenant_id must be non-empty")
    if ":" in cleaned or any(ch.isspace() for ch in cleaned):
        raise ValueError("tenant_id must not contain ':' or whitespace")
    return cleaned


@dataclass(frozen=True, slots=True)
class TenantConfig:
    """Multi-tenant quota, rate-limit, and API-key attribution configuration."""

    tenant_id: str
    display_name: str = ""
    rpm_limit: int = 60
    burst_capacity: int | None = None
    daily_block_alert_threshold: int = 10
    api_key_hashes: tuple[str, ...] = ()
    enabled: bool = True

    def __post_init__(self) -> None:
        clean_id = _clean_tenant_id(self.tenant_id)
        object.__setattr__(self, "tenant_id", clean_id)

        clean_name = self.display_name.strip() if self.display_name else clean_id
        object.__setattr__(self, "display_name", clean_name)

        if self.rpm_limit < 0:
            raise ValueError("TenantConfig.rpm_limit must be >= 0 (0 = unlimited)")
        if self.burst_capacity is not None and self.burst_capacity < 1:
            raise ValueError("TenantConfig.burst_capacity must be >= 1 when specified")
        if self.daily_block_alert_threshold < 0:
            raise ValueError("TenantConfig.daily_block_alert_threshold must be >= 0")

        normalized_hashes: list[str] = []
        for digest in self.api_key_hashes:
            cleaned_digest = digest.strip().lower()
            if not cleaned_digest:
                raise ValueError("TenantConfig.api_key_hashes cannot contain empty entries")
            normalized_hashes.append(cleaned_digest)
        object.__setattr__(self, "api_key_hashes", tuple(dict.fromkeys(normalized_hashes)))

    @property
    def effective_burst_capacity(self) -> int:
        if self.burst_capacity is not None:
            return self.burst_capacity
        return max(1, self.rpm_limit)


@dataclass(frozen=True, slots=True)
class TenantDecision:
    """Outcome of a tenant access and token-bucket rate-limit check."""

    allowed: bool
    tenant_id: str
    retry_after_seconds: float = 0.0
    remaining_tokens: float = 0.0
    reason: str | None = None


@dataclass(slots=True)
class _TokenBucketState:
    tokens: float
    last_refill: float | None = None


@dataclass(slots=True)
class _TenantTelemetry:
    total_requests: int = 0
    blocked_requests: int = 0
    confirmation_requests: int = 0
    transformed_requests: int = 0
    allowed_requests: int = 0
    rate_limited_requests: int = 0
    total_sanitized_spans: int = 0
    decision_breakdown: dict[str, int] = field(
        default_factory=lambda: {d.value: 0 for d in Decision}
    )
    risk_level_breakdown: dict[str, int] = field(
        default_factory=lambda: {r.value: 0 for r in RiskLevel}
    )
    daily_blocks_date: str = ""
    daily_blocks: int = 0


class TenantRegistry:
    """Thread-safe multi-tenant registry, session isolator, and token-bucket limiter."""

    def __init__(
        self,
        tenants: Sequence[TenantConfig] = (),
        *,
        default_tenant: TenantConfig | None = None,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self._lock = threading.RLock()
        self._clock: Callable[[], float] = clock if clock is not None else time.monotonic
        self._tenants: dict[str, TenantConfig] = {}
        self._api_key_index: dict[str, str] = {}
        self._buckets: dict[str, _TokenBucketState] = {}
        self._telemetry: dict[str, _TenantTelemetry] = {}

        default_cfg = default_tenant or TenantConfig(
            tenant_id=DEFAULT_TENANT_ID,
            display_name="Default Tenant",
            rpm_limit=0,
            enabled=True,
        )
        if default_cfg.tenant_id != DEFAULT_TENANT_ID:
            raise ValueError(f"default_tenant must have tenant_id={DEFAULT_TENANT_ID!r}")
        self.register(default_cfg)

        for cfg in tenants:
            self.register(cfg)

    def register(self, config: TenantConfig) -> None:
        """Register or update a tenant configuration and refresh its indexes."""
        with self._lock:
            existing = self._tenants.get(config.tenant_id)
            if existing is not None:
                for old_hash in existing.api_key_hashes:
                    if self._api_key_index.get(old_hash) == config.tenant_id:
                        self._api_key_index.pop(old_hash, None)

            self._tenants[config.tenant_id] = config
            for digest in config.api_key_hashes:
                self._api_key_index[digest] = config.tenant_id

            capacity = float(config.effective_burst_capacity)
            prev_bucket = self._buckets.get(config.tenant_id)
            if (
                prev_bucket is None
                or existing is None
                or existing.rpm_limit != config.rpm_limit
                or existing.effective_burst_capacity != config.effective_burst_capacity
            ):
                self._buckets[config.tenant_id] = _TokenBucketState(tokens=capacity)
            else:
                prev_bucket.tokens = min(prev_bucket.tokens, capacity)

            self._telemetry.setdefault(config.tenant_id, _TenantTelemetry())

    def get(self, tenant_id: str) -> TenantConfig | None:
        """Return the registered :class:`TenantConfig`, or ``None`` if absent."""
        with self._lock:
            return self._tenants.get(tenant_id)

    def list_tenants(self) -> list[TenantConfig]:
        """Return all registered tenant configurations sorted by ``tenant_id``."""
        with self._lock:
            return [self._tenants[k] for k in sorted(self._tenants)]

    def resolve_tenant(
        self,
        tenant_header: str | None = None,
        raw_api_key: str | None = None,
    ) -> str:
        """Resolve a tenant ID from ``X-Airlock-Tenant`` or SHA-256 of ``raw_api_key``.

        Falls back to ``"default"`` if neither matches a registered tenant.
        """
        with self._lock:
            if tenant_header is not None:
                cleaned_hdr = tenant_header.replace("\r", "").replace("\n", "").strip()
                if cleaned_hdr and cleaned_hdr in self._tenants:
                    return cleaned_hdr

            if raw_api_key is not None:
                stripped = raw_api_key.strip()
                if stripped:
                    candidates: list[str] = []
                    if stripped.lower().startswith("bearer "):
                        token = stripped[7:].strip()
                        if token:
                            candidates.append(token)
                    candidates.append(stripped)

                    for candidate in candidates:
                        digest = hash_api_key(candidate)
                        matched = self._api_key_index.get(digest)
                        if matched is not None and matched in self._tenants:
                            return matched

            return DEFAULT_TENANT_ID

    @staticmethod
    def scope_session_id(tenant_id: str, session_id: str) -> str:
        """Scope a session ID as ``f"{tenant_id}:{session_id}"`` for strict vault isolation."""
        clean_tid = _clean_tenant_id(tenant_id) if tenant_id else DEFAULT_TENANT_ID
        clean_sid = session_id.replace("\r", "").replace("\n", "").strip()
        return f"{clean_tid}:{clean_sid}"

    def check_rate_limit(
        self,
        tenant_id: str,
        *,
        cost: float = 1.0,
        now: float | None = None,
    ) -> TenantDecision:
        """Evaluate tenant status and consume tokens from the tenant's token bucket."""
        if cost <= 0:
            raise ValueError("rate-limit cost must be positive")

        with self._lock:
            config = self._tenants.get(tenant_id)
            if config is None:
                return TenantDecision(
                    allowed=False,
                    tenant_id=tenant_id,
                    retry_after_seconds=0.0,
                    remaining_tokens=0.0,
                    reason="UNKNOWN_TENANT",
                )

            if not config.enabled:
                return TenantDecision(
                    allowed=False,
                    tenant_id=config.tenant_id,
                    retry_after_seconds=0.0,
                    remaining_tokens=0.0,
                    reason="TENANT_DISABLED",
                )

            if config.rpm_limit == 0:
                return TenantDecision(
                    allowed=True,
                    tenant_id=config.tenant_id,
                    retry_after_seconds=0.0,
                    remaining_tokens=float("inf"),
                    reason=None,
                )

            current_time = self._clock() if now is None else float(now)
            capacity = float(config.effective_burst_capacity)
            refill_per_sec = float(config.rpm_limit) / 60.0

            bucket = self._buckets.setdefault(
                config.tenant_id,
                _TokenBucketState(tokens=capacity),
            )
            if bucket.last_refill is None:
                bucket.tokens = capacity
                bucket.last_refill = current_time
            else:
                elapsed = max(0.0, current_time - bucket.last_refill)
                bucket.tokens = min(capacity, bucket.tokens + elapsed * refill_per_sec)
                bucket.last_refill = current_time

            if bucket.tokens + 1e-9 >= cost:
                bucket.tokens = max(0.0, bucket.tokens - cost)
                return TenantDecision(
                    allowed=True,
                    tenant_id=config.tenant_id,
                    retry_after_seconds=0.0,
                    remaining_tokens=round(bucket.tokens, 6),
                    reason=None,
                )

            deficit = max(0.0, cost - bucket.tokens)
            retry_after = deficit / refill_per_sec
            telemetry = self._telemetry.setdefault(config.tenant_id, _TenantTelemetry())
            telemetry.rate_limited_requests += 1
            return TenantDecision(
                allowed=False,
                tenant_id=config.tenant_id,
                retry_after_seconds=round(retry_after, 4),
                remaining_tokens=round(bucket.tokens, 6),
                reason="RATE_LIMIT_EXCEEDED",
            )

    def record_usage(
        self,
        tenant_id: str,
        *,
        decision: Decision,
        risk_level: RiskLevel,
        sanitized_count: int = 0,
        blocked: bool = False,
    ) -> dict[str, Any]:
        """Record strictly metadata-only per-tenant security and usage telemetry."""
        dec = decision if isinstance(decision, Decision) else Decision(decision)
        risk = risk_level if isinstance(risk_level, RiskLevel) else RiskLevel(risk_level)
        spans = max(0, int(sanitized_count))
        today = datetime.now(UTC).date().isoformat()

        with self._lock:
            config = self._tenants.get(tenant_id)
            telemetry = self._telemetry.setdefault(tenant_id, _TenantTelemetry())
            telemetry.total_requests += 1
            telemetry.total_sanitized_spans += spans
            telemetry.decision_breakdown[dec.value] = (
                telemetry.decision_breakdown.get(dec.value, 0) + 1
            )
            telemetry.risk_level_breakdown[risk.value] = (
                telemetry.risk_level_breakdown.get(risk.value, 0) + 1
            )

            if blocked or dec == Decision.BLOCK:
                telemetry.blocked_requests += 1
                if telemetry.daily_blocks_date != today:
                    telemetry.daily_blocks_date = today
                    telemetry.daily_blocks = 0
                telemetry.daily_blocks += 1
            elif dec == Decision.REQUIRE_CONFIRMATION:
                telemetry.confirmation_requests += 1
            elif dec == Decision.ALLOW_WITH_TRANSFORM or spans > 0:
                telemetry.transformed_requests += 1
            else:
                telemetry.allowed_requests += 1

            threshold = config.daily_block_alert_threshold if config is not None else 0
            block_alert_triggered = threshold > 0 and telemetry.daily_blocks >= threshold

            return {
                "tenant_id": tenant_id,
                "total_requests": telemetry.total_requests,
                "blocked_requests": telemetry.blocked_requests,
                "daily_blocks": telemetry.daily_blocks,
                "block_alert_triggered": block_alert_triggered,
            }

    def tenant_stats(self) -> list[dict[str, Any]]:
        """Return metadata-only telemetry snapshots for all tenants (zero raw values)."""
        with self._lock:
            all_ids = sorted(set(self._tenants) | set(self._telemetry))
            rows: list[dict[str, Any]] = []
            for tid in all_ids:
                cfg = self._tenants.get(tid)
                tel = self._telemetry.get(tid, _TenantTelemetry())
                threshold = cfg.daily_block_alert_threshold if cfg is not None else 0
                rows.append(
                    {
                        "tenant_id": tid,
                        "display_name": cfg.display_name if cfg is not None else tid,
                        "enabled": cfg.enabled if cfg is not None else False,
                        "rpm_limit": cfg.rpm_limit if cfg is not None else 0,
                        "burst_capacity": cfg.effective_burst_capacity if cfg is not None else 0,
                        "daily_block_alert_threshold": threshold,
                        "api_key_count": len(cfg.api_key_hashes) if cfg is not None else 0,
                        "total_requests": tel.total_requests,
                        "allowed_requests": tel.allowed_requests,
                        "transformed_requests": tel.transformed_requests,
                        "confirmation_requests": tel.confirmation_requests,
                        "blocked_requests": tel.blocked_requests,
                        "rate_limited_requests": tel.rate_limited_requests,
                        "total_sanitized_spans": tel.total_sanitized_spans,
                        "decision_breakdown": dict(tel.decision_breakdown),
                        "risk_level_breakdown": dict(tel.risk_level_breakdown),
                        "daily_blocks": tel.daily_blocks,
                        "block_alert_triggered": threshold > 0 and tel.daily_blocks >= threshold,
                    }
                )
            return rows


__all__ = [
    "DEFAULT_TENANT_ID",
    "TenantConfig",
    "TenantDecision",
    "TenantRegistry",
    "hash_api_key",
]
