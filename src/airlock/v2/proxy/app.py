"""FastAPI transparent HTTP/SSE LLM privacy proxy for AI Airlock v2."""

from __future__ import annotations

import hashlib
import hmac
import inspect
import json
import math
import secrets
import threading
import time
from collections import deque
from collections.abc import AsyncIterator, Callable, Mapping
from contextlib import asynccontextmanager
from dataclasses import dataclass, field, fields
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Protocol, runtime_checkable
from urllib.parse import urlsplit

import httpx
from fastapi import FastAPI, Query, Request
from fastapi.responses import HTMLResponse, JSONResponse, Response, StreamingResponse

from airlock.v2 import __version__ as AIRLOCK_V2_VERSION
from airlock.v2.contracts import (
    AuditChainProtocol,
    Decision,
    RiskLevel,
    SanitizeResult,
    SanitizerProtocol,
    StreamingRehydratorProtocol,
    VaultProtocol,
)
from airlock.v2.proxy.adapters import (
    AnthropicSSERehydrator,
    OpenAIChatSSERehydrator,
    OpenAIResponsesSSERehydrator,
    PayloadSanitizeOutcome,
    extract_turn_segments,
    rehydrate_anthropic_messages_response,
    rehydrate_openai_chat_response,
    rehydrate_openai_responses_response,
    sanitize_anthropic_messages_request,
    sanitize_openai_chat_request,
    sanitize_openai_responses_request,
)
from airlock.v2.proxy.dashboard import render_dashboard_html

_HOP_BY_HOP_HEADERS: frozenset[str] = frozenset(
    {
        "host",
        "content-length",
        "transfer-encoding",
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailers",
        "upgrade",
        "accept-encoding",
    }
)

_ALLOWED_FORWARD_HEADERS: frozenset[str] = frozenset(
    {
        "authorization",
        "x-api-key",
        "anthropic-version",
        "anthropic-beta",
        "openai-organization",
        "openai-project",
        "openai-beta",
        "accept",
        "user-agent",
        "content-type",
    }
)


_STRIP_RESPONSE_HEADERS: frozenset[str] = frozenset(
    {
        "content-encoding",
        "content-length",
        "transfer-encoding",
        "connection",
        "keep-alive",
    }
)

_SAFE_UPSTREAM_RESPONSE_HEADERS: frozenset[str] = frozenset(
    {
        "x-request-id",
        "request-id",
        "openai-processing-ms",
    }
)

_RISK_RANK: dict[RiskLevel, int] = {
    RiskLevel.LOW: 0,
    RiskLevel.MEDIUM: 1,
    RiskLevel.HIGH: 2,
    RiskLevel.CRITICAL: 3,
}

_CANONICAL_PROM_CATEGORIES: tuple[str, ...] = (
    "secret",
    "pii",
    "internal_infra",
    "custom",
    "untrusted_instruction",
)


@runtime_checkable
class TenantRegistryProtocol(Protocol):
    """Duck-typed enterprise multi-tenant registry & rate limiter hook."""

    def resolve_tenant(self, tenant_header: str | None, raw_api_key: str | None) -> str: ...

    def check_rate_limit(self, tenant_id: str) -> Any: ...

    def record_usage(
        self,
        tenant_id: str,
        *,
        decision: Any,
        risk_level: Any,
        sanitized_count: int = 0,
        blocked: bool = False,
    ) -> Any: ...

    def tenant_stats(self) -> list[dict[str, Any]]: ...


@runtime_checkable
class ApprovalQueueProtocol(Protocol):
    """Duck-typed enterprise human-in-the-loop approval queue hook."""

    def create_request(
        self,
        *,
        tenant_id: str,
        session_id: str,
        endpoint: str,
        request_digest: str,
        risk_level: Any,
        counts_by_category: Mapping[str, int],
        counts_by_type: Mapping[str, int],
        reason: str,
    ) -> Any: ...

    def consume(
        self,
        approval_id: str,
        *,
        request_digest: str,
        tenant_id: str,
    ) -> tuple[bool, str]: ...

    def approve(self, approval_id: str, *, reviewer: str, note: str = "") -> Any: ...

    def deny(self, approval_id: str, *, reviewer: str, note: str = "") -> Any: ...

    def list_records(
        self,
        *,
        status: str | None = None,
        limit: int = 50,
    ) -> list[dict[str, Any]]: ...

    def stats(self) -> dict[str, Any]: ...


@runtime_checkable
class WebhookDispatcherProtocol(Protocol):
    """Duck-typed enterprise non-blocking SIEM webhook dispatcher hook."""

    def dispatch(self, alert_event: Any) -> Any: ...


@dataclass(frozen=True, slots=True)
class ProxyAlertEvent:
    """Strictly metadata-only SIEM alert event (never holds raw secrets/prompts)."""

    event_id: str
    timestamp: str
    event_type: str
    decision: str
    risk_level: str
    tenant_id: str
    session_id: str
    endpoint: str
    protocol: str
    reason: str
    counts_by_category: dict[str, int]
    counts_by_type: dict[str, int]
    sanitized_count: int = 0
    injection_score: float = 0.0
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "event_id": self.event_id,
            "timestamp": self.timestamp,
            "event_type": self.event_type,
            "decision": self.decision,
            "risk_level": self.risk_level,
            "tenant_id": self.tenant_id,
            "session_id": self.session_id,
            "endpoint": self.endpoint,
            "protocol": self.protocol,
            "reason": self.reason,
            "counts_by_category": dict(self.counts_by_category),
            "counts_by_type": dict(self.counts_by_type),
            "sanitized_count": int(self.sanitized_count),
            "injection_score": round(float(self.injection_score), 4),
            "metadata": dict(self.metadata),
        }


@dataclass(slots=True)
class ProxyConfig:
    """Configuration for the AI Airlock v2 transparent LLM privacy proxy."""

    openai_upstream: str = "https://api.openai.com"
    anthropic_upstream: str = "https://api.anthropic.com"
    timeout_seconds: float = 120.0
    fail_closed_on_block: bool = True
    fail_closed_on_confirmation: bool = True
    session_header: str = "X-Airlock-Session"
    max_request_bytes: int = 16 * 1024 * 1024
    admin_token: str | None = None
    allowed_upstream_hosts: tuple[str, ...] = ()
    tenant_header: str = "X-Airlock-Tenant"
    multi_turn_defense: bool = True
    multi_turn_window_size: int = 2
    multi_turn_excerpt_chars: int = 512
    multi_turn_combined_max_chars: int = 2048


class ProxyMetrics:
    """Thread-safe in-memory telemetry tracker with metadata-only event ring buffer.

    Never stores raw sensitive values, prompts, or authorization tokens.
    """

    def __init__(self, *, max_events: int = 100) -> None:
        self._lock = threading.Lock()
        self._started_monotonic = time.monotonic()
        self.total_requests: int = 0
        self.blocked_requests: int = 0
        self.confirmation_required_requests: int = 0
        self.transformed_requests: int = 0
        self.allowed_requests: int = 0
        self.upstream_error_requests: int = 0
        self.total_sanitized_spans: int = 0
        self.total_rehydrations: int = 0
        self.detections_by_category: dict[str, int] = {}
        self.detections_by_type: dict[str, int] = {}
        self._events: deque[dict[str, Any]] = deque(maxlen=max_events)
        self._seen_sessions: set[str] = set()

    @property
    def active_sessions(self) -> int:
        with self._lock:
            return len(self._seen_sessions)

    def record(
        self,
        *,
        endpoint: str,
        protocol: str,
        session_id: str,
        decision: Decision,
        risk_level: RiskLevel,
        counts_by_category: Mapping[str, int],
        counts_by_type: Mapping[str, int],
        sanitized_count: int,
        rehydrated_count: int,
        status_code: int,
        streaming: bool,
        duration_ms: int,
        blocked: bool = False,
        confirmation_held: bool = False,
        upstream_error: bool = False,
    ) -> dict[str, Any]:
        timestamp = datetime.now(timezone.utc).isoformat()
        event = {
            "timestamp": timestamp,
            "endpoint": endpoint,
            "protocol": protocol,
            "session_prefix": session_id[:16],
            "decision": decision.value,
            "risk_level": risk_level.value,
            "counts_by_category": dict(counts_by_category),
            "counts_by_type": dict(counts_by_type),
            "sanitized_count": int(sanitized_count),
            "rehydrated_count": int(rehydrated_count),
            "status_code": int(status_code),
            "streaming": bool(streaming),
            "duration_ms": int(duration_ms),
        }
        with self._lock:
            self.total_requests += 1
            self._seen_sessions.add(session_id)
            if blocked:
                self.blocked_requests += 1
            elif confirmation_held:
                self.confirmation_required_requests += 1
            elif decision == Decision.ALLOW_WITH_TRANSFORM or sanitized_count > 0:
                self.transformed_requests += 1
            else:
                self.allowed_requests += 1

            if upstream_error:
                self.upstream_error_requests += 1

            self.total_sanitized_spans += int(sanitized_count)
            self.total_rehydrations += int(rehydrated_count)

            for cat, count in counts_by_category.items():
                self.detections_by_category[cat] = self.detections_by_category.get(cat, 0) + int(
                    count
                )
            for etype, count in counts_by_type.items():
                self.detections_by_type[etype] = self.detections_by_type.get(etype, 0) + int(count)

            self._events.append(event)
        return event

    def recent_events(self, limit: int = 50) -> list[dict[str, Any]]:
        clamped = max(1, min(int(limit), 100))
        with self._lock:
            items = list(self._events)
        items.reverse()
        return items[:clamped]

    def snapshot(
        self,
        *,
        active_sessions: int | None = None,
        audit_chain_status: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        with self._lock:
            sessions_count = (
                len(self._seen_sessions) if active_sessions is None else int(active_sessions)
            )
            by_cat = dict(self.detections_by_category)
            by_type = dict(self.detections_by_type)
            total_detections = sum(by_cat.values())
            return {
                "version": AIRLOCK_V2_VERSION,
                "uptime_seconds": round(time.monotonic() - self._started_monotonic, 2),
                "total_requests": self.total_requests,
                "blocked_requests": self.blocked_requests,
                "confirmation_required_requests": self.confirmation_required_requests,
                "transformed_requests": self.transformed_requests,
                "allowed_requests": self.allowed_requests,
                "upstream_error_requests": self.upstream_error_requests,
                "total_detections": total_detections,
                "total_sanitized_spans": self.total_sanitized_spans,
                "total_rehydrations": self.total_rehydrations,
                "active_sessions": sessions_count,
                "detections_by_category": by_cat,
                "detections_by_type": by_type,
                "audit_chain": dict(audit_chain_status)
                if audit_chain_status is not None
                else {"enabled": False, "verified": None, "status": "DISABLED", "error": None},
            }


_LOCAL_HTTP_HOSTS: frozenset[str] = frozenset({"127.0.0.1", "localhost"})


def _build_upstream_url(base_url: str, path: str) -> str:
    clean_base = base_url.rstrip("/")
    clean_path = "/" + path.lstrip("/")
    if clean_base.endswith("/v1") and clean_path.startswith("/v1/"):
        clean_path = clean_path[3:]
    return f"{clean_base}{clean_path}"


def _validate_upstream_override(
    raw_header: str,
    allowed_hosts: tuple[str, ...],
) -> tuple[str | None, str | None]:
    """Validate ``X-Airlock-Upstream`` against scheme and exact-host allowlist."""
    candidate = raw_header.strip()
    if not candidate:
        return None, "Empty X-Airlock-Upstream header."
    if any(ch in candidate for ch in ("\r", "\n", "\t", " ", "\\")):
        return None, "Invalid characters in X-Airlock-Upstream URL."

    try:
        parsed = urlsplit(candidate)
    except ValueError:
        return None, "Malformed X-Airlock-Upstream URL."

    if parsed.username is not None or parsed.password is not None:
        return None, "Credentials are not permitted in X-Airlock-Upstream URL."
    if parsed.query or parsed.fragment:
        return None, "Query parameters and fragments are not permitted in X-Airlock-Upstream."

    try:
        port = parsed.port
    except ValueError:
        return None, "Invalid port in X-Airlock-Upstream URL."

    scheme = parsed.scheme.lower()
    hostname = (parsed.hostname or "").lower()
    if not hostname:
        return None, "Missing hostname in X-Airlock-Upstream URL."

    if scheme == "https":
        pass
    elif scheme == "http" and hostname in _LOCAL_HTTP_HOSTS:
        pass
    else:
        return None, "X-Airlock-Upstream must use https (or http only for 127.0.0.1/localhost)."

    path_segments = [seg for seg in parsed.path.split("/") if seg]
    if any(seg in {".", ".."} for seg in path_segments):
        return None, "Path traversal segments are not permitted in X-Airlock-Upstream."

    normalized_allowed = {entry.strip().lower() for entry in allowed_hosts if entry.strip()}
    if not normalized_allowed:
        return None, "No upstream override hosts are configured in allowed_upstream_hosts."

    host_with_port = f"{hostname}:{port}" if port is not None else hostname
    host_only_entries = {entry for entry in normalized_allowed if ":" not in entry}
    host_port_entries = {entry for entry in normalized_allowed if ":" in entry}

    if hostname not in host_only_entries and host_with_port not in host_port_entries:
        return None, "Requested X-Airlock-Upstream host is not in allowed_upstream_hosts."

    clean_path = parsed.path.rstrip("/")
    return f"{scheme}://{host_with_port}{clean_path}", None


def _resolve_upstream_base(
    request: Request,
    default_base: str,
    config: ProxyConfig,
) -> tuple[str | None, JSONResponse | None]:
    override = request.headers.get("x-airlock-upstream")
    if override is None:
        return default_base, None
    clean_base, err = _validate_upstream_override(override, config.allowed_upstream_hosts)
    if clean_base is None:
        return None, JSONResponse(
            status_code=403,
            content={
                "error": {
                    "type": "airlock_upstream_forbidden",
                    "code": "AIRLOCK_UPSTREAM_FORBIDDEN",
                    "message": err or "Requested upstream host is not permitted.",
                }
            },
        )
    return clean_base, None


def _check_admin_auth(request: Request, config: ProxyConfig) -> JSONResponse | None:
    expected = config.admin_token
    if not expected:
        return None

    provided: str | None = None
    hdr_token = request.headers.get("x-airlock-admin-token")
    if hdr_token is not None and hdr_token.strip():
        provided = hdr_token.strip()
    else:
        auth_hdr = request.headers.get("authorization", "")
        if auth_hdr.lower().startswith("bearer "):
            provided = auth_hdr[7:].strip()

    if not provided or not hmac.compare_digest(
        provided.encode("utf-8"),
        expected.encode("utf-8"),
    ):
        return JSONResponse(
            status_code=401,
            content={
                "error": {
                    "type": "airlock_unauthorized",
                    "code": "AIRLOCK_ADMIN_UNAUTHORIZED",
                    "message": (
                        "Admin authentication required via 'Authorization: Bearer <token>' "
                        "or 'X-Airlock-Admin-Token' header."
                    ),
                }
            },
            headers={"WWW-Authenticate": "Bearer"},
        )
    return None


def _is_vault_expired(vault: VaultProtocol) -> bool:
    check = getattr(vault, "is_expired", None)
    if callable(check):
        return bool(check())
    return False


def _wipe_vault(vault: VaultProtocol) -> None:
    zeroize = getattr(vault, "zeroize", None)
    if callable(zeroize):
        zeroize()
        return
    clear = getattr(vault, "clear", None)
    if callable(clear):
        clear()


def _evict_from_factory_owner(
    vault_factory: Callable[[str], VaultProtocol],
    session_id: str,
) -> None:
    owner = getattr(vault_factory, "__self__", None)
    if owner is None:
        return
    manager = getattr(owner, "vault_manager", None)
    if manager is not None:
        delete_fn = getattr(manager, "delete", None)
        if callable(delete_fn):
            delete_fn(session_id)
            return
    delete_fn = getattr(owner, "delete", None)
    if callable(delete_fn):
        delete_fn(session_id)


def _summarize_session_vault(session_id: str, vault: VaultProtocol) -> dict[str, Any]:
    """Return strictly metadata-only session summary without exposing raw values."""
    expired = _is_vault_expired(vault)
    stats_fn = getattr(vault, "stats", None)
    stats_dict: dict[str, Any] | None = None
    if callable(stats_fn):
        raw_stats = stats_fn()
        if isinstance(raw_stats, Mapping):
            stats_dict = dict(raw_stats)
            if "expired" in stats_dict:
                expired = bool(stats_dict["expired"])

    if stats_dict is not None and "rehydratable_entries" in stats_dict:
        rehydratable_count = int(stats_dict.get("rehydratable_entries", 0))
        redacted_count = int(stats_dict.get("redacted_entries", 0))
        placeholder_count = rehydratable_count + redacted_count
    else:
        rehydratable_count = 0 if expired else len(vault.rehydratable_map())
        placeholder_count = rehydratable_count

    return {
        "session_id": session_id,
        "session_prefix": session_id[:16],
        "placeholder_count": placeholder_count,
        "rehydratable_count": rehydratable_count,
        "expired": expired,
        "stats": stats_dict,
    }


def _describe_sanitizer_policy(sanitizer: SanitizerProtocol) -> str:
    pol = getattr(sanitizer, "policy", None)
    if pol is not None:
        name = getattr(pol, "name", None)
        if isinstance(name, str) and name.strip():
            return name.strip()
        if isinstance(pol, str) and pol.strip():
            return pol.strip()
    return type(sanitizer).__name__


def _fallback_compliance_report(
    metrics: ProxyMetrics,
    *,
    active_sessions: int,
) -> dict[str, Any]:
    snap = metrics.snapshot(active_sessions=active_sessions)
    events = metrics.recent_events(limit=100)
    risk_breakdown: dict[str, int] = {r.value: 0 for r in RiskLevel}
    ops_by_name: dict[str, int] = {}
    durations: list[int] = []
    timestamps: list[str] = []
    for ev in events:
        risk_val = str(ev.get("risk_level", RiskLevel.LOW.value))
        risk_breakdown[risk_val] = risk_breakdown.get(risk_val, 0) + 1
        op = f"proxy:POST:{ev.get('endpoint', '')}"
        ops_by_name[op] = ops_by_name.get(op, 0) + 1
        durations.append(max(0, int(ev.get("duration_ms", 0))))
        ts = ev.get("timestamp")
        if isinstance(ts, str) and ts:
            timestamps.append(ts)
    durations.sort()
    avg_latency = round(sum(durations) / len(durations), 2) if durations else 0.0
    p50 = float(durations[len(durations) // 2]) if durations else 0.0
    p95 = float(durations[int((len(durations) - 1) * 0.95)]) if durations else 0.0
    return {
        "schema_version": "2.0",
        "total_operations": int(snap["total_requests"]),
        "chain_integrity": "DISABLED",
        "chain_valid": None,
        "integrity_error": None,
        "decision_breakdown": {
            Decision.ALLOW.value: int(snap["allowed_requests"]),
            Decision.ALLOW_WITH_TRANSFORM.value: int(snap["transformed_requests"]),
            Decision.REQUIRE_CONFIRMATION.value: int(snap["confirmation_required_requests"]),
            Decision.BLOCK.value: int(snap["blocked_requests"]),
        },
        "risk_level_breakdown": risk_breakdown,
        "detections_by_category": dict(sorted(snap["detections_by_category"].items())),
        "detections_by_type": dict(sorted(snap["detections_by_type"].items())),
        "total_detections": int(snap["total_detections"]),
        "operations_by_name": dict(sorted(ops_by_name.items())),
        "latency_ms": {
            "p50": p50,
            "p95": p95,
            "max": durations[-1] if durations else 0,
            "avg": avg_latency,
        },
        "active_session_count": int(active_sessions),
        "time_range": {
            "start": min(timestamps) if timestamps else None,
            "end": max(timestamps) if timestamps else None,
        },
    }


def _build_compliance_report(
    audit_chain: AuditChainProtocol | None,
    metrics: ProxyMetrics,
    *,
    active_sessions: int,
) -> tuple[dict[str, Any], Callable[[Mapping[str, Any]], str]]:
    from airlock.v2.audit import generate_compliance_report, render_compliance_markdown

    if audit_chain is None:
        return (
            _fallback_compliance_report(metrics, active_sessions=active_sessions),
            render_compliance_markdown,
        )

    audit_path = getattr(audit_chain, "path", None)
    if audit_path is not None:
        path_obj = Path(audit_path)
        if path_obj.exists():
            return generate_compliance_report(path_obj), render_compliance_markdown
        ok, _ = audit_chain.verify()
        if not ok:
            return generate_compliance_report(path_obj), render_compliance_markdown

    events = list(audit_chain.recent_events(limit=100_000))
    events.sort(key=lambda event: event.seq)
    return generate_compliance_report(events), render_compliance_markdown


def _resolve_session_id(request: Request, config: ProxyConfig) -> str:
    explicit = request.headers.get(config.session_header, "")
    cleaned = explicit.replace("\r", "").replace("\n", "").strip()[:128]
    if cleaned:
        return cleaned

    auth_raw = request.headers.get("authorization") or request.headers.get("x-api-key") or ""
    auth_hash = hashlib.sha256(auth_raw.encode("utf-8")).hexdigest()
    client_host = request.client.host if request.client else "unknown"
    endpoint = request.url.path
    digest = hashlib.sha256(f"{auth_hash}|{client_host}|{endpoint}".encode("utf-8")).hexdigest()
    return f"sess_{digest[:16]}"


def _extract_raw_api_key(request: Request) -> str:
    api_key = request.headers.get("x-api-key", "").strip()
    if api_key:
        return api_key
    auth = request.headers.get("authorization", "").strip()
    if auth.lower().startswith("bearer "):
        return auth[7:].strip()
    return auth


def _compute_request_digest(payload: Mapping[str, Any]) -> str:
    canonical = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def _normalize_excerpt(text: str, max_chars: int) -> str:
    return " ".join(text.split())[:max_chars]


def _extract_upstream_headers(
    request: Request,
    config: ProxyConfig,
    *,
    include_content_type: bool = True,
    streaming: bool = False,
) -> dict[str, str]:
    strip_headers = _HOP_BY_HOP_HEADERS | {
        "x-airlock-session",
        "x-airlock-confirm",
        "x-airlock-upstream",
        "x-airlock-admin-token",
        "x-airlock-tenant",
        "x-airlock-approval-id",
        config.session_header.lower(),
        config.tenant_header.lower(),
    }
    forwarded: dict[str, str] = {}
    for key, value in request.headers.items():
        lower = key.lower()
        if lower in strip_headers:
            continue
        if lower == "content-type" and not include_content_type:
            continue
        if lower in _ALLOWED_FORWARD_HEADERS:
            forwarded[key] = value
    if include_content_type:
        forwarded["Content-Type"] = "application/json"
    forwarded["Accept-Encoding"] = "identity" if streaming else "gzip, deflate"
    return forwarded


def _sanitize_response_headers(
    *,
    extra_headers: Mapping[str, str] | None = None,
    upstream_headers: Mapping[str, str] | None = None,
) -> dict[str, str]:
    """Build client response headers while strictly stripping encoding/framing headers."""
    cleaned: dict[str, str] = {}
    if upstream_headers is not None:
        for key, value in upstream_headers.items():
            lower = key.lower()
            if lower in _STRIP_RESPONSE_HEADERS:
                continue
            if lower in _SAFE_UPSTREAM_RESPONSE_HEADERS:
                cleaned[key] = value
    if extra_headers is not None:
        for key, value in extra_headers.items():
            if key.lower() in _STRIP_RESPONSE_HEADERS:
                continue
            cleaned[key] = value
    return cleaned


def _airlock_headers(
    *,
    session_id: str,
    outcome: PayloadSanitizeOutcome,
    tenant_id: str | None = None,
) -> dict[str, str]:
    headers = {
        "X-Airlock-Session": session_id,
        "X-Airlock-Decision": outcome.decision.value,
        "X-Airlock-Risk-Level": outcome.risk_level.value,
        "X-Airlock-Sanitized-Count": str(outcome.sanitized_count),
    }
    if tenant_id is not None:
        headers["X-Airlock-Tenant"] = tenant_id
    return headers


def _prom_escape_label(value: str) -> str:
    return value.replace("\\", "\\\\").replace("\n", "\\n").replace('"', '\\"')


def _render_prometheus_metrics(
    snapshot: Mapping[str, Any],
) -> str:
    """Render proxy telemetry snapshot in Prometheus 0.0.4 exposition format."""
    lines: list[str] = [
        "# HELP airlock_requests_total Total LLM proxy requests processed by decision.",
        "# TYPE airlock_requests_total counter",
        f'airlock_requests_total{{decision="allow"}} {int(snapshot.get("allowed_requests", 0))}',
        (
            'airlock_requests_total{decision="transform"} '
            f'{int(snapshot.get("transformed_requests", 0))}'
        ),
        f'airlock_requests_total{{decision="block"}} {int(snapshot.get("blocked_requests", 0))}',
        (
            'airlock_requests_total{decision="confirmation"} '
            f'{int(snapshot.get("confirmation_required_requests", 0))}'
        ),
        "# HELP airlock_sanitized_spans_total Total sensitive spans redacted or pseudonymized.",
        "# TYPE airlock_sanitized_spans_total counter",
        f'airlock_sanitized_spans_total {int(snapshot.get("total_sanitized_spans", 0))}',
        "# HELP airlock_rehydrations_total Total placeholder re-hydrations on inbound responses.",
        "# TYPE airlock_rehydrations_total counter",
        f'airlock_rehydrations_total {int(snapshot.get("total_rehydrations", 0))}',
        "# HELP airlock_detections_total Total security detections grouped by entity category.",
        "# TYPE airlock_detections_total counter",
    ]

    by_cat = snapshot.get("detections_by_category") or {}
    ordered_cats = list(_CANONICAL_PROM_CATEGORIES)
    for extra_cat in sorted(by_cat):
        if extra_cat not in ordered_cats:
            ordered_cats.append(str(extra_cat))
    for cat in ordered_cats:
        escaped = _prom_escape_label(str(cat))
        lines.append(f'airlock_detections_total{{category="{escaped}"}} {int(by_cat.get(cat, 0))}')

    audit = snapshot.get("audit_chain") or {}
    chain_verified = 1 if (audit.get("enabled") and audit.get("verified") is True) else 0
    uptime_val = float(snapshot.get("uptime_seconds", 0.0))

    lines.extend(
        [
            "# HELP airlock_active_sessions Currently active non-expired vault sessions.",
            "# TYPE airlock_active_sessions gauge",
            f'airlock_active_sessions {int(snapshot.get("active_sessions", 0))}',
            "# HELP airlock_audit_chain_verified Audit hash chain verification status (1 or 0).",
            "# TYPE airlock_audit_chain_verified gauge",
            f"airlock_audit_chain_verified {chain_verified}",
            "# HELP airlock_uptime_seconds Proxy uptime in seconds.",
            "# TYPE airlock_uptime_seconds gauge",
            f"airlock_uptime_seconds {uptime_val:.2f}",
        ]
    )
    return "\n".join(lines) + "\n"


def _build_alert_event(
    *,
    event_type: str,
    decision: Decision,
    risk_level: RiskLevel,
    tenant_id: str,
    session_id: str,
    endpoint: str,
    protocol: str,
    reason: str,
    counts_by_category: Mapping[str, int],
    counts_by_type: Mapping[str, int],
    sanitized_count: int,
    injection_score: float,
    metadata: Mapping[str, Any] | None = None,
) -> Any:
    """Build a strictly metadata-only AlertEvent (lazy-importing enterprise AlertEvent if present)."""
    event_id = f"evt_{secrets.token_hex(8)}"
    timestamp = datetime.now(timezone.utc).isoformat()
    meta_dict = dict(metadata or {})
    cat_dict = dict(counts_by_category)
    type_dict = dict(counts_by_type)
    score_val = round(float(injection_score), 4)

    try:
        from airlock.v2.enterprise.webhooks import (  # type: ignore[import-not-found]
            AlertEvent as EnterpriseAlertEvent,
        )
    except Exception:
        EnterpriseAlertEvent = None

    if EnterpriseAlertEvent is not None:
        candidate_fields: dict[str, Any] = {
            "event_id": event_id,
            "timestamp": timestamp,
            "event_type": event_type,
            "decision": decision.value,
            "risk_level": risk_level.value,
            "severity": risk_level.value,
            "tenant_id": tenant_id,
            "session_id": session_id,
            "session_prefix": session_id[:16],
            "endpoint": endpoint,
            "operation": f"proxy:POST:{endpoint}",
            "protocol": protocol,
            "source": f"proxy:{protocol}",
            "reason": reason,
            "blocked_reason": reason,
            "summary": reason,
            "counts_by_category": cat_dict,
            "counts_by_type": type_dict,
            "sanitized_count": int(sanitized_count),
            "injection_score": score_val,
            "approval_id": meta_dict.get("approval_id"),
            "metadata": meta_dict,
        }
        try:
            try:
                allowed_names = {f.name for f in fields(EnterpriseAlertEvent)}
            except TypeError:
                sig = inspect.signature(EnterpriseAlertEvent)
                allowed_names = set(sig.parameters.keys())
            filtered = {k: v for k, v in candidate_fields.items() if k in allowed_names}
            return EnterpriseAlertEvent(**filtered)
        except Exception:
            pass

    return ProxyAlertEvent(
        event_id=event_id,
        timestamp=timestamp,
        event_type=event_type,
        decision=decision.value,
        risk_level=risk_level.value,
        tenant_id=tenant_id,
        session_id=session_id,
        endpoint=endpoint,
        protocol=protocol,
        reason=reason,
        counts_by_category=cat_dict,
        counts_by_type=type_dict,
        sanitized_count=int(sanitized_count),
        injection_score=score_val,
        metadata=meta_dict,
    )


async def _dispatch_webhook_safely(
    webhook_dispatcher: WebhookDispatcherProtocol | None,
    event: Any,
) -> None:
    """Fire SIEM webhook alerts non-blockingly; failures NEVER break the proxy."""
    if webhook_dispatcher is None:
        return
    try:
        result = webhook_dispatcher.dispatch(event)
        if inspect.isawaitable(result):
            await result
    except Exception:
        return


def _check_multi_turn_window(
    parts: list[tuple[str, str]],
    sanitizer: SanitizerProtocol,
    *,
    max_chars: int,
) -> SanitizeResult | None:
    """Evaluate one multi-turn window, guarding against benign tool-output false positives."""
    combined = " ".join(text for _, text in parts).strip()[:max_chars]
    if not combined:
        return None
    win_res = sanitizer.sanitize(
        combined,
        source="<multi-turn-window>",
        vault=None,
        is_user_task=True,
    )
    if win_res.decision != Decision.BLOCK:
        return None

    has_tool = any(role == "tool" for role, _ in parts)
    if has_tool:
        single_tool_blocks = any(
            sanitizer.sanitize(
                text[:max_chars],
                source="<multi-turn-window>",
                vault=None,
                is_user_task=True,
            ).decision
            == Decision.BLOCK
            for role, text in parts
            if role == "tool"
        )
        if single_tool_blocks:
            non_task_res = sanitizer.sanitize(
                combined,
                source="<multi-turn-window>",
                vault=None,
                is_user_task=False,
            )
            if non_task_res.decision != Decision.BLOCK:
                return None
            return non_task_res
    return win_res


def _run_multi_turn_defense(
    *,
    protocol: str,
    payload: Mapping[str, Any],
    prev_excerpts: list[tuple[str, str]],
    sanitizer: SanitizerProtocol,
    max_combined_chars: int,
) -> SanitizeResult | None:
    """Detect split prompt-injection attacks spanning consecutive messages or sequential turns."""
    raw_segments = extract_turn_segments(protocol, payload)[-16:]
    if not raw_segments:
        return None

    candidates: list[list[tuple[str, str]]] = []
    # 1. Consecutive adjacent user/tool messages within the current request.
    for idx in range(len(raw_segments) - 1):
        candidates.append([raw_segments[idx], raw_segments[idx + 1]])

    # 2. Cross-request session sliding window + current request turn(s).
    if prev_excerpts:
        last_curr = raw_segments[-1]
        candidates.append([prev_excerpts[-1], last_curr])
        if len(raw_segments) > 1:
            candidates.append([prev_excerpts[-1], raw_segments[0]])
        if len(prev_excerpts) >= 2:
            candidates.append([*prev_excerpts[-2:], last_curr])

    seen_combined: set[str] = set()
    for parts in candidates:
        combined_key = " ".join(text for _, text in parts).strip()[:max_combined_chars]
        if not combined_key or combined_key in seen_combined:
            continue
        seen_combined.add(combined_key)
        hit = _check_multi_turn_window(parts, sanitizer, max_chars=max_combined_chars)
        if hit is not None:
            return hit
    return None


def _apply_multi_turn_block(
    outcome: PayloadSanitizeOutcome,
    win_res: SanitizeResult,
) -> None:
    """Escalate a PayloadSanitizeOutcome to fail-closed BLOCK after a multi-turn hit."""
    outcome.decision = Decision.BLOCK
    outcome.blocked_reason = "MULTI_TURN_INJECTION_BLOCKED"
    if _RISK_RANK[win_res.risk_level] > _RISK_RANK[outcome.risk_level]:
        outcome.risk_level = win_res.risk_level
    if _RISK_RANK[outcome.risk_level] < _RISK_RANK[RiskLevel.CRITICAL]:
        outcome.risk_level = RiskLevel.CRITICAL
    if win_res.injection_score > outcome.injection_score:
        outcome.injection_score = float(win_res.injection_score)
    if win_res.findings:
        outcome.findings.extend(win_res.findings)
    for k, v in win_res.counts_by_type.items():
        outcome.counts_by_type[k] = outcome.counts_by_type.get(k, 0) + int(v)
    for k, v in win_res.counts_by_category.items():
        outcome.counts_by_category[k] = outcome.counts_by_category.get(k, 0) + int(v)


def _audit_status_payload(audit_chain: AuditChainProtocol | None) -> dict[str, Any]:
    if audit_chain is None:
        return {
            "enabled": False,
            "verified": None,
            "status": "DISABLED",
            "error": None,
        }
    ok, err = audit_chain.verify()
    return {
        "enabled": True,
        "verified": bool(ok),
        "status": "VERIFIED" if ok else "TAMPERED",
        "error": err,
    }


def _record_telemetry(
    *,
    metrics: ProxyMetrics,
    audit_chain: AuditChainProtocol | None,
    endpoint: str,
    protocol: str,
    session_id: str,
    outcome: PayloadSanitizeOutcome,
    rehydrated_count: int,
    status_code: int,
    streaming: bool,
    started_monotonic: float,
    confirmed: bool = False,
    blocked: bool = False,
    confirmation_held: bool = False,
    upstream_error: bool = False,
    tenant_registry: TenantRegistryProtocol | None = None,
    tenant_id: str | None = None,
    approval_id: str | None = None,
) -> None:
    duration_ms = max(0, int((time.monotonic() - started_monotonic) * 1000))
    metrics.record(
        endpoint=endpoint,
        protocol=protocol,
        session_id=session_id,
        decision=outcome.decision,
        risk_level=outcome.risk_level,
        counts_by_category=outcome.counts_by_category,
        counts_by_type=outcome.counts_by_type,
        sanitized_count=outcome.sanitized_count,
        rehydrated_count=rehydrated_count,
        status_code=status_code,
        streaming=streaming,
        duration_ms=duration_ms,
        blocked=blocked,
        confirmation_held=confirmation_held,
        upstream_error=upstream_error,
    )
    if tenant_registry is not None and tenant_id is not None:
        tenant_registry.record_usage(
            tenant_id,
            decision=outcome.decision,
            risk_level=outcome.risk_level,
            sanitized_count=outcome.sanitized_count,
            blocked=blocked,
        )
    if audit_chain is not None:
        audit_meta: dict[str, Any] = {
            "endpoint": endpoint,
            "protocol": protocol,
            "streaming": streaming,
            "status_code": status_code,
            "sanitized_count": outcome.sanitized_count,
            "rehydrated_count": rehydrated_count,
            "confirmed": confirmed,
            "injection_score": round(outcome.injection_score, 4),
        }
        if tenant_id is not None:
            audit_meta["tenant_id"] = tenant_id
        if approval_id is not None:
            audit_meta["approval_id"] = approval_id
        if outcome.blocked_reason:
            audit_meta["blocked_reason"] = outcome.blocked_reason
        audit_chain.record(
            session_id=session_id,
            operation=f"proxy:POST:{endpoint}",
            decision=outcome.decision,
            risk_level=outcome.risk_level,
            counts_by_category=outcome.counts_by_category,
            counts_by_type=outcome.counts_by_type,
            duration_ms=duration_ms,
            metadata=audit_meta,
        )


def _normalize_approval_record(record: Any) -> dict[str, Any]:
    to_dict = getattr(record, "to_dict", None)
    if callable(to_dict):
        return dict(to_dict())
    if isinstance(record, Mapping):
        return dict(record)
    return {"approval_id": getattr(record, "approval_id", str(record))}


async def _parse_approval_action_body(
    request: Request,
    max_bytes: int,
) -> tuple[str, str, JSONResponse | None]:
    raw_body = await request.body()
    if len(raw_body) > max_bytes:
        return (
            "",
            "",
            JSONResponse(
                status_code=413,
                content={
                    "error": {
                        "type": "airlock_request_too_large",
                        "code": "AIRLOCK_PAYLOAD_TOO_LARGE",
                        "message": f"Request body exceeds limit of {max_bytes} bytes.",
                    }
                },
            ),
        )
    if not raw_body.strip():
        return "admin", "", None
    try:
        body = json.loads(raw_body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return (
            "",
            "",
            JSONResponse(
                status_code=400,
                content={
                    "error": {
                        "type": "invalid_request_error",
                        "code": "INVALID_JSON",
                        "message": "Request body must be valid UTF-8 JSON.",
                    }
                },
            ),
        )
    if not isinstance(body, dict):
        return (
            "",
            "",
            JSONResponse(
                status_code=400,
                content={
                    "error": {
                        "type": "invalid_request_error",
                        "code": "INVALID_PAYLOAD",
                        "message": "Request JSON body must be an object.",
                    }
                },
            ),
        )
    reviewer_raw = body.get("reviewer")
    note_raw = body.get("note")
    reviewer = (
        str(reviewer_raw).replace("\r", "").replace("\n", "").strip()[:128]
        if reviewer_raw is not None
        else "admin"
    ) or "admin"
    note = (
        str(note_raw).replace("\r", "").replace("\n", "").strip()[:512]
        if note_raw is not None
        else ""
    )
    return reviewer, note, None


def create_proxy_app(
    *,
    sanitizer: SanitizerProtocol,
    vault_factory: Callable[[str], VaultProtocol],
    rehydrator_factory: Callable[[VaultProtocol], StreamingRehydratorProtocol],
    audit_chain: AuditChainProtocol | None = None,
    config: ProxyConfig | None = None,
    upstream_client: httpx.AsyncClient | None = None,
    policy_reloader: Callable[[], SanitizerProtocol] | None = None,
    webhook_dispatcher: WebhookDispatcherProtocol | None = None,
    tenant_registry: TenantRegistryProtocol | None = None,
    approval_queue: ApprovalQueueProtocol | None = None,
) -> FastAPI:
    """Create a FastAPI transparent LLM privacy proxy application."""
    cfg = config or ProxyConfig()
    metrics = ProxyMetrics()
    sessions: dict[str, VaultProtocol] = {}
    session_turn_windows: dict[str, deque[tuple[str, str]]] = {}
    sessions_lock = threading.Lock()
    sanitizer_lock = threading.Lock()
    active_sanitizer_ref: list[SanitizerProtocol] = [sanitizer]
    owned_client: list[httpx.AsyncClient] = []

    def get_active_sanitizer() -> SanitizerProtocol:
        with sanitizer_lock:
            return active_sanitizer_ref[0]

    def get_session_vault(session_id: str) -> VaultProtocol:
        with sessions_lock:
            vault = sessions.get(session_id)
            if vault is not None and _is_vault_expired(vault):
                _wipe_vault(vault)
                sessions.pop(session_id, None)
                session_turn_windows.pop(session_id, None)
                vault = None
            if vault is None:
                vault = vault_factory(session_id)
                sessions[session_id] = vault
            else:
                touch = getattr(vault, "touch", None)
                if callable(touch):
                    touch()
            return vault

    def get_session_turn_excerpts(session_id: str) -> list[tuple[str, str]]:
        with sessions_lock:
            window = session_turn_windows.get(session_id)
            return list(window) if window else []

    def record_session_turn_excerpt(
        session_id: str,
        protocol: str,
        sanitized_payload: Mapping[str, Any],
    ) -> None:
        if not cfg.multi_turn_defense or cfg.multi_turn_window_size <= 0:
            return
        sanitized_segs = extract_turn_segments(protocol, sanitized_payload)
        if not sanitized_segs:
            return
        role, text = sanitized_segs[-1]
        excerpt = _normalize_excerpt(text, cfg.multi_turn_excerpt_chars)
        if not excerpt:
            return
        with sessions_lock:
            window = session_turn_windows.get(session_id)
            if window is None:
                window = deque(maxlen=cfg.multi_turn_window_size)
                session_turn_windows[session_id] = window
            window.append((role, excerpt))

    def get_upstream_client() -> httpx.AsyncClient:
        if upstream_client is not None:
            return upstream_client
        if not owned_client:
            owned_client.append(httpx.AsyncClient(timeout=httpx.Timeout(cfg.timeout_seconds)))
        return owned_client[0]

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        yield
        while owned_client:
            client = owned_client.pop()
            await client.aclose()

    app = FastAPI(
        title="AI Airlock v2 Privacy Proxy",
        version=AIRLOCK_V2_VERSION,
        lifespan=lifespan,
    )
    app.state.config = cfg
    app.state.metrics = metrics
    app.state.sessions = sessions
    app.state.session_turn_windows = session_turn_windows
    app.state.sanitizer = sanitizer
    app.state.get_active_sanitizer = get_active_sanitizer
    app.state.webhook_dispatcher = webhook_dispatcher
    app.state.tenant_registry = tenant_registry
    app.state.approval_queue = approval_queue

    async def _handle_proxy_request(
        request: Request,
        *,
        protocol: str,
        endpoint: str,
        upstream_base: str,
        sanitize_fn: Callable[
            [Mapping[str, Any], SanitizerProtocol, VaultProtocol | None],
            PayloadSanitizeOutcome,
        ],
        rehydrate_json_fn: Callable[[Mapping[str, Any], VaultProtocol], tuple[dict[str, Any], int]],
        sse_rehydrator_cls: type[
            OpenAIChatSSERehydrator | OpenAIResponsesSSERehydrator | AnthropicSSERehydrator
        ],
    ) -> Response:
        started = time.monotonic()

        resolved_upstream_base, forbidden_resp = _resolve_upstream_base(
            request, upstream_base, cfg
        )
        if forbidden_resp is not None or resolved_upstream_base is None:
            if audit_chain is not None:
                audit_chain.record(
                    session_id=_resolve_session_id(request, cfg),
                    operation="proxy:upstream_forbidden",
                    decision=Decision.BLOCK,
                    risk_level=RiskLevel.HIGH,
                    counts_by_category={},
                    counts_by_type={},
                    duration_ms=max(0, int((time.monotonic() - started) * 1000)),
                    metadata={"endpoint": endpoint, "code": "AIRLOCK_UPSTREAM_FORBIDDEN"},
                )
            assert forbidden_resp is not None
            return forbidden_resp

        content_length_hdr = request.headers.get("content-length")
        if content_length_hdr is not None:
            try:
                if int(content_length_hdr) > cfg.max_request_bytes:
                    return JSONResponse(
                        status_code=413,
                        content={
                            "error": {
                                "type": "airlock_request_too_large",
                                "code": "AIRLOCK_PAYLOAD_TOO_LARGE",
                                "message": (
                                    f"Request body exceeds limit of {cfg.max_request_bytes} bytes."
                                ),
                            }
                        },
                    )
            except ValueError:
                pass

        raw_body = await request.body()
        if len(raw_body) > cfg.max_request_bytes:
            return JSONResponse(
                status_code=413,
                content={
                    "error": {
                        "type": "airlock_request_too_large",
                        "code": "AIRLOCK_PAYLOAD_TOO_LARGE",
                        "message": f"Request body exceeds limit of {cfg.max_request_bytes} bytes.",
                    }
                },
            )

        try:
            payload = json.loads(raw_body.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            return JSONResponse(
                status_code=400,
                content={
                    "error": {
                        "type": "invalid_request_error",
                        "code": "INVALID_JSON",
                        "message": "Request body must be valid UTF-8 JSON.",
                    }
                },
            )

        if not isinstance(payload, dict):
            return JSONResponse(
                status_code=400,
                content={
                    "error": {
                        "type": "invalid_request_error",
                        "code": "INVALID_PAYLOAD",
                        "message": "Request JSON body must be an object.",
                    }
                },
            )

        raw_session_id = _resolve_session_id(request, cfg)
        tenant_id: str | None = None
        if tenant_registry is not None:
            tenant_hdr = request.headers.get(cfg.tenant_header)
            raw_api_key = _extract_raw_api_key(request)
            tenant_id = str(tenant_registry.resolve_tenant(tenant_hdr, raw_api_key))
            session_id = f"{tenant_id}:{raw_session_id}"
            rl_result = tenant_registry.check_rate_limit(tenant_id)
            if not bool(getattr(rl_result, "allowed", True)):
                retry_after = max(
                    1,
                    int(math.ceil(float(getattr(rl_result, "retry_after_seconds", 1.0) or 1.0))),
                )
                remaining_tokens = int(getattr(rl_result, "remaining_tokens", 0) or 0)
                rl_reason = getattr(rl_result, "reason", None) or "Tenant rate limit exceeded."
                if audit_chain is not None:
                    audit_chain.record(
                        session_id=session_id,
                        operation="proxy:rate_limited",
                        decision=Decision.BLOCK,
                        risk_level=RiskLevel.LOW,
                        counts_by_category={},
                        counts_by_type={},
                        duration_ms=max(0, int((time.monotonic() - started) * 1000)),
                        metadata={
                            "endpoint": endpoint,
                            "tenant_id": tenant_id,
                            "code": "AIRLOCK_RATE_LIMITED",
                            "retry_after_seconds": retry_after,
                        },
                    )
                return JSONResponse(
                    status_code=429,
                    content={
                        "error": {
                            "type": "airlock_rate_limited",
                            "code": "AIRLOCK_RATE_LIMITED",
                            "message": rl_reason,
                            "tenant_id": tenant_id,
                            "retry_after_seconds": retry_after,
                        }
                    },
                    headers={
                        "Retry-After": str(retry_after),
                        "X-Airlock-Tenant": tenant_id,
                        "X-Airlock-Session": session_id,
                        "X-Airlock-RateLimit-Remaining": str(remaining_tokens),
                    },
                )
        else:
            session_id = raw_session_id

        vault = get_session_vault(session_id)
        is_stream = bool(payload.get("stream", False))
        confirmed = request.headers.get("x-airlock-confirm", "").strip().lower() == "true"
        approval_id_hdr = request.headers.get("x-airlock-approval-id", "").strip()
        consumed_approval_id: str | None = None
        effective_tenant_id = tenant_id if tenant_id is not None else "default"

        active_sanitizer = get_active_sanitizer()
        outcome = sanitize_fn(payload, active_sanitizer, vault)

        # Multi-turn split-injection defense across consecutive messages & sequential session turns.
        if cfg.multi_turn_defense and outcome.decision != Decision.BLOCK:
            prev_excerpts = get_session_turn_excerpts(session_id)
            multi_hit = _run_multi_turn_defense(
                protocol=protocol,
                payload=payload,
                prev_excerpts=prev_excerpts,
                sanitizer=active_sanitizer,
                max_combined_chars=cfg.multi_turn_combined_max_chars,
            )
            if multi_hit is not None:
                _apply_multi_turn_block(outcome, multi_hit)

        headers = _airlock_headers(
            session_id=session_id,
            outcome=outcome,
            tenant_id=tenant_id,
        )

        # Fail-closed on BLOCK: upstream is NEVER called.
        if outcome.decision == Decision.BLOCK and cfg.fail_closed_on_block:
            _record_telemetry(
                metrics=metrics,
                audit_chain=audit_chain,
                endpoint=endpoint,
                protocol=protocol,
                session_id=session_id,
                outcome=outcome,
                rehydrated_count=0,
                status_code=403,
                streaming=is_stream,
                started_monotonic=started,
                blocked=True,
                tenant_registry=tenant_registry,
                tenant_id=tenant_id,
            )
            if webhook_dispatcher is not None:
                alert = _build_alert_event(
                    event_type=(
                        "proxy_multi_turn_block"
                        if outcome.blocked_reason == "MULTI_TURN_INJECTION_BLOCKED"
                        else "proxy_block"
                    ),
                    decision=outcome.decision,
                    risk_level=outcome.risk_level,
                    tenant_id=effective_tenant_id,
                    session_id=session_id,
                    endpoint=endpoint,
                    protocol=protocol,
                    reason=outcome.blocked_reason or "Security policy violation detected.",
                    counts_by_category=outcome.counts_by_category,
                    counts_by_type=outcome.counts_by_type,
                    sanitized_count=outcome.sanitized_count,
                    injection_score=outcome.injection_score,
                    metadata={"status_code": 403, "streaming": is_stream},
                )
                await _dispatch_webhook_safely(webhook_dispatcher, alert)
            return JSONResponse(
                status_code=403,
                content={
                    "error": {
                        "type": "airlock_policy_blocked",
                        "code": "AIRLOCK_BLOCKED",
                        "message": "Request blocked by AI Airlock security policy.",
                        "reason": outcome.blocked_reason or "Security policy violation detected.",
                        "risk_level": outcome.risk_level.value,
                    }
                },
                headers=headers,
            )

        # Fail-closed on REQUIRE_CONFIRMATION unless approved via approval_queue or confirmed.
        if outcome.decision == Decision.REQUIRE_CONFIRMATION and cfg.fail_closed_on_confirmation:
            if approval_queue is not None:
                request_digest = _compute_request_digest(payload)
                if approval_id_hdr:
                    approved_ok, consume_reason = approval_queue.consume(
                        approval_id_hdr,
                        request_digest=request_digest,
                        tenant_id=effective_tenant_id,
                    )
                    if approved_ok:
                        confirmed = True
                        consumed_approval_id = approval_id_hdr
                    else:
                        _record_telemetry(
                            metrics=metrics,
                            audit_chain=audit_chain,
                            endpoint=endpoint,
                            protocol=protocol,
                            session_id=session_id,
                            outcome=outcome,
                            rehydrated_count=0,
                            status_code=409,
                            streaming=is_stream,
                            started_monotonic=started,
                            confirmation_held=True,
                            tenant_registry=tenant_registry,
                            tenant_id=tenant_id,
                            approval_id=approval_id_hdr,
                        )
                        if webhook_dispatcher is not None:
                            alert = _build_alert_event(
                                event_type="proxy_approval_invalid",
                                decision=outcome.decision,
                                risk_level=outcome.risk_level,
                                tenant_id=effective_tenant_id,
                                session_id=session_id,
                                endpoint=endpoint,
                                protocol=protocol,
                                reason=consume_reason or "Approval token invalid.",
                                counts_by_category=outcome.counts_by_category,
                                counts_by_type=outcome.counts_by_type,
                                sanitized_count=outcome.sanitized_count,
                                injection_score=outcome.injection_score,
                                metadata={
                                    "status_code": 409,
                                    "streaming": is_stream,
                                    "approval_id": approval_id_hdr,
                                },
                            )
                            await _dispatch_webhook_safely(webhook_dispatcher, alert)
                        return JSONResponse(
                            status_code=409,
                            content={
                                "error": {
                                    "type": "airlock_approval_invalid",
                                    "code": "AIRLOCK_APPROVAL_INVALID",
                                    "message": "Approval token cannot be consumed for this request.",
                                    "reason": consume_reason,
                                    "approval_id": approval_id_hdr,
                                    "risk_level": outcome.risk_level.value,
                                }
                            },
                            headers=headers,
                        )
                elif not confirmed:
                    record = approval_queue.create_request(
                        tenant_id=effective_tenant_id,
                        session_id=session_id,
                        endpoint=endpoint,
                        request_digest=request_digest,
                        risk_level=outcome.risk_level,
                        counts_by_category=dict(outcome.counts_by_category),
                        counts_by_type=dict(outcome.counts_by_type),
                        reason=outcome.blocked_reason
                        or "Elevated security risk requires user confirmation.",
                    )
                    created_approval_id = str(
                        getattr(record, "approval_id", None)
                        or (record.get("approval_id") if isinstance(record, Mapping) else "")
                    )
                    _record_telemetry(
                        metrics=metrics,
                        audit_chain=audit_chain,
                        endpoint=endpoint,
                        protocol=protocol,
                        session_id=session_id,
                        outcome=outcome,
                        rehydrated_count=0,
                        status_code=409,
                        streaming=is_stream,
                        started_monotonic=started,
                        confirmation_held=True,
                        tenant_registry=tenant_registry,
                        tenant_id=tenant_id,
                        approval_id=created_approval_id,
                    )
                    if webhook_dispatcher is not None:
                        alert = _build_alert_event(
                            event_type="proxy_confirmation_required",
                            decision=outcome.decision,
                            risk_level=outcome.risk_level,
                            tenant_id=effective_tenant_id,
                            session_id=session_id,
                            endpoint=endpoint,
                            protocol=protocol,
                            reason=outcome.blocked_reason
                            or "Elevated security risk requires human approval.",
                            counts_by_category=outcome.counts_by_category,
                            counts_by_type=outcome.counts_by_type,
                            sanitized_count=outcome.sanitized_count,
                            injection_score=outcome.injection_score,
                            metadata={
                                "status_code": 409,
                                "streaming": is_stream,
                                "approval_id": created_approval_id,
                            },
                        )
                        await _dispatch_webhook_safely(webhook_dispatcher, alert)
                    return JSONResponse(
                        status_code=409,
                        content={
                            "error": {
                                "type": "airlock_confirmation_required",
                                "code": "AIRLOCK_CONFIRMATION_REQUIRED",
                                "message": (
                                    "Request requires approval. Approve via /_airlock/approvals "
                                    "and resend with header 'X-Airlock-Approval-Id' "
                                    "(or 'X-Airlock-Confirm: true')."
                                ),
                                "reason": outcome.blocked_reason
                                or "Elevated security risk requires user confirmation.",
                                "risk_level": outcome.risk_level.value,
                                "approval_id": created_approval_id,
                            },
                            "approval_id": created_approval_id,
                        },
                        headers={**headers, "X-Airlock-Approval-Id": created_approval_id},
                    )
            elif not confirmed:
                _record_telemetry(
                    metrics=metrics,
                    audit_chain=audit_chain,
                    endpoint=endpoint,
                    protocol=protocol,
                    session_id=session_id,
                    outcome=outcome,
                    rehydrated_count=0,
                    status_code=409,
                    streaming=is_stream,
                    started_monotonic=started,
                    confirmation_held=True,
                    tenant_registry=tenant_registry,
                    tenant_id=tenant_id,
                )
                if webhook_dispatcher is not None:
                    alert = _build_alert_event(
                        event_type="proxy_confirmation_required",
                        decision=outcome.decision,
                        risk_level=outcome.risk_level,
                        tenant_id=effective_tenant_id,
                        session_id=session_id,
                        endpoint=endpoint,
                        protocol=protocol,
                        reason=outcome.blocked_reason
                        or "Elevated security risk requires user confirmation.",
                        counts_by_category=outcome.counts_by_category,
                        counts_by_type=outcome.counts_by_type,
                        sanitized_count=outcome.sanitized_count,
                        injection_score=outcome.injection_score,
                        metadata={"status_code": 409, "streaming": is_stream},
                    )
                    await _dispatch_webhook_safely(webhook_dispatcher, alert)
                return JSONResponse(
                    status_code=409,
                    content={
                        "error": {
                            "type": "airlock_confirmation_required",
                            "code": "AIRLOCK_CONFIRMATION_REQUIRED",
                            "message": (
                                "Request requires explicit confirmation. Resend with header "
                                "'X-Airlock-Confirm: true' to proceed."
                            ),
                            "reason": outcome.blocked_reason
                            or "Elevated security risk requires user confirmation.",
                            "risk_level": outcome.risk_level.value,
                        }
                    },
                    headers=headers,
                )

        # Record sanitized/normalized short turn excerpt in session sliding window.
        record_session_turn_excerpt(session_id, protocol, outcome.sanitized_payload)

        should_alert_post = (
            webhook_dispatcher is not None
            and (
                outcome.decision in {Decision.BLOCK, Decision.REQUIRE_CONFIRMATION}
                or outcome.risk_level in {RiskLevel.HIGH, RiskLevel.CRITICAL}
            )
        )

        upstream_url = _build_upstream_url(resolved_upstream_base, endpoint)
        upstream_headers = _extract_upstream_headers(request, cfg, streaming=is_stream)
        body_bytes = json.dumps(outcome.sanitized_payload, ensure_ascii=False).encode("utf-8")
        client = get_upstream_client()

        try:
            upstream_req = client.build_request(
                "POST",
                upstream_url,
                headers=upstream_headers,
                content=body_bytes,
            )
            upstream_resp = await client.send(upstream_req, stream=True)
        except httpx.TimeoutException:
            _record_telemetry(
                metrics=metrics,
                audit_chain=audit_chain,
                endpoint=endpoint,
                protocol=protocol,
                session_id=session_id,
                outcome=outcome,
                rehydrated_count=0,
                status_code=504,
                streaming=is_stream,
                started_monotonic=started,
                confirmed=confirmed,
                upstream_error=True,
                tenant_registry=tenant_registry,
                tenant_id=tenant_id,
                approval_id=consumed_approval_id,
            )
            return JSONResponse(
                status_code=504,
                content={
                    "error": {
                        "type": "airlock_upstream_timeout",
                        "code": "AIRLOCK_UPSTREAM_TIMEOUT",
                        "message": "Upstream LLM provider timed out.",
                    }
                },
                headers=headers,
            )
        except httpx.HTTPError:
            _record_telemetry(
                metrics=metrics,
                audit_chain=audit_chain,
                endpoint=endpoint,
                protocol=protocol,
                session_id=session_id,
                outcome=outcome,
                rehydrated_count=0,
                status_code=502,
                streaming=is_stream,
                started_monotonic=started,
                confirmed=confirmed,
                upstream_error=True,
                tenant_registry=tenant_registry,
                tenant_id=tenant_id,
                approval_id=consumed_approval_id,
            )
            return JSONResponse(
                status_code=502,
                content={
                    "error": {
                        "type": "airlock_upstream_error",
                        "code": "AIRLOCK_UPSTREAM_ERROR",
                        "message": "Failed to reach upstream LLM provider.",
                    }
                },
                headers=headers,
            )

        upstream_ct = upstream_resp.headers.get("content-type", "")
        wants_sse = (
            is_stream
            and upstream_resp.status_code < 400
            and "application/json" not in upstream_ct.lower()
        )

        if wants_sse:
            if should_alert_post:
                alert = _build_alert_event(
                    event_type="proxy_high_risk",
                    decision=outcome.decision,
                    risk_level=outcome.risk_level,
                    tenant_id=effective_tenant_id,
                    session_id=session_id,
                    endpoint=endpoint,
                    protocol=protocol,
                    reason=outcome.blocked_reason or f"Risk level {outcome.risk_level.value}",
                    counts_by_category=outcome.counts_by_category,
                    counts_by_type=outcome.counts_by_type,
                    sanitized_count=outcome.sanitized_count,
                    injection_score=outcome.injection_score,
                    metadata={
                        "status_code": upstream_resp.status_code,
                        "streaming": True,
                        "confirmed": confirmed,
                    },
                )
                await _dispatch_webhook_safely(webhook_dispatcher, alert)

            sse_rehydrator = sse_rehydrator_cls(vault, rehydrator_factory)
            sse_headers = _sanitize_response_headers(
                extra_headers={
                    **headers,
                    "Cache-Control": "no-cache",
                    "X-Accel-Buffering": "no",
                },
                upstream_headers=upstream_resp.headers,
            )

            async def _sse_stream() -> AsyncIterator[bytes]:
                stream_error = False
                try:
                    async for text_chunk in upstream_resp.aiter_text():
                        for out_frame in sse_rehydrator.feed(text_chunk):
                            yield out_frame.encode("utf-8")
                    for tail_frame in sse_rehydrator.finish():
                        yield tail_frame.encode("utf-8")
                except httpx.HTTPError:
                    stream_error = True
                    raise
                finally:
                    await upstream_resp.aclose()
                    _record_telemetry(
                        metrics=metrics,
                        audit_chain=audit_chain,
                        endpoint=endpoint,
                        protocol=protocol,
                        session_id=session_id,
                        outcome=outcome,
                        rehydrated_count=sse_rehydrator.rehydrated_count,
                        status_code=upstream_resp.status_code,
                        streaming=True,
                        started_monotonic=started,
                        confirmed=confirmed,
                        upstream_error=stream_error,
                        tenant_registry=tenant_registry,
                        tenant_id=tenant_id,
                        approval_id=consumed_approval_id,
                    )

            return StreamingResponse(
                _sse_stream(),
                status_code=upstream_resp.status_code,
                media_type="text/event-stream",
                headers=sse_headers,
            )

        # Non-streaming JSON (or upstream error response).
        try:
            resp_bytes = await upstream_resp.aread()
        finally:
            await upstream_resp.aclose()

        safe_resp_headers = _sanitize_response_headers(
            extra_headers=headers,
            upstream_headers=upstream_resp.headers,
        )

        status_code = upstream_resp.status_code
        if status_code >= 400:
            _record_telemetry(
                metrics=metrics,
                audit_chain=audit_chain,
                endpoint=endpoint,
                protocol=protocol,
                session_id=session_id,
                outcome=outcome,
                rehydrated_count=0,
                status_code=status_code,
                streaming=is_stream,
                started_monotonic=started,
                confirmed=confirmed,
                upstream_error=True,
                tenant_registry=tenant_registry,
                tenant_id=tenant_id,
                approval_id=consumed_approval_id,
            )
            media = upstream_ct.split(";")[0].strip() if upstream_ct else "application/json"
            return Response(
                content=resp_bytes,
                status_code=status_code,
                media_type=media,
                headers=safe_resp_headers,
            )

        try:
            resp_json = json.loads(resp_bytes.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            _record_telemetry(
                metrics=metrics,
                audit_chain=audit_chain,
                endpoint=endpoint,
                protocol=protocol,
                session_id=session_id,
                outcome=outcome,
                rehydrated_count=0,
                status_code=status_code,
                streaming=False,
                started_monotonic=started,
                confirmed=confirmed,
                tenant_registry=tenant_registry,
                tenant_id=tenant_id,
                approval_id=consumed_approval_id,
            )
            media = upstream_ct.split(";")[0].strip() if upstream_ct else "application/octet-stream"
            return Response(
                content=resp_bytes,
                status_code=status_code,
                media_type=media,
                headers=safe_resp_headers,
            )

        if isinstance(resp_json, dict):
            restored_json, rehydrated_count = rehydrate_json_fn(resp_json, vault)
        else:
            restored_json, rehydrated_count = resp_json, 0

        _record_telemetry(
            metrics=metrics,
            audit_chain=audit_chain,
            endpoint=endpoint,
            protocol=protocol,
            session_id=session_id,
            outcome=outcome,
            rehydrated_count=rehydrated_count,
            status_code=status_code,
            streaming=False,
            started_monotonic=started,
            confirmed=confirmed,
            tenant_registry=tenant_registry,
            tenant_id=tenant_id,
            approval_id=consumed_approval_id,
        )
        if should_alert_post:
            alert = _build_alert_event(
                event_type="proxy_high_risk",
                decision=outcome.decision,
                risk_level=outcome.risk_level,
                tenant_id=effective_tenant_id,
                session_id=session_id,
                endpoint=endpoint,
                protocol=protocol,
                reason=outcome.blocked_reason or f"Risk level {outcome.risk_level.value}",
                counts_by_category=outcome.counts_by_category,
                counts_by_type=outcome.counts_by_type,
                sanitized_count=outcome.sanitized_count,
                injection_score=outcome.injection_score,
                metadata={
                    "status_code": status_code,
                    "streaming": False,
                    "confirmed": confirmed,
                    "rehydrated_count": rehydrated_count,
                },
            )
            await _dispatch_webhook_safely(webhook_dispatcher, alert)
        return JSONResponse(
            status_code=status_code,
            content=restored_json,
            headers=safe_resp_headers,
        )

    @app.get("/v1/models")
    async def openai_list_models(request: Request) -> Response:
        resolved_upstream_base, forbidden_resp = _resolve_upstream_base(
            request, cfg.openai_upstream, cfg
        )
        if forbidden_resp is not None or resolved_upstream_base is None:
            if audit_chain is not None:
                audit_chain.record(
                    session_id=_resolve_session_id(request, cfg),
                    operation="proxy:upstream_forbidden",
                    decision=Decision.BLOCK,
                    risk_level=RiskLevel.HIGH,
                    counts_by_category={},
                    counts_by_type={},
                    duration_ms=0,
                    metadata={"endpoint": "/v1/models", "code": "AIRLOCK_UPSTREAM_FORBIDDEN"},
                )
            assert forbidden_resp is not None
            return forbidden_resp

        upstream_url = _build_upstream_url(resolved_upstream_base, "/v1/models")
        if request.url.query:
            upstream_url = f"{upstream_url}?{request.url.query}"
        upstream_headers = _extract_upstream_headers(request, cfg, include_content_type=False)
        client = get_upstream_client()

        try:
            upstream_resp = await client.get(upstream_url, headers=upstream_headers)
        except httpx.TimeoutException:
            return JSONResponse(
                status_code=504,
                content={
                    "error": {
                        "type": "airlock_upstream_timeout",
                        "code": "AIRLOCK_UPSTREAM_TIMEOUT",
                        "message": "Upstream LLM provider timed out.",
                    }
                },
            )
        except httpx.HTTPError:
            return JSONResponse(
                status_code=502,
                content={
                    "error": {
                        "type": "airlock_upstream_error",
                        "code": "AIRLOCK_UPSTREAM_ERROR",
                        "message": "Failed to reach upstream LLM provider.",
                    }
                },
            )

        upstream_ct = upstream_resp.headers.get("content-type", "")
        media = upstream_ct.split(";")[0].strip() if upstream_ct else "application/json"
        safe_models_headers = _sanitize_response_headers(upstream_headers=upstream_resp.headers)
        return Response(
            content=upstream_resp.content,
            status_code=upstream_resp.status_code,
            media_type=media,
            headers=safe_models_headers,
        )

    @app.post("/v1/chat/completions")
    async def openai_chat_completions(request: Request) -> Response:
        return await _handle_proxy_request(
            request,
            protocol="openai_chat",
            endpoint="/v1/chat/completions",
            upstream_base=cfg.openai_upstream,
            sanitize_fn=sanitize_openai_chat_request,
            rehydrate_json_fn=rehydrate_openai_chat_response,
            sse_rehydrator_cls=OpenAIChatSSERehydrator,
        )

    @app.post("/v1/responses")
    async def openai_responses(request: Request) -> Response:
        return await _handle_proxy_request(
            request,
            protocol="openai_responses",
            endpoint="/v1/responses",
            upstream_base=cfg.openai_upstream,
            sanitize_fn=sanitize_openai_responses_request,
            rehydrate_json_fn=rehydrate_openai_responses_response,
            sse_rehydrator_cls=OpenAIResponsesSSERehydrator,
        )

    @app.post("/v1/messages")
    async def anthropic_messages(request: Request) -> Response:
        return await _handle_proxy_request(
            request,
            protocol="anthropic_messages",
            endpoint="/v1/messages",
            upstream_base=cfg.anthropic_upstream,
            sanitize_fn=sanitize_anthropic_messages_request,
            rehydrate_json_fn=rehydrate_anthropic_messages_response,
            sse_rehydrator_cls=AnthropicSSERehydrator,
        )

    @app.get("/_airlock/health")
    async def airlock_health() -> JSONResponse:
        return JSONResponse(
            status_code=200,
            content={
                "status": "ok",
                "version": AIRLOCK_V2_VERSION,
                "policy": _describe_sanitizer_policy(get_active_sanitizer()),
                "admin_auth_enabled": bool(cfg.admin_token),
                "policy_reload_enabled": policy_reloader is not None,
                "multi_tenant_enabled": tenant_registry is not None,
                "approval_queue_enabled": approval_queue is not None,
                "webhooks_enabled": webhook_dispatcher is not None,
                "upstreams": {
                    "openai": cfg.openai_upstream,
                    "anthropic": cfg.anthropic_upstream,
                },
            },
        )

    @app.get("/_airlock/stats")
    async def airlock_stats(request: Request) -> JSONResponse:
        auth_err = _check_admin_auth(request, cfg)
        if auth_err is not None:
            return auth_err
        with sessions_lock:
            snapshot_vaults = list(sessions.values())
        active_count = sum(1 for vault in snapshot_vaults if not _is_vault_expired(vault))
        audit_status = _audit_status_payload(audit_chain)
        snap = metrics.snapshot(
            active_sessions=active_count,
            audit_chain_status=audit_status,
        )
        snap["policy"] = _describe_sanitizer_policy(get_active_sanitizer())
        snap["policy_reload_enabled"] = policy_reloader is not None
        snap["multi_tenant_enabled"] = tenant_registry is not None
        snap["approval_queue_enabled"] = approval_queue is not None
        if approval_queue is not None:
            try:
                snap["approval_stats"] = dict(approval_queue.stats())
            except Exception:
                snap["approval_stats"] = {}
        return JSONResponse(status_code=200, content=snap)

    @app.get("/_airlock/metrics")
    async def airlock_metrics(request: Request) -> Response:
        auth_err = _check_admin_auth(request, cfg)
        if auth_err is not None:
            return auth_err
        with sessions_lock:
            snapshot_vaults = list(sessions.values())
        active_count = sum(1 for vault in snapshot_vaults if not _is_vault_expired(vault))
        audit_status = _audit_status_payload(audit_chain)
        snap = metrics.snapshot(
            active_sessions=active_count,
            audit_chain_status=audit_status,
        )
        prom_body = _render_prometheus_metrics(snap)
        return Response(
            content=prom_body,
            status_code=200,
            media_type="text/plain; version=0.0.4; charset=utf-8",
        )

    @app.get("/_airlock/tenants")
    async def airlock_tenants(request: Request) -> JSONResponse:
        auth_err = _check_admin_auth(request, cfg)
        if auth_err is not None:
            return auth_err
        if tenant_registry is None:
            return JSONResponse(
                status_code=200,
                content={
                    "enabled": False,
                    "count": 0,
                    "tenants": [],
                },
            )
        tenants = [dict(item) for item in tenant_registry.tenant_stats()]
        return JSONResponse(
            status_code=200,
            content={
                "enabled": True,
                "count": len(tenants),
                "tenants": tenants,
            },
        )

    @app.get("/_airlock/approvals")
    async def airlock_list_approvals(
        request: Request,
        status: str | None = Query(default=None),
        limit: int = Query(default=50, ge=1, le=200),
    ) -> JSONResponse:
        auth_err = _check_admin_auth(request, cfg)
        if auth_err is not None:
            return auth_err
        if approval_queue is None:
            return JSONResponse(
                status_code=200,
                content={
                    "enabled": False,
                    "count": 0,
                    "approvals": [],
                    "stats": {
                        "pending": 0,
                        "approved": 0,
                        "denied": 0,
                        "consumed": 0,
                        "expired": 0,
                    },
                },
            )
        normalized_status = (
            status.strip().lower() if isinstance(status, str) and status.strip() else None
        )
        try:
            raw_records = approval_queue.list_records(status=normalized_status, limit=limit)
        except ValueError as exc:
            return JSONResponse(
                status_code=400,
                content={
                    "error": {
                        "type": "invalid_request_error",
                        "code": "INVALID_APPROVAL_STATUS",
                        "message": str(exc) or "Invalid approval status filter.",
                    }
                },
            )
        records = [_normalize_approval_record(rec) for rec in raw_records]
        q_stats = dict(approval_queue.stats())
        return JSONResponse(
            status_code=200,
            content={
                "enabled": True,
                "count": len(records),
                "approvals": records,
                "stats": q_stats,
            },
        )

    @app.post("/_airlock/approvals/{approval_id}/approve")
    async def airlock_approve_request(
        request: Request,
        approval_id: str,
    ) -> JSONResponse:
        auth_err = _check_admin_auth(request, cfg)
        if auth_err is not None:
            return auth_err
        if approval_queue is None:
            return JSONResponse(
                status_code=501,
                content={
                    "error": {
                        "type": "airlock_not_implemented",
                        "code": "AIRLOCK_APPROVAL_QUEUE_NOT_CONFIGURED",
                        "message": "Approval queue is not configured for this proxy instance.",
                    }
                },
            )
        reviewer, note, parse_err = await _parse_approval_action_body(request, cfg.max_request_bytes)
        if parse_err is not None:
            return parse_err
        started = time.monotonic()
        try:
            record = approval_queue.approve(approval_id, reviewer=reviewer, note=note)
        except KeyError:
            return JSONResponse(
                status_code=404,
                content={
                    "error": {
                        "type": "airlock_approval_not_found",
                        "code": "AIRLOCK_APPROVAL_NOT_FOUND",
                        "message": "Approval request not found.",
                    }
                },
            )
        except ValueError as exc:
            return JSONResponse(
                status_code=409,
                content={
                    "error": {
                        "type": "airlock_approval_invalid_state",
                        "code": "AIRLOCK_APPROVAL_INVALID_STATE",
                        "message": str(exc) or "Approval request cannot be approved in its current state.",
                    }
                },
            )
        if record is None:
            return JSONResponse(
                status_code=404,
                content={
                    "error": {
                        "type": "airlock_approval_not_found",
                        "code": "AIRLOCK_APPROVAL_NOT_FOUND",
                        "message": "Approval request not found.",
                    }
                },
            )
        record_dict = _normalize_approval_record(record)
        if audit_chain is not None:
            audit_chain.record(
                session_id=str(
                    record_dict.get("session_id")
                    or record_dict.get("session_prefix")
                    or "admin"
                ),
                operation="proxy:approval_approved",
                decision=Decision.ALLOW,
                risk_level=RiskLevel.LOW,
                counts_by_category={},
                counts_by_type={},
                duration_ms=max(0, int((time.monotonic() - started) * 1000)),
                metadata={
                    "approval_id": approval_id,
                    "reviewer": reviewer,
                },
            )
        return JSONResponse(
            status_code=200,
            content={
                "approved": True,
                "approval": record_dict,
            },
        )

    @app.post("/_airlock/approvals/{approval_id}/deny")
    async def airlock_deny_request(
        request: Request,
        approval_id: str,
    ) -> JSONResponse:
        auth_err = _check_admin_auth(request, cfg)
        if auth_err is not None:
            return auth_err
        if approval_queue is None:
            return JSONResponse(
                status_code=501,
                content={
                    "error": {
                        "type": "airlock_not_implemented",
                        "code": "AIRLOCK_APPROVAL_QUEUE_NOT_CONFIGURED",
                        "message": "Approval queue is not configured for this proxy instance.",
                    }
                },
            )
        reviewer, note, parse_err = await _parse_approval_action_body(request, cfg.max_request_bytes)
        if parse_err is not None:
            return parse_err
        started = time.monotonic()
        try:
            record = approval_queue.deny(approval_id, reviewer=reviewer, note=note)
        except KeyError:
            return JSONResponse(
                status_code=404,
                content={
                    "error": {
                        "type": "airlock_approval_not_found",
                        "code": "AIRLOCK_APPROVAL_NOT_FOUND",
                        "message": "Approval request not found.",
                    }
                },
            )
        except ValueError as exc:
            return JSONResponse(
                status_code=409,
                content={
                    "error": {
                        "type": "airlock_approval_invalid_state",
                        "code": "AIRLOCK_APPROVAL_INVALID_STATE",
                        "message": str(exc) or "Approval request cannot be denied in its current state.",
                    }
                },
            )
        if record is None:
            return JSONResponse(
                status_code=404,
                content={
                    "error": {
                        "type": "airlock_approval_not_found",
                        "code": "AIRLOCK_APPROVAL_NOT_FOUND",
                        "message": "Approval request not found.",
                    }
                },
            )
        record_dict = _normalize_approval_record(record)
        if audit_chain is not None:
            audit_chain.record(
                session_id=str(
                    record_dict.get("session_id")
                    or record_dict.get("session_prefix")
                    or "admin"
                ),
                operation="proxy:approval_denied",
                decision=Decision.BLOCK,
                risk_level=RiskLevel.LOW,
                counts_by_category={},
                counts_by_type={},
                duration_ms=max(0, int((time.monotonic() - started) * 1000)),
                metadata={
                    "approval_id": approval_id,
                    "reviewer": reviewer,
                },
            )
        return JSONResponse(
            status_code=200,
            content={
                "denied": True,
                "approval": record_dict,
            },
        )

    @app.get("/_airlock/events")
    async def airlock_events(
        request: Request,
        limit: int = Query(default=50, ge=1, le=100),
    ) -> JSONResponse:
        auth_err = _check_admin_auth(request, cfg)
        if auth_err is not None:
            return auth_err
        events = metrics.recent_events(limit=limit)
        return JSONResponse(
            status_code=200,
            content={
                "count": len(events),
                "events": events,
            },
        )

    @app.get("/_airlock/sessions")
    async def airlock_sessions(request: Request) -> JSONResponse:
        auth_err = _check_admin_auth(request, cfg)
        if auth_err is not None:
            return auth_err
        with sessions_lock:
            snapshot_items = list(sessions.items())
        items = [_summarize_session_vault(sid, vault) for sid, vault in snapshot_items]
        active_count = sum(1 for item in items if not item["expired"])
        return JSONResponse(
            status_code=200,
            content={
                "count": len(items),
                "active_count": active_count,
                "sessions": items,
            },
        )

    @app.delete("/_airlock/sessions/{session_id}")
    async def airlock_delete_session(request: Request, session_id: str) -> JSONResponse:
        auth_err = _check_admin_auth(request, cfg)
        if auth_err is not None:
            return auth_err
        started = time.monotonic()
        with sessions_lock:
            vault = sessions.pop(session_id, None)
            session_turn_windows.pop(session_id, None)
        if vault is None:
            return JSONResponse(
                status_code=404,
                content={
                    "error": {
                        "type": "airlock_session_not_found",
                        "code": "AIRLOCK_SESSION_NOT_FOUND",
                        "message": "Session not found.",
                    }
                },
            )

        summary = _summarize_session_vault(session_id, vault)
        _wipe_vault(vault)
        _evict_from_factory_owner(vault_factory, session_id)

        if audit_chain is not None:
            audit_chain.record(
                session_id=session_id,
                operation="proxy:session_wipe",
                decision=Decision.ALLOW,
                risk_level=RiskLevel.LOW,
                counts_by_category={},
                counts_by_type={},
                duration_ms=max(0, int((time.monotonic() - started) * 1000)),
                metadata={
                    "wiped": True,
                    "placeholder_count": summary["placeholder_count"],
                    "rehydratable_count": summary["rehydratable_count"],
                },
            )
        return JSONResponse(
            status_code=200,
            content={
                "deleted": True,
                "session_id": session_id,
            },
        )

    @app.post("/_airlock/test-sanitize")
    async def airlock_test_sanitize(request: Request) -> JSONResponse:
        auth_err = _check_admin_auth(request, cfg)
        if auth_err is not None:
            return auth_err

        content_length_hdr = request.headers.get("content-length")
        if content_length_hdr is not None:
            try:
                if int(content_length_hdr) > cfg.max_request_bytes:
                    return JSONResponse(
                        status_code=413,
                        content={
                            "error": {
                                "type": "airlock_request_too_large",
                                "code": "AIRLOCK_PAYLOAD_TOO_LARGE",
                                "message": (
                                    f"Request body exceeds limit of {cfg.max_request_bytes} bytes."
                                ),
                            }
                        },
                    )
            except ValueError:
                pass

        raw_body = await request.body()
        if len(raw_body) > cfg.max_request_bytes:
            return JSONResponse(
                status_code=413,
                content={
                    "error": {
                        "type": "airlock_request_too_large",
                        "code": "AIRLOCK_PAYLOAD_TOO_LARGE",
                        "message": f"Request body exceeds limit of {cfg.max_request_bytes} bytes.",
                    }
                },
            )

        try:
            payload = json.loads(raw_body.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            return JSONResponse(
                status_code=400,
                content={
                    "error": {
                        "type": "invalid_request_error",
                        "code": "INVALID_JSON",
                        "message": "Request body must be valid UTF-8 JSON.",
                    }
                },
            )

        if not isinstance(payload, dict) or not isinstance(payload.get("text"), str):
            return JSONResponse(
                status_code=400,
                content={
                    "error": {
                        "type": "invalid_request_error",
                        "code": "INVALID_PAYLOAD",
                        "message": "Request JSON body must be an object with a string 'text' field.",
                    }
                },
            )

        text = payload["text"]
        is_user_task = bool(payload.get("is_user_task", False))
        simulate_rehydrate = bool(payload.get("simulate_rehydrate", True))

        started = time.perf_counter()
        disposable_id = f"playground_{secrets.token_hex(8)}"
        disposable_vault = vault_factory(disposable_id)
        try:
            active_sanitizer = get_active_sanitizer()
            result = active_sanitizer.sanitize(
                text,
                source="playground",
                vault=disposable_vault,
                is_user_task=is_user_task,
            )
            rehydrated_preview: str | None = None
            if simulate_rehydrate and result.decision != Decision.BLOCK:
                rehydrated_preview = disposable_vault.rehydrate_text(result.sanitized_text)
        finally:
            _wipe_vault(disposable_vault)
            _evict_from_factory_owner(vault_factory, disposable_id)

        duration_ms = max(0, int((time.perf_counter() - started) * 1000))
        return JSONResponse(
            status_code=200,
            content={
                "decision": result.decision.value,
                "risk_level": result.risk_level.value,
                "injection_score": round(float(result.injection_score), 4),
                "blocked_reason": result.blocked_reason,
                "sanitized_text": result.sanitized_text,
                "rehydrated_preview": rehydrated_preview,
                "findings": [finding.to_public_dict() for finding in result.findings],
                "counts_by_category": dict(result.counts_by_category),
                "counts_by_type": dict(result.counts_by_type),
                "placeholder_count": int(result.placeholder_count),
                "duration_ms": duration_ms,
            },
        )

    @app.get("/_airlock/report")
    async def airlock_report(
        request: Request,
        format: str = Query(default="json"),
    ) -> Response:
        auth_err = _check_admin_auth(request, cfg)
        if auth_err is not None:
            return auth_err

        fmt = format.strip().lower()
        if fmt == "md":
            fmt = "markdown"
        if fmt not in {"json", "markdown"}:
            return JSONResponse(
                status_code=400,
                content={
                    "error": {
                        "type": "invalid_request_error",
                        "code": "INVALID_REPORT_FORMAT",
                        "message": "Query parameter 'format' must be 'json' or 'markdown'.",
                    }
                },
            )

        with sessions_lock:
            snapshot_vaults = list(sessions.values())
        active_count = sum(1 for vault in snapshot_vaults if not _is_vault_expired(vault))
        report, render_md = _build_compliance_report(
            audit_chain,
            metrics,
            active_sessions=active_count,
        )

        if fmt == "markdown":
            md_body = render_md(report)
            return Response(
                content=md_body,
                status_code=200,
                media_type="text/markdown; charset=utf-8",
                headers={
                    "Content-Disposition": 'attachment; filename="airlock-compliance-report.md"'
                },
            )

        return JSONResponse(
            status_code=200,
            content=report,
            headers={
                "Content-Disposition": 'attachment; filename="airlock-compliance-report.json"'
            },
        )

    @app.post("/_airlock/reload-policy")
    async def airlock_reload_policy(request: Request) -> JSONResponse:
        auth_err = _check_admin_auth(request, cfg)
        if auth_err is not None:
            return auth_err

        if policy_reloader is None:
            return JSONResponse(
                status_code=501,
                content={
                    "error": {
                        "type": "airlock_not_implemented",
                        "code": "AIRLOCK_RELOADER_NOT_CONFIGURED",
                        "message": "Policy hot-reload is not configured for this proxy instance.",
                    }
                },
            )

        started = time.perf_counter()
        try:
            new_sanitizer = policy_reloader()
        except Exception as exc:
            err_code = getattr(exc, "code", None)
            detail = str(err_code) if isinstance(err_code, str) and err_code else type(exc).__name__
            return JSONResponse(
                status_code=500,
                content={
                    "error": {
                        "type": "airlock_policy_reload_failed",
                        "code": "AIRLOCK_POLICY_RELOAD_FAILED",
                        "message": f"Policy hot-reload failed ({detail}); active policy unchanged.",
                    }
                },
            )

        if not isinstance(new_sanitizer, SanitizerProtocol):
            return JSONResponse(
                status_code=500,
                content={
                    "error": {
                        "type": "airlock_policy_reload_failed",
                        "code": "AIRLOCK_POLICY_RELOAD_FAILED",
                        "message": (
                            "Policy reloader did not return a valid SanitizerProtocol; "
                            "active policy unchanged."
                        ),
                    }
                },
            )

        with sanitizer_lock:
            previous_policy = _describe_sanitizer_policy(active_sanitizer_ref[0])
            active_sanitizer_ref[0] = new_sanitizer
            app.state.sanitizer = new_sanitizer

        new_policy = _describe_sanitizer_policy(new_sanitizer)
        duration_ms = max(0, int((time.perf_counter() - started) * 1000))
        if audit_chain is not None:
            audit_chain.record(
                session_id="admin",
                operation="proxy:policy_reload",
                decision=Decision.ALLOW,
                risk_level=RiskLevel.LOW,
                counts_by_category={},
                counts_by_type={},
                duration_ms=duration_ms,
                metadata={
                    "previous_policy": previous_policy,
                    "policy": new_policy,
                },
            )

        return JSONResponse(
            status_code=200,
            content={
                "reloaded": True,
                "policy": new_policy,
                "previous_policy": previous_policy,
            },
        )

    @app.get("/_airlock/ui")
    async def airlock_ui() -> HTMLResponse:
        return HTMLResponse(content=render_dashboard_html(), status_code=200)

    return app


__all__ = [
    "ApprovalQueueProtocol",
    "ProxyAlertEvent",
    "ProxyConfig",
    "ProxyMetrics",
    "TenantRegistryProtocol",
    "WebhookDispatcherProtocol",
    "create_proxy_app",
]
