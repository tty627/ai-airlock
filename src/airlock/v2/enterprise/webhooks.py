"""SIEM & ChatOps alert webhook dispatcher for AI Airlock v2 Enterprise Control Plane.

All outbound webhook payloads are strictly metadata-only: raw secrets, raw PII,
and raw prompt text are NEVER included and are defensively scrubbed before delivery.
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import math
import re
import secrets
import threading
import time
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import Enum
from typing import Any

import httpx

from airlock.v2.contracts import V2_SCHEMA_VERSION, Decision, RiskLevel

REDACTED_PLACEHOLDER = "[REDACTED]"

_RISK_ORDER: dict[RiskLevel, int] = {
    RiskLevel.LOW: 0,
    RiskLevel.MEDIUM: 1,
    RiskLevel.HIGH: 2,
    RiskLevel.CRITICAL: 3,
}

# Defense-in-depth scrubbing patterns ensuring raw secrets/PII never leak in metadata fields.
_SCRUB_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(
        r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?"
        r"(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)"
    ),
    re.compile(r"\bsk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_-]{16,}\b"),
    re.compile(r"\b(?:rk|pk)_(?:live|test)_[A-Za-z0-9]{16,}\b"),
    re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
    re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    re.compile(r"\bLTAI[A-Za-z0-9]{12,}\b"),
    re.compile(r"\bAKID[A-Za-z0-9]{16,}\b"),
    re.compile(r"\bAIza[0-9A-Za-z_-]{30,}\b"),
    re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b"),
    re.compile(r"\bhf_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}\b"),
    re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
    re.compile(r"\bBearer\s+[A-Za-z0-9._~+/=-]{16,}", re.IGNORECASE),
    re.compile(r"[a-zA-Z][a-zA-Z0-9+.-]*://[^/\s:@]+:[^/\s@]+@"),
    re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
    re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
)

_CARD_CANDIDATE_RE = re.compile(r"\b\d(?:[ -]?\d){12,18}\b")


def _passes_luhn(digits: str) -> bool:
    total = 0
    reverse_digits = digits[::-1]
    for idx, ch in enumerate(reverse_digits):
        val = ord(ch) - 48
        if idx % 2 == 1:
            val *= 2
            if val > 9:
                val -= 9
        total += val
    return total % 10 == 0


def _scrub_card_match(match: re.Match[str]) -> str:
    raw = match.group(0)
    digits = "".join(ch for ch in raw if ch.isdigit())
    if 13 <= len(digits) <= 19 and _passes_luhn(digits):
        return REDACTED_PLACEHOLDER
    return raw


def _scrub_text(value: str | None, *, max_len: int = 256) -> str | None:
    if value is None:
        return None
    cleaned = value.replace("\r", " ").replace("\n", " ").strip()
    for pattern in _SCRUB_PATTERNS:
        cleaned = pattern.sub(REDACTED_PLACEHOLDER, cleaned)
    cleaned = _CARD_CANDIDATE_RE.sub(_scrub_card_match, cleaned)
    if len(cleaned) > max_len:
        cleaned = cleaned[:max_len] + "...[TRUNCATED]"
    return cleaned


def _scrub_required(value: str, *, max_len: int = 128, default: str = "") -> str:
    scrubbed = _scrub_text(value, max_len=max_len)
    return scrubbed if scrubbed else default


def _risk_rank(level: RiskLevel) -> int:
    return _RISK_ORDER.get(level, 0)


def _parse_epoch_seconds(timestamp: str) -> float:
    raw = timestamp.strip()
    if raw.endswith("Z"):
        raw = raw[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(raw)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=UTC)
        return round(dt.timestamp(), 3)
    except ValueError:
        return round(time.time(), 3)


def _format_counts_map(counts: Mapping[str, int]) -> str:
    if not counts:
        return "none"
    return ", ".join(f"{k}={v}" for k, v in sorted(counts.items()))


class WebhookFormat(str, Enum):
    """Supported enterprise SIEM and ChatOps webhook payload formats."""

    GENERIC_JSON = "generic_json"
    SPLUNK_HEC = "splunk_hec"
    SLACK = "slack"
    FEISHU = "feishu"
    DINGTALK = "dingtalk"


@dataclass(frozen=True, slots=True, repr=False)
class WebhookTarget:
    """Configuration for a single outbound alert webhook destination."""

    name: str
    url: str
    fmt: WebhookFormat = WebhookFormat.GENERIC_JSON
    signing_secret: str | None = None
    auth_token: str | None = None
    min_risk: RiskLevel = RiskLevel.HIGH
    notify_decisions: tuple[Decision, ...] = (
        Decision.BLOCK,
        Decision.REQUIRE_CONFIRMATION,
    )
    timeout_seconds: float = 5.0
    max_retries: int = 2

    def __post_init__(self) -> None:
        clean_name = self.name.strip()
        if not clean_name:
            raise ValueError("WebhookTarget.name must be non-empty")
        object.__setattr__(self, "name", clean_name)

        clean_url = self.url.strip()
        if not clean_url or not clean_url.startswith(("http://", "https://")):
            raise ValueError("WebhookTarget.url must be an http:// or https:// URL")
        object.__setattr__(self, "url", clean_url)

        fmt = self.fmt if isinstance(self.fmt, WebhookFormat) else WebhookFormat(self.fmt)
        object.__setattr__(self, "fmt", fmt)

        min_risk = (
            self.min_risk if isinstance(self.min_risk, RiskLevel) else RiskLevel(self.min_risk)
        )
        object.__setattr__(self, "min_risk", min_risk)

        decisions = tuple(
            d if isinstance(d, Decision) else Decision(d) for d in self.notify_decisions
        )
        object.__setattr__(self, "notify_decisions", decisions)

        if self.timeout_seconds <= 0:
            raise ValueError("WebhookTarget.timeout_seconds must be positive")
        if self.max_retries < 0:
            raise ValueError("WebhookTarget.max_retries must be non-negative")

    def __repr__(self) -> str:
        return (
            f"WebhookTarget(name={self.name!r}, url={self.url!r}, fmt={self.fmt.value!r}, "
            f"signing_secret={'***' if self.signing_secret else None}, "
            f"auth_token={'***' if self.auth_token else None}, "
            f"min_risk={self.min_risk.value!r})"
        )


@dataclass(frozen=True, slots=True)
class AlertEvent:
    """Strictly metadata-only security alert event dispatched to SIEM/ChatOps."""

    event_id: str = field(default_factory=lambda: f"evt_{secrets.token_hex(12)}")
    timestamp: str = field(
        default_factory=lambda: datetime.now(UTC).isoformat(timespec="milliseconds")
    )
    tenant_id: str = "default"
    session_prefix: str = ""
    operation: str = "proxy"
    endpoint: str = ""
    decision: Decision = Decision.BLOCK
    risk_level: RiskLevel = RiskLevel.HIGH
    blocked_reason: str | None = None
    counts_by_category: Mapping[str, int] = field(default_factory=dict)
    counts_by_type: Mapping[str, int] = field(default_factory=dict)
    injection_score: float = 0.0
    approval_id: str | None = None

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "event_id",
            _scrub_required(self.event_id, max_len=64, default=f"evt_{secrets.token_hex(12)}"),
        )
        object.__setattr__(
            self,
            "timestamp",
            _scrub_required(
                self.timestamp,
                max_len=64,
                default=datetime.now(UTC).isoformat(timespec="milliseconds"),
            ),
        )
        object.__setattr__(
            self,
            "tenant_id",
            _scrub_required(self.tenant_id, max_len=64, default="default"),
        )
        scrubbed_prefix = _scrub_required(self.session_prefix or "", max_len=24)
        object.__setattr__(self, "session_prefix", scrubbed_prefix[:24])
        object.__setattr__(
            self,
            "operation",
            _scrub_required(self.operation, max_len=128, default="proxy"),
        )
        object.__setattr__(self, "endpoint", _scrub_required(self.endpoint, max_len=128))

        decision = (
            self.decision if isinstance(self.decision, Decision) else Decision(self.decision)
        )
        risk = (
            self.risk_level
            if isinstance(self.risk_level, RiskLevel)
            else RiskLevel(self.risk_level)
        )
        object.__setattr__(self, "decision", decision)
        object.__setattr__(self, "risk_level", risk)

        object.__setattr__(
            self,
            "blocked_reason",
            _scrub_text(self.blocked_reason, max_len=256),
        )
        object.__setattr__(
            self,
            "approval_id",
            _scrub_text(self.approval_id, max_len=64),
        )

        norm_cat = {
            _scrub_required(str(k), max_len=64, default="unknown"): max(0, int(v))
            for k, v in self.counts_by_category.items()
        }
        norm_type = {
            _scrub_required(str(k), max_len=64, default="unknown"): max(0, int(v))
            for k, v in self.counts_by_type.items()
        }
        object.__setattr__(self, "counts_by_category", norm_cat)
        object.__setattr__(self, "counts_by_type", norm_type)

        score = float(self.injection_score)
        if not math.isfinite(score):
            raise ValueError("AlertEvent.injection_score must be finite")
        object.__setattr__(self, "injection_score", round(score, 4))

    def to_dict(self) -> dict[str, Any]:
        """Serialize strictly metadata-only fields as a JSON-safe dictionary."""
        return {
            "event_id": self.event_id,
            "timestamp": self.timestamp,
            "tenant_id": self.tenant_id,
            "session_prefix": self.session_prefix,
            "operation": self.operation,
            "endpoint": self.endpoint,
            "decision": self.decision.value,
            "risk_level": self.risk_level.value,
            "blocked_reason": self.blocked_reason,
            "counts_by_category": dict(self.counts_by_category),
            "counts_by_type": dict(self.counts_by_type),
            "injection_score": self.injection_score,
            "approval_id": self.approval_id,
        }


@dataclass(frozen=True, slots=True)
class DeliveryResult:
    """Outcome of dispatching an alert event to a single webhook target."""

    target_name: str
    delivered: bool
    suppressed: bool = False
    status_code: int | None = None
    attempts: int = 0
    error: str | None = None
    latency_ms: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "target_name": self.target_name,
            "delivered": self.delivered,
            "suppressed": self.suppressed,
            "status_code": self.status_code,
            "attempts": self.attempts,
            "error": self.error,
            "latency_ms": self.latency_ms,
        }


def sign_payload(secret: str, timestamp: str | int, body_bytes: bytes) -> str:
    """Compute timestamp-bound HMAC-SHA256 webhook signature ``sha256=<hex>``."""
    if not secret:
        raise ValueError("signing secret must be non-empty")
    ts_str = str(timestamp).strip()
    signed_material = f"{ts_str}.".encode() + body_bytes
    digest = hmac.new(secret.encode("utf-8"), signed_material, hashlib.sha256).hexdigest()
    return f"sha256={digest}"


def verify_signature(
    secret: str,
    timestamp: str | int,
    body_bytes: bytes,
    signature: str,
    *,
    max_age_seconds: int | None = None,
    now: float | None = None,
) -> bool:
    """Verify ``X-Airlock-Signature`` in constant time with optional replay window."""
    if not secret or not signature:
        return False
    ts_str = str(timestamp).strip()
    if not ts_str:
        return False

    if max_age_seconds is not None:
        try:
            ts_val = float(ts_str)
        except ValueError:
            return False
        current = time.time() if now is None else float(now)
        if abs(current - ts_val) > max_age_seconds:
            return False

    expected = sign_payload(secret, ts_str, body_bytes)
    return hmac.compare_digest(expected.encode("utf-8"), signature.strip().encode("utf-8"))


def format_webhook_payload(target: WebhookTarget, alert: AlertEvent) -> dict[str, Any]:
    """Render a strictly metadata-only payload formatted for ``target.fmt``."""
    cat_summary = _format_counts_map(alert.counts_by_category)
    type_summary = _format_counts_map(alert.counts_by_type)
    total_detections = sum(alert.counts_by_type.values()) or sum(alert.counts_by_category.values())
    endpoint_label = alert.endpoint or alert.operation or "n/a"
    session_label = alert.session_prefix or "n/a"

    if target.fmt == WebhookFormat.GENERIC_JSON:
        return {
            "schema_version": V2_SCHEMA_VERSION,
            "source": "ai-airlock-v2",
            "event_type": "security_alert",
            "target": target.name,
            "total_detections": total_detections,
            **alert.to_dict(),
        }

    if target.fmt == WebhookFormat.SPLUNK_HEC:
        return {
            "time": _parse_epoch_seconds(alert.timestamp),
            "source": "ai-airlock-v2",
            "sourcetype": "ai_airlock:security",
            "event": {
                "schema_version": V2_SCHEMA_VERSION,
                "total_detections": total_detections,
                **alert.to_dict(),
            },
        }

    if target.fmt == WebhookFormat.SLACK:
        detail_lines = [
            f"*Operation:* `{alert.operation}`",
            f"*Categories:* `{cat_summary}`",
            f"*Entity Types:* `{type_summary}`",
            f"*Injection Score:* `{alert.injection_score:.4f}`",
        ]
        if alert.blocked_reason:
            detail_lines.append(f"*Reason:* `{alert.blocked_reason}`")
        if alert.approval_id:
            detail_lines.append(f"*Approval ID:* `{alert.approval_id}`")

        return {
            "text": (
                f"[AI Airlock] {alert.decision.value} ({alert.risk_level.value}) "
                f"tenant={alert.tenant_id} endpoint={endpoint_label}"
            ),
            "blocks": [
                {
                    "type": "header",
                    "text": {
                        "type": "plain_text",
                        "text": (
                            f"AI Airlock Alert: {alert.decision.value} "
                            f"({alert.risk_level.value})"
                        ),
                        "emoji": False,
                    },
                },
                {
                    "type": "section",
                    "fields": [
                        {"type": "mrkdwn", "text": f"*Decision:*\n`{alert.decision.value}`"},
                        {"type": "mrkdwn", "text": f"*Risk Level:*\n`{alert.risk_level.value}`"},
                        {"type": "mrkdwn", "text": f"*Tenant:*\n`{alert.tenant_id}`"},
                        {"type": "mrkdwn", "text": f"*Endpoint:*\n`{endpoint_label}`"},
                    ],
                },
                {
                    "type": "section",
                    "text": {
                        "type": "mrkdwn",
                        "text": "\n".join(detail_lines),
                    },
                },
                {
                    "type": "context",
                    "elements": [
                        {
                            "type": "mrkdwn",
                            "text": (
                                f"Event `{alert.event_id}` | Session `{session_label}` | "
                                f"Detections: {total_detections} | {alert.timestamp}"
                            ),
                        }
                    ],
                },
            ],
        }

    if target.fmt == WebhookFormat.FEISHU:
        if alert.risk_level == RiskLevel.CRITICAL or alert.decision == Decision.BLOCK:
            header_color = "red"
        elif (
            alert.risk_level == RiskLevel.HIGH
            or alert.decision == Decision.REQUIRE_CONFIRMATION
        ):
            header_color = "orange"
        elif alert.risk_level == RiskLevel.MEDIUM:
            header_color = "yellow"
        else:
            header_color = "blue"

        md_lines = [
            f"**分类统计 (Categories):** `{cat_summary}`",
            f"**实体类型 (Entity Types):** `{type_summary}`",
            f"**注入风险分 (Injection Score):** `{alert.injection_score:.4f}`",
        ]
        if alert.blocked_reason:
            md_lines.append(f"**拦截/挂起原因 (Reason):** `{alert.blocked_reason}`")
        if alert.approval_id:
            md_lines.append(f"**审批单号 (Approval ID):** `{alert.approval_id}`")
        md_lines.append(
            f"**事件追踪:** `{alert.event_id}` | 会话前缀 `{session_label}` | `{alert.timestamp}`"
        )

        return {
            "msg_type": "interactive",
            "card": {
                "config": {"wide_screen_mode": True},
                "header": {
                    "template": header_color,
                    "title": {
                        "tag": "plain_text",
                        "content": (
                            f"AI Airlock 安全告警 | {alert.decision.value} "
                            f"({alert.risk_level.value})"
                        ),
                    },
                },
                "elements": [
                    {
                        "tag": "div",
                        "fields": [
                            {
                                "is_short": True,
                                "text": {
                                    "tag": "lark_md",
                                    "content": f"**决策 (Decision)**\n{alert.decision.value}",
                                },
                            },
                            {
                                "is_short": True,
                                "text": {
                                    "tag": "lark_md",
                                    "content": f"**风险等级 (Risk)**\n{alert.risk_level.value}",
                                },
                            },
                            {
                                "is_short": True,
                                "text": {
                                    "tag": "lark_md",
                                    "content": f"**租户 (Tenant)**\n{alert.tenant_id}",
                                },
                            },
                            {
                                "is_short": True,
                                "text": {
                                    "tag": "lark_md",
                                    "content": f"**接口 (Endpoint)**\n{endpoint_label}",
                                },
                            },
                        ],
                    },
                    {
                        "tag": "markdown",
                        "content": "\n".join(md_lines),
                    },
                ],
            },
        }

    if target.fmt == WebhookFormat.DINGTALK:
        lines = [
            f"### AI Airlock 安全告警 ({alert.risk_level.value})",
            "",
            f"- **Decision**: `{alert.decision.value}`",
            f"- **Tenant**: `{alert.tenant_id}`",
            f"- **Endpoint**: `{endpoint_label}`",
            f"- **Session**: `{session_label}`",
            f"- **Categories**: `{cat_summary}`",
            f"- **Entity Types**: `{type_summary}`",
            f"- **Injection Score**: `{alert.injection_score:.4f}`",
        ]
        if alert.blocked_reason:
            lines.append(f"- **Reason**: `{alert.blocked_reason}`")
        if alert.approval_id:
            lines.append(f"- **Approval ID**: `{alert.approval_id}`")
        lines.extend(
            [
                f"- **Event ID**: `{alert.event_id}`",
                f"- **Time**: `{alert.timestamp}`",
            ]
        )
        return {
            "msgtype": "markdown",
            "markdown": {
                "title": f"[AI Airlock] {alert.decision.value} ({alert.risk_level.value})",
                "text": "\n".join(lines),
            },
        }

    raise ValueError(f"Unsupported webhook format: {target.fmt!r}")


def _build_auth_header(target: WebhookTarget) -> str | None:
    if not target.auth_token:
        return None
    token = target.auth_token.strip()
    if not token:
        return None
    lowered = token.lower()
    if lowered.startswith(("splunk ", "bearer ", "basic ")):
        return token
    if target.fmt == WebhookFormat.SPLUNK_HEC:
        return f"Splunk {token}"
    return f"Bearer {token}"


class WebhookDispatcher:
    """Async SIEM & ChatOps alert webhook dispatcher with retries and HMAC signing.

    Guarantees that delivery errors never raise unhandled exceptions into the
    proxy request path.
    """

    def __init__(
        self,
        targets: Sequence[WebhookTarget] = (),
        *,
        http_client: httpx.AsyncClient | None = None,
        base_backoff_seconds: float = 0.05,
        max_backoff_seconds: float = 2.0,
        clock: Callable[[], float] | None = None,
        sleep_fn: Callable[[float], Awaitable[None]] | None = None,
    ) -> None:
        self._targets: tuple[WebhookTarget, ...] = tuple(targets)
        self._http_client: httpx.AsyncClient | None = http_client
        self._base_backoff = max(0.0, float(base_backoff_seconds))
        self._max_backoff = max(self._base_backoff, float(max_backoff_seconds))
        self._clock: Callable[[], float] = clock if clock is not None else time.time
        self._sleep_fn: Callable[[float], Awaitable[None]] = (
            sleep_fn if sleep_fn is not None else asyncio.sleep
        )
        self._lock = threading.Lock()
        self._delivered: int = 0
        self._failed: int = 0
        self._suppressed: int = 0
        self._per_target: dict[str, dict[str, int]] = {
            t.name: {"delivered": 0, "failed": 0, "suppressed": 0} for t in self._targets
        }

    @property
    def targets(self) -> tuple[WebhookTarget, ...]:
        return self._targets

    @staticmethod
    def sign_payload(secret: str, timestamp: str | int, body_bytes: bytes) -> str:
        """Compute ``sha256=<hmac_hex>`` signature for webhook body bytes."""
        return sign_payload(secret, timestamp, body_bytes)

    @staticmethod
    def verify_signature(
        secret: str,
        timestamp: str | int,
        body_bytes: bytes,
        signature: str,
        *,
        max_age_seconds: int | None = None,
        now: float | None = None,
    ) -> bool:
        """Verify ``X-Airlock-Signature`` in constant time."""
        return verify_signature(
            secret,
            timestamp,
            body_bytes,
            signature,
            max_age_seconds=max_age_seconds,
            now=now,
        )

    def should_notify(self, target: WebhookTarget, alert: AlertEvent) -> bool:
        """Return True if ``alert`` matches target decision filter OR severity floor."""
        if alert.decision in target.notify_decisions:
            return True
        return _risk_rank(alert.risk_level) >= _risk_rank(target.min_risk)

    def _record_outcome(self, result: DeliveryResult) -> None:
        with self._lock:
            bucket = self._per_target.setdefault(
                result.target_name,
                {"delivered": 0, "failed": 0, "suppressed": 0},
            )
            if result.suppressed:
                self._suppressed += 1
                bucket["suppressed"] += 1
            elif result.delivered:
                self._delivered += 1
                bucket["delivered"] += 1
            else:
                self._failed += 1
                bucket["failed"] += 1

    async def _deliver_one(
        self,
        client: httpx.AsyncClient,
        target: WebhookTarget,
        alert: AlertEvent,
    ) -> DeliveryResult:
        if not self.should_notify(target, alert):
            res = DeliveryResult(target_name=target.name, delivered=False, suppressed=True)
            self._record_outcome(res)
            return res

        started = time.monotonic()
        try:
            payload = format_webhook_payload(target, alert)
            body_bytes = json.dumps(
                payload,
                ensure_ascii=False,
                separators=(",", ":"),
                allow_nan=False,
            ).encode("utf-8")
        except Exception as exc:
            res = DeliveryResult(
                target_name=target.name,
                delivered=False,
                attempts=0,
                error=f"payload_format_error: {type(exc).__name__}",
                latency_ms=max(0, int((time.monotonic() - started) * 1000)),
            )
            self._record_outcome(res)
            return res

        max_attempts = 1 + target.max_retries
        last_status: int | None = None
        last_error: str | None = None
        attempts_done = 0

        for attempt in range(1, max_attempts + 1):
            attempts_done = attempt
            headers: dict[str, str] = {
                "Content-Type": "application/json",
                "User-Agent": "AI-Airlock-v2-Webhook/2.0",
                "X-Airlock-Event-Id": alert.event_id,
            }
            auth_val = _build_auth_header(target)
            if auth_val is not None:
                headers["Authorization"] = auth_val
            if target.signing_secret:
                ts_str = str(int(self._clock()))
                headers["X-Airlock-Timestamp"] = ts_str
                headers["X-Airlock-Signature"] = sign_payload(
                    target.signing_secret,
                    ts_str,
                    body_bytes,
                )

            retryable = False
            try:
                response = await client.post(
                    target.url,
                    content=body_bytes,
                    headers=headers,
                    timeout=target.timeout_seconds,
                )
                last_status = response.status_code
                if 200 <= response.status_code < 300:
                    res = DeliveryResult(
                        target_name=target.name,
                        delivered=True,
                        status_code=response.status_code,
                        attempts=attempt,
                        latency_ms=max(0, int((time.monotonic() - started) * 1000)),
                    )
                    self._record_outcome(res)
                    return res

                last_error = f"http_{response.status_code}"
                retryable = response.status_code >= 500 or response.status_code == 429
            except httpx.HTTPError as exc:
                last_status = None
                last_error = f"{type(exc).__name__}: {exc}"
                retryable = True
            except Exception as exc:
                last_status = None
                last_error = f"unexpected_error: {type(exc).__name__}"
                retryable = False

            if retryable and attempt < max_attempts:
                delay = min(self._max_backoff, self._base_backoff * (2 ** (attempt - 1)))
                if delay > 0:
                    await self._sleep_fn(delay)
            else:
                break

        res = DeliveryResult(
            target_name=target.name,
            delivered=False,
            status_code=last_status,
            attempts=attempts_done,
            error=last_error,
            latency_ms=max(0, int((time.monotonic() - started) * 1000)),
        )
        self._record_outcome(res)
        return res

    async def dispatch(self, alert: AlertEvent) -> list[DeliveryResult]:
        """Dispatch ``alert`` to all matching targets without raising exceptions."""
        if not self._targets:
            return []

        if self._http_client is not None:
            results = await asyncio.gather(
                *(self._deliver_one(self._http_client, t, alert) for t in self._targets)
            )
            return list(results)

        async with httpx.AsyncClient() as owned_client:
            results = await asyncio.gather(
                *(self._deliver_one(owned_client, t, alert) for t in self._targets)
            )
            return list(results)

    def stats(self) -> dict[str, Any]:
        """Return thread-safe delivery statistics across all targets."""
        with self._lock:
            return {
                "targets": len(self._targets),
                "delivered": self._delivered,
                "failed": self._failed,
                "suppressed": self._suppressed,
                "per_target": {name: dict(counts) for name, counts in self._per_target.items()},
            }


__all__ = [
    "AlertEvent",
    "DeliveryResult",
    "REDACTED_PLACEHOLDER",
    "WebhookDispatcher",
    "WebhookFormat",
    "WebhookTarget",
    "format_webhook_payload",
    "sign_payload",
    "verify_signature",
]
