"""Tamper-evident SHA-256 hash-chained audit logger and compliance reporter."""

from __future__ import annotations

import hashlib
import hmac
import json
import math
import os
import re
import threading
from collections import Counter
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from airlock.v2.contracts import V2_SCHEMA_VERSION, AuditEvent, Decision, RiskLevel

GENESIS_PREV_HASH = "0" * 64
REDACTED_METADATA_VALUE = "[REDACTED_METADATA]"

_EXPECTED_EVENT_KEYS = frozenset(
    {
        "schema_version",
        "seq",
        "timestamp",
        "session_id",
        "operation",
        "decision",
        "risk_level",
        "counts_by_category",
        "counts_by_type",
        "duration_ms",
        "metadata",
        "prev_hash",
        "entry_hash",
    }
)

_SENSITIVE_KEY_RE = re.compile(
    r"(?:^|_)(?:password|passwd|pwd|secret|api_key|apikey|access_key|secret_key|"
    r"private_key|auth_token|access_token|refresh_token|bearer|credential|token|"
    r"raw_value|original_value|ssn|credit_card|card_number|authorization)(?:$|_)",
    re.IGNORECASE,
)

_SAFE_KEY_SUFFIXES = (
    "_count",
    "_counts",
    "_total",
    "_detected",
    "_findings",
    "_action",
    "_actions",
    "_policy",
    "_mode",
    "_status",
    "_enabled",
    "_budget",
    "_limit",
    "_tokens",
    "_ms",
    "_type",
    "_types",
    "_category",
    "_categories",
)

_SECRET_VALUE_PATTERNS: tuple[re.Pattern[str], ...] = (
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
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
    re.compile(r"\bBearer\s+[A-Za-z0-9._~+/=-]{16,}", re.IGNORECASE),
    re.compile(r"[a-zA-Z][a-zA-Z0-9+.-]*://[^/\s:@]+:[^/\s@]+@"),
    re.compile(
        r"\b(?:password|passwd|api_key|secret_key|access_token)\s*[:=]\s*\S{4,}",
        re.IGNORECASE,
    ),
)

_HEX_ONLY_RE = re.compile(r"^[0-9a-fA-F]+$")
_OPAQUE_TOKEN_RE = re.compile(r"[A-Za-z0-9+/=_-]{32,}")
_MAX_METADATA_DEPTH = 8
_MAX_METADATA_STRING_LEN = 1024


def _shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def _has_high_entropy_token(text: str) -> bool:
    if "://" in text:
        return False
    for match in _OPAQUE_TOKEN_RE.finditer(text):
        token = match.group(0)
        if _HEX_ONLY_RE.match(token):
            continue
        classes = (
            any(ch.islower() for ch in token)
            + any(ch.isupper() for ch in token)
            + any(ch.isdigit() for ch in token)
            + any(ch in "+/=_" for ch in token)
        )
        if classes >= 3 and _shannon_entropy(token) >= 4.5:
            return True
    return False


def _is_sensitive_key(key: str) -> bool:
    lowered = key.lower()
    if any(lowered.endswith(suffix) for suffix in _SAFE_KEY_SUFFIXES):
        return False
    return _SENSITIVE_KEY_RE.search(lowered) is not None


def _looks_like_secret(value: str) -> bool:
    if any(pattern.search(value) is not None for pattern in _SECRET_VALUE_PATTERNS):
        return True
    return _has_high_entropy_token(value)


def _sanitize_metadata_value(
    value: Any,
    *,
    key_hint: str | None = None,
    depth: int = 0,
) -> Any:
    if depth > _MAX_METADATA_DEPTH:
        raise ValueError("Audit metadata exceeds maximum nesting depth")

    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError("Audit metadata floats must be finite")
        return value
    if isinstance(value, str):
        if (key_hint is not None and _is_sensitive_key(key_hint)) or _looks_like_secret(value):
            return REDACTED_METADATA_VALUE
        if len(value) > _MAX_METADATA_STRING_LEN:
            return value[:_MAX_METADATA_STRING_LEN] + "...[TRUNCATED]"
        return value
    if isinstance(value, (list, tuple)):
        return [
            _sanitize_metadata_value(item, key_hint=key_hint, depth=depth + 1)
            for item in value
        ]
    if isinstance(value, Mapping):
        sanitized: dict[str, Any] = {}
        for k, v in value.items():
            if not isinstance(k, str):
                raise ValueError("Audit metadata keys must be strings")
            sanitized[k] = _sanitize_metadata_value(v, key_hint=k, depth=depth + 1)
        return sanitized

    raise ValueError(
        f"Audit metadata must contain only JSON-safe primitives, got {type(value).__name__}"
    )


def _canonical_json(payload: Mapping[str, Any]) -> str:
    return json.dumps(
        payload,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    )


def _compute_entry_hash(
    *,
    schema_version: str,
    seq: int,
    timestamp: str,
    session_id: str,
    operation: str,
    decision: str,
    risk_level: str,
    counts_by_category: Mapping[str, int],
    counts_by_type: Mapping[str, int],
    duration_ms: int,
    metadata: Mapping[str, Any],
    prev_hash: str,
) -> str:
    payload = {
        "schema_version": schema_version,
        "seq": seq,
        "timestamp": timestamp,
        "session_id": session_id,
        "operation": operation,
        "decision": decision,
        "risk_level": risk_level,
        "counts_by_category": dict(counts_by_category),
        "counts_by_type": dict(counts_by_type),
        "duration_ms": duration_ms,
        "metadata": dict(metadata),
        "prev_hash": prev_hash,
    }
    return hashlib.sha256(_canonical_json(payload).encode("utf-8")).hexdigest()


def _is_strict_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _parse_event_dict(record: Mapping[str, Any]) -> AuditEvent:
    return AuditEvent(
        schema_version=str(record["schema_version"]),
        seq=int(record["seq"]),
        timestamp=str(record["timestamp"]),
        session_id=str(record["session_id"]),
        operation=str(record["operation"]),
        decision=str(record["decision"]),
        risk_level=str(record["risk_level"]),
        counts_by_category={
            str(k): int(v) for k, v in dict(record["counts_by_category"]).items()
        },
        counts_by_type={str(k): int(v) for k, v in dict(record["counts_by_type"]).items()},
        duration_ms=int(record["duration_ms"]),
        metadata=dict(record["metadata"]),
        prev_hash=str(record["prev_hash"]),
        entry_hash=str(record["entry_hash"]),
    )


def _verify_record_dicts(
    records: Sequence[tuple[int, Mapping[str, Any]]],
) -> tuple[bool, str | None]:
    expected_seq = 1
    expected_prev_hash = GENESIS_PREV_HASH

    for line_no, record in records:
        if not isinstance(record, Mapping):
            return False, f"Malformed audit entry at line {line_no}: expected JSON object"

        record_keys = set(record.keys())
        if record_keys != _EXPECTED_EVENT_KEYS:
            missing = sorted(_EXPECTED_EVENT_KEYS - record_keys)
            extra = sorted(record_keys - _EXPECTED_EVENT_KEYS)
            return (
                False,
                f"Malformed audit entry at line {line_no}: missing={missing}, extra={extra}",
            )

        seq = record["seq"]
        if not _is_strict_int(seq):
            return False, f"Invalid seq type at line {line_no}: expected int"
        if seq != expected_seq:
            return (
                False,
                f"Sequence mismatch at line {line_no}: expected seq={expected_seq}, got seq={seq}",
            )

        prev_hash = record["prev_hash"]
        if not isinstance(prev_hash, str) or not hmac.compare_digest(prev_hash, expected_prev_hash):
            return (
                False,
                f"Broken prev_hash link at line {line_no} (seq={seq}): "
                f"expected {expected_prev_hash}, got {prev_hash!r}",
            )

        stored_hash = record["entry_hash"]
        if not isinstance(stored_hash, str):
            return False, f"Invalid entry_hash type at line {line_no} (seq={seq})"

        try:
            expected_hash = _compute_entry_hash(
                schema_version=record["schema_version"],
                seq=seq,
                timestamp=record["timestamp"],
                session_id=record["session_id"],
                operation=record["operation"],
                decision=record["decision"],
                risk_level=record["risk_level"],
                counts_by_category=record["counts_by_category"],
                counts_by_type=record["counts_by_type"],
                duration_ms=record["duration_ms"],
                metadata=record["metadata"],
                prev_hash=prev_hash,
            )
        except (TypeError, ValueError) as exc:
            return False, f"Hash computation failed at line {line_no} (seq={seq}): {exc}"

        if not hmac.compare_digest(expected_hash, stored_hash):
            return (
                False,
                f"Hash mismatch at line {line_no} (seq={seq}): "
                f"expected {expected_hash}, got {stored_hash}",
            )

        expected_seq += 1
        expected_prev_hash = stored_hash

    return True, None


def verify_audit_file(path: Path | str) -> tuple[bool, str | None]:
    """Validate an entire JSONL audit chain file from ``seq=1`` to EOF."""

    target = Path(path)
    if not target.exists():
        return False, f"Audit file not found: {target}"

    try:
        content = target.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        return False, f"Failed to read audit file {target}: {exc}"

    if content == "":
        return True, None

    records: list[tuple[int, Mapping[str, Any]]] = []
    for line_no, raw_line in enumerate(content.splitlines(), start=1):
        if not raw_line.strip():
            return False, f"Malformed blank line at line {line_no}"
        try:
            parsed = json.loads(raw_line)
        except json.JSONDecodeError as exc:
            return False, f"Invalid JSON at line {line_no}: {exc.msg}"
        if not isinstance(parsed, dict):
            return False, f"Malformed audit entry at line {line_no}: expected JSON object"
        records.append((line_no, parsed))

    return _verify_record_dicts(records)


def _verify_events(events: Sequence[AuditEvent]) -> tuple[bool, str | None]:
    records = [(idx, event.to_dict()) for idx, event in enumerate(events, start=1)]
    return _verify_record_dicts(records)


class AuditChain:
    """Thread-safe, append-only, SHA-256 hash-chained audit logger.

    Conforms to :class:`airlock.v2.contracts.AuditChainProtocol`.
    Supports both in-memory-only mode (``path=None``) and durable JSONL persistence.
    """

    def __init__(self, path: Path | str | None = None) -> None:
        self._path: Path | None = Path(path) if path is not None else None
        self._lock = threading.RLock()
        self._events: list[AuditEvent] = []
        self._last_seq: int = 0
        self._last_hash: str = GENESIS_PREV_HASH

        if self._path is not None and self._path.exists():
            self._load_existing_tail()

    @property
    def path(self) -> Path | None:
        return self._path

    def _load_existing_tail(self) -> None:
        assert self._path is not None
        try:
            content = self._path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            return

        for raw_line in content.splitlines():
            if not raw_line.strip():
                continue
            try:
                parsed = json.loads(raw_line)
                if not isinstance(parsed, dict):
                    continue
                event = _parse_event_dict(parsed)
            except (json.JSONDecodeError, KeyError, TypeError, ValueError):
                continue
            self._events.append(event)
            self._last_seq = event.seq
            self._last_hash = event.entry_hash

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
    ) -> AuditEvent:
        """Append a new hash-linked, metadata-only :class:`AuditEvent`."""

        decision_str = decision.value if isinstance(decision, Decision) else str(decision)
        risk_str = risk_level.value if isinstance(risk_level, RiskLevel) else str(risk_level)
        norm_by_category = {str(k): int(v) for k, v in counts_by_category.items()}
        norm_by_type = {str(k): int(v) for k, v in counts_by_type.items()}
        norm_duration = max(0, int(duration_ms))
        sanitized_metadata: dict[str, Any] = (
            _sanitize_metadata_value(dict(metadata)) if metadata is not None else {}
        )

        with self._lock:
            seq = self._last_seq + 1
            prev_hash = self._last_hash
            timestamp = datetime.now(UTC).isoformat(timespec="milliseconds")
            entry_hash = _compute_entry_hash(
                schema_version=V2_SCHEMA_VERSION,
                seq=seq,
                timestamp=timestamp,
                session_id=str(session_id),
                operation=str(operation),
                decision=decision_str,
                risk_level=risk_str,
                counts_by_category=norm_by_category,
                counts_by_type=norm_by_type,
                duration_ms=norm_duration,
                metadata=sanitized_metadata,
                prev_hash=prev_hash,
            )
            event = AuditEvent(
                schema_version=V2_SCHEMA_VERSION,
                seq=seq,
                timestamp=timestamp,
                session_id=str(session_id),
                operation=str(operation),
                decision=decision_str,
                risk_level=risk_str,
                counts_by_category=norm_by_category,
                counts_by_type=norm_by_type,
                duration_ms=norm_duration,
                metadata=sanitized_metadata,
                prev_hash=prev_hash,
                entry_hash=entry_hash,
            )

            if self._path is not None:
                self._path.parent.mkdir(parents=True, exist_ok=True)
                line = _canonical_json(event.to_dict()) + "\n"
                with self._path.open("a", encoding="utf-8", newline="\n") as handle:
                    handle.write(line)
                    handle.flush()
                    os.fsync(handle.fileno())

            self._events.append(event)
            self._last_seq = seq
            self._last_hash = entry_hash
            return event

    def recent_events(self, limit: int = 50) -> Sequence[AuditEvent]:
        """Return up to the *limit* most recent audit events in chronological order."""

        if limit <= 0:
            return ()
        with self._lock:
            return tuple(self._events[-limit:])

    def verify(self) -> tuple[bool, str | None]:
        """Verify integrity of the entire hash chain from ``seq=1`` to latest."""

        with self._lock:
            if self._path is not None:
                if not self._path.exists():
                    if self._last_seq == 0:
                        return True, None
                    return False, f"Audit file missing: {self._path}"
                return verify_audit_file(self._path)
            return _verify_events(self._events)


def _percentile(sorted_values: Sequence[int], pct: float) -> float:
    if not sorted_values:
        return 0.0
    if len(sorted_values) == 1:
        return float(sorted_values[0])
    rank = (pct / 100.0) * (len(sorted_values) - 1)
    lower = math.floor(rank)
    upper = math.ceil(rank)
    if lower == upper:
        return float(sorted_values[lower])
    fraction = rank - lower
    return round(
        sorted_values[lower] + (sorted_values[upper] - sorted_values[lower]) * fraction,
        2,
    )


def _load_events_lenient(path: Path) -> list[AuditEvent]:
    if not path.exists():
        return []
    events: list[AuditEvent] = []
    try:
        content = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return events
    for raw_line in content.splitlines():
        if not raw_line.strip():
            continue
        try:
            parsed = json.loads(raw_line)
            if isinstance(parsed, dict):
                events.append(_parse_event_dict(parsed))
        except (json.JSONDecodeError, KeyError, TypeError, ValueError):
            continue
    return events


def generate_compliance_report(events: Sequence[AuditEvent] | Path | str) -> dict[str, Any]:
    """Generate a structured enterprise compliance summary from events or an audit file."""

    if isinstance(events, (Path, str)):
        target = Path(events)
        chain_ok, integrity_error = verify_audit_file(target)
        event_list = _load_events_lenient(target)
    else:
        event_list = list(events)
        chain_ok, integrity_error = _verify_events(event_list)

    decision_breakdown: dict[str, int] = {d.value: 0 for d in Decision}
    risk_level_breakdown: dict[str, int] = {r.value: 0 for r in RiskLevel}
    detections_by_category: dict[str, int] = {}
    detections_by_type: dict[str, int] = {}
    operations_by_name: dict[str, int] = {}
    durations: list[int] = []
    sessions: set[str] = set()
    timestamps: list[str] = []

    for event in event_list:
        decision_breakdown[event.decision] = decision_breakdown.get(event.decision, 0) + 1
        risk_level_breakdown[event.risk_level] = risk_level_breakdown.get(event.risk_level, 0) + 1
        operations_by_name[event.operation] = operations_by_name.get(event.operation, 0) + 1
        durations.append(max(0, int(event.duration_ms)))
        if event.session_id:
            sessions.add(event.session_id)
        if event.timestamp:
            timestamps.append(event.timestamp)

        for cat, count in event.counts_by_category.items():
            detections_by_category[cat] = detections_by_category.get(cat, 0) + int(count)
        for etype, count in event.counts_by_type.items():
            detections_by_type[etype] = detections_by_type.get(etype, 0) + int(count)

    durations.sort()
    p50 = _percentile(durations, 50.0)
    p95 = _percentile(durations, 95.0)
    avg_latency = round(sum(durations) / len(durations), 2) if durations else 0.0

    return {
        "schema_version": V2_SCHEMA_VERSION,
        "total_operations": len(event_list),
        "chain_integrity": "VERIFIED" if chain_ok else "TAMPERED",
        "chain_valid": chain_ok,
        "integrity_error": integrity_error,
        "decision_breakdown": decision_breakdown,
        "risk_level_breakdown": risk_level_breakdown,
        "detections_by_category": dict(sorted(detections_by_category.items())),
        "detections_by_type": dict(sorted(detections_by_type.items())),
        "total_detections": sum(detections_by_type.values()),
        "operations_by_name": dict(sorted(operations_by_name.items())),
        "latency_ms": {
            "p50": p50,
            "p95": p95,
            "max": durations[-1] if durations else 0,
            "avg": avg_latency,
        },
        "active_session_count": len(sessions),
        "time_range": {
            "start": min(timestamps) if timestamps else None,
            "end": max(timestamps) if timestamps else None,
        },
    }


def render_compliance_markdown(report: Mapping[str, Any]) -> str:
    """Render a compliance report dictionary into an enterprise Markdown summary."""

    integrity = str(report.get("chain_integrity", "UNKNOWN"))
    integrity_error = report.get("integrity_error")
    latency = report.get("latency_ms", {})
    time_range = report.get("time_range", {})
    start_ts = time_range.get("start") or "N/A"
    end_ts = time_range.get("end") or "N/A"

    lines: list[str] = [
        "# AI Airlock v2 Compliance Report",
        "",
        f"- **Chain Integrity**: `{integrity}`",
    ]
    if integrity_error:
        lines.append(f"- **Integrity Alert**: {integrity_error}")
    lines.extend(
        [
            f"- **Total Operations**: {report.get('total_operations', 0)}",
            f"- **Active Sessions**: {report.get('active_session_count', 0)}",
            f"- **Total Detections**: {report.get('total_detections', 0)}",
            f"- **Time Range**: `{start_ts}` → `{end_ts}`",
            f"- **Latency (ms)**: p50={latency.get('p50', 0.0)}, "
            f"p95={latency.get('p95', 0.0)}, max={latency.get('max', 0)}",
            "",
            "## Decision Breakdown",
            "",
            "| Decision | Count |",
            "| :--- | ---: |",
        ]
    )
    for decision, count in report.get("decision_breakdown", {}).items():
        lines.append(f"| `{decision}` | {count} |")

    lines.extend(
        [
            "",
            "## Risk Level Breakdown",
            "",
            "| Risk Level | Count |",
            "| :--- | ---: |",
        ]
    )
    for level, count in report.get("risk_level_breakdown", {}).items():
        lines.append(f"| `{level}` | {count} |")

    lines.extend(["", "## Detections by Category", ""])
    by_category = report.get("detections_by_category", {})
    if by_category:
        lines.extend(["| Category | Count |", "| :--- | ---: |"])
        for cat, count in by_category.items():
            lines.append(f"| `{cat}` | {count} |")
    else:
        lines.append("_No sensitive detections recorded._")

    lines.extend(["", "## Detections by Entity Type", ""])
    by_type = report.get("detections_by_type", {})
    if by_type:
        lines.extend(["| Entity Type | Count |", "| :--- | ---: |"])
        for etype, count in by_type.items():
            lines.append(f"| `{etype}` | {count} |")
    else:
        lines.append("_No entity types detected._")

    lines.append("")
    return "\n".join(lines)


__all__ = [
    "AuditChain",
    "GENESIS_PREV_HASH",
    "REDACTED_METADATA_VALUE",
    "generate_compliance_report",
    "render_compliance_markdown",
    "verify_audit_file",
]
