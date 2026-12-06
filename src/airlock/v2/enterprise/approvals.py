"""Human-in-the-loop approval queue for enterprise 409 REQUIRE_CONFIRMATION flows.

Every approval record is strictly metadata-only and cryptographically bound to the
SHA-256 digest of the canonical outbound request payload plus tenant identity, and
is strictly one-time use (CONSUMED immediately upon verification).
"""

from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import threading
import time
from collections import OrderedDict
from collections.abc import Callable, Mapping
from dataclasses import dataclass, replace
from enum import Enum
from typing import Any

from airlock.v2.contracts import RiskLevel
from airlock.v2.enterprise.webhooks import _scrub_required, _scrub_text


def compute_request_digest(payload: Mapping[str, Any] | bytes | str) -> str:
    """Return canonical SHA-256 hex digest of an outbound request payload."""
    if isinstance(payload, bytes):
        raw_bytes = payload
    elif isinstance(payload, str):
        raw_bytes = payload.encode("utf-8")
    elif isinstance(payload, Mapping):
        canonical = json.dumps(
            payload,
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False,
        )
        raw_bytes = canonical.encode("utf-8")
    else:
        raise TypeError(
            f"payload must be a Mapping, bytes, or str; got {type(payload).__name__}"
        )
    return hashlib.sha256(raw_bytes).hexdigest()


class ApprovalStatus(str, Enum):
    """Lifecycle states of a human-in-the-loop approval request."""

    PENDING = "PENDING"
    APPROVED = "APPROVED"
    DENIED = "DENIED"
    EXPIRED = "EXPIRED"
    CONSUMED = "CONSUMED"


_TERMINAL_STATUSES: frozenset[ApprovalStatus] = frozenset(
    {
        ApprovalStatus.DENIED,
        ApprovalStatus.EXPIRED,
        ApprovalStatus.CONSUMED,
    }
)


@dataclass(frozen=True, slots=True)
class ApprovalRecord:
    """Strictly metadata-only approval request record."""

    approval_id: str
    tenant_id: str
    session_prefix: str
    endpoint: str
    request_digest: str
    risk_level: RiskLevel
    counts_by_category: Mapping[str, int]
    counts_by_type: Mapping[str, int]
    reason: str
    status: ApprovalStatus
    created_at: float
    expires_at: float
    decided_at: float | None = None
    reviewer: str | None = None
    note: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Serialize strictly metadata-only approval fields to a JSON-safe dict."""
        return {
            "approval_id": self.approval_id,
            "tenant_id": self.tenant_id,
            "session_prefix": self.session_prefix,
            "endpoint": self.endpoint,
            "request_digest": self.request_digest,
            "risk_level": self.risk_level.value,
            "counts_by_category": dict(self.counts_by_category),
            "counts_by_type": dict(self.counts_by_type),
            "reason": self.reason,
            "status": self.status.value,
            "created_at": self.created_at,
            "expires_at": self.expires_at,
            "decided_at": self.decided_at,
            "reviewer": self.reviewer,
            "note": self.note,
        }


class ApprovalQueue:
    """Thread-safe, digest-bound, one-time-use human-in-the-loop approval queue."""

    def __init__(
        self,
        *,
        default_ttl_seconds: int = 300,
        max_records: int = 500,
        clock: Callable[[], float] | None = None,
    ) -> None:
        if default_ttl_seconds <= 0:
            raise ValueError("default_ttl_seconds must be positive")
        if max_records < 1:
            raise ValueError("max_records must be >= 1")

        self._lock = threading.RLock()
        self._default_ttl_seconds: float = float(default_ttl_seconds)
        self._max_records: int = int(max_records)
        self._clock: Callable[[], float] = clock if clock is not None else time.time
        self._records: OrderedDict[str, ApprovalRecord] = OrderedDict()

    def _refresh_one(self, record: ApprovalRecord, now: float) -> ApprovalRecord:
        if (
            record.status in (ApprovalStatus.PENDING, ApprovalStatus.APPROVED)
            and now >= record.expires_at
        ):
            expired = replace(record, status=ApprovalStatus.EXPIRED)
            self._records[record.approval_id] = expired
            return expired
        return record

    def _refresh_all(self, now: float) -> None:
        for approval_id in list(self._records.keys()):
            rec = self._records[approval_id]
            self._refresh_one(rec, now)

    def _evict_if_needed(self, now: float) -> None:
        if len(self._records) < self._max_records:
            return
        self._refresh_all(now)
        # Prefer evicting oldest terminal/expired records first.
        for approval_id in list(self._records.keys()):
            if len(self._records) < self._max_records:
                return
            if self._records[approval_id].status in _TERMINAL_STATUSES:
                self._records.pop(approval_id, None)
        while len(self._records) >= self._max_records:
            self._records.popitem(last=False)

    def create_request(
        self,
        *,
        tenant_id: str,
        session_id: str,
        endpoint: str,
        request_digest: str,
        risk_level: RiskLevel,
        counts_by_category: Mapping[str, int],
        counts_by_type: Mapping[str, int],
        reason: str,
        ttl_seconds: int | None = None,
    ) -> ApprovalRecord:
        """Create a new ``PENDING`` approval request with a unique ``apr_<hex>`` ID."""
        clean_digest = request_digest.strip().lower()
        if not clean_digest:
            raise ValueError("request_digest must be non-empty")
        effective_ttl = (
            float(ttl_seconds) if ttl_seconds is not None else self._default_ttl_seconds
        )
        if effective_ttl <= 0:
            raise ValueError("ttl_seconds must be positive")

        risk = risk_level if isinstance(risk_level, RiskLevel) else RiskLevel(risk_level)
        clean_tenant = _scrub_required(tenant_id, max_len=64, default="default")
        scrubbed_session = _scrub_required(session_id, max_len=128)
        clean_session_prefix = scrubbed_session[:16]
        clean_endpoint = _scrub_required(endpoint, max_len=128)
        clean_reason = _scrub_text(reason, max_len=256) or ""
        norm_cat = {
            _scrub_required(str(k), max_len=64, default="unknown"): max(0, int(v))
            for k, v in counts_by_category.items()
        }
        norm_type = {
            _scrub_required(str(k), max_len=64, default="unknown"): max(0, int(v))
            for k, v in counts_by_type.items()
        }

        with self._lock:
            now = float(self._clock())
            self._evict_if_needed(now)

            approval_id = f"apr_{secrets.token_hex(12)}"
            while approval_id in self._records:
                approval_id = f"apr_{secrets.token_hex(12)}"

            record = ApprovalRecord(
                approval_id=approval_id,
                tenant_id=clean_tenant,
                session_prefix=clean_session_prefix,
                endpoint=clean_endpoint,
                request_digest=clean_digest,
                risk_level=risk,
                counts_by_category=norm_cat,
                counts_by_type=norm_type,
                reason=clean_reason,
                status=ApprovalStatus.PENDING,
                created_at=now,
                expires_at=now + effective_ttl,
                decided_at=None,
                reviewer=None,
                note="",
            )
            self._records[approval_id] = record
            return record

    def approve(
        self,
        approval_id: str,
        *,
        reviewer: str = "admin",
        note: str = "",
    ) -> ApprovalRecord:
        """Transition a ``PENDING``, non-expired approval request to ``APPROVED``."""
        clean_reviewer = _scrub_required(reviewer, max_len=64, default="admin")
        clean_note = _scrub_text(note, max_len=256) or ""

        with self._lock:
            record = self._records.get(approval_id)
            if record is None:
                raise KeyError(f"Unknown approval_id: {approval_id}")

            now = float(self._clock())
            record = self._refresh_one(record, now)

            if record.status != ApprovalStatus.PENDING:
                raise ValueError(
                    f"Cannot approve request {approval_id} in status {record.status.value}"
                )

            updated = replace(
                record,
                status=ApprovalStatus.APPROVED,
                decided_at=now,
                reviewer=clean_reviewer,
                note=clean_note,
            )
            self._records[approval_id] = updated
            return updated

    def deny(
        self,
        approval_id: str,
        *,
        reviewer: str = "admin",
        note: str = "",
    ) -> ApprovalRecord:
        """Transition a ``PENDING`` or unconsumed ``APPROVED`` request to ``DENIED``."""
        clean_reviewer = _scrub_required(reviewer, max_len=64, default="admin")
        clean_note = _scrub_text(note, max_len=256) or ""

        with self._lock:
            record = self._records.get(approval_id)
            if record is None:
                raise KeyError(f"Unknown approval_id: {approval_id}")

            now = float(self._clock())
            record = self._refresh_one(record, now)

            if record.status not in (ApprovalStatus.PENDING, ApprovalStatus.APPROVED):
                raise ValueError(
                    f"Cannot deny request {approval_id} in status {record.status.value}"
                )

            updated = replace(
                record,
                status=ApprovalStatus.DENIED,
                decided_at=now,
                reviewer=clean_reviewer,
                note=clean_note,
            )
            self._records[approval_id] = updated
            return updated

    def consume(
        self,
        approval_id: str,
        *,
        request_digest: str,
        tenant_id: str | None = None,
    ) -> tuple[bool, str]:
        """Atomically verify and consume a one-time, digest- and tenant-bound approval."""
        clean_digest = request_digest.strip().lower()

        with self._lock:
            record = self._records.get(approval_id)
            if record is None:
                return False, "NOT_FOUND"

            now = float(self._clock())
            record = self._refresh_one(record, now)

            if record.status == ApprovalStatus.CONSUMED:
                return False, "ALREADY_CONSUMED"
            if record.status == ApprovalStatus.DENIED:
                return False, "DENIED"
            if record.status == ApprovalStatus.EXPIRED:
                return False, "EXPIRED"
            if record.status == ApprovalStatus.PENDING:
                return False, "NOT_APPROVED"

            if tenant_id is not None and not hmac.compare_digest(
                record.tenant_id.encode("utf-8"),
                tenant_id.strip().encode("utf-8"),
            ):
                return False, "TENANT_MISMATCH"

            if not clean_digest or not hmac.compare_digest(
                record.request_digest.encode("utf-8"),
                clean_digest.encode("utf-8"),
            ):
                return False, "DIGEST_MISMATCH"

            consumed = replace(record, status=ApprovalStatus.CONSUMED)
            self._records[approval_id] = consumed
            return True, "CONSUMED"

    def get(self, approval_id: str) -> ApprovalRecord | None:
        """Fetch an approval record by ID with up-to-date expiry status."""
        with self._lock:
            record = self._records.get(approval_id)
            if record is None:
                return None
            return self._refresh_one(record, float(self._clock()))

    def list_records(
        self,
        *,
        status: ApprovalStatus | str | None = None,
        tenant_id: str | None = None,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        """List metadata-only approval records (newest first), optionally filtered."""
        filter_status: ApprovalStatus | None = None
        if status is not None:
            filter_status = (
                status
                if isinstance(status, ApprovalStatus)
                else ApprovalStatus(str(status).strip().upper())
            )
        clamped_limit = max(0, int(limit))
        if clamped_limit == 0:
            return []

        with self._lock:
            self._refresh_all(float(self._clock()))
            results: list[dict[str, Any]] = []
            for rec in reversed(self._records.values()):
                if filter_status is not None and rec.status != filter_status:
                    continue
                if tenant_id is not None and rec.tenant_id != tenant_id:
                    continue
                results.append(rec.to_dict())
                if len(results) >= clamped_limit:
                    break
            return results

    def stats(self) -> dict[str, int]:
        """Return counts of approval records grouped by lifecycle status."""
        with self._lock:
            self._refresh_all(float(self._clock()))
            counts: dict[str, int] = {
                "total": len(self._records),
                "pending": 0,
                "approved": 0,
                "denied": 0,
                "expired": 0,
                "consumed": 0,
            }
            for rec in self._records.values():
                key = rec.status.value.lower()
                counts[key] = counts.get(key, 0) + 1
            return counts


__all__ = [
    "ApprovalQueue",
    "ApprovalRecord",
    "ApprovalStatus",
    "compute_request_digest",
]
