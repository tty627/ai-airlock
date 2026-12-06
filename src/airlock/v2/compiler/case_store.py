"""Multi-round server-controlled CaseStore for AI Airlock v2.

Maintains immutable sanitized workspace snapshots and strictly enforces
server-side round limits, cumulative token budgets, unseen-evidence tracking,
and task sanitization using injected v2 contract protocols.
"""

from __future__ import annotations

import threading
import time
import uuid
from collections import Counter
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Final

from airlock.v2.compiler.chunker import chunk_documents, rank_chunks_with_diagnostics
from airlock.v2.compiler.ingestion import ingest_workspace
from airlock.v2.compiler.log_cluster import LogClusterSummary
from airlock.v2.contracts import (
    V2_SCHEMA_VERSION,
    AuditChainProtocol,
    CaseOverview,
    CaseSnapshot,
    Decision,
    LoadedDocument,
    PolicyConfig,
    RiskLevel,
    SanitizerProtocol,
    SkippedEntry,
    VaultProtocol,
)

_RISK_ORDER: Final[dict[RiskLevel, int]] = {
    RiskLevel.LOW: 0,
    RiskLevel.MEDIUM: 1,
    RiskLevel.HIGH: 2,
    RiskLevel.CRITICAL: 3,
}

_DECISION_ORDER: Final[dict[Decision, int]] = {
    Decision.ALLOW: 0,
    Decision.ALLOW_WITH_TRANSFORM: 1,
    Decision.REQUIRE_CONFIRMATION: 2,
    Decision.BLOCK: 3,
}

_CLUSTER_SEV_ORDER: Final[dict[str, int]] = {
    "FATAL": 5,
    "ERROR": 4,
    "WARN": 3,
    "INFO": 2,
    "DEBUG": 1,
}


class CaseNotFoundError(Exception):
    """Raised when an operation references an unknown or expired ``case_id``."""

    def __init__(self, case_id: str) -> None:
        self.code = "CASE_NOT_FOUND"
        self.case_id = case_id
        super().__init__(f"CASE_NOT_FOUND: unknown case_id {case_id!r}")


class BudgetExceededError(Exception):
    """Raised when server-side round cap or cumulative token budget is exhausted."""

    def __init__(
        self,
        code: str,
        *,
        case_id: str,
        rounds_remaining: int,
        budget_remaining_tokens: int,
        message: str | None = None,
    ) -> None:
        self.code = code
        self.case_id = case_id
        self.rounds_remaining = rounds_remaining
        self.budget_remaining_tokens = budget_remaining_tokens
        detail = message or f"{code}: case={case_id}"
        super().__init__(detail)


def _max_risk(a: RiskLevel, b: RiskLevel) -> RiskLevel:
    return a if _RISK_ORDER[a] >= _RISK_ORDER[b] else b


def _max_decision(a: Decision, b: Decision) -> Decision:
    return a if _DECISION_ORDER[a] >= _DECISION_ORDER[b] else b


@dataclass(slots=True)
class _CaseRecord:
    snapshot: CaseSnapshot
    policy: PolicyConfig
    vault: VaultProtocol | None
    root_label: str
    skipped: tuple[SkippedEntry, ...]
    base_decision: Decision
    base_risk_level: RiskLevel
    counts_by_type: dict[str, int]
    counts_by_category: dict[str, int]
    rounds_used: int = 0
    tokens_released: int = 0
    seen_evidence_ids: set[str] = field(default_factory=set)

    @property
    def rounds_remaining(self) -> int:
        return max(0, self.policy.max_evidence_rounds - self.rounds_used)

    @property
    def budget_remaining_tokens(self) -> int:
        return max(0, self.policy.max_capsule_tokens - self.tokens_released)

    def live_overview(self) -> CaseOverview:
        base = self.snapshot.overview
        return CaseOverview(
            case_id=base.case_id,
            file_count=base.file_count,
            skipped_count=base.skipped_count,
            total_bytes=base.total_bytes,
            files_by_extension=dict(base.files_by_extension),
            top_log_clusters=base.top_log_clusters,
            security_counts=dict(base.security_counts),
            risk_level=base.risk_level,
            budget_remaining_tokens=self.budget_remaining_tokens,
            rounds_remaining=self.rounds_remaining,
        )


class CaseStore:
    """Thread-safe server-side manager for sanitized, budgeted multi-round cases."""

    def __init__(
        self,
        sanitizer: SanitizerProtocol,
        *,
        vault: VaultProtocol | None = None,
        vault_factory: Callable[[str], VaultProtocol] | None = None,
        audit_chain: AuditChainProtocol | None = None,
        default_policy: PolicyConfig | None = None,
    ) -> None:
        self._sanitizer = sanitizer
        self._shared_vault = vault
        self._vault_factory = vault_factory
        self._audit_chain = audit_chain
        self._default_policy = default_policy or PolicyConfig()
        self._lock = threading.RLock()
        self._cases: dict[str, _CaseRecord] = {}

    def _record_audit(
        self,
        *,
        session_id: str,
        operation: str,
        decision: Decision,
        risk_level: RiskLevel,
        counts_by_category: dict[str, int],
        counts_by_type: dict[str, int],
        start_perf: float,
        metadata: dict[str, Any] | None = None,
    ) -> None:
        if self._audit_chain is None:
            return
        duration_ms = max(0, int((time.perf_counter() - start_perf) * 1000))
        self._audit_chain.record(
            session_id=session_id,
            operation=operation,
            decision=decision,
            risk_level=risk_level,
            counts_by_category=counts_by_category,
            counts_by_type=counts_by_type,
            duration_ms=duration_ms,
            metadata=metadata or {},
        )

    def has_case(self, case_id: str) -> bool:
        with self._lock:
            return case_id in self._cases

    def open_case(
        self,
        path: str | Path,
        *,
        policy: PolicyConfig | None = None,
        case_id: str | None = None,
        respect_gitignore: bool = True,
    ) -> CaseSnapshot:
        """Ingest, sanitize, cluster, and freeze a workspace snapshot under a case ID."""

        t0 = time.perf_counter()
        active_policy = policy or self._default_policy
        cid = case_id or f"case_{uuid.uuid4().hex[:12]}"

        report = ingest_workspace(path, active_policy, respect_gitignore=respect_gitignore)

        case_vault: VaultProtocol | None
        if self._vault_factory is not None:
            case_vault = self._vault_factory(cid)
        else:
            case_vault = self._shared_vault

        sanitized_docs: list[LoadedDocument] = []
        counts_by_type: dict[str, int] = {}
        counts_by_category: dict[str, int] = {}
        max_risk = RiskLevel.LOW
        strictest_decision = Decision.ALLOW
        blocked_doc_count = 0
        files_by_ext: Counter[str] = Counter()

        for doc in report.documents:
            res = self._sanitizer.sanitize(
                doc.text,
                source=doc.relative_path,
                vault=case_vault,
                is_user_task=False,
            )
            max_risk = _max_risk(max_risk, res.risk_level)

            for key, count in res.counts_by_type.items():
                counts_by_type[key] = counts_by_type.get(key, 0) + count
            for key, count in res.counts_by_category.items():
                counts_by_category[key] = counts_by_category.get(key, 0) + count

            ext_key = Path(doc.relative_path).suffix.lower() or Path(doc.relative_path).name.lower()
            files_by_ext[ext_key] += 1

            # Never let a policy-blocked document's raw body enter the evidence pool.
            if res.decision == Decision.BLOCK:
                blocked_doc_count += 1
                safe_text = ""
                if active_policy.block_on_prompt_injection:
                    strictest_decision = _max_decision(strictest_decision, Decision.BLOCK)
                else:
                    strictest_decision = _max_decision(
                        strictest_decision, Decision.ALLOW_WITH_TRANSFORM
                    )
            else:
                strictest_decision = _max_decision(strictest_decision, res.decision)
                safe_text = res.sanitized_text
            sanitized_docs.append(
                LoadedDocument(
                    relative_path=doc.relative_path,
                    text=safe_text,
                    byte_size=doc.byte_size,
                    encoding=doc.encoding,
                    line_count=doc.line_count,
                )
            )

        if report.documents and blocked_doc_count == len(report.documents):
            strictest_decision = Decision.BLOCK

        cluster_summaries: dict[str, LogClusterSummary] = {}
        chunks = chunk_documents(sanitized_docs, cluster_summaries=cluster_summaries)

        top_clusters_raw: list[tuple[tuple[int, float, int, str], dict[str, Any]]] = []
        for src, summary in cluster_summaries.items():
            for cl in summary.clusters:
                sev_rank = _CLUSTER_SEV_ORDER.get(cl.severity, 2)
                entry = {
                    "source": src,
                    "cluster_id": cl.cluster_id,
                    "severity": cl.severity,
                    "count": cl.count,
                    "first_line": cl.first_line,
                    "last_line": cl.last_line,
                    "burst_score": round(cl.burst_score, 4),
                    "template": cl.template,
                    "summary": cl.summary_line(),
                }
                top_clusters_raw.append(
                    ((-sev_rank, -round(cl.burst_score, 4), -cl.count, src), entry)
                )
        top_clusters_raw.sort(key=lambda item: item[0])
        top_log_clusters = tuple(entry for _, entry in top_clusters_raw[:10])

        overview = CaseOverview(
            case_id=cid,
            file_count=len(report.documents),
            skipped_count=len(report.skipped),
            total_bytes=report.total_bytes,
            files_by_extension=dict(sorted(files_by_ext.items())),
            top_log_clusters=top_log_clusters,
            security_counts=dict(sorted(counts_by_type.items())),
            risk_level=max_risk,
            budget_remaining_tokens=active_policy.max_capsule_tokens,
            rounds_remaining=active_policy.max_evidence_rounds,
        )

        snapshot = CaseSnapshot(
            case_id=cid,
            version=1,
            overview=overview,
            evidence_pool=tuple(chunks),
        )

        record = _CaseRecord(
            snapshot=snapshot,
            policy=active_policy,
            vault=case_vault,
            root_label=report.root_label,
            skipped=report.skipped,
            base_decision=strictest_decision,
            base_risk_level=max_risk,
            counts_by_type=counts_by_type,
            counts_by_category=counts_by_category,
        )

        with self._lock:
            self._cases[cid] = record

        self._record_audit(
            session_id=cid,
            operation="case_open",
            decision=strictest_decision,
            risk_level=max_risk,
            counts_by_category=counts_by_category,
            counts_by_type=counts_by_type,
            start_perf=t0,
            metadata={
                "case_id": cid,
                "root_label": report.root_label,
                "file_count": len(report.documents),
                "skipped_count": len(report.skipped),
                "chunk_count": len(chunks),
            },
        )
        return snapshot

    def _get_record(self, case_id: str) -> _CaseRecord:
        record = self._cases.get(case_id)
        if record is None:
            raise CaseNotFoundError(case_id)
        return record

    def get_overview(self, case_id: str) -> CaseOverview:
        """Return live sanitized overview (with current remaining rounds and token budget)."""

        with self._lock:
            return self._get_record(case_id).live_overview()

    def get_snapshot(self, case_id: str) -> CaseSnapshot:
        """Return the frozen :class:`CaseSnapshot` for *case_id*."""

        with self._lock:
            return self._get_record(case_id).snapshot

    def get_scan_summary(self, case_id: str) -> dict[str, Any]:
        """Return sanitized risk and file-coverage inventory for *case_id*."""

        with self._lock:
            rec = self._get_record(case_id)
            overview = rec.live_overview()
            skipped_by_reason = Counter(entry.reason for entry in rec.skipped)
            return {
                "schema_version": V2_SCHEMA_VERSION,
                "case_id": case_id,
                "root_label": rec.root_label,
                "decision": rec.base_decision.value,
                "risk_level": rec.base_risk_level.value,
                "file_count": overview.file_count,
                "skipped_count": overview.skipped_count,
                "skipped_by_reason": dict(sorted(skipped_by_reason.items())),
                "skipped_files": [
                    {"path": entry.relative_path, "reason": entry.reason}
                    for entry in rec.skipped[:200]
                ],
                "total_bytes": overview.total_bytes,
                "files_by_extension": dict(overview.files_by_extension),
                "security_counts": dict(rec.counts_by_type),
                "counts_by_category": dict(rec.counts_by_category),
                "evidence_chunk_count": len(rec.snapshot.evidence_pool),
                "top_log_clusters": [dict(item) for item in overview.top_log_clusters],
            }

    def _retrieve_round(
        self,
        *,
        case_id: str,
        prompt_text: str,
        operation: str,
        caller_seen_ids: Sequence[str],
        max_tokens: int | None,
    ) -> dict[str, Any]:
        t0 = time.perf_counter()
        if max_tokens is not None and (isinstance(max_tokens, bool) or max_tokens <= 0):
            raise ValueError("max_tokens must be a positive integer")

        with self._lock:
            rec = self._get_record(case_id)

            # 1. Always sanitize and policy-check the caller's task/question first.
            prompt_res = self._sanitizer.sanitize(
                prompt_text,
                source=f"<{operation}>",
                vault=rec.vault,
                is_user_task=True,
            )

            merged_type = dict(rec.counts_by_type)
            for k, v in prompt_res.counts_by_type.items():
                merged_type[k] = merged_type.get(k, 0) + v
            merged_cat = dict(rec.counts_by_category)
            for k, v in prompt_res.counts_by_category.items():
                merged_cat[k] = merged_cat.get(k, 0) + v
            combined_risk = _max_risk(rec.base_risk_level, prompt_res.risk_level)

            if prompt_res.decision == Decision.BLOCK:
                self._record_audit(
                    session_id=case_id,
                    operation=operation,
                    decision=Decision.BLOCK,
                    risk_level=combined_risk,
                    counts_by_category=merged_cat,
                    counts_by_type=merged_type,
                    start_perf=t0,
                    metadata={
                        "case_id": case_id,
                        "blocked_reason": prompt_res.blocked_reason,
                        "round": rec.rounds_used,
                    },
                )
                return {
                    "schema_version": V2_SCHEMA_VERSION,
                    "case_id": case_id,
                    "round": rec.rounds_used,
                    "status": "BLOCKED",
                    "decision": Decision.BLOCK.value,
                    "blocked_reason": prompt_res.blocked_reason,
                    "risk_level": combined_risk.value,
                    "facts": [],
                    "tokens_used_this_round": 0,
                    "tokens_released_total": rec.tokens_released,
                    "budget_remaining_tokens": rec.budget_remaining_tokens,
                    "rounds_remaining": rec.rounds_remaining,
                    "has_more_evidence": False,
                    "coverage_warning": (
                        f"Blocked by policy: {prompt_res.blocked_reason or 'policy violation'}"
                    ),
                }

            # 2. Enforce server-side round cap and cumulative token budget strictly.
            if rec.rounds_used >= rec.policy.max_evidence_rounds:
                self._record_audit(
                    session_id=case_id,
                    operation=operation,
                    decision=Decision.BLOCK,
                    risk_level=combined_risk,
                    counts_by_category=merged_cat,
                    counts_by_type=merged_type,
                    start_perf=t0,
                    metadata={"case_id": case_id, "reason": "ROUNDS_EXHAUSTED"},
                )
                raise BudgetExceededError(
                    "ROUNDS_EXHAUSTED",
                    case_id=case_id,
                    rounds_remaining=0,
                    budget_remaining_tokens=rec.budget_remaining_tokens,
                    message=(
                        f"ROUNDS_EXHAUSTED: case {case_id!r} reached max_evidence_rounds="
                        f"{rec.policy.max_evidence_rounds}"
                    ),
                )

            remaining_budget = rec.budget_remaining_tokens
            if remaining_budget <= 0:
                self._record_audit(
                    session_id=case_id,
                    operation=operation,
                    decision=Decision.BLOCK,
                    risk_level=combined_risk,
                    counts_by_category=merged_cat,
                    counts_by_type=merged_type,
                    start_perf=t0,
                    metadata={"case_id": case_id, "reason": "BUDGET_EXHAUSTED"},
                )
                raise BudgetExceededError(
                    "BUDGET_EXHAUSTED",
                    case_id=case_id,
                    rounds_remaining=rec.rounds_remaining,
                    budget_remaining_tokens=0,
                    message=(
                        f"BUDGET_EXHAUSTED: case {case_id!r} exhausted max_capsule_tokens="
                        f"{rec.policy.max_capsule_tokens}"
                    ),
                )

            # Clamp requested max_tokens strictly inside server limits.
            effective_max_tokens = min(rec.policy.max_round_tokens, remaining_budget)
            if max_tokens is not None:
                effective_max_tokens = min(effective_max_tokens, max_tokens)

            # Union caller-provided seen_ids with authoritative server-side seen set.
            valid_pool_ids = {c.evidence_id for c in rec.snapshot.evidence_pool}
            caller_valid_seen = {eid for eid in caller_seen_ids if eid in valid_pool_ids}
            effective_exclude = rec.seen_evidence_ids | caller_valid_seen

            selected, had_oversized = rank_chunks_with_diagnostics(
                prompt_res.sanitized_text,
                rec.snapshot.evidence_pool,
                exclude_ids=effective_exclude,
                max_tokens=effective_max_tokens,
            )

            # If relevant unseen evidence exists but cannot fit remaining case budget,
            # report server-side budget exhaustion rather than misleadingly claiming no evidence.
            budget_is_binding = max_tokens is None or remaining_budget <= max_tokens
            if not selected and had_oversized and budget_is_binding:
                self._record_audit(
                    session_id=case_id,
                    operation=operation,
                    decision=Decision.BLOCK,
                    risk_level=combined_risk,
                    counts_by_category=merged_cat,
                    counts_by_type=merged_type,
                    start_perf=t0,
                    metadata={
                        "case_id": case_id,
                        "reason": "BUDGET_EXHAUSTED",
                        "remaining_budget": remaining_budget,
                    },
                )
                raise BudgetExceededError(
                    "BUDGET_EXHAUSTED",
                    case_id=case_id,
                    rounds_remaining=rec.rounds_remaining,
                    budget_remaining_tokens=remaining_budget,
                    message=(
                        f"BUDGET_EXHAUSTED: remaining {remaining_budget} tokens cannot fit "
                        f"next relevant evidence chunk for case {case_id!r}"
                    ),
                )

            tokens_this_round = sum(max(1, chunk.tokens_estimated) for chunk in selected)
            rec.rounds_used += 1
            rec.tokens_released += tokens_this_round
            rec.seen_evidence_ids.update(caller_valid_seen)
            rec.seen_evidence_ids.update(chunk.evidence_id for chunk in selected)

            rounds_rem = rec.rounds_remaining
            budget_rem = rec.budget_remaining_tokens
            unseen_pool = len(rec.snapshot.evidence_pool) - len(rec.seen_evidence_ids)
            status = "OK" if selected else "NO_NEW_EVIDENCE"
            has_more = bool(selected and rounds_rem > 0 and budget_rem > 0 and unseen_pool > 0)

            combined_decision = _max_decision(rec.base_decision, prompt_res.decision)

            warnings: list[str] = []
            if status == "NO_NEW_EVIDENCE":
                warnings.append("NO_NEW_EVIDENCE: no additional unseen relevant chunks matched.")
            if rec.skipped:
                warnings.append(f"{len(rec.skipped)} files skipped during workspace ingestion.")
            if has_more:
                warnings.append(
                    f"{unseen_pool} unseen evidence chunks remain; call fetch_evidence to drill down."
                )
            coverage_warning = " ".join(warnings) if warnings else None

            self._record_audit(
                session_id=case_id,
                operation=operation,
                decision=combined_decision,
                risk_level=combined_risk,
                counts_by_category=merged_cat,
                counts_by_type=merged_type,
                start_perf=t0,
                metadata={
                    "case_id": case_id,
                    "round": rec.rounds_used,
                    "status": status,
                    "facts_returned": len(selected),
                    "tokens_this_round": tokens_this_round,
                    "budget_remaining_tokens": budget_rem,
                    "rounds_remaining": rounds_rem,
                },
            )

            return {
                "schema_version": V2_SCHEMA_VERSION,
                "case_id": case_id,
                "round": rec.rounds_used,
                "status": status,
                "decision": combined_decision.value,
                "risk_level": combined_risk.value,
                "task_sanitized": prompt_res.sanitized_text,
                "facts": [chunk.to_dict() for chunk in selected],
                "tokens_used_this_round": tokens_this_round,
                "tokens_released_total": rec.tokens_released,
                "budget_remaining_tokens": budget_rem,
                "rounds_remaining": rounds_rem,
                "has_more_evidence": has_more,
                "coverage_warning": coverage_warning,
                "security_counts": dict(sorted(merged_type.items())),
            }

    def analyze(
        self,
        case_id: str,
        task: str,
        *,
        max_tokens: int | None = None,
    ) -> dict[str, Any]:
        """Run budgeted round-1 (or next-round) analysis over a frozen sanitized snapshot."""

        return self._retrieve_round(
            case_id=case_id,
            prompt_text=task,
            operation="case_analyze",
            caller_seen_ids=(),
            max_tokens=max_tokens,
        )

    def fetch_evidence(
        self,
        case_id: str,
        question: str,
        *,
        seen_ids: Sequence[str] = (),
        max_tokens: int | None = None,
    ) -> dict[str, Any]:
        """Retrieve incremental unseen evidence over the same frozen sanitized snapshot."""

        return self._retrieve_round(
            case_id=case_id,
            prompt_text=question,
            operation="case_fetch_evidence",
            caller_seen_ids=seen_ids,
            max_tokens=max_tokens,
        )
