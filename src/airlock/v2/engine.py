"""Unified AI Airlock v2 commercial engine wiring Detectors, Policy, Vault, Audit, Proxy & MCP."""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

from airlock.v2.audit import (
    AuditChain,
    generate_compliance_report,
    render_compliance_markdown,
    verify_audit_file,
)
from airlock.v2.cache import ScanCache, scan_workspace_with_cache
from airlock.v2.compiler import CaseStore, ingest_workspace
from airlock.v2.contracts import (
    CaseOverview,
    Decision,
    InjectionClassifierProtocol,
    PolicyConfig,
    RiskLevel,
    SanitizeResult,
)
from airlock.v2.leak_guard import enforce_payload_safe_v2
from airlock.v2.mcp_server import AirlockMCPGateway
from airlock.v2.policy import PolicySanitizer, load_policy_v2
from airlock.v2.vault import ReversibleVault, StreamingRehydrator, VaultManager

_RISK_ORDER = {
    RiskLevel.LOW: 0,
    RiskLevel.MEDIUM: 1,
    RiskLevel.HIGH: 2,
    RiskLevel.CRITICAL: 3,
}


class AirlockEngine:
    """High-level commercial runtime composing all AI Airlock v2 subsystems.

    Provides one coherent lifecycle for:
    - Policy-enforced sanitization & leak verification (``PolicySanitizer`` + ``LeakGuardV2``)
    - Session-scoped reversible pseudonymization & SSE streaming re-hydration (``VaultManager``)
    - Tamper-evident SHA-256 audit hash chaining & compliance reports (``AuditChain``)
    - Real-world workspace scanning, Drain log clustering & multi-round ``CaseStore``
    - Transparent HTTP/SSE LLM Privacy Proxy (OpenAI & Anthropic + Live Web Console)
    - Path-jailed MCP Security Gateway
    """

    def __init__(
        self,
        *,
        policy: PolicyConfig | None = None,
        policy_path: str | Path | None = None,
        audit_log: str | Path | None = None,
        classifier: InjectionClassifierProtocol | None = None,
        use_semantic_classifier: bool = False,
    ) -> None:
        if policy is not None and policy_path is not None:
            raise ValueError("Specify either policy or policy_path, not both.")
        self._policy_path: str | Path | None = policy_path
        if classifier is None and use_semantic_classifier:
            from airlock.v2.detectors.semantic import LocalSemanticInjectionClassifier

            classifier = LocalSemanticInjectionClassifier()
        self._classifier: InjectionClassifierProtocol | None = classifier
        self.policy: PolicyConfig = (
            policy if policy is not None else load_policy_v2(policy_path)
        )
        self.sanitizer = PolicySanitizer(self.policy, classifier=self._classifier)
        self.vault_manager = VaultManager(
            default_policy=self.policy.rehydration,
            default_ttl_seconds=self.policy.vault_ttl_seconds,
        )
        self.audit_chain = AuditChain(path=audit_log)
        self.case_store = CaseStore(
            sanitizer=self.sanitizer,
            vault_factory=self.get_vault,
            audit_chain=self.audit_chain,
            default_policy=self.policy,
        )

    def reload_policy(self) -> PolicySanitizer:
        """Reload YAML policy from disk and return a fresh PolicySanitizer."""

        self.policy = load_policy_v2(self._policy_path)
        self.sanitizer = PolicySanitizer(self.policy, classifier=self._classifier)
        return self.sanitizer

    def get_vault(self, session_id: str | None = None) -> ReversibleVault:
        """Fetch or create a TTL-managed session vault under the active policy."""

        return self.vault_manager.get_or_create(
            session_id=session_id,
            rehydration_policy=self.policy.rehydration,
            ttl_seconds=self.policy.vault_ttl_seconds,
        )

    def create_rehydrator(self, vault: ReversibleVault) -> StreamingRehydrator:
        """Create a chunk-boundary-safe streaming re-hydrator bound to *vault*."""

        return StreamingRehydrator(vault)

    def sanitize(
        self,
        text: str,
        *,
        session_id: str | None = None,
        source: str = "<input>",
        is_user_task: bool = False,
    ) -> tuple[SanitizeResult, ReversibleVault]:
        """Sanitize one text payload using a session-scoped reversible vault."""

        started = time.perf_counter()
        vault = self.get_vault(session_id)
        result = self.sanitizer.sanitize(
            text,
            source=source,
            vault=vault,
            is_user_task=is_user_task,
        )
        duration_ms = max(0, int((time.perf_counter() - started) * 1000))
        self.audit_chain.record(
            session_id=vault.session_id,
            operation="engine:sanitize",
            decision=result.decision,
            risk_level=result.risk_level,
            counts_by_category=result.counts_by_category,
            counts_by_type=result.counts_by_type,
            duration_ms=duration_ms,
            metadata={"source": source, "is_user_task": is_user_task},
        )
        return result, vault

    def rehydrate(self, text: str, *, session_id: str) -> str:
        """Restore policy-allowed placeholders for an active session."""

        vault = self.vault_manager.get(session_id)
        if vault is None:
            return text
        return vault.rehydrate_text(text)

    def scan(
        self,
        path: str | Path,
        *,
        cache_path: str | Path | None = None,
    ) -> dict[str, Any]:
        """Scan a real local workspace with .gitignore/multi-encoding support and audit logging.

        When *cache_path* is provided, enables incremental content-hash caching
        keyed by ``(relative_path, content_sha256, policy_fingerprint)`` storing
        strictly metadata-only scan results (never raw file contents or raw values).
        """

        started = time.perf_counter()
        vault = self.get_vault()

        counts_by_type: dict[str, int] = {}
        counts_by_category: dict[str, int] = {}
        findings_public: list[dict[str, Any]] = []
        protected_values: set[str] = set()
        highest_risk = RiskLevel.LOW
        overall_decision = Decision.ALLOW
        cache_stats: dict[str, Any] | None = None

        if cache_path is not None:
            cache = ScanCache(cache_path=cache_path)
            cached_scan = scan_workspace_with_cache(
                path,
                policy=self.policy,
                sanitizer=self.sanitizer,
                vault=vault,
                cache=cache,
            )
            inspected_count = cached_scan.inspected
            skipped_entries = cached_scan.skipped
            total_bytes = cached_scan.total_bytes
            protected_values.update(cached_scan.protected_values)
            cache_stats = cached_scan.cache_stats

            for entry in cached_scan.entries:
                entry_risk = RiskLevel(entry.risk_level)
                entry_decision = Decision(entry.decision)
                if _RISK_ORDER[entry_risk] > _RISK_ORDER[highest_risk]:
                    highest_risk = entry_risk
                if entry_decision is Decision.BLOCK:
                    overall_decision = Decision.BLOCK
                elif (
                    entry_decision is Decision.REQUIRE_CONFIRMATION
                    and overall_decision is not Decision.BLOCK
                ):
                    overall_decision = Decision.REQUIRE_CONFIRMATION
                elif (
                    entry_decision is Decision.ALLOW_WITH_TRANSFORM
                    and overall_decision is Decision.ALLOW
                ):
                    overall_decision = Decision.ALLOW_WITH_TRANSFORM

                for key, count in entry.counts_by_type.items():
                    counts_by_type[key] = counts_by_type.get(key, 0) + count
                for key, count in entry.counts_by_category.items():
                    counts_by_category[key] = counts_by_category.get(key, 0) + count
                for finding_dict in entry.findings:
                    findings_public.append(dict(finding_dict))
        else:
            report = ingest_workspace(path, policy=self.policy)
            inspected_count = len(report.documents)
            skipped_entries = report.skipped
            total_bytes = report.total_bytes

            for doc in report.documents:
                if hasattr(self.sanitizer, "scan_only"):
                    res = self.sanitizer.scan_only(doc.text, source=doc.relative_path)
                else:
                    res = self.sanitizer.sanitize(doc.text, source=doc.relative_path, vault=vault)
                protected_values.update(res.protected_values)
                if _RISK_ORDER[res.risk_level] > _RISK_ORDER[highest_risk]:
                    highest_risk = res.risk_level
                if res.decision is Decision.BLOCK:
                    overall_decision = Decision.BLOCK
                elif (
                    res.decision is Decision.REQUIRE_CONFIRMATION
                    and overall_decision is not Decision.BLOCK
                ):
                    overall_decision = Decision.REQUIRE_CONFIRMATION
                elif (
                    res.decision is Decision.ALLOW_WITH_TRANSFORM
                    and overall_decision is Decision.ALLOW
                ):
                    overall_decision = Decision.ALLOW_WITH_TRANSFORM

                for key, count in res.counts_by_type.items():
                    counts_by_type[key] = counts_by_type.get(key, 0) + count
                for key, count in res.counts_by_category.items():
                    counts_by_category[key] = counts_by_category.get(key, 0) + count
                for finding in res.findings:
                    findings_public.append(finding.to_public_dict())

        duration_ms = max(0, int((time.perf_counter() - started) * 1000))
        payload: dict[str, Any] = {
            "schema_version": "2.0",
            "policy": self.policy.name,
            "decision": overall_decision.value,
            "risk_level": highest_risk.value,
            "files": {
                "inspected": inspected_count,
                "skipped": len(skipped_entries),
                "total_bytes": total_bytes,
                "skipped_reasons": _summarize_skips(skipped_entries),
            },
            "security": {
                "counts_by_category": counts_by_category,
                "counts_by_type": counts_by_type,
                "total_findings": len(findings_public),
            },
            "findings": findings_public,
            "duration_ms": duration_ms,
        }
        if cache_stats is not None:
            payload["cache"] = cache_stats

        enforce_payload_safe_v2(payload, protected_values, policy=self.policy)

        audit_meta: dict[str, Any] = {
            "files_inspected": inspected_count,
            "files_skipped": len(skipped_entries),
            "total_bytes": total_bytes,
        }
        if cache_stats is not None:
            audit_meta["cache_hits"] = cache_stats["hits"]
            audit_meta["cache_misses"] = cache_stats["misses"]

        self.audit_chain.record(
            session_id=vault.session_id,
            operation="engine:scan",
            decision=overall_decision,
            risk_level=highest_risk,
            counts_by_category=counts_by_category,
            counts_by_type=counts_by_type,
            duration_ms=duration_ms,
            metadata=audit_meta,
        )
        return payload

    def open_case(self, path: str | Path, *, case_id: str | None = None) -> CaseOverview:
        """Open a sanitized, Drain-clustered, multi-round case snapshot."""

        snapshot = self.case_store.open_case(path, policy=self.policy, case_id=case_id)
        return snapshot.overview

    def analyze(
        self,
        path: str | Path,
        task: str,
        *,
        case_id: str | None = None,
        max_tokens: int | None = None,
    ) -> dict[str, Any]:
        """Compile a task-ranked Safe Context Capsule (round 1) over *path*."""

        snapshot = self.case_store.open_case(path, policy=self.policy, case_id=case_id)
        return self.case_store.analyze(snapshot.case_id, task, max_tokens=max_tokens)

    def fetch_evidence(
        self,
        case_id: str,
        question: str,
        *,
        seen_ids: tuple[str, ...] | list[str] = (),
        max_tokens: int | None = None,
    ) -> dict[str, Any]:
        """Retrieve incremental follow-up evidence from an open case within server budgets."""

        return self.case_store.fetch_evidence(
            case_id,
            question,
            seen_ids=seen_ids,
            max_tokens=max_tokens,
        )

    def create_proxy_app(
        self,
        *,
        config: Any = None,
        upstream_client: Any = None,
        policy_reloader: Any = None,
        webhook_dispatcher: Any = None,
        tenant_registry: Any = None,
        approval_queue: Any = None,
    ) -> Any:
        """Create a fully wired FastAPI Transparent HTTP/SSE LLM Privacy Proxy."""

        from airlock.v2.proxy import ProxyConfig, create_proxy_app

        proxy_cfg = config if config is not None else ProxyConfig()
        reloader = (
            policy_reloader
            if policy_reloader is not None
            else (self.reload_policy if self._policy_path is not None else None)
        )
        return create_proxy_app(
            sanitizer=self.sanitizer,
            vault_factory=self.get_vault,
            rehydrator_factory=self.create_rehydrator,
            audit_chain=self.audit_chain,
            config=proxy_cfg,
            upstream_client=upstream_client,
            policy_reloader=reloader,
            webhook_dispatcher=webhook_dispatcher,
            tenant_registry=tenant_registry,
            approval_queue=approval_queue,
        )

    def create_mcp_gateway(self, authorized_root: str | Path) -> AirlockMCPGateway:
        """Create a path-jailed MCP Security Gateway bound to *authorized_root*."""

        return AirlockMCPGateway(
            authorized_root=authorized_root,
            case_store=self.case_store,
            audit_chain=self.audit_chain,
            policy=self.policy,
        )

    def verify_audit(self) -> tuple[bool, str | None]:
        """Verify SHA-256 tamper-evident audit chain integrity."""

        return self.audit_chain.verify()

    def compliance_report(self, *, fmt: str = "dict") -> dict[str, Any] | str:
        """Generate an enterprise compliance report from the active audit chain."""

        source = self.audit_chain.path if self.audit_chain.path is not None else (
            self.audit_chain.recent_events(limit=100_000)
        )
        report = generate_compliance_report(source)
        if fmt == "markdown":
            return render_compliance_markdown(report)
        if fmt == "json":
            return json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True)
        return report

    @staticmethod
    def verify_audit_log_file(path: str | Path) -> tuple[bool, str | None]:
        """Verify an external JSONL audit log file on disk."""

        return verify_audit_file(Path(path))


def _summarize_skips(skipped: tuple[Any, ...]) -> dict[str, int]:
    summary: dict[str, int] = {}
    for item in skipped:
        summary[item.reason] = summary.get(item.reason, 0) + 1
    return summary
