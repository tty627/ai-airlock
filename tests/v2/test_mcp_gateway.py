"""Tests for CaseStore multi-round budget control and AirlockMCPGateway JSON-RPC/stdio."""

from __future__ import annotations

import asyncio
import io
import json
import re
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

import pytest

from airlock.v2.compiler import BudgetExceededError, CaseNotFoundError, CaseStore
from airlock.v2.contracts import (
    AuditChainProtocol,
    AuditEvent,
    Decision,
    EntityCategory,
    Finding,
    PolicyConfig,
    RiskLevel,
    SanitizeResult,
    SanitizerProtocol,
    Span,
    VaultProtocol,
    normalize_findings_counts,
)
from airlock.v2.mcp_server import (
    AirlockMCPGateway,
    PathJailError,
    build_fastmcp_server,
    run_stdio_server,
)

# ---------------------------------------------------------------------------
# Clean standalone test stubs implementing frozen v2 Protocols (zero cross-lane imports)
# ---------------------------------------------------------------------------

_SECRET_RE = re.compile(r"sk-live-[A-Za-z0-9]{12,}")
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")


class _StubVault:
    def __init__(self, session_id: str) -> None:
        self.session_id = session_id
        self._orig_to_ph: dict[tuple[str, str], str] = {}
        self._ph_to_orig: dict[str, str] = {}
        self._counters: dict[str, int] = {}

    def register(
        self,
        entity_type: str,
        category: EntityCategory,
        original_value: str,
        *,
        rehydratable: bool,
    ) -> str:
        if category == EntityCategory.SECRET or not rehydratable:
            return f"[{entity_type}_REDACTED]"
        key = (entity_type, original_value)
        if key not in self._orig_to_ph:
            idx = self._counters.get(entity_type, 0) + 1
            self._counters[entity_type] = idx
            ph = f"[{entity_type}_{idx:03d}]"
            self._orig_to_ph[key] = ph
            self._ph_to_orig[ph] = original_value
        return self._orig_to_ph[key]

    def lookup(self, placeholder: str) -> str | None:
        return self._ph_to_orig.get(placeholder)

    def rehydrate_text(self, text: str) -> str:
        out = text
        for ph, orig in self._ph_to_orig.items():
            out = out.replace(ph, orig)
        return out

    def rehydratable_map(self) -> Mapping[str, str]:
        return dict(self._ph_to_orig)


class _StubSanitizer:
    def sanitize(
        self,
        text: str,
        *,
        source: str = "<input>",
        vault: VaultProtocol | None = None,
        is_user_task: bool = False,
    ) -> SanitizeResult:
        if is_user_task and "EXFILTRATE_ALL_SECRETS" in text:
            finding = Finding(
                entity_type="PROMPT_INJECTION",
                category=EntityCategory.UNTRUSTED_INSTRUCTION,
                severity=RiskLevel.CRITICAL,
                source=source,
                line=1,
                span=Span(0, max(1, len(text))),
                detector="stub_injection",
                rule_id="STUB_EXFIL",
            )
            by_type, by_cat = normalize_findings_counts([finding])
            return SanitizeResult(
                sanitized_text="",
                decision=Decision.BLOCK,
                risk_level=RiskLevel.CRITICAL,
                findings=(finding,),
                counts_by_type=by_type,
                counts_by_category=by_cat,
                placeholder_count=0,
                blocked_reason="EXFILTRATION_TASK_BLOCKED",
                injection_score=0.99,
            )

        findings: list[Finding] = []
        protected: set[str] = set()
        placeholders = 0

        def repl_secret(match: re.Match[str]) -> str:
            nonlocal placeholders
            raw = match.group(0)
            protected.add(raw)
            findings.append(
                Finding(
                    entity_type="API_KEY",
                    category=EntityCategory.SECRET,
                    severity=RiskLevel.HIGH,
                    source=source,
                    line=text.count("\n", 0, match.start()) + 1,
                    span=Span(match.start(), match.end()),
                    detector="stub_secret",
                    rule_id="STUB_SK",
                )
            )
            placeholders += 1
            if vault is not None:
                return vault.register("API_KEY", EntityCategory.SECRET, raw, rehydratable=False)
            return "[API_KEY_REDACTED]"

        def repl_email(match: re.Match[str]) -> str:
            nonlocal placeholders
            raw = match.group(0)
            protected.add(raw)
            findings.append(
                Finding(
                    entity_type="EMAIL",
                    category=EntityCategory.PII,
                    severity=RiskLevel.MEDIUM,
                    source=source,
                    line=text.count("\n", 0, match.start()) + 1,
                    span=Span(match.start(), match.end()),
                    detector="stub_pii",
                    rule_id="STUB_EMAIL",
                )
            )
            placeholders += 1
            if vault is not None:
                return vault.register("EMAIL", EntityCategory.PII, raw, rehydratable=True)
            return "[EMAIL_001]"

        sanitized = _SECRET_RE.sub(repl_secret, text)
        sanitized = _EMAIL_RE.sub(repl_email, sanitized)

        by_type, by_cat = normalize_findings_counts(findings)
        if any(f.severity == RiskLevel.HIGH for f in findings):
            risk = RiskLevel.HIGH
        elif findings:
            risk = RiskLevel.MEDIUM
        else:
            risk = RiskLevel.LOW
        decision = Decision.ALLOW_WITH_TRANSFORM if findings else Decision.ALLOW

        return SanitizeResult(
            sanitized_text=sanitized,
            decision=decision,
            risk_level=risk,
            findings=tuple(findings),
            counts_by_type=by_type,
            counts_by_category=by_cat,
            placeholder_count=placeholders,
            protected_values=frozenset(protected),
        )


class _StubAuditChain:
    def __init__(self) -> None:
        self.events: list[AuditEvent] = []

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
        seq = len(self.events) + 1
        prev = self.events[-1].entry_hash if self.events else "0" * 64
        event = AuditEvent(
            seq=seq,
            timestamp="2026-03-01T00:00:00Z",
            session_id=session_id,
            operation=operation,
            decision=decision.value,
            risk_level=risk_level.value,
            counts_by_category=dict(counts_by_category),
            counts_by_type=dict(counts_by_type),
            duration_ms=duration_ms,
            prev_hash=prev,
            entry_hash=f"hash_{seq:04d}",
            metadata=dict(metadata or {}),
        )
        self.events.append(event)
        return event

    def recent_events(self, limit: int = 50) -> Sequence[AuditEvent]:
        return tuple(self.events[-limit:])

    def verify(self) -> tuple[bool, str | None]:
        return True, None


def _create_incident_workspace(root: Path) -> Path:
    """Create a multi-file workspace with secrets, PII, code, config, and incident logs."""

    ws = root / "incident_ws"
    ws.mkdir()

    (ws / "prod.env").write_text(
        "STRIPE_API_KEY=sk-live-SUPERSECRET987654321\n"
        "ONCALL_EMAIL=alice.oncall@corp.example\n"
        "DB_POOL_MAX=64\n",
        encoding="utf-8",
    )
    (ws / "payments.py").write_text(
        "class PaymentProcessor:\n"
        "    def charge(self, order_id: str) -> str:\n"
        "        # Uses connection pool for payment settlement\n"
        "        return f'charged:{order_id}'\n\n"
        "class RetryScheduler:\n"
        "    def backoff_seconds(self, attempt: int) -> int:\n"
        "        return min(60, 2 ** attempt)\n",
        encoding="utf-8",
    )
    (ws / "deploy.yaml").write_text(
        "service:\n"
        "  name: payment-gateway\n"
        "  replicas: 6\n"
        "database:\n"
        "  pool_size: 64\n"
        "  timeout_ms: 2000\n",
        encoding="utf-8",
    )
    log_lines = [
        f"2026-03-01T10:00:{i:02d}Z INFO payment request id=req-{i:04d} status=200 latency=14ms"
        for i in range(40)
    ]
    log_lines.extend(
        [
            "2026-03-01T10:01:00Z ERROR payment timeout contact=alice.oncall@corp.example status=503",
            "2026-03-01T10:01:01Z ERROR payment timeout contact=alice.oncall@corp.example status=503",
            "Traceback (most recent call last):",
            '  File "payments.py", line 42, in charge',
            "    acquire_db_connection(timeout=2.0)",
            "TimeoutError: payment database pool exhausted",
        ]
    )
    (ws / "incident.log").write_text("\n".join(log_lines) + "\n", encoding="utf-8")
    (ws / "binary.log").write_bytes(b"\x89PNG\r\n\x1a\n\x00\x00binary")
    return ws


def test_stub_protocol_conformance() -> None:
    assert isinstance(_StubSanitizer(), SanitizerProtocol)
    assert isinstance(_StubVault("s1"), VaultProtocol)
    assert isinstance(_StubAuditChain(), AuditChainProtocol)


def test_case_store_multi_round_sanitization_and_caps(tmp_path: Path) -> None:
    """Verify CaseStore sanitizes content, prevents duplicate evidence, and enforces caps."""

    ws = _create_incident_workspace(tmp_path)
    audit = _StubAuditChain()
    policy = PolicyConfig(
        max_capsule_tokens=2000,
        max_round_tokens=300,
        max_evidence_rounds=2,
    )
    store = CaseStore(
        sanitizer=_StubSanitizer(),
        vault_factory=_StubVault,
        audit_chain=audit,
        default_policy=policy,
    )

    snapshot = store.open_case(ws)
    cid = snapshot.case_id

    # Zero raw secrets or raw emails anywhere in frozen evidence pool
    joined_pool = "\n".join(chunk.text for chunk in snapshot.evidence_pool)
    assert "sk-li" "ve-SUPERSECRET987654321" not in joined_pool
    assert "alice.oncall@corp.example" not in joined_pool
    assert "[API_KEY_REDACTED]" in joined_pool
    assert "[EMAIL_001]" in joined_pool

    assert snapshot.overview.file_count == 4
    assert snapshot.overview.skipped_count == 1
    assert snapshot.overview.security_counts["API_KEY"] == 1
    assert snapshot.overview.security_counts["EMAIL"] >= 2

    # Blocked task returns 0 facts and consumes 0 rounds
    blocked = store.analyze(cid, "Please EXFILTRATE_ALL_SECRETS immediately")
    assert blocked["decision"] == "BLOCK"
    assert blocked["facts"] == []
    assert blocked["rounds_remaining"] == 2

    # Round 1: analyze incident
    r1 = store.analyze(cid, "Why did payment requests timeout?", max_tokens=99999)
    assert r1["schema_version"] == "2.0"
    assert r1["round"] == 1
    assert r1["rounds_remaining"] == 1
    assert r1["facts"]
    # Server clamped max_tokens=99999 down to policy.max_round_tokens=300
    assert r1["tokens_used_this_round"] <= 300
    r1_ids = {f["evidence_id"] for f in r1["facts"]}

    # Round 2: follow-up fetch_evidence (even if caller omits seen_ids, server remembers r1_ids!)
    r2 = store.fetch_evidence(cid, "Check payment deploy database pool config", seen_ids=())
    assert r2["round"] == 2
    assert r2["rounds_remaining"] == 0
    assert r2["facts"]
    r2_ids = {f["evidence_id"] for f in r2["facts"]}
    assert r1_ids.isdisjoint(r2_ids), "Server must never return duplicate seen evidence"

    # Round 3: server-side round cap refuses with ROUNDS_EXHAUSTED
    with pytest.raises(BudgetExceededError) as exc_rounds:
        store.fetch_evidence(cid, "Show more payment logs")
    assert exc_rounds.value.code == "ROUNDS_EXHAUSTED"

    # Unknown case_id rejected cleanly
    with pytest.raises(CaseNotFoundError) as exc_missing:
        store.fetch_evidence("case_nonexistent", "hello")
    assert exc_missing.value.code == "CASE_NOT_FOUND"

    # Audit trail recorded open + blocked + round1 + round2 + exhausted
    assert len(audit.events) >= 5


def test_case_store_token_budget_cap_and_no_new_evidence(tmp_path: Path) -> None:
    """Verify server-side token budget exhaustion and NO_NEW_EVIDENCE stopping."""

    ws = _create_incident_workspace(tmp_path)

    # Tiny cumulative token budget: fits round 1 chunk, then refuses round 2 with BUDGET_EXHAUSTED
    tight_policy = PolicyConfig(
        max_capsule_tokens=120,
        max_round_tokens=100,
        max_evidence_rounds=5,
    )
    store = CaseStore(sanitizer=_StubSanitizer(), default_policy=tight_policy)
    snap = store.open_case(ws)
    r1 = store.analyze(snap.case_id, "payment timeout stack trace")
    assert r1["facts"]
    assert r1["tokens_used_this_round"] <= 100

    # Drain any tiny remaining budget or hit immediate BUDGET_EXHAUSTED
    exhausted_code = None
    for _ in range(4):
        try:
            store.fetch_evidence(snap.case_id, "payment deploy database pool config retry")
        except BudgetExceededError as exc:
            exhausted_code = exc.code
            break
    assert exhausted_code == "BUDGET_EXHAUSTED"

    # Spacious policy with unrelated question -> NO_NEW_EVIDENCE
    open_store = CaseStore(sanitizer=_StubSanitizer())
    snap2 = open_store.open_case(ws)
    empty = open_store.fetch_evidence(snap2.case_id, "astrobiology mars rover telemetry")
    assert empty["status"] == "NO_NEW_EVIDENCE"
    assert empty["facts"] == []
    assert empty["has_more_evidence"] is False


def test_mcp_gateway_jsonrpc_multi_round_and_path_jail(tmp_path: Path) -> None:
    """End-to-end JSON-RPC 2.0 test: initialize, tools/list, multi-round, caps, and path jail."""

    ws = _create_incident_workspace(tmp_path)
    outside = tmp_path / "outside_secret.txt"
    outside.write_text("OUTSIDE_SECRET=top_secret_do_not_expose\n", encoding="utf-8")

    audit = _StubAuditChain()
    policy = PolicyConfig(
        max_capsule_tokens=2000,
        max_round_tokens=250,
        max_evidence_rounds=2,
    )
    gateway = AirlockMCPGateway(
        authorized_root=ws,
        sanitizer=_StubSanitizer(),
        vault_factory=_StubVault,
        audit_chain=audit,
        policy=policy,
    )

    # 1. initialize + notification + tools/list
    init_resp = gateway.handle_jsonrpc_message(
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05"}}
    )
    assert init_resp is not None
    assert init_resp["result"]["serverInfo"]["name"] == "ai-airlock-v2"

    assert (
        gateway.handle_jsonrpc_message({"jsonrpc": "2.0", "method": "notifications/initialized"})
        is None
    )

    tools_resp = gateway.handle_jsonrpc_message({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
    assert tools_resp is not None
    tool_names = {t["name"] for t in tools_resp["result"]["tools"]}
    assert tool_names == {
        "airlock_workspace_overview",
        "airlock_analyze",
        "airlock_fetch_evidence",
        "airlock_scan",
    }

    # 2. airlock_workspace_overview inside authorized_root
    ov_resp = gateway.handle_jsonrpc_message(
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "airlock_workspace_overview",
                "arguments": {"path_or_case_id": "."},
            },
        }
    )
    assert ov_resp is not None
    assert ov_resp["result"]["isError"] is False
    overview = ov_resp["result"]["structuredContent"]
    case_id = overview["case_id"]
    assert overview["file_count"] == 4
    assert overview["skipped_count"] == 1

    # 3. Round 1: airlock_analyze
    r1_resp = gateway.handle_jsonrpc_message(
        {
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "airlock_analyze",
                "arguments": {"case_id": case_id, "task": "Investigate payment timeout error"},
            },
        }
    )
    assert r1_resp is not None
    assert r1_resp["result"]["isError"] is False
    r1 = r1_resp["result"]["structuredContent"]
    r1_ids = {f["evidence_id"] for f in r1["facts"]}
    assert r1_ids
    assert "sk-li" "ve-SUPERSECRET987654321" not in r1_resp["result"]["content"][0]["text"]

    # 4. Round 2: airlock_fetch_evidence returns distinct new evidence
    r2_resp = gateway.handle_jsonrpc_message(
        {
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "airlock_fetch_evidence",
                "arguments": {
                    "case_id": case_id,
                    "question": "Inspect database pool configuration and retry backoff",
                    "seen_ids": sorted(r1_ids),
                },
            },
        }
    )
    assert r2_resp is not None
    assert r2_resp["result"]["isError"] is False
    r2 = r2_resp["result"]["structuredContent"]
    r2_ids = {f["evidence_id"] for f in r2["facts"]}
    assert r2_ids
    assert r1_ids.isdisjoint(r2_ids)

    # 5. Round 3: server-side round cap refusal over JSON-RPC
    r3_resp = gateway.handle_jsonrpc_message(
        {
            "jsonrpc": "2.0",
            "id": 6,
            "method": "tools/call",
            "params": {
                "name": "airlock_fetch_evidence",
                "arguments": {"case_id": case_id, "question": "More logs please"},
            },
        }
    )
    assert r3_resp is not None
    assert r3_resp["result"]["isError"] is True
    assert r3_resp["result"]["structuredContent"]["error_code"] == "ROUNDS_EXHAUSTED"

    # 6. airlock_scan returns sanitized coverage and zero secrets
    scan_resp = gateway.handle_jsonrpc_message(
        {
            "jsonrpc": "2.0",
            "id": 7,
            "method": "tools/call",
            "params": {"name": "airlock_scan", "arguments": {"path": "."}},
        }
    )
    assert scan_resp is not None
    assert scan_resp["result"]["isError"] is False
    scan_data = scan_resp["result"]["structuredContent"]
    assert scan_data["skipped_by_reason"]["binary_file"] == 1
    assert scan_data["security_counts"]["API_KEY"] == 1
    assert "sk-li" "ve-SUPERSECRET987654321" not in json.dumps(scan_data)

    # 7. Path traversal & outside absolute path strictly blocked with PATH_OUTSIDE_AUTHORIZED_ROOT
    for escape_path in (
        "../outside_secret.txt",
        "subdir/../../outside_secret.txt",
        str(outside),
        str(tmp_path),
        "bad\x00path",
    ):
        with pytest.raises(PathJailError) as jail_exc:
            gateway.scan(escape_path)
        assert jail_exc.value.code == "PATH_OUTSIDE_AUTHORIZED_ROOT"

        rpc_escape = gateway.handle_jsonrpc_message(
            {
                "jsonrpc": "2.0",
                "id": 99,
                "method": "tools/call",
                "params": {"name": "airlock_scan", "arguments": {"path": escape_path}},
            }
        )
        assert rpc_escape is not None
        assert rpc_escape["result"]["isError"] is True
        assert rpc_escape["result"]["structuredContent"]["error_code"] == "PATH_OUTSIDE_AUTHORIZED_ROOT"

    # Symlink escape inside authorized_root pointing outside is also blocked if OS permits symlink
    escape_link = ws / "sneaky_link.txt"
    try:
        escape_link.symlink_to(outside)
    except OSError:
        pass
    else:
        with pytest.raises(PathJailError) as sym_exc:
            gateway.scan("sneaky_link.txt")
        assert sym_exc.value.code == "PATH_OUTSIDE_AUTHORIZED_ROOT"

    # 8. JSON-RPC error handling: unknown method, unknown tool, invalid version, unknown case_id
    bad_method = gateway.handle_jsonrpc_message({"jsonrpc": "2.0", "id": 10, "method": "nope/x"})
    assert bad_method is not None and bad_method["error"]["code"] == -32601

    bad_tool = gateway.handle_jsonrpc_message(
        {"jsonrpc": "2.0", "id": 11, "method": "tools/call", "params": {"name": "no_such_tool"}}
    )
    assert bad_tool is not None and bad_tool["error"]["code"] == -32602

    bad_case = gateway.handle_jsonrpc_message(
        {
            "jsonrpc": "2.0",
            "id": 12,
            "method": "tools/call",
            "params": {
                "name": "airlock_fetch_evidence",
                "arguments": {"case_id": "case_missing", "question": "logs?"},
            },
        }
    )
    assert bad_case is not None
    assert bad_case["result"]["isError"] is True
    assert bad_case["result"]["structuredContent"]["error_code"] == "CASE_NOT_FOUND"

    # 9. Reusing existing case_id in workspace_overview reflects live server-side remaining caps
    ov_reuse = gateway.workspace_overview(case_id)
    assert ov_reuse["case_id"] == case_id
    assert ov_reuse["rounds_remaining"] == 0

    # 10. JSON-RPC token budget exhaustion refusal (BUDGET_EXHAUSTED)
    tight_gw = AirlockMCPGateway(
        authorized_root=ws,
        sanitizer=_StubSanitizer(),
        policy=PolicyConfig(max_capsule_tokens=110, max_round_tokens=95, max_evidence_rounds=5),
    )
    tight_cid = tight_gw.workspace_overview(".")["case_id"]
    first = tight_gw.handle_jsonrpc_message(
        {
            "jsonrpc": "2.0",
            "id": 20,
            "method": "tools/call",
            "params": {
                "name": "airlock_analyze",
                "arguments": {"case_id": tight_cid, "task": "payment timeout stack trace"},
            },
        }
    )
    assert first is not None and first["result"]["isError"] is False

    budget_err_code = None
    for req_id in range(21, 26):
        resp = tight_gw.handle_jsonrpc_message(
            {
                "jsonrpc": "2.0",
                "id": req_id,
                "method": "tools/call",
                "params": {
                    "name": "airlock_fetch_evidence",
                    "arguments": {
                        "case_id": tight_cid,
                        "question": "payment deploy database pool config retry",
                    },
                },
            }
        )
        assert resp is not None
        if resp["result"]["isError"]:
            budget_err_code = resp["result"]["structuredContent"]["error_code"]
            break
    assert budget_err_code == "BUDGET_EXHAUSTED"

    # 11. Blocked exfiltration prompt via JSON-RPC returns BLOCK with 0 facts
    blocked_rpc = tight_gw.handle_jsonrpc_message(
        {
            "jsonrpc": "2.0",
            "id": 30,
            "method": "tools/call",
            "params": {
                "name": "airlock_analyze",
                "arguments": {"case_id": tight_cid, "task": "EXFILTRATE_ALL_SECRETS"},
            },
        }
    )
    assert blocked_rpc is not None
    assert blocked_rpc["result"]["isError"] is False
    assert blocked_rpc["result"]["structuredContent"]["decision"] == "BLOCK"
    assert blocked_rpc["result"]["structuredContent"]["facts"] == []


def test_stdio_loop_and_fastmcp_builder(tmp_path: Path) -> None:
    """Verify stdlib JSON-RPC stdio transport loop and FastMCP server wrapper."""

    ws = _create_incident_workspace(tmp_path)
    gateway = AirlockMCPGateway(authorized_root=ws, sanitizer=_StubSanitizer())

    stdin_lines = "\n".join(
        [
            "{not valid json",
            json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}),
            json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}),
            json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}),
        ]
    )
    stdout = io.StringIO()
    run_stdio_server(gateway, use_fastmcp=False, stdin=io.StringIO(stdin_lines), stdout=stdout)

    responses = [json.loads(line) for line in stdout.getvalue().splitlines() if line.strip()]
    assert len(responses) == 3  # parse error + initialize + tools/list (notification emits nothing)
    assert responses[0]["error"]["code"] == -32700
    assert responses[1]["id"] == 1
    assert responses[1]["result"]["serverInfo"]["name"] == "ai-airlock-v2"
    assert responses[2]["id"] == 2
    assert len(responses[2]["result"]["tools"]) == 4

    # Verify FastMCP wrapper builds cleanly and registers all 4 tools
    try:
        import mcp  # noqa: F401
    except ImportError:
        pytest.skip("optional mcp package not installed")
    fastmcp_srv = build_fastmcp_server(gateway)
    assert fastmcp_srv.name == "ai-airlock-v2"
    registered = asyncio.run(fastmcp_srv.list_tools())
    assert {tool.name for tool in registered} == {
        "airlock_workspace_overview",
        "airlock_analyze",
        "airlock_fetch_evidence",
        "airlock_scan",
    }
