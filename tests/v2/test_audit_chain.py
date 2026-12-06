"""Unit, tamper-evidence, security, and reporting tests for AuditChain."""

from __future__ import annotations

import hashlib
import json
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from airlock.v2.audit import (
    AuditChain,
    generate_compliance_report,
    render_compliance_markdown,
    verify_audit_file,
)
from airlock.v2.audit.chain import GENESIS_PREV_HASH, REDACTED_METADATA_VALUE
from airlock.v2.contracts import AuditChainProtocol, Decision, RiskLevel


def test_audit_chain_conforms_to_protocol_and_in_memory_mode() -> None:
    chain = AuditChain(path=None)
    assert isinstance(chain, AuditChainProtocol)
    assert chain.verify() == (True, None)
    assert list(chain.recent_events()) == []

    e1 = chain.record(
        session_id="sess-1",
        operation="proxy.chat",
        decision=Decision.ALLOW,
        risk_level=RiskLevel.LOW,
        counts_by_category={},
        counts_by_type={},
        duration_ms=12,
        metadata={"model": "gpt-4.1", "stream": False},
    )
    e2 = chain.record(
        session_id="sess-1",
        operation="proxy.chat",
        decision=Decision.ALLOW_WITH_TRANSFORM,
        risk_level=RiskLevel.MEDIUM,
        counts_by_category={"pii": 2},
        counts_by_type={"EMAIL": 2},
        duration_ms=25,
        metadata={"model": "gpt-4.1", "stream": True},
    )

    assert e1.seq == 1
    assert e1.prev_hash == GENESIS_PREV_HASH
    assert len(e1.entry_hash) == 64
    # Independently verify canonical SHA-256 hash calculation contract.
    expected_e1_payload = {
        "schema_version": e1.schema_version,
        "seq": e1.seq,
        "timestamp": e1.timestamp,
        "session_id": e1.session_id,
        "operation": e1.operation,
        "decision": e1.decision,
        "risk_level": e1.risk_level,
        "counts_by_category": dict(e1.counts_by_category),
        "counts_by_type": dict(e1.counts_by_type),
        "duration_ms": e1.duration_ms,
        "metadata": dict(e1.metadata),
        "prev_hash": e1.prev_hash,
    }
    expected_e1_hash = hashlib.sha256(
        json.dumps(
            expected_e1_payload, ensure_ascii=False, sort_keys=True, separators=(",", ":")
        ).encode("utf-8")
    ).hexdigest()
    assert e1.entry_hash == expected_e1_hash
    assert e2.seq == 2
    assert e2.prev_hash == e1.entry_hash
    assert e2.entry_hash != e1.entry_hash
    assert chain.verify() == (True, None)
    assert [e.seq for e in chain.recent_events(limit=1)] == [2]
    assert [e.seq for e in chain.recent_events(limit=10)] == [1, 2]


def test_file_persistence_and_restart_continuation(tmp_path: Path) -> None:
    audit_file = tmp_path / "audit" / "events.jsonl"

    chain1 = AuditChain(path=audit_file)
    assert chain1.verify() == (True, None)

    e1 = chain1.record(
        session_id="s1",
        operation="proxy.chat",
        decision=Decision.ALLOW,
        risk_level=RiskLevel.LOW,
        counts_by_category={},
        counts_by_type={},
        duration_ms=10,
    )
    e2 = chain1.record(
        session_id="s1",
        operation="proxy.chat",
        decision=Decision.BLOCK,
        risk_level=RiskLevel.CRITICAL,
        counts_by_category={"untrusted_instruction": 1},
        counts_by_type={"PROMPT_INJECTION": 1},
        duration_ms=18,
    )

    # Simulate process restart with a fresh AuditChain instance pointing at the same file.
    chain2 = AuditChain(path=audit_file)
    e3 = chain2.record(
        session_id="s2",
        operation="mcp.analyze",
        decision=Decision.ALLOW_WITH_TRANSFORM,
        risk_level=RiskLevel.HIGH,
        counts_by_category={"secret": 1, "pii": 1},
        counts_by_type={"GITHUB_TOKEN": 1, "EMAIL": 1},
        duration_ms=42,
    )

    assert e3.seq == 3
    assert e3.prev_hash == e2.entry_hash
    assert e1.seq == 1
    assert chain2.verify() == (True, None)
    assert verify_audit_file(audit_file) == (True, None)
    assert [e.seq for e in chain2.recent_events(limit=10)] == [1, 2, 3]


def _make_populated_audit_file(path: Path) -> Path:
    chain = AuditChain(path=path)
    for i in range(4):
        chain.record(
            session_id=f"sess-{i % 2}",
            operation="proxy.chat",
            decision=Decision.BLOCK if i == 2 else Decision.ALLOW_WITH_TRANSFORM,
            risk_level=RiskLevel.HIGH if i == 2 else RiskLevel.MEDIUM,
            counts_by_category={"pii": 1},
            counts_by_type={"EMAIL": 1},
            duration_ms=15 + i * 5,
            metadata={"turn": i + 1},
        )
    assert verify_audit_file(path) == (True, None)
    return path


def test_tamper_detection_modified_field(tmp_path: Path) -> None:
    audit_file = _make_populated_audit_file(tmp_path / "mod.jsonl")
    lines = audit_file.read_text(encoding="utf-8").splitlines()
    rec = json.loads(lines[2])
    rec["decision"] = "ALLOW"  # Cover up a BLOCK decision!
    lines[2] = json.dumps(rec, sort_keys=True, separators=(",", ":"))
    audit_file.write_text("\n".join(lines) + "\n", encoding="utf-8")

    ok, reason = verify_audit_file(audit_file)
    assert not ok
    assert reason is not None
    assert "line 3" in reason
    assert "seq=3" in reason

    # Re-opening AuditChain and calling verify() must also report tamper (not crash).
    reopened = AuditChain(path=audit_file)
    ok2, reason2 = reopened.verify()
    assert not ok2
    assert reason2 is not None


def test_tamper_detection_deleted_middle_line(tmp_path: Path) -> None:
    audit_file = _make_populated_audit_file(tmp_path / "del_mid.jsonl")
    lines = audit_file.read_text(encoding="utf-8").splitlines()
    del lines[1]  # Delete seq=2
    audit_file.write_text("\n".join(lines) + "\n", encoding="utf-8")

    ok, reason = verify_audit_file(audit_file)
    assert not ok
    assert reason is not None
    assert "line 2" in reason


def test_tamper_detection_deleted_first_line(tmp_path: Path) -> None:
    audit_file = _make_populated_audit_file(tmp_path / "del_first.jsonl")
    lines = audit_file.read_text(encoding="utf-8").splitlines()
    del lines[0]
    audit_file.write_text("\n".join(lines) + "\n", encoding="utf-8")

    ok, reason = verify_audit_file(audit_file)
    assert not ok
    assert reason is not None
    assert "line 1" in reason


def test_tamper_detection_swapped_lines(tmp_path: Path) -> None:
    audit_file = _make_populated_audit_file(tmp_path / "swap.jsonl")
    lines = audit_file.read_text(encoding="utf-8").splitlines()
    lines[1], lines[2] = lines[2], lines[1]
    audit_file.write_text("\n".join(lines) + "\n", encoding="utf-8")

    ok, reason = verify_audit_file(audit_file)
    assert not ok
    assert reason is not None
    assert "line 2" in reason


def test_tamper_detection_appended_fake_hash_and_extra_field(tmp_path: Path) -> None:
    audit_file = _make_populated_audit_file(tmp_path / "fake.jsonl")
    lines = audit_file.read_text(encoding="utf-8").splitlines()
    last = json.loads(lines[-1])
    forged = dict(last)
    forged["seq"] = last["seq"] + 1
    forged["prev_hash"] = last["entry_hash"]
    forged["entry_hash"] = "f" * 64
    lines.append(json.dumps(forged, sort_keys=True, separators=(",", ":")))
    audit_file.write_text("\n".join(lines) + "\n", encoding="utf-8")

    ok, reason = verify_audit_file(audit_file)
    assert not ok
    assert reason is not None
    assert "line 5" in reason
    assert "seq=5" in reason

    # Extra unhashed top-level field injected into a valid entry must be rejected.
    audit_file2 = _make_populated_audit_file(tmp_path / "extra.jsonl")
    lines2 = audit_file2.read_text(encoding="utf-8").splitlines()
    rec = json.loads(lines2[0])
    rec["injected_extra"] = "sneaky"
    lines2[0] = json.dumps(rec, sort_keys=True, separators=(",", ":"))
    audit_file2.write_text("\n".join(lines2) + "\n", encoding="utf-8")

    ok2, reason2 = verify_audit_file(audit_file2)
    assert not ok2
    assert reason2 is not None
    assert "line 1" in reason2


def test_tamper_detection_inserted_line_corrupt_json_and_missing_file(tmp_path: Path) -> None:
    # Inserted duplicate line in middle
    audit_file = _make_populated_audit_file(tmp_path / "insert.jsonl")
    lines = audit_file.read_text(encoding="utf-8").splitlines()
    lines.insert(2, lines[1])
    audit_file.write_text("\n".join(lines) + "\n", encoding="utf-8")
    ok, reason = verify_audit_file(audit_file)
    assert not ok and reason is not None and "line 3" in reason

    # Corrupted/truncated JSON line
    corrupt_file = _make_populated_audit_file(tmp_path / "corrupt.jsonl")
    lines = corrupt_file.read_text(encoding="utf-8").splitlines()
    lines[1] = '{"seq":2,"broken":'
    corrupt_file.write_text("\n".join(lines) + "\n", encoding="utf-8")
    ok2, reason2 = verify_audit_file(corrupt_file)
    assert not ok2 and reason2 is not None and "line 2" in reason2

    # Nonexistent file
    ok3, reason3 = verify_audit_file(tmp_path / "does_not_exist.jsonl")
    assert not ok3 and reason3 is not None


def test_zero_secret_metadata_guard(tmp_path: Path) -> None:
    audit_file = tmp_path / "safe_meta.jsonl"
    chain = AuditChain(path=audit_file)

    raw_openai = "sk-pr" "oj-1234567890abcdefghijklmnop"
    raw_github = "ghp_A" "BCDEFGHIJKLMNOPQRSTUVWXYZ123456"
    raw_aws = "AKIAI" "OSFODNN7EXAMPLE"
    raw_pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA..."
    raw_db = "postgres://admin:S3cr3tP4ss@db.internal:5432/prod"
    raw_pw = "my-super-password"
    sha_hex = "a" * 64

    event = chain.record(
        session_id="sess-guard",
        operation="proxy.chat",
        decision=Decision.ALLOW_WITH_TRANSFORM,
        risk_level=RiskLevel.HIGH,
        counts_by_category={"secret": 5},
        counts_by_type={"API_KEY": 5},
        duration_ms=22,
        metadata={
            # Legitimate operational metadata must remain intact:
            "model": "gpt-4.1",
            "endpoint": "/v1/chat/completions",
            "status_code": 200,
            "stream": True,
            "secret_count": 5,
            "prompt_tokens": 312,
            "secret_action": "redact",
            "payload_sha256": sha_hex,
            # Accidental raw secrets MUST be scrubbed:
            "note": f"leaked {raw_openai}",
            "nested": {"gh": raw_github, "aws": raw_aws, "items": [raw_pem, raw_db]},
            "password": raw_pw,
            "api_key": "short-key-val",
        },
    )

    assert event.metadata["model"] == "gpt-4.1"
    assert event.metadata["endpoint"] == "/v1/chat/completions"
    assert event.metadata["status_code"] == 200
    assert event.metadata["stream"] is True
    assert event.metadata["secret_count"] == 5
    assert event.metadata["prompt_tokens"] == 312
    assert event.metadata["secret_action"] == "redact"
    assert event.metadata["payload_sha256"] == sha_hex

    assert event.metadata["note"] == REDACTED_METADATA_VALUE
    assert event.metadata["nested"]["gh"] == REDACTED_METADATA_VALUE
    assert event.metadata["nested"]["aws"] == REDACTED_METADATA_VALUE
    assert event.metadata["nested"]["items"] == [REDACTED_METADATA_VALUE, REDACTED_METADATA_VALUE]
    assert event.metadata["password"] == REDACTED_METADATA_VALUE
    assert event.metadata["api_key"] == REDACTED_METADATA_VALUE

    disk_content = audit_file.read_text(encoding="utf-8")
    for forbidden in (raw_openai, raw_github, raw_aws, "BEGIN RSA PRIVATE KEY", "S3cr3tP4ss", raw_pw):
        assert forbidden not in disk_content

    assert chain.verify() == (True, None)

    # Non-primitive metadata objects must be refused.
    with pytest.raises(ValueError):
        chain.record(
            session_id="sess-guard",
            operation="proxy.chat",
            decision=Decision.ALLOW,
            risk_level=RiskLevel.LOW,
            counts_by_category={},
            counts_by_type={},
            duration_ms=1,
            metadata={"bad": object()},
        )
    with pytest.raises(ValueError):
        chain.record(
            session_id="sess-guard",
            operation="proxy.chat",
            decision=Decision.ALLOW,
            risk_level=RiskLevel.LOW,
            counts_by_category={},
            counts_by_type={},
            duration_ms=1,
            metadata={"nan_val": float("nan")},
        )


def test_audit_chain_thread_safety(tmp_path: Path) -> None:
    audit_file = tmp_path / "concurrent.jsonl"
    chain = AuditChain(path=audit_file)

    def write_event(idx: int) -> int:
        ev = chain.record(
            session_id=f"sess-{idx % 5}",
            operation="proxy.chat",
            decision=Decision.ALLOW_WITH_TRANSFORM,
            risk_level=RiskLevel.LOW,
            counts_by_category={"pii": 1},
            counts_by_type={"EMAIL": 1},
            duration_ms=5 + (idx % 20),
            metadata={"worker_idx": idx},
        )
        return ev.seq

    with ThreadPoolExecutor(max_workers=8) as pool:
        seqs = list(pool.map(write_event, range(40)))

    assert sorted(seqs) == list(range(1, 41))
    assert chain.verify() == (True, None)
    assert verify_audit_file(audit_file) == (True, None)


def test_compliance_report_and_markdown_rendering(tmp_path: Path) -> None:
    audit_file = tmp_path / "report.jsonl"
    chain = AuditChain(path=audit_file)

    specs = [
        ("s1", "proxy.chat", Decision.ALLOW, RiskLevel.LOW, {}, {}, 10),
        ("s1", "proxy.chat", Decision.ALLOW_WITH_TRANSFORM, RiskLevel.MEDIUM, {"pii": 2}, {"EMAIL": 2}, 20),
        (
            "s2",
            "proxy.chat",
            Decision.REQUIRE_CONFIRMATION,
            RiskLevel.HIGH,
            {"secret": 1, "pii": 1},
            {"API_KEY": 1, "PHONE": 1},
            30,
        ),
        (
            "s3",
            "mcp.analyze",
            Decision.BLOCK,
            RiskLevel.CRITICAL,
            {"untrusted_instruction": 1},
            {"PROMPT_INJECTION": 1},
            100,
        ),
    ]
    for sid, op, dec, risk, by_cat, by_type, dur in specs:
        chain.record(
            session_id=sid,
            operation=op,
            decision=dec,
            risk_level=risk,
            counts_by_category=by_cat,
            counts_by_type=by_type,
            duration_ms=dur,
        )

    # Generate from Path and from Sequence[AuditEvent] — must produce identical reports.
    report_from_path = generate_compliance_report(audit_file)
    report_from_events = generate_compliance_report(chain.recent_events(limit=100))
    assert report_from_path == report_from_events

    assert report_from_path["total_operations"] == 4
    assert report_from_path["chain_integrity"] == "VERIFIED"
    assert report_from_path["chain_valid"] is True
    assert report_from_path["integrity_error"] is None
    assert report_from_path["decision_breakdown"] == {
        "ALLOW": 1,
        "ALLOW_WITH_TRANSFORM": 1,
        "REQUIRE_CONFIRMATION": 1,
        "BLOCK": 1,
    }
    assert report_from_path["risk_level_breakdown"] == {
        "LOW": 1,
        "MEDIUM": 1,
        "HIGH": 1,
        "CRITICAL": 1,
    }
    assert report_from_path["detections_by_category"] == {
        "pii": 3,
        "secret": 1,
        "untrusted_instruction": 1,
    }
    assert report_from_path["detections_by_type"] == {
        "API_KEY": 1,
        "EMAIL": 2,
        "PHONE": 1,
        "PROMPT_INJECTION": 1,
    }
    assert report_from_path["total_detections"] == 5
    assert report_from_path["active_session_count"] == 3
    assert report_from_path["latency_ms"]["p50"] == 25.0
    assert report_from_path["latency_ms"]["p95"] == 89.5
    assert report_from_path["latency_ms"]["max"] == 100
    assert report_from_path["time_range"]["start"] is not None
    assert report_from_path["time_range"]["end"] is not None

    md = render_compliance_markdown(report_from_path)
    assert "# AI Airlock v2 Compliance Report" in md
    assert "`VERIFIED`" in md
    assert "`ALLOW_WITH_TRANSFORM`" in md
    assert "`BLOCK`" in md
    assert "`PROMPT_INJECTION`" in md
    assert "p50=25.0" in md

    # Tampered file produces TAMPERED status in both dict and Markdown.
    lines = audit_file.read_text(encoding="utf-8").splitlines()
    rec = json.loads(lines[0])
    rec["duration_ms"] = 999
    lines[0] = json.dumps(rec, sort_keys=True, separators=(",", ":"))
    audit_file.write_text("\n".join(lines) + "\n", encoding="utf-8")

    tampered_report = generate_compliance_report(audit_file)
    assert tampered_report["chain_integrity"] == "TAMPERED"
    assert tampered_report["chain_valid"] is False
    assert tampered_report["integrity_error"] is not None
    tampered_md = render_compliance_markdown(tampered_report)
    assert "`TAMPERED`" in tampered_md
    assert "Integrity Alert" in tampered_md

    # Empty event list report works cleanly.
    empty_report = generate_compliance_report([])
    assert empty_report["total_operations"] == 0
    assert empty_report["chain_integrity"] == "VERIFIED"
    assert empty_report["time_range"] == {"start": None, "end": None}
    empty_md = render_compliance_markdown(empty_report)
    assert "_No sensitive detections recorded._" in empty_md
