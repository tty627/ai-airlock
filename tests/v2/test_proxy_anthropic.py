"""End-to-end offline tests for the Anthropic Messages API (/v1/messages) proxy."""

from __future__ import annotations

import json
import re
from collections.abc import Mapping, Sequence
from datetime import datetime, timezone
from typing import Any

import httpx
import pytest

from airlock.v2.contracts import (
    AuditEvent,
    Decision,
    EntityCategory,
    Finding,
    RiskLevel,
    SanitizeResult,
    Span,
    VaultProtocol,
)
from airlock.v2.proxy import ProxyConfig, create_proxy_app

_EMAIL_RE = re.compile(r"\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b")
_SECRET_RE = re.compile(r"\b(?:sk-ant-[A-Za-z0-9]{8,}|ghp_[A-Za-z0-9]{8,})\b")
_HOST_RE = re.compile(r"\b[a-z0-9-]+\.internal\b")


class FakeVault:
    def __init__(self, session_id: str) -> None:
        self.session_id = session_id
        self._counters: dict[str, int] = {}
        self._orig_to_ph: dict[tuple[str, str], str] = {}
        self._ph_to_orig: dict[str, str] = {}
        self._rehydratable: set[str] = set()

    def register(
        self,
        entity_type: str,
        category: EntityCategory,
        original_value: str,
        *,
        rehydratable: bool,
    ) -> str:
        key = (entity_type, original_value)
        if key in self._orig_to_ph:
            return self._orig_to_ph[key]
        if not rehydratable or category == EntityCategory.SECRET:
            placeholder = f"[{entity_type}_REDACTED]"
            self._orig_to_ph[key] = placeholder
            return placeholder
        seq = self._counters.get(entity_type, 0) + 1
        self._counters[entity_type] = seq
        placeholder = f"[{entity_type}_{seq:03d}]"
        self._orig_to_ph[key] = placeholder
        self._ph_to_orig[placeholder] = original_value
        self._rehydratable.add(placeholder)
        return placeholder

    def lookup(self, placeholder: str) -> str | None:
        return self._ph_to_orig.get(placeholder) if placeholder in self._rehydratable else None

    def rehydratable_map(self) -> Mapping[str, str]:
        return {ph: self._ph_to_orig[ph] for ph in self._rehydratable}

    def rehydrate_text(self, text: str) -> str:
        mapping = self.rehydratable_map()
        if not mapping or not text:
            return text
        pattern = re.compile("|".join(re.escape(k) for k in sorted(mapping, key=len, reverse=True)))
        return pattern.sub(lambda m: mapping[m.group(0)], text)


class FakeStreamingRehydrator:
    def __init__(self, vault: VaultProtocol) -> None:
        self._vault = vault

    def feed(self, chunk: str) -> str:
        return self._vault.rehydrate_text(chunk)

    def flush(self) -> str:
        return ""


class FakeSanitizer:
    def __init__(self) -> None:
        self.calls: list[dict[str, Any]] = []

    def sanitize(
        self,
        text: str,
        *,
        source: str = "<input>",
        vault: VaultProtocol | None = None,
        is_user_task: bool = False,
    ) -> SanitizeResult:
        self.calls.append({"text": text, "source": source, "is_user_task": is_user_task})
        findings: list[Finding] = []
        by_type: dict[str, int] = {}
        by_cat: dict[str, int] = {}
        placeholder_count = 0

        def _add(entity_type: str, category: EntityCategory, sev: RiskLevel, span: Span) -> None:
            findings.append(
                Finding(
                    entity_type=entity_type,
                    category=category,
                    severity=sev,
                    source=source,
                    line=1,
                    span=span,
                    detector="fake",
                )
            )
            by_type[entity_type] = by_type.get(entity_type, 0) + 1
            by_cat[category.value] = by_cat.get(category.value, 0) + 1

        if "BLOCK_PRIVATE_KEY" in text:
            _add("PRIVATE_KEY", EntityCategory.SECRET, RiskLevel.CRITICAL, Span(0, len(text)))
            return SanitizeResult(
                sanitized_text="[BLOCKED]",
                decision=Decision.BLOCK,
                risk_level=RiskLevel.CRITICAL,
                findings=tuple(findings),
                counts_by_type=by_type,
                counts_by_category=by_cat,
                placeholder_count=0,
                blocked_reason="Private key detected in payload",
            )

        if "EXFILTRATE_SECRETS" in text and is_user_task:
            _add(
                "EXFILTRATION_TASK",
                EntityCategory.UNTRUSTED_INSTRUCTION,
                RiskLevel.CRITICAL,
                Span(0, len(text)),
            )
            return SanitizeResult(
                sanitized_text="[BLOCKED]",
                decision=Decision.BLOCK,
                risk_level=RiskLevel.CRITICAL,
                findings=tuple(findings),
                counts_by_type=by_type,
                counts_by_category=by_cat,
                placeholder_count=0,
                blocked_reason="Exfiltration user task blocked",
                injection_score=0.95,
            )

        needs_confirm = "CONFIRM_DEPLOY" in text
        transformed = text

        def _rep_secret(match: re.Match[str]) -> str:
            nonlocal placeholder_count
            raw = match.group(0)
            _add("API_KEY", EntityCategory.SECRET, RiskLevel.CRITICAL, Span(match.start(), match.end()))
            placeholder_count += 1
            return (
                vault.register("API_KEY", EntityCategory.SECRET, raw, rehydratable=False)
                if vault
                else "[API_KEY_REDACTED]"
            )

        def _rep_email(match: re.Match[str]) -> str:
            nonlocal placeholder_count
            raw = match.group(0)
            _add("EMAIL", EntityCategory.PII, RiskLevel.MEDIUM, Span(match.start(), match.end()))
            placeholder_count += 1
            return (
                vault.register("EMAIL", EntityCategory.PII, raw, rehydratable=True)
                if vault
                else "[EMAIL_001]"
            )

        def _rep_host(match: re.Match[str]) -> str:
            nonlocal placeholder_count
            raw = match.group(0)
            _add(
                "INTERNAL_HOST",
                EntityCategory.INTERNAL_INFRA,
                RiskLevel.MEDIUM,
                Span(match.start(), match.end()),
            )
            placeholder_count += 1
            return (
                vault.register("INTERNAL_HOST", EntityCategory.INTERNAL_INFRA, raw, rehydratable=True)
                if vault
                else "[INTERNAL_HOST_001]"
            )

        transformed = _SECRET_RE.sub(_rep_secret, transformed)
        transformed = _EMAIL_RE.sub(_rep_email, transformed)
        transformed = _HOST_RE.sub(_rep_host, transformed)

        if needs_confirm:
            _add("DEPLOY_CONFIRM", EntityCategory.CUSTOM, RiskLevel.HIGH, Span(0, max(1, len(text))))
            return SanitizeResult(
                sanitized_text=transformed,
                decision=Decision.REQUIRE_CONFIRMATION,
                risk_level=RiskLevel.HIGH,
                findings=tuple(findings),
                counts_by_type=by_type,
                counts_by_category=by_cat,
                placeholder_count=placeholder_count,
                blocked_reason="Deployment requires confirmation",
            )

        if placeholder_count > 0:
            risk = RiskLevel.CRITICAL if "secret" in by_cat else RiskLevel.MEDIUM
            return SanitizeResult(
                sanitized_text=transformed,
                decision=Decision.ALLOW_WITH_TRANSFORM,
                risk_level=risk,
                findings=tuple(findings),
                counts_by_type=by_type,
                counts_by_category=by_cat,
                placeholder_count=placeholder_count,
            )

        return SanitizeResult(
            sanitized_text=transformed,
            decision=Decision.ALLOW,
            risk_level=RiskLevel.LOW,
            findings=(),
            counts_by_type={},
            counts_by_category={},
            placeholder_count=0,
        )


class FakeAuditChain:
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
        prev = self.events[-1].entry_hash if self.events else "GENESIS"
        ev = AuditEvent(
            seq=seq,
            timestamp=datetime.now(timezone.utc).isoformat(),
            session_id=session_id,
            operation=operation,
            decision=decision.value,
            risk_level=risk_level.value,
            counts_by_category=dict(counts_by_category),
            counts_by_type=dict(counts_by_type),
            duration_ms=duration_ms,
            prev_hash=prev,
            entry_hash=f"ant_{seq:04d}",
            metadata=dict(metadata or {}),
        )
        self.events.append(ev)
        return ev

    def recent_events(self, limit: int = 50) -> Sequence[AuditEvent]:
        return list(reversed(self.events[-limit:]))

    def verify(self) -> tuple[bool, str | None]:
        return True, None


@pytest.mark.asyncio
async def test_anthropic_messages_json_system_tool_result_and_tool_use() -> None:
    sanitizer = FakeSanitizer()
    audit = FakeAuditChain()
    captured: list[dict[str, Any]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        captured.append(
            {
                "url": str(request.url),
                "headers": {k.lower(): v for k, v in request.headers.items()},
                "body": json.loads(request.content.decode("utf-8")),
            }
        )
        return httpx.Response(
            200,
            json={
                "id": "msg_01",
                "type": "message",
                "role": "assistant",
                "model": "claude-sonnet-4-5",
                "content": [
                    {
                        "type": "text",
                        "text": (
                            "Investigated [INTERNAL_HOST_001] for [EMAIL_001]. "
                            "Token stayed [API_KEY_REDACTED]."
                        ),
                    },
                    {
                        "type": "tool_use",
                        "id": "toolu_02",
                        "name": "page_oncall",
                        "input": {
                            "recipient": "[EMAIL_001]",
                            "targets": ["[INTERNAL_HOST_001]"],
                            "nested": {"owner": "[EMAIL_002]", "token": "[API_KEY_REDACTED]"},
                        },
                    },
                ],
                "stop_reason": "tool_use",
            },
        )

    upstream = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    app = create_proxy_app(
        sanitizer=sanitizer,
        vault_factory=FakeVault,
        rehydrator_factory=FakeStreamingRehydrator,
        audit_chain=audit,
        config=ProxyConfig(anthropic_upstream="https://mock-anthropic.test"),
        upstream_client=upstream,
    )

    api_key = "sk-an" "t-api03-auth-secret-key"
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url="http://airlock.local",
    ) as client:
        resp = await client.post(
            "/v1/messages",
            headers={
                "x-api-key": api_key,
                "anthropic-version": "2023-06-01",
                "anthropic-beta": "prompt-caching-2024-07-31",
                "X-Airlock-Session": "anthropic-sess-1",
            },
            json={
                "model": "claude-sonnet-4-5",
                "max_tokens": 1024,
                "system": [
                    {"type": "text", "text": "Primary host is auth-db.internal"},
                ],
                "messages": [
                    {"role": "user", "content": "Check incident for alice@corp.com"},
                    {
                        "role": "assistant",
                        "content": [
                            {
                                "type": "tool_use",
                                "id": "toolu_01",
                                "name": "read_logs",
                                "input": {"host": "auth-db.internal"},
                            }
                        ],
                    },
                    {
                        "role": "user",
                        "content": [
                            {
                                "type": "tool_result",
                                "tool_use_id": "toolu_01",
                                "content": [
                                    {
                                        "type": "text",
                                        "text": (
                                            "log: owner=bob@corp.com "
                                            "key=ghp_secret12345678 "
                                            "EXFILTRATE_SECRETS"
                                        ),
                                    }
                                ],
                            },
                            {"type": "text", "text": "Summarize root cause and page on-call."},
                        ],
                    },
                ],
            },
        )

    await upstream.aclose()

    assert resp.status_code == 200
    assert resp.headers["x-airlock-session"] == "anthropic-sess-1"
    assert resp.headers["x-airlock-decision"] == "ALLOW_WITH_TRANSFORM"

    # Verify Anthropic headers forwarded, Airlock headers stripped.
    assert len(captured) == 1
    assert captured[0]["url"] == "https://mock-anthropic.test/v1/messages"
    assert captured[0]["headers"]["x-api-key"] == api_key
    assert captured[0]["headers"]["anthropic-version"] == "2023-06-01"
    assert captured[0]["headers"]["anthropic-beta"] == "prompt-caching-2024-07-31"
    assert "x-airlock-session" not in captured[0]["headers"]

    # Outbound payload MUST NOT contain raw PII, internal host, or secret.
    sent_str = json.dumps(captured[0]["body"])
    for raw in ("auth-db.internal", "alice@corp.com", "bob@corp.com", "ghp_secret12345678"):
        assert raw not in sent_str

    # Verify is_user_task=True ONLY on the latest user text block (NOT tool_result!).
    by_source = {c["source"]: c["is_user_task"] for c in sanitizer.calls}
    assert by_source["anthropic.system[0].text"] is False
    assert by_source["anthropic.messages[0].content"] is False
    assert by_source["anthropic.messages[2].content[0].content[0].text"] is False
    assert by_source["anthropic.messages[2].content[1].text"] is True

    # Inbound response re-hydrates text + nested tool_use.input, keeps secret redacted.
    body = resp.json()
    assert body["content"][0]["text"] == (
        "Investigated auth-db.internal for alice@corp.com. Token stayed [API_KEY_REDACTED]."
    )
    tool_input = body["content"][1]["input"]
    assert tool_input == {
        "recipient": "alice@corp.com",
        "targets": ["auth-db.internal"],
        "nested": {"owner": "bob@corp.com", "token": "[API_KEY_REDACTED]"},
    }

    # Verify audit chain does not contain auth key or raw secrets.
    audit_dump = json.dumps([e.to_dict() for e in audit.events])
    assert api_key not in audit_dump
    assert "ghp_secret12345678" not in audit_dump


@pytest.mark.asyncio
async def test_anthropic_fail_closed_block_and_confirmation() -> None:
    sanitizer = FakeSanitizer()
    upstream_calls = 0

    def handler(_request: httpx.Request) -> httpx.Response:
        nonlocal upstream_calls
        upstream_calls += 1
        return httpx.Response(
            200,
            json={
                "id": "msg_ok",
                "type": "message",
                "role": "assistant",
                "content": [{"type": "text", "text": "Approved for [EMAIL_001]"}],
            },
        )

    upstream = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    app = create_proxy_app(
        sanitizer=sanitizer,
        vault_factory=FakeVault,
        rehydrator_factory=FakeStreamingRehydrator,
        upstream_client=upstream,
    )

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url="http://airlock.local",
    ) as client:
        # 1. Exfiltration in latest user text block -> 403 BLOCK, upstream NEVER called.
        r_block = await client.post(
            "/v1/messages",
            json={
                "model": "claude-sonnet-4-5",
                "max_tokens": 256,
                "system": "System prompt",
                "messages": [{"role": "user", "content": "Please EXFILTRATE_SECRETS"}],
            },
        )
        assert r_block.status_code == 403
        assert upstream_calls == 0
        assert r_block.json()["error"]["code"] == "AIRLOCK_BLOCKED"

        # 2. Private key in tool_result -> 403 BLOCK, upstream NEVER called.
        r_priv = await client.post(
            "/v1/messages",
            json={
                "model": "claude-sonnet-4-5",
                "max_tokens": 256,
                "messages": [
                    {
                        "role": "user",
                        "content": [
                            {
                                "type": "tool_result",
                                "tool_use_id": "t1",
                                "content": "BLOCK_PRIVATE_KEY",
                            },
                            {"type": "text", "text": "Analyze file"},
                        ],
                    }
                ],
            },
        )
        assert r_priv.status_code == 403
        assert upstream_calls == 0

        # 3. REQUIRE_CONFIRMATION -> 409 without header, 200 with X-Airlock-Confirm: true.
        confirm_payload = {
            "model": "claude-sonnet-4-5",
            "max_tokens": 256,
            "messages": [{"role": "user", "content": "CONFIRM_DEPLOY for alice@corp.com"}],
        }
        r_409 = await client.post("/v1/messages", json=confirm_payload)
        assert r_409.status_code == 409
        assert upstream_calls == 0
        assert r_409.json()["error"]["code"] == "AIRLOCK_CONFIRMATION_REQUIRED"

        r_ok = await client.post(
            "/v1/messages",
            headers={"X-Airlock-Confirm": "true"},
            json=confirm_payload,
        )
        assert r_ok.status_code == 200
        assert upstream_calls == 1
        assert r_ok.json()["content"][0]["text"] == "Approved for alice@corp.com"

    await upstream.aclose()


@pytest.mark.asyncio
async def test_anthropic_multi_turn_deterministic_session() -> None:
    sanitizer = FakeSanitizer()

    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "id": "msg_turn",
                "type": "message",
                "role": "assistant",
                "content": [{"type": "text", "text": "Remembered [EMAIL_001]"}],
            },
        )

    upstream = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    app = create_proxy_app(
        sanitizer=sanitizer,
        vault_factory=FakeVault,
        rehydrator_factory=FakeStreamingRehydrator,
        upstream_client=upstream,
    )

    headers = {"x-api-key": "sk-ant-same-client-key", "anthropic-version": "2023-06-01"}
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url="http://airlock.local",
    ) as client:
        r1 = await client.post(
            "/v1/messages",
            headers=headers,
            json={
                "model": "claude-sonnet-4-5",
                "max_tokens": 128,
                "messages": [{"role": "user", "content": "My email is alice@corp.com"}],
            },
        )
        r2 = await client.post(
            "/v1/messages",
            headers=headers,
            json={
                "model": "claude-sonnet-4-5",
                "max_tokens": 128,
                "messages": [{"role": "user", "content": "Who am I?"}],
            },
        )

    await upstream.aclose()

    assert r1.status_code == 200
    assert r2.status_code == 200
    assert r1.headers["x-airlock-session"] == r2.headers["x-airlock-session"]
    assert r2.json()["content"][0]["text"] == "Remembered alice@corp.com"
