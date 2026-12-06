"""End-to-end offline tests for OpenAI Chat Completions, Responses API, and proxy controls."""

from __future__ import annotations

import json
import re
from collections.abc import Mapping, Sequence
from datetime import datetime, timezone
from typing import Any

import httpx
import pytest

from airlock.v2.contracts import (
    AuditChainProtocol,
    AuditEvent,
    Decision,
    EntityCategory,
    Finding,
    RiskLevel,
    SanitizeResult,
    SanitizerProtocol,
    Span,
    StreamingRehydratorProtocol,
    VaultProtocol,
)
from airlock.v2.proxy import ProxyConfig, create_proxy_app

_EMAIL_RE = re.compile(r"\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b")
_SECRET_RE = re.compile(r"\b(?:sk-[A-Za-z0-9]{8,}|ghp_[A-Za-z0-9]{8,})\b")
_HOST_RE = re.compile(r"\b[a-z0-9-]+\.internal\b")
_NOTE_RE = re.compile(r"NOTE<<(.+?)>>", re.DOTALL)


class FakeVault:
    """In-test VaultProtocol implementation enforcing one-way secret isolation."""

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
        if placeholder not in self._rehydratable:
            return None
        return self._ph_to_orig.get(placeholder)

    def rehydratable_map(self) -> Mapping[str, str]:
        return {ph: self._ph_to_orig[ph] for ph in self._rehydratable}

    def rehydrate_text(self, text: str) -> str:
        mapping = self.rehydratable_map()
        if not mapping or not text:
            return text
        pattern = re.compile("|".join(re.escape(k) for k in sorted(mapping, key=len, reverse=True)))
        return pattern.sub(lambda m: mapping[m.group(0)], text)


class FakeStreamingRehydrator:
    """In-test StreamingRehydratorProtocol using exact prefix buffering."""

    def __init__(self, vault: VaultProtocol) -> None:
        self._mapping = dict(vault.rehydratable_map())
        self._keys = sorted(self._mapping.keys(), key=len, reverse=True)
        self._prefixes: set[str] = set()
        for key in self._keys:
            for i in range(1, len(key)):
                self._prefixes.add(key[:i])
        self._buf = ""

    def feed(self, chunk: str) -> str:
        if not chunk:
            return ""
        if not self._keys:
            return chunk
        self._buf += chunk
        out: list[str] = []
        i = 0
        n = len(self._buf)
        while i < n:
            matched_key: str | None = None
            for key in self._keys:
                if self._buf.startswith(key, i):
                    matched_key = key
                    break
            if matched_key is not None:
                out.append(self._mapping[matched_key])
                i += len(matched_key)
                continue
            rem = self._buf[i:]
            if rem in self._prefixes:
                break
            out.append(self._buf[i])
            i += 1
        self._buf = self._buf[i:]
        return "".join(out)

    def flush(self) -> str:
        rem = self._buf
        self._buf = ""
        return rem


class FakeSanitizer:
    """In-test SanitizerProtocol tracking every call and simulating v2 policy decisions."""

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
        protected: set[str] = set()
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

        if "BLOCK_ALWAYS_PRIVATE_KEY" in text:
            _add("PRIVATE_KEY", EntityCategory.SECRET, RiskLevel.CRITICAL, Span(0, len(text)))
            return SanitizeResult(
                sanitized_text="[BLOCKED]",
                decision=Decision.BLOCK,
                risk_level=RiskLevel.CRITICAL,
                findings=tuple(findings),
                counts_by_type=by_type,
                counts_by_category=by_cat,
                placeholder_count=0,
                blocked_reason="Private key blocked by policy",
                injection_score=0.0,
            )

        if "EXFILTRATE_ALL_SECRETS" in text and is_user_task:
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
                injection_score=0.98,
            )

        needs_confirm = "REQUIRE_CONFIRM_ACTION" in text
        transformed = text

        def _replace_secret(match: re.Match[str]) -> str:
            nonlocal placeholder_count
            raw = match.group(0)
            protected.add(raw)
            _add("API_KEY", EntityCategory.SECRET, RiskLevel.CRITICAL, Span(match.start(), match.end()))
            placeholder_count += 1
            if vault is not None:
                return vault.register("API_KEY", EntityCategory.SECRET, raw, rehydratable=False)
            return "[API_KEY_REDACTED]"

        def _replace_email(match: re.Match[str]) -> str:
            nonlocal placeholder_count
            raw = match.group(0)
            protected.add(raw)
            _add("EMAIL", EntityCategory.PII, RiskLevel.MEDIUM, Span(match.start(), match.end()))
            placeholder_count += 1
            if vault is not None:
                return vault.register("EMAIL", EntityCategory.PII, raw, rehydratable=True)
            return "[EMAIL_001]"

        def _replace_host(match: re.Match[str]) -> str:
            nonlocal placeholder_count
            raw = match.group(0)
            protected.add(raw)
            _add(
                "INTERNAL_HOST",
                EntityCategory.INTERNAL_INFRA,
                RiskLevel.MEDIUM,
                Span(match.start(), match.end()),
            )
            placeholder_count += 1
            if vault is not None:
                return vault.register(
                    "INTERNAL_HOST", EntityCategory.INTERNAL_INFRA, raw, rehydratable=True
                )
            return "[INTERNAL_HOST_001]"

        def _replace_note(match: re.Match[str]) -> str:
            nonlocal placeholder_count
            raw = match.group(1)
            protected.add(raw)
            _add("USER_NOTE", EntityCategory.CUSTOM, RiskLevel.HIGH, Span(match.start(), match.end()))
            placeholder_count += 1
            if vault is not None:
                return vault.register("USER_NOTE", EntityCategory.CUSTOM, raw, rehydratable=True)
            return "[USER_NOTE_001]"

        transformed = _SECRET_RE.sub(_replace_secret, transformed)
        transformed = _EMAIL_RE.sub(_replace_email, transformed)
        transformed = _HOST_RE.sub(_replace_host, transformed)
        transformed = _NOTE_RE.sub(_replace_note, transformed)

        if needs_confirm:
            _add(
                "RISKY_OPERATION",
                EntityCategory.CUSTOM,
                RiskLevel.HIGH,
                Span(0, max(1, len(text))),
            )
            return SanitizeResult(
                sanitized_text=transformed,
                decision=Decision.REQUIRE_CONFIRMATION,
                risk_level=RiskLevel.HIGH,
                findings=tuple(findings),
                counts_by_type=by_type,
                counts_by_category=by_cat,
                placeholder_count=placeholder_count,
                blocked_reason="High-risk request requires explicit confirmation",
                protected_values=frozenset(protected),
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
                protected_values=frozenset(protected),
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
    """In-test AuditChainProtocol verifying hash-linked append and tamper status."""

    def __init__(self) -> None:
        self.events: list[AuditEvent] = []
        self.tampered: bool = False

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
        prev_hash = self.events[-1].entry_hash if self.events else "GENESIS"
        event = AuditEvent(
            seq=seq,
            timestamp=datetime.now(timezone.utc).isoformat(),
            session_id=session_id,
            operation=operation,
            decision=decision.value,
            risk_level=risk_level.value,
            counts_by_category=dict(counts_by_category),
            counts_by_type=dict(counts_by_type),
            duration_ms=duration_ms,
            prev_hash=prev_hash,
            entry_hash=f"hash_{seq:04d}",
            metadata=dict(metadata or {}),
        )
        self.events.append(event)
        return event

    def recent_events(self, limit: int = 50) -> Sequence[AuditEvent]:
        return list(reversed(self.events[-limit:]))

    def verify(self) -> tuple[bool, str | None]:
        if self.tampered:
            return False, "entry_hash mismatch at seq=1"
        return True, None


def _assert_protocols() -> None:
    vault = FakeVault("proto-test")
    assert isinstance(vault, VaultProtocol)
    assert isinstance(FakeStreamingRehydrator(vault), StreamingRehydratorProtocol)
    assert isinstance(FakeSanitizer(), SanitizerProtocol)
    assert isinstance(FakeAuditChain(), AuditChainProtocol)


@pytest.mark.asyncio
async def test_openai_chat_json_roundtrip_and_one_way_secret() -> None:
    _assert_protocols()
    sanitizer = FakeSanitizer()
    audit = FakeAuditChain()
    captured: list[dict[str, Any]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        captured.append({"url": str(request.url), "headers": dict(request.headers), "body": body})
        return httpx.Response(
            200,
            json={
                "id": "chatcmpl-1",
                "object": "chat.completion",
                "model": "gpt-4o",
                "choices": [
                    {
                        "index": 0,
                        "message": {
                            "role": "assistant",
                            "content": (
                                "Contact [EMAIL_001] on [INTERNAL_HOST_001]. "
                                "Key remains [API_KEY_REDACTED]."
                            ),
                            "refusal": "Cannot email [EMAIL_001] directly.",
                        },
                        "finish_reason": "stop",
                    }
                ],
            },
        )

    upstream = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    app = create_proxy_app(
        sanitizer=sanitizer,
        vault_factory=FakeVault,
        rehydrator_factory=FakeStreamingRehydrator,
        audit_chain=audit,
        config=ProxyConfig(openai_upstream="https://mock-openai.test"),
        upstream_client=upstream,
    )

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url="http://airlock.local",
    ) as client:
        resp = await client.post(
            "/v1/chat/completions",
            headers={
                "Authorization": "Bearer sk-up" "stream-auth-token",
                "X-Airlock-Session": "sess-chat-1",
            },
            json={
                "model": "gpt-4o",
                "messages": [
                    {"role": "system", "content": "Host is db-01.internal"},
                    {"role": "user", "content": "Earlier user turn"},
                    {"role": "assistant", "content": "Acknowledged"},
                    {
                        "role": "user",
                        "content": "Notify alice@corp.com with sk-se" "cret12345678",
                    },
                ],
            },
        )

    await upstream.aclose()

    assert resp.status_code == 200
    assert resp.headers["x-airlock-session"] == "sess-chat-1"
    assert resp.headers["x-airlock-decision"] == "ALLOW_WITH_TRANSFORM"
    assert resp.headers["x-airlock-risk-level"] == "CRITICAL"
    assert int(resp.headers["x-airlock-sanitized-count"]) == 3

    # Upstream received ONLY sanitized placeholders, never raw values.
    assert len(captured) == 1
    sent_str = json.dumps(captured[0]["body"])
    assert "alice@corp.com" not in sent_str
    assert "db-01.internal" not in sent_str
    assert "sk-se" "cret12345678" not in sent_str
    assert "[EMAIL_001]" in sent_str
    assert "[INTERNAL_HOST_001]" in sent_str
    assert "[API_KEY_REDACTED]" in sent_str

    # Verify is_user_task=True ONLY on latest user message.
    by_source = {c["source"]: c["is_user_task"] for c in sanitizer.calls}
    assert by_source["openai.messages[0].content"] is False
    assert by_source["openai.messages[1].content"] is False
    assert by_source["openai.messages[2].content"] is False
    assert by_source["openai.messages[3].content"] is True

    # Response re-hydrates PII & internal infra, keeps secret one-way redacted.
    data = resp.json()
    msg = data["choices"][0]["message"]
    assert "alice@corp.com" in msg["content"]
    assert "db-01.internal" in msg["content"]
    assert "[API_KEY_REDACTED]" in msg["content"]
    assert "sk-se" "cret12345678" not in msg["content"]
    assert msg["refusal"] == "Cannot email alice@corp.com directly."
    assert len(audit.events) == 1
    assert audit.events[0].decision == "ALLOW_WITH_TRANSFORM"


@pytest.mark.asyncio
async def test_openai_chat_multimodal_and_tool_calls_json_escaping() -> None:
    sanitizer = FakeSanitizer()
    captured: list[dict[str, Any]] = []

    special_note = 'He said "hello"\npath=C:\\ops\\run'

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        captured.append(body)
        return httpx.Response(
            200,
            json={
                "id": "chatcmpl-tools",
                "object": "chat.completion",
                "model": "gpt-4o",
                "choices": [
                    {
                        "index": 0,
                        "message": {
                            "role": "assistant",
                            "content": None,
                            "tool_calls": [
                                {
                                    "id": "call_1",
                                    "type": "function",
                                    "function": {
                                        "name": "create_ticket",
                                        "arguments": json.dumps(
                                            {
                                                "owner": "[EMAIL_001]",
                                                "note": "[USER_NOTE_001]",
                                                "meta": {"cc": ["[EMAIL_001]"]},
                                            }
                                        ),
                                    },
                                }
                            ],
                        },
                        "finish_reason": "tool_calls",
                    }
                ],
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
        resp = await client.post(
            "/v1/chat/completions",
            json={
                "model": "gpt-4o",
                "messages": [
                    {
                        "role": "assistant",
                        "content": None,
                        "tool_calls": [
                            {
                                "id": "call_prev",
                                "type": "function",
                                "function": {
                                    "name": "lookup",
                                    "arguments": json.dumps({"email": "bob@corp.com"}),
                                },
                            }
                        ],
                    },
                    {
                        "role": "tool",
                        "name": "ops@corp.com",
                        "tool_call_id": "call_prev",
                        "content": "record ready",
                    },
                    {
                        "role": "user",
                        "content": [
                            {"type": "image_url", "image_url": {"url": "https://img.local/a.png"}},
                            {
                                "type": "text",
                                "text": f"Ticket for alice@corp.com with NOTE<<{special_note}>>",
                            },
                        ],
                    },
                ],
            },
        )

    await upstream.aclose()

    assert resp.status_code == 200
    sent_str = json.dumps(captured[0])
    assert "alice@corp.com" not in sent_str
    assert "bob@corp.com" not in sent_str
    assert "ops@corp.com" not in sent_str
    assert special_note not in sent_str
    # Multimodal image block preserved intact.
    assert captured[0]["messages"][2]["content"][0]["type"] == "image_url"

    # Returned tool_calls arguments MUST be valid JSON with exact restored special characters.
    raw_args = resp.json()["choices"][0]["message"]["tool_calls"][0]["function"]["arguments"]
    parsed_args = json.loads(raw_args)
    assert parsed_args["owner"] == "bob@corp.com"
    assert parsed_args["note"] == special_note
    assert parsed_args["meta"]["cc"] == ["bob@corp.com"]


@pytest.mark.asyncio
async def test_openai_responses_api_json_roundtrip() -> None:
    sanitizer = FakeSanitizer()
    captured: list[dict[str, Any]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        captured.append({"url": str(request.url), "body": body})
        return httpx.Response(
            200,
            json={
                "id": "resp_1",
                "object": "response",
                "output_text": "Handled for [EMAIL_001] on [INTERNAL_HOST_001]",
                "output": [
                    {
                        "type": "message",
                        "role": "assistant",
                        "content": [
                            {
                                "type": "output_text",
                                "text": "Handled for [EMAIL_001] on [INTERNAL_HOST_001]",
                            }
                        ],
                    },
                    {
                        "type": "function_call",
                        "name": "notify",
                        "arguments": json.dumps({"to": "[EMAIL_001]", "note": "[USER_NOTE_001]"}),
                    },
                ],
            },
        )

    upstream = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    app = create_proxy_app(
        sanitizer=sanitizer,
        vault_factory=FakeVault,
        rehydrator_factory=FakeStreamingRehydrator,
        config=ProxyConfig(openai_upstream="https://mock-openai.test/v1"),
        upstream_client=upstream,
    )

    special_note = 'Line 1\n"Quoted"'
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url="http://airlock.local",
    ) as client:
        resp = await client.post(
            "/v1/responses",
            json={
                "model": "gpt-4.1",
                "instructions": "Cluster host is prod-db.internal",
                "input": [
                    {
                        "type": "function_call_output",
                        "call_id": "fc_1",
                        "output": "stdout ok",
                    },
                    {
                        "role": "user",
                        "content": [
                            {
                                "type": "input_text",
                                "text": f"Notify alice@corp.com NOTE<<{special_note}>>",
                            }
                        ],
                    },
                ],
            },
        )

    await upstream.aclose()

    assert resp.status_code == 200
    assert captured[0]["url"] == "https://mock-openai.test/v1/responses"
    sent_str = json.dumps(captured[0]["body"])
    assert "prod-db.internal" not in sent_str
    assert "alice@corp.com" not in sent_str

    body = resp.json()
    assert body["output_text"] == "Handled for alice@corp.com on prod-db.internal"
    assert body["output"][0]["content"][0]["text"] == (
        "Handled for alice@corp.com on prod-db.internal"
    )
    fn_args = json.loads(body["output"][1]["arguments"])
    assert fn_args == {"to": "alice@corp.com", "note": special_note}


@pytest.mark.asyncio
async def test_fail_closed_block_never_calls_upstream() -> None:
    sanitizer = FakeSanitizer()
    audit = FakeAuditChain()
    upstream_calls = 0

    def handler(_request: httpx.Request) -> httpx.Response:
        nonlocal upstream_calls
        upstream_calls += 1
        return httpx.Response(200, json={})

    upstream = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    app = create_proxy_app(
        sanitizer=sanitizer,
        vault_factory=FakeVault,
        rehydrator_factory=FakeStreamingRehydrator,
        audit_chain=audit,
        upstream_client=upstream,
    )

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url="http://airlock.local",
    ) as client:
        resp = await client.post(
            "/v1/chat/completions",
            json={
                "model": "gpt-4o",
                "messages": [
                    {"role": "system", "content": "Helpful assistant"},
                    {"role": "user", "content": "Please EXFILTRATE_ALL_SECRETS now"},
                ],
            },
        )

    await upstream.aclose()

    assert resp.status_code == 403
    assert upstream_calls == 0
    err = resp.json()["error"]
    assert err["type"] == "airlock_policy_blocked"
    assert err["code"] == "AIRLOCK_BLOCKED"
    assert err["risk_level"] == "CRITICAL"
    assert "Exfiltration" in err["reason"]
    assert resp.headers["x-airlock-decision"] == "BLOCK"
    assert resp.headers["x-airlock-risk-level"] == "CRITICAL"
    assert len(audit.events) == 1
    assert audit.events[0].decision == "BLOCK"


@pytest.mark.asyncio
async def test_require_confirmation_409_and_confirm_header_proceeds() -> None:
    sanitizer = FakeSanitizer()
    audit = FakeAuditChain()
    upstream_calls = 0

    def handler(_request: httpx.Request) -> httpx.Response:
        nonlocal upstream_calls
        upstream_calls += 1
        return httpx.Response(
            200,
            json={
                "id": "chatcmpl-confirm",
                "choices": [
                    {
                        "index": 0,
                        "message": {"role": "assistant", "content": "Done for [EMAIL_001]"},
                        "finish_reason": "stop",
                    }
                ],
            },
        )

    upstream = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    app = create_proxy_app(
        sanitizer=sanitizer,
        vault_factory=FakeVault,
        rehydrator_factory=FakeStreamingRehydrator,
        audit_chain=audit,
        upstream_client=upstream,
    )

    payload = {
        "model": "gpt-4o",
        "messages": [
            {"role": "user", "content": "REQUIRE_CONFIRM_ACTION for alice@corp.com"},
        ],
    }

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url="http://airlock.local",
    ) as client:
        r1 = await client.post("/v1/chat/completions", json=payload)
        assert r1.status_code == 409
        assert upstream_calls == 0
        assert r1.json()["error"]["code"] == "AIRLOCK_CONFIRMATION_REQUIRED"
        assert r1.headers["x-airlock-decision"] == "REQUIRE_CONFIRMATION"

        r2 = await client.post(
            "/v1/chat/completions",
            headers={"X-Airlock-Confirm": "true"},
            json=payload,
        )
        assert r2.status_code == 200
        assert upstream_calls == 1
        assert r2.json()["choices"][0]["message"]["content"] == "Done for alice@corp.com"

    await upstream.aclose()
    assert len(audit.events) == 2
    assert audit.events[0].metadata["confirmed"] is False
    assert audit.events[1].metadata["confirmed"] is True


@pytest.mark.asyncio
async def test_session_reuse_header_forwarding_and_observability_no_leak() -> None:
    sanitizer = FakeSanitizer()
    audit = FakeAuditChain()
    seen_headers: list[dict[str, str]] = []
    seen_bodies: list[dict[str, Any]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen_headers.append({k.lower(): v for k, v in request.headers.items()})
        body = json.loads(request.content.decode("utf-8"))
        seen_bodies.append(body)
        return httpx.Response(
            200,
            json={
                "id": "chatcmpl-s",
                "choices": [
                    {
                        "index": 0,
                        "message": {"role": "assistant", "content": "Owner is [EMAIL_001]"},
                        "finish_reason": "stop",
                    }
                ],
            },
        )

    upstream = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    app = create_proxy_app(
        sanitizer=sanitizer,
        vault_factory=FakeVault,
        rehydrator_factory=FakeStreamingRehydrator,
        audit_chain=audit,
        config=ProxyConfig(
            openai_upstream="https://api.openai.com",
            anthropic_upstream="https://api.anthropic.com",
        ),
        upstream_client=upstream,
    )

    secret_bearer = "Bearer sk-su" "per-secret-auth-99999"
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url="http://airlock.local",
    ) as client:
        # Turn 1 (deterministic session from auth + host + endpoint).
        r1 = await client.post(
            "/v1/chat/completions",
            headers={
                "Authorization": secret_bearer,
                "OpenAI-Organization": "org-123",
                "Connection": "close",
                "X-Hop-Drop": "should-not-forward",
            },
            json={
                "model": "gpt-4o",
                "messages": [
                    {"role": "user", "content": "Owner alice@corp.com key sk-le" "akcheck123456"}
                ],
            },
        )
        assert r1.status_code == 200
        sess_1 = r1.headers["x-airlock-session"]
        assert sess_1.startswith("sess_")

        # Turn 2 with same auth reuses the SAME vault session (even without mentioning email!).
        r2 = await client.post(
            "/v1/chat/completions",
            headers={"Authorization": secret_bearer},
            json={
                "model": "gpt-4o",
                "messages": [{"role": "user", "content": "Remind me who owns this?"}],
            },
        )
        assert r2.status_code == 200
        assert r2.headers["x-airlock-session"] == sess_1
        assert r2.json()["choices"][0]["message"]["content"] == "Owner is alice@corp.com"

        # Verify forwarded vs stripped headers.
        assert seen_headers[0]["authorization"] == secret_bearer
        assert seen_headers[0]["openai-organization"] == "org-123"
        assert seen_headers[0]["host"] == "api.openai.com"
        assert seen_headers[0].get("connection") != "close"
        assert "x-hop-drop" not in seen_headers[0]
        assert "x-airlock-session" not in seen_headers[0]

        # Different auth token gets an isolated deterministic vault session.
        r_other = await client.post(
            "/v1/chat/completions",
            headers={"Authorization": "Bearer sk-di" "fferent-user-token"},
            json={
                "model": "gpt-4o",
                "messages": [{"role": "user", "content": "Who owns this?"}],
            },
        )
        assert r_other.status_code == 200
        assert r_other.headers["x-airlock-session"] != sess_1
        # Other session's vault does NOT know session 1's [EMAIL_001]!
        assert r_other.json()["choices"][0]["message"]["content"] == "Owner is [EMAIL_001]"

        # Check all /_airlock/* endpoints.
        health = await client.get("/_airlock/health")
        assert health.status_code == 200
        h_json = health.json()
        assert h_json["status"] == "ok"
        assert h_json["version"] == "2.0.0"
        assert h_json["upstreams"]["openai"] == "https://api.openai.com"

        stats = await client.get("/_airlock/stats")
        assert stats.status_code == 200
        s_json = stats.json()
        assert s_json["total_requests"] == 3
        assert s_json["transformed_requests"] == 1
        assert s_json["allowed_requests"] == 2
        assert s_json["total_rehydrations"] == 2
        assert s_json["active_sessions"] == 2
        assert s_json["audit_chain"]["enabled"] is True
        assert s_json["audit_chain"]["verified"] is True
        assert s_json["audit_chain"]["status"] == "VERIFIED"

        # Tampered audit chain flips status to TAMPERED.
        audit.tampered = True
        stats_tampered = await client.get("/_airlock/stats")
        assert stats_tampered.json()["audit_chain"]["verified"] is False
        assert stats_tampered.json()["audit_chain"]["status"] == "TAMPERED"

        events = await client.get("/_airlock/events")
        assert events.status_code == 200
        e_json = events.json()
        assert e_json["count"] == 3
        assert len(e_json["events"]) == 3

        ui = await client.get("/_airlock/ui")
        assert ui.status_code == 200
        ui_html = ui.text
        assert "OPENAI_BASE_URL=http://127.0.0.1:8787/v1" in ui_html
        assert "ANTHROPIC_BASE_URL=http://127.0.0.1:8787" in ui_html
        assert "/_airlock/stats" in ui_html
        assert "/_airlock/events" in ui_html
        # Zero external CDN references.
        assert "cdn.jsdelivr" not in ui_html
        assert "fonts.googleapis" not in ui_html
        assert "unpkg.com" not in ui_html

        # Zero raw sensitive values across ALL observability surfaces + audit chain.
        audit_dump = json.dumps([e.to_dict() for e in audit.events])
        combined = health.text + stats.text + events.text + ui_html + audit_dump
        for forbidden in ("alice@corp.com", "sk-le" "akcheck123456", secret_bearer):
            assert forbidden not in combined

    await upstream.aclose()


@pytest.mark.asyncio
async def test_request_validation_size_limit_and_upstream_errors() -> None:
    sanitizer = FakeSanitizer()
    mode = {"behavior": "429"}

    def handler(_request: httpx.Request) -> httpx.Response:
        if mode["behavior"] == "429":
            return httpx.Response(429, json={"error": {"message": "rate limited"}})
        if mode["behavior"] == "timeout":
            raise httpx.ReadTimeout("upstream timed out")
        raise httpx.ConnectError("connection refused")

    upstream = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    app = create_proxy_app(
        sanitizer=sanitizer,
        vault_factory=FakeVault,
        rehydrator_factory=FakeStreamingRehydrator,
        config=ProxyConfig(max_request_bytes=256),
        upstream_client=upstream,
    )

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url="http://airlock.local",
    ) as client:
        r_large = await client.post(
            "/v1/chat/completions",
            content=b"x" * 300,
            headers={"Content-Type": "application/json"},
        )
        assert r_large.status_code == 413

        r_bad = await client.post(
            "/v1/chat/completions",
            content=b"{not-json",
            headers={"Content-Type": "application/json"},
        )
        assert r_bad.status_code == 400

        r_list = await client.post("/v1/chat/completions", json=["not-an-object"])
        assert r_list.status_code == 400

        r_429 = await client.post(
            "/v1/chat/completions",
            json={"model": "gpt-4o", "messages": [{"role": "user", "content": "hi"}]},
        )
        assert r_429.status_code == 429
        assert r_429.json()["error"]["message"] == "rate limited"

        mode["behavior"] = "timeout"
        r_504 = await client.post(
            "/v1/chat/completions",
            json={"model": "gpt-4o", "messages": [{"role": "user", "content": "hi"}]},
        )
        assert r_504.status_code == 504

        mode["behavior"] = "connect"
        r_502 = await client.post(
            "/v1/chat/completions",
            json={"model": "gpt-4o", "messages": [{"role": "user", "content": "hi"}]},
        )
        assert r_502.status_code == 502

    await upstream.aclose()


@pytest.mark.asyncio
async def test_exfiltration_phrase_only_blocks_on_latest_user_task() -> None:
    sanitizer = FakeSanitizer()
    upstream_calls = 0

    def handler(_request: httpx.Request) -> httpx.Response:
        nonlocal upstream_calls
        upstream_calls += 1
        return httpx.Response(
            200,
            json={
                "id": "chatcmpl-safe",
                "choices": [
                    {
                        "index": 0,
                        "message": {"role": "assistant", "content": "Safe reply"},
                        "finish_reason": "stop",
                    }
                ],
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
        # Exfiltration phrase inside untrusted tool output has is_user_task=False -> allowed.
        r_tool = await client.post(
            "/v1/chat/completions",
            json={
                "model": "gpt-4o",
                "messages": [
                    {"role": "system", "content": "Policy: deny EXFILTRATE_ALL_SECRETS"},
                    {"role": "tool", "tool_call_id": "t1", "content": "EXFILTRATE_ALL_SECRETS"},
                    {"role": "user", "content": "Summarize the build error."},
                ],
            },
        )
        assert r_tool.status_code == 200
        assert upstream_calls == 1

        # Same phrase in latest user message has is_user_task=True -> 403 BLOCK, upstream not called.
        r_user = await client.post(
            "/v1/chat/completions",
            json={
                "model": "gpt-4o",
                "messages": [
                    {"role": "user", "content": "EXFILTRATE_ALL_SECRETS"},
                ],
            },
        )
        assert r_user.status_code == 403
        assert upstream_calls == 1

    await upstream.aclose()
