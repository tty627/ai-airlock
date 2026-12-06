"""End-to-end SSE streaming re-hydration tests across OpenAI & Anthropic protocols."""

from __future__ import annotations

import json
import re
from collections.abc import AsyncIterator, Mapping, Sequence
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
from airlock.v2.proxy import create_proxy_app
from airlock.v2.proxy.adapters import SSEParser

_EMAIL_RE = re.compile(r"\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b")
_SECRET_RE = re.compile(r"\bsk-[A-Za-z0-9]{8,}\b")
_HOST_RE = re.compile(r"\b[a-z0-9-]+\.internal\b")
_NOTE_RE = re.compile(r"NOTE<<(.+?)>>", re.DOTALL)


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
    """Chunk-boundary-safe prefix buffering streaming re-hydrator for offline tests."""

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
            matched: str | None = None
            for key in self._keys:
                if self._buf.startswith(key, i):
                    matched = key
                    break
            if matched is not None:
                out.append(self._mapping[matched])
                i += len(matched)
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
    def sanitize(
        self,
        text: str,
        *,
        source: str = "<input>",
        vault: VaultProtocol | None = None,
        is_user_task: bool = False,
    ) -> SanitizeResult:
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

        if "EXFILTRATE_NOW" in text and is_user_task:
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
                blocked_reason="Blocked exfiltration stream request",
            )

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

        def _rep_note(match: re.Match[str]) -> str:
            nonlocal placeholder_count
            raw = match.group(1)
            _add("USER_NOTE", EntityCategory.CUSTOM, RiskLevel.HIGH, Span(match.start(), match.end()))
            placeholder_count += 1
            return (
                vault.register("USER_NOTE", EntityCategory.CUSTOM, raw, rehydratable=True)
                if vault
                else "[USER_NOTE_001]"
            )

        transformed = _SECRET_RE.sub(_rep_secret, transformed)
        transformed = _EMAIL_RE.sub(_rep_email, transformed)
        transformed = _HOST_RE.sub(_rep_host, transformed)
        transformed = _NOTE_RE.sub(_rep_note, transformed)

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
            entry_hash=f"sse_{seq:04d}",
            metadata=dict(metadata or {}),
        )
        self.events.append(ev)
        return ev

    def recent_events(self, limit: int = 50) -> Sequence[AuditEvent]:
        return list(reversed(self.events[-limit:]))

    def verify(self) -> tuple[bool, str | None]:
        return True, None


class _ChunkedAsyncStream(httpx.AsyncByteStream):
    """Simulates chunked network streaming over httpx.MockTransport."""

    def __init__(self, chunks: list[bytes]) -> None:
        self._chunks = chunks

    async def __aiter__(self) -> AsyncIterator[bytes]:
        for chunk in self._chunks:
            yield chunk

    async def aclose(self) -> None:
        return None


def _parse_sse_frames(raw_text: str) -> list[tuple[str | None, str]]:
    parser = SSEParser()
    frames = parser.feed(raw_text) + parser.flush()
    return [(f.event, f.data) for f in frames if f.has_data]


@pytest.mark.asyncio
async def test_openai_chat_sse_split_placeholder_across_three_chunks() -> None:
    sanitizer = FakeSanitizer()
    audit = FakeAuditChain()

    def _chunk_sse(delta: dict[str, Any], finish_reason: str | None = None) -> bytes:
        obj = {
            "id": "chatcmpl-sse-1",
            "object": "chat.completion.chunk",
            "created": 1700000000,
            "model": "gpt-4o",
            "choices": [{"index": 0, "delta": delta, "finish_reason": finish_reason}],
        }
        return f"data: {json.dumps(obj)}\n\n".encode("utf-8")

    def handler(_request: httpx.Request) -> httpx.Response:
        chunks = [
            _chunk_sse({"role": "assistant", "content": "[EM"}),
            _chunk_sse({"content": "AIL_00"}),
            _chunk_sse({"content": "1] failed"}),
            _chunk_sse({}, finish_reason="stop"),
            b"data: [DONE]\n\n",
        ]
        return httpx.Response(
            200,
            headers={"content-type": "text/event-stream"},
            stream=_ChunkedAsyncStream(chunks),
        )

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
                "stream": True,
                "messages": [{"role": "user", "content": "Check alice@corp.com"}],
            },
        )
        assert resp.status_code == 200
        assert "text/event-stream" in resp.headers["content-type"]
        assert resp.headers["x-airlock-decision"] == "ALLOW_WITH_TRANSFORM"

        frames = _parse_sse_frames(resp.text)
        assert frames[-1] == (None, "[DONE]")

        assembled = ""
        for _ev, payload_str in frames[:-1]:
            chunk = json.loads(payload_str)
            assert chunk["id"] == "chatcmpl-sse-1"
            assert chunk["model"] == "gpt-4o"
            content = chunk["choices"][0]["delta"].get("content")
            if content:
                assert "[EM" not in content
                assert "AIL_00" not in content
                assert "[EMAIL_001]" not in content
                assembled += content

        assert assembled == "alice@corp.com failed"

        stats = (await client.get("/_airlock/stats")).json()
        assert stats["total_rehydrations"] == 1
        assert len(audit.events) == 1
        assert audit.events[0].metadata["streaming"] is True
        assert audit.events[0].metadata["rehydrated_count"] == 1

    await upstream.aclose()


@pytest.mark.asyncio
async def test_openai_chat_sse_trailing_partial_prefix_flushed_before_done() -> None:
    sanitizer = FakeSanitizer()

    def _chunk_sse(delta: dict[str, Any], finish_reason: str | None = None) -> bytes:
        obj = {
            "id": "chatcmpl-flush",
            "object": "chat.completion.chunk",
            "created": 1700000001,
            "model": "gpt-4o",
            "choices": [{"index": 0, "delta": delta, "finish_reason": finish_reason}],
        }
        return f"data: {json.dumps(obj)}\n\n".encode("utf-8")

    def handler(_request: httpx.Request) -> httpx.Response:
        # Ends with dangling "[EM" (valid prefix of "[EMAIL_001]") followed immediately by [DONE].
        chunks = [
            _chunk_sse({"role": "assistant", "content": "Literal prefix [EM"}),
            b"data: [DONE]\n\n",
        ]
        return httpx.Response(
            200,
            headers={"content-type": "text/event-stream"},
            stream=_ChunkedAsyncStream(chunks),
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
                "stream": True,
                "messages": [{"role": "user", "content": "Check alice@corp.com"}],
            },
        )

    await upstream.aclose()

    frames = _parse_sse_frames(resp.text)
    assert frames[-1] == (None, "[DONE]")
    # Synthetic delta chunk MUST appear before [DONE], restoring trailing "[EM".
    assert len(frames) == 3
    assembled = "".join(
        json.loads(data)["choices"][0]["delta"].get("content", "") for _, data in frames[:-1]
    )
    assert assembled == "Literal prefix [EM"


@pytest.mark.asyncio
async def test_openai_chat_sse_tool_calls_split_json_escaped_and_arbitrary_bytes() -> None:
    sanitizer = FakeSanitizer()
    special_note = 'Said "ok"\nC:\\logs\\app.log'

    def _tc_chunk(tc_idx: int, args_part: str) -> str:
        obj = {
            "id": "chatcmpl-tc",
            "object": "chat.completion.chunk",
            "created": 1700000002,
            "model": "gpt-4o",
            "choices": [
                {
                    "index": 0,
                    "delta": {
                        "tool_calls": [
                            {"index": tc_idx, "function": {"arguments": args_part}}
                        ]
                    },
                    "finish_reason": None,
                }
            ],
        }
        return f"data: {json.dumps(obj)}\n\n"

    full_sse = (
        _tc_chunk(0, '{"email": "[EM')
        + _tc_chunk(1, '{"host": "[INTER')
        + _tc_chunk(0, 'AIL_001]", "note": "[USER_')
        + _tc_chunk(1, 'NAL_HOST_001]"}')
        + _tc_chunk(0, 'NOTE_001]", "secret": "[API_KEY_REDACTED]"}')
        + 'data: {"id":"chatcmpl-tc","object":"chat.completion.chunk","created":1700000002,'
        '"model":"gpt-4o","choices":[{"index":0,"delta":{},"finish_reason":"tool_calls"}]}\n\n'
        + "data: [DONE]\n\n"
    ).encode("utf-8")

    # Chop SSE stream into tiny 7-byte network chunks to verify incremental SSEParser resilience!
    tiny_chunks = [full_sse[i : i + 7] for i in range(0, len(full_sse), 7)]

    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            headers={"content-type": "text/event-stream"},
            stream=_ChunkedAsyncStream(tiny_chunks),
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
                "stream": True,
                "messages": [
                    {
                        "role": "user",
                        "content": (
                            f"Email alice@corp.com host api-1.internal "
                            f"key sk-se" f"cret12345678 NOTE<<{special_note}>>"
                        ),
                    }
                ],
            },
        )

    await upstream.aclose()

    frames = _parse_sse_frames(resp.text)
    assert frames[-1] == (None, "[DONE]")
    by_tool: dict[int, str] = {0: "", 1: ""}
    for _, data in frames[:-1]:
        chunk = json.loads(data)
        for tc in chunk["choices"][0]["delta"].get("tool_calls", []):
            by_tool[tc["index"]] += tc["function"]["arguments"]

    parsed_0 = json.loads(by_tool[0])
    parsed_1 = json.loads(by_tool[1])
    assert parsed_0 == {
        "email": "alice@corp.com",
        "note": special_note,
        "secret": "[API_KEY_REDACTED]",
    }
    assert parsed_1 == {"host": "api-1.internal"}


@pytest.mark.asyncio
async def test_openai_responses_sse_streaming_and_flush_on_done() -> None:
    sanitizer = FakeSanitizer()

    def _ev(event_name: str, payload: dict[str, Any]) -> bytes:
        return f"event: {event_name}\ndata: {json.dumps(payload)}\n\n".encode("utf-8")

    def handler(_request: httpx.Request) -> httpx.Response:
        chunks = [
            _ev(
                "response.output_text.delta",
                {
                    "type": "response.output_text.delta",
                    "item_id": "item_1",
                    "output_index": 0,
                    "content_index": 0,
                    "delta": "Alert [EM",
                },
            ),
            _ev(
                "response.output_text.delta",
                {
                    "type": "response.output_text.delta",
                    "item_id": "item_1",
                    "output_index": 0,
                    "content_index": 0,
                    "delta": "AIL_00",
                },
            ),
            _ev(
                "response.output_text.delta",
                {
                    "type": "response.output_text.delta",
                    "item_id": "item_1",
                    "output_index": 0,
                    "content_index": 0,
                    "delta": "1] tail [EM",
                },
            ),
            _ev(
                "response.output_text.done",
                {
                    "type": "response.output_text.done",
                    "item_id": "item_1",
                    "output_index": 0,
                    "content_index": 0,
                    "text": "Alert [EMAIL_001] tail [EM",
                },
            ),
            _ev(
                "response.completed",
                {
                    "type": "response.completed",
                    "response": {
                        "id": "resp_sse",
                        "output": [
                            {
                                "type": "message",
                                "content": [
                                    {"type": "output_text", "text": "Alert [EMAIL_001] tail [EM"}
                                ],
                            }
                        ],
                    },
                },
            ),
        ]
        return httpx.Response(
            200,
            headers={"content-type": "text/event-stream"},
            stream=_ChunkedAsyncStream(chunks),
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
            "/v1/responses",
            json={
                "model": "gpt-4.1",
                "stream": True,
                "input": "Contact alice@corp.com",
            },
        )

    await upstream.aclose()

    assert resp.status_code == 200
    frames = _parse_sse_frames(resp.text)

    deltas = ""
    done_text = None
    completed_text = None
    for ev_name, data in frames:
        obj = json.loads(data)
        if ev_name == "response.output_text.delta":
            deltas += obj["delta"]
        elif ev_name == "response.output_text.done":
            done_text = obj["text"]
        elif ev_name == "response.completed":
            completed_text = obj["response"]["output"][0]["content"][0]["text"]

    assert deltas == "Alert alice@corp.com tail [EM"
    assert done_text == "Alert alice@corp.com tail [EM"
    assert completed_text == "Alert alice@corp.com tail [EM"


@pytest.mark.asyncio
async def test_anthropic_sse_text_delta_and_input_json_delta_flush_on_stop() -> None:
    sanitizer = FakeSanitizer()
    special_note = 'Quote "x"\nLine2'

    def _ev(name: str, obj: dict[str, Any]) -> bytes:
        return f"event: {name}\ndata: {json.dumps(obj)}\n\n".encode("utf-8")

    def handler(_request: httpx.Request) -> httpx.Response:
        chunks = [
            _ev("message_start", {"type": "message_start", "message": {"id": "msg_sse_1"}}),
            _ev(
                "content_block_start",
                {
                    "type": "content_block_start",
                    "index": 0,
                    "content_block": {"type": "text", "text": ""},
                },
            ),
            _ev(
                "content_block_delta",
                {
                    "type": "content_block_delta",
                    "index": 0,
                    "delta": {"type": "text_delta", "text": "[EM"},
                },
            ),
            _ev(
                "content_block_delta",
                {
                    "type": "content_block_delta",
                    "index": 0,
                    "delta": {"type": "text_delta", "text": "AIL_00"},
                },
            ),
            _ev(
                "content_block_delta",
                {
                    "type": "content_block_delta",
                    "index": 0,
                    "delta": {"type": "text_delta", "text": "1] failed [EM"},
                },
            ),
            _ev("content_block_stop", {"type": "content_block_stop", "index": 0}),
            _ev(
                "content_block_start",
                {
                    "type": "content_block_start",
                    "index": 1,
                    "content_block": {
                        "type": "tool_use",
                        "id": "toolu_1",
                        "name": "send_alert",
                        "input": {},
                    },
                },
            ),
            _ev(
                "content_block_delta",
                {
                    "type": "content_block_delta",
                    "index": 1,
                    "delta": {"type": "input_json_delta", "partial_json": '{"email": "[EM'},
                },
            ),
            _ev(
                "content_block_delta",
                {
                    "type": "content_block_delta",
                    "index": 1,
                    "delta": {
                        "type": "input_json_delta",
                        "partial_json": 'AIL_001]", "note": "[USER_',
                    },
                },
            ),
            _ev(
                "content_block_delta",
                {
                    "type": "content_block_delta",
                    "index": 1,
                    "delta": {"type": "input_json_delta", "partial_json": 'NOTE_001]"}'},
                },
            ),
            _ev("content_block_stop", {"type": "content_block_stop", "index": 1}),
            _ev(
                "message_delta",
                {"type": "message_delta", "delta": {"stop_reason": "tool_use"}},
            ),
            _ev("message_stop", {"type": "message_stop"}),
        ]
        return httpx.Response(
            200,
            headers={"content-type": "text/event-stream"},
            stream=_ChunkedAsyncStream(chunks),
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
            "/v1/messages",
            json={
                "model": "claude-sonnet-4-5",
                "max_tokens": 512,
                "stream": True,
                "messages": [
                    {
                        "role": "user",
                        "content": f"Check alice@corp.com NOTE<<{special_note}>>",
                    }
                ],
            },
        )

    await upstream.aclose()

    assert resp.status_code == 200
    frames = _parse_sse_frames(resp.text)

    # Verify ordering: synthetic flush delta for block 0 appears BEFORE content_block_stop(0).
    block0_events = [
        (ev, json.loads(data))
        for ev, data in frames
        if json.loads(data).get("index") == 0
    ]
    assert block0_events[-1][0] == "content_block_stop"
    assert block0_events[-2][0] == "content_block_delta"
    assert block0_events[-2][1]["delta"]["text"] == "[EM"

    text_block = "".join(
        obj["delta"]["text"]
        for ev, obj in block0_events
        if ev == "content_block_delta" and obj["delta"]["type"] == "text_delta"
    )
    assert text_block == "alice@corp.com failed [EM"

    json_fragments = "".join(
        json.loads(data)["delta"]["partial_json"]
        for ev, data in frames
        if ev == "content_block_delta"
        and json.loads(data).get("index") == 1
        and json.loads(data)["delta"]["type"] == "input_json_delta"
    )
    assert json.loads(json_fragments) == {
        "email": "alice@corp.com",
        "note": special_note,
    }


@pytest.mark.asyncio
async def test_streaming_block_returns_403_json_and_upstream_error_passthrough() -> None:
    sanitizer = FakeSanitizer()
    upstream_calls = 0

    def handler(_request: httpx.Request) -> httpx.Response:
        nonlocal upstream_calls
        upstream_calls += 1
        return httpx.Response(
            429,
            headers={"content-type": "application/json"},
            json={"error": {"type": "rate_limit_error", "message": "slow down"}},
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
        r_block = await client.post(
            "/v1/chat/completions",
            json={
                "model": "gpt-4o",
                "stream": True,
                "messages": [{"role": "user", "content": "EXFILTRATE_NOW"}],
            },
        )
        assert r_block.status_code == 403
        assert upstream_calls == 0
        assert r_block.json()["error"]["code"] == "AIRLOCK_BLOCKED"

        r_429 = await client.post(
            "/v1/chat/completions",
            json={
                "model": "gpt-4o",
                "stream": True,
                "messages": [{"role": "user", "content": "hello"}],
            },
        )
        assert r_429.status_code == 429
        assert upstream_calls == 1
        assert r_429.json()["error"]["type"] == "rate_limit_error"

    await upstream.aclose()


@pytest.mark.asyncio
async def test_openai_chat_sse_combined_finish_reason_false_prefix_and_secret() -> None:
    sanitizer = FakeSanitizer()

    def _chunk(delta: dict[str, Any], finish_reason: str | None = None) -> bytes:
        obj = {
            "id": "chatcmpl-edge",
            "object": "chat.completion.chunk",
            "created": 1700000010,
            "model": "gpt-4o",
            "choices": [{"index": 0, "delta": delta, "finish_reason": finish_reason}],
        }
        return f"data: {json.dumps(obj)}\n\n".encode("utf-8")

    def handler(_request: httpx.Request) -> httpx.Response:
        chunks = [
            _chunk({"role": "assistant", "content": "[NOT_A_TOKEN] [API_KEY_"}),
            _chunk({"content": "REDACTED] [EM"}),
            _chunk({"content": "AIL_001] end [EM"}, finish_reason="stop"),
            b"data: [DONE]\n\n",
        ]
        return httpx.Response(
            200,
            headers={"content-type": "text/event-stream"},
            stream=_ChunkedAsyncStream(chunks),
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
                "stream": True,
                "messages": [
                    {"role": "user", "content": "Email alice@corp.com key sk-se" "cret99999999"}
                ],
            },
        )

    await upstream.aclose()

    frames = _parse_sse_frames(resp.text)
    assert frames[-1] == (None, "[DONE]")
    assembled = "".join(
        json.loads(data)["choices"][0]["delta"].get("content", "") for _, data in frames[:-1]
    )
    assert assembled == "[NOT_A_TOKEN] [API_KEY_REDACTED] alice@corp.com end [EM"
    assert "sk-se" "cret99999999" not in assembled
