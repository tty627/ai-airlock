"""Protocol adapters for OpenAI (Chat Completions & Responses) and Anthropic Messages.

Handles recursive outbound request sanitization, JSON-safe inbound response
re-hydration, and chunk-boundary-safe SSE streaming re-hydration.
"""

from __future__ import annotations

import copy
import json
import re
from collections.abc import Callable, Collection, Mapping
from dataclasses import dataclass, field
from typing import Any

from airlock.v2.contracts import (
    Decision,
    EntityCategory,
    Finding,
    RiskLevel,
    SanitizeResult,
    SanitizerProtocol,
    StreamingRehydratorProtocol,
    VaultProtocol,
)

RehydratorFactory = Callable[[VaultProtocol], StreamingRehydratorProtocol]

_DECISION_RANK: dict[Decision, int] = {
    Decision.ALLOW: 0,
    Decision.ALLOW_WITH_TRANSFORM: 1,
    Decision.REQUIRE_CONFIRMATION: 2,
    Decision.BLOCK: 3,
}

_RISK_RANK: dict[RiskLevel, int] = {
    RiskLevel.LOW: 0,
    RiskLevel.MEDIUM: 1,
    RiskLevel.HIGH: 2,
    RiskLevel.CRITICAL: 3,
}


@dataclass(slots=True)
class PayloadSanitizeOutcome:
    """Aggregated sanitization result across all text fields of one API request."""

    sanitized_payload: dict[str, Any]
    decision: Decision = Decision.ALLOW
    risk_level: RiskLevel = RiskLevel.LOW
    findings: list[Finding] = field(default_factory=list)
    counts_by_type: dict[str, int] = field(default_factory=dict)
    counts_by_category: dict[str, int] = field(default_factory=dict)
    placeholder_count: int = 0
    blocked_reason: str | None = None
    injection_score: float = 0.0
    sanitized_fields: int = 0

    @property
    def sanitized_count(self) -> int:
        """Total number of sanitized/detected spans reported in response headers."""
        return max(
            self.placeholder_count,
            sum(self.counts_by_type.values()),
            len(self.findings),
        )


class _SanitizeAccumulator:
    """Mutable helper aggregating multiple ``SanitizeResult`` evaluations."""

    def __init__(self, sanitizer: SanitizerProtocol, vault: VaultProtocol | None) -> None:
        self._sanitizer = sanitizer
        self._vault = vault
        self.decision: Decision = Decision.ALLOW
        self.risk_level: RiskLevel = RiskLevel.LOW
        self.findings: list[Finding] = []
        self.counts_by_type: dict[str, int] = {}
        self.counts_by_category: dict[str, int] = {}
        self.placeholder_count: int = 0
        self.blocked_reason: str | None = None
        self.injection_score: float = 0.0
        self.sanitized_fields: int = 0

    def sanitize_text(
        self,
        text: str,
        *,
        source: str,
        is_user_task: bool = False,
    ) -> str:
        result = self._sanitizer.sanitize(
            text,
            source=source,
            vault=self._vault,
            is_user_task=is_user_task,
        )
        self._merge(result)
        return result.sanitized_text

    def sanitize_json_value(
        self,
        value: Any,
        *,
        source: str,
        is_user_task: bool = False,
    ) -> Any:
        """Recursively sanitize string leaves inside a parsed JSON structure."""
        if isinstance(value, str):
            return self.sanitize_text(value, source=source, is_user_task=is_user_task)
        if isinstance(value, list):
            return [
                self.sanitize_json_value(
                    item,
                    source=f"{source}[{idx}]",
                    is_user_task=is_user_task,
                )
                for idx, item in enumerate(value)
            ]
        if isinstance(value, dict):
            return {
                k: self.sanitize_json_value(
                    v,
                    source=f"{source}.{k}",
                    is_user_task=is_user_task,
                )
                for k, v in value.items()
            }
        return value

    def sanitize_json_string(
        self,
        raw_json: str,
        *,
        source: str,
        is_user_task: bool = False,
    ) -> str:
        """Sanitize a JSON-encoded string (e.g. tool arguments) while keeping valid JSON."""
        try:
            parsed = json.loads(raw_json)
        except (ValueError, TypeError):
            return self.sanitize_text(raw_json, source=source, is_user_task=is_user_task)
        sanitized = self.sanitize_json_value(parsed, source=source, is_user_task=is_user_task)
        return json.dumps(sanitized, ensure_ascii=False)

    def _merge(self, result: SanitizeResult) -> None:
        self.sanitized_fields += 1
        prev_rank = _DECISION_RANK[self.decision]
        new_rank = _DECISION_RANK[result.decision]
        if new_rank > prev_rank:
            self.decision = result.decision
            if result.blocked_reason:
                self.blocked_reason = result.blocked_reason
        elif new_rank == prev_rank and result.blocked_reason and not self.blocked_reason:
            self.blocked_reason = result.blocked_reason

        if _RISK_RANK[result.risk_level] > _RISK_RANK[self.risk_level]:
            self.risk_level = result.risk_level

        if result.findings:
            self.findings.extend(result.findings)
        for k, v in result.counts_by_type.items():
            self.counts_by_type[k] = self.counts_by_type.get(k, 0) + int(v)
        for k, v in result.counts_by_category.items():
            self.counts_by_category[k] = self.counts_by_category.get(k, 0) + int(v)
        self.placeholder_count += int(result.placeholder_count)
        if result.injection_score > self.injection_score:
            self.injection_score = result.injection_score

    def to_outcome(self, sanitized_payload: dict[str, Any]) -> PayloadSanitizeOutcome:
        return PayloadSanitizeOutcome(
            sanitized_payload=sanitized_payload,
            decision=self.decision,
            risk_level=self.risk_level,
            findings=self.findings,
            counts_by_type=self.counts_by_type,
            counts_by_category=self.counts_by_category,
            placeholder_count=self.placeholder_count,
            blocked_reason=self.blocked_reason,
            injection_score=self.injection_score,
            sanitized_fields=self.sanitized_fields,
        )


def _json_escape_inner(value: str) -> str:
    """Escape a string so it can be safely embedded inside a JSON string literal."""
    return json.dumps(value, ensure_ascii=False)[1:-1]


class _JsonEscapingVaultProxy:
    """VaultProtocol adapter that JSON-escapes re-hydrated replacement values.

    Used when streaming or fallback-rehydrating inside JSON-encoded strings
    (OpenAI ``tool_calls[].function.arguments`` and Anthropic ``partial_json``)
    so quotes, newlines, and backslashes in restored PII never corrupt JSON.
    """

    def __init__(self, vault: VaultProtocol) -> None:
        self._vault = vault
        self.session_id = vault.session_id

    def register(
        self,
        entity_type: str,
        category: EntityCategory,
        original_value: str,
        *,
        rehydratable: bool,
    ) -> str:
        return self._vault.register(
            entity_type,
            category,
            original_value,
            rehydratable=rehydratable,
        )

    def lookup(self, placeholder: str) -> str | None:
        raw = self._vault.lookup(placeholder)
        return _json_escape_inner(raw) if raw is not None else None

    def rehydratable_map(self) -> Mapping[str, str]:
        return {k: _json_escape_inner(v) for k, v in self._vault.rehydratable_map().items()}

    def rehydrate_text(self, text: str) -> str:
        mapping = self.rehydratable_map()
        if not mapping or not text:
            return text
        pattern = _compile_placeholder_regex(mapping.keys())
        if pattern is None:
            return text
        return pattern.sub(lambda m: mapping[m.group(0)], text)


def _compile_placeholder_regex(keys: Collection[str]) -> re.Pattern[str] | None:
    non_empty = [k for k in keys if k]
    if not non_empty:
        return None
    escaped = "|".join(re.escape(k) for k in sorted(non_empty, key=len, reverse=True))
    return re.compile(escaped)


class _PlaceholderCounter:
    """Counts rehydratable placeholder occurrences in sanitized upstream text."""

    def __init__(self, keys: Collection[str]) -> None:
        non_empty = [k for k in keys if k]
        self._pattern = _compile_placeholder_regex(non_empty)
        self._max_len = max((len(k) for k in non_empty), default=0)
        self._buf = ""
        self.count = 0

    def count_complete_text(self, sanitized_text: str) -> int:
        if not sanitized_text or self._pattern is None:
            return 0
        hits = len(self._pattern.findall(sanitized_text))
        self.count += hits
        return hits

    def observe_stream_chunk(self, sanitized_chunk: str) -> None:
        if not sanitized_chunk or self._pattern is None:
            return
        self._buf += sanitized_chunk
        # Consume matches whose start is far enough from the tail that a longer
        # overlapping placeholder cannot still arrive.
        safe_limit = len(self._buf) - self._max_len
        pos = 0
        while pos <= safe_limit:
            match = self._pattern.search(self._buf, pos)
            if match is None:
                pos = max(pos, safe_limit + 1)
                break
            if match.start() > safe_limit:
                pos = match.start()
                break
            self.count += 1
            pos = match.end()
        if pos > 0:
            self._buf = self._buf[pos:]

    def finish_stream(self) -> None:
        if not self._buf or self._pattern is None:
            self._buf = ""
            return
        self.count += len(self._pattern.findall(self._buf))
        self._buf = ""


def _rehydrate_str(text: str, vault: VaultProtocol, counter: _PlaceholderCounter) -> str:
    if not text:
        return text
    counter.count_complete_text(text)
    return vault.rehydrate_text(text)


def _rehydrate_json_value(
    value: Any,
    vault: VaultProtocol,
    counter: _PlaceholderCounter,
) -> Any:
    if isinstance(value, str):
        return _rehydrate_str(value, vault, counter)
    if isinstance(value, list):
        return [_rehydrate_json_value(item, vault, counter) for item in value]
    if isinstance(value, dict):
        return {k: _rehydrate_json_value(v, vault, counter) for k, v in value.items()}
    return value


def _rehydrate_json_string(
    raw_json: str,
    vault: VaultProtocol,
    counter: _PlaceholderCounter,
) -> str:
    """Re-hydrate placeholders inside a JSON-encoded string with JSON-safe escaping."""
    if not raw_json:
        return raw_json
    try:
        parsed = json.loads(raw_json)
    except (ValueError, TypeError):
        counter.count_complete_text(raw_json)
        return _JsonEscapingVaultProxy(vault).rehydrate_text(raw_json)
    restored = _rehydrate_json_value(parsed, vault, counter)
    return json.dumps(restored, ensure_ascii=False)


# ---------------------------------------------------------------------------
# SSE Frame Parser & Serializer
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class SSEFrame:
    """Parsed Server-Sent Events frame preserving event metadata."""

    event: str | None = None
    data_lines: list[str] = field(default_factory=list)
    event_id: str | None = None
    retry: str | None = None
    comments: list[str] = field(default_factory=list)

    @property
    def data(self) -> str:
        return "\n".join(self.data_lines)

    @property
    def has_data(self) -> bool:
        return bool(self.data_lines)

    def serialize(self, *, override_data: str | None = None) -> str:
        lines: list[str] = []
        for comment in self.comments:
            lines.append(f":{comment}")
        if self.event is not None:
            lines.append(f"event: {self.event}")
        if self.event_id is not None:
            lines.append(f"id: {self.event_id}")
        if self.retry is not None:
            lines.append(f"retry: {self.retry}")
        payload = self.data if override_data is None else override_data
        if override_data is not None or self.data_lines:
            for data_line in payload.split("\n"):
                lines.append(f"data: {data_line}")
        if not lines:
            return ""
        return "\n".join(lines) + "\n\n"


class SSEParser:
    """Incremental parser splitting arbitrary text/byte chunks into ``SSEFrame`` objects."""

    def __init__(self) -> None:
        self._buf = ""

    def feed(self, text: str) -> list[SSEFrame]:
        if not text:
            return []
        normalized = text.replace("\r\n", "\n").replace("\r", "\n")
        self._buf += normalized
        frames: list[SSEFrame] = []
        while "\n\n" in self._buf:
            raw_block, self._buf = self._buf.split("\n\n", 1)
            frame = self._parse_block(raw_block)
            if frame is not None:
                frames.append(frame)
        return frames

    def flush(self) -> list[SSEFrame]:
        if not self._buf.strip():
            self._buf = ""
            return []
        raw_block = self._buf
        self._buf = ""
        frame = self._parse_block(raw_block)
        return [frame] if frame is not None else []

    @staticmethod
    def _parse_block(block: str) -> SSEFrame | None:
        if not block:
            return None
        frame = SSEFrame()
        saw_field = False
        for line in block.split("\n"):
            if not line:
                continue
            saw_field = True
            if line.startswith(":"):
                frame.comments.append(line[1:])
                continue
            if ":" in line:
                field_name, raw_val = line.split(":", 1)
                value = raw_val[1:] if raw_val.startswith(" ") else raw_val
            else:
                field_name, value = line, ""
            if field_name == "event":
                frame.event = value
            elif field_name == "data":
                frame.data_lines.append(value)
            elif field_name == "id":
                frame.event_id = value
            elif field_name == "retry":
                frame.retry = value
        return frame if saw_field else None


# ---------------------------------------------------------------------------
# 1. OpenAI Chat Completions (/v1/chat/completions)
# ---------------------------------------------------------------------------


def sanitize_openai_chat_request(
    payload: Mapping[str, Any],
    sanitizer: SanitizerProtocol,
    vault: VaultProtocol | None,
) -> PayloadSanitizeOutcome:
    """Sanitize an OpenAI ``/v1/chat/completions`` request payload."""
    data = copy.deepcopy(dict(payload))
    acc = _SanitizeAccumulator(sanitizer, vault)
    messages = data.get("messages")
    if isinstance(messages, list):
        last_user_idx = -1
        for idx, msg in enumerate(messages):
            if isinstance(msg, dict) and msg.get("role") == "user":
                last_user_idx = idx

        for idx, msg in enumerate(messages):
            if not isinstance(msg, dict):
                continue
            role = msg.get("role")
            is_user_task = role == "user" and idx == last_user_idx

            content = msg.get("content")
            if isinstance(content, str):
                msg["content"] = acc.sanitize_text(
                    content,
                    source=f"openai.messages[{idx}].content",
                    is_user_task=is_user_task,
                )
            elif isinstance(content, list):
                for part_idx, part in enumerate(content):
                    if isinstance(part, str):
                        content[part_idx] = acc.sanitize_text(
                            part,
                            source=f"openai.messages[{idx}].content[{part_idx}]",
                            is_user_task=is_user_task,
                        )
                    elif isinstance(part, dict):
                        part_type = part.get("type")
                        if part_type in {"text", "input_text"} and isinstance(
                            part.get("text"), str
                        ):
                            part["text"] = acc.sanitize_text(
                                part["text"],
                                source=f"openai.messages[{idx}].content[{part_idx}].text",
                                is_user_task=is_user_task,
                            )

            tool_calls = msg.get("tool_calls")
            if isinstance(tool_calls, list):
                for tc_idx, tc in enumerate(tool_calls):
                    if not isinstance(tc, dict):
                        continue
                    fn = tc.get("function")
                    if isinstance(fn, dict) and isinstance(fn.get("arguments"), str):
                        fn["arguments"] = acc.sanitize_json_string(
                            fn["arguments"],
                            source=f"openai.messages[{idx}].tool_calls[{tc_idx}].function.arguments",
                            is_user_task=False,
                        )

            fn_call = msg.get("function_call")
            if isinstance(fn_call, dict) and isinstance(fn_call.get("arguments"), str):
                fn_call["arguments"] = acc.sanitize_json_string(
                    fn_call["arguments"],
                    source=f"openai.messages[{idx}].function_call.arguments",
                    is_user_task=False,
                )

            if isinstance(msg.get("name"), str) and msg["name"]:
                msg["name"] = acc.sanitize_text(
                    msg["name"],
                    source=f"openai.messages[{idx}].name",
                    is_user_task=False,
                )

    return acc.to_outcome(data)


def rehydrate_openai_chat_response(
    payload: Mapping[str, Any],
    vault: VaultProtocol,
) -> tuple[dict[str, Any], int]:
    """Re-hydrate a non-streaming OpenAI Chat Completions JSON response."""
    data = copy.deepcopy(dict(payload))
    counter = _PlaceholderCounter(vault.rehydratable_map().keys())
    choices = data.get("choices")
    if isinstance(choices, list):
        for choice in choices:
            if not isinstance(choice, dict):
                continue
            message = choice.get("message")
            if not isinstance(message, dict):
                continue

            content = message.get("content")
            if isinstance(content, str):
                message["content"] = _rehydrate_str(content, vault, counter)
            elif isinstance(content, list):
                for part in content:
                    if isinstance(part, dict) and isinstance(part.get("text"), str):
                        part["text"] = _rehydrate_str(part["text"], vault, counter)

            if isinstance(message.get("refusal"), str):
                message["refusal"] = _rehydrate_str(message["refusal"], vault, counter)

            tool_calls = message.get("tool_calls")
            if isinstance(tool_calls, list):
                for tc in tool_calls:
                    if not isinstance(tc, dict):
                        continue
                    fn = tc.get("function")
                    if isinstance(fn, dict) and isinstance(fn.get("arguments"), str):
                        fn["arguments"] = _rehydrate_json_string(fn["arguments"], vault, counter)

            fn_call = message.get("function_call")
            if isinstance(fn_call, dict) and isinstance(fn_call.get("arguments"), str):
                fn_call["arguments"] = _rehydrate_json_string(fn_call["arguments"], vault, counter)

    return data, counter.count


class OpenAIChatSSERehydrator:
    """Streaming SSE re-hydrator for OpenAI ``/v1/chat/completions``."""

    def __init__(self, vault: VaultProtocol, rehydrator_factory: RehydratorFactory) -> None:
        self._vault = vault
        self._json_vault = _JsonEscapingVaultProxy(vault)
        self._factory = rehydrator_factory
        self._parser = SSEParser()
        self._keys = tuple(vault.rehydratable_map().keys())

        self._content_rehydrators: dict[int, StreamingRehydratorProtocol] = {}
        self._content_counters: dict[int, _PlaceholderCounter] = {}
        self._refusal_rehydrators: dict[int, StreamingRehydratorProtocol] = {}
        self._refusal_counters: dict[int, _PlaceholderCounter] = {}
        self._tool_rehydrators: dict[tuple[int, int], StreamingRehydratorProtocol] = {}
        self._tool_counters: dict[tuple[int, int], _PlaceholderCounter] = {}

        self._last_meta: dict[str, Any] = {
            "id": "chatcmpl-airlock-flush",
            "object": "chat.completion.chunk",
            "created": 0,
            "model": "",
        }

    @property
    def rehydrated_count(self) -> int:
        total = sum(c.count for c in self._content_counters.values())
        total += sum(c.count for c in self._refusal_counters.values())
        total += sum(c.count for c in self._tool_counters.values())
        return total

    def _get_content(
        self, choice_idx: int
    ) -> tuple[StreamingRehydratorProtocol, _PlaceholderCounter]:
        if choice_idx not in self._content_rehydrators:
            self._content_rehydrators[choice_idx] = self._factory(self._vault)
            self._content_counters[choice_idx] = _PlaceholderCounter(self._keys)
        return self._content_rehydrators[choice_idx], self._content_counters[choice_idx]

    def _get_refusal(
        self, choice_idx: int
    ) -> tuple[StreamingRehydratorProtocol, _PlaceholderCounter]:
        if choice_idx not in self._refusal_rehydrators:
            self._refusal_rehydrators[choice_idx] = self._factory(self._vault)
            self._refusal_counters[choice_idx] = _PlaceholderCounter(self._keys)
        return self._refusal_rehydrators[choice_idx], self._refusal_counters[choice_idx]

    def _get_tool(
        self, choice_idx: int, tool_idx: int
    ) -> tuple[StreamingRehydratorProtocol, _PlaceholderCounter]:
        key = (choice_idx, tool_idx)
        if key not in self._tool_rehydrators:
            self._tool_rehydrators[key] = self._factory(self._json_vault)
            self._tool_counters[key] = _PlaceholderCounter(self._keys)
        return self._tool_rehydrators[key], self._tool_counters[key]

    def feed(self, text: str) -> list[str]:
        output: list[str] = []
        for frame in self._parser.feed(text):
            output.extend(self._process_frame(frame))
        return output

    def finish(self) -> list[str]:
        output: list[str] = []
        for frame in self._parser.flush():
            output.extend(self._process_frame(frame))
        output.extend(self._flush_all_synthetic())
        return output

    def _process_frame(self, frame: SSEFrame) -> list[str]:
        if not frame.has_data:
            serialized = frame.serialize()
            return [serialized] if serialized else []

        raw_data = frame.data.strip()
        if raw_data == "[DONE]":
            out = self._flush_all_synthetic()
            out.append(frame.serialize(override_data="[DONE]"))
            return out

        try:
            chunk = json.loads(raw_data)
        except (ValueError, TypeError):
            return [frame.serialize()]

        if not isinstance(chunk, dict):
            return [frame.serialize()]

        for meta_key in ("id", "object", "created", "model"):
            if meta_key in chunk:
                self._last_meta[meta_key] = chunk[meta_key]

        pre_emit: list[str] = []
        choices = chunk.get("choices")
        if isinstance(choices, list):
            for pos, choice in enumerate(choices):
                if not isinstance(choice, dict):
                    continue
                choice_idx = choice.get("index", pos)
                delta = choice.get("delta")
                if isinstance(delta, dict):
                    if isinstance(delta.get("content"), str):
                        reh, cnt = self._get_content(choice_idx)
                        cnt.observe_stream_chunk(delta["content"])
                        delta["content"] = reh.feed(delta["content"])

                    if isinstance(delta.get("refusal"), str):
                        reh, cnt = self._get_refusal(choice_idx)
                        cnt.observe_stream_chunk(delta["refusal"])
                        delta["refusal"] = reh.feed(delta["refusal"])

                    tool_calls = delta.get("tool_calls")
                    if isinstance(tool_calls, list):
                        for tc_pos, tc in enumerate(tool_calls):
                            if not isinstance(tc, dict):
                                continue
                            tc_idx = tc.get("index", tc_pos)
                            fn = tc.get("function")
                            if isinstance(fn, dict) and isinstance(fn.get("arguments"), str):
                                reh, cnt = self._get_tool(choice_idx, tc_idx)
                                cnt.observe_stream_chunk(fn["arguments"])
                                fn["arguments"] = reh.feed(fn["arguments"])

                if choice.get("finish_reason") is not None:
                    if isinstance(delta, dict):
                        if (
                            isinstance(delta.get("content"), str)
                            and choice_idx in self._content_rehydrators
                        ):
                            self._content_counters[choice_idx].finish_stream()
                            flushed_content = self._content_rehydrators[choice_idx].flush()
                            if flushed_content:
                                delta["content"] += flushed_content
                        if (
                            isinstance(delta.get("refusal"), str)
                            and choice_idx in self._refusal_rehydrators
                        ):
                            self._refusal_counters[choice_idx].finish_stream()
                            flushed_refusal = self._refusal_rehydrators[choice_idx].flush()
                            if flushed_refusal:
                                delta["refusal"] += flushed_refusal
                        tool_calls = delta.get("tool_calls")
                        if isinstance(tool_calls, list):
                            for tc_pos, tc in enumerate(tool_calls):
                                if not isinstance(tc, dict):
                                    continue
                                tc_idx = tc.get("index", tc_pos)
                                key = (choice_idx, tc_idx)
                                fn = tc.get("function")
                                if (
                                    isinstance(fn, dict)
                                    and isinstance(fn.get("arguments"), str)
                                    and key in self._tool_rehydrators
                                ):
                                    self._tool_counters[key].finish_stream()
                                    flushed_args = self._tool_rehydrators[key].flush()
                                    if flushed_args:
                                        fn["arguments"] += flushed_args
                    pre_emit.extend(self._flush_choice_synthetic(choice_idx))

        encoded = json.dumps(chunk, ensure_ascii=False)
        pre_emit.append(frame.serialize(override_data=encoded))
        return pre_emit

    def _make_synthetic_frame(self, choice_idx: int, delta: dict[str, Any]) -> str:
        payload = {
            **self._last_meta,
            "choices": [
                {
                    "index": choice_idx,
                    "delta": delta,
                    "finish_reason": None,
                }
            ],
        }
        return f"data: {json.dumps(payload, ensure_ascii=False)}\n\n"

    def _flush_choice_synthetic(self, choice_idx: int) -> list[str]:
        out: list[str] = []
        if choice_idx in self._content_rehydrators:
            self._content_counters[choice_idx].finish_stream()
            flushed = self._content_rehydrators[choice_idx].flush()
            if flushed:
                out.append(self._make_synthetic_frame(choice_idx, {"content": flushed}))

        if choice_idx in self._refusal_rehydrators:
            self._refusal_counters[choice_idx].finish_stream()
            flushed = self._refusal_rehydrators[choice_idx].flush()
            if flushed:
                out.append(self._make_synthetic_frame(choice_idx, {"refusal": flushed}))

        tool_keys = sorted(k for k in self._tool_rehydrators if k[0] == choice_idx)
        for key in tool_keys:
            _, tc_idx = key
            self._tool_counters[key].finish_stream()
            flushed = self._tool_rehydrators[key].flush()
            if flushed:
                out.append(
                    self._make_synthetic_frame(
                        choice_idx,
                        {"tool_calls": [{"index": tc_idx, "function": {"arguments": flushed}}]},
                    )
                )
        return out

    def _flush_all_synthetic(self) -> list[str]:
        all_choices = sorted(
            set(self._content_rehydrators)
            | set(self._refusal_rehydrators)
            | {k[0] for k in self._tool_rehydrators}
        )
        out: list[str] = []
        for choice_idx in all_choices:
            out.extend(self._flush_choice_synthetic(choice_idx))
        return out


# ---------------------------------------------------------------------------
# 2. OpenAI Responses API (/v1/responses)
# ---------------------------------------------------------------------------


def sanitize_openai_responses_request(
    payload: Mapping[str, Any],
    sanitizer: SanitizerProtocol,
    vault: VaultProtocol | None,
) -> PayloadSanitizeOutcome:
    """Sanitize an OpenAI ``/v1/responses`` request payload."""
    data = copy.deepcopy(dict(payload))
    acc = _SanitizeAccumulator(sanitizer, vault)

    if isinstance(data.get("instructions"), str):
        data["instructions"] = acc.sanitize_text(
            data["instructions"],
            source="openai.responses.instructions",
            is_user_task=False,
        )

    inp = data.get("input")
    if isinstance(inp, str):
        data["input"] = acc.sanitize_text(
            inp,
            source="openai.responses.input",
            is_user_task=True,
        )
    elif isinstance(inp, list):
        last_user_idx = -1
        for idx, item in enumerate(inp):
            if isinstance(item, dict) and item.get("role") == "user":
                last_user_idx = idx
        if last_user_idx == -1:
            for idx, item in enumerate(inp):
                if isinstance(item, str):
                    last_user_idx = idx
                elif isinstance(item, dict) and item.get("type") in {"input_text", "text"}:
                    last_user_idx = idx

        for idx, item in enumerate(inp):
            is_user_task = idx == last_user_idx
            if isinstance(item, str):
                inp[idx] = acc.sanitize_text(
                    item,
                    source=f"openai.responses.input[{idx}]",
                    is_user_task=is_user_task,
                )
            elif isinstance(item, dict):
                item_type = item.get("type")
                role = item.get("role")
                item_is_user = is_user_task and (role in {None, "user"})

                if item_type == "function_call_output" and isinstance(item.get("output"), str):
                    item["output"] = acc.sanitize_text(
                        item["output"],
                        source=f"openai.responses.input[{idx}].output",
                        is_user_task=False,
                    )
                    continue

                if item_type == "function_call" and isinstance(item.get("arguments"), str):
                    item["arguments"] = acc.sanitize_json_string(
                        item["arguments"],
                        source=f"openai.responses.input[{idx}].arguments",
                        is_user_task=False,
                    )
                    continue

                if isinstance(item.get("text"), str):
                    item["text"] = acc.sanitize_text(
                        item["text"],
                        source=f"openai.responses.input[{idx}].text",
                        is_user_task=item_is_user,
                    )

                content = item.get("content")
                if isinstance(content, str):
                    item["content"] = acc.sanitize_text(
                        content,
                        source=f"openai.responses.input[{idx}].content",
                        is_user_task=item_is_user,
                    )
                elif isinstance(content, list):
                    for part_idx, part in enumerate(content):
                        if isinstance(part, str):
                            content[part_idx] = acc.sanitize_text(
                                part,
                                source=f"openai.responses.input[{idx}].content[{part_idx}]",
                                is_user_task=item_is_user,
                            )
                        elif isinstance(part, dict) and isinstance(part.get("text"), str):
                            part["text"] = acc.sanitize_text(
                                part["text"],
                                source=f"openai.responses.input[{idx}].content[{part_idx}].text",
                                is_user_task=item_is_user,
                            )

    return acc.to_outcome(data)


def rehydrate_openai_responses_response(
    payload: Mapping[str, Any],
    vault: VaultProtocol,
) -> tuple[dict[str, Any], int]:
    """Re-hydrate a non-streaming OpenAI Responses JSON response."""
    data = copy.deepcopy(dict(payload))
    counter = _PlaceholderCounter(vault.rehydratable_map().keys())

    if isinstance(data.get("output_text"), str):
        data["output_text"] = _rehydrate_str(data["output_text"], vault, counter)

    output = data.get("output")
    if isinstance(output, list):
        for item in output:
            if not isinstance(item, dict):
                continue
            content = item.get("content")
            if isinstance(content, list):
                for part in content:
                    if not isinstance(part, dict):
                        continue
                    if isinstance(part.get("text"), str):
                        part["text"] = _rehydrate_str(part["text"], vault, counter)
                    if isinstance(part.get("refusal"), str):
                        part["refusal"] = _rehydrate_str(part["refusal"], vault, counter)
            if isinstance(item.get("arguments"), str):
                item["arguments"] = _rehydrate_json_string(item["arguments"], vault, counter)

    return data, counter.count


class OpenAIResponsesSSERehydrator:
    """Streaming SSE re-hydrator for OpenAI ``/v1/responses``."""

    def __init__(self, vault: VaultProtocol, rehydrator_factory: RehydratorFactory) -> None:
        self._vault = vault
        self._json_vault = _JsonEscapingVaultProxy(vault)
        self._factory = rehydrator_factory
        self._parser = SSEParser()
        self._keys = tuple(vault.rehydratable_map().keys())

        self._text_rehydrators: dict[tuple[int, int], StreamingRehydratorProtocol] = {}
        self._text_counters: dict[tuple[int, int], _PlaceholderCounter] = {}
        self._text_meta: dict[tuple[int, int], dict[str, Any]] = {}

        self._arg_rehydrators: dict[int, StreamingRehydratorProtocol] = {}
        self._arg_counters: dict[int, _PlaceholderCounter] = {}
        self._arg_meta: dict[int, dict[str, Any]] = {}

    @property
    def rehydrated_count(self) -> int:
        return sum(c.count for c in self._text_counters.values()) + sum(
            c.count for c in self._arg_counters.values()
        )

    def _get_text(
        self, key: tuple[int, int]
    ) -> tuple[StreamingRehydratorProtocol, _PlaceholderCounter]:
        if key not in self._text_rehydrators:
            self._text_rehydrators[key] = self._factory(self._vault)
            self._text_counters[key] = _PlaceholderCounter(self._keys)
        return self._text_rehydrators[key], self._text_counters[key]

    def _get_args(
        self, output_idx: int
    ) -> tuple[StreamingRehydratorProtocol, _PlaceholderCounter]:
        if output_idx not in self._arg_rehydrators:
            self._arg_rehydrators[output_idx] = self._factory(self._json_vault)
            self._arg_counters[output_idx] = _PlaceholderCounter(self._keys)
        return self._arg_rehydrators[output_idx], self._arg_counters[output_idx]

    def feed(self, text: str) -> list[str]:
        output: list[str] = []
        for frame in self._parser.feed(text):
            output.extend(self._process_frame(frame))
        return output

    def finish(self) -> list[str]:
        output: list[str] = []
        for frame in self._parser.flush():
            output.extend(self._process_frame(frame))
        output.extend(self._flush_all_remaining())
        return output

    def _process_frame(self, frame: SSEFrame) -> list[str]:
        if not frame.has_data:
            serialized = frame.serialize()
            return [serialized] if serialized else []

        raw_data = frame.data.strip()
        if raw_data == "[DONE]":
            out = self._flush_all_remaining()
            out.append(frame.serialize(override_data="[DONE]"))
            return out

        try:
            obj = json.loads(raw_data)
        except (ValueError, TypeError):
            return [frame.serialize()]

        if not isinstance(obj, dict):
            return [frame.serialize()]

        event_type = obj.get("type") or frame.event or ""

        if event_type == "response.output_text.delta" and isinstance(obj.get("delta"), str):
            key = (int(obj.get("output_index", 0)), int(obj.get("content_index", 0)))
            self._text_meta[key] = {
                k: obj[k]
                for k in ("item_id", "output_index", "content_index")
                if k in obj
            }
            reh, cnt = self._get_text(key)
            cnt.observe_stream_chunk(obj["delta"])
            obj["delta"] = reh.feed(obj["delta"])
            return [frame.serialize(override_data=json.dumps(obj, ensure_ascii=False))]

        if event_type == "response.output_text.done":
            key = (int(obj.get("output_index", 0)), int(obj.get("content_index", 0)))
            out = self._flush_text_key(key, has_event_header=frame.event is not None)
            if isinstance(obj.get("text"), str):
                obj["text"] = self._vault.rehydrate_text(obj["text"])
            out.append(frame.serialize(override_data=json.dumps(obj, ensure_ascii=False)))
            return out

        if event_type == "response.function_call_arguments.delta" and isinstance(
            obj.get("delta"), str
        ):
            output_idx = int(obj.get("output_index", 0))
            self._arg_meta[output_idx] = {
                k: obj[k]
                for k in ("item_id", "output_index", "call_id", "name")
                if k in obj
            }
            reh, cnt = self._get_args(output_idx)
            cnt.observe_stream_chunk(obj["delta"])
            obj["delta"] = reh.feed(obj["delta"])
            return [frame.serialize(override_data=json.dumps(obj, ensure_ascii=False))]

        if event_type == "response.function_call_arguments.done":
            output_idx = int(obj.get("output_index", 0))
            had_deltas = output_idx in self._arg_counters
            out = self._flush_arg_key(output_idx, has_event_header=frame.event is not None)
            if isinstance(obj.get("arguments"), str):
                counter = (
                    _PlaceholderCounter(())
                    if had_deltas
                    else self._arg_counters.setdefault(output_idx, _PlaceholderCounter(self._keys))
                )
                obj["arguments"] = _rehydrate_json_string(
                    obj["arguments"], self._vault, counter
                )
            out.append(frame.serialize(override_data=json.dumps(obj, ensure_ascii=False)))
            return out

        if event_type == "response.output_item.done":
            output_idx = int(obj.get("output_index", 0))
            out = self._flush_output_index(output_idx, has_event_header=frame.event is not None)
            item = obj.get("item")
            if isinstance(item, dict):
                dummy_counter = _PlaceholderCounter(())
                content = item.get("content")
                if isinstance(content, list):
                    for part in content:
                        if not isinstance(part, dict):
                            continue
                        if isinstance(part.get("text"), str):
                            part["text"] = _rehydrate_str(part["text"], self._vault, dummy_counter)
                        if isinstance(part.get("refusal"), str):
                            part["refusal"] = _rehydrate_str(
                                part["refusal"], self._vault, dummy_counter
                            )
                if isinstance(item.get("arguments"), str):
                    item["arguments"] = _rehydrate_json_string(
                        item["arguments"], self._vault, dummy_counter
                    )
            out.append(frame.serialize(override_data=json.dumps(obj, ensure_ascii=False)))
            return out

        if event_type in {"response.completed", "response.done"}:
            out = self._flush_all_remaining(has_event_header=frame.event is not None)
            if isinstance(obj.get("response"), dict):
                rehydrated_resp, _ = rehydrate_openai_responses_response(
                    obj["response"], self._vault
                )
                obj["response"] = rehydrated_resp
            out.append(frame.serialize(override_data=json.dumps(obj, ensure_ascii=False)))
            return out

        return [frame.serialize()]

    def _flush_text_key(
        self, key: tuple[int, int], *, has_event_header: bool = True
    ) -> list[str]:
        if key not in self._text_rehydrators:
            return []
        self._text_counters[key].finish_stream()
        flushed = self._text_rehydrators[key].flush()
        if not flushed:
            return []
        meta = self._text_meta.get(key, {"output_index": key[0], "content_index": key[1]})
        payload = {"type": "response.output_text.delta", **meta, "delta": flushed}
        encoded = json.dumps(payload, ensure_ascii=False)
        if has_event_header:
            return [f"event: response.output_text.delta\ndata: {encoded}\n\n"]
        return [f"data: {encoded}\n\n"]

    def _flush_arg_key(self, output_idx: int, *, has_event_header: bool = True) -> list[str]:
        if output_idx not in self._arg_rehydrators:
            return []
        self._arg_counters[output_idx].finish_stream()
        flushed = self._arg_rehydrators[output_idx].flush()
        if not flushed:
            return []
        meta = self._arg_meta.get(output_idx, {"output_index": output_idx})
        payload = {"type": "response.function_call_arguments.delta", **meta, "delta": flushed}
        encoded = json.dumps(payload, ensure_ascii=False)
        if has_event_header:
            return [f"event: response.function_call_arguments.delta\ndata: {encoded}\n\n"]
        return [f"data: {encoded}\n\n"]

    def _flush_output_index(
        self, output_idx: int, *, has_event_header: bool = True
    ) -> list[str]:
        out: list[str] = []
        for key in sorted(k for k in self._text_rehydrators if k[0] == output_idx):
            out.extend(self._flush_text_key(key, has_event_header=has_event_header))
        if output_idx in self._arg_rehydrators:
            out.extend(self._flush_arg_key(output_idx, has_event_header=has_event_header))
        return out

    def _flush_all_remaining(self, *, has_event_header: bool = True) -> list[str]:
        out: list[str] = []
        for key in sorted(self._text_rehydrators):
            out.extend(self._flush_text_key(key, has_event_header=has_event_header))
        for output_idx in sorted(self._arg_rehydrators):
            out.extend(self._flush_arg_key(output_idx, has_event_header=has_event_header))
        return out


# ---------------------------------------------------------------------------
# 3. Anthropic Messages API (/v1/messages)
# ---------------------------------------------------------------------------


def _find_latest_anthropic_user_text(
    messages: list[Any],
) -> tuple[int, int | None]:
    """Return ``(msg_idx, block_idx_or_None)`` for the latest user text block."""
    latest: tuple[int, int | None] = (-1, None)
    for idx, msg in enumerate(messages):
        if not isinstance(msg, dict) or msg.get("role") != "user":
            continue
        content = msg.get("content")
        if isinstance(content, str):
            latest = (idx, None)
        elif isinstance(content, list):
            for block_idx, block in enumerate(content):
                if isinstance(block, str):
                    latest = (idx, block_idx)
                elif (
                    isinstance(block, dict)
                    and block.get("type") == "text"
                    and isinstance(block.get("text"), str)
                ):
                    latest = (idx, block_idx)
    return latest


def _sanitize_anthropic_tool_result_content(
    content: Any,
    acc: _SanitizeAccumulator,
    *,
    source: str,
) -> Any:
    if isinstance(content, str):
        return acc.sanitize_text(content, source=source, is_user_task=False)
    if isinstance(content, list):
        sanitized_list: list[Any] = []
        for idx, item in enumerate(content):
            if isinstance(item, str):
                sanitized_list.append(
                    acc.sanitize_text(item, source=f"{source}[{idx}]", is_user_task=False)
                )
            elif isinstance(item, dict):
                item_copy = dict(item)
                if item_copy.get("type") == "text" and isinstance(item_copy.get("text"), str):
                    item_copy["text"] = acc.sanitize_text(
                        item_copy["text"],
                        source=f"{source}[{idx}].text",
                        is_user_task=False,
                    )
                elif item_copy.get("type") == "tool_result" and "content" in item_copy:
                    item_copy["content"] = _sanitize_anthropic_tool_result_content(
                        item_copy["content"],
                        acc,
                        source=f"{source}[{idx}].content",
                    )
                sanitized_list.append(item_copy)
            else:
                sanitized_list.append(item)
        return sanitized_list
    return content


def sanitize_anthropic_messages_request(
    payload: Mapping[str, Any],
    sanitizer: SanitizerProtocol,
    vault: VaultProtocol | None,
) -> PayloadSanitizeOutcome:
    """Sanitize an Anthropic ``/v1/messages`` request payload."""
    data = copy.deepcopy(dict(payload))
    acc = _SanitizeAccumulator(sanitizer, vault)

    system = data.get("system")
    if isinstance(system, str):
        data["system"] = acc.sanitize_text(
            system,
            source="anthropic.system",
            is_user_task=False,
        )
    elif isinstance(system, list):
        for idx, block in enumerate(system):
            if isinstance(block, str):
                system[idx] = acc.sanitize_text(
                    block,
                    source=f"anthropic.system[{idx}]",
                    is_user_task=False,
                )
            elif (
                isinstance(block, dict)
                and block.get("type") == "text"
                and isinstance(block.get("text"), str)
            ):
                block["text"] = acc.sanitize_text(
                    block["text"],
                    source=f"anthropic.system[{idx}].text",
                    is_user_task=False,
                )

    messages = data.get("messages")
    if isinstance(messages, list):
        latest_msg_idx, latest_block_idx = _find_latest_anthropic_user_text(messages)
        for idx, msg in enumerate(messages):
            if not isinstance(msg, dict):
                continue
            content = msg.get("content")
            if isinstance(content, str):
                is_user_task = idx == latest_msg_idx and latest_block_idx is None
                msg["content"] = acc.sanitize_text(
                    content,
                    source=f"anthropic.messages[{idx}].content",
                    is_user_task=is_user_task,
                )
            elif isinstance(content, list):
                for block_idx, block in enumerate(content):
                    if isinstance(block, str):
                        is_user_task = idx == latest_msg_idx and block_idx == latest_block_idx
                        content[block_idx] = acc.sanitize_text(
                            block,
                            source=f"anthropic.messages[{idx}].content[{block_idx}]",
                            is_user_task=is_user_task,
                        )
                    elif isinstance(block, dict):
                        block_type = block.get("type")
                        if block_type == "text" and isinstance(block.get("text"), str):
                            is_user_task = (
                                idx == latest_msg_idx and block_idx == latest_block_idx
                            )
                            block["text"] = acc.sanitize_text(
                                block["text"],
                                source=f"anthropic.messages[{idx}].content[{block_idx}].text",
                                is_user_task=is_user_task,
                            )
                        elif block_type == "tool_result" and "content" in block:
                            block["content"] = _sanitize_anthropic_tool_result_content(
                                block["content"],
                                acc,
                                source=f"anthropic.messages[{idx}].content[{block_idx}].content",
                            )
                        elif block_type == "tool_use" and "input" in block:
                            block["input"] = acc.sanitize_json_value(
                                block["input"],
                                source=f"anthropic.messages[{idx}].content[{block_idx}].input",
                                is_user_task=False,
                            )

    return acc.to_outcome(data)


def rehydrate_anthropic_messages_response(
    payload: Mapping[str, Any],
    vault: VaultProtocol,
) -> tuple[dict[str, Any], int]:
    """Re-hydrate a non-streaming Anthropic Messages JSON response."""
    data = copy.deepcopy(dict(payload))
    counter = _PlaceholderCounter(vault.rehydratable_map().keys())
    content = data.get("content")
    if isinstance(content, list):
        for block in content:
            if not isinstance(block, dict):
                continue
            block_type = block.get("type")
            if block_type == "text" and isinstance(block.get("text"), str):
                block["text"] = _rehydrate_str(block["text"], vault, counter)
            elif block_type == "thinking" and isinstance(block.get("thinking"), str):
                block["thinking"] = _rehydrate_str(block["thinking"], vault, counter)
            elif block_type == "tool_use" and "input" in block:
                block["input"] = _rehydrate_json_value(block["input"], vault, counter)
    return data, counter.count


class AnthropicSSERehydrator:
    """Streaming SSE re-hydrator for Anthropic ``/v1/messages``."""

    def __init__(self, vault: VaultProtocol, rehydrator_factory: RehydratorFactory) -> None:
        self._vault = vault
        self._json_vault = _JsonEscapingVaultProxy(vault)
        self._factory = rehydrator_factory
        self._parser = SSEParser()
        self._keys = tuple(vault.rehydratable_map().keys())

        self._text_rehydrators: dict[int, StreamingRehydratorProtocol] = {}
        self._text_counters: dict[int, _PlaceholderCounter] = {}
        self._thinking_rehydrators: dict[int, StreamingRehydratorProtocol] = {}
        self._thinking_counters: dict[int, _PlaceholderCounter] = {}
        self._json_rehydrators: dict[int, StreamingRehydratorProtocol] = {}
        self._json_counters: dict[int, _PlaceholderCounter] = {}

    @property
    def rehydrated_count(self) -> int:
        return (
            sum(c.count for c in self._text_counters.values())
            + sum(c.count for c in self._thinking_counters.values())
            + sum(c.count for c in self._json_counters.values())
        )

    def _get_text(
        self, block_idx: int
    ) -> tuple[StreamingRehydratorProtocol, _PlaceholderCounter]:
        if block_idx not in self._text_rehydrators:
            self._text_rehydrators[block_idx] = self._factory(self._vault)
            self._text_counters[block_idx] = _PlaceholderCounter(self._keys)
        return self._text_rehydrators[block_idx], self._text_counters[block_idx]

    def _get_thinking(
        self, block_idx: int
    ) -> tuple[StreamingRehydratorProtocol, _PlaceholderCounter]:
        if block_idx not in self._thinking_rehydrators:
            self._thinking_rehydrators[block_idx] = self._factory(self._vault)
            self._thinking_counters[block_idx] = _PlaceholderCounter(self._keys)
        return self._thinking_rehydrators[block_idx], self._thinking_counters[block_idx]

    def _get_json(
        self, block_idx: int
    ) -> tuple[StreamingRehydratorProtocol, _PlaceholderCounter]:
        if block_idx not in self._json_rehydrators:
            self._json_rehydrators[block_idx] = self._factory(self._json_vault)
            self._json_counters[block_idx] = _PlaceholderCounter(self._keys)
        return self._json_rehydrators[block_idx], self._json_counters[block_idx]

    def feed(self, text: str) -> list[str]:
        output: list[str] = []
        for frame in self._parser.feed(text):
            output.extend(self._process_frame(frame))
        return output

    def finish(self) -> list[str]:
        output: list[str] = []
        for frame in self._parser.flush():
            output.extend(self._process_frame(frame))
        output.extend(self._flush_all_blocks())
        return output

    def _process_frame(self, frame: SSEFrame) -> list[str]:
        if not frame.has_data:
            serialized = frame.serialize()
            return [serialized] if serialized else []

        raw_data = frame.data.strip()
        try:
            obj = json.loads(raw_data)
        except (ValueError, TypeError):
            return [frame.serialize()]

        if not isinstance(obj, dict):
            return [frame.serialize()]

        event_type = frame.event or obj.get("type") or ""

        if event_type == "content_block_start":
            block_idx = int(obj.get("index", 0))
            cb = obj.get("content_block")
            if isinstance(cb, dict) and cb.get("type") == "text":
                initial_text = cb.get("text")
                if isinstance(initial_text, str) and initial_text:
                    reh, cnt = self._get_text(block_idx)
                    cnt.observe_stream_chunk(initial_text)
                    cb["text"] = reh.feed(initial_text)
            elif isinstance(cb, dict) and cb.get("type") == "thinking":
                initial_thinking = cb.get("thinking")
                if isinstance(initial_thinking, str) and initial_thinking:
                    reh, cnt = self._get_thinking(block_idx)
                    cnt.observe_stream_chunk(initial_thinking)
                    cb["thinking"] = reh.feed(initial_thinking)
            return [frame.serialize(override_data=json.dumps(obj, ensure_ascii=False))]

        if event_type == "content_block_delta":
            block_idx = int(obj.get("index", 0))
            delta = obj.get("delta")
            if isinstance(delta, dict):
                delta_type = delta.get("type")
                if delta_type == "text_delta" and isinstance(delta.get("text"), str):
                    reh, cnt = self._get_text(block_idx)
                    cnt.observe_stream_chunk(delta["text"])
                    delta["text"] = reh.feed(delta["text"])
                elif delta_type == "thinking_delta" and isinstance(delta.get("thinking"), str):
                    reh, cnt = self._get_thinking(block_idx)
                    cnt.observe_stream_chunk(delta["thinking"])
                    delta["thinking"] = reh.feed(delta["thinking"])
                elif delta_type == "input_json_delta" and isinstance(
                    delta.get("partial_json"), str
                ):
                    reh, cnt = self._get_json(block_idx)
                    cnt.observe_stream_chunk(delta["partial_json"])
                    delta["partial_json"] = reh.feed(delta["partial_json"])
            return [frame.serialize(override_data=json.dumps(obj, ensure_ascii=False))]

        if event_type == "content_block_stop":
            block_idx = int(obj.get("index", 0))
            out = self._flush_block(block_idx)
            out.append(frame.serialize(override_data=json.dumps(obj, ensure_ascii=False)))
            return out

        if event_type == "message_stop":
            out = self._flush_all_blocks()
            out.append(frame.serialize(override_data=json.dumps(obj, ensure_ascii=False)))
            return out

        return [frame.serialize()]

    def _flush_block(self, block_idx: int) -> list[str]:
        out: list[str] = []
        if block_idx in self._text_rehydrators:
            self._text_counters[block_idx].finish_stream()
            flushed = self._text_rehydrators[block_idx].flush()
            if flushed:
                payload = {
                    "type": "content_block_delta",
                    "index": block_idx,
                    "delta": {"type": "text_delta", "text": flushed},
                }
                out.append(
                    f"event: content_block_delta\ndata: {json.dumps(payload, ensure_ascii=False)}\n\n"
                )

        if block_idx in self._thinking_rehydrators:
            self._thinking_counters[block_idx].finish_stream()
            flushed = self._thinking_rehydrators[block_idx].flush()
            if flushed:
                payload = {
                    "type": "content_block_delta",
                    "index": block_idx,
                    "delta": {"type": "thinking_delta", "thinking": flushed},
                }
                out.append(
                    f"event: content_block_delta\ndata: {json.dumps(payload, ensure_ascii=False)}\n\n"
                )

        if block_idx in self._json_rehydrators:
            self._json_counters[block_idx].finish_stream()
            flushed = self._json_rehydrators[block_idx].flush()
            if flushed:
                payload = {
                    "type": "content_block_delta",
                    "index": block_idx,
                    "delta": {"type": "input_json_delta", "partial_json": flushed},
                }
                out.append(
                    f"event: content_block_delta\ndata: {json.dumps(payload, ensure_ascii=False)}\n\n"
                )
        return out

    def _flush_all_blocks(self) -> list[str]:
        indices = sorted(
            set(self._text_rehydrators)
            | set(self._thinking_rehydrators)
            | set(self._json_rehydrators)
        )
        out: list[str] = []
        for idx in indices:
            out.extend(self._flush_block(idx))
        return out


def _collect_text_content(content: Any) -> str:
    """Flatten string or structured text-block content into a single string."""
    if isinstance(content, str):
        return content.strip()
    if isinstance(content, list):
        parts: list[str] = []
        for item in content:
            if isinstance(item, str):
                stripped = item.strip()
                if stripped:
                    parts.append(stripped)
            elif isinstance(item, dict):
                item_type = item.get("type")
                if item_type in {None, "text", "input_text"} and isinstance(item.get("text"), str):
                    stripped = item["text"].strip()
                    if stripped:
                        parts.append(stripped)
                elif item_type == "tool_result" and "content" in item:
                    nested = _collect_text_content(item["content"])
                    if nested:
                        parts.append(nested)
        return " ".join(parts)
    return ""


def extract_turn_segments(
    protocol: str,
    payload: Mapping[str, Any],
) -> list[tuple[str, str]]:
    """Extract ordered ``(role, text)`` user/tool turn segments for multi-turn defense.

    Returns segments labeled ``"user"`` or ``"tool"`` while ignoring ``system`` and
    ``assistant`` turns so consecutive user/tool prompts can be evaluated across
    adjacent turns for split-injection attacks.
    """
    segments: list[tuple[str, str]] = []

    if protocol == "openai_chat":
        messages = payload.get("messages")
        if isinstance(messages, list):
            for msg in messages:
                if not isinstance(msg, dict):
                    continue
                role = msg.get("role")
                if role not in {"user", "tool"}:
                    continue
                text = _collect_text_content(msg.get("content"))
                if text:
                    segments.append((str(role), text))
        return segments

    if protocol == "openai_responses":
        inp = payload.get("input")
        if isinstance(inp, str):
            stripped = inp.strip()
            if stripped:
                segments.append(("user", stripped))
        elif isinstance(inp, list):
            for item in inp:
                if isinstance(item, str):
                    stripped = item.strip()
                    if stripped:
                        segments.append(("user", stripped))
                elif isinstance(item, dict):
                    item_type = item.get("type")
                    role = item.get("role")
                    if item_type == "function_call_output" and isinstance(item.get("output"), str):
                        stripped = item["output"].strip()
                        if stripped:
                            segments.append(("tool", stripped))
                    elif item_type != "function_call" and role in {None, "user"}:
                        parts: list[str] = []
                        if isinstance(item.get("text"), str) and item["text"].strip():
                            parts.append(item["text"].strip())
                        content_text = _collect_text_content(item.get("content"))
                        if content_text:
                            parts.append(content_text)
                        if parts:
                            segments.append(("user", " ".join(parts)))
        return segments

    if protocol == "anthropic_messages":
        messages = payload.get("messages")
        if isinstance(messages, list):
            for msg in messages:
                if not isinstance(msg, dict) or msg.get("role") != "user":
                    continue
                content = msg.get("content")
                if isinstance(content, str):
                    stripped = content.strip()
                    if stripped:
                        segments.append(("user", stripped))
                elif isinstance(content, list):
                    for block in content:
                        if isinstance(block, str):
                            stripped = block.strip()
                            if stripped:
                                segments.append(("user", stripped))
                        elif isinstance(block, dict):
                            block_type = block.get("type")
                            if block_type == "text" and isinstance(block.get("text"), str):
                                stripped = block["text"].strip()
                                if stripped:
                                    segments.append(("user", stripped))
                            elif block_type == "tool_result" and "content" in block:
                                tool_text = _collect_text_content(block["content"])
                                if tool_text:
                                    segments.append(("tool", tool_text))
        return segments

    return segments


__all__ = [
    "AnthropicSSERehydrator",
    "OpenAIChatSSERehydrator",
    "OpenAIResponsesSSERehydrator",
    "PayloadSanitizeOutcome",
    "RehydratorFactory",
    "SSEFrame",
    "SSEParser",
    "extract_turn_segments",
    "rehydrate_anthropic_messages_response",
    "rehydrate_openai_chat_response",
    "rehydrate_openai_responses_response",
    "sanitize_anthropic_messages_request",
    "sanitize_openai_chat_request",
    "sanitize_openai_responses_request",
]
