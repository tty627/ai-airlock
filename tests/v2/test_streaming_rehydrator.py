"""Unit and fuzz/property tests for StreamingRehydrator."""

from __future__ import annotations

import random

from airlock.v2.contracts import EntityCategory, StreamingRehydratorProtocol
from airlock.v2.vault import ReversibleVault, StreamingRehydrator


def _run_stream(rehydrator: StreamingRehydrator, chunks: list[str]) -> str:
    pieces = [rehydrator.feed(chunk) for chunk in chunks]
    pieces.append(rehydrator.flush())
    return "".join(pieces)


def _random_splits(text: str, rng: random.Random) -> list[str]:
    chunks: list[str] = []
    idx = 0
    n = len(text)
    while idx < n:
        step = rng.randint(1, min(12, n - idx))
        chunks.append(text[idx : idx + step])
        idx += step
    return chunks


def _build_sample_vault() -> tuple[ReversibleVault, dict[str, str]]:
    vault = ReversibleVault(session_id="sess-stream")
    p_email1 = vault.register("EMAIL", EntityCategory.PII, "alice@acme.corp", rehydratable=True)
    p_email2 = vault.register("EMAIL", EntityCategory.PII, "bob@acme.corp", rehydratable=True)
    p_ip = vault.register("IPV4", EntityCategory.INTERNAL_INFRA, "10.42.0.15", rehydratable=True)
    p_dom = vault.register(
        "INTERNAL_DOMAIN",
        EntityCategory.INTERNAL_INFRA,
        "billing-db.prod.internal",
        rehydratable=True,
    )
    p_ctr = vault.register("CONTRACT_ID", EntityCategory.CUSTOM, "CTR-2026-8842", rehydratable=True)
    p_sec = vault.register(
        "API_KEY", EntityCategory.SECRET, "sk-pr" "oj-neverrestorethis12345", rehydratable=True
    )
    return vault, {
        "email1": p_email1,
        "email2": p_email2,
        "ip": p_ip,
        "dom": p_dom,
        "ctr": p_ctr,
        "sec": p_sec,
    }


def test_conforms_to_streaming_protocol() -> None:
    vault, _ = _build_sample_vault()
    stream = StreamingRehydrator(vault)
    assert isinstance(stream, StreamingRehydratorProtocol)


def test_zero_latency_for_plain_text_and_immediate_false_prefix_flush() -> None:
    vault, _ = _build_sample_vault()
    stream = StreamingRehydrator(vault)

    # Normal text without '[' emits immediately.
    assert stream.feed("Hello world, no brackets here.") == "Hello world, no brackets here."

    # Markdown link '[click here](url)': '[' buffers 1 char, 'c' breaks prefix -> flushes immediately!
    assert stream.feed("[") == ""
    assert stream.feed("c") == "[c"
    assert stream.feed("lick here](https://example.com)") == "lick here](https://example.com)"

    # JSON array '[1, 2, 3]' flushes immediately upon '1'.
    assert stream.feed("[") == ""
    assert stream.feed("1") == "[1"
    assert stream.feed(", 2, 3]") == ", 2, 3]"

    # Unknown lowercase bracket expression 'foo[bar]' flushes immediately in a single chunk.
    assert stream.feed("foo[bar]") == "foo[bar]"
    assert stream.flush() == ""
    assert stream.replacements_made == 0


def test_one_char_splits_and_adjacent_placeholders() -> None:
    vault, p = _build_sample_vault()
    full_text = (
        f"Contact {p['email1']} or {p['email2']} about {p['dom']} ({p['ip']}).\n"
        f"Adjacent: {p['email1']},{p['ip']} and {p['email1']}{p['ctr']}.\n"
        f"Secret stays redacted: {p['sec']}.\n"
        f"Markdown [click here](https://docs.example.com) and JSON [1, 2, 3].\n"
        f"Nested: [{p['email1']}] and [[{p['ip']}]].\n"
        f"Fake partial before real: [EMA{p['email1']} and [NOT_A_TOKEN] ok.\n"
        f"Truncated tail: [EMA"
    )
    expected = vault.rehydrate_text(full_text)

    # 1-char splits
    rehydrator = StreamingRehydrator(vault)
    actual_1char = _run_stream(rehydrator, list(full_text))
    assert actual_1char == expected
    assert rehydrator.replacements_made == 11
    assert "[API_KEY_REDACTED]" in actual_1char
    assert "sk-pr" "oj-neverrestorethis12345" not in actual_1char
    assert actual_1char.endswith("Truncated tail: [EMA")
    # Calling flush() again is a clean no-op.
    assert rehydrator.flush() == ""


def test_random_chunk_splits_property_fuzz_100_trials() -> None:
    vault, p = _build_sample_vault()
    full_text = (
        f"Summary for {p['ctr']}: owner {p['email1']} escalated {p['dom']} ({p['ip']}).\n"
        f"See [incident playbook](https://wiki.example.com/runbook) with payload [1,2,3].\n"
        f"Tight pair: {p['email1']}{p['email2']}{p['ip']} | comma: {p['email1']},{p['ip']}.\n"
        f"Brackets: [[{p['email1']}]] [foo[bar]] [EMA[{p['dom']} [UNKNOWN_999] {p['sec']}.\n"
        f"Dangling at EOF: [INTERNAL_DOM"
    )
    expected = vault.rehydrate_text(full_text)

    rng = random.Random(20260417)
    for trial in range(100):
        chunks = _random_splits(full_text, rng)
        stream = StreamingRehydrator(vault)
        actual = _run_stream(stream, chunks)
        assert actual == expected, f"Mismatch on random split trial {trial}: chunks={chunks!r}"
        assert stream.replacements_made == 11


def test_nested_brackets_and_truncated_eof_edge_cases() -> None:
    vault, p = _build_sample_vault()

    cases = [
        f"[[{p['email1']}]]",
        f"[[[{p['email1']}]]]",
        f"[EMA{p['email1']}",
        f"[EMAIL_00{p['email1']}",
        "[",
        "[EMA",
        "[EMAIL_001",
        f"{p['email1']}[",
        f"{p['email1']}[EMA",
        "[API_KEY_REDACTED]",
        "[UNKNOWN_001]",
        "[[1, 2], [3, 4]]",
        "[click here](https://example.com) -> [another link](https://example.org)",
    ]

    for text in cases:
        expected = vault.rehydrate_text(text)
        # Single chunk
        assert _run_stream(StreamingRehydrator(vault), [text]) == expected
        # 1-char splits
        assert _run_stream(StreamingRehydrator(vault), list(text)) == expected
        # 2-char splits
        chunks_2 = [text[i : i + 2] for i in range(0, len(text), 2)]
        assert _run_stream(StreamingRehydrator(vault), chunks_2) == expected


def test_from_mapping_and_custom_keys_and_no_double_expansion() -> None:
    # Includes lowercase custom key and anti-double-expansion value.
    mapping = {
        "[EMAIL_001]": "alice@corp.com",
        "[CUSTOM_001]": "[EMAIL_001]",
        "[custom-tag]": "RESOLVED_TAG",
    }
    text = "a=[CUSTOM_001] b=[EMAIL_001] c=[custom-tag] d=[API_KEY_REDACTED]"
    expected = "a=[EMAIL_001] b=alice@corp.com c=RESOLVED_TAG d=[API_KEY_REDACTED]"

    stream_whole = StreamingRehydrator.from_mapping(mapping)
    assert _run_stream(stream_whole, [text]) == expected
    assert stream_whole.replacements_made == 3

    stream_1char = StreamingRehydrator.from_mapping(mapping)
    assert _run_stream(stream_1char, list(text)) == expected
    assert stream_1char.replacements_made == 3


def test_overlapping_custom_prefix_keys_midstream_and_eof() -> None:
    mapping = {
        "[A]": "SHORT",
        "[A][B]": "LONG",
    }
    for text, expected in [
        ("[A][B]!", "LONG!"),
        ("[A][C]!", "SHORT[C]!"),
        ("[A][", "SHORT["),
        ("[A]", "SHORT"),
    ]:
        assert _run_stream(StreamingRehydrator.from_mapping(mapping), [text]) == expected
        assert _run_stream(StreamingRehydrator.from_mapping(mapping), list(text)) == expected


def test_long_fake_uppercase_prefix_bounded_buffering() -> None:
    vault, p = _build_sample_vault()
    fake = "[" + ("A" * 100)
    stream = StreamingRehydrator(vault, max_placeholder_len=32)

    # Feeding 64 chars of fake uppercase prefix must flush once max_placeholder_len is exceeded,
    # not wait indefinitely until EOF.
    emitted_so_far = stream.feed(fake)
    assert len(emitted_so_far) == len(fake)
    assert emitted_so_far == fake

    # Real placeholder after long fake prefix still resolves cleanly.
    rest = stream.feed(f" {p['email1']}") + stream.flush()
    assert rest == " alice@acme.corp"
    assert stream.replacements_made == 1


def test_expired_vault_passes_placeholders_untouched() -> None:
    vault = ReversibleVault(session_id="sess-exp", ttl_seconds=0)
    p = vault.register("EMAIL", EntityCategory.PII, "alice@corp.com", rehydratable=True)
    stream = StreamingRehydrator(vault)
    assert _run_stream(stream, list(f"Hello {p}")) == f"Hello {p}"
    assert stream.replacements_made == 0
