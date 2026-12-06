"""Structure-aware context chunker and BM25 + operational-signal retriever.

Replaces v1's fixed 256-byte truncation with logical chunking for logs,
stack traces, source code, YAML/JSON/TOML/CSV/Markdown configs, and general-purpose
BM25 retrieval across ASCII identifiers and CJK bigrams.
"""

from __future__ import annotations

import hashlib
import math
import re
from collections import Counter
from collections.abc import Sequence
from collections.abc import Set as AbstractSet
from pathlib import Path
from typing import Any, Final

from airlock.v2.compiler.log_cluster import (
    LogClusterSummary,
    cluster_log_document,
    is_log_like,
)
from airlock.v2.contracts import EvidenceChunk, IngestionReport, LoadedDocument

# ---------------------------------------------------------------------------
# Token estimation (tiktoken cl100k_base when available, deterministic fallback)
# ---------------------------------------------------------------------------

_TIKTOKEN_STATE: dict[str, Any] = {"initialized": False, "encoder": None}


def _get_tiktoken_encoder() -> Any | None:
    if not _TIKTOKEN_STATE["initialized"]:
        _TIKTOKEN_STATE["initialized"] = True
        try:
            import tiktoken

            _TIKTOKEN_STATE["encoder"] = tiktoken.get_encoding("cl100k_base")
        except Exception:
            _TIKTOKEN_STATE["encoder"] = None
    return _TIKTOKEN_STATE["encoder"]


def estimate_tokens(text: str) -> int:
    """Estimate token count using ``tiktoken`` ``cl100k_base`` or UTF-8 byte/4 fallback."""

    if not text:
        return 0
    encoder = _get_tiktoken_encoder()
    if encoder is not None:
        try:
            return len(encoder.encode(text, disallowed_special=()))
        except Exception:
            pass
    return max(1, (len(text.encode("utf-8")) + 3) // 4)


# ---------------------------------------------------------------------------
# Structural chunking helpers
# ---------------------------------------------------------------------------

_CODE_EXTENSIONS: Final[frozenset[str]] = frozenset(
    {
        ".py",
        ".js",
        ".jsx",
        ".ts",
        ".tsx",
        ".go",
        ".rs",
        ".java",
        ".kt",
        ".swift",
        ".cs",
        ".c",
        ".cpp",
        ".h",
        ".hpp",
        ".rb",
        ".php",
        ".sh",
        ".bash",
        ".zsh",
        ".ps1",
        ".sql",
        ".proto",
        ".graphql",
        ".vue",
        ".svelte",
        ".gradle",
    }
)

_CONFIG_DOC_EXTENSIONS: Final[frozenset[str]] = frozenset(
    {
        ".yaml",
        ".yml",
        ".json",
        ".jsonl",
        ".toml",
        ".ini",
        ".cfg",
        ".conf",
        ".properties",
        ".md",
        ".markdown",
        ".csv",
        ".tsv",
        ".env",
        ".envrc",
        ".tfvars",
        ".hcl",
        ".xml",
        ".html",
        ".htm",
        ".pem",
        ".key",
        ".crt",
        ".pub",
        ".dockerfile",
    }
)

_PY_BOUNDARY_RE: Final[re.Pattern[str]] = re.compile(r"^(?:async\s+def|def|class)\s+[A-Za-z_]")
_JS_BOUNDARY_RE: Final[re.Pattern[str]] = re.compile(
    r"^(?:export\s+(?:default\s+)?)?(?:(?:async\s+)?(?:function|class|interface|type|enum)\s+|"
    r"(?:const|let|var)\s+[A-Za-z_$][\w$]*\s*=\s*(?:async\s*)?(?:\([^)]*\)\s*=>|function\b))"
)
_GO_BOUNDARY_RE: Final[re.Pattern[str]] = re.compile(r"^(?:func|type)\s+")
_RS_BOUNDARY_RE: Final[re.Pattern[str]] = re.compile(
    r"^(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?(?:fn|struct|enum|trait|impl|mod)\s+"
)
_GENERIC_CODE_BOUNDARY_RE: Final[re.Pattern[str]] = re.compile(
    r"^(?:(?:public|private|protected|internal|static|final|abstract|override|export|async)\s+)*"
    r"(?:class|struct|interface|enum|trait|impl|func|function|def|fn|namespace|module|service|"
    r"message|CREATE\s+(?:OR\s+REPLACE\s+)?(?:TABLE|VIEW|FUNCTION|PROCEDURE))\b"
)

_YAML_KEY_START_RE: Final[re.Pattern[str]] = re.compile(r"^(?:---$|[A-Za-z0-9_.-]+\s*:)")
_MD_HEADING_RE: Final[re.Pattern[str]] = re.compile(r"^#{1,6}\s+")
_FENCE_RE: Final[re.Pattern[str]] = re.compile(r"^\s*(?:```|~~~)")
_SECTION_HEADER_RE: Final[re.Pattern[str]] = re.compile(r"^\[[^\]]+\]\s*$")
_JSON_TOP_KEY_RE: Final[re.Pattern[str]] = re.compile(r'^  "[^"]+"\s*:')
_DOCKERFILE_STAGE_RE: Final[re.Pattern[str]] = re.compile(r"^(?:FROM|RUN|COPY|ADD|ENV|ENTRYPOINT)\b")


def _make_evidence_id(source: str, local_ref: str, kind: str, ordinal: int, text: str) -> str:
    payload = f"{source}|{local_ref}|{kind}|{ordinal}|{text}".encode("utf-8", errors="replace")
    digest = hashlib.sha256(payload).hexdigest()[:12]
    return f"ev_{digest}"


def _format_line_ref(start_line: int, end_line: int) -> str:
    if start_line == end_line:
        return f"L{start_line}"
    return f"L{start_line}-L{end_line}"


def _split_lines_to_budget(
    lines: list[str],
    start_line_1based: int,
    max_chars: int,
) -> list[tuple[int, int, str]]:
    """Split a contiguous list of lines into chunks <= *max_chars* without chopping mid-line."""

    if not lines:
        return []
    result: list[tuple[int, int, str]] = []
    buf: list[str] = []
    buf_chars = 0
    chunk_start = start_line_1based

    for offset, line in enumerate(lines):
        line_len = len(line) + (1 if buf else 0)
        if buf and buf_chars + line_len > max_chars:
            end_line = start_line_1based + offset - 1
            text = "\n".join(buf).strip("\n")
            if text.strip():
                result.append((chunk_start, end_line, text))
            buf = [line]
            buf_chars = len(line)
            chunk_start = start_line_1based + offset
        else:
            buf.append(line)
            buf_chars += line_len

    if buf:
        end_line = start_line_1based + len(lines) - 1
        text = "\n".join(buf).strip("\n")
        if text.strip():
            result.append((chunk_start, end_line, text))
    return result


def _pack_segments(
    segments: list[tuple[int, int, list[str]]],
    max_chars: int,
) -> list[tuple[int, int, str]]:
    """Pack logical (start_1based, end_1based, lines) segments without splitting small blocks."""

    chunks: list[tuple[int, int, str]] = []
    acc_lines: list[str] = []
    acc_start = 0
    acc_end = 0
    acc_chars = 0

    def flush() -> None:
        nonlocal acc_lines, acc_start, acc_end, acc_chars
        if acc_lines:
            text = "\n".join(acc_lines).strip("\n")
            if text.strip():
                chunks.append((acc_start, acc_end, text))
            acc_lines = []
            acc_chars = 0

    for seg_start, seg_end, seg_lines in segments:
        if not any(ln.strip() for ln in seg_lines):
            continue
        seg_text_len = sum(len(ln) + 1 for ln in seg_lines)
        if seg_text_len > max_chars:
            flush()
            chunks.extend(_split_lines_to_budget(seg_lines, seg_start, max_chars))
            continue

        if acc_lines and (acc_chars + seg_text_len > max_chars):
            flush()

        if not acc_lines:
            acc_start = seg_start
        acc_end = seg_end
        acc_lines.extend(seg_lines)
        acc_chars += seg_text_len

    flush()
    return chunks


def _segment_by_starts(
    lines: list[str],
    boundary_indices: list[int],
) -> list[tuple[int, int, list[str]]]:
    if not lines:
        return []
    starts = sorted({0, *(idx for idx in boundary_indices if 0 <= idx < len(lines))})
    segments: list[tuple[int, int, list[str]]] = []
    for pos, start_idx in enumerate(starts):
        end_idx = (starts[pos + 1] - 1) if pos + 1 < len(starts) else (len(lines) - 1)
        segments.append((start_idx + 1, end_idx + 1, lines[start_idx : end_idx + 1]))
    return segments


def _chunk_code(
    source: str,
    text: str,
    max_chars: int,
) -> list[EvidenceChunk]:
    lines = text.splitlines()
    if not lines:
        return []

    ext = Path(source).suffix.lower()
    if ext == ".py":
        boundary_re = _PY_BOUNDARY_RE
    elif ext in {".js", ".jsx", ".ts", ".tsx"}:
        boundary_re = _JS_BOUNDARY_RE
    elif ext == ".go":
        boundary_re = _GO_BOUNDARY_RE
    elif ext == ".rs":
        boundary_re = _RS_BOUNDARY_RE
    else:
        boundary_re = _GENERIC_CODE_BOUNDARY_RE

    boundaries: list[int] = []
    for idx, line in enumerate(lines):
        if boundary_re.match(line):
            start_idx = idx
            # Keep contiguous Python decorators / attributes attached to their symbol.
            if ext == ".py":
                while start_idx > 0 and lines[start_idx - 1].startswith("@"):
                    start_idx -= 1
            elif ext == ".rs":
                while start_idx > 0 and lines[start_idx - 1].startswith("#["):
                    start_idx -= 1
            boundaries.append(start_idx)

    segments = _segment_by_starts(lines, boundaries)
    packed = _pack_segments(segments, max_chars)

    out: list[EvidenceChunk] = []
    for ordinal, (start_ln, end_ln, chunk_text) in enumerate(packed):
        local_ref = _format_line_ref(start_ln, end_ln)
        out.append(
            EvidenceChunk(
                evidence_id=_make_evidence_id(source, local_ref, "code_block", ordinal, chunk_text),
                source=source,
                local_ref=local_ref,
                text=chunk_text,
                kind="code_block",
                score=0.0,
                tokens_estimated=estimate_tokens(chunk_text),
                metadata={"language": ext.lstrip(".") or "code"},
            )
        )
    return out


def _chunk_markdown(source: str, text: str, max_chars: int) -> list[EvidenceChunk]:
    lines = text.splitlines()
    if not lines:
        return []
    boundaries: list[int] = []
    in_fence = False
    for idx, line in enumerate(lines):
        if _FENCE_RE.match(line):
            in_fence = not in_fence
            continue
        if not in_fence and _MD_HEADING_RE.match(line):
            boundaries.append(idx)

    segments = _segment_by_starts(lines, boundaries)
    packed = _pack_segments(segments, max_chars)
    out: list[EvidenceChunk] = []
    for ordinal, (start_ln, end_ln, chunk_text) in enumerate(packed):
        local_ref = _format_line_ref(start_ln, end_ln)
        out.append(
            EvidenceChunk(
                evidence_id=_make_evidence_id(
                    source, local_ref, "config_block", ordinal, chunk_text
                ),
                source=source,
                local_ref=local_ref,
                text=chunk_text,
                kind="config_block",
                score=0.0,
                tokens_estimated=estimate_tokens(chunk_text),
                metadata={"format": "markdown"},
            )
        )
    return out


def _chunk_csv(source: str, text: str, max_chars: int) -> list[EvidenceChunk]:
    lines = text.splitlines()
    if not lines:
        return []
    header = lines[0]
    if len(lines) == 1 or len(text) <= max_chars:
        local_ref = _format_line_ref(1, len(lines))
        return [
            EvidenceChunk(
                evidence_id=_make_evidence_id(source, local_ref, "config_block", 0, text),
                source=source,
                local_ref=local_ref,
                text=text,
                kind="config_block",
                score=0.0,
                tokens_estimated=estimate_tokens(text),
                metadata={"format": "csv", "header_included": True},
            )
        ]

    out: list[EvidenceChunk] = []
    data_lines = lines[1:]
    row_budget = max(200, max_chars - len(header) - 2)
    slices = _split_lines_to_budget(data_lines, 2, row_budget)
    for ordinal, (start_ln, end_ln, body) in enumerate(slices):
        chunk_text = f"{header}\n{body}"
        local_ref = f"L1-L{end_ln}" if start_ln == 2 else f"L1,L{start_ln}-L{end_ln}"
        out.append(
            EvidenceChunk(
                evidence_id=_make_evidence_id(
                    source, local_ref, "config_block", ordinal, chunk_text
                ),
                source=source,
                local_ref=local_ref,
                text=chunk_text,
                kind="config_block",
                score=0.0,
                tokens_estimated=estimate_tokens(chunk_text),
                metadata={"format": "csv", "header_included": True},
            )
        )
    return out


def _chunk_config(source: str, text: str, max_chars: int) -> list[EvidenceChunk]:
    ext = Path(source).suffix.lower()
    name = Path(source).name.lower()

    if ext in {".md", ".markdown"}:
        return _chunk_markdown(source, text, max_chars)
    if ext in {".csv", ".tsv"}:
        return _chunk_csv(source, text, max_chars)

    lines = text.splitlines()
    if not lines:
        return []

    boundaries: list[int] = []
    if ext in {".yaml", ".yml"}:
        for idx, line in enumerate(lines):
            if _YAML_KEY_START_RE.match(line):
                boundaries.append(idx)
    elif ext in {".toml", ".ini", ".cfg", ".conf"}:
        for idx, line in enumerate(lines):
            if _SECTION_HEADER_RE.match(line):
                boundaries.append(idx)
    elif ext == ".json":
        if len(text) > max_chars:
            for idx, line in enumerate(lines):
                if _JSON_TOP_KEY_RE.match(line):
                    boundaries.append(idx)
    elif name.startswith("dockerfile") or ext == ".dockerfile":
        for idx, line in enumerate(lines):
            if _DOCKERFILE_STAGE_RE.match(line):
                boundaries.append(idx)

    segments = _segment_by_starts(lines, boundaries)
    packed = _pack_segments(segments, max_chars)
    fmt = ext.lstrip(".") or name
    out: list[EvidenceChunk] = []
    for ordinal, (start_ln, end_ln, chunk_text) in enumerate(packed):
        local_ref = _format_line_ref(start_ln, end_ln)
        out.append(
            EvidenceChunk(
                evidence_id=_make_evidence_id(
                    source, local_ref, "config_block", ordinal, chunk_text
                ),
                source=source,
                local_ref=local_ref,
                text=chunk_text,
                kind="config_block",
                score=0.0,
                tokens_estimated=estimate_tokens(chunk_text),
                metadata={"format": fmt},
            )
        )
    return out


def _chunk_log(
    source: str,
    text: str,
    log_chunk_chars: int,
    cluster_summaries: dict[str, LogClusterSummary] | None,
) -> list[EvidenceChunk]:
    summary = cluster_log_document(source, text)
    if cluster_summaries is not None:
        cluster_summaries[source] = summary

    out: list[EvidenceChunk] = []
    lines = text.splitlines()
    trace_ranges: list[tuple[int, int]] = []

    # 1. Preserve every multi-line stack trace intact (never chop mid-trace).
    for ordinal, trace in enumerate(summary.stack_traces):
        trace_ranges.append((trace.start_line, trace.end_line))
        local_ref = _format_line_ref(trace.start_line, trace.end_line)
        prefix = f"[stack_trace x{trace.count}, {trace.language}, {local_ref}]\n"
        chunk_text = prefix + trace.text
        out.append(
            EvidenceChunk(
                evidence_id=_make_evidence_id(
                    source, local_ref, "stack_trace", ordinal, chunk_text
                ),
                source=source,
                local_ref=local_ref,
                text=chunk_text,
                kind="stack_trace",
                score=0.0,
                tokens_estimated=estimate_tokens(chunk_text),
                metadata={
                    "language": trace.language,
                    "header": trace.header,
                    "count": trace.count,
                    "severity": "ERROR",
                },
            )
        )

    # 2. High-signal clusters (FATAL/ERROR/WARN or burst anomalies) get dedicated chunks.
    low_priority_entries: list[tuple[int, int, str]] = []
    error_context_seeds: list[int] = []

    for ordinal, cluster in enumerate(summary.clusters):
        is_high_signal = cluster.severity in {"FATAL", "ERROR", "WARN"} or cluster.burst_score >= 1.5
        if is_high_signal:
            parts = [cluster.summary_line()]
            for sample_ln, sample_text in cluster.sample_lines:
                candidate_line = f"  L{sample_ln}: {sample_text}"
                if len("\n".join(parts)) + len(candidate_line) + 1 <= max(log_chunk_chars, 800):
                    parts.append(candidate_line)
                elif len(parts) == 1:
                    # Always include at least one sample line without mid-line chopping.
                    parts.append(candidate_line)
                    break
            chunk_text = "\n".join(parts)
            local_ref = _format_line_ref(cluster.first_line, cluster.last_line)
            out.append(
                EvidenceChunk(
                    evidence_id=_make_evidence_id(
                        source, local_ref, "log_cluster", ordinal, chunk_text
                    ),
                    source=source,
                    local_ref=local_ref,
                    text=chunk_text,
                    kind="log_cluster",
                    score=0.0,
                    tokens_estimated=estimate_tokens(chunk_text),
                    metadata={
                        "severity": cluster.severity,
                        "count": cluster.count,
                        "burst_score": round(cluster.burst_score, 4),
                        "template": cluster.template,
                    },
                )
            )
            if cluster.severity in {"FATAL", "ERROR"} and len(error_context_seeds) < 8:
                error_context_seeds.append(cluster.first_line)
                if cluster.last_line != cluster.first_line and len(error_context_seeds) < 8:
                    error_context_seeds.append(cluster.last_line)
        else:
            entry = cluster.summary_line()
            if cluster.sample_lines:
                s_ln, s_txt = cluster.sample_lines[0]
                entry = f"{entry}\n  sample L{s_ln}: {s_txt}"
            low_priority_entries.append((cluster.first_line, cluster.last_line, entry))

    # 3. Pack repetitive INFO/DEBUG cluster summaries into compact log_cluster chunks.
    if low_priority_entries:
        buf_entries: list[str] = []
        buf_chars = 0
        min_ln = low_priority_entries[0][0]
        max_ln = low_priority_entries[0][1]
        pack_idx = 0

        def flush_low() -> None:
            nonlocal buf_entries, buf_chars, pack_idx
            if not buf_entries:
                return
            chunk_text = "\n".join(buf_entries)
            local_ref = _format_line_ref(min_ln, max_ln)
            out.append(
                EvidenceChunk(
                    evidence_id=_make_evidence_id(
                        source, local_ref, "log_cluster", 10_000 + pack_idx, chunk_text
                    ),
                    source=source,
                    local_ref=local_ref,
                    text=chunk_text,
                    kind="log_cluster",
                    score=0.0,
                    tokens_estimated=estimate_tokens(chunk_text),
                    metadata={"severity": "INFO", "packed_clusters": len(buf_entries)},
                )
            )
            pack_idx += 1
            buf_entries = []
            buf_chars = 0

        for first_ln, last_ln, entry in low_priority_entries:
            entry_len = len(entry) + 1
            if buf_entries and buf_chars + entry_len > log_chunk_chars:
                flush_low()
                min_ln = first_ln
                max_ln = last_ln
            else:
                min_ln = min(min_ln, first_ln) if buf_entries else first_ln
                max_ln = max(max_ln, last_ln) if buf_entries else last_ln
            buf_entries.append(entry)
            buf_chars += entry_len
        flush_low()

    # 4. Emit error-context windows (+/- 3 lines) around top errors not inside stack traces.
    def _in_trace(line_1based: int) -> bool:
        return any(s <= line_1based <= e for s, e in trace_ranges)

    filtered_seeds = sorted({ln for ln in error_context_seeds if not _in_trace(ln)})
    if filtered_seeds and lines:
        windows: list[tuple[int, int]] = []
        for seed in filtered_seeds:
            w_start = max(1, seed - 3)
            w_end = min(len(lines), seed + 3)
            if windows and w_start <= windows[-1][1] + 1:
                windows[-1] = (windows[-1][0], max(windows[-1][1], w_end))
            else:
                windows.append((w_start, w_end))

        for ordinal, (w_start, w_end) in enumerate(windows[:6]):
            slice_lines = lines[w_start - 1 : w_end]
            for sub_idx, (s_ln, e_ln, win_text) in enumerate(
                _split_lines_to_budget(slice_lines, w_start, log_chunk_chars)
            ):
                local_ref = _format_line_ref(s_ln, e_ln)
                out.append(
                    EvidenceChunk(
                        evidence_id=_make_evidence_id(
                            source, local_ref, "text_window", ordinal * 10 + sub_idx, win_text
                        ),
                        source=source,
                        local_ref=local_ref,
                        text=win_text,
                        kind="text_window",
                        score=0.0,
                        tokens_estimated=estimate_tokens(win_text),
                        metadata={"context_window": True, "severity": "ERROR"},
                    )
                )

    return out


def _chunk_plain_text(source: str, text: str, max_chars: int) -> list[EvidenceChunk]:
    lines = text.splitlines()
    if not lines:
        return []
    # Split on blank-line paragraph boundaries when convenient, then pack to budget.
    boundaries: list[int] = []
    for idx in range(1, len(lines)):
        if not lines[idx - 1].strip() and lines[idx].strip():
            boundaries.append(idx)
    segments = _segment_by_starts(lines, boundaries)
    packed = _pack_segments(segments, max_chars)

    out: list[EvidenceChunk] = []
    for ordinal, (start_ln, end_ln, chunk_text) in enumerate(packed):
        local_ref = _format_line_ref(start_ln, end_ln)
        out.append(
            EvidenceChunk(
                evidence_id=_make_evidence_id(
                    source, local_ref, "text_window", ordinal, chunk_text
                ),
                source=source,
                local_ref=local_ref,
                text=chunk_text,
                kind="text_window",
                score=0.0,
                tokens_estimated=estimate_tokens(chunk_text),
                metadata={},
            )
        )
    return out


def chunk_documents(
    documents: Sequence[LoadedDocument] | IngestionReport,
    *,
    max_chunk_chars: int = 2000,
    log_chunk_chars: int = 1400,
    cluster_summaries: dict[str, LogClusterSummary] | None = None,
) -> list[EvidenceChunk]:
    """Compile loaded (sanitized) documents into structure-aware :class:`EvidenceChunk` units."""

    docs = documents.documents if isinstance(documents, IngestionReport) else documents
    all_chunks: list[EvidenceChunk] = []

    for doc in docs:
        if not doc.text or not doc.text.strip():
            continue
        source = doc.relative_path
        ext = Path(source).suffix.lower()
        name = Path(source).name.lower()

        if is_log_like(source, doc.text):
            all_chunks.extend(
                _chunk_log(source, doc.text, log_chunk_chars, cluster_summaries)
            )
        elif ext in _CODE_EXTENSIONS:
            all_chunks.extend(_chunk_code(source, doc.text, max_chunk_chars))
        elif (
            ext in _CONFIG_DOC_EXTENSIONS
            or name.startswith((".env", "dockerfile"))
            or name in {"makefile", "procfile", "jenkinsfile", "kubeconfig", "credentials"}
        ):
            all_chunks.extend(_chunk_config(source, doc.text, max_chunk_chars))
        else:
            all_chunks.extend(_chunk_plain_text(source, doc.text, max_chunk_chars))

    return all_chunks


# ---------------------------------------------------------------------------
# General-purpose BM25 + operational signal retriever
# ---------------------------------------------------------------------------

_ASCII_TOKEN_RE: Final[re.Pattern[str]] = re.compile(r"[A-Za-z0-9]+(?:[_-][A-Za-z0-9]+)*")
_CAMEL_SPLIT_RE: Final[re.Pattern[str]] = re.compile(r"[A-Z]?[a-z]+|[A-Z]+(?=[A-Z][a-z]|\b)|[0-9]+")
_CJK_RUN_RE: Final[re.Pattern[str]] = re.compile(r"[\u3400-\u4dbf\u4e00-\u9fff]+")

_STOPWORDS: Final[frozenset[str]] = frozenset(
    {
        "a",
        "an",
        "and",
        "are",
        "as",
        "at",
        "be",
        "by",
        "for",
        "from",
        "has",
        "have",
        "how",
        "in",
        "is",
        "it",
        "of",
        "on",
        "or",
        "that",
        "the",
        "this",
        "to",
        "was",
        "were",
        "what",
        "when",
        "where",
        "which",
        "why",
        "with",
    }
)

_ERROR_QUERY_TERMS: Final[frozenset[str]] = frozenset(
    {
        "500",
        "502",
        "503",
        "504",
        "alert",
        "anomaly",
        "bug",
        "cause",
        "crash",
        "critical",
        "debug",
        "error",
        "errors",
        "exception",
        "exceptions",
        "exhausted",
        "fail",
        "failed",
        "failing",
        "failure",
        "failures",
        "fatal",
        "fault",
        "incident",
        "latency",
        "outage",
        "panic",
        "root",
        "spike",
        "stack",
        "timeout",
        "trace",
        "traceback",
        "warn",
        "warning",
    }
)

_CJK_ERROR_TERMS: Final[tuple[str, ...]] = (
    "错误",
    "异常",
    "故障",
    "失败",
    "崩溃",
    "超时",
    "堆栈",
    "报错",
    "根因",
    "告警",
    "中断",
)


def tokenize_terms(text: str) -> list[str]:
    """Tokenize ASCII words (with camelCase/snake_case sub-tokens) and CJK bigrams."""

    terms: list[str] = []
    for match in _ASCII_TOKEN_RE.finditer(text):
        raw = match.group(0)
        lowered = raw.lower()
        if len(lowered) > 1 and lowered not in _STOPWORDS:
            terms.append(lowered)
        # Emit sub-tokens for snake_case, kebab-case, and camelCase identifiers.
        if "_" in raw or "-" in raw or any(ch.isupper() for ch in raw[1:]):
            for part in re.split(r"[_-]+", raw):
                for sub in _CAMEL_SPLIT_RE.findall(part):
                    sub_low = sub.lower()
                    if len(sub_low) > 1 and sub_low != lowered and sub_low not in _STOPWORDS:
                        terms.append(sub_low)

    for match in _CJK_RUN_RE.finditer(text):
        run = match.group(0)
        if len(run) == 1:
            terms.append(run)
        else:
            for idx in range(len(run) - 1):
                terms.append(run[idx : idx + 2])
    return terms


def _query_wants_error_signals(query: str, query_terms: Sequence[str]) -> bool:
    if any(term in _ERROR_QUERY_TERMS for term in query_terms):
        return True
    return any(term in query for term in _CJK_ERROR_TERMS)


def rank_chunks_with_diagnostics(
    query: str,
    chunks: Sequence[EvidenceChunk],
    *,
    exclude_ids: AbstractSet[str] = frozenset(),
    max_tokens: int = 4000,
    max_chunks: int = 16,
) -> tuple[list[EvidenceChunk], bool]:
    """Score and select chunks via BM25 + light operational-signal boost.

    Returns ``(selected_chunks, had_oversized_relevant_chunks)``.
    """

    if not chunks or not query or not query.strip() or max_tokens <= 0 or max_chunks <= 0:
        return [], False

    query_terms = tokenize_terms(query)
    wants_errors = _query_wants_error_signals(query, query_terms)
    if not query_terms and not wants_errors:
        return [], False

    # Build corpus term frequencies over ALL chunks so IDF remains stable across rounds.
    doc_tfs: list[Counter[str]] = []
    doc_lens: list[int] = []
    df: Counter[str] = Counter()

    for chunk in chunks:
        tokens = tokenize_terms(f"{chunk.source}\n{chunk.text}")
        tf = Counter(tokens)
        doc_tfs.append(tf)
        doc_lens.append(len(tokens))
        for term in tf:
            df[term] += 1

    corpus_size = len(chunks)
    avgdl = (sum(doc_lens) / corpus_size) if corpus_size else 1.0
    if avgdl <= 0.0:
        avgdl = 1.0

    k1 = 1.5
    b = 0.75
    unique_query_terms = list(dict.fromkeys(query_terms))
    idf: dict[str, float] = {
        term: math.log((corpus_size - df[term] + 0.5) / (df[term] + 0.5) + 1.0)
        for term in unique_query_terms
        if df[term] > 0
    }

    scored: list[tuple[float, EvidenceChunk]] = []
    for idx, chunk in enumerate(chunks):
        if chunk.evidence_id in exclude_ids:
            continue

        tf = doc_tfs[idx]
        dl = doc_lens[idx]
        bm25 = 0.0
        for term, term_idf in idf.items():
            freq = tf.get(term, 0)
            if freq > 0:
                denom = freq + k1 * (1.0 - b + b * (dl / avgdl))
                bm25 += term_idf * (freq * (k1 + 1.0)) / denom

        boost = 0.0
        if wants_errors:
            if chunk.kind == "stack_trace":
                boost += 1.5
            elif chunk.kind == "log_cluster":
                sev = str(chunk.metadata.get("severity", "")).upper()
                burst = float(chunk.metadata.get("burst_score", 0.0) or 0.0)
                if sev == "FATAL":
                    boost += 1.4 + min(0.8, burst * 0.1)
                elif sev == "ERROR":
                    boost += 1.2 + min(0.8, burst * 0.1)
                elif sev == "WARN" and burst >= 1.0:
                    boost += 0.5
            elif chunk.kind == "text_window" and chunk.metadata.get("context_window"):
                boost += 0.6

        total_score = bm25 + boost
        if total_score > 0.0:
            scored.append(
                (
                    total_score,
                    EvidenceChunk(
                        evidence_id=chunk.evidence_id,
                        source=chunk.source,
                        local_ref=chunk.local_ref,
                        text=chunk.text,
                        kind=chunk.kind,
                        score=total_score,
                        tokens_estimated=chunk.tokens_estimated,
                        metadata=chunk.metadata,
                    ),
                )
            )

    if not scored:
        return [], False

    scored.sort(key=lambda item: (-item[0], item[1].source, item[1].local_ref, item[1].evidence_id))

    selected: list[EvidenceChunk] = []
    used_tokens = 0
    for _, chunk in scored:
        if len(selected) >= max_chunks:
            break
        cost = max(1, chunk.tokens_estimated)
        if used_tokens + cost <= max_tokens:
            selected.append(chunk)
            used_tokens += cost

    had_oversized = not selected and len(scored) > 0
    return selected, had_oversized


def rank_chunks(
    query: str,
    chunks: Sequence[EvidenceChunk],
    *,
    exclude_ids: AbstractSet[str] = frozenset(),
    max_tokens: int = 4000,
    max_chunks: int = 16,
) -> list[EvidenceChunk]:
    """Rank and select non-excluded chunks within ``max_tokens`` and ``max_chunks``."""

    selected, _ = rank_chunks_with_diagnostics(
        query,
        chunks,
        exclude_ids=exclude_ids,
        max_tokens=max_tokens,
        max_chunks=max_chunks,
    )
    return selected
