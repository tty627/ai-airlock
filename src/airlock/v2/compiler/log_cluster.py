"""Drain-inspired pure-Python log template clustering & stack trace preservation.

Compresses repetitive production logs (10,000-50,000+ lines) in well under
200 ms by normalizing dynamic tokens into ``<*>`` wildcards, indexing templates
through a fast exact-cache + Drain prefix tree, computing temporal burst scores,
and keeping multi-line stack traces completely intact.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Final

_SEVERITY_RANK: Final[dict[str, int]] = {
    "FATAL": 5,
    "ERROR": 4,
    "WARN": 3,
    "INFO": 2,
    "DEBUG": 1,
}

# Leading timestamp formats (ISO-8601, RFC3339, syslog, bracketed epoch/date).
_LEADING_TS_RE: Final[re.Pattern[str]] = re.compile(
    r"^\s*(?:"
    r"\[?\d{4}[-/]\d{2}[-/]\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?\]?"
    r"|[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}"
    r"|\[\d{10,13}(?:\.\d+)?\]"
    r")\s*(?:[-|:]\s*)?"
)

# Fast exact-token severity map (handles 99% of log lines without regex).
_SEV_TOKEN_MAP: Final[dict[str, str]] = {
    "FATAL": "FATAL",
    "CRITICAL": "FATAL",
    "PANIC": "FATAL",
    "ERROR": "ERROR",
    "ERR": "ERROR",
    "WARN": "WARN",
    "WARNING": "WARN",
    "INFO": "INFO",
    "DEBUG": "DEBUG",
    "TRACE": "DEBUG",
    "[FATAL]": "FATAL",
    "[CRITICAL]": "FATAL",
    "[ERROR]": "ERROR",
    "[ERR]": "ERROR",
    "[WARN]": "WARN",
    "[WARNING]": "WARN",
    "[INFO]": "INFO",
    "[DEBUG]": "DEBUG",
    "[TRACE]": "DEBUG",
}

# Severity fallback regex (only when head tokens do not contain a standard level).
_SEVERITY_RE: Final[re.Pattern[str]] = re.compile(
    r"\b(FATAL|CRITICAL|PANIC|ERROR|ERR|WARN|WARNING|INFO|DEBUG|TRACE)\b",
    re.IGNORECASE,
)

# Protected key=value keys that stay distinct (e.g., status=200 vs status=503).
_PROTECTED_KEYS: Final[frozenset[str]] = frozenset(
    {"status", "http_status", "code", "error_code", "method", "level", "severity", "env"}
)

# Dynamic key=value keys whose values are always normalized to key=<*>.
_DYNAMIC_KEYS: Final[frozenset[str]] = frozenset(
    {
        "id",
        "req",
        "req_id",
        "request",
        "request_id",
        "trace",
        "trace_id",
        "span",
        "span_id",
        "corr",
        "corr_id",
        "correlation_id",
        "tx",
        "tx_id",
        "txn",
        "txn_id",
        "session",
        "session_id",
        "sess",
        "user",
        "user_id",
        "uid",
        "usr",
        "order",
        "order_id",
        "job",
        "job_id",
        "task",
        "task_id",
        "node",
        "pod",
        "host",
        "client",
        "conn",
        "conn_id",
        "ip",
        "addr",
        "key",
        "token",
        "hash",
        "latency",
        "duration",
        "elapsed",
        "time",
        "ms",
        "pid",
        "tid",
        "port",
        "bytes",
        "size",
        "len",
        "offset",
        "seq",
        "attempt",
        "retry",
        "depth",
        "worker",
        "contact",
    }
)

# Full-token dynamic matcher (no backreferences, pure C match on non-alpha tokens only).
_STANDALONE_DYNAMIC_RE: Final[re.Pattern[str]] = re.compile(
    r"^(?:"
    r"\[[A-Z][A-Z0-9_]*(?:_\d+|_REDACTED)\]"
    r"|[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
    r"|0x[0-9a-fA-F]+"
    r"|[0-9a-fA-F]{12,}"
    r"|(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?"
    r"|\d+(?:\.\d+)?(?:ms|us|ns|s|kb|mb|gb|%|B)?"
    r"|(?:req|trace|span|tx|txn|sess|uid|pod|cid)[-_][A-Za-z0-9_-]{2,}"
    r")$"
)

# Inline dynamic substitution (constant replacement, zero Python callback).
_INLINE_DYNAMIC_RE: Final[re.Pattern[str]] = re.compile(
    r"\[[A-Z][A-Z0-9_]*(?:_\d+|_REDACTED)\]"
    r"|[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
    r"|0x[0-9a-fA-F]+"
    r"|\b(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?\b"
)

# Stack trace detection patterns.
_PY_TRACE_HEADER_RE: Final[re.Pattern[str]] = re.compile(
    r"Traceback \(most recent call last\):"
)
_PY_CHAINED_RE: Final[re.Pattern[str]] = re.compile(
    r"^(?:During handling of the above exception|The above exception was the direct cause)"
)
_PY_EXC_LINE_RE: Final[re.Pattern[str]] = re.compile(
    r"^[A-Za-z_][A-Za-z0-9_.]*(?:Error|Exception|Warning|Exit|Interrupt|Failure|Timeout)\b.*$"
)
_AT_FRAME_RE: Final[re.Pattern[str]] = re.compile(
    r"^\s+(?:at\s+[\w.$<>:/(@-]|in\s+[\w.$<>:/-]+\s+line\s+\d+|\.\.\.\s+\d+\s+more)"
)
_CAUSED_BY_RE: Final[re.Pattern[str]] = re.compile(
    r"^\s*(?:Caused by:|Suppressed:)\s+"
)
_GO_TRACE_HEADER_RE: Final[re.Pattern[str]] = re.compile(
    r"^(?:panic:|fatal error:|goroutine\s+\d+\s+\[)"
)
_GO_FRAME_RE: Final[re.Pattern[str]] = re.compile(
    r"^(?:\s+/.+:\d+|\s+[A-Za-z]:\\.+:\d+|[\w./*-]+\([^)]*\)|created by\s+|\[signal\s+)"
)

_PROTECTED_KV_PREFIXES: Final[tuple[str, ...]] = (
    "status=",
    "http_status=",
    "code=",
    "error_code=",
    "method=",
    "level=",
)


@dataclass(frozen=True, slots=True)
class LogCluster:
    """One Drain-grouped log template with temporal burst and sample provenance."""

    cluster_id: str
    template: str
    count: int
    severity: str
    first_line: int
    last_line: int
    sample_lines: tuple[tuple[int, str], ...]
    burst_score: float

    def summary_line(self) -> str:
        ref = (
            f"L{self.first_line}"
            if self.first_line == self.last_line
            else f"L{self.first_line}-L{self.last_line}"
        )
        return f"[x{self.count:,} occurrences, {ref}] {self.template}"

    def to_dict(self) -> dict[str, Any]:
        return {
            "cluster_id": self.cluster_id,
            "template": self.template,
            "summary": self.summary_line(),
            "count": self.count,
            "severity": self.severity,
            "first_line": self.first_line,
            "last_line": self.last_line,
            "burst_score": round(self.burst_score, 4),
            "sample_lines": [
                {"line": line_no, "text": text} for line_no, text in self.sample_lines
            ],
        }


@dataclass(frozen=True, slots=True)
class StackTraceBlock:
    """An intact multi-line stack trace extracted from a log stream."""

    trace_id: str
    source: str
    start_line: int
    end_line: int
    language: str
    header: str
    text: str
    count: int = 1

    def to_dict(self) -> dict[str, Any]:
        return {
            "trace_id": self.trace_id,
            "source": self.source,
            "start_line": self.start_line,
            "end_line": self.end_line,
            "language": self.language,
            "header": self.header,
            "count": self.count,
            "text": self.text,
        }


@dataclass(frozen=True, slots=True)
class LogClusterSummary:
    """Aggregated log clustering + intact stack-trace summary for one document."""

    source: str
    total_lines: int
    clustered_lines: int
    unique_clusters: int
    compression_ratio: float
    clusters: tuple[LogCluster, ...]
    stack_traces: tuple[StackTraceBlock, ...]
    severity_counts: Mapping[str, int]

    def to_dict(self) -> dict[str, Any]:
        return {
            "source": self.source,
            "total_lines": self.total_lines,
            "clustered_lines": self.clustered_lines,
            "unique_clusters": self.unique_clusters,
            "compression_ratio": round(self.compression_ratio, 4),
            "severity_counts": dict(self.severity_counts),
            "clusters": [item.to_dict() for item in self.clusters],
            "stack_traces": [item.to_dict() for item in self.stack_traces],
        }


@dataclass(slots=True)
class _MutableCluster:
    tokens: list[str]
    severity: str
    first_line: int
    last_line: int
    count: int
    buckets: list[int]
    first_sample: tuple[int, str]
    mid_sample: tuple[int, str] | None = None
    last_sample: tuple[int, str] | None = None

    def add_occurrence(self, line_no: int, raw_line: str, bucket_idx: int) -> None:
        self.count += 1
        self.last_line = line_no
        self.buckets[bucket_idx] += 1
        if self.count == 2:
            self.last_sample = (line_no, raw_line)
        else:
            if self.mid_sample is None or self.count in (3, 10, 100):
                self.mid_sample = self.last_sample
            self.last_sample = (line_no, raw_line)

    def samples(self) -> tuple[tuple[int, str], ...]:
        items: list[tuple[int, str]] = [self.first_sample]
        if self.mid_sample is not None and self.mid_sample[0] != self.first_sample[0]:
            items.append(self.mid_sample)
        if self.last_sample is not None and self.last_sample[0] != items[-1][0]:
            items.append(self.last_sample)
        return tuple(items[:3])


@dataclass(slots=True)
class _DrainNode:
    children: dict[str, _DrainNode] = field(default_factory=dict)
    clusters: list[_MutableCluster] = field(default_factory=list)


def _normalize_severity(raw: str | None) -> str:
    if not raw:
        return "INFO"
    upper = raw.upper()
    if upper in ("FATAL", "CRITICAL", "PANIC"):
        return "FATAL"
    if upper in ("ERROR", "ERR"):
        return "ERROR"
    if upper in ("WARN", "WARNING"):
        return "WARN"
    if upper in ("DEBUG", "TRACE"):
        return "DEBUG"
    return "INFO"


def _extract_severity_from_tokens(tokens: list[str], raw_line: str) -> str:
    for tok in tokens[:3]:
        sev = _SEV_TOKEN_MAP.get(tok)
        if sev is not None:
            return sev
        sev = _SEV_TOKEN_MAP.get(tok.upper().rstrip(":"))
        if sev is not None:
            return sev
    match = _SEVERITY_RE.search(raw_line)
    if match is None:
        return "INFO"
    return _normalize_severity(match.group(1))


def _mask_tokens_fast(raw_tokens: list[str]) -> list[str]:
    out: list[str] = []
    append = out.append
    dyn_keys = _DYNAMIC_KEYS
    prot_keys = _PROTECTED_KEYS
    standalone_match = _STANDALONE_DYNAMIC_RE.match
    inline_sub = _INLINE_DYNAMIC_RE.sub

    for tok in raw_tokens:
        if tok.isalpha():
            append(tok)
            continue
        if "=" in tok:
            k, _, v = tok.partition("=")
            k_clean = k.lstrip("([{").lower()
            if k_clean in prot_keys:
                append(tok)
                continue
            v_clean = v.rstrip(",;)]}")
            if k_clean in dyn_keys or standalone_match(v_clean) is not None:
                trail = v[len(v_clean) :] if len(v_clean) < len(v) else ""
                append(f"{k}=<*>{trail}")
                continue
            append(f"{k}={inline_sub('<*>', v)}")
            continue
        stripped = tok.rstrip(",;:")
        if standalone_match(stripped) is not None:
            trail = tok[len(stripped) :] if len(stripped) < len(tok) else ""
            append(f"<*>{trail}")
        else:
            append(inline_sub("<*>", tok))
    return out


def _mask_line(line: str) -> str:
    ts_match = _LEADING_TS_RE.match(line)
    body = line[ts_match.end() :] if ts_match is not None else line.strip()
    if not body:
        return line.strip()
    return " ".join(_mask_tokens_fast(body.split()))


def _tokens_compatible(a: str, b: str) -> bool:
    """Prevent merging distinct HTTP status/error code tokens."""

    if a == b:
        return True
    al = a.lower()
    bl = b.lower()
    for prefix in _PROTECTED_KV_PREFIXES:
        if al.startswith(prefix) and bl.startswith(prefix):
            return False
    return True


def _merge_token_pair(a: str, b: str) -> str:
    if a == b:
        return a
    if "=" in a and "=" in b:
        ak, _, _ = a.partition("=")
        bk, _, _ = b.partition("=")
        if ak == bk:
            return f"{ak}=<*>"
    return "<*>"


def _token_similarity(template_tokens: list[str], incoming_tokens: list[str]) -> float:
    n = len(template_tokens)
    if n == 0 or n != len(incoming_tokens):
        return 0.0
    matches = 0
    for t_tok, i_tok in zip(template_tokens, incoming_tokens):
        if not _tokens_compatible(t_tok, i_tok):
            return 0.0
        if t_tok == i_tok or t_tok == "<*>" or t_tok.endswith("=<*>"):
            matches += 1
    return matches / n


def _is_at_frame_fast(line: str) -> bool:
    if not line or line[0] not in (" ", "\t"):
        return False
    return bool(_AT_FRAME_RE.match(line))


def _extract_stack_traces(
    source: str,
    lines: list[str],
) -> tuple[list[StackTraceBlock], set[int]]:
    """Extract intact Python, Java/JS, and Go stack traces from *lines*.

    Returns deduplicated :class:`StackTraceBlock` objects and the set of 0-based
    line indices consumed by stack traces.
    """

    n = len(lines)
    consumed: set[int] = set()
    raw_blocks: list[tuple[int, int, str, str, str]] = []  # start0, end0, lang, header, text

    i = 0
    while i < n:
        line = lines[i]

        # 1. Python Traceback
        if "Traceback" in line and _PY_TRACE_HEADER_RE.search(line):
            start = i
            j = i + 1
            while j < n:
                nxt = lines[j]
                if not nxt.strip():
                    break
                if nxt[0] in (" ", "\t"):
                    j += 1
                    continue
                if _PY_CHAINED_RE.match(nxt) or _PY_TRACE_HEADER_RE.search(nxt):
                    j += 1
                    continue
                # Closing exception line (e.g. "ValueError: invalid ...")
                if _PY_EXC_LINE_RE.match(nxt) or (":" in nxt and _LEADING_TS_RE.match(nxt) is None):
                    j += 1
                    # Check if followed by chained exception notice
                    if j < n and (
                        _PY_CHAINED_RE.match(lines[j])
                        or (not lines[j].strip() and j + 1 < n and _PY_CHAINED_RE.match(lines[j + 1]))
                    ):
                        if not lines[j].strip():
                            j += 1
                        continue
                break
            end = j - 1
            if end > start:
                block_lines = lines[start : end + 1]
                header = block_lines[-1].strip() or block_lines[0].strip()
                raw_blocks.append((start, end, "python", header, "\n".join(block_lines)))
                consumed.update(range(start, end + 1))
                i = end + 1
                continue

        # 2. Go panic / goroutine trace
        if (
            line.startswith(("panic:", "fatal error:", "goroutine "))
            and _GO_TRACE_HEADER_RE.match(line)
        ):
            start = i
            j = i + 1
            while j < n:
                nxt = lines[j]
                if not nxt.strip():
                    if j + 1 < n and lines[j + 1].startswith("goroutine "):
                        j += 1
                        continue
                    break
                if _LEADING_TS_RE.match(nxt) is not None:
                    break
                if nxt[0] in (" ", "\t") or _GO_FRAME_RE.match(nxt) or nxt.startswith("goroutine "):
                    j += 1
                    continue
                break
            end = j - 1
            if end > start:
                block_lines = lines[start : end + 1]
                raw_blocks.append((start, end, "go", block_lines[0].strip(), "\n".join(block_lines)))
                consumed.update(range(start, end + 1))
                i = end + 1
                continue

        # 3. Java / Kotlin / JS / Node / C# stack trace (header + indented "at ..." frames)
        if i + 1 < n and _is_at_frame_fast(lines[i + 1]):
            start = i
            j = i + 1
            while j < n:
                nxt = lines[j]
                if _is_at_frame_fast(nxt) or _CAUSED_BY_RE.match(nxt):
                    j += 1
                    continue
                if nxt and nxt[0] in (" ", "\t") and nxt.strip():
                    j += 1
                    continue
                break
            end = j - 1
            block_lines = lines[start : end + 1]
            sample_frame = block_lines[1] if len(block_lines) > 1 else ""
            lang = "js" if (".js:" in sample_frame or "node:" in sample_frame) else "java"
            raw_blocks.append((start, end, lang, block_lines[0].strip(), "\n".join(block_lines)))
            consumed.update(range(start, end + 1))
            i = end + 1
            continue

        i += 1

    # Deduplicate identical stack traces by normalized body while keeping the first intact text.
    dedup_order: list[str] = []
    dedup_map: dict[str, tuple[int, int, str, str, str, int]] = {}
    for start, end, lang, header, text in raw_blocks:
        sig = _mask_line(header) + "\n" + "\n".join(
            _mask_line(ln) for ln in text.splitlines()[1:6]
        )
        if sig in dedup_map:
            s0, e0, lg, hd, tx, cnt = dedup_map[sig]
            dedup_map[sig] = (s0, e0, lg, hd, tx, cnt + 1)
        else:
            dedup_order.append(sig)
            dedup_map[sig] = (start, end, lang, header, text, 1)

    blocks: list[StackTraceBlock] = []
    for idx, sig in enumerate(dedup_order, start=1):
        start, end, lang, header, text, cnt = dedup_map[sig]
        blocks.append(
            StackTraceBlock(
                trace_id=f"st_{idx:03d}",
                source=source,
                start_line=start + 1,
                end_line=end + 1,
                language=lang,
                header=header[:240],
                text=text,
                count=cnt,
            )
        )
    return blocks, consumed


def _compute_burst_score(buckets: list[int], count: int, severity: str) -> float:
    if count <= 1:
        return 1.0 if severity in ("FATAL", "ERROR") else 0.0
    num_buckets = len(buckets)
    if num_buckets <= 1:
        return 0.0
    mean = count / num_buckets
    if mean <= 0:
        return 0.0
    peak_ratio = max(buckets) / mean
    return max(0.0, peak_ratio - 1.0)


def is_log_like(source: str, text: str) -> bool:
    """Return True if *source* / *text* appears to be structured or semi-structured logs."""

    if Path(source).suffix.lower() == ".log":
        return True
    lines = [ln for ln in text.splitlines()[:80] if ln.strip()]
    if len(lines) < 5:
        return False
    hits = 0
    for ln in lines:
        if _LEADING_TS_RE.match(ln) is not None or _SEVERITY_RE.search(ln) is not None:
            hits += 1
    return (hits / len(lines)) >= 0.4


def cluster_log_document(
    source: str,
    text: str,
    *,
    sim_threshold: float = 0.6,
    max_children: int = 100,
) -> LogClusterSummary:
    """Cluster log lines into ranked canonical templates while keeping stack traces intact."""

    lines = text.splitlines()
    total_lines = len(lines)
    if total_lines == 0:
        return LogClusterSummary(
            source=source,
            total_lines=0,
            clustered_lines=0,
            unique_clusters=0,
            compression_ratio=0.0,
            clusters=(),
            stack_traces=(),
            severity_counts={},
        )

    stack_traces, consumed_lines = _extract_stack_traces(source, lines)

    num_buckets = min(20, max(4, total_lines // 250)) if total_lines >= 20 else 4
    bucket_div = max(1, (total_lines + num_buckets - 1) // num_buckets)

    roots: dict[tuple[str, int], _DrainNode] = {}
    exact_cache: dict[tuple[str, tuple[str, ...]], _MutableCluster] = {}
    all_clusters: list[_MutableCluster] = []
    severity_counts: dict[str, int] = {}
    clustered_lines = 0

    for trace in stack_traces:
        severity_counts["ERROR"] = severity_counts.get("ERROR", 0) + trace.count

    for idx, raw_line in enumerate(lines):
        if idx in consumed_lines:
            continue
        stripped = raw_line.strip()
        if not stripped:
            continue

        clustered_lines += 1
        line_no = idx + 1
        bucket_idx = min(num_buckets - 1, idx // bucket_div)

        ts_match = _LEADING_TS_RE.match(stripped)
        body = stripped[ts_match.end() :] if ts_match is not None else stripped
        raw_tokens = body.split() if body else stripped.split()

        severity = _extract_severity_from_tokens(raw_tokens, stripped)
        severity_counts[severity] = severity_counts.get(severity, 0) + 1

        tokens = _mask_tokens_fast(raw_tokens)
        cache_key = (severity, tuple(tokens))
        cached = exact_cache.get(cache_key)
        if cached is not None:
            cached.add_occurrence(line_no, raw_line, bucket_idx)
            continue

        tok_len = len(tokens)
        root_key = (severity, tok_len)
        node = roots.get(root_key)
        if node is None:
            node = _DrainNode()
            roots[root_key] = node

        # Depth 1 & 2 prefix-tree traversal (head tokens).
        depth_limit = min(2, tok_len)
        for depth in range(depth_limit):
            tok = tokens[depth]
            key = "<*>" if (tok == "<*>" or tok.endswith("=<*>")) else tok
            child = node.children.get(key)
            if child is None:
                if "<*>" in node.children and key != "<*>":
                    if len(node.children) >= max_children:
                        child = node.children["<*>"]
                    else:
                        child = _DrainNode()
                        node.children[key] = child
                elif len(node.children) >= max_children:
                    child = node.children.setdefault("<*>", _DrainNode())
                else:
                    child = _DrainNode()
                    node.children[key] = child
            node = child

        best_cluster: _MutableCluster | None = None
        best_sim = 0.0
        for existing in node.clusters:
            sim = _token_similarity(existing.tokens, tokens)
            if sim > best_sim:
                best_sim = sim
                best_cluster = existing

        if best_cluster is not None and best_sim >= sim_threshold:
            best_cluster.tokens = [
                _merge_token_pair(a, b) for a, b in zip(best_cluster.tokens, tokens)
            ]
            best_cluster.add_occurrence(line_no, raw_line, bucket_idx)
            exact_cache[cache_key] = best_cluster
        else:
            buckets = [0] * num_buckets
            buckets[bucket_idx] = 1
            cluster = _MutableCluster(
                tokens=tokens,
                severity=severity,
                first_line=line_no,
                last_line=line_no,
                count=1,
                buckets=buckets,
                first_sample=(line_no, raw_line),
            )
            node.clusters.append(cluster)
            all_clusters.append(cluster)
            exact_cache[cache_key] = cluster

    finalized_raw: list[tuple[tuple[int, float, int, int, str], _MutableCluster, float]] = []
    for cl in all_clusters:
        burst = _compute_burst_score(cl.buckets, cl.count, cl.severity)
        sev_rank = _SEVERITY_RANK.get(cl.severity, 2)
        template_str = " ".join(cl.tokens)
        # Rank errors/anomalies and bursts first; steady repetitive INFO noise sinks below errors.
        sort_key = (
            -sev_rank,
            -round(burst, 4),
            -cl.count if sev_rank >= 3 else cl.count,
            cl.first_line,
            template_str,
        )
        finalized_raw.append((sort_key, cl, burst))

    finalized_raw.sort(key=lambda item: item[0])

    clusters: list[LogCluster] = []
    for cid, (_, cl, burst) in enumerate(finalized_raw, start=1):
        clusters.append(
            LogCluster(
                cluster_id=f"lc_{cid:04d}",
                template=" ".join(cl.tokens),
                count=cl.count,
                severity=cl.severity,
                first_line=cl.first_line,
                last_line=cl.last_line,
                sample_lines=cl.samples(),
                burst_score=burst,
            )
        )

    unique_count = len(clusters)
    compression_ratio = (
        max(0.0, 1.0 - (unique_count / clustered_lines)) if clustered_lines > 0 else 0.0
    )

    return LogClusterSummary(
        source=source,
        total_lines=total_lines,
        clustered_lines=clustered_lines,
        unique_clusters=unique_count,
        compression_ratio=compression_ratio,
        clusters=tuple(clusters),
        stack_traces=tuple(stack_traces),
        severity_counts=severity_counts,
    )
