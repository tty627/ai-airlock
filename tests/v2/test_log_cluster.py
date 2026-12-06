"""Tests for Drain log clustering, stack trace preservation, structural chunking & BM25."""

from __future__ import annotations

import time

from airlock.v2.compiler import (
    chunk_documents,
    cluster_log_document,
    rank_chunks,
)
from airlock.v2.contracts import LoadedDocument


def _build_synthetic_production_log() -> str:
    """Generate a 10,000+ line (~1.6 MB) synthetic production log with burst & stack traces."""

    lines: list[str] = []
    # 9,600 repetitive INFO traffic lines spread across the entire file
    for i in range(9600):
        sec = i % 60
        minute = (i // 60) % 60
        hour = (i // 3600) % 24
        ip_last = (i % 250) + 1
        latency = 8 + (i % 45)
        lines.append(
            f"2026-03-01T{hour:02d}:{minute:02d}:{sec:02d}.123Z INFO "
            f"processing request id=req-{i:06d} user=uid-{i % 500:04d} "
            f"client=[IPV4_{ip_last:03d}] endpoint=/api/v2/orders status=200 "
            f"latency={latency}ms trace_id=550e8400-e29b-41d4-a716-{i:012x}"
        )

        # Inject a Python stack trace around line 4000
        if i == 4000:
            lines.extend(
                [
                    "Traceback (most recent call last):",
                    '  File "/srv/app/payments/gateway.py", line 142, in charge_card',
                    "    resp = pool.acquire(timeout=2.0)",
                    '  File "/srv/app/db/pool.py", line 89, in acquire',
                    "    raise PoolExhaustedError('max_connections=64 saturated')",
                    "PoolExhaustedError: max_connections=64 saturated",
                ]
            )

        # Inject a sudden burst of 300 ERROR lines around line 7500
        if i == 7500:
            for b in range(300):
                lines.append(
                    f"2026-03-01T02:05:{b % 60:02d}.500Z ERROR "
                    f"upstream payment timeout id=req-err-{b:04d} status=503 "
                    f"latency={2000 + b}ms host=[IPV4_009]"
                )

        # Inject a Java stack trace around line 8200
        if i == 8200:
            lines.extend(
                [
                    "2026-03-01T02:16:40Z ERROR java.sql.SQLTransientConnectionException: HikariPool-1 timeout",
                    "    at com.zaxxer.hikari.pool.HikariPool.createTimeoutException(HikariPool.java:696)",
                    "    at com.zaxxer.hikari.pool.HikariPool.getConnection(HikariPool.java:197)",
                    "Caused by: java.net.SocketTimeoutException: Read timed out",
                    "    at java.base/sun.nio.ch.NioSocketImpl.timedRead(NioSocketImpl.java:283)",
                ]
            )

        # Inject a Go panic trace around line 9000
        if i == 9000:
            lines.extend(
                [
                    "goroutine 42 [running]:",
                    "main.handleCheckout(0xc00012a000)",
                    "\t/srv/checkout/handler.go:88 +0x1a4",
                    "net/http.HandlerFunc.ServeHTTP(0x842100, {0x912340, 0xc00019c000})",
                    "\t/usr/local/go/src/net/http/server.go:2136 +0x2e",
                ]
            )

    # Add 120 WARN lines distributed moderately
    for w in range(120):
        lines.append(
            f"2026-03-01T02:30:{w % 60:02d}Z WARN retry_queue depth={100 + w} worker=pod-{w % 4}"
        )

    return "\n".join(lines) + "\n"


def test_cluster_10k_log_performance_compression_and_stack_traces() -> None:
    """10,000+ line (~1.6 MB) log clusters in <1.0s with high compression and intact traces."""

    log_text = _build_synthetic_production_log()
    assert len(log_text.encode("utf-8")) > 1_500_000
    assert len(log_text.splitlines()) > 10_000

    t0 = time.perf_counter()
    summary = cluster_log_document("logs/prod-payments.log", log_text)
    elapsed = time.perf_counter() - t0

    assert elapsed < 1.0, f"Clustering 10k lines took {elapsed:.3f}s (expected < 1.0s)"
    assert summary.total_lines > 10_000
    assert summary.unique_clusters <= 10
    assert summary.compression_ratio > 0.99

    # Top-ranked cluster must be the ERROR burst (not repetitive INFO noise)
    assert summary.clusters[0].severity == "ERROR"
    assert summary.clusters[0].count == 300
    assert "status=503" in summary.clusters[0].template

    # Find repetitive INFO cluster and verify status=200 stayed distinct from status=503
    info_clusters = [c for c in summary.clusters if c.severity == "INFO"]
    assert len(info_clusters) == 1
    assert info_clusters[0].count == 9600
    assert "status=200" in info_clusters[0].template
    assert "[x9,600 occurrences," in info_clusters[0].summary_line()

    # Burst detection: localized ERROR spike has much higher burst_score than steady INFO
    assert summary.clusters[0].burst_score > 3.0
    assert info_clusters[0].burst_score < 0.5

    # All three multi-line stack traces preserved intact
    langs = {trace.language for trace in summary.stack_traces}
    assert {"python", "java", "go"}.issubset(langs)

    py_trace = next(t for t in summary.stack_traces if t.language == "python")
    assert "Traceback (most recent call last):" in py_trace.text
    assert "PoolExhaustedError: max_connections=64 saturated" in py_trace.text
    assert py_trace.end_line > py_trace.start_line

    java_trace = next(t for t in summary.stack_traces if t.language == "java")
    assert "HikariPool.getConnection" in java_trace.text
    assert "Caused by: java.net.SocketTimeoutException" in java_trace.text

    go_trace = next(t for t in summary.stack_traces if t.language == "go")
    assert "goroutine 42 [running]:" in go_trace.text
    assert "handler.go:88" in go_trace.text


def test_structural_chunker_code_markdown_yaml_csv_and_logs() -> None:
    """Verify structural chunking preserves boundaries across code, configs, CSV, and logs."""

    py_code = (
        "import os\n\n"
        "@staticmethod\n"
        "def alpha_handler(req):\n"
        "    return req + 1\n\n"
        "class PaymentCircuitBreaker:\n"
        "    def trip(self):\n"
        "        return 'OPEN'\n"
    )
    md_doc = (
        "# Architecture\n"
        "Overview text.\n"
        "```python\n"
        "# not a markdown heading inside code fence\n"
        "x = 1\n"
        "```\n"
        "## Deployment\n"
        "Deploy with kubernetes helm charts.\n"
    )
    csv_lines = ["service,region,error_rate,owner"] + [
        f"svc-{i:03d},us-east-1,0.0{i % 9},team-{i % 5}" for i in range(80)
    ]
    csv_doc = "\n".join(csv_lines) + "\n"
    yaml_doc = (
        "database:\n  host: db.internal\n  pool_size: 64\n"
        "redis:\n  host: cache.internal\n  timeout_ms: 250\n"
    )
    log_doc = (
        "2026-03-01T10:00:00Z INFO startup complete\n"
        "2026-03-01T10:00:01Z INFO startup complete\n"
        "2026-03-01T10:00:02Z ERROR redis timeout key=sess-1\n"
        "Traceback (most recent call last):\n"
        '  File "worker.py", line 12, in run\n'
        "    connect_redis()\n"
        "TimeoutError: redis socket timed out\n"
    )

    docs = [
        LoadedDocument("src/breaker.py", py_code, len(py_code), "utf-8", 9),
        LoadedDocument("docs/runbook.md", md_doc, len(md_doc), "utf-8", 8),
        LoadedDocument("metrics/services.csv", csv_doc, len(csv_doc), "utf-8", 81),
        LoadedDocument("config/app.yaml", yaml_doc, len(yaml_doc), "utf-8", 6),
        LoadedDocument("logs/worker.log", log_doc, len(log_doc), "utf-8", 7),
    ]

    chunks = chunk_documents(docs, max_chunk_chars=600, log_chunk_chars=800)

    kinds = {c.kind for c in chunks}
    assert {"code_block", "config_block", "log_cluster", "stack_trace"}.issubset(kinds)

    # CSV header must be present at the start of every CSV chunk
    csv_chunks = [c for c in chunks if c.source == "metrics/services.csv"]
    assert len(csv_chunks) >= 2
    assert all(c.text.startswith("service,region,error_rate,owner\n") for c in csv_chunks)

    # Stack trace must stay intact in a single chunk
    trace_chunks = [c for c in chunks if c.kind == "stack_trace"]
    assert len(trace_chunks) == 1
    assert "TimeoutError: redis socket timed out" in trace_chunks[0].text
    assert 'File "worker.py"' in trace_chunks[0].text

    # Markdown code fence comment must NOT split the Architecture section
    md_chunks = [c for c in chunks if c.source == "docs/runbook.md"]
    assert any("# not a markdown heading inside code fence" in c.text for c in md_chunks)


def test_bm25_rank_chunks_cjk_exclude_ids_and_budget() -> None:
    """Verify BM25 retrieval handles camelCase, CJK bigrams, exclude_ids, and token budgets."""

    docs = [
        LoadedDocument(
            "logs/db.log",
            (
                "2026-03-01T10:00:00Z ERROR 数据库连接池耗尽 connection_pool_exhausted\n"
                "Traceback (most recent call last):\n"
                '  File "db.py", line 44, in acquire\n'
                "    raise RuntimeError('数据库连接池耗尽')\n"
                "RuntimeError: 数据库连接池耗尽\n"
            ),
            200,
            "utf-8",
            5,
        ),
        LoadedDocument(
            "src/auth.py",
            "class OAuthTokenValidator:\n    def verify_jwt_signature(self, token):\n        return True\n",
            90,
            "utf-8",
            3,
        ),
        LoadedDocument(
            "config/helm.yaml",
            "replicas: 4\nautoscaling:\n  minReplicas: 2\n  maxReplicas: 12\n",
            65,
            "utf-8",
            4,
        ),
    ]
    chunks = chunk_documents(docs)

    # CJK query retrieves database failure chunks first
    cjk_hits = rank_chunks("为什么会出现数据库连接池耗尽异常？", chunks, max_tokens=2000)
    assert cjk_hits
    assert cjk_hits[0].source == "logs/db.log"

    # CamelCase / snake_case query retrieves auth code chunk
    auth_hits = rank_chunks("How does OAuth token validator verify jwt?", chunks, max_tokens=2000)
    assert auth_hits
    assert auth_hits[0].source == "src/auth.py"

    # exclude_ids guarantees zero overlap on subsequent retrieval
    first_ids = {c.evidence_id for c in cjk_hits[:1]}
    second_hits = rank_chunks(
        "数据库连接池耗尽错误",
        chunks,
        exclude_ids=first_ids,
        max_tokens=2000,
    )
    assert all(c.evidence_id not in first_ids for c in second_hits)

    # Unrelated query yields empty list cleanly
    assert rank_chunks("quantum unicorn astrophysics", chunks) == []


def test_drain_similarity_merge_js_trace_and_empty_log() -> None:
    """Verify Drain merges unseen variable values, deduplicates JS stack traces, and handles empty."""

    empty = cluster_log_document("empty.log", "")
    assert empty.total_lines == 0
    assert empty.clusters == ()
    assert empty.stack_traces == ()

    log_text = "\n".join(
        [
            "2026-03-01T10:00:00Z INFO cache miss region=us-east-1 service=billing",
            "2026-03-01T10:00:01Z INFO cache miss region=eu-west-1 service=billing",
            "2026-03-01T10:00:02Z INFO cache miss region=ap-south-1 service=billing",
            "TypeError: Cannot read properties of undefined (reading 'token')",
            "    at verifySession (/srv/api/auth.js:42:18)",
            "    at processTicksAndRejections (node:internal/process/task_queues:95:5)",
            "TypeError: Cannot read properties of undefined (reading 'token')",
            "    at verifySession (/srv/api/auth.js:42:18)",
            "    at processTicksAndRejections (node:internal/process/task_queues:95:5)",
        ]
    )
    summary = cluster_log_document("api.log", log_text)

    # Drain similarity merged the three region=* lines into one template
    assert len(summary.clusters) == 1
    assert summary.clusters[0].count == 3
    assert "region=<*>" in summary.clusters[0].template

    # Duplicate Node/JS stack trace preserved intact and deduplicated with count=2
    assert len(summary.stack_traces) == 1
    assert summary.stack_traces[0].language == "js"
    assert summary.stack_traces[0].count == 2
    assert "verifySession (/srv/api/auth.js:42:18)" in summary.stack_traces[0].text
