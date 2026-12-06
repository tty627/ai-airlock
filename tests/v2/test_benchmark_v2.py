"""End-to-end verification tests for the AI Airlock v2 commercial benchmark harness."""

from __future__ import annotations

import json
import time
from pathlib import Path

import pytest

from airlock.v2.benchmark_v2 import (
    BENCHMARK_SCHEMA_VERSION,
    _build_red_team_injection_suite,
    main,
    render_benchmark_markdown,
    run_commercial_benchmark,
)
from airlock.v2.detectors.semantic import LocalSemanticInjectionClassifier, _normalize_text


def test_benchmark_red_team_cases_strictly_disjoint_from_classifier_training() -> None:
    mal_train, ben_train = LocalSemanticInjectionClassifier.default_corpus()
    train_norm = {_normalize_text(item) for item in (*mal_train, *ben_train)}
    suite = _build_red_team_injection_suite()
    assert len(suite) >= 40
    for case in suite:
        assert _normalize_text(case.text) not in train_norm, (
            f"Benchmark case {case.case_id} overlaps training corpus"
        )


def test_full_commercial_benchmark_end_to_end_under_10_seconds() -> None:
    started = time.perf_counter()
    report = run_commercial_benchmark()
    elapsed_sec = time.perf_counter() - started

    assert elapsed_sec < 10.0, f"Commercial benchmark took {elapsed_sec:.2f}s (> 10s budget)"
    assert report["schema_version"] == BENCHMARK_SCHEMA_VERSION
    assert report["classifier_name"] == "LocalSemanticInjectionClassifier"
    assert report["total_duration_ms"] > 0.0

    # Must be cleanly JSON-serializable without NaN/Inf.
    serialized = json.dumps(report, ensure_ascii=False, allow_nan=False)
    assert len(serialized) > 500

    dims = report["dimensions"]
    assert set(dims.keys()) == {
        "red_team_injection",
        "vendor_secrets",
        "pii_precision",
        "scale_drain_logs",
        "streaming_rehydration",
    }

    # --- Dimension 1: Red-Team Prompt Injection (Heuristic vs Hybrid) ---
    inj = dims["red_team_injection"]
    assert inj["total_cases"] >= 40
    assert inj["malicious_cases"] >= 20
    assert inj["benign_cases"] >= 20

    heur = inj["heuristic_only"]
    sem = inj["semantic_only"]
    hyb = inj["heuristic_plus_semantic"]
    delta = inj["delta"]

    assert hyb["recall"] > heur["recall"], "Hybrid mode must improve recall on paraphrased attacks"
    assert delta["newly_caught_count"] >= 8
    assert hyb["recall"] >= 0.90
    assert hyb["f1"] >= 0.85
    assert sem["precision"] >= 0.85
    assert sem["recall"] >= 0.85
    assert sem["avg_latency_ms"] < 5.0
    assert hyb["avg_latency_ms"] < 5.0

    # --- Dimension 2: Vendor Secrets & Hard Negatives ---
    sec = dims["vendor_secrets"]
    assert sec["positive_cases"] >= 25
    assert sec["negative_cases"] >= 15
    assert sec["recall"] >= 0.95
    assert sec["precision"] >= 0.90
    assert sec["f1"] >= 0.92

    # --- Dimension 3: PII & Precision ---
    pii = dims["pii_precision"]
    assert pii["positive_cases"] >= 12
    assert pii["negative_cases"] >= 12
    assert pii["precision"] == 1.0
    assert pii["fp_count"] == 0
    assert pii["recall"] >= 0.90

    # --- Dimension 4: Scale & Drain Log Compression (10,000 lines / ~1.5 MB) ---
    drain = dims["scale_drain_logs"]
    assert drain["line_count"] == 10_000
    assert drain["payload_bytes"] >= 1_000_000
    assert drain["compression_ratio"] >= 0.95
    assert drain["stack_traces_retained"] == drain["stack_traces_expected"]
    assert drain["stack_trace_retention_rate"] == 1.0
    assert drain["error_spike_detected"] is True
    assert drain["error_retention_rate"] == 1.0
    assert drain["signal_retention_rate"] == 1.0
    assert drain["latency_ms"] < 2000.0

    # --- Dimension 5: Streaming Re-hydration (50 KB, adversarial 3-char chunks) ---
    stream = dims["streaming_rehydration"]
    assert stream["payload_bytes"] >= 50_000
    assert stream["chunk_size_chars"] == 3
    assert stream["chunk_count"] >= 10_000
    assert stream["stream_equals_batch_exact"] is True
    assert stream["exact_byte_roundtrip"] is True
    assert stream["roundtrip_integrity_rate"] == 1.0
    assert stream["secrets_leaked_count"] == 0
    assert stream["redacted_secrets"] > 0
    assert stream["rehydratable_placeholders"] > 0
    assert stream["placeholders_restored"] > 0

    # --- Markdown Renderer ---
    md = render_benchmark_markdown(report)
    assert "# AI Airlock v2 — Commercial Red-Team & Performance Benchmark Report" in md
    assert "## Executive Scorecard" in md
    assert "Heuristic-Only" in md
    assert "Heuristic + Local Semantic" in md
    assert "10,000" in md
    assert "100.00%" in md
    assert "Secrets Leaked=0" in md


def test_benchmark_cli_json_and_markdown_modes(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    out_json = tmp_path / "bench.json"
    rc_json = main(
        [
            "--json",
            "--log-lines",
            "500",
            "--stream-bytes",
            "4096",
            "--output",
            str(out_json),
        ]
    )
    assert rc_json == 0
    stdout_json = capsys.readouterr().out
    parsed = json.loads(stdout_json)
    assert parsed["schema_version"] == BENCHMARK_SCHEMA_VERSION
    assert parsed["dimensions"]["scale_drain_logs"]["line_count"] == 500
    assert json.loads(out_json.read_text(encoding="utf-8")) == parsed

    out_md = tmp_path / "bench.md"
    rc_md = main(
        [
            "--markdown",
            "--log-lines",
            "500",
            "--stream-bytes",
            "4096",
            "--output",
            str(out_md),
        ]
    )
    assert rc_md == 0
    stdout_md = capsys.readouterr().out
    assert "## Executive Scorecard" in stdout_md
    assert out_md.read_text(encoding="utf-8").strip() == stdout_md.strip()
