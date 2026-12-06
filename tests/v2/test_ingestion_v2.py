"""Tests for AI Airlock v2 real-world workspace ingestion."""

from __future__ import annotations

import os
import stat
from pathlib import Path

import pytest

from airlock.v2.compiler import (
    DEFAULT_IGNORED_DIRS,
    IngestionStrictError,
    ingest_workspace,
    is_supported_text_file,
)
from airlock.v2.compiler import ingestion as ingestion_mod
from airlock.v2.contracts import PolicyConfig

REPO_ROOT = Path(__file__).resolve().parents[2]


def test_ingest_actual_ai_airlock_repository() -> None:
    """v2 ingestion must effortlessly scan the real ai-airlock repository itself."""

    report = ingest_workspace(REPO_ROOT)

    loaded_paths = {doc.relative_path for doc in report.documents}
    skipped_map = {entry.relative_path: entry.reason for entry in report.skipped}

    assert report.documents, "Expected real repository documents to be loaded"
    assert "src/airlock/v2/contracts.py" in loaded_paths
    assert "pyproject.toml" in loaded_paths
    assert "config/v2_enterprise_policy.yaml" in loaded_paths

    # Noise directories like .git must be skipped rather than traversed or crashing.
    assert ".git" in skipped_map
    assert skipped_map[".git"] == "ignored_dir"
    assert not any(p.startswith(".git/") for p in loaded_paths)
    assert not any("__pycache__" in p.split("/") for p in loaded_paths)

    # All relative paths are normalized to POSIX forward slashes.
    assert all("\\" not in doc.relative_path for doc in report.documents)
    assert report.total_bytes > 0


def test_expanded_allowlist_and_multi_encoding_and_binary_skip(tmp_path: Path) -> None:
    """Verify expanded secret/config filenames, UTF-16/GB18030/Latin-1, and graceful binary skip."""

    # Expanded extensions & critical extensionless filenames
    (tmp_path / "prod.env").write_text("DB_HOST=prod.internal\n", encoding="utf-8")
    (tmp_path / "local.env").write_text("DEBUG=true\n", encoding="utf-8")
    (tmp_path / ".env.local").write_text("PORT=8080\n", encoding="utf-8")
    (tmp_path / ".envrc").write_text("export MODE=staging\n", encoding="utf-8")
    (tmp_path / "server.pem").write_text("-----BEGIN CERTIFICATE-----\nABC\n", encoding="utf-8")
    (tmp_path / "server.key").write_text("-----BEGIN PRIVATE KEY-----\nXYZ\n", encoding="utf-8")
    (tmp_path / "Dockerfile").write_text("FROM python:3.11-slim\nRUN echo ok\n", encoding="utf-8")
    (tmp_path / "Makefile").write_text("test:\n\tpytest\n", encoding="utf-8")
    (tmp_path / "id_rsa").write_text("KEYDATA\n", encoding="utf-8")
    (tmp_path / "kubeconfig").write_text("apiVersion: v1\n", encoding="utf-8")
    (tmp_path / ".npmrc").write_text("//registry.npmjs.org/:_authToken=tok\n", encoding="utf-8")
    (tmp_path / "infra.tfvars").write_text('region = "us-east-1"\n', encoding="utf-8")
    (tmp_path / "service.proto").write_text('syntax = "proto3";\n', encoding="utf-8")

    # Multi-encoding files
    (tmp_path / "gb_log.log").write_bytes(
        "2026-03-01 10:00:00 ERROR 数据库连接池耗尽，请立即排查\n".encode("gb18030")
    )
    (tmp_path / "utf16_bom.log").write_bytes(
        "2026-03-01 10:00:01 INFO UTF16 BOM 日志启动\n".encode("utf-16")
    )
    (tmp_path / "utf16_nobom.txt").write_bytes(
        "UTF16 LE without BOM configuration line\nstatus=ready\n".encode("utf-16-le")
    )
    (tmp_path / "latin1.txt").write_bytes(b"Rapport caf\xe9 r\xe9sum\xe9\n")

    # Binary files disguised with supported extensions
    (tmp_path / "corrupt.log").write_bytes(b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x01")
    (tmp_path / "blob.txt").write_bytes(bytes(range(32)) * 20)

    # Default ignored directory should be pruned
    ignored_dir = tmp_path / "node_modules"
    ignored_dir.mkdir()
    (ignored_dir / "pkg.js").write_text("module.exports = {};\n", encoding="utf-8")

    report = ingest_workspace(tmp_path)
    docs_by_path = {doc.relative_path: doc for doc in report.documents}
    skipped_by_path = {entry.relative_path: entry.reason for entry in report.skipped}

    for expected in (
        "prod.env",
        "local.env",
        ".env.local",
        ".envrc",
        "server.pem",
        "server.key",
        "Dockerfile",
        "Makefile",
        "id_rsa",
        "kubeconfig",
        ".npmrc",
        "infra.tfvars",
        "service.proto",
    ):
        assert expected in docs_by_path, f"Missing expected file {expected}"

    # Verify multi-encoding decoding & encoding provenance
    assert "数据库连接池耗尽" in docs_by_path["gb_log.log"].text
    assert docs_by_path["gb_log.log"].encoding == "gb18030"

    assert "UTF16 BOM 日志启动" in docs_by_path["utf16_bom.log"].text
    assert docs_by_path["utf16_bom.log"].encoding == "utf-16"

    assert "UTF16 LE without BOM" in docs_by_path["utf16_nobom.txt"].text
    assert docs_by_path["utf16_nobom.txt"].encoding == "utf-16-le"

    assert "café résumé" in docs_by_path["latin1.txt"].text
    assert docs_by_path["latin1.txt"].encoding == "latin-1"

    # Binary files gracefully recorded as skipped, never crashing
    assert skipped_by_path["corrupt.log"] == "binary_file"
    assert skipped_by_path["blob.txt"] == "binary_file"
    assert skipped_by_path["node_modules"] == "ignored_dir"
    assert "node_modules/pkg.js" not in docs_by_path


def test_gitignore_root_nested_and_negation(tmp_path: Path) -> None:
    """Verify .gitignore parsing handles comments, dir patterns, globs, negation, and nesting."""

    (tmp_path / ".gitignore").write_text(
        "# ignore scratch\n"
        "scratch_dir/\n"
        "*.tmp.log\n"
        "!keep.tmp.log\n"
        "/root_secret.txt\n",
        encoding="utf-8",
    )
    (tmp_path / "scratch_dir").mkdir()
    (tmp_path / "scratch_dir" / "inside.py").write_text("x = 1\n", encoding="utf-8")
    (tmp_path / "drop.tmp.log").write_text("ignored\n", encoding="utf-8")
    (tmp_path / "keep.tmp.log").write_text("kept via negation\n", encoding="utf-8")
    (tmp_path / "root_secret.txt").write_text("ignored at root\n", encoding="utf-8")

    sub = tmp_path / "sub"
    sub.mkdir()
    (sub / ".gitignore").write_text("local_only.log\n", encoding="utf-8")
    (sub / "root_secret.txt").write_text("not anchored to sub\n", encoding="utf-8")
    (sub / "local_only.log").write_text("ignored in sub\n", encoding="utf-8")
    (sub / "app.py").write_text("print('ok')\n", encoding="utf-8")

    report = ingest_workspace(tmp_path)
    loaded = {doc.relative_path for doc in report.documents}
    skipped = {entry.relative_path: entry.reason for entry in report.skipped}

    assert "keep.tmp.log" in loaded
    assert "sub/root_secret.txt" in loaded
    assert "sub/app.py" in loaded

    assert skipped["scratch_dir"] == "gitignored"
    assert skipped["drop.tmp.log"] == "gitignored"
    assert skipped["root_secret.txt"] == "gitignored"
    assert skipped["sub/local_only.log"] == "gitignored"
    assert "scratch_dir/inside.py" not in loaded


def test_graceful_vs_strict_limits_and_binary(tmp_path: Path) -> None:
    """Verify graceful skipping under strict_complete=False vs IngestionStrictError when True."""

    (tmp_path / "a.txt").write_text("hello\n", encoding="utf-8")
    (tmp_path / "b.txt").write_text("world\n", encoding="utf-8")
    (tmp_path / "big.log").write_text("x" * 2048, encoding="utf-8")
    (tmp_path / "bin.log").write_bytes(b"\x00\x01\x02\x03\x04\x05binary")

    # Graceful mode: skips big.log and bin.log, still loads a.txt (and caps at max_files=1)
    graceful_policy = PolicyConfig(max_files=1, max_file_bytes=512, strict_complete=False)
    graceful_report = ingest_workspace(tmp_path, graceful_policy)
    assert len(graceful_report.documents) == 1
    assert graceful_report.documents[0].relative_path == "a.txt"
    reasons = {entry.relative_path: entry.reason for entry in graceful_report.skipped}
    assert reasons["b.txt"] == "max_files_reached"

    # Graceful oversized & binary check without max_files cap
    size_policy = PolicyConfig(max_files=50, max_file_bytes=512, strict_complete=False)
    size_report = ingest_workspace(tmp_path, size_policy)
    size_reasons = {entry.relative_path: entry.reason for entry in size_report.skipped}
    assert size_reasons["big.log"] == "exceeds_max_file_bytes"
    assert size_reasons["bin.log"] == "binary_file"

    # Strict mode raises IngestionStrictError on oversized file
    strict_size_policy = PolicyConfig(max_files=50, max_file_bytes=512, strict_complete=True)
    with pytest.raises(IngestionStrictError) as exc_info:
        ingest_workspace(tmp_path, strict_size_policy)
    assert exc_info.value.code in {"exceeds_max_file_bytes", "binary_file"}

    # Strict mode raises on max_files breach
    strict_count_policy = PolicyConfig(max_files=1, max_file_bytes=10_000, strict_complete=True)
    (tmp_path / "bin.log").unlink()
    with pytest.raises(IngestionStrictError) as exc_count:
        ingest_workspace(tmp_path, strict_count_policy)
    assert exc_count.value.code == "max_files_reached"


def test_symlink_is_never_followed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Symlinks inside workspace pointing outside root are recorded as skipped, never read."""

    workspace = tmp_path / "ws"
    workspace.mkdir()
    outside = tmp_path / "outside_secret.env"
    outside.write_text("TOP_SECRET=do_not_read\n", encoding="utf-8")
    (workspace / "normal.py").write_text("x = 1\n", encoding="utf-8")

    # 1. Test real symlink when OS allows unprivileged symlink creation.
    link_path = workspace / "escape.env"
    created_real_symlink = False
    try:
        link_path.symlink_to(outside)
        created_real_symlink = True
    except OSError:
        pass

    if created_real_symlink:
        report = ingest_workspace(workspace)
        loaded = {doc.relative_path for doc in report.documents}
        skipped = {entry.relative_path: entry.reason for entry in report.skipped}
        assert "normal.py" in loaded
        assert "escape.env" not in loaded
        assert skipped["escape.env"] == "symlink"
        link_path.unlink()

    # 2. Deterministic cross-platform symlink + traversal-containment check (works on Windows too).
    fake_link = workspace / "fake_link.env"
    fake_link.write_text("SHOULD_NOT_BE_READ=1\n", encoding="utf-8")
    real_lstat = Path.lstat

    def patched_lstat(self: Path) -> os.stat_result:
        st = real_lstat(self)
        if self.name == "fake_link.env":
            # Replace file type bits with S_IFLNK to simulate a symlink deterministically.
            fake_mode = stat.S_IFLNK | stat.S_IMODE(st.st_mode)
            return os.stat_result((fake_mode, *st[1:]))
        return st

    monkeypatch.setattr(Path, "lstat", patched_lstat)
    report2 = ingest_workspace(workspace)
    loaded2 = {doc.relative_path for doc in report2.documents}
    skipped2 = {entry.relative_path: entry.reason for entry in report2.skipped}
    assert "normal.py" in loaded2
    assert "fake_link.env" not in loaded2
    assert skipped2["fake_link.env"] == "symlink"
    assert not ingestion_mod._is_contained(outside, workspace.resolve(), "outside_secret.env")


def test_single_file_and_git_dir_and_total_bytes_limit(tmp_path: Path) -> None:
    """Verify single-file ingestion, real .git directory pruning, and max_total_bytes enforcement."""

    # Real .git directory pruning
    git_dir = tmp_path / ".git"
    git_dir.mkdir()
    (git_dir / "config").write_text("[core]\n", encoding="utf-8")
    (tmp_path / "f1.txt").write_text("a" * 300, encoding="utf-8")
    (tmp_path / "f2.txt").write_text("b" * 300, encoding="utf-8")

    tight_total = PolicyConfig(max_total_bytes=400, strict_complete=False)
    rep = ingest_workspace(tmp_path, tight_total)
    loaded = {doc.relative_path for doc in rep.documents}
    skipped = {entry.relative_path: entry.reason for entry in rep.skipped}
    assert loaded == {"f1.txt"}
    assert skipped[".git"] == "ignored_dir"
    assert skipped["f2.txt"] == "exceeds_max_total_bytes"

    strict_total = PolicyConfig(max_total_bytes=400, strict_complete=True)
    with pytest.raises(IngestionStrictError) as exc_tot:
        ingest_workspace(tmp_path, strict_total)
    assert exc_tot.value.code == "exceeds_max_total_bytes"

    # Single-file ingestion (supported + unsupported + binary)
    single_ok = ingest_workspace(tmp_path / "f1.txt")
    assert len(single_ok.documents) == 1
    assert single_ok.documents[0].relative_path == "f1.txt"

    unsupported = tmp_path / "archive.rar"
    unsupported.write_bytes(b"Rar!\x1a\x07\x00dummy")
    single_unsup = ingest_workspace(unsupported)
    assert len(single_unsup.documents) == 0
    assert single_unsup.skipped[0].reason == "unsupported_extension"


def test_helper_predicates_and_defaults() -> None:
    assert ".git" in DEFAULT_IGNORED_DIRS
    assert "node_modules" in DEFAULT_IGNORED_DIRS
    assert is_supported_text_file("prod.env")
    assert is_supported_text_file(".env.production")
    assert is_supported_text_file("Dockerfile.prod")
    assert is_supported_text_file("id_ed25519")
    assert not is_supported_text_file("archive.tar.gz")
    assert not is_supported_text_file("image.png")
