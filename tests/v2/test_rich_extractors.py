"""Comprehensive tests for AI Airlock v2 safe rich document & archive extractors.

All test artifacts (PDF, DOCX, XLSX, GZ, ZIP, TAR, TAR.GZ, TGZ) are generated
dynamically in ``tmp_path`` with zero committed binary blobs.
"""

from __future__ import annotations

import builtins
import gzip
import importlib.util
import io
import stat
import tarfile
import zipfile
from pathlib import Path
from typing import Any

import docx
import openpyxl
import pytest

from airlock.v2.compiler import (
    ARCHIVE_EXTENSIONS,
    RICH_DOCUMENT_EXTENSIONS,
    ArchiveSecurityLimits,
    IngestionStrictError,
    extract_archive,
    extract_rich_document,
    ingest_workspace,
    is_archive_file,
    is_rich_document,
)
from airlock.v2.contracts import Decision, PolicyConfig
from airlock.v2.engine import AirlockEngine
from airlock.v2.policy import PolicySanitizer

# Synthetic non-real test fixtures matching v2 detectors.
SYNTH_GH_TOKEN = "ghp_1" "234567890abcdef1234567890abcdef1234"
SYNTH_GH_TOKEN_2 = "ghp_f" "edcba0987654321fedcba0987654321abcd"
SYNTH_EMAIL = "alice.chen@acmecorp.org"
SYNTH_EMAIL_2 = "bob.smith@enterprise.io"
SYNTH_INTERNAL_IP = "10.20.30.40"
SYNTH_INTERNAL_IP_2 = "10.42.8.15"


# ---------------------------------------------------------------------------
# Dynamic fixture builders (in-memory & tmp_path, zero checked-in binaries)
# ---------------------------------------------------------------------------


def _pdf_escape(text: str) -> str:
    return text.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def _build_pdf_bytes(pages: list[str]) -> bytes:
    """Build a minimal, standards-compliant PDF 1.4 in pure Python (no fitz required)."""
    objects: list[bytes] = []
    num_pages = max(1, len(pages))
    page_inputs = pages if pages else [""]

    kids_refs = " ".join(f"{4 + 2 * idx} 0 R" for idx in range(num_pages))
    objects.append(b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n")
    objects.append(
        f"2 0 obj\n<< /Type /Pages /Kids [{kids_refs}] /Count {num_pages} >>\nendobj\n".encode(
            "ascii"
        )
    )
    objects.append(
        b"3 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n"
    )

    for idx, page_text in enumerate(page_inputs):
        page_obj_num = 4 + 2 * idx
        content_obj_num = 5 + 2 * idx
        lines = page_text.splitlines() or [""]
        ops = ["BT", "/F1 11 Tf", "14 TL", "72 720 Td"]
        for line_idx, line in enumerate(lines):
            escaped = _pdf_escape(line)
            ops.append(f"({escaped}) Tj" if line_idx == 0 else f"T* ({escaped}) Tj")
        ops.append("ET")
        stream_bytes = ("\n".join(ops) + "\n").encode("latin-1", errors="replace")

        objects.append(
            (
                f"{page_obj_num} 0 obj\n"
                f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
                f"/Resources << /Font << /F1 3 0 R >> >> "
                f"/Contents {content_obj_num} 0 R >>\nendobj\n"
            ).encode("ascii")
        )
        objects.append(
            f"{content_obj_num} 0 obj\n<< /Length {len(stream_bytes)} >>\nstream\n".encode("ascii")
            + stream_bytes
            + b"endstream\nendobj\n"
        )

    out = bytearray(b"%PDF-1.4\n")
    offsets: list[int] = [0]
    for obj in objects:
        offsets.append(len(out))
        out.extend(obj)

    xref_pos = len(out)
    out.extend(f"xref\n0 {len(offsets)}\n".encode("ascii"))
    out.extend(b"0000000000 65535 f \n")
    for off in offsets[1:]:
        out.extend(f"{off:010d} 00000 n \n".encode("ascii"))
    out.extend(
        (
            f"trailer\n<< /Size {len(offsets)} /Root 1 0 R >>\n"
            f"startxref\n{xref_pos}\n%%EOF\n"
        ).encode("ascii")
    )
    return bytes(out)


def _build_docx_bytes(
    *,
    paragraphs: list[str],
    table_rows: list[list[str]] | None = None,
    header_text: str | None = None,
) -> bytes:
    document = docx.Document()
    if header_text:
        document.sections[0].header.paragraphs[0].text = header_text
    for para in paragraphs:
        document.add_paragraph(para)
    if table_rows:
        cols = max(len(r) for r in table_rows)
        table = document.add_table(rows=len(table_rows), cols=cols)
        for r_idx, row in enumerate(table_rows):
            for c_idx, val in enumerate(row):
                table.cell(r_idx, c_idx).text = val
    buf = io.BytesIO()
    document.save(buf)
    return buf.getvalue()


def _build_xlsx_bytes(sheets: dict[str, list[list[Any]]]) -> bytes:
    wb = openpyxl.Workbook()
    first = True
    for sheet_name, rows in sheets.items():
        ws = wb.active if first else wb.create_sheet(title=sheet_name)
        ws.title = sheet_name
        first = False
        for row in rows:
            ws.append(row)
    buf = io.BytesIO()
    wb.save(buf)
    return buf.getvalue()


def _build_zip_bytes(
    members: list[tuple[str, bytes]],
    *,
    compression: int = zipfile.ZIP_DEFLATED,
) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=compression) as zf:
        for name, data in members:
            zf.writestr(name, data)
    return buf.getvalue()


def _build_tar_bytes(
    members: list[tuple[str, bytes]],
    *,
    gzipped: bool = True,
) -> bytes:
    buf = io.BytesIO()
    mode = "w:gz" if gzipped else "w"
    with tarfile.open(fileobj=buf, mode=mode) as tf:
        for name, data in members:
            info = tarfile.TarInfo(name=name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def _block_imports(monkeypatch: pytest.MonkeyPatch, blocked: set[str]) -> None:
    real_import = builtins.__import__

    def fake_import(name: str, *args: Any, **kwargs: Any) -> Any:
        root = name.split(".", 1)[0]
        if root in blocked:
            raise ImportError(f"Simulated missing optional dependency: {name}")
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", fake_import)


# ---------------------------------------------------------------------------
# 1. Predicates & ArchiveSecurityLimits validation
# ---------------------------------------------------------------------------


def test_format_predicates_and_limits_validation() -> None:
    assert RICH_DOCUMENT_EXTENSIONS == frozenset({".pdf", ".docx", ".xlsx"})
    assert ARCHIVE_EXTENSIONS == frozenset({".zip", ".tar", ".tgz", ".gz"})

    for rich in ("contract.pdf", "REPORT.PDF", "dir/memo.docx", "fin/Q4.XLSX"):
        assert is_rich_document(Path(rich))
        assert not is_archive_file(Path(rich))

    for arch in (
        "bundle.zip",
        "logs.tar",
        "incident.tar.gz",
        "INCIDENT.TAR.GZ",
        "archive.tgz",
        "production.log.gz",
        "app.json.gz",
    ):
        assert is_archive_file(Path(arch))
        assert not is_rich_document(Path(arch))

    for neither in ("app.py", "archive.rar", "photo.png", ".pdf", ".gz", ".tar.gz", ""):
        assert not is_rich_document(Path(neither))
        assert not is_archive_file(Path(neither))

    defaults = ArchiveSecurityLimits()
    assert defaults.max_extracted_bytes == 20 * 1024 * 1024
    assert defaults.max_member_bytes == 10 * 1024 * 1024
    assert defaults.max_members == 500
    assert defaults.max_compression_ratio == 100.0
    assert defaults.max_nesting_depth == 1

    with pytest.raises(ValueError):
        ArchiveSecurityLimits(max_extracted_bytes=0)
    with pytest.raises(ValueError):
        ArchiveSecurityLimits(max_member_bytes=-1)
    with pytest.raises(ValueError):
        ArchiveSecurityLimits(max_members=0)
    with pytest.raises(ValueError):
        ArchiveSecurityLimits(max_compression_ratio=0.0)
    with pytest.raises(ValueError):
        ArchiveSecurityLimits(max_nesting_depth=-1)


# ---------------------------------------------------------------------------
# 2. PDF extraction, fallbacks, bounding, and PolicySanitizer redaction
# ---------------------------------------------------------------------------


def test_pdf_extraction_multipage_and_policy_redaction(tmp_path: Path) -> None:
    pdf_path = tmp_path / "incident_report.pdf"
    pdf_path.write_bytes(
        _build_pdf_bytes(
            [
                f"Page 1 Summary\nOwner: {SYNTH_EMAIL}\nGateway IP: {SYNTH_INTERNAL_IP}",
                f"Page 2 Appendix\nLeaked token: {SYNTH_GH_TOKEN}",
            ]
        )
    )

    docs, skipped = extract_rich_document(pdf_path, max_file_bytes=5 * 1024 * 1024)
    assert skipped == []
    assert len(docs) == 1
    doc = docs[0]
    assert doc.relative_path == "incident_report.pdf"
    assert doc.encoding == "pdf"
    assert "--- [Page 1] ---" in doc.text
    assert "--- [Page 2] ---" in doc.text
    assert SYNTH_EMAIL in doc.text
    assert SYNTH_INTERNAL_IP in doc.text
    assert SYNTH_GH_TOKEN in doc.text

    sanitizer = PolicySanitizer(PolicyConfig())
    res = sanitizer.sanitize(doc.text, source=doc.relative_path)
    assert res.decision is Decision.ALLOW_WITH_TRANSFORM
    assert SYNTH_GH_TOKEN not in res.sanitized_text
    assert SYNTH_EMAIL not in res.sanitized_text
    assert SYNTH_INTERNAL_IP not in res.sanitized_text
    assert "--- [Page 1] ---" in res.sanitized_text


def test_pdf_fitz_fallback_and_unavailable_skip(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    pdf_path = tmp_path / "contract.pdf"
    pdf_path.write_bytes(
        _build_pdf_bytes([f"Confidential contact {SYNTH_EMAIL}", f"Token {SYNTH_GH_TOKEN}"])
    )

    # 1. pypdf unavailable -> seamless fallback to fitz (PyMuPDF) when installed.
    if importlib.util.find_spec("fitz") is not None:
        _block_imports(monkeypatch, {"pypdf"})
        docs, skipped = extract_rich_document(pdf_path, max_file_bytes=5 * 1024 * 1024)
        assert skipped == []
        assert len(docs) == 1
        assert "--- [Page 1] ---" in docs[0].text
        assert "--- [Page 2] ---" in docs[0].text
        assert SYNTH_EMAIL in docs[0].text
        assert SYNTH_GH_TOKEN in docs[0].text

    # 2. Both pypdf and fitz unavailable -> graceful extractor_unavailable skip.
    _block_imports(monkeypatch, {"pypdf", "fitz"})
    docs2, skipped2 = extract_rich_document(pdf_path, max_file_bytes=5 * 1024 * 1024)
    assert docs2 == []
    assert len(skipped2) == 1
    assert skipped2[0].reason == "extractor_unavailable"


def test_pdf_bounding_and_corrupt_handling(tmp_path: Path) -> None:
    pdf_path = tmp_path / "large.pdf"
    pdf_path.write_bytes(_build_pdf_bytes(["A" * 400, "B" * 400, "C" * 400]))

    limits = ArchiveSecurityLimits(max_extracted_bytes=120)
    docs, skipped = extract_rich_document(pdf_path, max_file_bytes=5 * 1024 * 1024, limits=limits)
    assert skipped == []
    assert len(docs) == 1
    assert docs[0].byte_size <= 120
    assert "--- [Page 1] ---" in docs[0].text

    corrupt = tmp_path / "broken.pdf"
    corrupt.write_bytes(b"not-a-pdf-payload")
    c_docs, c_skipped = extract_rich_document(corrupt, max_file_bytes=5 * 1024 * 1024)
    assert c_docs == []
    assert c_skipped[0].reason == "corrupt_document"


# ---------------------------------------------------------------------------
# 3. DOCX extraction (paragraphs, tables, headers) & OOXML bomb protection
# ---------------------------------------------------------------------------


def test_docx_extraction_paragraphs_tables_headers_and_redaction(tmp_path: Path) -> None:
    docx_path = tmp_path / "vendor_nda.docx"
    docx_path.write_bytes(
        _build_docx_bytes(
            header_text=f"Legal Header: {SYNTH_EMAIL}",
            paragraphs=[
                "Master Services Agreement - Confidential",
                f"Service API Key: {SYNTH_GH_TOKEN}",
            ],
            table_rows=[
                ["Engineer", "Email", "Internal Host"],
                ["Bob Smith", SYNTH_EMAIL_2, SYNTH_INTERNAL_IP_2],
            ],
        )
    )

    docs, skipped = extract_rich_document(docx_path, max_file_bytes=5 * 1024 * 1024)
    assert skipped == []
    assert len(docs) == 1
    doc = docs[0]
    assert doc.encoding == "docx"
    assert "Master Services Agreement" in doc.text
    assert SYNTH_GH_TOKEN in doc.text
    assert f"Bob Smith\t{SYNTH_EMAIL_2}\t{SYNTH_INTERNAL_IP_2}" in doc.text
    assert SYNTH_EMAIL in doc.text

    sanitizer = PolicySanitizer(PolicyConfig())
    res = sanitizer.sanitize(doc.text, source=doc.relative_path)
    assert res.decision is Decision.ALLOW_WITH_TRANSFORM
    assert SYNTH_GH_TOKEN not in res.sanitized_text
    assert SYNTH_EMAIL not in res.sanitized_text
    assert SYNTH_EMAIL_2 not in res.sanitized_text
    assert SYNTH_INTERNAL_IP_2 not in res.sanitized_text


def test_docx_corrupt_and_ooxml_bomb_blocked(tmp_path: Path) -> None:
    corrupt = tmp_path / "broken.docx"
    corrupt.write_bytes(b"not a zip file")
    docs, skipped = extract_rich_document(corrupt, max_file_bytes=5 * 1024 * 1024)
    assert docs == []
    assert skipped[0].reason == "corrupt_document"

    # Malicious .docx with >2 MB highly compressible XML inside word/document.xml
    bomb_xml = (
        b'<?xml version="1.0" encoding="UTF-8"?>'
        b'<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
        b"<w:body><w:p><w:r><w:t>" + (b"A" * (2 * 1024 * 1024 + 128 * 1024)) + b"</w:t></w:r></w:p>"
        b"</w:body></w:document>"
    )
    bomb_docx = tmp_path / "bomb.docx"
    bomb_docx.write_bytes(_build_zip_bytes([("word/document.xml", bomb_xml)]))
    assert bomb_docx.stat().st_size < 10_000

    b_docs, b_skipped = extract_rich_document(bomb_docx, max_file_bytes=5 * 1024 * 1024)
    assert b_docs == []
    assert b_skipped[0].reason == "archive_bomb_blocked"


# ---------------------------------------------------------------------------
# 4. XLSX extraction (openpyxl + stdlib fallback) & OOXML bomb protection
# ---------------------------------------------------------------------------


def test_xlsx_extraction_openpyxl_and_stdlib_fallback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    xlsx_path = tmp_path / "incident_ledger.xlsx"
    xlsx_path.write_bytes(
        _build_xlsx_bytes(
            {
                "Customers": [
                    ["Name", "Email", "Host"],
                    ["Alice Chen", SYNTH_EMAIL, SYNTH_INTERNAL_IP],
                    [None, None, None],
                    ["Bob Smith", SYNTH_EMAIL_2, SYNTH_INTERNAL_IP_2],
                ],
                "Secrets": [
                    ["Service", "Credential"],
                    ["github-ci", SYNTH_GH_TOKEN],
                ],
            }
        )
    )

    # 1. Primary openpyxl path
    docs, skipped = extract_rich_document(xlsx_path, max_file_bytes=5 * 1024 * 1024)
    assert skipped == []
    assert len(docs) == 1
    doc = docs[0]
    assert doc.encoding == "xlsx"
    assert "--- [Sheet: Customers] ---" in doc.text
    assert "--- [Sheet: Secrets] ---" in doc.text
    assert f"Alice Chen\t{SYNTH_EMAIL}\t{SYNTH_INTERNAL_IP}" in doc.text
    assert f"github-ci\t{SYNTH_GH_TOKEN}" in doc.text

    sanitizer = PolicySanitizer(PolicyConfig())
    res = sanitizer.sanitize(doc.text, source=doc.relative_path)
    assert res.decision is Decision.ALLOW_WITH_TRANSFORM
    assert SYNTH_GH_TOKEN not in res.sanitized_text
    assert SYNTH_EMAIL not in res.sanitized_text
    assert SYNTH_INTERNAL_IP not in res.sanitized_text

    # 2. Stdlib zipfile+XML fallback when openpyxl is unavailable
    _block_imports(monkeypatch, {"openpyxl"})
    fb_docs, fb_skipped = extract_rich_document(xlsx_path, max_file_bytes=5 * 1024 * 1024)
    assert fb_skipped == []
    assert len(fb_docs) == 1
    assert fb_docs[0].encoding == "xlsx"
    assert "--- [Sheet: Customers] ---" in fb_docs[0].text
    assert "--- [Sheet: Secrets] ---" in fb_docs[0].text
    assert f"Alice Chen\t{SYNTH_EMAIL}\t{SYNTH_INTERNAL_IP}" in fb_docs[0].text
    assert f"github-ci\t{SYNTH_GH_TOKEN}" in fb_docs[0].text


def test_xlsx_ooxml_bomb_blocked(tmp_path: Path) -> None:
    bomb_sheet = (
        b'<?xml version="1.0" encoding="UTF-8"?>'
        b'<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
        b"<sheetData><row r=\"1\"><c r=\"A1\" t=\"inlineStr\"><is><t>"
        + (b"0" * (2 * 1024 * 1024 + 128 * 1024))
        + b"</t></is></c></row></sheetData></worksheet>"
    )
    bomb_xlsx = tmp_path / "bomb.xlsx"
    bomb_xlsx.write_bytes(_build_zip_bytes([("xl/worksheets/sheet1.xml", bomb_sheet)]))
    assert bomb_xlsx.stat().st_size < 10_000

    docs, skipped = extract_rich_document(bomb_xlsx, max_file_bytes=5 * 1024 * 1024)
    assert docs == []
    assert skipped[0].reason == "archive_bomb_blocked"


# ---------------------------------------------------------------------------
# 5. Single-file .gz extraction (.log.gz, .json.gz, GB18030)
# ---------------------------------------------------------------------------


def test_gzip_single_file_logs_and_redaction(tmp_path: Path) -> None:
    log_gz = tmp_path / "production.log.gz"
    raw_log = (
        f"2026-12-06 10:00:00 ERROR auth failed for {SYNTH_EMAIL} "
        f"on {SYNTH_INTERNAL_IP} token={SYNTH_GH_TOKEN}\n"
    )
    log_gz.write_bytes(gzip.compress(raw_log.encode("utf-8")))

    docs, skipped = extract_archive(log_gz, "logs/production.log.gz", max_file_bytes=5 * 1024 * 1024)
    assert skipped == []
    assert len(docs) == 1
    assert docs[0].relative_path == "logs/production.log.gz"
    assert docs[0].encoding == "gzip:utf-8"
    assert SYNTH_GH_TOKEN in docs[0].text

    sanitizer = PolicySanitizer(PolicyConfig())
    res = sanitizer.sanitize(docs[0].text, source=docs[0].relative_path)
    assert SYNTH_GH_TOKEN not in res.sanitized_text
    assert SYNTH_EMAIL not in res.sanitized_text
    assert SYNTH_INTERNAL_IP not in res.sanitized_text

    # GB18030 gzipped log
    gb_gz = tmp_path / "cn_service.log.gz"
    gb_gz.write_bytes(gzip.compress("2026-12-06 ERROR 数据库连接异常\n".encode("gb18030")))
    gb_docs, gb_skipped = extract_archive(gb_gz, "cn_service.log.gz", max_file_bytes=5 * 1024 * 1024)
    assert gb_skipped == []
    assert gb_docs[0].encoding == "gzip:gb18030"
    assert "数据库连接异常" in gb_docs[0].text

    # Corrupt .gz and binary .gz
    corrupt_gz = tmp_path / "corrupt.log.gz"
    corrupt_gz.write_bytes(b"\x1f\x8b\x08corrupted_stream")
    c_docs, c_skipped = extract_archive(corrupt_gz, "corrupt.log.gz", max_file_bytes=1024 * 1024)
    assert c_docs == []
    assert c_skipped[0].reason == "corrupt_archive"

    bin_gz = tmp_path / "img.bin.gz"
    bin_gz.write_bytes(gzip.compress(b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x01"))
    b_docs, b_skipped = extract_archive(bin_gz, "img.bin.gz", max_file_bytes=1024 * 1024)
    assert b_docs == []
    assert b_skipped[0].reason == "binary_file"


# ---------------------------------------------------------------------------
# 6. Multi-member archives (.zip, .tar, .tar.gz, .tgz) & nesting depth
# ---------------------------------------------------------------------------


def test_zip_tar_targz_tgz_nested_rich_docs_and_redaction(tmp_path: Path) -> None:
    nested_pdf = _build_pdf_bytes([f"Nested PDF Secret: {SYNTH_GH_TOKEN}"])
    nested_docx = _build_docx_bytes(
        paragraphs=[f"Nested DOCX Contact: {SYNTH_EMAIL}"],
        table_rows=[["Host", SYNTH_INTERNAL_IP]],
    )
    nested_xlsx = _build_xlsx_bytes({"Audit": [["Token", SYNTH_GH_TOKEN_2]]})

    members = [
        ("./logs/payment.log", f"ERROR payment timeout user={SYNTH_EMAIL_2}\n".encode("utf-8")),
        ("reports/report.pdf", nested_pdf),
        ("reports/memo.docx", nested_docx),
        ("sheets/audit.xlsx", nested_xlsx),
        ("media/logo.png", b"\x89PNG\r\n\x1a\nfake"),
    ]

    zip_path = tmp_path / "bundle.zip"
    zip_path.write_bytes(_build_zip_bytes(members))

    targz_path = tmp_path / "bundle.tar.gz"
    targz_path.write_bytes(_build_tar_bytes(members, gzipped=True))

    tgz_path = tmp_path / "bundle.tgz"
    tgz_path.write_bytes(_build_tar_bytes(members, gzipped=True))

    tar_path = tmp_path / "bundle.tar"
    tar_path.write_bytes(_build_tar_bytes(members, gzipped=False))

    sanitizer = PolicySanitizer(PolicyConfig())
    for archive_path in (zip_path, targz_path, tgz_path, tar_path):
        docs, skipped = extract_archive(
            archive_path, archive_path.name, max_file_bytes=10 * 1024 * 1024
        )
        by_path = {d.relative_path: d for d in docs}
        skip_map = {s.relative_path: s.reason for s in skipped}

        prefix = archive_path.name
        assert f"{prefix}::logs/payment.log" in by_path
        assert f"{prefix}::reports/report.pdf" in by_path
        assert f"{prefix}::reports/memo.docx" in by_path
        assert f"{prefix}::sheets/audit.xlsx" in by_path
        assert skip_map[f"{prefix}::media/logo.png"] == "unsupported_extension"

        assert by_path[f"{prefix}::reports/report.pdf"].encoding == "pdf"
        assert by_path[f"{prefix}::reports/memo.docx"].encoding == "docx"
        assert by_path[f"{prefix}::sheets/audit.xlsx"].encoding == "xlsx"

        combined = "\n".join(d.text for d in docs)
        res = sanitizer.sanitize(combined, source=prefix)
        assert SYNTH_GH_TOKEN not in res.sanitized_text
        assert SYNTH_GH_TOKEN_2 not in res.sanitized_text
        assert SYNTH_EMAIL not in res.sanitized_text
        assert SYNTH_EMAIL_2 not in res.sanitized_text
        assert SYNTH_INTERNAL_IP not in res.sanitized_text


def test_archive_nesting_depth_blocks_recursive_zip_in_zip(tmp_path: Path) -> None:
    level2_zip = _build_zip_bytes([("level2.log", b"DEEP_SECRET=1\n")])
    mid_zip = _build_zip_bytes(
        [
            ("mid.log", b"MID_OK=1\n"),
            ("level2.zip", level2_zip),
        ]
    )
    outer_zip = tmp_path / "outer.zip"
    outer_zip.write_bytes(_build_zip_bytes([("mid.zip", mid_zip)]))

    # Default max_nesting_depth=1 extracts mid.zip::mid.log, blocks level2.zip (depth 2).
    docs, skipped = extract_archive(outer_zip, "outer.zip", max_file_bytes=5 * 1024 * 1024)
    loaded = {d.relative_path for d in docs}
    skip_map = {s.relative_path: s.reason for s in skipped}
    assert "outer.zip::mid.zip::mid.log" in loaded
    assert skip_map["outer.zip::mid.zip::level2.zip"] == "archive_max_depth_exceeded"
    assert not any("level2.log" in p for p in loaded)

    # max_nesting_depth=0 blocks even depth-1 nested archives.
    docs0, skipped0 = extract_archive(
        outer_zip,
        "outer.zip",
        max_file_bytes=5 * 1024 * 1024,
        limits=ArchiveSecurityLimits(max_nesting_depth=0),
    )
    assert docs0 == []
    assert skipped0[0].reason == "archive_max_depth_exceeded"


def test_corrupt_zip_and_targz_handled_gracefully(tmp_path: Path) -> None:
    bad_zip = tmp_path / "corrupt.zip"
    bad_zip.write_bytes(b"PK\x03\x04dummy")

    z_docs, z_skipped = extract_archive(bad_zip, "corrupt.zip", max_file_bytes=1024 * 1024)
    assert z_docs == []
    assert z_skipped[0].reason == "corrupt_archive"

    # Via ingest_workspace default (include_rich_formats=True) -> corrupt_archive
    rep = ingest_workspace(bad_zip)
    assert len(rep.documents) == 0
    assert rep.skipped[0].reason == "corrupt_archive"

    # Via ingest_workspace(include_rich_formats=False) -> unsupported_extension
    rep_off = ingest_workspace(bad_zip, include_rich_formats=False)
    assert len(rep_off.documents) == 0
    assert rep_off.skipped[0].reason == "unsupported_extension"

    bad_tgz = tmp_path / "corrupt.tar.gz"
    bad_tgz.write_bytes(b"\x1f\x8b\x08badtar")
    t_docs, t_skipped = extract_archive(bad_tgz, "corrupt.tar.gz", max_file_bytes=1024 * 1024)
    assert t_docs == []
    assert t_skipped[0].reason == "corrupt_archive"


# ---------------------------------------------------------------------------
# 7. Anti-Zip-Bomb Security Tests (>2 MB all-zero -> tiny ~3 KB archive)
# ---------------------------------------------------------------------------


def test_anti_zip_bomb_blocks_zip_gz_and_targz(tmp_path: Path) -> None:
    payload = b"\x00" * (2 * 1024 * 1024 + 256 * 1024)  # 2.25 MB all-zero

    # 1. .zip bomb (>500:1 ratio)
    bomb_zip = tmp_path / "bomb.zip"
    bomb_zip.write_bytes(_build_zip_bytes([("zeros.log", payload)]))
    assert bomb_zip.stat().st_size < 6_000
    assert len(payload) / bomb_zip.stat().st_size > 400

    z_docs, z_skipped = extract_archive(bomb_zip, "bomb.zip", max_file_bytes=10 * 1024 * 1024)
    assert z_docs == []
    assert any(s.reason == "archive_bomb_blocked" for s in z_skipped)

    # 2. .gz bomb (>500:1 ratio)
    bomb_gz = tmp_path / "bomb.log.gz"
    bomb_gz.write_bytes(gzip.compress(payload))
    assert bomb_gz.stat().st_size < 6_000
    assert len(payload) / bomb_gz.stat().st_size > 400

    g_docs, g_skipped = extract_archive(bomb_gz, "bomb.log.gz", max_file_bytes=10 * 1024 * 1024)
    assert g_docs == []
    assert any(s.reason == "archive_bomb_blocked" for s in g_skipped)

    # 3. .tar.gz bomb (>500:1 ratio)
    bomb_tgz = tmp_path / "bomb.tar.gz"
    bomb_tgz.write_bytes(_build_tar_bytes([("zeros.log", payload)], gzipped=True))
    assert bomb_tgz.stat().st_size < 6_000
    assert len(payload) / bomb_tgz.stat().st_size > 400

    t_docs, t_skipped = extract_archive(bomb_tgz, "bomb.tar.gz", max_file_bytes=10 * 1024 * 1024)
    assert t_docs == []
    assert any(s.reason == "archive_bomb_blocked" for s in t_skipped)


def test_anti_zip_bomb_flat_multi_member_and_small_benign_allowed(tmp_path: Path) -> None:
    # 32 members x 64 KB of 'A' = 2 MB total decompressed inside a tiny ~5 KB zip.
    chunk = b"A" * (64 * 1024)
    flat_bomb = tmp_path / "flat_bomb.zip"
    flat_bomb.write_bytes(_build_zip_bytes([(f"part_{i:02d}.txt", chunk) for i in range(32)]))
    assert flat_bomb.stat().st_size < 10_000

    docs, skipped = extract_archive(flat_bomb, "flat_bomb.zip", max_file_bytes=10 * 1024 * 1024)
    assert docs == []
    assert any(s.reason == "archive_bomb_blocked" for s in skipped)

    # Benign small highly compressible text file (< 1 MB) MUST NOT falsely trigger bomb guard.
    benign_text = ("INFO heartbeat status=200 ok\n" * 4000).encode("utf-8")  # ~112 KB
    assert len(benign_text) < 1024 * 1024
    benign_gz = tmp_path / "benign.log.gz"
    benign_gz.write_bytes(gzip.compress(benign_text))
    b_docs, b_skipped = extract_archive(benign_gz, "benign.log.gz", max_file_bytes=10 * 1024 * 1024)
    assert b_skipped == []
    assert len(b_docs) == 1
    assert "heartbeat status=200" in b_docs[0].text


# ---------------------------------------------------------------------------
# 8. Anti-Zip-Slip & Anti-Tar-Slip Security Tests
# ---------------------------------------------------------------------------


def test_anti_zip_slip_rejects_traversal_and_symlinks_keeps_safe_siblings(tmp_path: Path) -> None:
    zip_path = tmp_path / "zipslip.zip"
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("../../evil.txt", b"EVIL_ESCAPE=1\n")
        zf.writestr("/etc/passwd", b"root:x:0:0:root:/root:/bin/bash\n")
        zf.writestr("C:/Windows/win.ini", b"[extensions]\n")
        zf.writestr("../win_escape.txt", b"WIN_ESCAPE=1\n")

        # POSIX symlink stored in ZIP external_attr
        sym_info = zipfile.ZipInfo("logs/evil_symlink.log")
        sym_info.external_attr = (stat.S_IFLNK | 0o777) << 16
        zf.writestr(sym_info, b"/etc/shadow")

        # Safe sibling
        zf.writestr("logs/safe.log", f"INFO safe sibling user={SYNTH_EMAIL}\n".encode("utf-8"))
    # Patch ZIP headers in-place (same byte length) to inject raw Windows backslash paths.
    raw_zip = (
        buf.getvalue()
        .replace(b"C:/Windows/win.ini", b"C:\\Windows\\win.ini")
        .replace(b"../win_escape.txt", b"..\\win_escape.txt")
    )
    zip_path.write_bytes(raw_zip)

    docs, skipped = extract_archive(zip_path, "zipslip.zip", max_file_bytes=5 * 1024 * 1024)
    assert len(docs) == 1
    assert docs[0].relative_path == "zipslip.zip::logs/safe.log"
    assert SYNTH_EMAIL in docs[0].text

    skip_map = {s.relative_path: s.reason for s in skipped}
    assert skip_map["zipslip.zip::../../evil.txt"] == "archive_path_traversal"
    assert skip_map["zipslip.zip::/etc/passwd"] == "archive_path_traversal"
    win_abs_reason = skip_map.get("zipslip.zip::C:\\Windows\\win.ini") or skip_map.get(
        "zipslip.zip::C:/Windows/win.ini"
    )
    win_rel_reason = skip_map.get("zipslip.zip::..\\win_escape.txt") or skip_map.get(
        "zipslip.zip::../win_escape.txt"
    )
    assert win_abs_reason == "archive_path_traversal"
    assert win_rel_reason == "archive_path_traversal"
    assert skip_map["zipslip.zip::logs/evil_symlink.log"] == "archive_unsafe_member"

    # Also verify raw backslash / UNC / drive-relative / null-byte paths directly (cross-platform).
    from airlock.v2.compiler.extractors import _validate_archive_member_path

    for malicious in (
        "C:\\Windows\\win.ini",
        "D:drive_rel.txt",
        "..\\..\\evil.txt",
        "\\\\server\\share\\secret.txt",
        "logs/evil\x00.log",
    ):
        norm, reason = _validate_archive_member_path(malicious)
        assert norm is None and reason == "archive_path_traversal"

    # Confirm strictly in-memory extraction: nothing written to tmp_path or parent.
    assert not (tmp_path.parent / "evil.txt").exists()
    assert not (tmp_path / "evil.txt").exists()
    assert not (tmp_path / "logs").exists()


def test_anti_tar_slip_rejects_traversal_symlinks_hardlinks_keeps_safe_siblings(
    tmp_path: Path,
) -> None:
    tgz_path = tmp_path / "tarslip.tar.gz"
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for bad_name, content in (
            ("../../evil.txt", b"EVIL=1\n"),
            ("/etc/passwd", b"root:x:0:0\n"),
            ("C:/Windows/system.ini", b"[386Enh]\n"),
        ):
            info = tarfile.TarInfo(name=bad_name)
            info.size = len(content)
            tf.addfile(info, io.BytesIO(content))

        sym = tarfile.TarInfo(name="logs/sym_escape.log")
        sym.type = tarfile.SYMTYPE
        sym.linkname = "/etc/passwd"
        tf.addfile(sym)

        lnk = tarfile.TarInfo(name="logs/hard_escape.log")
        lnk.type = tarfile.LNKTYPE
        lnk.linkname = "logs/safe.log"
        tf.addfile(lnk)

        safe_bytes = f"ERROR safe tar member token={SYNTH_GH_TOKEN}\n".encode("utf-8")
        safe_info = tarfile.TarInfo(name="logs/safe.log")
        safe_info.size = len(safe_bytes)
        tf.addfile(safe_info, io.BytesIO(safe_bytes))

    tgz_path.write_bytes(buf.getvalue())

    docs, skipped = extract_archive(tgz_path, "tarslip.tar.gz", max_file_bytes=5 * 1024 * 1024)
    assert len(docs) == 1
    assert docs[0].relative_path == "tarslip.tar.gz::logs/safe.log"
    assert SYNTH_GH_TOKEN in docs[0].text

    skip_map = {s.relative_path: s.reason for s in skipped}
    assert skip_map["tarslip.tar.gz::../../evil.txt"] == "archive_path_traversal"
    assert skip_map["tarslip.tar.gz::/etc/passwd"] == "archive_path_traversal"
    assert skip_map["tarslip.tar.gz::C:/Windows/system.ini"] == "archive_path_traversal"
    assert skip_map["tarslip.tar.gz::logs/sym_escape.log"] == "archive_unsafe_member"
    assert skip_map["tarslip.tar.gz::logs/hard_escape.log"] == "archive_unsafe_member"
    assert not (tmp_path / "logs").exists()


# ---------------------------------------------------------------------------
# 9. ArchiveSecurityLimits member count & byte cap tests
# ---------------------------------------------------------------------------


def test_archive_member_count_and_byte_limits(tmp_path: Path) -> None:
    many_zip = tmp_path / "many.zip"
    many_zip.write_bytes(
        _build_zip_bytes([(f"file_{i:02d}.txt", f"line {i}\n".encode("utf-8")) for i in range(10)])
    )
    docs, skipped = extract_archive(
        many_zip,
        "many.zip",
        max_file_bytes=5 * 1024 * 1024,
        limits=ArchiveSecurityLimits(max_members=3),
    )
    assert len(docs) == 3
    assert any(s.reason == "archive_max_members_reached" for s in skipped)

    sized_zip = tmp_path / "sized.zip"
    sized_zip.write_bytes(
        _build_zip_bytes(
            [
                ("part1_ok.txt", b"a" * 600),
                ("part2_too_big_member.txt", b"b" * 1500),
                ("part3_exceeds_total.txt", b"c" * 600),
            ]
        )
    )
    s_docs, s_skipped = extract_archive(
        sized_zip,
        "sized.zip",
        max_file_bytes=5 * 1024 * 1024,
        limits=ArchiveSecurityLimits(max_member_bytes=1024, max_extracted_bytes=1000),
    )
    assert [d.relative_path for d in s_docs] == ["sized.zip::part1_ok.txt"]
    s_map = {s.relative_path: s.reason for s in s_skipped}
    assert s_map["sized.zip::part2_too_big_member.txt"] == "exceeds_max_member_bytes"
    assert s_map["sized.zip::part3_exceeds_total.txt"] == "exceeds_max_extracted_bytes"


# ---------------------------------------------------------------------------
# 10. End-to-End ingest_workspace & AirlockEngine Integration
# ---------------------------------------------------------------------------


def test_ingest_workspace_mixed_rich_directory_and_budgets(tmp_path: Path) -> None:
    (tmp_path / ".gitignore").write_text("ignored_bundle.zip\n", encoding="utf-8")
    (tmp_path / "app.log").write_text(
        f"2026-12-06 ERROR service crash contact={SYNTH_EMAIL}\n", encoding="utf-8"
    )
    (tmp_path / "contract.pdf").write_bytes(
        _build_pdf_bytes([f"Contract token {SYNTH_GH_TOKEN}"])
    )
    (tmp_path / "memo.docx").write_bytes(
        _build_docx_bytes(
            paragraphs=["Postmortem Memo"],
            table_rows=[["Host", SYNTH_INTERNAL_IP]],
        )
    )
    (tmp_path / "ledger.xlsx").write_bytes(
        _build_xlsx_bytes({"Accounts": [["Email", SYNTH_EMAIL_2]]})
    )
    (tmp_path / "production.log.gz").write_bytes(
        gzip.compress(f"2026-12-06 WARN retry on {SYNTH_INTERNAL_IP_2}\n".encode("utf-8"))
    )
    (tmp_path / "incident.tar.gz").write_bytes(
        _build_tar_bytes(
            [
                ("logs/payment.log", f"ERROR key={SYNTH_GH_TOKEN_2}\n".encode("utf-8")),
                ("settings/app.yaml", b"mode: production\n"),
            ],
            gzipped=True,
        )
    )
    # Ignored directory containing a .zip build artifact -> MUST NOT be scanned.
    dist_dir = tmp_path / "dist"
    dist_dir.mkdir()
    (dist_dir / "release.zip").write_bytes(_build_zip_bytes([("secret.txt", b"SHOULD_NOT_LOAD\n")]))

    # Gitignored archive -> MUST NOT be scanned.
    (tmp_path / "ignored_bundle.zip").write_bytes(
        _build_zip_bytes([("secret.txt", b"SHOULD_NOT_LOAD\n")])
    )

    # Unsupported binary archive
    (tmp_path / "legacy.rar").write_bytes(b"Rar!\x1a\x07\x00dummy")

    # 1. Default include_rich_formats=True ingests all text, rich docs, gzip, and archive members.
    report = ingest_workspace(tmp_path)
    docs_by_path = {d.relative_path: d for d in report.documents}
    skipped_by_path = {s.relative_path: s.reason for s in report.skipped}

    assert "app.log" in docs_by_path
    assert "contract.pdf" in docs_by_path
    assert docs_by_path["contract.pdf"].encoding == "pdf"
    assert "memo.docx" in docs_by_path
    assert docs_by_path["memo.docx"].encoding == "docx"
    assert "ledger.xlsx" in docs_by_path
    assert docs_by_path["ledger.xlsx"].encoding == "xlsx"
    assert "production.log.gz" in docs_by_path
    assert docs_by_path["production.log.gz"].encoding == "gzip:utf-8"
    assert "incident.tar.gz::logs/payment.log" in docs_by_path
    assert "incident.tar.gz::settings/app.yaml" in docs_by_path

    assert skipped_by_path["dist"] == "ignored_dir"
    assert not any("release.zip" in p for p in docs_by_path)
    assert skipped_by_path["ignored_bundle.zip"] == "gitignored"
    assert skipped_by_path["legacy.rar"] == "unsupported_extension"
    assert report.total_bytes == sum(d.byte_size for d in report.documents)

    # 2. include_rich_formats=False ingests ONLY plain text files.
    plain_only = ingest_workspace(tmp_path, include_rich_formats=False)
    assert {d.relative_path for d in plain_only.documents} == {"app.log"}
    plain_skips = {s.relative_path: s.reason for s in plain_only.skipped}
    for rich_name in ("contract.pdf", "memo.docx", "ledger.xlsx", "production.log.gz", "incident.tar.gz"):
        assert plain_skips[rich_name] == "unsupported_extension"

    # 3. Single-file ingest_workspace works directly on rich docs and archives.
    pdf_single = ingest_workspace(tmp_path / "contract.pdf")
    assert len(pdf_single.documents) == 1
    assert pdf_single.documents[0].encoding == "pdf"
    assert SYNTH_GH_TOKEN in pdf_single.documents[0].text

    tgz_single = ingest_workspace(tmp_path / "incident.tar.gz")
    assert {d.relative_path for d in tgz_single.documents} == {
        "incident.tar.gz::logs/payment.log",
        "incident.tar.gz::settings/app.yaml",
    }

    pdf_single_off = ingest_workspace(tmp_path / "contract.pdf", include_rich_formats=False)
    assert len(pdf_single_off.documents) == 0
    assert pdf_single_off.skipped[0].reason == "unsupported_extension"

    # 4. max_files and max_total_bytes strictly enforced across archive members.
    tight_files = ingest_workspace(tmp_path, PolicyConfig(max_files=3, strict_complete=False))
    assert len(tight_files.documents) <= 3
    assert any(s.reason == "max_files_reached" for s in tight_files.skipped)

    tight_bytes = ingest_workspace(tmp_path, PolicyConfig(max_total_bytes=80, strict_complete=False))
    assert tight_bytes.total_bytes <= 80
    assert any(s.reason == "exceeds_max_total_bytes" for s in tight_bytes.skipped)

    # 5. strict_complete=True raises IngestionStrictError on bomb archive.
    bomb_dir = tmp_path / "bomb_case"
    bomb_dir.mkdir()
    (bomb_dir / "bomb.gz").write_bytes(gzip.compress(b"\x00" * (2 * 1024 * 1024)))
    with pytest.raises(IngestionStrictError) as exc_info:
        ingest_workspace(bomb_dir, PolicyConfig(strict_complete=True))
    assert exc_info.value.code == "archive_bomb_blocked"


def test_airlock_engine_scan_and_analyze_on_rich_incident_bundle(tmp_path: Path) -> None:
    (tmp_path / "contract.pdf").write_bytes(
        _build_pdf_bytes([f"Production outage report\nAPI key: {SYNTH_GH_TOKEN}"])
    )
    (tmp_path / "runbook.docx").write_bytes(
        _build_docx_bytes(
            paragraphs=[f"Escalation contact: {SYNTH_EMAIL}"],
            table_rows=[["Service", "Host"], ["payments", SYNTH_INTERNAL_IP]],
        )
    )
    (tmp_path / "inventory.xlsx").write_bytes(
        _build_xlsx_bytes({"Nodes": [["Owner", "IP"], [SYNTH_EMAIL_2, SYNTH_INTERNAL_IP_2]]})
    )
    (tmp_path / "bundle.tar.gz").write_bytes(
        _build_tar_bytes(
            [
                (
                    "logs/payment.log",
                    f"2026-12-06 10:00:00 ERROR gateway timeout key={SYNTH_GH_TOKEN_2}\n".encode(
                        "utf-8"
                    ),
                )
            ],
            gzipped=True,
        )
    )

    engine = AirlockEngine()
    scan_report = engine.scan(tmp_path)
    assert scan_report["files"]["inspected"] == 4
    assert scan_report["security"]["total_findings"] >= 6
    assert scan_report["security"]["counts_by_category"].get("secret", 0) >= 2
    assert scan_report["security"]["counts_by_category"].get("pii", 0) >= 2

    capsule = engine.analyze(tmp_path, "Investigate payment gateway timeout and API key exposure")
    assert capsule["status"] == "OK"
    assert capsule["facts"]
    serialized = str(capsule)
    for raw_secret in (
        SYNTH_GH_TOKEN,
        SYNTH_GH_TOKEN_2,
        SYNTH_EMAIL,
        SYNTH_EMAIL_2,
        SYNTH_INTERNAL_IP,
        SYNTH_INTERNAL_IP_2,
    ):
        assert raw_secret not in serialized
