"""Safe, bounded rich document & archive extractors for AI Airlock v2.

Supports enterprise incident bundles, contracts, spreadsheets, and compressed log
archives strictly in-memory with anti-zip-bomb, anti-zip-slip/tar-slip, and
nesting-depth security guards:

- Rich documents: ``.pdf`` (lazy ``pypdf`` with ``fitz`` fallback), ``.docx``
  (stdlib ZIP + XML paragraphs/tables/headers/footers), ``.xlsx`` (lazy
  ``openpyxl`` read-only with stdlib ZIP + XML fallback).
- Single-file compressed logs: ``.gz`` (excluding ``.tar.gz``).
- Multi-member archives: ``.zip``, ``.tar``, ``.tar.gz``, ``.tgz`` yielding
  virtual relative paths such as ``bundle.tar.gz::logs/payment.log``.
"""

from __future__ import annotations

import gzip
import io
import posixpath
import re
import stat
import tarfile
import threading
import xml.etree.ElementTree as ET
import zipfile
import zlib
from dataclasses import dataclass
from pathlib import Path
from typing import Any, BinaryIO, Final

from airlock.v2.contracts import LoadedDocument, SkippedEntry

RICH_DOCUMENT_EXTENSIONS: Final[frozenset[str]] = frozenset({".pdf", ".docx", ".xlsx"})
ARCHIVE_EXTENSIONS: Final[frozenset[str]] = frozenset({".zip", ".tar", ".tgz", ".gz"})

_BOMB_MIN_DECOMPRESSED_BYTES: Final[int] = 1024 * 1024
_STREAM_CHUNK_BYTES: Final[int] = 65536
_WINDOWS_DRIVE_RE: Final[re.Pattern[str]] = re.compile(r"^[A-Za-z]:")
_FITZ_LOCK = threading.Lock()


@dataclass(frozen=True, slots=True)
class ArchiveSecurityLimits:
    """Resource and security bounds enforced across rich documents and archives."""

    max_extracted_bytes: int = 20 * 1024 * 1024
    max_member_bytes: int = 10 * 1024 * 1024
    max_members: int = 500
    max_compression_ratio: float = 100.0
    max_nesting_depth: int = 1

    def __post_init__(self) -> None:
        if self.max_extracted_bytes <= 0:
            raise ValueError("max_extracted_bytes must be positive")
        if self.max_member_bytes <= 0:
            raise ValueError("max_member_bytes must be positive")
        if self.max_members <= 0:
            raise ValueError("max_members must be positive")
        if self.max_compression_ratio <= 0:
            raise ValueError("max_compression_ratio must be positive")
        if self.max_nesting_depth < 0:
            raise ValueError("max_nesting_depth must be non-negative")


class _ArchiveBombError(Exception):
    """Internal signal raised immediately when compression-ratio bomb threshold trips."""


class _MemberLimitError(Exception):
    """Internal signal raised when a single member or archive stream exceeds byte limits."""

    def __init__(self, reason: str) -> None:
        self.reason = reason
        super().__init__(reason)


@dataclass(slots=True)
class _ArchiveBudget:
    """Mutable accounting state shared across one archive (and its nested depth<=1 members)."""

    limits: ArchiveSecurityLimits
    archive_compressed_bytes: int
    extracted_bytes: int = 0
    member_count: int = 0

    def check_bomb(self, decompressed_bytes: int, compressed_bytes: int) -> None:
        if decompressed_bytes <= _BOMB_MIN_DECOMPRESSED_BYTES:
            return
        denom = max(compressed_bytes, 1)
        if (decompressed_bytes / denom) > self.limits.max_compression_ratio:
            raise _ArchiveBombError("archive_bomb_blocked")

    def check_cumulative_bomb(self, pending_bytes: int = 0) -> None:
        self.check_bomb(self.extracted_bytes + pending_bytes, self.archive_compressed_bytes)


class _BombGuardedStream(io.RawIOBase):
    """Bounded read-only wrapper around a compressed stream (e.g., gzip -> tar).

    Enforces compression-ratio bomb protection and total decompressed byte cap on
    every ``read()`` chunk so ``tarfile`` can never expand a gzip bomb in memory.
    """

    def __init__(
        self,
        stream: BinaryIO,
        *,
        compressed_bytes: int,
        max_stream_bytes: int,
        limits: ArchiveSecurityLimits,
    ) -> None:
        self._stream = stream
        self._compressed_bytes = max(compressed_bytes, 1)
        self._max_stream_bytes = max_stream_bytes
        self._limits = limits
        self.total_read = 0

    def readable(self) -> bool:
        return True

    def read(self, size: int = -1) -> bytes:
        chunk_size = _STREAM_CHUNK_BYTES if size is None or size < 0 else min(size, 256 * 1024)
        data = self._stream.read(chunk_size)
        if not data:
            return b""
        self.total_read += len(data)
        if (
            self.total_read > _BOMB_MIN_DECOMPRESSED_BYTES
            and (self.total_read / self._compressed_bytes) > self._limits.max_compression_ratio
        ):
            raise _ArchiveBombError("archive_bomb_blocked")
        if self.total_read > self._max_stream_bytes:
            raise _MemberLimitError("exceeds_max_extracted_bytes")
        return data

    def readinto(self, b: Any) -> int:
        data = self.read(len(b))
        n = len(data)
        b[:n] = data
        return n


# ---------------------------------------------------------------------------
# Fast format classification predicates
# ---------------------------------------------------------------------------


def _basename_lower(path: str | Path) -> str:
    raw = path.name if isinstance(path, Path) else str(path)
    if not isinstance(path, Path):
        slash_idx = max(raw.rfind("/"), raw.rfind("\\"))
        if slash_idx >= 0:
            raw = raw[slash_idx + 1 :]
    return raw.lower()


def _suffix_lower(name_lower: str) -> str:
    dot_idx = name_lower.rfind(".")
    if dot_idx <= 0:
        return ""
    return name_lower[dot_idx:]


def is_rich_document(path: str | Path) -> bool:
    """Return True if *path* has a supported rich document extension (PDF/DOCX/XLSX)."""

    name = _basename_lower(path)
    if not name:
        return False
    return _suffix_lower(name) in RICH_DOCUMENT_EXTENSIONS


def _archive_kind(name_lower: str) -> str | None:
    if not name_lower:
        return None
    if name_lower.endswith(".tar.gz"):
        return "tar.gz" if len(name_lower) > 7 else None
    suffix = _suffix_lower(name_lower)
    if suffix == ".tgz":
        return "tar.gz"
    if suffix == ".tar":
        return "tar"
    if suffix == ".zip":
        return "zip"
    if suffix == ".gz":
        return "gz"
    return None


def is_archive_file(path: str | Path) -> bool:
    """Return True if *path* is a supported archive or gzip-compressed file."""

    return _archive_kind(_basename_lower(path)) is not None


# ---------------------------------------------------------------------------
# Path safety & UTF-8 text bounding helpers
# ---------------------------------------------------------------------------


def _validate_archive_member_path(raw_name: str) -> tuple[str | None, str | None]:
    """Validate an archive member path strictly against zip-slip / tar-slip attacks.

    Returns ``(normalized_posix_path, None)`` for valid file/dir paths (``""`` for
    benign root directory entries like ``"."`` or ``"./"``), or ``(None, reason)``
    when the path is malicious or malformed.
    """

    if not raw_name:
        return None, "archive_path_traversal"
    if "\x00" in raw_name:
        return None, "archive_path_traversal"
    if raw_name.startswith(("/", "\\")):
        return None, "archive_path_traversal"
    if _WINDOWS_DRIVE_RE.match(raw_name):
        return None, "archive_path_traversal"

    normalized_slashes = raw_name.replace("\\", "/")
    raw_parts = normalized_slashes.split("/")
    clean_parts: list[str] = []
    for part in raw_parts:
        if part == "..":
            return None, "archive_path_traversal"
        if part in ("", "."):
            continue
        clean_parts.append(part)

    if not clean_parts:
        # Benign root entry such as "." or "./"
        return "", None

    norm = posixpath.normpath("/".join(clean_parts))
    if norm in (".", "..") or norm.startswith(("/", "../")) or "/../" in norm:
        return None, "archive_path_traversal"
    return norm, None


class _BoundedTextBuilder:
    """Accumulates extracted text chunks while strictly enforcing ``max_extracted_bytes``."""

    __slots__ = ("_max_bytes", "_used_bytes", "_parts", "truncated")

    def __init__(self, max_bytes: int) -> None:
        self._max_bytes = max(0, max_bytes)
        self._used_bytes = 0
        self._parts: list[str] = []
        self.truncated = False

    @property
    def full(self) -> bool:
        return self._used_bytes >= self._max_bytes

    def append(self, text: str) -> bool:
        """Append *text* (truncating cleanly on UTF-8 boundaries if needed).

        Returns False once the byte budget has been exhausted.
        """

        if not text:
            return not self.full
        if self._used_bytes >= self._max_bytes:
            self.truncated = True
            return False

        raw = text.encode("utf-8")
        remaining = self._max_bytes - self._used_bytes
        if len(raw) <= remaining:
            self._parts.append(text)
            self._used_bytes += len(raw)
            return self._used_bytes < self._max_bytes

        prefix = raw[:remaining].decode("utf-8", errors="ignore")
        if prefix:
            self._parts.append(prefix)
            self._used_bytes += len(prefix.encode("utf-8"))
        self.truncated = True
        return False

    def build(self) -> str:
        return "".join(self._parts)


def _local_tag(tag: str) -> str:
    if "}" in tag:
        return tag.rsplit("}", 1)[1]
    return tag


def _read_stream_bounded(
    stream: BinaryIO,
    *,
    member_compressed_bytes: int,
    max_member_bytes: int,
    budget: _ArchiveBudget,
    remaining_archive_bytes: int,
) -> bytes:
    """Read an archive member stream in bounded chunks with immediate bomb protection."""

    chunks: list[bytes] = []
    member_read = 0
    while True:
        block = stream.read(_STREAM_CHUNK_BYTES)
        if not block:
            break
        member_read += len(block)
        # Always check bomb ratio BEFORE byte-cap errors so bombs report archive_bomb_blocked.
        budget.check_bomb(member_read, member_compressed_bytes)
        budget.check_cumulative_bomb(member_read)
        if member_read > max_member_bytes:
            raise _MemberLimitError("exceeds_max_member_bytes")
        if member_read > remaining_archive_bytes:
            raise _MemberLimitError("exceeds_max_extracted_bytes")
        chunks.append(block)
    return chunks[0] if len(chunks) == 1 else b"".join(chunks)


def _count_lines_local(text: str) -> int:
    if not text:
        return 0
    return text.count("\n") + (0 if text.endswith("\n") else 1)


def _make_loaded_document(relative_path: str, text: str, encoding: str) -> LoadedDocument:
    return LoadedDocument(
        relative_path=relative_path,
        text=text,
        byte_size=len(text.encode("utf-8")),
        encoding=encoding,
        line_count=_count_lines_local(text),
    )


# ---------------------------------------------------------------------------
# OOXML ZIP-bomb pre-validation (shared by .docx and .xlsx)
# ---------------------------------------------------------------------------


def _validate_and_read_ooxml_zip(
    raw_bytes: bytes,
    limits: ArchiveSecurityLimits,
    *,
    member_filter: set[str] | None = None,
    read_all_for_validation: bool = False,
) -> tuple[dict[str, bytes] | None, str | None]:
    """Open an OOXML ZIP container safely, guarding against zip bombs and path traversal.

    When *read_all_for_validation* is True, streams every entry through the bomb
    and byte-cap checks (protecting third-party parsers such as ``openpyxl`` from
    forged ZIP headers or XML expansion bombs).
    """

    try:
        zf = zipfile.ZipFile(io.BytesIO(raw_bytes))
    except (zipfile.BadZipFile, OSError, ValueError):
        return None, "corrupt_document"

    budget = _ArchiveBudget(limits=limits, archive_compressed_bytes=max(len(raw_bytes), 1))
    entries: dict[str, bytes] = {}
    max_ooxml_members = max(limits.max_members, 500)

    with zf:
        infos = zf.infolist()
        if len(infos) > max_ooxml_members:
            return None, "archive_max_members_reached"

        for info in infos:
            norm, err = _validate_archive_member_path(info.filename)
            if err is not None:
                return None, err
            if info.is_dir() or not norm:
                continue

            mode = (info.external_attr >> 16) & 0xFFFF
            if stat.S_ISLNK(mode):
                return None, "archive_unsafe_member"

            # Static bomb check on declared header sizes.
            try:
                if info.compress_type != zipfile.ZIP_STORED:
                    budget.check_bomb(info.file_size, max(info.compress_size, 1))
                budget.check_cumulative_bomb(info.file_size)
            except _ArchiveBombError:
                return None, "archive_bomb_blocked"

            need_content = member_filter is None or norm in member_filter
            if not need_content and not read_all_for_validation:
                continue

            remaining = limits.max_extracted_bytes - budget.extracted_bytes
            if remaining <= 0:
                return None, "exceeds_max_extracted_bytes"

            member_comp = (
                max(info.file_size, 1)
                if info.compress_type == zipfile.ZIP_STORED
                else max(info.compress_size, 1)
            )
            try:
                with zf.open(info, "r") as stream:
                    data = _read_stream_bounded(
                        stream,
                        member_compressed_bytes=member_comp,
                        max_member_bytes=limits.max_member_bytes,
                        budget=budget,
                        remaining_archive_bytes=remaining,
                    )
            except _ArchiveBombError:
                return None, "archive_bomb_blocked"
            except _MemberLimitError as exc:
                return None, exc.reason
            except (zipfile.BadZipFile, zlib.error, RuntimeError, OSError, EOFError):
                return None, "corrupt_document"

            budget.extracted_bytes += len(data)
            if need_content:
                entries[norm] = data

    return entries, None


# ---------------------------------------------------------------------------
# PDF extractor (lazy pypdf with PyMuPDF/fitz fallback)
# ---------------------------------------------------------------------------


def _extract_pdf_with_pypdf(
    raw_bytes: bytes,
    max_extracted_bytes: int,
) -> tuple[str | None, str | None]:
    try:
        import pypdf
    except ImportError:
        return None, "importerror"

    try:
        reader = pypdf.PdfReader(io.BytesIO(raw_bytes))
        if reader.is_encrypted:
            try:
                decrypt_ok = reader.decrypt("")
            except Exception:
                decrypt_ok = 0
            if not decrypt_ok:
                return None, "encrypted_document"

        builder = _BoundedTextBuilder(max_extracted_bytes)
        for page_num, page in enumerate(reader.pages, start=1):
            if builder.full:
                break
            page_text = (page.extract_text() or "").replace("\r\n", "\n").replace("\r", "\n")
            page_text = page_text.strip()
            block = f"--- [Page {page_num}] ---\n{page_text}\n" if page_text else (
                f"--- [Page {page_num}] ---\n"
            )
            if page_num > 1:
                block = "\n" + block
            if not builder.append(block):
                break
        return builder.build(), None
    except Exception as exc:
        if "decrypt" in str(exc).lower() or "encrypt" in str(exc).lower():
            return None, "encrypted_document"
        return None, "corrupt_document"


def _extract_pdf_with_fitz(
    raw_bytes: bytes,
    max_extracted_bytes: int,
) -> tuple[str | None, str | None]:
    try:
        import fitz
    except ImportError:
        return None, "importerror"

    with _FITZ_LOCK:
        doc = None
        try:
            doc = fitz.open(stream=raw_bytes, filetype="pdf")
            if getattr(doc, "needs_pass", False):
                if not doc.authenticate(""):
                    return None, "encrypted_document"

            builder = _BoundedTextBuilder(max_extracted_bytes)
            for page_num in range(1, len(doc) + 1):
                if builder.full:
                    break
                page = doc.load_page(page_num - 1)
                page_text = (page.get_text("text") or "").replace("\r\n", "\n").replace("\r", "\n")
                page_text = page_text.strip()
                block = f"--- [Page {page_num}] ---\n{page_text}\n" if page_text else (
                    f"--- [Page {page_num}] ---\n"
                )
                if page_num > 1:
                    block = "\n" + block
                if not builder.append(block):
                    break
            return builder.build(), None
        except Exception:
            return None, "corrupt_document"
        finally:
            if doc is not None:
                try:
                    doc.close()
                except Exception:
                    pass


def _extract_pdf_bytes(
    raw_bytes: bytes,
    relative_path: str,
    limits: ArchiveSecurityLimits,
    *,
    encoding_prefix: str = "",
) -> tuple[list[LoadedDocument], list[SkippedEntry]]:
    text, err = _extract_pdf_with_pypdf(raw_bytes, limits.max_extracted_bytes)
    pypdf_missing = err == "importerror"

    should_try_fitz = pypdf_missing or (
        err == "corrupt_document" and raw_bytes.startswith(b"%PDF-")
    )
    if err is not None and should_try_fitz:
        fitz_text, fitz_err = _extract_pdf_with_fitz(raw_bytes, limits.max_extracted_bytes)
        if fitz_err is None and fitz_text is not None:
            text, err = fitz_text, None
        elif pypdf_missing and fitz_err == "importerror":
            return [], [SkippedEntry(relative_path=relative_path, reason="extractor_unavailable")]
        elif pypdf_missing:
            err = fitz_err

    if err is not None or text is None:
        reason = "extractor_unavailable" if err == "importerror" else (err or "corrupt_document")
        return [], [SkippedEntry(relative_path=relative_path, reason=reason)]

    return [_make_loaded_document(relative_path, text, f"{encoding_prefix}pdf")], []


# ---------------------------------------------------------------------------
# DOCX extractor (zero-dependency stdlib zipfile + ElementTree)
# ---------------------------------------------------------------------------


def _extract_docx_paragraph_text(p_elem: ET.Element) -> str:
    parts: list[str] = []
    for node in p_elem.iter():
        tag = _local_tag(node.tag)
        if tag == "t" and node.text:
            parts.append(node.text)
        elif tag == "tab":
            parts.append("\t")
        elif tag in ("br", "cr"):
            parts.append("\n")
    return "".join(parts).replace("\r\n", "\n").replace("\r", "\n").strip()


def _extract_docx_cell_text(tc_elem: ET.Element) -> tuple[str, list[ET.Element]]:
    para_texts: list[str] = []
    nested_tables: list[ET.Element] = []
    for child in tc_elem:
        tag = _local_tag(child.tag)
        if tag == "p":
            txt = _extract_docx_paragraph_text(child)
            if txt:
                para_texts.append(txt.replace("\n", " "))
        elif tag == "tbl":
            nested_tables.append(child)
        elif tag in ("sdt", "sdtContent"):
            for sub in child.iter():
                sub_tag = _local_tag(sub.tag)
                if sub_tag == "p":
                    txt = _extract_docx_paragraph_text(sub)
                    if txt:
                        para_texts.append(txt.replace("\n", " "))
    return " ".join(para_texts).strip(), nested_tables


def _collect_docx_container(container: ET.Element, builder: _BoundedTextBuilder) -> None:
    for child in container:
        if builder.full:
            return
        tag = _local_tag(child.tag)
        if tag == "p":
            txt = _extract_docx_paragraph_text(child)
            if txt and not builder.append(txt + "\n"):
                return
        elif tag == "tbl":
            _collect_docx_table(child, builder)
        elif tag in ("body", "sdt", "sdtContent", "hdr", "ftr"):
            _collect_docx_container(child, builder)


def _collect_docx_table(tbl_elem: ET.Element, builder: _BoundedTextBuilder) -> None:
    for row in tbl_elem:
        if builder.full:
            return
        if _local_tag(row.tag) != "tr":
            continue
        cells: list[str] = []
        nested_tables: list[ET.Element] = []
        for cell in row:
            if _local_tag(cell.tag) != "tc":
                continue
            cell_text, sub_tbls = _extract_docx_cell_text(cell)
            cells.append(cell_text)
            nested_tables.extend(sub_tbls)
        while cells and not cells[-1]:
            cells.pop()
        if any(cells):
            if not builder.append("\t".join(cells) + "\n"):
                return
        for nested in nested_tables:
            _collect_docx_table(nested, builder)
            if builder.full:
                return


def _extract_docx_bytes(
    raw_bytes: bytes,
    relative_path: str,
    limits: ArchiveSecurityLimits,
    *,
    encoding_prefix: str = "",
) -> tuple[list[LoadedDocument], list[SkippedEntry]]:
    # Inspect ZIP structure first to discover document/header/footer XML paths safely.
    try:
        with zipfile.ZipFile(io.BytesIO(raw_bytes)) as zf:
            names = zf.namelist()
    except (zipfile.BadZipFile, OSError, ValueError):
        return [], [SkippedEntry(relative_path=relative_path, reason="corrupt_document")]

    xml_targets: set[str] = set()
    header_parts: list[str] = []
    footer_parts: list[str] = []
    has_document_xml = False

    for raw_name in names:
        norm, err = _validate_archive_member_path(raw_name)
        if err is not None or not norm:
            continue
        if norm == "word/document.xml":
            has_document_xml = True
            xml_targets.add(norm)
        elif norm.startswith("word/header") and norm.endswith(".xml"):
            header_parts.append(norm)
            xml_targets.add(norm)
        elif norm.startswith("word/footer") and norm.endswith(".xml"):
            footer_parts.append(norm)
            xml_targets.add(norm)

    if not has_document_xml:
        return [], [SkippedEntry(relative_path=relative_path, reason="corrupt_document")]

    entries, err = _validate_and_read_ooxml_zip(
        raw_bytes,
        limits,
        member_filter=xml_targets,
        read_all_for_validation=False,
    )
    if err is not None or entries is None or "word/document.xml" not in entries:
        return [], [SkippedEntry(relative_path=relative_path, reason=err or "corrupt_document")]

    builder = _BoundedTextBuilder(limits.max_extracted_bytes)
    ordered_parts = ["word/document.xml", *sorted(header_parts), *sorted(footer_parts)]
    for part_name in ordered_parts:
        if builder.full:
            break
        xml_bytes = entries.get(part_name)
        if not xml_bytes:
            continue
        try:
            root = ET.fromstring(xml_bytes)
        except ET.ParseError:
            if part_name == "word/document.xml":
                return [], [SkippedEntry(relative_path=relative_path, reason="corrupt_document")]
            continue
        _collect_docx_container(root, builder)

    return [_make_loaded_document(relative_path, builder.build(), f"{encoding_prefix}docx")], []


# ---------------------------------------------------------------------------
# XLSX extractor (lazy openpyxl read_only=True with stdlib zipfile+XML fallback)
# ---------------------------------------------------------------------------


def _clean_cell_str(value: Any) -> str:
    if value is None:
        return ""
    return str(value).replace("\r\n", " ").replace("\n", " ").replace("\t", " ")


def _extract_xlsx_with_openpyxl(
    raw_bytes: bytes,
    max_extracted_bytes: int,
) -> tuple[str | None, str | None]:
    try:
        import openpyxl
    except ImportError:
        return None, "importerror"

    wb = None
    try:
        wb = openpyxl.load_workbook(
            io.BytesIO(raw_bytes),
            read_only=True,
            data_only=True,
        )
        builder = _BoundedTextBuilder(max_extracted_bytes)
        for idx, sheet_name in enumerate(wb.sheetnames):
            if builder.full:
                break
            header = f"--- [Sheet: {sheet_name}] ---\n"
            if idx > 0:
                header = "\n" + header
            if not builder.append(header):
                break
            ws = wb[sheet_name]
            for row in ws.iter_rows(values_only=True):
                if builder.full:
                    break
                cells = [_clean_cell_str(val) for val in row]
                while cells and not cells[-1]:
                    cells.pop()
                if not any(cells):
                    continue
                if not builder.append("\t".join(cells) + "\n"):
                    break
        return builder.build(), None
    except Exception:
        return None, "corrupt_document"
    finally:
        if wb is not None:
            try:
                wb.close()
            except Exception:
                pass


def _col_ref_to_index(cell_ref: str) -> int | None:
    idx = 0
    has_letter = False
    for ch in cell_ref:
        if "A" <= ch <= "Z":
            has_letter = True
            idx = idx * 26 + (ord(ch) - ord("A") + 1)
        elif "a" <= ch <= "z":
            has_letter = True
            idx = idx * 26 + (ord(ch) - ord("a") + 1)
        else:
            break
    return (idx - 1) if has_letter else None


def _resolve_xlsx_rel_target(target: str) -> str:
    cleaned = target.replace("\\", "/")
    if cleaned.startswith("/"):
        return posixpath.normpath(cleaned.lstrip("/"))
    if cleaned.startswith("xl/"):
        return posixpath.normpath(cleaned)
    return posixpath.normpath(f"xl/{cleaned}")


def _extract_xlsx_stdlib(
    entries: dict[str, bytes],
    max_extracted_bytes: int,
) -> tuple[str | None, str | None]:
    # 1. Shared strings table (optional in minimal workbooks).
    shared_strings: list[str] = []
    ss_bytes = entries.get("xl/sharedStrings.xml")
    if ss_bytes:
        try:
            ss_root = ET.fromstring(ss_bytes)
            for si in ss_root:
                if _local_tag(si.tag) != "si":
                    continue
                t_parts = [
                    node.text
                    for node in si.iter()
                    if _local_tag(node.tag) == "t" and node.text is not None
                ]
                shared_strings.append("".join(t_parts))
        except ET.ParseError:
            return None, "corrupt_document"

    # 2. Resolve sheet names -> worksheet XML paths via workbook.xml + workbook.xml.rels.
    rels_map: dict[str, str] = {}
    rels_bytes = entries.get("xl/_rels/workbook.xml.rels")
    if rels_bytes:
        try:
            rels_root = ET.fromstring(rels_bytes)
            for rel in rels_root:
                if _local_tag(rel.tag) != "Relationship":
                    continue
                rid = rel.attrib.get("Id")
                target = rel.attrib.get("Target")
                if rid and target:
                    rels_map[rid] = _resolve_xlsx_rel_target(target)
        except ET.ParseError:
            pass

    ordered_sheets: list[tuple[str, str]] = []
    wb_bytes = entries.get("xl/workbook.xml")
    if wb_bytes:
        try:
            wb_root = ET.fromstring(wb_bytes)
            for node in wb_root.iter():
                if _local_tag(node.tag) != "sheet":
                    continue
                sheet_name = node.attrib.get("name") or f"Sheet{len(ordered_sheets) + 1}"
                rel_id = None
                for attr_k, attr_v in node.attrib.items():
                    if attr_k.rsplit("}", 1)[-1] == "id":
                        rel_id = attr_v
                        break
                target_path = rels_map.get(rel_id or "")
                if target_path and target_path in entries:
                    ordered_sheets.append((sheet_name, target_path))
        except ET.ParseError:
            return None, "corrupt_document"

    if not ordered_sheets:
        sheet_paths = sorted(
            p for p in entries if p.startswith("xl/worksheets/sheet") and p.endswith(".xml")
        )
        for idx, spath in enumerate(sheet_paths, start=1):
            ordered_sheets.append((f"Sheet{idx}", spath))

    if not ordered_sheets:
        return None, "corrupt_document"

    builder = _BoundedTextBuilder(max_extracted_bytes)
    for sheet_idx, (sheet_name, sheet_path) in enumerate(ordered_sheets):
        if builder.full:
            break
        header = f"--- [Sheet: {sheet_name}] ---\n"
        if sheet_idx > 0:
            header = "\n" + header
        if not builder.append(header):
            break

        sheet_bytes = entries.get(sheet_path)
        if not sheet_bytes:
            continue
        try:
            sheet_root = ET.fromstring(sheet_bytes)
        except ET.ParseError:
            return None, "corrupt_document"

        for row_el in sheet_root.iter():
            if builder.full:
                break
            if _local_tag(row_el.tag) != "row":
                continue
            row_cells: list[str] = []
            for cell_el in row_el:
                if _local_tag(cell_el.tag) != "c":
                    continue
                col_idx = _col_ref_to_index(cell_el.attrib.get("r", ""))
                if col_idx is not None and col_idx > len(row_cells):
                    gap = col_idx - len(row_cells)
                    if gap <= 64:
                        row_cells.extend([""] * gap)

                cell_type = cell_el.attrib.get("t", "")
                val_text = ""
                if cell_type == "inlineStr":
                    val_text = "".join(
                        n.text
                        for n in cell_el.iter()
                        if _local_tag(n.tag) == "t" and n.text is not None
                    )
                else:
                    v_el = next((c for c in cell_el if _local_tag(c.tag) == "v"), None)
                    raw_val = v_el.text if (v_el is not None and v_el.text is not None) else ""
                    if cell_type == "s":
                        try:
                            s_idx = int(raw_val)
                            val_text = (
                                shared_strings[s_idx]
                                if 0 <= s_idx < len(shared_strings)
                                else raw_val
                            )
                        except ValueError:
                            val_text = raw_val
                    elif cell_type == "b":
                        val_text = "TRUE" if raw_val == "1" else "FALSE"
                    else:
                        val_text = raw_val
                row_cells.append(_clean_cell_str(val_text))

            while row_cells and not row_cells[-1]:
                row_cells.pop()
            if any(row_cells):
                if not builder.append("\t".join(row_cells) + "\n"):
                    break

    return builder.build(), None


def _extract_xlsx_bytes(
    raw_bytes: bytes,
    relative_path: str,
    limits: ArchiveSecurityLimits,
    *,
    encoding_prefix: str = "",
) -> tuple[list[LoadedDocument], list[SkippedEntry]]:
    # Always pre-validate the OOXML ZIP container against zip bombs and path traversal
    # BEFORE passing raw bytes to openpyxl or XML parsing.
    entries, err = _validate_and_read_ooxml_zip(
        raw_bytes,
        limits,
        member_filter=None,
        read_all_for_validation=True,
    )
    if err is not None or entries is None:
        return [], [SkippedEntry(relative_path=relative_path, reason=err or "corrupt_document")]

    text, ox_err = _extract_xlsx_with_openpyxl(raw_bytes, limits.max_extracted_bytes)
    if ox_err is None and text is not None:
        return [_make_loaded_document(relative_path, text, f"{encoding_prefix}xlsx")], []

    if ox_err == "importerror":
        fb_text, fb_err = _extract_xlsx_stdlib(entries, limits.max_extracted_bytes)
        if fb_err is None and fb_text is not None:
            return [_make_loaded_document(relative_path, fb_text, f"{encoding_prefix}xlsx")], []
        return [], [SkippedEntry(relative_path=relative_path, reason=fb_err or "corrupt_document")]

    # If openpyxl raised on an unusual workbook structure, try stdlib XML fallback once.
    fb_text, fb_err = _extract_xlsx_stdlib(entries, limits.max_extracted_bytes)
    if fb_err is None and fb_text is not None:
        return [_make_loaded_document(relative_path, fb_text, f"{encoding_prefix}xlsx")], []

    return [], [SkippedEntry(relative_path=relative_path, reason=ox_err or "corrupt_document")]


# ---------------------------------------------------------------------------
# Unified rich-document extraction (from disk or in-memory bytes)
# ---------------------------------------------------------------------------


def _extract_rich_bytes(
    raw_bytes: bytes,
    filename: str,
    relative_path: str,
    limits: ArchiveSecurityLimits,
    *,
    encoding_prefix: str = "",
) -> tuple[list[LoadedDocument], list[SkippedEntry]]:
    suffix = _suffix_lower(_basename_lower(filename))
    if suffix == ".pdf":
        return _extract_pdf_bytes(
            raw_bytes, relative_path, limits, encoding_prefix=encoding_prefix
        )
    if suffix == ".docx":
        return _extract_docx_bytes(
            raw_bytes, relative_path, limits, encoding_prefix=encoding_prefix
        )
    if suffix == ".xlsx":
        return _extract_xlsx_bytes(
            raw_bytes, relative_path, limits, encoding_prefix=encoding_prefix
        )
    return [], [SkippedEntry(relative_path=relative_path, reason="unsupported_extension")]


def extract_rich_document(
    path: Path,
    *,
    max_file_bytes: int,
    limits: ArchiveSecurityLimits | None = None,
    relative_path: str | None = None,
) -> tuple[list[LoadedDocument], list[SkippedEntry]]:
    """Extract text safely from a ``.pdf``, ``.docx``, or ``.xlsx`` file on disk."""

    from airlock.v2.compiler.ingestion import _read_bounded_bytes

    file_path = Path(path)
    rel = relative_path or file_path.name
    active_limits = limits or ArchiveSecurityLimits()

    if not is_rich_document(file_path):
        return [], [SkippedEntry(relative_path=rel, reason="unsupported_extension")]

    raw_bytes, err = _read_bounded_bytes(file_path, max_file_bytes)
    if err is not None or raw_bytes is None:
        return [], [SkippedEntry(relative_path=rel, reason=err or "read_error")]

    return _extract_rich_bytes(raw_bytes, file_path.name, rel, active_limits)


# ---------------------------------------------------------------------------
# Archive extractors (.gz, .zip, .tar, .tar.gz, .tgz) with strict security guards
# ---------------------------------------------------------------------------


def _extract_gzip_bytes(
    raw_bytes: bytes,
    archive_name: str,
    relative_prefix: str,
    *,
    max_file_bytes: int,
    budget: _ArchiveBudget,
    depth: int,
) -> tuple[list[LoadedDocument], list[SkippedEntry]]:
    from airlock.v2.compiler.ingestion import _decode_bytes

    limits = budget.limits
    remaining = limits.max_extracted_bytes - budget.extracted_bytes
    if remaining <= 0:
        return [], [SkippedEntry(relative_path=relative_prefix, reason="exceeds_max_extracted_bytes")]

    member_cap = min(limits.max_member_bytes, max_file_bytes)
    try:
        with gzip.GzipFile(fileobj=io.BytesIO(raw_bytes), mode="rb") as gz:
            data = _read_stream_bounded(
                gz,
                member_compressed_bytes=max(len(raw_bytes), 1),
                max_member_bytes=member_cap,
                budget=budget,
                remaining_archive_bytes=remaining,
            )
    except _ArchiveBombError:
        return [], [SkippedEntry(relative_path=relative_prefix, reason="archive_bomb_blocked")]
    except _MemberLimitError as exc:
        return [], [SkippedEntry(relative_path=relative_prefix, reason=exc.reason)]
    except (gzip.BadGzipFile, OSError, EOFError, zlib.error):
        return [], [SkippedEntry(relative_path=relative_prefix, reason="corrupt_archive")]

    budget.extracted_bytes += len(data)
    inner_name = archive_name[:-3] if archive_name.lower().endswith(".gz") else archive_name

    # Support single-file gzipped rich documents such as contract.pdf.gz within depth limit.
    if inner_name and is_rich_document(inner_name):
        if depth + 1 > limits.max_nesting_depth:
            return [], [
                SkippedEntry(relative_path=relative_prefix, reason="archive_max_depth_exceeded")
            ]
        return _extract_rich_bytes(
            data,
            inner_name,
            relative_prefix,
            limits,
            encoding_prefix="gzip:",
        )

    decoded, enc_or_reason = _decode_bytes(data)
    if decoded is None:
        return [], [SkippedEntry(relative_path=relative_prefix, reason=enc_or_reason)]

    return [
        LoadedDocument(
            relative_path=relative_prefix,
            text=decoded,
            byte_size=len(data),
            encoding=f"gzip:{enc_or_reason}",
            line_count=_count_lines_local(decoded),
        )
    ], []


def _process_archive_member_bytes(
    data: bytes,
    member_norm_path: str,
    virtual_path: str,
    *,
    max_file_bytes: int,
    budget: _ArchiveBudget,
    depth: int,
) -> tuple[list[LoadedDocument], list[SkippedEntry]]:
    from airlock.v2.compiler.ingestion import _decode_bytes, is_supported_text_file

    limits = budget.limits
    if is_supported_text_file(member_norm_path):
        decoded, enc_or_reason = _decode_bytes(data)
        if decoded is None:
            return [], [SkippedEntry(relative_path=virtual_path, reason=enc_or_reason)]
        return [
            LoadedDocument(
                relative_path=virtual_path,
                text=decoded,
                byte_size=len(data),
                encoding=enc_or_reason,
                line_count=_count_lines_local(decoded),
            )
        ], []

    if is_rich_document(member_norm_path):
        if depth + 1 > limits.max_nesting_depth:
            return [], [
                SkippedEntry(relative_path=virtual_path, reason="archive_max_depth_exceeded")
            ]
        # Bound nested rich doc extracted text to remaining archive budget.
        rem = max(1, limits.max_extracted_bytes - budget.extracted_bytes)
        nested_limits = ArchiveSecurityLimits(
            max_extracted_bytes=min(limits.max_extracted_bytes, rem),
            max_member_bytes=limits.max_member_bytes,
            max_members=limits.max_members,
            max_compression_ratio=limits.max_compression_ratio,
            max_nesting_depth=limits.max_nesting_depth,
        )
        return _extract_rich_bytes(data, member_norm_path, virtual_path, nested_limits)

    if is_archive_file(member_norm_path):
        if depth + 1 > limits.max_nesting_depth:
            return [], [
                SkippedEntry(relative_path=virtual_path, reason="archive_max_depth_exceeded")
            ]
        return _extract_archive_bytes(
            data,
            archive_name=Path(member_norm_path).name,
            relative_prefix=virtual_path,
            max_file_bytes=max_file_bytes,
            budget=budget,
            depth=depth + 1,
        )

    return [], [SkippedEntry(relative_path=virtual_path, reason="unsupported_extension")]


def _extract_zip_bytes(
    raw_bytes: bytes,
    relative_prefix: str,
    *,
    max_file_bytes: int,
    budget: _ArchiveBudget,
    depth: int,
) -> tuple[list[LoadedDocument], list[SkippedEntry]]:
    from airlock.v2.compiler.ingestion import is_supported_text_file

    try:
        zf = zipfile.ZipFile(io.BytesIO(raw_bytes))
    except (zipfile.BadZipFile, OSError, ValueError):
        return [], [SkippedEntry(relative_path=relative_prefix, reason="corrupt_archive")]

    limits = budget.limits
    member_cap = min(limits.max_member_bytes, max_file_bytes)
    local_compressed = max(len(raw_bytes), 1)
    local_extracted = 0
    docs: list[LoadedDocument] = []
    skipped: list[SkippedEntry] = []

    with zf:
        for info in zf.infolist():
            raw_name = info.filename
            norm_path, path_err = _validate_archive_member_path(raw_name)
            if path_err is not None:
                skipped.append(
                    SkippedEntry(
                        relative_path=f"{relative_prefix}::{raw_name}",
                        reason=path_err,
                    )
                )
                continue

            # Detect POSIX symlinks and special non-regular files stored in ZIP headers.
            mode = (info.external_attr >> 16) & 0xFFFF
            if stat.S_ISLNK(mode):
                skipped.append(
                    SkippedEntry(
                        relative_path=f"{relative_prefix}::{norm_path or raw_name}",
                        reason="archive_unsafe_member",
                    )
                )
                continue
            file_type_bits = stat.S_IFMT(mode)
            if file_type_bits and file_type_bits not in (stat.S_IFREG, stat.S_IFDIR):
                skipped.append(
                    SkippedEntry(
                        relative_path=f"{relative_prefix}::{norm_path or raw_name}",
                        reason="archive_unsafe_member",
                    )
                )
                continue

            if info.is_dir() or not norm_path:
                continue

            if budget.member_count >= limits.max_members:
                skipped.append(
                    SkippedEntry(
                        relative_path=relative_prefix,
                        reason="archive_max_members_reached",
                    )
                )
                break
            budget.member_count += 1

            virtual_path = f"{relative_prefix}::{norm_path}"

            # Static anti-zip-bomb check BEFORE extension filtering so malicious entries
            # cannot hide behind non-text names or forged small max_file_bytes limits.
            try:
                if info.compress_type != zipfile.ZIP_STORED:
                    budget.check_bomb(info.file_size, max(info.compress_size, 1))
                budget.check_cumulative_bomb(info.file_size)
                budget.check_bomb(local_extracted + info.file_size, local_compressed)
            except _ArchiveBombError:
                return [], [
                    SkippedEntry(relative_path=relative_prefix, reason="archive_bomb_blocked")
                ]

            if info.flag_bits & 0x1:
                skipped.append(
                    SkippedEntry(relative_path=virtual_path, reason="archive_encrypted_member")
                )
                continue

            is_text = is_supported_text_file(norm_path)
            is_rich = is_rich_document(norm_path)
            is_nested_arch = is_archive_file(norm_path)
            if not (is_text or is_rich or is_nested_arch):
                skipped.append(
                    SkippedEntry(relative_path=virtual_path, reason="unsupported_extension")
                )
                continue

            if (is_rich or is_nested_arch) and depth + 1 > limits.max_nesting_depth:
                skipped.append(
                    SkippedEntry(relative_path=virtual_path, reason="archive_max_depth_exceeded")
                )
                continue

            remaining = limits.max_extracted_bytes - budget.extracted_bytes
            if remaining <= 0:
                skipped.append(
                    SkippedEntry(relative_path=virtual_path, reason="exceeds_max_extracted_bytes")
                )
                continue

            member_comp = (
                max(info.file_size, 1)
                if info.compress_type == zipfile.ZIP_STORED
                else max(info.compress_size, 1)
            )
            try:
                with zf.open(info, "r") as stream:
                    data = _read_stream_bounded(
                        stream,
                        member_compressed_bytes=member_comp,
                        max_member_bytes=member_cap,
                        budget=budget,
                        remaining_archive_bytes=remaining,
                    )
            except _ArchiveBombError:
                return [], [
                    SkippedEntry(relative_path=relative_prefix, reason="archive_bomb_blocked")
                ]
            except _MemberLimitError as exc:
                skipped.append(SkippedEntry(relative_path=virtual_path, reason=exc.reason))
                continue
            except (zipfile.BadZipFile, zlib.error, RuntimeError, OSError, EOFError):
                skipped.append(
                    SkippedEntry(relative_path=virtual_path, reason="archive_read_error")
                )
                continue

            budget.extracted_bytes += len(data)
            local_extracted += len(data)
            try:
                budget.check_bomb(local_extracted, local_compressed)
            except _ArchiveBombError:
                return [], [
                    SkippedEntry(relative_path=relative_prefix, reason="archive_bomb_blocked")
                ]
            m_docs, m_skipped = _process_archive_member_bytes(
                data,
                norm_path,
                virtual_path,
                max_file_bytes=max_file_bytes,
                budget=budget,
                depth=depth,
            )
            if any(entry.reason == "archive_bomb_blocked" for entry in m_skipped):
                return [], [
                    SkippedEntry(relative_path=relative_prefix, reason="archive_bomb_blocked")
                ]
            docs.extend(m_docs)
            skipped.extend(m_skipped)

    return docs, skipped


def _extract_tar_bytes(
    raw_bytes: bytes,
    relative_prefix: str,
    *,
    is_gzipped: bool,
    max_file_bytes: int,
    budget: _ArchiveBudget,
    depth: int,
) -> tuple[list[LoadedDocument], list[SkippedEntry]]:
    from airlock.v2.compiler.ingestion import is_supported_text_file

    limits = budget.limits
    member_cap = min(limits.max_member_bytes, max_file_bytes)
    docs: list[LoadedDocument] = []
    skipped: list[SkippedEntry] = []

    raw_io = io.BytesIO(raw_bytes)
    gz_stream: gzip.GzipFile | None = None
    try:
        if is_gzipped:
            gz_stream = gzip.GzipFile(fileobj=raw_io, mode="rb")
            # Allow bounded tar-header overhead above max_extracted_bytes while
            # enforcing strict compression-ratio bomb protection on every byte.
            tar_overhead = max(1024 * 1024, limits.max_members * 1024)
            guarded = _BombGuardedStream(
                gz_stream,
                compressed_bytes=max(len(raw_bytes), 1),
                max_stream_bytes=limits.max_extracted_bytes + tar_overhead,
                limits=limits,
            )
            tf = tarfile.open(fileobj=guarded, mode="r|")
        else:
            tf = tarfile.open(fileobj=raw_io, mode="r|")
    except _ArchiveBombError:
        if gz_stream is not None:
            gz_stream.close()
        return [], [SkippedEntry(relative_path=relative_prefix, reason="archive_bomb_blocked")]
    except _MemberLimitError as exc:
        if gz_stream is not None:
            gz_stream.close()
        return [], [SkippedEntry(relative_path=relative_prefix, reason=exc.reason)]
    except (tarfile.TarError, gzip.BadGzipFile, OSError, EOFError, zlib.error):
        if gz_stream is not None:
            gz_stream.close()
        return [], [SkippedEntry(relative_path=relative_prefix, reason="corrupt_archive")]

    try:
        with tf:
            for member in tf:
                raw_name = member.name
                norm_path, path_err = _validate_archive_member_path(raw_name)
                if path_err is not None:
                    skipped.append(
                        SkippedEntry(
                            relative_path=f"{relative_prefix}::{raw_name}",
                            reason=path_err,
                        )
                    )
                    continue

                if member.isdir():
                    continue

                # Reject symlinks, hardlinks, FIFOs, devices, or any non-regular tar member.
                if member.issym() or member.islnk() or not member.isfile():
                    skipped.append(
                        SkippedEntry(
                            relative_path=f"{relative_prefix}::{norm_path or raw_name}",
                            reason="archive_unsafe_member",
                        )
                    )
                    continue

                if not norm_path:
                    continue

                if budget.member_count >= limits.max_members:
                    skipped.append(
                        SkippedEntry(
                            relative_path=relative_prefix,
                            reason="archive_max_members_reached",
                        )
                    )
                    break
                budget.member_count += 1

                virtual_path = f"{relative_prefix}::{norm_path}"

                if is_gzipped:
                    budget.check_bomb(member.size, max(len(raw_bytes), 1))
                    budget.check_cumulative_bomb(member.size)

                is_text = is_supported_text_file(norm_path)
                is_rich = is_rich_document(norm_path)
                is_nested_arch = is_archive_file(norm_path)
                if not (is_text or is_rich or is_nested_arch):
                    skipped.append(
                        SkippedEntry(relative_path=virtual_path, reason="unsupported_extension")
                    )
                    continue

                if (is_rich or is_nested_arch) and depth + 1 > limits.max_nesting_depth:
                    skipped.append(
                        SkippedEntry(
                            relative_path=virtual_path, reason="archive_max_depth_exceeded"
                        )
                    )
                    continue

                if member.size > member_cap:
                    skipped.append(
                        SkippedEntry(relative_path=virtual_path, reason="exceeds_max_member_bytes")
                    )
                    continue

                remaining = limits.max_extracted_bytes - budget.extracted_bytes
                if member.size > remaining:
                    skipped.append(
                        SkippedEntry(
                            relative_path=virtual_path, reason="exceeds_max_extracted_bytes"
                        )
                    )
                    continue

                extracted = tf.extractfile(member)
                if extracted is None:
                    skipped.append(
                        SkippedEntry(relative_path=virtual_path, reason="archive_unsafe_member")
                    )
                    continue

                try:
                    with extracted:
                        data = _read_stream_bounded(
                            extracted,
                            member_compressed_bytes=(
                                max(len(raw_bytes), 1)
                                if is_gzipped
                                else max(member.size, 1)
                            ),
                            max_member_bytes=member_cap,
                            budget=budget,
                            remaining_archive_bytes=remaining,
                        )
                except _MemberLimitError as exc:
                    skipped.append(SkippedEntry(relative_path=virtual_path, reason=exc.reason))
                    continue

                budget.extracted_bytes += len(data)
                m_docs, m_skipped = _process_archive_member_bytes(
                    data,
                    norm_path,
                    virtual_path,
                    max_file_bytes=max_file_bytes,
                    budget=budget,
                    depth=depth,
                )
                if any(entry.reason == "archive_bomb_blocked" for entry in m_skipped):
                    return [], [
                        SkippedEntry(relative_path=relative_prefix, reason="archive_bomb_blocked")
                    ]
                docs.extend(m_docs)
                skipped.extend(m_skipped)
    except _ArchiveBombError:
        return [], [SkippedEntry(relative_path=relative_prefix, reason="archive_bomb_blocked")]
    except _MemberLimitError as exc:
        skipped.append(SkippedEntry(relative_path=relative_prefix, reason=exc.reason))
        return docs, skipped
    except (tarfile.TarError, gzip.BadGzipFile, OSError, EOFError, zlib.error):
        return [], [SkippedEntry(relative_path=relative_prefix, reason="corrupt_archive")]
    finally:
        if gz_stream is not None:
            try:
                gz_stream.close()
            except Exception:
                pass

    return docs, skipped


def _extract_archive_bytes(
    raw_bytes: bytes,
    *,
    archive_name: str,
    relative_prefix: str,
    max_file_bytes: int,
    budget: _ArchiveBudget,
    depth: int,
) -> tuple[list[LoadedDocument], list[SkippedEntry]]:
    kind = _archive_kind(_basename_lower(archive_name))
    if kind == "gz":
        return _extract_gzip_bytes(
            raw_bytes,
            archive_name,
            relative_prefix,
            max_file_bytes=max_file_bytes,
            budget=budget,
            depth=depth,
        )
    if kind == "zip":
        return _extract_zip_bytes(
            raw_bytes,
            relative_prefix,
            max_file_bytes=max_file_bytes,
            budget=budget,
            depth=depth,
        )
    if kind == "tar":
        return _extract_tar_bytes(
            raw_bytes,
            relative_prefix,
            is_gzipped=False,
            max_file_bytes=max_file_bytes,
            budget=budget,
            depth=depth,
        )
    if kind == "tar.gz":
        return _extract_tar_bytes(
            raw_bytes,
            relative_prefix,
            is_gzipped=True,
            max_file_bytes=max_file_bytes,
            budget=budget,
            depth=depth,
        )
    return [], [SkippedEntry(relative_path=relative_prefix, reason="unsupported_extension")]


def extract_archive(
    path: Path,
    relative_prefix: str,
    *,
    max_file_bytes: int,
    limits: ArchiveSecurityLimits | None = None,
) -> tuple[list[LoadedDocument], list[SkippedEntry]]:
    """Safely extract supported documents in-memory from ``.zip``, ``.tar``, ``.tar.gz``,
    ``.tgz``, or single-file ``.gz`` archives with anti-bomb and anti-traversal guards.
    """

    from airlock.v2.compiler.ingestion import _read_bounded_bytes

    file_path = Path(path)
    prefix = relative_prefix or file_path.name
    active_limits = limits or ArchiveSecurityLimits()

    if not is_archive_file(file_path):
        return [], [SkippedEntry(relative_path=prefix, reason="unsupported_extension")]

    raw_bytes, err = _read_bounded_bytes(file_path, max_file_bytes)
    if err is not None or raw_bytes is None:
        return [], [SkippedEntry(relative_path=prefix, reason=err or "read_error")]

    budget = _ArchiveBudget(
        limits=active_limits,
        archive_compressed_bytes=max(len(raw_bytes), 1),
    )
    docs, skipped = _extract_archive_bytes(
        raw_bytes,
        archive_name=file_path.name,
        relative_prefix=prefix,
        max_file_bytes=max_file_bytes,
        budget=budget,
        depth=0,
    )
    docs.sort(key=lambda item: item.relative_path)
    return docs, skipped
