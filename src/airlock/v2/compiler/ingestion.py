"""Real-world workspace ingestion for AI Airlock v2.

Handles real source repositories and multi-megabyte log directories without
failing on noise directories, ``.gitignore`` rules, multi-encoding files, or
binary assets. Enforces symlink/path-traversal containment and records explicit
coverage visibility in :class:`IngestionReport`.
"""

from __future__ import annotations

import os
import re
import stat
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from airlock.v2.compiler.extractors import (
    extract_archive,
    extract_rich_document,
    is_archive_file,
    is_rich_document,
)
from airlock.v2.contracts import IngestionReport, LoadedDocument, PolicyConfig, SkippedEntry

DEFAULT_IGNORED_DIRS: Final[frozenset[str]] = frozenset(
    {
        ".git",
        ".venv",
        "venv",
        "node_modules",
        "__pycache__",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        "dist",
        "build",
        ".tox",
        ".eggs",
        ".next",
        "target",
        ".release-evidence",
        "models",
    }
)

SUPPORTED_EXTENSIONS: Final[frozenset[str]] = frozenset(
    {
        # v1 extensions
        ".bash",
        ".c",
        ".cfg",
        ".conf",
        ".cpp",
        ".csv",
        ".go",
        ".h",
        ".hpp",
        ".htm",
        ".html",
        ".ini",
        ".java",
        ".js",
        ".json",
        ".jsonl",
        ".jsx",
        ".log",
        ".markdown",
        ".md",
        ".php",
        ".properties",
        ".ps1",
        ".py",
        ".rb",
        ".rs",
        ".sh",
        ".sql",
        ".toml",
        ".ts",
        ".tsv",
        ".tsx",
        ".txt",
        ".xml",
        ".yaml",
        ".yml",
        ".zsh",
        # v2 expanded extensions
        ".env",
        ".pem",
        ".key",
        ".crt",
        ".pub",
        ".tfvars",
        ".hcl",
        ".dockerfile",
        ".gradle",
        ".kt",
        ".swift",
        ".cs",
        ".vue",
        ".svelte",
        ".graphql",
        ".proto",
        ".envrc",
    }
)

SUPPORTED_FILENAMES: Final[frozenset[str]] = frozenset(
    {
        "dockerfile",
        "makefile",
        "procfile",
        "jenkinsfile",
        "id_rsa",
        "id_ed25519",
        "credentials",
        "kubeconfig",
        ".npmrc",
        ".pypirc",
        ".netrc",
        ".env",
        ".envrc",
    }
)

_BINARY_MAGIC_PREFIXES: Final[tuple[bytes, ...]] = (
    b"\x89PNG\r\n\x1a\n",
    b"%PDF-",
    b"PK\x03\x04",
    b"PK\x05\x06",
    b"\x1f\x8b\x08",
    b"\x7fELF",
    b"SQLite format 3\x00",
    b"GIF87a",
    b"GIF89a",
    b"\xff\xd8\xff",
    b"\xfe\xed\xfa\xce",
    b"\xfe\xed\xfa\xcf",
    b"\xce\xfa\xed\xfe",
    b"\xcf\xfa\xed\xfe",
    b"\xca\xfe\xba\xbe",
    b"\x00asm",
)

_ALLOWED_CONTROL_ORDS: Final[frozenset[int]] = frozenset({9, 10, 11, 12, 13})  # \t \n \v \f \r


class IngestionStrictError(Exception):
    """Raised when ``policy.strict_complete=True`` encounters a failure or limit breach."""

    def __init__(
        self,
        code: str,
        path: str | None = None,
        detail: str | None = None,
    ) -> None:
        self.code = code
        self.path = path
        self.detail = detail
        parts = [code]
        if path:
            parts.append(path)
        if detail:
            parts.append(detail)
        super().__init__(": ".join(parts))


def is_supported_text_file(path: str | Path) -> bool:
    """Return whether *path* is an allowlisted text/code/config/secret filename."""

    name = Path(path).name.lower()
    if not name:
        return False
    if name in SUPPORTED_FILENAMES:
        return True
    if name.startswith(".env.") or name.startswith("dockerfile."):
        return True
    return Path(name).suffix in SUPPORTED_EXTENSIONS


@dataclass(frozen=True, slots=True)
class _GitignoreRule:
    base_rel: str
    negated: bool
    dir_only: bool
    regex: re.Pattern[str]

    def matches(self, rel_posix: str, *, is_dir: bool) -> bool:
        if self.dir_only and not is_dir:
            return False
        if self.base_rel:
            prefix = self.base_rel + "/"
            if not rel_posix.startswith(prefix):
                return False
            candidate = rel_posix[len(prefix) :]
        else:
            candidate = rel_posix
        return bool(self.regex.search(candidate))


def _gitignore_glob_to_regex(pattern: str, *, anchored: bool) -> re.Pattern[str]:
    out: list[str] = []
    i = 0
    length = len(pattern)
    while i < length:
        if pattern[i : i + 3] == "**/":
            out.append("(?:.*/)?")
            i += 3
        elif pattern[i : i + 2] == "**":
            out.append(".*")
            i += 2
        elif pattern[i] == "*":
            out.append("[^/]*")
            i += 1
        elif pattern[i] == "?":
            out.append("[^/]")
            i += 1
        elif pattern[i] == "[":
            j = i + 1
            if j < length and pattern[j] in ("!", "^"):
                j += 1
            if j < length and pattern[j] == "]":
                j += 1
            while j < length and pattern[j] != "]":
                j += 1
            if j >= length:
                out.append(r"\[")
                i += 1
            else:
                body = pattern[i + 1 : j]
                if body.startswith("!"):
                    body = "^" + body[1:]
                elif body.startswith("^"):
                    body = r"\^" + body[1:]
                body = body.replace("\\", r"\\")
                out.append(f"[{body}]")
                i = j + 1
        else:
            out.append(re.escape(pattern[i]))
            i += 1

    body_re = "".join(out)
    if anchored:
        return re.compile(f"^{body_re}$")
    return re.compile(f"(?:^|/){body_re}$")


def _parse_gitignore_text(text: str, base_rel: str) -> list[_GitignoreRule]:
    rules: list[_GitignoreRule] = []
    for raw_line in text.splitlines():
        line = raw_line.rstrip("\r\n")
        # Strip trailing unescaped spaces.
        while line.endswith(" ") and not line.endswith("\\ "):
            line = line[:-1]
        if not line or line.startswith("#"):
            continue

        negated = False
        if line.startswith("!"):
            negated = True
            line = line[1:]
        elif line.startswith("\\#") or line.startswith("\\!"):
            line = line[1:]

        if not line:
            continue

        dir_only = line.endswith("/")
        if dir_only:
            line = line.rstrip("/")
        if not line:
            continue

        anchored = line.startswith("/")
        if anchored:
            line = line.lstrip("/")
        if "/" in line:
            anchored = True
        if not line:
            continue

        try:
            compiled = _gitignore_glob_to_regex(line, anchored=anchored)
        except re.error:
            continue
        rules.append(
            _GitignoreRule(
                base_rel=base_rel,
                negated=negated,
                dir_only=dir_only,
                regex=compiled,
            )
        )
    return rules


def _load_gitignore_rules(directory: Path, base_rel: str) -> list[_GitignoreRule]:
    gitignore_path = directory / ".gitignore"
    try:
        st = gitignore_path.lstat()
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            return []
        if st.st_size > 256 * 1024:
            return []
        raw = gitignore_path.read_bytes()
    except OSError:
        return []
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        text = raw.decode("latin-1", errors="ignore")
    return _parse_gitignore_text(text, base_rel)


def _is_gitignored(rules: list[_GitignoreRule], rel_posix: str, *, is_dir: bool) -> bool:
    ignored = False
    for rule in rules:
        if rule.matches(rel_posix, is_dir=is_dir):
            ignored = not rule.negated
    return ignored


def _looks_like_clean_text(text: str, *, reject_c1_controls: bool = False) -> bool:
    """Return True if decoded text appears to be human/machine text rather than binary."""

    if not text:
        return True
    sample = text[:8192]
    bad = 0
    for ch in sample:
        code = ord(ch)
        if code == 0:
            return False
        if code < 32:
            if code not in _ALLOWED_CONTROL_ORDS:
                bad += 1
        elif code == 127:
            bad += 1
        elif reject_c1_controls and 128 <= code <= 159:
            bad += 1
    return (bad / len(sample)) <= 0.05


def _detect_utf16_without_bom(data: bytes) -> str | None:
    """Detect BOM-less UTF-16-LE or UTF-16-BE via alternating null-byte distribution."""

    if len(data) < 4 or len(data) % 2 != 0:
        return None
    sample = data[:4096]
    if len(sample) % 2 != 0:
        sample = sample[:-1]
    n_pairs = len(sample) // 2
    if n_pairs < 2:
        return None

    even_nulls = sample[0::2].count(0)
    odd_nulls = sample[1::2].count(0)
    even_ratio = even_nulls / n_pairs
    odd_ratio = odd_nulls / n_pairs

    if odd_ratio >= 0.35 and even_ratio <= 0.05:
        return "utf-16-le"
    if even_ratio >= 0.35 and odd_ratio <= 0.05:
        return "utf-16-be"
    return None


def _decode_bytes(payload: bytes) -> tuple[str, str] | tuple[None, str]:
    """Decode raw bytes using multi-encoding fallback, detecting binary streams.

    Returns ``(decoded_text, encoding_name)`` on success, or ``(None, skip_reason)``
    where ``skip_reason`` is ``"binary_file"`` or ``"decode_error"``.
    """

    if not payload:
        return "", "utf-8"

    for magic in _BINARY_MAGIC_PREFIXES:
        if payload.startswith(magic):
            return None, "binary_file"

    # 1. Explicit UTF-8 BOM
    if payload.startswith(b"\xef\xbb\xbf"):
        if b"\x00" in payload:
            return None, "binary_file"
        try:
            text = payload.decode("utf-8-sig")
        except UnicodeDecodeError:
            return None, "decode_error"
        if not _looks_like_clean_text(text):
            return None, "binary_file"
        return text, "utf-8-sig"

    # 2. Explicit UTF-16 BOM (exclude UTF-32 LE BOM \xff\xfe\x00\x00)
    has_utf16_bom = (
        payload.startswith(b"\xff\xfe") and not payload.startswith(b"\xff\xfe\x00\x00")
    ) or payload.startswith(b"\xfe\xff")
    if has_utf16_bom:
        try:
            text = payload.decode("utf-16")
        except UnicodeDecodeError:
            return None, "binary_file"
        if not _looks_like_clean_text(text):
            return None, "binary_file"
        return text, "utf-16"

    # 3. BOM-less UTF-16 heuristic or binary null-byte detection
    if b"\x00" in payload:
        utf16_codec = _detect_utf16_without_bom(payload)
        if utf16_codec is not None:
            try:
                text = payload.decode(utf16_codec)
            except UnicodeDecodeError:
                return None, "binary_file"
            if _looks_like_clean_text(text):
                return text, utf16_codec
        return None, "binary_file"

    # 4. Standard UTF-8
    try:
        text = payload.decode("utf-8-sig")
        if not _looks_like_clean_text(text):
            return None, "binary_file"
        return text, "utf-8"
    except UnicodeDecodeError:
        pass

    # 5. GB18030 (common in Chinese Windows / enterprise logs)
    try:
        text = payload.decode("gb18030")
        if _looks_like_clean_text(text, reject_c1_controls=True):
            return text, "gb18030"
    except UnicodeDecodeError:
        pass

    # 6. Latin-1 fallback (only when text passes non-binary control-byte check)
    try:
        text = payload.decode("latin-1")
    except UnicodeDecodeError:
        return None, "decode_error"
    if not _looks_like_clean_text(text, reject_c1_controls=True):
        return None, "binary_file"
    return text, "latin-1"


def _read_bounded_bytes(path: Path, max_file_bytes: int) -> tuple[bytes | None, str | None]:
    """Read regular non-symlink file bytes without exceeding *max_file_bytes*."""

    descriptor = -1
    try:
        flags = os.O_RDONLY
        if hasattr(os, "O_BINARY"):
            flags |= os.O_BINARY
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        descriptor = os.open(path, flags)
        st = os.fstat(descriptor)
        if not stat.S_ISREG(st.st_mode):
            return None, "not_regular_file"
        if st.st_size > max_file_bytes:
            return None, "exceeds_max_file_bytes"
        remaining = max_file_bytes + 1
        chunk_hint = max(4096, min(st.st_size + 1, remaining))
        chunks: list[bytes] = []
        while remaining > 0:
            block = os.read(descriptor, min(chunk_hint, remaining))
            if not block:
                break
            chunks.append(block)
            remaining -= len(block)
            chunk_hint = 65536
        payload = chunks[0] if len(chunks) == 1 else b"".join(chunks)
    except PermissionError:
        return None, "permission_denied"
    except OSError:
        return None, "read_error"
    finally:
        if descriptor >= 0:
            os.close(descriptor)

    if len(payload) > max_file_bytes:
        return None, "exceeds_max_file_bytes"
    return payload, None


def _is_contained(candidate: Path, root_resolved: Path, expected_rel: str) -> bool:
    """Verify *candidate* resolves strictly inside *root_resolved* without symlink escape."""

    try:
        resolved = candidate.resolve(strict=True)
        rel = resolved.relative_to(root_resolved)
    except (OSError, RuntimeError, ValueError):
        return False
    return rel.as_posix() == expected_rel


def _count_lines(text: str) -> int:
    if not text:
        return 0
    return text.count("\n") + (0 if text.endswith("\n") else 1)


def _handle_failure(
    *,
    strict: bool,
    skipped: list[SkippedEntry],
    relative_path: str,
    reason: str,
) -> None:
    if strict:
        raise IngestionStrictError(reason, path=relative_path)
    skipped.append(SkippedEntry(relative_path=relative_path, reason=reason))


_NON_STRICT_SKIP_REASONS: Final[frozenset[str]] = frozenset(
    {
        "unsupported_extension",
        "ignored_dir",
        "gitignored",
        "symlink",
    }
)


def _merge_extracted_results(
    *,
    ext_docs: list[LoadedDocument],
    ext_skipped: list[SkippedEntry],
    documents: list[LoadedDocument],
    skipped: list[SkippedEntry],
    total_bytes: int,
    max_files: int,
    max_total_bytes: int,
    strict: bool,
) -> int:
    for entry in ext_skipped:
        if entry.reason in _NON_STRICT_SKIP_REASONS:
            skipped.append(entry)
        else:
            _handle_failure(
                strict=strict,
                skipped=skipped,
                relative_path=entry.relative_path,
                reason=entry.reason,
            )

    for doc in ext_docs:
        if len(documents) >= max_files:
            _handle_failure(
                strict=strict,
                skipped=skipped,
                relative_path=doc.relative_path,
                reason="max_files_reached",
            )
            continue
        if total_bytes + doc.byte_size > max_total_bytes:
            _handle_failure(
                strict=strict,
                skipped=skipped,
                relative_path=doc.relative_path,
                reason="exceeds_max_total_bytes",
            )
            continue
        total_bytes += doc.byte_size
        documents.append(doc)
    return total_bytes


def ingest_workspace(
    path: str | os.PathLike[str],
    policy: PolicyConfig | None = None,
    *,
    respect_gitignore: bool = True,
    include_rich_formats: bool = True,
) -> IngestionReport:
    """Ingest a real-world workspace directory or single file safely.

    - Skips default noise directories (``.git``, ``.venv``, ``node_modules``, etc.).
    - Honors root and nested ``.gitignore`` rules when ``respect_gitignore=True``.
    - Supports expanded code/config/secret filenames (``*.env``, ``.pem``, ``Dockerfile``, etc.).
    - When ``include_rich_formats=True`` (default), safely extracts ``.pdf``, ``.docx``,
      ``.xlsx``, ``.gz``, ``.zip``, ``.tar``, ``.tar.gz``, and ``.tgz`` strictly in-memory
      with anti-zip-bomb and anti-zip-slip guards.
    - Decodes UTF-8/UTF-16/GB18030/Latin-1 and gracefully skips binary/oversized/unreadable files
      when ``policy.strict_complete=False`` (or raises :class:`IngestionStrictError` when True).
    """

    active_policy = policy or PolicyConfig()
    strict = active_policy.strict_complete
    requested = Path(path)

    try:
        root_lstat = requested.lstat()
    except FileNotFoundError:
        if strict:
            raise IngestionStrictError("path_not_found", path=str(path)) from None
        raise
    except PermissionError:
        if strict:
            raise IngestionStrictError("permission_denied", path=str(path)) from None
        raise

    if stat.S_ISLNK(root_lstat.st_mode):
        if strict:
            raise IngestionStrictError("symlink", path=str(path))
        return IngestionReport(
            root_label=requested.name or str(requested),
            documents=(),
            skipped=(SkippedEntry(relative_path=requested.name or ".", reason="symlink"),),
            total_bytes=0,
        )

    root_resolved = requested.resolve(strict=True)
    root_label = root_resolved.name or str(root_resolved)

    documents: list[LoadedDocument] = []
    skipped: list[SkippedEntry] = []
    total_bytes = 0

    if stat.S_ISREG(root_lstat.st_mode):
        rel = requested.name
        if is_supported_text_file(requested):
            payload, err = _read_bounded_bytes(root_resolved, active_policy.max_file_bytes)
            if err is not None or payload is None:
                _handle_failure(
                    strict=strict,
                    skipped=skipped,
                    relative_path=rel,
                    reason=err or "read_error",
                )
            elif len(payload) > active_policy.max_total_bytes:
                _handle_failure(
                    strict=strict,
                    skipped=skipped,
                    relative_path=rel,
                    reason="exceeds_max_total_bytes",
                )
            else:
                decoded, enc_or_reason = _decode_bytes(payload)
                if decoded is None:
                    _handle_failure(
                        strict=strict,
                        skipped=skipped,
                        relative_path=rel,
                        reason=enc_or_reason,
                    )
                else:
                    total_bytes = len(payload)
                    documents.append(
                        LoadedDocument(
                            relative_path=rel,
                            text=decoded,
                            byte_size=len(payload),
                            encoding=enc_or_reason,
                            line_count=_count_lines(decoded),
                        )
                    )
        elif include_rich_formats and is_rich_document(requested):
            ext_docs, ext_skipped = extract_rich_document(
                root_resolved,
                max_file_bytes=active_policy.max_file_bytes,
                relative_path=rel,
            )
            total_bytes = _merge_extracted_results(
                ext_docs=ext_docs,
                ext_skipped=ext_skipped,
                documents=documents,
                skipped=skipped,
                total_bytes=total_bytes,
                max_files=active_policy.max_files,
                max_total_bytes=active_policy.max_total_bytes,
                strict=strict,
            )
        elif include_rich_formats and is_archive_file(requested):
            ext_docs, ext_skipped = extract_archive(
                root_resolved,
                rel,
                max_file_bytes=active_policy.max_file_bytes,
            )
            total_bytes = _merge_extracted_results(
                ext_docs=ext_docs,
                ext_skipped=ext_skipped,
                documents=documents,
                skipped=skipped,
                total_bytes=total_bytes,
                max_files=active_policy.max_files,
                max_total_bytes=active_policy.max_total_bytes,
                strict=strict,
            )
        else:
            skipped.append(SkippedEntry(relative_path=rel, reason="unsupported_extension"))

        return IngestionReport(
            root_label=root_label,
            documents=tuple(documents),
            skipped=tuple(skipped),
            total_bytes=total_bytes,
        )

    if not stat.S_ISDIR(root_lstat.st_mode):
        if strict:
            raise IngestionStrictError("not_regular_file", path=str(path))
        return IngestionReport(
            root_label=root_label,
            documents=(),
            skipped=(SkippedEntry(relative_path=root_label, reason="not_regular_file"),),
            total_bytes=0,
        )

    # Walk directory tree top-down, collecting scoped .gitignore rules per ancestor dir.
    rules_by_dir: dict[str, list[_GitignoreRule]] = {}
    if respect_gitignore:
        rules_by_dir[""] = _load_gitignore_rules(root_resolved, "")

    candidates: list[tuple[str, Path, str]] = []

    def on_walk_error(error: OSError) -> None:
        err_path = str(getattr(error, "filename", "") or root_label)
        try:
            rel_err = Path(err_path).resolve(strict=False).relative_to(root_resolved).as_posix()
        except ValueError:
            rel_err = err_path
        reason = "permission_denied" if isinstance(error, PermissionError) else "read_error"
        _handle_failure(strict=strict, skipped=skipped, relative_path=rel_err, reason=reason)

    for current_dir, dir_names, file_names in os.walk(
        root_resolved,
        topdown=True,
        onerror=on_walk_error,
        followlinks=False,
    ):
        dir_path = Path(current_dir)
        try:
            dir_rel_obj = dir_path.relative_to(root_resolved)
            dir_rel = "" if str(dir_rel_obj) == "." else dir_rel_obj.as_posix()
        except ValueError:
            dir_names[:] = []
            continue

        active_rules: list[_GitignoreRule] = []
        if respect_gitignore:
            parent_rel = ""
            if dir_rel:
                parent_parts = dir_rel.split("/")
                if len(parent_parts) > 1:
                    parent_rel = "/".join(parent_parts[:-1])
                inherited = rules_by_dir.get(parent_rel, [])
                local_rules = _load_gitignore_rules(dir_path, dir_rel)
                active_rules = [*inherited, *local_rules] if local_rules else inherited
                rules_by_dir[dir_rel] = active_rules
            else:
                active_rules = rules_by_dir.get("", [])

        # Filter subdirectories deterministically.
        retained_dirs: list[str] = []
        for name in sorted(dir_names):
            rel_posix = f"{dir_rel}/{name}" if dir_rel else name
            candidate = dir_path / name

            if name in DEFAULT_IGNORED_DIRS:
                skipped.append(SkippedEntry(relative_path=rel_posix, reason="ignored_dir"))
                continue

            try:
                sub_lstat = candidate.lstat()
            except PermissionError:
                _handle_failure(
                    strict=strict,
                    skipped=skipped,
                    relative_path=rel_posix,
                    reason="permission_denied",
                )
                continue
            except OSError:
                _handle_failure(
                    strict=strict,
                    skipped=skipped,
                    relative_path=rel_posix,
                    reason="read_error",
                )
                continue

            if stat.S_ISLNK(sub_lstat.st_mode) or not _is_contained(
                candidate, root_resolved, rel_posix
            ):
                skipped.append(SkippedEntry(relative_path=rel_posix, reason="symlink"))
                continue

            if respect_gitignore and active_rules and _is_gitignored(
                active_rules, rel_posix, is_dir=True
            ):
                skipped.append(SkippedEntry(relative_path=rel_posix, reason="gitignored"))
                continue

            retained_dirs.append(name)

        dir_names[:] = retained_dirs

        # Inspect files deterministically.
        for name in sorted(file_names):
            rel_posix = f"{dir_rel}/{name}" if dir_rel else name
            candidate = dir_path / name

            # In git worktrees and submodules, .git is a gitdir pointer file rather than a dir.
            if name == ".git":
                skipped.append(SkippedEntry(relative_path=rel_posix, reason="ignored_dir"))
                continue

            try:
                file_lstat = candidate.lstat()
            except PermissionError:
                _handle_failure(
                    strict=strict,
                    skipped=skipped,
                    relative_path=rel_posix,
                    reason="permission_denied",
                )
                continue
            except OSError:
                _handle_failure(
                    strict=strict,
                    skipped=skipped,
                    relative_path=rel_posix,
                    reason="read_error",
                )
                continue

            if stat.S_ISLNK(file_lstat.st_mode):
                skipped.append(SkippedEntry(relative_path=rel_posix, reason="symlink"))
                continue

            if not stat.S_ISREG(file_lstat.st_mode):
                skipped.append(SkippedEntry(relative_path=rel_posix, reason="not_regular_file"))
                continue

            if not _is_contained(candidate, root_resolved, rel_posix):
                skipped.append(SkippedEntry(relative_path=rel_posix, reason="symlink"))
                continue

            if respect_gitignore and active_rules and _is_gitignored(
                active_rules, rel_posix, is_dir=False
            ):
                skipped.append(SkippedEntry(relative_path=rel_posix, reason="gitignored"))
                continue

            if is_supported_text_file(candidate):
                candidates.append((rel_posix, candidate, "text"))
            elif include_rich_formats and is_rich_document(candidate):
                candidates.append((rel_posix, candidate, "rich"))
            elif include_rich_formats and is_archive_file(candidate):
                candidates.append((rel_posix, candidate, "archive"))
            else:
                skipped.append(
                    SkippedEntry(relative_path=rel_posix, reason="unsupported_extension")
                )
                continue

    candidates.sort(key=lambda item: item[0])

    def _load_one(
        item: tuple[str, Path, str],
    ) -> tuple[list[LoadedDocument], list[SkippedEntry]]:
        rel_posix, candidate, kind = item
        if not _is_contained(candidate, root_resolved, rel_posix):
            return [], [SkippedEntry(relative_path=rel_posix, reason="symlink")]
        if kind == "rich":
            return extract_rich_document(
                candidate,
                max_file_bytes=active_policy.max_file_bytes,
                relative_path=rel_posix,
            )
        if kind == "archive":
            return extract_archive(
                candidate,
                rel_posix,
                max_file_bytes=active_policy.max_file_bytes,
            )
        payload, err = _read_bounded_bytes(candidate, active_policy.max_file_bytes)
        if err is not None or payload is None:
            return [], [SkippedEntry(relative_path=rel_posix, reason=err or "read_error")]
        decoded, enc_or_reason = _decode_bytes(payload)
        if decoded is None:
            return [], [SkippedEntry(relative_path=rel_posix, reason=enc_or_reason)]
        return [
            LoadedDocument(
                relative_path=rel_posix,
                text=decoded,
                byte_size=len(payload),
                encoding=enc_or_reason,
                line_count=_count_lines(decoded),
            )
        ], []

    # Read up to max_files concurrently on multi-file workspaces while preserving
    # strict deterministic path order for budget enforcement and output ordering.
    read_batch = candidates[: active_policy.max_files]
    overflow = candidates[active_policy.max_files :]

    if len(read_batch) > 16 and not strict:
        with ThreadPoolExecutor(max_workers=min(8, len(read_batch))) as pool:
            loaded_results = list(pool.map(_load_one, read_batch))
    else:
        loaded_results = [_load_one(item) for item in read_batch]

    for ext_docs, ext_skipped in loaded_results:
        total_bytes = _merge_extracted_results(
            ext_docs=ext_docs,
            ext_skipped=ext_skipped,
            documents=documents,
            skipped=skipped,
            total_bytes=total_bytes,
            max_files=active_policy.max_files,
            max_total_bytes=active_policy.max_total_bytes,
            strict=strict,
        )

    for rel_posix, _candidate, _kind in overflow:
        _handle_failure(
            strict=strict,
            skipped=skipped,
            relative_path=rel_posix,
            reason="max_files_reached",
        )

    return IngestionReport(
        root_label=root_label,
        documents=tuple(documents),
        skipped=tuple(skipped),
        total_bytes=total_bytes,
    )
