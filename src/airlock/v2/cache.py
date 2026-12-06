"""Incremental content-hash scan cache for AI Airlock v2.

Security invariant:
    ``ScanCache`` NEVER stores raw file contents, sanitized text, or raw
    sensitive values. Persisted entries contain ONLY metadata-only scan
    summaries keyed by ``(relative_path, content_sha256, policy_fingerprint)``
    plus value-free ``Finding.to_public_dict()`` records.
"""

from __future__ import annotations

import hashlib
import json
import os
import stat
import tempfile
import threading
from collections.abc import Mapping, Sequence
from collections.abc import Set as AbstractSet
from dataclasses import dataclass, fields, is_dataclass
from enum import Enum
from pathlib import Path
from typing import Any, Final

from airlock.v2.compiler.ingestion import (
    DEFAULT_IGNORED_DIRS,
    IngestionStrictError,
    _decode_bytes,
    _is_gitignored,
    _load_gitignore_rules,
    is_supported_text_file,
)
from airlock.v2.contracts import (
    Decision,
    Finding,
    PolicyConfig,
    RiskLevel,
    SanitizeResult,
    SanitizerProtocol,
    SkippedEntry,
    VaultProtocol,
)

CACHE_SCHEMA_VERSION: Final[str] = "2.0"

_VALID_DECISIONS: Final[frozenset[str]] = frozenset(d.value for d in Decision)
_VALID_RISK_LEVELS: Final[frozenset[str]] = frozenset(r.value for r in RiskLevel)
_ALLOWED_FINDING_KEYS: Final[frozenset[str]] = frozenset(
    {
        "entity_type",
        "category",
        "severity",
        "source",
        "line",
        "detector",
        "confidence",
        "rule_id",
        "signals",
    }
)
_HEX_CHARS: Final[frozenset[str]] = frozenset("0123456789abcdefABCDEF")


def _to_canonical(value: Any) -> Any:
    """Recursively convert policy structures into JSON-canonical primitives."""

    if value is None or isinstance(value, (bool, int, float, str)):
        return value
    if isinstance(value, Enum):
        return value.value
    if is_dataclass(value) and not isinstance(value, type):
        return {
            item.name: _to_canonical(getattr(value, item.name))
            for item in fields(value)
        }
    if isinstance(value, Mapping):
        return {
            str(k): _to_canonical(v)
            for k, v in sorted(value.items(), key=lambda kv: str(kv[0]))
        }
    if isinstance(value, (list, tuple)):
        return [_to_canonical(item) for item in value]
    if isinstance(value, (set, frozenset)):
        converted = [_to_canonical(item) for item in value]
        return sorted(converted, key=lambda x: json.dumps(x, sort_keys=True, ensure_ascii=False))
    return str(value)


def compute_policy_fingerprint(policy: PolicyConfig) -> str:
    """Compute a deterministic SHA-256 fingerprint over all fields of *policy*.

    Changing any action, enforcement threshold, entropy knob, rehydration flag,
    limit, allowlist, or custom entity rule produces a different fingerprint and
    automatically invalidates stale cache entries.
    """

    canonical_payload = _to_canonical(policy)
    encoded = json.dumps(
        canonical_payload,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def compute_content_sha256(content: bytes | str) -> str:
    """Return lowercase SHA-256 hex digest of raw bytes or UTF-8 string."""

    raw = content.encode("utf-8") if isinstance(content, str) else content
    return hashlib.sha256(raw).hexdigest()


def _is_valid_sha256(value: Any) -> bool:
    return isinstance(value, str) and len(value) == 64 and all(ch in _HEX_CHARS for ch in value)


def _sanitize_finding_dict(item: Finding | Mapping[str, Any]) -> dict[str, Any]:
    """Project a finding strictly onto the value-free public Finding schema."""

    raw: Mapping[str, Any] = item.to_public_dict() if isinstance(item, Finding) else item
    if not isinstance(raw, Mapping):
        raise ValueError("Finding record must be a Finding or mapping")

    signals_raw = raw.get("signals", ())
    if isinstance(signals_raw, (list, tuple)):
        signals = [str(sig) for sig in signals_raw]
    else:
        signals = []

    line_raw = raw.get("line", 0)
    if isinstance(line_raw, bool) or not isinstance(line_raw, int):
        raise ValueError("Finding line must be an int")

    conf_raw = raw.get("confidence", 1.0)
    if isinstance(conf_raw, bool) or not isinstance(conf_raw, (int, float)):
        raise ValueError("Finding confidence must be numeric")

    sanitized = {
        "entity_type": str(raw["entity_type"]),
        "category": str(raw["category"]),
        "severity": str(raw["severity"]),
        "source": str(raw["source"]),
        "line": int(line_raw),
        "detector": str(raw["detector"]),
        "confidence": round(float(conf_raw), 4),
        "rule_id": str(raw.get("rule_id", "")),
        "signals": signals,
    }
    # Defense-in-depth: guarantee only allowlisted value-free keys exist.
    return {k: sanitized[k] for k in _ALLOWED_FINDING_KEYS}


def _normalize_counts(raw: Mapping[str, Any]) -> dict[str, int]:
    if not isinstance(raw, Mapping):
        raise ValueError("Counts must be a mapping")
    normalized: dict[str, int] = {}
    for key, val in raw.items():
        if isinstance(val, bool) or not isinstance(val, int) or val < 0:
            raise ValueError(f"Invalid count value for {key!r}")
        normalized[str(key)] = int(val)
    return normalized


@dataclass(frozen=True, slots=True)
class CachedScanEntry:
    """Strictly metadata-only cached scan outcome for one file."""

    relative_path: str
    content_sha256: str
    policy_fingerprint: str
    byte_size: int
    decision: str
    risk_level: str
    counts_by_type: dict[str, int]
    counts_by_category: dict[str, int]
    findings: tuple[dict[str, Any], ...]

    def to_dict(self) -> dict[str, Any]:
        """Serialize ONLY metadata-only fields (never raw text or sensitive values)."""

        return {
            "content_sha256": self.content_sha256,
            "byte_size": self.byte_size,
            "decision": self.decision,
            "risk_level": self.risk_level,
            "counts_by_type": dict(self.counts_by_type),
            "counts_by_category": dict(self.counts_by_category),
            "findings": [dict(item) for item in self.findings],
        }


class ScanCache:
    """Incremental content-hash scan cache with atomic JSON persistence.

    Entries are keyed by ``(relative_path, content_sha256, policy_fingerprint)``.
    Stores strictly metadata-only results and NEVER persists raw file contents
    or raw sensitive values.
    """

    def __init__(
        self,
        cache_path: str | Path | None = None,
        *,
        auto_load: bool = True,
    ) -> None:
        self._cache_path: Path | None = Path(cache_path) if cache_path is not None else None
        self._lock = threading.RLock()
        # Stored as (policy_fingerprint, relative_path) -> CachedScanEntry.
        # Lookup checks content_sha256 equality so a content edit replaces the
        # stale hash for that (policy_fingerprint, relative_path) rather than
        # leaking unbounded historical hashes on disk.
        self._entries: dict[tuple[str, str], CachedScanEntry] = {}
        self._hits: int = 0
        self._misses: int = 0
        self._corrupt_recovered: bool = False
        self._dirty: bool = False

        if auto_load and self._cache_path is not None:
            self.load()

    @property
    def cache_path(self) -> Path | None:
        return self._cache_path

    @property
    def hits(self) -> int:
        with self._lock:
            return self._hits

    @property
    def misses(self) -> int:
        with self._lock:
            return self._misses

    @property
    def entry_count(self) -> int:
        with self._lock:
            return len(self._entries)

    @property
    def corrupt_recovered(self) -> bool:
        with self._lock:
            return self._corrupt_recovered

    def reset_stats(self) -> None:
        with self._lock:
            self._hits = 0
            self._misses = 0

    def cache_stats(self) -> dict[str, Any]:
        with self._lock:
            total = self._hits + self._misses
            hit_rate = round(self._hits / total, 4) if total > 0 else 0.0
            return {
                "hits": self._hits,
                "misses": self._misses,
                "total_lookups": total,
                "hit_rate": hit_rate,
                "entries": len(self._entries),
                "corrupt_recovered": self._corrupt_recovered,
                "cache_path": str(self._cache_path) if self._cache_path is not None else None,
            }

    def get(
        self,
        relative_path: str,
        content_sha256: str,
        policy_fingerprint: str,
    ) -> CachedScanEntry | None:
        """Look up a cached scan result by ``(relative_path, content_sha256, policy_fingerprint)``."""

        with self._lock:
            entry = self._entries.get((policy_fingerprint, relative_path))
            if entry is not None and entry.content_sha256 == content_sha256:
                self._hits += 1
                return entry
            self._misses += 1
            return None

    def put(
        self,
        relative_path: str,
        content_sha256: str,
        policy_fingerprint: str,
        *,
        byte_size: int,
        decision: Decision | str,
        risk_level: RiskLevel | str,
        counts_by_type: Mapping[str, int],
        counts_by_category: Mapping[str, int],
        findings: Sequence[Finding | Mapping[str, Any]],
    ) -> CachedScanEntry:
        """Store a metadata-only scan result in the cache."""

        if not _is_valid_sha256(content_sha256):
            raise ValueError("content_sha256 must be a 64-character hex SHA-256 digest")
        if isinstance(byte_size, bool) or not isinstance(byte_size, int) or byte_size < 0:
            raise ValueError("byte_size must be a non-negative integer")

        decision_str = decision.value if isinstance(decision, Decision) else str(decision)
        if decision_str not in _VALID_DECISIONS:
            raise ValueError(f"Invalid decision value: {decision_str!r}")

        risk_str = risk_level.value if isinstance(risk_level, RiskLevel) else str(risk_level)
        if risk_str not in _VALID_RISK_LEVELS:
            raise ValueError(f"Invalid risk_level value: {risk_str!r}")

        norm_type = _normalize_counts(counts_by_type)
        norm_cat = _normalize_counts(counts_by_category)
        safe_findings = tuple(_sanitize_finding_dict(item) for item in findings)

        entry = CachedScanEntry(
            relative_path=str(relative_path),
            content_sha256=content_sha256.lower(),
            policy_fingerprint=str(policy_fingerprint),
            byte_size=int(byte_size),
            decision=decision_str,
            risk_level=risk_str,
            counts_by_type=norm_type,
            counts_by_category=norm_cat,
            findings=safe_findings,
        )
        with self._lock:
            key = (entry.policy_fingerprint, entry.relative_path)
            if self._entries.get(key) != entry:
                self._entries[key] = entry
                self._dirty = True
        return entry

    def put_from_result(
        self,
        relative_path: str,
        content_sha256: str,
        policy_fingerprint: str,
        *,
        byte_size: int,
        result: SanitizeResult,
    ) -> CachedScanEntry:
        """Convenience helper storing metadata from a :class:`SanitizeResult`."""

        return self.put(
            relative_path=relative_path,
            content_sha256=content_sha256,
            policy_fingerprint=policy_fingerprint,
            byte_size=byte_size,
            decision=result.decision,
            risk_level=result.risk_level,
            counts_by_type=result.counts_by_type,
            counts_by_category=result.counts_by_category,
            findings=result.findings,
        )

    def invalidate(
        self,
        relative_path: str | None = None,
        *,
        policy_fingerprint: str | None = None,
    ) -> int:
        """Remove matching entries from the cache and return the count removed."""

        with self._lock:
            if relative_path is None and policy_fingerprint is None:
                removed = len(self._entries)
                self._entries.clear()
                if removed:
                    self._dirty = True
                return removed

            keys_to_remove = [
                key
                for key in self._entries
                if (policy_fingerprint is None or key[0] == policy_fingerprint)
                and (relative_path is None or key[1] == relative_path)
            ]
            for key in keys_to_remove:
                del self._entries[key]
            if keys_to_remove:
                self._dirty = True
            return len(keys_to_remove)

    def prune(
        self,
        *,
        policy_fingerprint: str,
        active_paths: AbstractSet[str] | None = None,
    ) -> int:
        """Drop entries belonging to stale policies or deleted files."""

        with self._lock:
            keys_to_remove = [
                key
                for key in self._entries
                if key[0] != policy_fingerprint
                or (active_paths is not None and key[1] not in active_paths)
            ]
            for key in keys_to_remove:
                del self._entries[key]
            if keys_to_remove:
                self._dirty = True
            return len(keys_to_remove)

    def load(self, path: str | Path | None = None) -> bool:
        """Load persisted cache entries from disk, gracefully ignoring corruption."""

        target = Path(path) if path is not None else self._cache_path
        if target is None or not target.exists():
            return False

        try:
            raw_text = target.read_text(encoding="utf-8")
            data = json.loads(raw_text)
        except (OSError, UnicodeDecodeError, json.JSONDecodeError):
            with self._lock:
                self._entries.clear()
                self._corrupt_recovered = True
            return False

        if not isinstance(data, dict) or data.get("schema_version") != CACHE_SCHEMA_VERSION:
            with self._lock:
                self._entries.clear()
                self._corrupt_recovered = True
            return False

        raw_policies = data.get("entries")
        if not isinstance(raw_policies, dict):
            with self._lock:
                self._entries.clear()
                self._corrupt_recovered = True
            return False

        loaded: dict[tuple[str, str], CachedScanEntry] = {}
        had_bad_entry = False

        for policy_fp, files_map in raw_policies.items():
            if not isinstance(policy_fp, str) or not isinstance(files_map, dict):
                had_bad_entry = True
                continue
            for rel_path, record in files_map.items():
                if not isinstance(rel_path, str) or not isinstance(record, dict):
                    had_bad_entry = True
                    continue
                try:
                    content_sha = record["content_sha256"]
                    byte_size = record["byte_size"]
                    decision = record["decision"]
                    risk_level = record["risk_level"]
                    counts_by_type = _normalize_counts(record["counts_by_type"])
                    counts_by_category = _normalize_counts(record["counts_by_category"])
                    raw_findings = record["findings"]
                    if not isinstance(raw_findings, list):
                        raise ValueError("findings must be a list")
                    if not _is_valid_sha256(content_sha):
                        raise ValueError("invalid sha256")
                    if isinstance(byte_size, bool) or not isinstance(byte_size, int) or byte_size < 0:
                        raise ValueError("invalid byte_size")
                    if decision not in _VALID_DECISIONS or risk_level not in _VALID_RISK_LEVELS:
                        raise ValueError("invalid decision or risk_level")
                    safe_findings = tuple(_sanitize_finding_dict(item) for item in raw_findings)
                except (KeyError, TypeError, ValueError):
                    had_bad_entry = True
                    continue

                loaded[(policy_fp, rel_path)] = CachedScanEntry(
                    relative_path=rel_path,
                    content_sha256=content_sha.lower(),
                    policy_fingerprint=policy_fp,
                    byte_size=byte_size,
                    decision=decision,
                    risk_level=risk_level,
                    counts_by_type=counts_by_type,
                    counts_by_category=counts_by_category,
                    findings=safe_findings,
                )

        with self._lock:
            self._entries = loaded
            if had_bad_entry:
                self._corrupt_recovered = True
                self._dirty = True
            else:
                self._dirty = False
        return True

    def save_if_dirty(self, path: str | Path | None = None) -> Path | None:
        """Persist cache only when modified, recovered from corruption, or missing on disk."""

        target = Path(path) if path is not None else self._cache_path
        if target is None:
            return None
        with self._lock:
            needs_write = self._dirty or self._corrupt_recovered or not target.exists()
        if not needs_write:
            return target
        return self.save(target)

    def save(self, path: str | Path | None = None) -> Path | None:
        """Atomically persist metadata-only cache entries to JSON on disk."""

        target = Path(path) if path is not None else self._cache_path
        if target is None:
            return None

        with self._lock:
            grouped: dict[str, dict[str, dict[str, Any]]] = {}
            for (policy_fp, rel_path), entry in sorted(self._entries.items()):
                grouped.setdefault(policy_fp, {})[rel_path] = entry.to_dict()

        payload = {
            "schema_version": CACHE_SCHEMA_VERSION,
            "entries": grouped,
        }
        serialized = json.dumps(
            payload,
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
        )

        target.parent.mkdir(parents=True, exist_ok=True)
        tmp_path: Path | None = None
        try:
            with tempfile.NamedTemporaryFile(
                mode="w",
                encoding="utf-8",
                dir=target.parent,
                prefix=f".{target.name}.",
                suffix=".tmp",
                delete=False,
            ) as tmp_file:
                tmp_path = Path(tmp_file.name)
                tmp_file.write(serialized)
                tmp_file.flush()
                os.fsync(tmp_file.fileno())
            os.replace(tmp_path, target)
            tmp_path = None
            with self._lock:
                self._dirty = False
        finally:
            if tmp_path is not None and tmp_path.exists():
                try:
                    tmp_path.unlink()
                except OSError:
                    pass
        return target


# ---------------------------------------------------------------------------
# Fast cache-aware workspace scanner (preserves ingestion.py security rules
# while avoiding per-file 10 MB buffer allocations and skipping decode+sanitize
# on SHA-256 cache hits).
# ---------------------------------------------------------------------------

_FILE_ATTR_REPARSE_POINT: Final[int] = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)


def _is_symlink_or_reparse(st: os.stat_result) -> bool:
    if stat.S_ISLNK(st.st_mode):
        return True
    if _FILE_ATTR_REPARSE_POINT:
        attrs = getattr(st, "st_file_attributes", 0)
        if attrs & _FILE_ATTR_REPARSE_POINT:
            return True
    return False


def _read_file_bytes_fast(path: Path, max_file_bytes: int) -> tuple[bytes | None, str | None]:
    """Read regular file bytes bounded by *max_file_bytes* without over-allocating."""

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


def _handle_scan_failure(
    *,
    strict: bool,
    skipped: list[SkippedEntry],
    relative_path: str,
    reason: str,
) -> None:
    if strict:
        raise IngestionStrictError(reason, path=relative_path)
    skipped.append(SkippedEntry(relative_path=relative_path, reason=reason))


@dataclass(frozen=True, slots=True)
class CachedWorkspaceScanResult:
    """Aggregated outcome returned by :func:`scan_workspace_with_cache`."""

    inspected: int
    skipped: tuple[SkippedEntry, ...]
    total_bytes: int
    entries: tuple[CachedScanEntry, ...]
    protected_values: frozenset[str]
    policy_fingerprint: str
    cache_stats: dict[str, Any]


def _is_cache_artifact(candidate: Path, resolved_cache_path: Path | None) -> bool:
    if resolved_cache_path is None:
        return False
    if candidate == resolved_cache_path:
        return True
    if candidate.parent == resolved_cache_path.parent:
        name = candidate.name
        if name.startswith(f".{resolved_cache_path.name}.") and name.endswith(".tmp"):
            return True
    return False


def scan_workspace_with_cache(
    path: str | Path,
    *,
    policy: PolicyConfig,
    sanitizer: SanitizerProtocol,
    vault: VaultProtocol,
    cache: ScanCache,
    respect_gitignore: bool = True,
) -> CachedWorkspaceScanResult:
    """Scan a file or workspace directory using *cache* for incremental speedups.

    Preserves ``ingest_workspace`` semantics (``.gitignore``, default ignored dirs,
    symlink/reparse-point containment, size/file limits, multi-encoding decode)
    while bypassing decoding and regex/entropy scanning on SHA-256 cache hits.
    """

    policy_fp = compute_policy_fingerprint(policy)
    strict = policy.strict_complete
    requested = Path(path)
    cache.reset_stats()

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

    if _is_symlink_or_reparse(root_lstat):
        if strict:
            raise IngestionStrictError("symlink", path=str(path))
        return CachedWorkspaceScanResult(
            inspected=0,
            skipped=(SkippedEntry(relative_path=requested.name or ".", reason="symlink"),),
            total_bytes=0,
            entries=(),
            protected_values=frozenset(),
            policy_fingerprint=policy_fp,
            cache_stats=cache.cache_stats(),
        )

    root_resolved = requested.resolve(strict=True)
    resolved_cache_path: Path | None = None
    if cache.cache_path is not None:
        try:
            resolved_cache_path = cache.cache_path.resolve(strict=False)
        except OSError:
            resolved_cache_path = cache.cache_path

    skipped: list[SkippedEntry] = []
    entries: list[CachedScanEntry] = []
    protected_values: set[str] = set()
    active_paths: set[str] = set()
    total_bytes = 0

    def _process_candidate(rel_posix: str, candidate: Path) -> None:
        nonlocal total_bytes
        if len(entries) >= policy.max_files:
            _handle_scan_failure(
                strict=strict,
                skipped=skipped,
                relative_path=rel_posix,
                reason="max_files_reached",
            )
            return

        payload, err = _read_file_bytes_fast(candidate, policy.max_file_bytes)
        if err is not None or payload is None:
            _handle_scan_failure(
                strict=strict,
                skipped=skipped,
                relative_path=rel_posix,
                reason=err or "read_error",
            )
            return

        if total_bytes + len(payload) > policy.max_total_bytes:
            _handle_scan_failure(
                strict=strict,
                skipped=skipped,
                relative_path=rel_posix,
                reason="exceeds_max_total_bytes",
            )
            return

        content_sha = compute_content_sha256(payload)
        cached = cache.get(rel_posix, content_sha, policy_fp)
        if cached is not None:
            total_bytes += len(payload)
            active_paths.add(rel_posix)
            entries.append(cached)
            return

        decoded, enc_or_reason = _decode_bytes(payload)
        if decoded is None:
            _handle_scan_failure(
                strict=strict,
                skipped=skipped,
                relative_path=rel_posix,
                reason=enc_or_reason,
            )
            return

        res = sanitizer.sanitize(decoded, source=rel_posix, vault=vault)
        protected_values.update(res.protected_values)
        stored = cache.put_from_result(
            relative_path=rel_posix,
            content_sha256=content_sha,
            policy_fingerprint=policy_fp,
            byte_size=len(payload),
            result=res,
        )
        total_bytes += len(payload)
        active_paths.add(rel_posix)
        entries.append(stored)

    if stat.S_ISREG(root_lstat.st_mode):
        rel = requested.name
        if not is_supported_text_file(requested):
            skipped.append(SkippedEntry(relative_path=rel, reason="unsupported_extension"))
        else:
            _process_candidate(rel, root_resolved)
        cache.prune(policy_fingerprint=policy_fp, active_paths=active_paths)
        cache.save_if_dirty()
        return CachedWorkspaceScanResult(
            inspected=len(entries),
            skipped=tuple(skipped),
            total_bytes=total_bytes,
            entries=tuple(entries),
            protected_values=frozenset(protected_values),
            policy_fingerprint=policy_fp,
            cache_stats=cache.cache_stats(),
        )

    if not stat.S_ISDIR(root_lstat.st_mode):
        if strict:
            raise IngestionStrictError("not_regular_file", path=str(path))
        root_label = root_resolved.name or str(root_resolved)
        return CachedWorkspaceScanResult(
            inspected=0,
            skipped=(SkippedEntry(relative_path=root_label, reason="not_regular_file"),),
            total_bytes=0,
            entries=(),
            protected_values=frozenset(),
            policy_fingerprint=policy_fp,
            cache_stats=cache.cache_stats(),
        )

    # Walk directory tree top-down using os.scandir (avoids redundant lstat syscalls on Windows).
    candidates: list[tuple[str, Path]] = []

    def _walk_dir(dir_path: Path, dir_rel: str, inherited_rules: list[Any]) -> None:
        active_rules = inherited_rules
        if respect_gitignore:
            local_rules = _load_gitignore_rules(dir_path, dir_rel)
            if local_rules:
                active_rules = [*inherited_rules, *local_rules]

        try:
            with os.scandir(dir_path) as it:
                dir_entries = sorted(it, key=lambda e: e.name)
        except PermissionError:
            _handle_scan_failure(
                strict=strict,
                skipped=skipped,
                relative_path=dir_rel or (root_resolved.name or "."),
                reason="permission_denied",
            )
            return
        except OSError:
            _handle_scan_failure(
                strict=strict,
                skipped=skipped,
                relative_path=dir_rel or (root_resolved.name or "."),
                reason="read_error",
            )
            return

        subdirs: list[tuple[str, Path]] = []
        for entry in dir_entries:
            name = entry.name
            rel_posix = f"{dir_rel}/{name}" if dir_rel else name
            candidate = dir_path / name

            try:
                entry_lstat = entry.stat(follow_symlinks=False)
            except PermissionError:
                _handle_scan_failure(
                    strict=strict,
                    skipped=skipped,
                    relative_path=rel_posix,
                    reason="permission_denied",
                )
                continue
            except OSError:
                _handle_scan_failure(
                    strict=strict,
                    skipped=skipped,
                    relative_path=rel_posix,
                    reason="read_error",
                )
                continue

            is_symlink = _is_symlink_or_reparse(entry_lstat)
            is_dir = stat.S_ISDIR(entry_lstat.st_mode) and not is_symlink

            if is_dir:
                if name in DEFAULT_IGNORED_DIRS:
                    skipped.append(SkippedEntry(relative_path=rel_posix, reason="ignored_dir"))
                    continue
                if respect_gitignore and active_rules and _is_gitignored(
                    active_rules, rel_posix, is_dir=True
                ):
                    skipped.append(SkippedEntry(relative_path=rel_posix, reason="gitignored"))
                    continue
                subdirs.append((rel_posix, candidate))
                continue

            if _is_cache_artifact(candidate, resolved_cache_path):
                continue

            if name == ".git":
                skipped.append(SkippedEntry(relative_path=rel_posix, reason="ignored_dir"))
                continue

            if is_symlink:
                skipped.append(SkippedEntry(relative_path=rel_posix, reason="symlink"))
                continue

            if not stat.S_ISREG(entry_lstat.st_mode):
                skipped.append(SkippedEntry(relative_path=rel_posix, reason="not_regular_file"))
                continue

            if respect_gitignore and active_rules and _is_gitignored(
                active_rules, rel_posix, is_dir=False
            ):
                skipped.append(SkippedEntry(relative_path=rel_posix, reason="gitignored"))
                continue

            if not is_supported_text_file(candidate):
                skipped.append(
                    SkippedEntry(relative_path=rel_posix, reason="unsupported_extension")
                )
                continue

            candidates.append((rel_posix, candidate))

        for sub_rel, sub_path in subdirs:
            _walk_dir(sub_path, sub_rel, active_rules)

    _walk_dir(root_resolved, "", [])

    candidates.sort(key=lambda item: item[0])
    for rel_posix, candidate in candidates:
        _process_candidate(rel_posix, candidate)

    cache.prune(policy_fingerprint=policy_fp, active_paths=active_paths)
    cache.save_if_dirty()

    return CachedWorkspaceScanResult(
        inspected=len(entries),
        skipped=tuple(skipped),
        total_bytes=total_bytes,
        entries=tuple(entries),
        protected_values=frozenset(protected_values),
        policy_fingerprint=policy_fp,
        cache_stats=cache.cache_stats(),
    )


__all__ = [
    "CACHE_SCHEMA_VERSION",
    "CachedScanEntry",
    "CachedWorkspaceScanResult",
    "ScanCache",
    "compute_content_sha256",
    "compute_policy_fingerprint",
    "scan_workspace_with_cache",
]
