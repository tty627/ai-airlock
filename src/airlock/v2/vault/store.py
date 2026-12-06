"""Session-scoped reversible vault, AES-256-GCM persistence, and VaultManager."""

from __future__ import annotations

import ipaddress
import json
import os
import re
import secrets
import tempfile
import threading
import time
from collections import defaultdict
from collections.abc import Callable, Mapping
from pathlib import Path
from types import MappingProxyType
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from airlock.v2.contracts import EntityCategory, RehydrationPolicy

_NON_ALNUM_UNDERSCORE = re.compile(r"[^A-Z0-9_]+")
_NON_DIGIT = re.compile(r"\D+")

_ENVELOPE_MAGIC = b"AIRLOCKV2"
_ENVELOPE_VERSION = b"\x01"
_ENVELOPE_AAD = _ENVELOPE_MAGIC + _ENVELOPE_VERSION
_NONCE_BYTES = 12
_GCM_TAG_BYTES = 16
_AES256_KEY_BYTES = 32


class VaultDecryptionError(Exception):
    """Raised when encrypted vault persistence fails authentication or decoding."""


def _normalize_entity_type(entity_type: str) -> str:
    cleaned = _NON_ALNUM_UNDERSCORE.sub("_", entity_type.strip().upper()).strip("_")
    if not cleaned:
        raise ValueError(f"invalid entity_type: {entity_type!r}")
    return cleaned


def _coerce_category(category: EntityCategory | str) -> EntityCategory:
    if isinstance(category, EntityCategory):
        return category
    return EntityCategory(category)


def _canonical_identity(entity_type: str, value: str) -> str:
    """Return canonical dedup identity for *value* within *entity_type*."""

    if entity_type == "EMAIL":
        return value.strip().casefold()
    if entity_type in {"PHONE", "PHONE_NUMBER"}:
        stripped = value.strip()
        digits = _NON_DIGIT.sub("", stripped)
        if not digits:
            return stripped
        return ("+" if stripped.startswith("+") else "") + digits
    if entity_type == "CHINESE_ID":
        return value.strip().upper()
    if entity_type in {"IPV4", "IPV6", "IP_ADDRESS"}:
        stripped = value.strip()
        try:
            return str(ipaddress.ip_address(stripped))
        except ValueError:
            return stripped
    return value


class ReversibleVault:
    """Thread-safe, session-scoped reversible pseudonymization vault.

    Conforms to :class:`airlock.v2.contracts.VaultProtocol`.
    Enforces :class:`RehydrationPolicy` directly inside the vault (defense in depth)
    so ``EntityCategory.SECRET`` values are never stored for re-hydration unless
    explicitly enabled by policy.
    """

    def __init__(
        self,
        session_id: str | None = None,
        rehydration_policy: RehydrationPolicy | None = None,
        ttl_seconds: int = 3600,
        *,
        _clock: Callable[[], float] | None = None,
    ) -> None:
        if ttl_seconds < 0:
            raise ValueError("ttl_seconds must be non-negative")
        self.session_id: str = (
            session_id.strip()
            if session_id and session_id.strip()
            else f"sess_{secrets.token_hex(12)}"
        )
        self._policy: RehydrationPolicy = (
            rehydration_policy if rehydration_policy is not None else RehydrationPolicy()
        )
        self._ttl_seconds: float = float(ttl_seconds)
        self._clock: Callable[[], float] = _clock if _clock is not None else time.time
        now = self._clock()
        self._created_at: float = now
        self._last_accessed_at: float = now

        self._lock = threading.RLock()
        self._counters: dict[str, int] = defaultdict(int)
        self._redacted_counts: dict[str, int] = defaultdict(int)
        self._identity_to_placeholder: dict[tuple[str, str], str] = {}
        self._placeholder_to_original: dict[str, str] = {}
        self._placeholder_meta: dict[str, tuple[str, str]] = {}
        self._rehydrate_pattern: re.Pattern[str] | None = None

    @property
    def rehydration_policy(self) -> RehydrationPolicy:
        return self._policy

    @property
    def ttl_seconds(self) -> int:
        return int(self._ttl_seconds)

    def _policy_allows(self, category: EntityCategory) -> bool:
        if category is EntityCategory.SECRET:
            return bool(self._policy.allow_secrets)
        if category is EntityCategory.PII:
            return bool(self._policy.allow_pii)
        if category is EntityCategory.INTERNAL_INFRA:
            return bool(self._policy.allow_internal_infra)
        if category is EntityCategory.CUSTOM:
            return bool(self._policy.allow_custom)
        # UNTRUSTED_INSTRUCTION and any unknown category are strictly one-way.
        return False

    def _is_expired_unlocked(self) -> bool:
        return (self._clock() - self._last_accessed_at) >= self._ttl_seconds

    def is_expired(self) -> bool:
        """Return True if the session vault has reached or exceeded its TTL."""

        with self._lock:
            return self._is_expired_unlocked()

    def touch(self) -> None:
        """Extend the inactivity window if the session has not yet expired."""

        with self._lock:
            if not self._is_expired_unlocked():
                self._last_accessed_at = self._clock()

    def register(
        self,
        entity_type: str,
        category: EntityCategory,
        original_value: str,
        *,
        rehydratable: bool,
    ) -> str:
        """Register *original_value* and return a stable placeholder or redacted token."""

        norm_type = _normalize_entity_type(entity_type)
        cat = _coerce_category(category)
        if not original_value:
            raise ValueError("original_value must be non-empty")

        effective_rehydratable = bool(rehydratable) and self._policy_allows(cat)

        with self._lock:
            if not self._is_expired_unlocked():
                self._last_accessed_at = self._clock()

            if not effective_rehydratable:
                self._redacted_counts[norm_type] += 1
                return f"[{norm_type}_REDACTED]"

            canonical = _canonical_identity(norm_type, original_value)
            identity_key = (norm_type, canonical)
            existing = self._identity_to_placeholder.get(identity_key)
            if existing is not None:
                return existing

            self._counters[norm_type] += 1
            placeholder = f"[{norm_type}_{self._counters[norm_type]:03d}]"
            self._identity_to_placeholder[identity_key] = placeholder
            self._placeholder_to_original[placeholder] = original_value
            self._placeholder_meta[placeholder] = (norm_type, cat.value)
            self._rehydrate_pattern = None
            return placeholder

    def lookup(self, placeholder: str) -> str | None:
        """Return original value ONLY if present, rehydratable, and not expired."""

        with self._lock:
            if self._is_expired_unlocked():
                return None
            return self._placeholder_to_original.get(placeholder)

    def _compiled_pattern_unlocked(self) -> re.Pattern[str] | None:
        if not self._placeholder_to_original:
            return None
        if self._rehydrate_pattern is None:
            keys = sorted(self._placeholder_to_original.keys(), key=len, reverse=True)
            self._rehydrate_pattern = re.compile("|".join(re.escape(k) for k in keys))
        return self._rehydrate_pattern

    def rehydrate_text(self, text: str) -> str:
        """Single-pass O(N) replacement of registered rehydratable placeholders."""

        if not text or "[" not in text:
            return text

        with self._lock:
            if self._is_expired_unlocked() or not self._placeholder_to_original:
                return text
            pattern = self._compiled_pattern_unlocked()
            assert pattern is not None
            mapping = dict(self._placeholder_to_original)

        return pattern.sub(lambda match: mapping[match.group(0)], text)

    def rehydratable_map(self) -> Mapping[str, str]:
        """Return an immutable snapshot copy of active ``placeholder -> original`` mappings."""

        with self._lock:
            if self._is_expired_unlocked():
                return MappingProxyType({})
            return MappingProxyType(dict(self._placeholder_to_original))

    def stats(self) -> dict[str, Any]:
        """Return metadata-only vault statistics without exposing any raw values."""

        with self._lock:
            expired = self._is_expired_unlocked()
            return {
                "session_id": self.session_id,
                "rehydratable_entries": 0 if expired else len(self._placeholder_to_original),
                "redacted_entries": sum(self._redacted_counts.values()),
                "counts_by_type": dict(self._counters),
                "redacted_by_type": dict(self._redacted_counts),
                "ttl_seconds": self.ttl_seconds,
                "created_at": self._created_at,
                "last_accessed_at": self._last_accessed_at,
                "expired": expired,
                "policy": {
                    "allow_pii": self._policy.allow_pii,
                    "allow_internal_infra": self._policy.allow_internal_infra,
                    "allow_custom": self._policy.allow_custom,
                    "allow_secrets": self._policy.allow_secrets,
                },
            }

    def clear(self) -> None:
        """Wipe all in-memory placeholder and original mappings."""

        with self._lock:
            self._placeholder_to_original.clear()
            self._identity_to_placeholder.clear()
            self._placeholder_meta.clear()
            self._counters.clear()
            self._redacted_counts.clear()
            self._rehydrate_pattern = None

    def zeroize(self) -> None:
        """Alias for :meth:`clear` to wipe in-memory sensitive mappings."""

        self.clear()

    def _export_state(self) -> dict[str, Any]:
        """Internal serializer used exclusively by :class:`EncryptedVaultStorage`."""

        with self._lock:
            entries: list[dict[str, str]] = []
            placeholder_to_canonical = {
                placeholder: identity for (_, identity), placeholder in (
                    self._identity_to_placeholder.items()
                )
            }
            for placeholder, original in self._placeholder_to_original.items():
                entity_type, category_value = self._placeholder_meta[placeholder]
                entries.append(
                    {
                        "placeholder": placeholder,
                        "entity_type": entity_type,
                        "category": category_value,
                        "canonical": placeholder_to_canonical[placeholder],
                        "original": original,
                    }
                )
            return {
                "session_id": self.session_id,
                "ttl_seconds": self._ttl_seconds,
                "created_at": self._created_at,
                "last_accessed_at": self._last_accessed_at,
                "policy": {
                    "allow_pii": self._policy.allow_pii,
                    "allow_internal_infra": self._policy.allow_internal_infra,
                    "allow_custom": self._policy.allow_custom,
                    "allow_secrets": self._policy.allow_secrets,
                },
                "counters": dict(self._counters),
                "redacted_counts": dict(self._redacted_counts),
                "entries": entries,
            }

    @classmethod
    def _from_state(cls, state: Mapping[str, Any]) -> ReversibleVault:
        policy_data = state["policy"]
        policy = RehydrationPolicy(
            allow_pii=bool(policy_data["allow_pii"]),
            allow_internal_infra=bool(policy_data["allow_internal_infra"]),
            allow_custom=bool(policy_data["allow_custom"]),
            allow_secrets=bool(policy_data["allow_secrets"]),
        )
        vault = cls(
            session_id=str(state["session_id"]),
            rehydration_policy=policy,
            ttl_seconds=int(state["ttl_seconds"]),
        )
        vault._ttl_seconds = float(state["ttl_seconds"])
        vault._created_at = float(state["created_at"])
        vault._last_accessed_at = float(state["last_accessed_at"])
        for key, count in state.get("counters", {}).items():
            vault._counters[str(key)] = int(count)
        for key, count in state.get("redacted_counts", {}).items():
            vault._redacted_counts[str(key)] = int(count)

        for entry in state.get("entries", []):
            entity_type = _normalize_entity_type(str(entry["entity_type"]))
            category = _coerce_category(str(entry["category"]))
            # Defense in depth: never reload entries disallowed by the vault's policy.
            if not vault._policy_allows(category):
                continue
            placeholder = str(entry["placeholder"])
            canonical = str(entry["canonical"])
            original = str(entry["original"])
            vault._identity_to_placeholder[(entity_type, canonical)] = placeholder
            vault._placeholder_to_original[placeholder] = original
            vault._placeholder_meta[placeholder] = (entity_type, category.value)
        return vault

    def __repr__(self) -> str:
        with self._lock:
            return (
                f"ReversibleVault(session_id={self.session_id!r}, "
                f"entries={len(self._placeholder_to_original)}, "
                f"expired={self._is_expired_unlocked()})"
            )

    def __str__(self) -> str:
        return repr(self)


class EncryptedVaultStorage:
    """AES-256-GCM authenticated encrypted persistence for :class:`ReversibleVault`."""

    @staticmethod
    def generate_key() -> bytes:
        """Generate a cryptographically secure 256-bit (32-byte) AES-GCM key."""

        return AESGCM.generate_key(bit_length=256)

    @staticmethod
    def save_vault(vault: ReversibleVault, path: Path, key: bytes) -> None:
        """Atomically encrypt and persist *vault* to *path* using AES-256-GCM."""

        if not isinstance(key, (bytes, bytearray)) or len(key) != _AES256_KEY_BYTES:
            raise ValueError("AES-256-GCM requires a 32-byte key")

        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)

        plaintext = json.dumps(
            vault._export_state(),
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False,
        ).encode("utf-8")

        nonce = os.urandom(_NONCE_BYTES)
        ciphertext = AESGCM(bytes(key)).encrypt(nonce, plaintext, _ENVELOPE_AAD)
        blob = _ENVELOPE_AAD + nonce + ciphertext

        fd, tmp_name = tempfile.mkstemp(
            dir=str(target.parent),
            prefix=f".{target.name}.",
            suffix=".tmp",
        )
        tmp_path = Path(tmp_name)
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(blob)
                handle.flush()
                os.fsync(handle.fileno())
            if os.name != "nt":
                os.chmod(tmp_path, 0o600)
            os.replace(tmp_path, target)
        except Exception:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass
            raise

    @staticmethod
    def load_vault(path: Path, key: bytes) -> ReversibleVault:
        """Decrypt and authenticate an encrypted vault file from *path*."""

        if not isinstance(key, (bytes, bytearray)) or len(key) != _AES256_KEY_BYTES:
            raise VaultDecryptionError("AES-256-GCM requires a 32-byte key")

        blob = Path(path).read_bytes()
        min_size = len(_ENVELOPE_AAD) + _NONCE_BYTES + _GCM_TAG_BYTES
        if len(blob) < min_size:
            raise VaultDecryptionError("Encrypted vault file is truncated or malformed")

        header = blob[: len(_ENVELOPE_AAD)]
        if header != _ENVELOPE_AAD:
            raise VaultDecryptionError("Invalid encrypted vault header or unsupported version")

        nonce_start = len(_ENVELOPE_AAD)
        nonce_end = nonce_start + _NONCE_BYTES
        nonce = blob[nonce_start:nonce_end]
        ciphertext = blob[nonce_end:]

        try:
            plaintext = AESGCM(bytes(key)).decrypt(nonce, ciphertext, _ENVELOPE_AAD)
        except (InvalidTag, ValueError) as exc:
            raise VaultDecryptionError(
                "Vault decryption failed: wrong key or tampered ciphertext"
            ) from exc

        try:
            state = json.loads(plaintext.decode("utf-8"))
            if not isinstance(state, dict):
                raise VaultDecryptionError("Decrypted vault payload is not a JSON object")
            return ReversibleVault._from_state(state)
        except VaultDecryptionError:
            raise
        except (UnicodeDecodeError, json.JSONDecodeError, KeyError, TypeError, ValueError) as exc:
            raise VaultDecryptionError(f"Decrypted vault payload is corrupted: {exc}") from exc


class VaultManager:
    """Thread-safe session registry managing active :class:`ReversibleVault` instances."""

    def __init__(
        self,
        default_policy: RehydrationPolicy | None = None,
        default_ttl_seconds: int = 3600,
    ) -> None:
        if default_ttl_seconds < 0:
            raise ValueError("default_ttl_seconds must be non-negative")
        self._default_policy: RehydrationPolicy = (
            default_policy if default_policy is not None else RehydrationPolicy()
        )
        self._default_ttl_seconds: int = default_ttl_seconds
        self._lock = threading.RLock()
        self._sessions: dict[str, ReversibleVault] = {}

    def get_or_create(
        self,
        session_id: str | None = None,
        *,
        rehydration_policy: RehydrationPolicy | None = None,
        ttl_seconds: int | None = None,
    ) -> ReversibleVault:
        """Return an active vault for *session_id*, creating a fresh one if absent or expired."""

        with self._lock:
            if session_id is not None:
                existing = self._sessions.get(session_id)
                if existing is not None:
                    if not existing.is_expired():
                        existing.touch()
                        return existing
                    existing.clear()
                    del self._sessions[session_id]

            vault = ReversibleVault(
                session_id=session_id,
                rehydration_policy=(
                    rehydration_policy if rehydration_policy is not None else self._default_policy
                ),
                ttl_seconds=(
                    ttl_seconds if ttl_seconds is not None else self._default_ttl_seconds
                ),
            )
            self._sessions[vault.session_id] = vault
            return vault

    def get(self, session_id: str) -> ReversibleVault | None:
        """Return an active vault by *session_id*, or ``None`` if missing or expired."""

        with self._lock:
            vault = self._sessions.get(session_id)
            if vault is None:
                return None
            if vault.is_expired():
                vault.clear()
                del self._sessions[session_id]
                return None
            vault.touch()
            return vault

    def evict_expired(self) -> int:
        """Wipe and remove all expired session vaults, returning the number evicted."""

        with self._lock:
            expired_ids = [
                sid for sid, vault in self._sessions.items() if vault.is_expired()
            ]
            for sid in expired_ids:
                self._sessions[sid].clear()
                del self._sessions[sid]
            return len(expired_ids)

    def delete(self, session_id: str) -> bool:
        """Wipe and remove a session vault by *session_id*."""

        with self._lock:
            vault = self._sessions.pop(session_id, None)
            if vault is None:
                return False
            vault.clear()
            return True

    def active_session_count(self) -> int:
        """Return the number of currently non-expired sessions."""

        with self._lock:
            return sum(1 for vault in self._sessions.values() if not vault.is_expired())


__all__ = [
    "EncryptedVaultStorage",
    "ReversibleVault",
    "VaultDecryptionError",
    "VaultManager",
]
