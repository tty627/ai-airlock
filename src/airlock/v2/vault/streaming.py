"""Chunk-boundary-safe streaming placeholder re-hydrator for real-time SSE deltas."""

from __future__ import annotations

import re
from collections.abc import Mapping

from airlock.v2.contracts import VaultProtocol

# Valid strict prefixes of generic placeholders matching \[[A-Z][A-Z0-9_]{1,40}_\d{3,6}\]
# before their closing ']'.
_GENERIC_STRICT_PREFIX_RE = re.compile(r"^\[(?:[A-Z][A-Z0-9_]*)?$")


class StreamingRehydrator:
    """Prefix-state-machine streaming re-hydrator.

    Conforms to :class:`airlock.v2.contracts.StreamingRehydratorProtocol`.
    Guarantees that for any arbitrary chunking of *full_text*:

        ``"".join(rehydrator.feed(c) for c in chunks) + rehydrator.flush()``
        ``== vault.rehydrate_text(full_text)``

    while emitting non-placeholder text immediately with minimal buffering latency.
    """

    def __init__(
        self,
        vault: VaultProtocol | Mapping[str, str],
        *,
        max_placeholder_len: int = 64,
    ) -> None:
        if max_placeholder_len < 4:
            raise ValueError("max_placeholder_len must be at least 4")
        if isinstance(vault, Mapping):
            self._vault: VaultProtocol | None = None
            self._static_mapping: dict[str, str] | None = {
                str(k): str(v)
                for k, v in vault.items()
                if isinstance(k, str) and len(k) >= 2 and k.startswith("[") and k.endswith("]")
            }
        else:
            self._vault = vault
            self._static_mapping = None

        self._max_placeholder_len: int = max_placeholder_len
        self._buffer: str = ""
        self._replacements_made: int = 0

        # Cached prefix structures keyed by tuple of registered placeholders.
        self._cached_keys: tuple[str, ...] | None = None
        self._cached_strict_prefixes: frozenset[str] = frozenset()
        self._cached_max_key_len: int = 0

    @classmethod
    def from_mapping(
        cls,
        mapping: Mapping[str, str],
        *,
        max_placeholder_len: int = 64,
    ) -> StreamingRehydrator:
        """Create a :class:`StreamingRehydrator` directly from a placeholder mapping."""

        return cls(mapping, max_placeholder_len=max_placeholder_len)

    @property
    def replacements_made(self) -> int:
        """Total number of placeholders replaced across all chunks processed so far."""

        return self._replacements_made

    def _active_mapping_and_index(
        self,
    ) -> tuple[Mapping[str, str], frozenset[str], int]:
        if self._static_mapping is not None:
            raw_map: Mapping[str, str] = self._static_mapping
        else:
            assert self._vault is not None
            raw_map = {
                k: v
                for k, v in self._vault.rehydratable_map().items()
                if len(k) >= 2 and k.startswith("[") and k.endswith("]")
            }

        keys_tuple = tuple(raw_map.keys())
        if keys_tuple != self._cached_keys:
            strict_prefixes: set[str] = set()
            max_key_len = 0
            for key in keys_tuple:
                klen = len(key)
                if klen > max_key_len:
                    max_key_len = klen
                for end in range(1, klen):
                    strict_prefixes.add(key[:end])
            self._cached_keys = keys_tuple
            self._cached_strict_prefixes = frozenset(strict_prefixes)
            self._cached_max_key_len = max_key_len

        return raw_map, self._cached_strict_prefixes, self._cached_max_key_len

    def _is_generic_strict_prefix(self, candidate: str) -> bool:
        return (
            len(candidate) < self._max_placeholder_len
            and _GENERIC_STRICT_PREFIX_RE.match(candidate) is not None
        )

    def _process(self, data: str, *, eof: bool) -> str:
        mapping, strict_prefixes, max_key_len = self._active_mapping_and_index()
        max_scan_len = max(self._max_placeholder_len, max_key_len)

        out: list[str] = []
        i = 0
        n = len(data)

        while i < n:
            if data[i] != "[":
                next_bracket = data.find("[", i)
                if next_bracket == -1:
                    out.append(data[i:])
                    break
                out.append(data[i:next_bracket])
                i = next_bracket
                continue

            limit = min(n, i + max_scan_len)
            last_match_end: int | None = None
            matched_definite = False
            buffered_remainder = False

            for j in range(i + 1, limit + 1):
                cand = data[i:j]

                if cand in mapping:
                    if cand not in strict_prefixes or (eof and j == n):
                        out.append(mapping[cand])
                        self._replacements_made += 1
                        i = j
                        matched_definite = True
                        break
                    last_match_end = j

                can_extend = (cand in strict_prefixes) or self._is_generic_strict_prefix(cand)
                if not can_extend:
                    break

                if j == n:
                    if not eof:
                        self._buffer = cand
                        i = n
                        buffered_remainder = True
                    break

            if matched_definite or buffered_remainder:
                continue

            if last_match_end is not None:
                out.append(mapping[data[i:last_match_end]])
                self._replacements_made += 1
                i = last_match_end
            else:
                out.append(data[i])
                i += 1

        return "".join(out)

    def feed(self, chunk: str) -> str:
        """Consume an arbitrary stream delta and emit safe output immediately."""

        if not chunk:
            return ""
        if not self._buffer and "[" not in chunk:
            return chunk

        data = self._buffer + chunk
        self._buffer = ""
        return self._process(data, eof=False)

    def flush(self) -> str:
        """Emit any remaining buffered partial prefix cleanly and reset the buffer."""

        if not self._buffer:
            return ""
        data = self._buffer
        self._buffer = ""
        return self._process(data, eof=True)


__all__ = ["StreamingRehydrator"]
