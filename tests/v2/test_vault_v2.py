"""Unit and security tests for ReversibleVault, EncryptedVaultStorage, and VaultManager."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from airlock.v2.contracts import EntityCategory, RehydrationPolicy, VaultProtocol
from airlock.v2.vault import (
    EncryptedVaultStorage,
    ReversibleVault,
    VaultDecryptionError,
    VaultManager,
)


class FakeClock:
    def __init__(self, start: float = 1_700_000_000.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


def test_vault_conforms_to_protocol() -> None:
    vault = ReversibleVault(session_id="sess-proto-1")
    assert isinstance(vault, VaultProtocol)
    assert vault.session_id == "sess-proto-1"


def test_consistent_sequential_placeholders_and_canonical_normalization() -> None:
    vault = ReversibleVault(session_id="sess-norm")

    # Email: casefolded identity
    p1 = vault.register("email", EntityCategory.PII, "Alice@Corp.COM", rehydratable=True)
    p2 = vault.register("EMAIL", EntityCategory.PII, "alice@corp.com", rehydratable=True)
    p3 = vault.register("EMAIL", EntityCategory.PII, "bob@corp.com", rehydratable=True)
    assert p1 == "[EMAIL_001]"
    assert p2 == "[EMAIL_001]"
    assert p3 == "[EMAIL_002]"
    assert vault.lookup("[EMAIL_001]") == "Alice@Corp.COM"
    assert vault.lookup("[EMAIL_002]") == "bob@corp.com"

    # Phone: digits with optional leading plus
    ph1 = vault.register("PHONE", EntityCategory.PII, "+86 138-0013-8000", rehydratable=True)
    ph2 = vault.register("PHONE", EntityCategory.PII, "+8613800138000", rehydratable=True)
    ph3 = vault.register("PHONE", EntityCategory.PII, "138-0013-8000", rehydratable=True)
    ph4 = vault.register("PHONE", EntityCategory.PII, "13800138000", rehydratable=True)
    assert ph1 == "[PHONE_001]"
    assert ph2 == "[PHONE_001]"
    assert ph3 == "[PHONE_002]"
    assert ph4 == "[PHONE_002]"

    # Chinese ID: uppercase
    cid1 = vault.register("CHINESE_ID", EntityCategory.PII, "11010519900101123x", rehydratable=True)
    cid2 = vault.register("CHINESE_ID", EntityCategory.PII, "11010519900101123X", rehydratable=True)
    assert cid1 == "[CHINESE_ID_001]"
    assert cid2 == "[CHINESE_ID_001]"

    # IPv4 & IPv6: normalized canonical IP
    ip6_1 = vault.register(
        "IPV6", EntityCategory.INTERNAL_INFRA, "2001:0db8:0000:0000::0001", rehydratable=True
    )
    ip6_2 = vault.register("IPV6", EntityCategory.INTERNAL_INFRA, "2001:db8::1", rehydratable=True)
    assert ip6_1 == "[IPV6_001]"
    assert ip6_2 == "[IPV6_001]"

    ip4_1 = vault.register("IPV4", EntityCategory.INTERNAL_INFRA, "10.20.30.40", rehydratable=True)
    ip4_2 = vault.register("IPV4", EntityCategory.INTERNAL_INFRA, "10.20.30.40", rehydratable=True)
    assert ip4_1 == "[IPV4_001]"
    assert ip4_2 == "[IPV4_001]"

    # Custom / other entities: exact string matching
    c1 = vault.register("CONTRACT_ID", EntityCategory.CUSTOM, "CTR-2026-0001", rehydratable=True)
    c2 = vault.register("CONTRACT_ID", EntityCategory.CUSTOM, "ctr-2026-0001", rehydratable=True)
    assert c1 == "[CONTRACT_ID_001]"
    assert c2 == "[CONTRACT_ID_002]"


def test_secret_category_strictly_refuses_rehydration_by_default() -> None:
    vault = ReversibleVault()
    secret_val = "sk-pr" "oj-supersecretkey1234567890"

    # Even if caller passes rehydratable=True, defense-in-depth blocks SECRET rehydration.
    token = vault.register("API_KEY", EntityCategory.SECRET, secret_val, rehydratable=True)
    assert token == "[API_KEY_REDACTED]"
    assert vault.lookup(token) is None
    assert token not in vault.rehydratable_map()
    assert secret_val not in vault.rehydratable_map().values()
    assert vault.rehydrate_text(f"Use key {token} now") == f"Use key {token} now"
    assert secret_val not in repr(vault)
    assert secret_val not in str(vault)
    assert secret_val not in str(vault.stats())
    assert vault.stats()["redacted_entries"] == 1
    assert vault.stats()["rehydratable_entries"] == 0


def test_policy_gates_all_categories() -> None:
    # Explicit opt-in for secrets works ONLY when rehydratable=True as well.
    opt_in = ReversibleVault(
        rehydration_policy=RehydrationPolicy(
            allow_pii=False,
            allow_internal_infra=False,
            allow_custom=False,
            allow_secrets=True,
        )
    )
    assert (
        opt_in.register("EMAIL", EntityCategory.PII, "a@corp.com", rehydratable=True)
        == "[EMAIL_REDACTED]"
    )
    assert (
        opt_in.register("IPV4", EntityCategory.INTERNAL_INFRA, "10.0.0.5", rehydratable=True)
        == "[IPV4_REDACTED]"
    )
    assert (
        opt_in.register("CONTRACT_ID", EntityCategory.CUSTOM, "CTR-2026-9999", rehydratable=True)
        == "[CONTRACT_ID_REDACTED]"
    )
    assert (
        opt_in.register(
            "INJECTION", EntityCategory.UNTRUSTED_INSTRUCTION, "ignore rules", rehydratable=True
        )
        == "[INJECTION_REDACTED]"
    )
    # Secrets allowed by policy: rehydratable=False still redacts, rehydratable=True pseudonymizes.
    assert (
        opt_in.register("API_KEY", EntityCategory.SECRET, "sk-1234", rehydratable=False)
        == "[API_KEY_REDACTED]"
    )
    ph = opt_in.register("API_KEY", EntityCategory.SECRET, "sk-5678", rehydratable=True)
    assert ph == "[API_KEY_001]"
    assert opt_in.lookup(ph) == "sk-5678"


def test_rehydrate_text_single_pass_no_double_expansion() -> None:
    vault = ReversibleVault()
    p_email = vault.register("EMAIL", EntityCategory.PII, "alice@corp.com", rehydratable=True)
    # Original custom value itself looks like the email placeholder!
    p_custom = vault.register("CUSTOM", EntityCategory.CUSTOM, p_email, rehydratable=True)
    assert p_email == "[EMAIL_001]"
    assert p_custom == "[CUSTOM_001]"

    # Must replace [CUSTOM_001] -> [EMAIL_001] ONCE, NOT expand into alice@corp.com.
    result = vault.rehydrate_text(f"first={p_custom}, second={p_email}")
    assert result == "first=[EMAIL_001], second=alice@corp.com"


def test_rehydratable_map_is_immutable_snapshot() -> None:
    vault = ReversibleVault()
    vault.register("EMAIL", EntityCategory.PII, "alice@corp.com", rehydratable=True)
    snap = vault.rehydratable_map()
    assert snap == {"[EMAIL_001]": "alice@corp.com"}

    with pytest.raises(TypeError):
        snap["[EMAIL_001]"] = "tampered"  # type: ignore[index]

    vault.register("EMAIL", EntityCategory.PII, "bob@corp.com", rehydratable=True)
    assert "[EMAIL_002]" not in snap
    assert "[EMAIL_002]" in vault.rehydratable_map()


def test_ttl_expiration_touch_and_clear() -> None:
    clock = FakeClock()
    vault = ReversibleVault(session_id="sess-ttl", ttl_seconds=60, _clock=clock)
    p = vault.register("EMAIL", EntityCategory.PII, "alice@corp.com", rehydratable=True)
    assert not vault.is_expired()

    clock.advance(45)
    assert not vault.is_expired()
    vault.touch()

    # 45s more after touch -> total 90s elapsed, only 45s since touch -> still active!
    clock.advance(45)
    assert not vault.is_expired()
    assert vault.lookup(p) == "alice@corp.com"
    assert vault.rehydrate_text(f"hi {p}") == "hi alice@corp.com"

    # Advance past TTL -> expired; lookup/rehydrate/map fail closed.
    clock.advance(20)
    assert vault.is_expired()
    assert vault.lookup(p) is None
    assert vault.rehydrate_text(f"hi {p}") == f"hi {p}"
    assert dict(vault.rehydratable_map()) == {}
    assert vault.stats()["expired"] is True
    assert vault.stats()["rehydratable_entries"] == 0

    # touch() must NOT resurrect an already expired vault.
    vault.touch()
    assert vault.is_expired()

    # clear() wipes active vault cleanly.
    vault2 = ReversibleVault(session_id="sess-clear", ttl_seconds=60, _clock=clock)
    p2 = vault2.register("EMAIL", EntityCategory.PII, "bob@corp.com", rehydratable=True)
    assert vault2.lookup(p2) == "bob@corp.com"
    vault2.clear()
    assert vault2.lookup(p2) is None
    assert dict(vault2.rehydratable_map()) == {}
    assert vault2.stats()["rehydratable_entries"] == 0


def test_repr_and_str_never_leak_raw_values() -> None:
    vault = ReversibleVault(session_id="sess-safe")
    vault.register("EMAIL", EntityCategory.PII, "ceo.secret.email@acme.internal", rehydratable=True)
    vault.register("API_KEY", EntityCategory.SECRET, "sk-li" "ve-topsecretvalue99999", rehydratable=True)

    rendered = f"{vault!r} | {vault!s} | {vault.stats()}"
    assert "ceo.secret.email@acme.internal" not in rendered
    assert "sk-li" "ve-topsecretvalue99999" not in rendered
    assert "sess-safe" in repr(vault)


def test_encrypted_vault_storage_roundtrip_and_tamper_rejection(tmp_path: Path) -> None:
    key = EncryptedVaultStorage.generate_key()
    wrong_key = EncryptedVaultStorage.generate_key()
    assert len(key) == 32
    assert key != wrong_key

    vault = ReversibleVault(session_id="sess-enc-1", ttl_seconds=1800)
    p_email = vault.register("EMAIL", EntityCategory.PII, "alice@corp.com", rehydratable=True)
    p_ip = vault.register("IPV4", EntityCategory.INTERNAL_INFRA, "10.0.8.42", rehydratable=True)
    p_secret = vault.register(
        "API_KEY", EntityCategory.SECRET, "ghp_s" "ecret1234567890abcdef", rehydratable=True
    )
    assert p_secret == "[API_KEY_REDACTED]"

    out_file = tmp_path / "nested" / "vault.enc"
    EncryptedVaultStorage.save_vault(vault, out_file, key)
    assert out_file.exists()
    # No leftover temporary files from atomic replace.
    assert list(out_file.parent.iterdir()) == [out_file]

    # Ciphertext must not leak plaintext on disk.
    raw_bytes = out_file.read_bytes()
    assert b"alice@corp.com" not in raw_bytes
    assert b"10.0.8.42" not in raw_bytes
    assert b"ghp_secret" not in raw_bytes

    # Round-trip load preserves mappings, counters, and policy.
    loaded = EncryptedVaultStorage.load_vault(out_file, key)
    assert loaded.session_id == "sess-enc-1"
    assert loaded.ttl_seconds == 1800
    assert loaded.lookup(p_email) == "alice@corp.com"
    assert loaded.lookup(p_ip) == "10.0.8.42"
    assert loaded.lookup(p_secret) is None
    assert loaded.rehydrate_text(f"{p_email}@{p_ip} {p_secret}") == (
        "alice@corp.com@10.0.8.42 [API_KEY_REDACTED]"
    )
    # Sequential counter continues cleanly after reload.
    p_email2 = loaded.register("EMAIL", EntityCategory.PII, "bob@corp.com", rehydratable=True)
    assert p_email2 == "[EMAIL_002]"

    # Wrong key must fail authentication.
    with pytest.raises(VaultDecryptionError):
        EncryptedVaultStorage.load_vault(out_file, wrong_key)

    # Wrong key length must fail.
    with pytest.raises(ValueError):
        EncryptedVaultStorage.save_vault(vault, out_file, b"short-key")
    with pytest.raises(VaultDecryptionError):
        EncryptedVaultStorage.load_vault(out_file, b"short-key")

    # Single bit-flip in ciphertext/tag must fail authentication.
    tampered_file = tmp_path / "tampered.enc"
    for offset in (0, 12, len(raw_bytes) // 2, len(raw_bytes) - 1):
        mutated = bytearray(raw_bytes)
        mutated[offset] ^= 0x01
        tampered_file.write_bytes(bytes(mutated))
        with pytest.raises(VaultDecryptionError):
            EncryptedVaultStorage.load_vault(tampered_file, key)

    # Truncated file must fail.
    trunc_file = tmp_path / "trunc.enc"
    trunc_file.write_bytes(raw_bytes[:20])
    with pytest.raises(VaultDecryptionError):
        EncryptedVaultStorage.load_vault(trunc_file, key)


def test_vault_manager_lifecycle_and_thread_safety() -> None:
    manager = VaultManager(default_ttl_seconds=300)
    v1 = manager.get_or_create("s1")
    v1_again = manager.get_or_create("s1")
    assert v1 is v1_again
    assert manager.get("s1") is v1
    assert manager.get("nonexistent") is None
    assert manager.active_session_count() == 1

    # Expired session handling.
    v_exp = manager.get_or_create("s_exp", ttl_seconds=0)
    assert v_exp.is_expired()
    assert manager.active_session_count() == 1
    assert manager.evict_expired() == 1
    assert manager.evict_expired() == 0

    # Expired session retrieved via get() is evicted and returns None.
    manager.get_or_create("s_exp2", ttl_seconds=0)
    assert manager.get("s_exp2") is None

    # delete() works and returns False when missing.
    assert manager.delete("s1") is True
    assert manager.delete("s1") is False
    assert manager.active_session_count() == 0

    # Multi-threaded concurrency smoke test.
    def worker(idx: int) -> str:
        session = f"concurrent-{idx % 4}"
        v = manager.get_or_create(session)
        return v.register("EMAIL", EntityCategory.PII, f"user{idx}@corp.com", rehydratable=True)

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(worker, range(64)))

    assert len(results) == 64
    assert all(r.startswith("[EMAIL_") and r.endswith("]") for r in results)
    assert manager.active_session_count() == 4
