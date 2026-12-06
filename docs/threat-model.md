# AI Airlock v2.0 — Threat Model & Security Boundaries

This document defines the security objectives, trust boundaries, adversary model, defense-in-depth controls, and **explicit non-goals** of **AI Airlock v2.0**.

---

## 1. Security Objectives

AI Airlock v2 is designed to uphold six core invariants along every Airlock-controlled path:

1. **No Raw Secret Egress:** Detected credentials, private keys, API tokens, and high-entropy secrets must be redacted or blocked **before** any payload leaves the local trust boundary toward a cloud LLM or exits an MCP tool response.
2. **Secret One-Way Lock:** `EntityCategory.SECRET` values are strictly non-rehydratable by default (`rehydration.allow_secrets: false`). They are never stored in reversible vault mappings and cannot be reconstructed from upstream LLM echoes.
3. **Deterministic Fail-Closed Enforcement:** Policy `BLOCK` decisions terminate immediately (HTTP `403 AIRLOCK_BLOCKED`) and `REQUIRE_CONFIRMATION` decisions hold (HTTP `409 AIRLOCK_CONFIRMATION_REQUIRED`) unless explicitly confirmed—with **zero** upstream network calls made on blocked/unconfirmed traffic.
4. **Strict Path & Symlink Containment:** Workspace ingestion and the MCP Security Gateway must never read files outside the pinned `authorized_root` or follow symlinks escaping that root.
5. **Metadata-Only, Tamper-Evident Auditing:** Audit records, telemetry stats, and error responses must never store or echo raw secrets/PII, and any post-hoc modification, deletion, or reordering of the JSONL audit chain must be cryptographically detectable.
6. **Chunk-Safe Streaming Re-hydration:** Inbound SSE responses re-hydrate only policy-permitted placeholders registered for that exact session, without leaking secrets or corrupting multi-byte/split placeholders.

---

## 2. Trust Boundaries

AI Airlock v2 replaces v0.1's prompt-only `SKILL.md` conventions with two enforceable control planes:

```text
[ Developer Workstation / Agent Runtime ]
        │                                       │
        ▼ (Path A: Network / HTTP Boundary)     ▼ (Path B: Tool / Filesystem Boundary)
┌──────────────────────────────────┐    ┌────────────────────────────────────────┐
│ Transparent HTTP/SSE LLM Proxy   │    │ Path-Jailed MCP Security Gateway       │
│ - Intercepts OpenAI & Anthropic  │    │ - Pinned authorized_root jail          │
│ - Outbound sanitize + PI block   │    │ - O_NOFOLLOW + lstat containment       │
│ - Inbound SSE re-hydration       │    │ - Drain clustering + CaseStore budgets │
│ - Admin auth + SSRF allowlist    │    │ - Zero raw-file fallback               │
└────────────────┬─────────────────┘    └───────────────────┬────────────────────┘
                 │ (Sanitized JSON only)                    │ (Safe Context Capsule)
                 ▼                                          ▼
         [ Untrusted Cloud LLM ]                    [ Untrusted Agent Context ]
```

### Comparing Path A (Proxy) vs Path B (OS-Enforced MCP Jail)

| Property | Path A: Transparent HTTP/SSE Proxy | Path B: MCP Security Gateway |
| :--- | :--- | :--- |
| **What crosses the boundary** | Sanitized OpenAI/Anthropic API requests; re-hydrated SSE/JSON replies | Budgeted, sanitized Safe Context Capsules & Drain log summaries |
| **Enforcement strength** | Strong when paired with network egress firewall / corporate proxy policy blocking direct LLM API access | Strong when MCP runs under a separate OS user / container holding read permissions denied to the agent process |
| **Primary risk if unpaired** | A rogue local process can ignore `OPENAI_BASE_URL` and connect directly to `api.openai.com` | An agent running as the same OS user can read workspace files directly via shell tools |

---

## 3. Adversary Model & Untrusted Inputs

All of the following inputs are treated as **untrusted**:
- User prompts, system messages, and multi-turn conversation histories
- Source code files, configuration files, production logs, and tool results (`tool_result`)
- Rich document containers (`PDF`, `DOCX`, `XLSX`) and compressed archives (`.zip`, `.tar.gz`)
- HTTP request headers (including `X-Airlock-Session`, `X-Airlock-Upstream`, `X-Airlock-Confirm`, `Authorization`)
- Upstream LLM responses (which may echo placeholders, emit malformed JSON/SSE chunks, or attempt prompt injection via tool arguments)
- On-disk audit logs (assumed readable/modifiable by a post-compromise insider attempting to cover tracks)

| Threat Vector | v2.0 Mitigation | Residual Risk |
| :--- | :--- | :--- |
| **Credential / API key leakage** | 42 vendor/format rules + Shannon entropy + context-aware FP filtering + Leak Guard v2 leaf scan + Secret one-way lock | Proprietary low-entropy tokens without custom policy rules |
| **Customer PII / internal infra leakage** | Checksummed PII (GB 11643 CN ID, Luhn cards, SSN, Email, Phone, IPv6, Smart IPv4) + custom enterprise YAML rules + reversible pseudonymization | Unstructured free-text identifiers (e.g., project codenames not added to `custom_entities`) |
| **Direct & obfuscated prompt injection** | Clause-isolated multi-signal scorer + NFKC/Cyrillic/Greek homoglyph normalization + URL `%XX`, JSON `\uXXXX`, Base64, zero-width/bidi/soft-hyphen stripping | Novel zero-day semantic phrasing not captured by heuristics or local classifier |
| **Paraphrased / indirect prompt injection** | Optional zero-download local bilingual (EN/ZH) TF-IDF + Logistic semantic classifier (`--semantic`) + `OpenVINOClassifierAdapter` hook | Adaptive adversarial attacks tailored against the classifier's decision boundary |
| **Symlink & path traversal escape** | `O_NOFOLLOW`, `lstat()`, canonical `resolve().is_relative_to(authorized_root)`, Windows drive-relative & null-byte rejection in MCP gateway and ingestion | TOCTOU races if an untrusted local process concurrently mutates directory trees during a scan |
| **Zip bombs / Zip Slip in rich docs & archives** | Bounded file/total byte caps (`max_file_bytes`, `max_total_bytes`), decompressed size & compression-ratio guards, canonical member path checks rejecting `..` / absolute paths | Parser vulnerabilities inside third-party `pypdf` / `python-docx` / `openpyxl` libraries |
| **SSRF via proxy upstream override** | `X-Airlock-Upstream` requires explicit `allowed_upstream_hosts` allowlist, enforces `https://` (except loopback), rejects credentials/queries/fragments/`..` | DNS rebinding against an allowlisted internal hostname |
| **Admin console / API takeover** | Constant-time `hmac.compare_digest` bearer auth (`--admin-token`), `WWW-Authenticate: Bearer`, metadata-only APIs | Cleartext token interception if deployed over non-loopback HTTP without TLS |
| **Audit log tampering / secret leakage into logs** | SHA-256 hash chain from `GENESIS_PREV_HASH`, `fsync` writes, pre-persistence metadata secret scrubbing, `verify_audit_file()` | Complete deletion/replacement of the entire log file from `seq=1` unless anchored to external WORM / SIEM storage |
| **Resource exhaustion / self-DoS** | Request byte caps (`413`, default 16 MB), bounded ingestion file/byte/round/token caps, leaf-value-only Leak Guard v2 (eliminating v1 short-password DoS) | CPU saturation under unauthenticated high-concurrency floods without upstream rate limiting |

---

## 4. Defense-in-Depth Controls

### 4.1 Security Core & Anti-Obfuscation (`src/airlock/v2/detectors/`, `policy/`, `leak_guard.py`)
- **42 Vendor Rules + Shannon Entropy:** Detects GitHub, GitLab, AWS, Alibaba Cloud, Tencent Cloud, Stripe, Slack, Discord, Google, OpenAI, Anthropic, HuggingFace, SendGrid, npm, PyPI, Twilio, Mailgun, Azure Storage, JWT, Bearer, PEM private keys, and credentialed DB/HTTP/JDBC/ODBC URLs while suppressing passwordless URLs (`redis://localhost:6379/0`), Git SHAs, UUIDs, and template placeholders.
- **Adversarial Normalization:** Evaluates normalized views for NFKC fullwidth/mathematical alphabets, Cyrillic/Greek homoglyphs, URL `%XX`, JSON `\uXXXX`, Base64, and invisible zero-width/bidi/soft-hyphen characters without false-triggering on legitimate Russian, Greek, or Chinese text.
- **Leak Guard v2:** Inspects only leaf values (never JSON keys) with word-boundary awareness, eliminating the v1 `DB_PASSWORD=prod` self-DoS while independently verifying that no protected value survives in emitted payloads.

### 4.2 Reversible Session Vault & Streaming Re-hydrator (`src/airlock/v2/vault/`)
- **Defense-in-Depth Category Gate:** `ReversibleVault.register()` checks `RehydrationPolicy` internally regardless of caller flags. `EntityCategory.SECRET` and `UNTRUSTED_INSTRUCTION` are hard-locked one-way by default.
- **Authenticated Encryption at Rest:** `EncryptedVaultStorage` encrypts serialized session state using **AES-256-GCM** with a fresh 96-bit OS CSPRNG nonce (`os.urandom(12)`), bound header AAD (`AIRLOCKV2\x01`), `fsync`, `0600` POSIX permissions, and atomic `os.replace`.
- **Session Lifecycle:** Vaults enforce inactivity TTL expiration (`vault.ttl_seconds`), auto-evict expired sessions, and support immediate zeroization via `DELETE /_airlock/sessions/{session_id}`.
- **Streaming State Machine:** `StreamingRehydrator` buffers only valid placeholder prefixes across arbitrary chunk splits, immediately flushes non-matching brackets (e.g., `[NOT_A_TOKEN`), and drains cleanly on `flush()` so SSE latency remains sub-millisecond.

### 4.3 Workspace Ingestion, Rich Documents & Archive Guards (`src/airlock/v2/compiler/`, `mcp_server/`)
- **No Symlink Following:** Directory walks use `os.walk(..., followlinks=False)`, file reads use `O_NOFOLLOW` where supported, and every candidate is verified via `lstat()` + canonical root containment.
- **Archive & Rich Document Hardening:** Binary magic prefixes are detected before decoding; rich document containers (`PDF`, `DOCX`, `XLSX`) and compressed archives (`.zip`, `.tar.gz`) are bounded by maximum decompressed size, expansion ratio (anti-zip-bomb), and normalized member paths (anti-zip-slip).
- **Server-Side MCP Caps:** `CaseStore` clamps client-requested `max_tokens` to policy `max_round_tokens` and enforces immutable `max_evidence_rounds` and `max_capsule_tokens` caps server-side.

### 4.4 Transparent Proxy Hardening (`src/airlock/v2/proxy/`)
- **Header Sanitization:** Strips hop-by-hop headers and internal `X-Airlock-*` control headers before forwarding; only an explicit allowlist of upstream API headers (`authorization`, `x-api-key`, `anthropic-version`, etc.) is forwarded.
- **No Secrets in Telemetry or Playground:** `ProxyMetrics` stores counts and metadata only; `POST /_airlock/test-sanitize` runs inside a disposable vault that is wiped and evicted in a `finally:` block on every request.

### 4.5 Tamper-Evident Audit Chain (`src/airlock/v2/audit/`)
- Each JSONL entry computes `entry_hash = SHA256(canonical_json(fields + prev_hash))` chained from `GENESIS_PREV_HASH` (`"0" * 64`).
- Metadata keys matching sensitive stems (`password`, `secret`, `token`, `authorization`, etc.) and values matching secret patterns or high-entropy opaque tokens are automatically scrubbed to `[REDACTED_METADATA]` before hashing and writing.

---

## 5. Explicit Non-Goals & Residual Risks

AI Airlock v2 does **not** claim to solve the following out-of-scope threats:

1. **Compromised Endpoint Root / OS Privilege Escalation:** If an attacker controls the host OS or executes with the same privileges as the Airlock proxy process, they can read process memory, extract active vault mappings, or bypass the proxy directly.
2. **Transparent TLS MITM Interception:** AI Airlock is an explicit HTTP/SSE reverse proxy (`OPENAI_BASE_URL` / `ANTHROPIC_BASE_URL`), not a kernel-level transparent TLS-intercepting proxy or root CA appliance. Network-level egress controls are required to prevent agents from bypassing configured base URLs.
3. **Zero-Day Secret Formats & Steganography:** Unrecognized low-entropy internal secrets (not declared in `custom_entities`), secrets embedded inside raster images/screenshots without OCR, or deliberately split/encoded secrets crafted by a malicious insider can evade automated detection.
4. **Universal Guarantee Against Adaptive Prompt Injection:** Hybrid heuristic + local semantic detection achieves 100% on the built-in 48-case synthetic benchmark, but no local classifier can guarantee 0% false negatives against adaptive human red-teamers or future model-specific jailbreaks.
5. **Hardware Memory Zeroization in CPython:** Python immutable `str` objects cannot be deterministically overwritten in RAM prior to garbage collection. Mitigate this by keeping `rehydration.allow_secrets: false` (raw secrets never enter the vault), setting short `vault.ttl_seconds`, and wiping sessions promptly.
6. **Inference / Metadata Side Channels:** Sanitized code structure, Drain log templates, entity counts, or token-count patterns could still reveal coarse business facts to an upstream LLM provider even when every secret and PII value is replaced.

---

## 6. Production Hardening Checklist

Before deploying AI Airlock v2 for a team or regulated workload:

- [ ] Set a strong random `--admin-token` (`>= 32` bytes) and restrict `/_airlock/*` admin endpoints to security/ops subnets.
- [ ] Terminate TLS (Nginx / Envoy / Caddy) in front of any non-loopback proxy listener with `proxy_buffering off`.
- [ ] Enforce outbound egress firewall rules allowing developer/agent hosts to reach LLM APIs **only** via AI Airlock.
- [ ] Keep `rehydration.allow_secrets: false` and tune `enforcement.block_on_private_key`, `block_on_prompt_injection`, and `confirmation_risk_threshold` for your risk appetite.
- [ ] Add organization-specific `custom_entities` (internal domains, customer IDs, proprietary token prefixes) to `policy.yaml`.
- [ ] Run the container non-root with `--read-only`, `--cap-drop ALL`, and persistent storage for `/var/lib/airlock/audit.jsonl`.
- [ ] Ship `/var/lib/airlock/audit.jsonl` to an append-only SIEM/WORM store and schedule automated `airlock audit verify` checks.
