# Changelog

All notable changes to **AI Airlock** are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [2.0.0] — 2026-12-06

**AI Airlock v2.0.0** is a ground-up commercial release transforming AI Airlock from a v0.1 competition prototype into a production-ready **Transparent Privacy Firewall, Context Compiler & MCP Security Gateway** for AI agents.

### Added

#### Transparent HTTP/SSE LLM Privacy Proxy & Live Ops Console (`src/airlock/v2/proxy/`)
- **Multi-Protocol Proxy:** Full support for OpenAI (`/v1/chat/completions`, `/v1/responses`, `GET /v1/models`) and Anthropic (`/v1/messages`, including `tool_result` blocks and `thinking_delta` streams) across both non-streaming JSON and SSE streams.
- **Chunk-Safe Streaming Re-hydration (`StreamingRehydrator`):** Prefix state machine transparently restores policy-allowed placeholders (`PII`, `INTERNAL_INFRA`, `CUSTOM`) across arbitrary 1–3 character SSE deltas with 100% byte-for-byte integrity and zero secret leakage.
- **Fail-Closed Policy Gates:** Enforces HTTP `403 AIRLOCK_BLOCKED` on policy violations and HTTP `409 AIRLOCK_CONFIRMATION_REQUIRED` (confirmable via `X-Airlock-Confirm: true`) prior to upstream dispatch.
- **Proxy Pro Operations:** Constant-time bearer admin authentication (`--admin-token` via `Authorization: Bearer` or `X-Airlock-Admin-Token`), SSRF-safe exact-host `X-Airlock-Upstream` allowlist, request payload size caps (`413`), active session inspection & instant zeroization (`GET/DELETE /_airlock/sessions`), interactive sanitization sandbox (`POST /_airlock/test-sanitize`), compliance report download (`GET /_airlock/report?format=json|markdown`), and atomic zero-downtime policy hot-reload (`POST /_airlock/reload-policy`).
- **Zero-Dependency Web Ops Console (`/_airlock/ui`):** Dark-mode real-time console with **Monitor**, **Playground**, and **Sessions & Compliance** tabs.

#### High-Speed Security Core & Anti-Obfuscation (`src/airlock/v2/detectors/`, `policy/`, `leak_guard.py`)
- **Secret Detection v2:** 42 vendor/format rules (GitHub, GitLab, AWS, Alibaba Cloud, Tencent Cloud, Stripe, Slack, Discord, Google/GCP, OpenAI, Anthropic, HuggingFace, SendGrid, npm, PyPI, Twilio, Mailgun, Azure Storage, JWT, Bearer, PEM private keys, credentialed DB/HTTP/JDBC/ODBC URLs) plus Shannon entropy analysis and context-aware false-positive filters (zero false positives on passwordless `redis://localhost:6379/0`, Git SHAs, UUIDs, and template placeholders).
- **PII Detection v2:** Checksum-validated Chinese Resident ID (GB 11643), Luhn-validated payment cards, US SSN, Email, CN/US/International phones, IPv6, smart IPv4 (automatically excluding loopback/broadcast/version strings like `1.2.3.4`), and YAML-defined custom enterprise entities.
- **Prompt Injection Defense & Zero-Download Local Semantic Classifier:** Clause-isolated multi-signal injection scorer eliminating v1 cross-line and piggybacked negation bypasses, paired with an optional zero-download pure-Python EN/ZH TF-IDF + Logistic semantic classifier (`--semantic`, `0.133 ms/text`) and `OpenVINOClassifierAdapter`.
- **Adversarial Red-Team Normalization:** Detects and decodes NFKC fullwidth/mathematical alphabets, Cyrillic/Greek homoglyph substitutions, URL `%XX` escapes, JSON `\uXXXX` escapes, Base64 directives, and Unicode zero-width/bidi/soft-hyphen smuggling with 0% FPR on benign multilingual text.
- **Leak Guard v2 & Full Policy Engine:** Leaf-value-only scanning eliminating v1 short-password self-DoS (`DB_PASSWORD=prod`), with all YAML actions (`ALLOW`, `ALLOW_WITH_TRANSFORM`, `REQUIRE_CONFIRMATION`, `BLOCK`) actively enforced.

#### Reversible Vault & Tamper-Evident Audit Chain (`src/airlock/v2/vault/`, `audit/`)
- **Reversible Session Vault (`ReversibleVault` & `VaultManager`):** Consistent session-scoped pseudonymization, strict **one-way Secret lock** (`allow_secrets: false` default), TTL auto-expiry, memory zeroization, and authenticated **AES-256-GCM** persistence (`EncryptedVaultStorage`) with atomic `0600` writes.
- **SHA-256 Audit Hash Chain (`AuditChain`):** Append-only, `fsync`-backed JSONL ledger linking `seq`, `prev_hash`, and `entry_hash` from genesis while scrubbing raw secret values before persistence. Includes `verify_audit_file()` and `generate_compliance_report()` (Markdown & JSON).

#### Real-World Context Compiler & Path-Jailed MCP Gateway (`src/airlock/v2/compiler/`, `mcp_server/`)
- **Repository-Grade Ingestion:** Root and nested `.gitignore` parsing, default noise-directory pruning, expanded sensitive config/key support (`*.env`, `.pem`, `.key`, `Dockerfile`, `id_rsa*`), multi-encoding decoding (UTF-8, UTF-16, GB18030, Latin-1), `O_NOFOLLOW`/`lstat` symlink containment, and structured skip accounting.
- **Drain Log Clustering:** Compresses 10,000-line / 1.54 MB noisy production logs by 99.95% in ~50 ms (`198k lines/s`) while preserving error spikes and 100% of multi-line stack traces.
- **Multi-Round `CaseStore` & MCP Gateway:** Standard MCP JSON-RPC 2.0 / FastMCP stdio gateway exposing `airlock_workspace_overview`, `airlock_analyze`, `airlock_fetch_evidence`, and `airlock_scan` under server-enforced path jailing, round caps, and token budgets.

#### Zero-Friction Developer UX, Benchmark Suite & Commercial Packaging
- **Unified CLI (`airlock` / `ai-airlock` / `airlock-v2`):** Added `wrap`, `init`, `doctor`, `proxy`, `mcp`, `scan` (with incremental SHA-256 `ScanCache`), `analyze`, `benchmark`, `audit verify|report`, and `health`.
- **5-Dimension Commercial Benchmark (`airlock benchmark`):** Reproducible Markdown/JSON red-team & throughput suite covering injection, vendor secrets, PII, Drain log clustering, and 3-char SSE streaming re-hydration.
- **Production Packaging:** Multi-stage non-root `Dockerfile`, hardened `docker-compose.yml` with persistent audit volume and healthchecks, `[docs]` optional dependency extra (`pypdf`, `python-docx`, `openpyxl`), modernized GitHub Actions CI matrix (`ubuntu-latest` / `windows-latest`, Python `3.11` / `3.12`), flagship bilingual documentation (`README.md`, `README_CN.md`), and v2 `docs/deployment.md` + `docs/threat-model.md`.

### Changed
- **Default CLI Entrypoints:** Upgraded package version to `2.0.0`. `airlock`, `ai-airlock`, and `airlock-v2` now route to `airlock.v2.cli:main`. The legacy v0.1 CLI remains accessible via `ai-airlock-v1`.
- **Performance (10x–47x Core Speedup):** Introduced C-level prefilters, anchored matching, and metadata-only `ScanCache`; 45 KB prompt sanitization dropped from `424.5 ms` to `7.05–17.95 ms`, and full repo scans dropped from `13.5 s` to `1,186 ms` cold / `25 ms` warm cached.
- **Repository Cleanup:** Archived historical v0.1 competition specifications, release-candidate evidence, and `SKILL.md` metadata cleanly under `docs/archive/v1-competition/`, and moved legacy PowerShell/metadata contract tests to `tests/legacy/`.

### Security
- Fixed v1 cross-line and single-line piggybacked defensive-negation prompt injection bypasses.
- Fixed v1 `leak_guard` short-password self-DoS on JSON keys.
- Added SSRF protection via strict HTTPS + exact-host allowlisting on `X-Airlock-Upstream`.
- Added constant-time token comparison (`hmac.compare_digest`) for admin endpoints.
- Added symlink escape rejection (`O_NOFOLLOW` + canonical root containment) across both workspace ingestion and the MCP path jail.

---

## [0.1.0] — Archived Competition Prototype

Historical v0.1 release-candidate artifacts (`v0.1.0-rc.1` through `v0.1.0-rc.7`) are preserved verbatim in [`docs/archive/v1-competition/`](docs/archive/v1-competition/).
