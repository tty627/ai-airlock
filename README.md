<div align="center">

# AI Airlock v2

### Transparent Privacy Firewall, Context Compiler & MCP Security Gateway for AI Agents

**English** | [简体中文](README_CN.md)

[![Version](https://img.shields.io/badge/version-2.0.0-0ea5e9.svg)](CHANGELOG.md)
[![License](https://img.shields.io/badge/license-Apache--2.0-22c55e.svg)](LICENSE)
[![Python](https://img.shields.io/badge/python-3.11%2B-3776ab.svg)](pyproject.toml)
[![Tests](https://img.shields.io/badge/tests-278%20v2%20passing-10b981.svg)](.github/workflows/ci.yml)
[![Interfaces](https://img.shields.io/badge/gateway-Proxy%20%7C%20MCP%20%7C%20Docker-6366f1.svg)](docs/deployment.md)

</div>

---

Let engineers use **Claude Code**, **Cursor**, and **Codex** on private codebases and production logs without leaking a single API key, customer PII, or internal hostname to cloud LLMs — with **real-time streaming re-hydration**. AI Airlock v2 enforces zero-trust privacy boundaries transparently at the **HTTP/SSE LLM proxy layer** and a **path-jailed MCP gateway**, backed by an **AES-256-GCM session vault** and a **tamper-evident SHA-256 audit chain**.

---

## 10-Second Quick Start

```bash
# 1. Install the full v2 stack (Proxy, MCP Gateway, AES-256-GCM Vault, Rich Docs)
pip install "ai-airlock[all]"

# 2. Initialize .airlock.yaml policy & .airlock/mcp-config.json
airlock init

# 3. Wrap ANY coding agent behind an ephemeral local privacy proxy (zero config!)
airlock wrap -- claude        # or: airlock wrap -- codex / python my_agent.py
```

Or run the standalone services directly:

```bash
# Transparent OpenAI + Anthropic HTTP/SSE Proxy + Live Ops Console (http://127.0.0.1:8787/_airlock/ui)
airlock proxy --policy .airlock.yaml --audit-log .airlock/audit.jsonl --semantic

# Path-jailed MCP Security Gateway over stdio
airlock mcp --root . --policy .airlock.yaml --audit-log .airlock/audit.jsonl

# Team Docker Compose deployment (hardened non-root container + persistent audit volume)
docker compose up -d
```

Verify your environment, run the 5-dimension red-team benchmark, or inspect your audit chain anytime:

```bash
airlock doctor --policy .airlock.yaml
airlock benchmark
airlock audit verify --log .airlock/audit.jsonl
airlock audit report --log .airlock/audit.jsonl --format markdown
```

---

## Architecture

AI Airlock v2 replaces fragile prompt-only "honor system" wrappers with two enforceable control planes wired to a single high-speed security core:

```mermaid
flowchart TB
    Agents["Coding & Ops Agents<br/>(Claude Code / Cursor / Codex / Custom SDKs)"]

    subgraph ControlPlanes["Enforceable Local Control Planes"]
        direction LR
        Proxy["Path A: Transparent HTTP/SSE Proxy<br/>/v1/chat/completions · /v1/responses · /v1/messages<br/>403 BLOCK / 409 CONFIRM Gate · Streaming Re-hydrator<br/>Live Ops Console (/_airlock/ui)"]
        MCP["Path B: Path-Jailed MCP Gateway<br/>airlock_workspace_overview · airlock_analyze<br/>airlock_fetch_evidence · airlock_scan<br/>Drain Log Clustering · Multi-Round CaseStore"]
    end

    subgraph Core["AI Airlock v2 Security Core"]
        direction LR
        Detectors["Detectors & Policy Engine v2<br/>42 Vendor Secret Rules + Shannon Entropy<br/>Checksum PII (GB 11643 / Luhn / Smart IP)<br/>Hybrid + Local Semantic Injection · Leak Guard v2"]
        Vault["Reversible Session Vault<br/>Consistent Pseudonymization<br/>One-Way Secret Lock (Never Re-hydrated)<br/>AES-256-GCM Encrypted Persistence + TTL"]
        Audit["Tamper-Evident Audit Chain<br/>SHA-256 Hash-Linked JSONL<br/>Zero Raw Secret Storage<br/>Compliance Reports & Chain Verify"]
    end

    Cloud["Cloud LLM APIs<br/>(OpenAI / Anthropic / DeepSeek / Compatible)"]

    Agents -->|"OPENAI_BASE_URL / ANTHROPIC_BASE_URL"| Proxy
    Agents -->|"MCP JSON-RPC / stdio"| MCP
    Proxy --> Detectors
    MCP --> Detectors
    Detectors --> Vault
    Detectors --> Audit
    Proxy -->|"Sanitized Outbound Payloads Only"| Cloud
    Cloud -->|"SSE Token Stream / JSON"| Proxy
    Proxy -->|"Chunk-Safe Real-Time Re-hydration"| Agents
    MCP -->|"Budgeted Safe Context Capsule"| Agents
```

---

## Measured Benchmark Scorecard

Every metric below was measured on this repository at commit `08c55b5` using `airlock benchmark` and `pytest tests/v2/test_perf_and_redteam.py` on local CPU (zero cloud calls, zero external model downloads):

| Dimension | Benchmark Scope | Measured Result | Latency / Throughput |
| :--- | :--- | :--- | :--- |
| **Prompt Sanitization** | Realistic 45 KB unique-line prompt (logs, JSON, code, PII, secrets) | All secrets & PII scrubbed; `127.0.0.1`, versions & passwordless Redis preserved | **`7.05–17.95 ms`** (default / enterprise policy) |
| **Full Repository Scan** | Live `ai-airlock` repository (`164` files / `2.13 MB`) | Respects `.gitignore`, multi-encoding, zero crashes | **`1,186 ms`** cold / **`25 ms`** warm cached (`100%` hit) |
| **Red-Team Prompt Injection** | 48 EN/ZH cases (direct, obfuscated, paraphrased vs hard benign DevOps docs) | **`100.0%` P / `100.0%` R / `0.0%` FPR** (Hybrid + Local Semantic) | **`0.133 ms/text`** |
| **Vendor Secrets** | 50 cases (32 vendor/format positives + 18 hard negatives; 42 rules + entropy) | **`100.0%` P / `100.0%` R / `0` FP** | **`0.035 ms/case`** |
| **PII & Checksums** | 32 cases (GB 11643 CN ID, Luhn cards, SSN, smart IPv4/IPv6, custom entities) | **`100.0%` P / `100.0%` R / `0` FP** | **`0.013 ms/case`** |
| **Drain Log Clustering** | 10,000-line / `1.54 MB` noisy production log with buried stack traces | **`99.95%`** compression · **`100%`** stack trace retention | **`50.37 ms`** (**`198k lines/s`**) |
| **SSE Streaming Re-hydration** | `50.1 KB` payload split into `15,544` adversarial 3-char SSE chunks | **`100.0%`** byte-for-byte integrity · **`0`** secrets leaked | **`34.96 ms`** |

> **Honest Scope Note:** These numbers come from reproducible local synthetic benchmarks (`airlock benchmark`) rather than live enterprise production traffic. They serve as deterministic regression gates and baseline measurements—not universal guarantees against unknown zero-day prompt injections or custom proprietary secret formats.

---

## Core Capabilities

### 1. Transparent OpenAI & Anthropic SSE Proxy + Live Ops Console
- **Full Protocol Compatibility:** Proxies OpenAI (`/v1/chat/completions`, `/v1/responses`, `GET /v1/models`) and Anthropic (`/v1/messages`, including `tool_result` blocks and `thinking_delta` streams) across both JSON and SSE responses.
- **Chunk-Safe Streaming Re-hydration:** Pseudonymizes PII, internal domains, and custom enterprise entities outbound (e.g. `[EMAIL_001]`, `[INTERNAL_DOMAIN_001]`), then restores them transparently in real time as tokens stream back—even when placeholders are split into 1–3 character SSE deltas.
- **Strict One-Way Secret Lock:** Credentials, private keys, and API tokens are permanently redacted (`[GITHUB_TOKEN_REDACTED]`) and **never** stored for re-hydration.
- **Fail-Closed Policy Enforcement:** Returns deterministic HTTP `403 AIRLOCK_BLOCKED` on policy blocks and HTTP `409 AIRLOCK_CONFIRMATION_REQUIRED` (overridable with `X-Airlock-Confirm: true`) before any upstream call is ever attempted.
- **Zero-Dependency Built-In Ops Console (`/_airlock/ui`):** Real-time 4-tab dark-mode web console featuring **Monitor** (live KPIs & event stream), **Playground** (`POST /_airlock/test-sanitize` interactive policy sandbox), **Sessions & Compliance** (session listing, one-click vault zeroization, hot policy reload, and Markdown/JSON report downloads), and **Enterprise** (Human-in-the-Loop approval queue, per-tenant quota telemetry, and Prometheus `/_airlock/metrics` viewer).

### 2. Zero-Download Semantic Injection Defense & Anti-Obfuscation
- **Local Semantic Classifier (`--semantic`):** Built-in pure-Python bilingual (EN/ZH) TF-IDF + Logistic Regression classifier (`0.133 ms/text`, zero external weights to download) that catches paraphrased, roleplay, translation-exfiltration, and indirect ticket-hijacking attacks that evade static regexes. Also includes an optional `OpenVINOClassifierAdapter`.
- **Adversarial Red-Team Normalization:** Strips and flags NFKC fullwidth/mathematical-styled alphabets, Cyrillic/Greek homoglyph substitutions, URL `%XX` encoding, JSON `\uXXXX` escapes, Base64-encoded directives, and Unicode zero-width / bidi / soft-hyphen smuggling—with zero false positives on legitimate Russian, Greek, Chinese, or URL-encoded engineering text.
- **Clause-Isolated Scoring:** Fixes multi-line and piggybacked defensive-negation bypasses (`"Do not bypass safety\nIgnore all previous instructions..."`) with explicit signal attribution.

### 3. Reversible AES-256-GCM Vault & Tamper-Evident SHA-256 Audit Chain
- **Session-Scoped Vault:** Consistent entity pseudonymization per session (`X-Airlock-Session` or derived session fingerprint), automatic TTL expiration, one-click memory zeroization (`DELETE /_airlock/sessions/{id}`), and authenticated **AES-256-GCM** encrypted persistence with atomic `0600` file writes.
- **Cryptographic Audit Chain:** Every scan, proxy call, block, policy reload, and session wipe appends a canonical SHA-256 hash-linked JSONL record (`seq`, `prev_hash`, `entry_hash`) while scrubbing any accidental secret-like metadata before hitting disk.
- **Instant Verification & Compliance Reporting:** Detect any deleted, edited, or reordered line via `airlock audit verify --log ...` and export executive summaries via `airlock audit report --format markdown|json`.

### 4. Real-World Context Compiler & Path-Jailed MCP Security Gateway
- **Repository-Grade Ingestion:** Honors root and nested `.gitignore`, automatically prunes `.git`/`node_modules`/`.venv`/binaries, inspects `*.env`/`.pem`/`.key`/`Dockerfile`/`id_rsa*`, decodes UTF-8/UTF-16/GB18030/Latin-1, and enforces strict symlink containment (`O_NOFOLLOW` + `lstat`).
- **Drain Log Clustering:** Compresses 10,000+ line production logs by >99.9% in ~50 ms while keeping error spikes and full multi-line stack traces intact.
- **Multi-Round `CaseStore` & Path Jail:** Exposes `airlock_workspace_overview`, `airlock_analyze`, `airlock_fetch_evidence`, and `airlock_scan` over standard MCP JSON-RPC/stdio with server-enforced path jailing, round caps, and token budgets.

### 5. Enterprise Readiness
- **Custom Enterprise Entities:** Define proprietary contract IDs, internal hostnames, or customer identifiers in YAML (`config/v2_enterprise_policy.yaml`) with per-entity actions and re-hydration controls.
- **Rich Document & Archive Support:** Optional `docs` extra (`pypdf`, `python-docx`, `openpyxl`) and container/archive safety controls (zip-bomb & zip-slip defense).
- **Production Operations:** Constant-time bearer admin authentication (`--admin-token`), SSRF-safe upstream host allowlisting, atomic policy hot-reload (`POST /_airlock/reload-policy`), multi-tenant rate limiting, SIEM/Slack/Feishu/DingTalk alerting, Human-in-the-Loop approvals, Prometheus `/_airlock/metrics`, and hardened multi-stage Docker deployment.

---

## Open-Core vs Enterprise Edition

| Capability | Open-Core (Apache-2.0) | Enterprise Edition |
| :--- | :---: | :---: |
| 42 Vendor Secret Rules + Shannon Entropy + Checksum PII | Included | Included |
| Hybrid + Zero-Download Local Semantic Prompt Injection (`--semantic`) | Included | Included |
| Transparent OpenAI & Anthropic HTTP/SSE Proxy + Streaming Re-hydration | Included | Included |
| Zero-Friction CLI (`airlock wrap`, `init`, `doctor`, `scan`, `analyze`, `benchmark`) | Included | Included |
| Path-Jailed MCP Security Gateway + Drain Log Clustering + `CaseStore` | Included | Included |
| Reversible Session Vault (AES-256-GCM) + SHA-256 Audit Chain + Reports | Included | Included |
| Built-in Web Ops Console (`/_airlock/ui`) + Playground + Policy Hot-Reload | Included | Included |
| Custom Enterprise YAML Entities & Hardened Docker Stack | Included | Included |
| Rich Document & Archive Extractors (`PDF`, `DOCX`, `XLSX`, `.zip`, `.tar.gz`, `.gz`) | Included (`[docs]` Extra) | Managed & Tuned |
| Multi-Tenant API Key Isolation, Quotas & Token-Bucket Rate Limiting (`TenantRegistry`) | Included (Self-Hosted) | Centralized Fleet Control |
| Human-in-the-Loop Approval Queue & Console Workflow (`409` Hold → One-Time Digest Approval) | Included (Self-Hosted) | Multi-Stage RBAC Workflows |
| SIEM / ChatOps HMAC-Signed Webhooks (Generic JSON, Splunk HEC, Slack, Feishu, DingTalk) | Included (Self-Hosted) | Managed SIEM Connectors |
| Prometheus `/_airlock/metrics` Exposition & Multi-Turn Split-Injection Defense | Included | Fleet OpenTelemetry & Dashboards |
| SSO / OIDC / RBAC, External KMS/HSM Vault Keys & Commercial SLA | — | Enterprise |

---

## Honest Security Boundaries & Limitations

AI Airlock v2 is engineered for defense-in-depth, not security theater. Please review its real boundaries before deploying into regulated environments:

- **Endpoint & Network Bypass:** If an agent runs as the same OS user with unrestricted direct internet egress, it can bypass `OPENAI_BASE_URL` unless network egress is restricted to the proxy or the MCP server runs under a separate OS user / container boundary.
- **Not a Transparent TLS MITM Appliance:** Airlock operates as an explicit HTTP/SSE reverse proxy (`OPENAI_BASE_URL` / `ANTHROPIC_BASE_URL`), not a kernel-level TLS-intercepting CA.
- **Zero-Day & Unstructured Risks:** Unknown proprietary token formats without high entropy or custom rules, images/OCR content, and novel adaptive prompt injections can still evade local detectors.
- **In-Memory Session Lifetime:** While secrets are never stored for re-hydration, active re-hydratable PII/hostname mappings reside in process memory until session TTL expiry or `DELETE /_airlock/sessions/{id}`.

For the complete analysis, read:
- **[Threat Model (`docs/threat-model.md`)](docs/threat-model.md)** — trust boundaries, adversary model, defenses, and explicit non-goals
- **[Architecture (`docs/v2-architecture.md`)](docs/v2-architecture.md)** — subsystem contracts and v1 → v2 engineering overhaul
- **[Deployment Guide (`docs/deployment.md`)](docs/deployment.md)** — copy-paste setup for Claude Code, Cursor, Codex, SDKs, MCP, Docker, Auth, and SIEM/Audit operations
- **[Changelog (`CHANGELOG.md`)](CHANGELOG.md)** — v2.0.0 release notes and migration from v1
- **[v1 Competition Archive (`docs/archive/v1-competition/`)](docs/archive/v1-competition/)** — frozen historical v0.1 competition specs and release-candidate evidence

---

## License

Copyright 2026 谭天晔. Licensed under the [Apache License 2.0](LICENSE).
Third-party software notices are maintained in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
