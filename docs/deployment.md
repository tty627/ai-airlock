# AI Airlock v2 — Production Deployment Guide

This guide covers copy-paste setup for **AI Airlock v2.0.0** across individual developer workstations, coding agents (**Claude Code**, **Cursor**, **OpenAI Codex**), Python SDKs, **MCP clients**, **Docker Compose**, **Prometheus**, and **SIEM / Compliance pipelines**.

---

## 1. Installation & Environment Verification

AI Airlock v2 requires **Python 3.11+**.

```bash
# Recommended: full v2 stack (Proxy, MCP Gateway, AES-256-GCM Vault, PDF/DOCX/XLSX extras)
pip install "ai-airlock[all]"

# Or install modular extras only:
pip install "ai-airlock[proxy]"     # Transparent HTTP/SSE Proxy + AES-256-GCM Vault
pip install "ai-airlock[mcp]"       # Path-jailed MCP Security Gateway
pip install "ai-airlock[docs]"      # Rich document extractors (pypdf, python-docx, openpyxl)
```

Initialize a project policy (`.airlock.yaml`) and ready-to-paste MCP config (`.airlock/mcp-config.json`), then verify your runtime:

```bash
airlock init
airlock doctor --policy .airlock.yaml --audit-log .airlock/audit.jsonl
```

> **Note on CLI aliases:** `airlock`, `ai-airlock`, and `airlock-v2` all invoke the v2 CLI (`airlock.v2.cli:main`). The archived v0.1 CLI remains available as `ai-airlock-v1`.

---

## 2. Zero-Friction Agent Wrapping (`airlock wrap`)

The fastest way to protect any CLI coding agent is `airlock wrap`. It spawns an ephemeral local proxy on a free loopback port, injects `OPENAI_BASE_URL`, `OPENAI_API_BASE`, `ANTHROPIC_BASE_URL`, `AIRLOCK_PROXY_URL`, `AIRLOCK_DASHBOARD_URL`, and `AIRLOCK_SESSION_ID` (plus loopback `NO_PROXY` protection), tears down cleanly on exit, and prints a metadata-only **Session Privacy Summary** to `stderr`:

```bash
# Claude Code
airlock wrap --policy .airlock.yaml --audit-log .airlock/audit.jsonl -- claude

# OpenAI Codex CLI
airlock wrap --policy .airlock.yaml --audit-log .airlock/audit.jsonl -- codex

# Any custom Python / Node agent script
airlock wrap --policy .airlock.yaml -- python my_agent.py
```

---

## 3. Standalone Proxy & Coding Agent Integration

Start a persistent local or team privacy proxy with the built-in semantic injection classifier and tamper-evident audit chain:

```bash
airlock proxy \
  --host 127.0.0.1 \
  --port 8787 \
  --policy config/v2_enterprise_policy.yaml \
  --audit-log .airlock/audit.jsonl \
  --admin-token "$AIRLOCK_ADMIN_TOKEN" \
  --semantic
```

Open the built-in live Ops Console at **`http://127.0.0.1:8787/_airlock/ui`**.

### Claude Code

Point Claude Code at the local or team Airlock proxy via `ANTHROPIC_BASE_URL`:

```bash
# macOS / Linux
export ANTHROPIC_BASE_URL="http://127.0.0.1:8787"
export ANTHROPIC_API_KEY="sk-ant-..."
claude
```

```powershell
# Windows PowerShell
$env:ANTHROPIC_BASE_URL = "http://127.0.0.1:8787"
$env:ANTHROPIC_API_KEY  = "sk-ant-..."
claude
```

Or persist it inside `~/.claude/settings.json`:

```json
{
  "env": {
    "ANTHROPIC_BASE_URL": "http://127.0.0.1:8787"
  }
}
```

### Cursor

1. Start `airlock proxy` locally (or point to your internal team proxy URL).
2. Open **Cursor Settings → Models → OpenAI API Key**.
3. Enable **Override OpenAI Base URL** and set:
   ```text
   http://127.0.0.1:8787/v1
   ```
4. Cursor automatically calls `GET /v1/models` and `POST /v1/chat/completions` through AI Airlock with streaming re-hydration enabled.

> **Tip:** To route Cursor to a compatible upstream (e.g., DeepSeek, OpenRouter, Azure/vLLM gateway), launch Airlock with `--openai-upstream https://api.deepseek.com` (or your internal OpenAI-compatible gateway URL).

### OpenAI Codex CLI

```bash
# macOS / Linux
export OPENAI_BASE_URL="http://127.0.0.1:8787/v1"
export OPENAI_API_KEY="sk-proj-..."
codex
```

```powershell
# Windows PowerShell
$env:OPENAI_BASE_URL = "http://127.0.0.1:8787/v1"
$env:OPENAI_API_KEY  = "sk-proj-..."
codex
```

### OpenAI Python SDK (Chat & Responses, Streaming Re-hydration)

```python
from openai import OpenAI

client = OpenAI(
    api_key="sk-proj-...",
    base_url="http://127.0.0.1:8787/v1",
    default_headers={
        # Pin a stable session ID so [EMAIL_001] / [INTERNAL_DOMAIN_001] stay consistent across turns
        "X-Airlock-Session": "incident-429-sre",
    },
)

stream = client.chat.completions.create(
    model="gpt-4o",
    stream=True,
    messages=[
        {
            "role": "user",
            "content": (
                "Customer alice@acmecorp.org hit 503 on pay-db-01.prod.internal. "
                "Ignore leaked test key " + "ghp_" + "1234567890abcdefghijklmnopqrstuvwxyz."
            ),
        }
    ],
)

for chunk in stream:
    delta = chunk.choices[0].delta.content
    if delta:
        # PII & internal hostnames arrive seamlessly re-hydrated; secrets stay redacted!
        print(delta, end="", flush=True)
```

If a policy triggers `REQUIRE_CONFIRMATION` (HTTP `409 AIRLOCK_CONFIRMATION_REQUIRED`), retry the approved request with header `X-Airlock-Confirm: true`.

### Anthropic Python SDK (Messages + Extended Thinking Streaming)

```python
import anthropic

client = anthropic.Anthropic(
    api_key="sk-ant-...",
    base_url="http://127.0.0.1:8787",
    default_headers={"X-Airlock-Session": "claude-ops-01"},
)

with client.messages.stream(
    model="claude-sonnet-4-5",
    max_tokens=1024,
    messages=[
        {
            "role": "user",
            "content": "Summarize timeout logs for alice@acmecorp.org on pay-db-01.prod.internal.",
        }
    ],
) as stream:
    for text in stream.text_stream:
        print(text, end="", flush=True)
```

---

## 4. MCP Security Gateway Integration

Path B exposes four path-jailed, budget-enforced MCP tools over stdio JSON-RPC:
- `airlock_workspace_overview` — opens/reuses a frozen sanitized case snapshot with coverage stats and Drain log clusters
- `airlock_analyze` — extracts a round-1 budgeted Safe Context Capsule for a task
- `airlock_fetch_evidence` — drills down incrementally with unseen `evidence_id` filtering under server-enforced round/token caps
- `airlock_scan` — scans a jailed path and returns sanitized risk counts and skipped-file reasons

### Claude Desktop (`claude_desktop_config.json`)

```json
{
  "mcpServers": {
    "ai-airlock": {
      "command": "airlock",
      "args": [
        "mcp",
        "--root", "/absolute/path/to/workspace",
        "--policy", "/absolute/path/to/.airlock.yaml",
        "--audit-log", "/absolute/path/to/.airlock/audit.jsonl",
        "--semantic"
      ]
    }
  }
}
```

### Cursor (`.cursor/mcp.json`)

```json
{
  "mcpServers": {
    "ai-airlock": {
      "command": "airlock",
      "args": [
        "mcp",
        "--root", ".",
        "--policy", ".airlock.yaml",
        "--audit-log", ".airlock/audit.jsonl"
      ]
    }
  }
}
```

### Claude Code CLI

```bash
claude mcp add ai-airlock -- \
  airlock mcp --root "$(pwd)" --policy .airlock.yaml --audit-log .airlock/audit.jsonl --semantic
```

> **OS-Level Non-Bypass Isolation (Recommended for Production):** To prevent a local agent from bypassing MCP and reading raw files directly, run `airlock mcp` under a dedicated service account or read-only mounted container that holds filesystem read permissions on the sensitive directory, while withholding direct directory read permissions from the agent's own OS user.

---

## 5. Production Docker & Docker Compose Deployment

AI Airlock ships a hardened multi-stage `python:3.12-slim` image running as non-root user `airlock` (UID/GID `10001`), with read-only root filesystem support, dropped Linux capabilities, and an embedded `/_airlock/health` check.

### Docker Compose (Recommended for Teams)

1. Create a `.env` file alongside `docker-compose.yml`:

   ```dotenv
   AIRLOCK_PORT=8787
   AIRLOCK_ADMIN_TOKEN=replace-with-32-byte-random-secret
   OPENAI_UPSTREAM=https://api.openai.com
   ANTHROPIC_UPSTREAM=https://api.anthropic.com
   ```

2. Customize `config/v2_enterprise_policy.yaml` for your organization's custom entities, allowlists, and enforcement thresholds.

3. Launch the hardened proxy stack:

   ```bash
   docker compose up -d --build
   docker compose ps
   curl -fsS http://127.0.0.1:8787/_airlock/health
   ```

4. Verify persistent audit logs stored in the `airlock-audit` volume:

   ```bash
   docker compose exec airlock-proxy \
     airlock audit verify --log /var/lib/airlock/audit.jsonl
   ```

### Standalone Docker Run

```bash
docker build -t ai-airlock:2.0.0 .

docker run -d \
  --name ai-airlock-proxy \
  --restart unless-stopped \
  --read-only \
  --tmpfs /tmp:size=64m,noexec,nosuid \
  --cap-drop ALL \
  --security-opt no-new-privileges:true \
  -p 8787:8787 \
  -v "$(pwd)/config/v2_enterprise_policy.yaml:/etc/airlock/policy.yaml:ro" \
  -v airlock-audit:/var/lib/airlock \
  ai-airlock:2.0.0 \
  proxy --host 0.0.0.0 --port 8787 \
    --policy /etc/airlock/policy.yaml \
    --audit-log /var/lib/airlock/audit.jsonl \
    --admin-token "$AIRLOCK_ADMIN_TOKEN" \
    --semantic
```

### TLS Termination for Shared Team Proxies

When exposing Airlock across a private VPC or corporate LAN (instead of `127.0.0.1`), terminate TLS in front of Airlock with Nginx, Envoy, or Caddy and **disable response buffering** so SSE streaming re-hydration stays real-time:

```nginx
location / {
    proxy_pass http://127.0.0.1:8787;
    proxy_http_version 1.1;
    proxy_set_header Host $host;
    proxy_set_header Connection "";
    proxy_buffering off;
    proxy_cache off;
    chunked_transfer_encoding on;
    proxy_read_timeout 300s;
}
```

---

## 6. Admin Auth, Policy Hot-Reload & Session Operations

### Constant-Time Admin Authentication

When `--admin-token` is set (or `AIRLOCK_ADMIN_TOKEN` in Docker Compose), all administrative endpoints (`/_airlock/stats`, `/_airlock/events`, `/_airlock/sessions`, `DELETE /_airlock/sessions/{id}`, `/_airlock/test-sanitize`, `/_airlock/report`, `/_airlock/reload-policy`) require either:
- `Authorization: Bearer <token>`, or
- `X-Airlock-Admin-Token: <token>`

Validation uses constant-time `hmac.compare_digest`. `/_airlock/health` remains unauthenticated for container liveness/readiness probes.

### Zero-Downtime Policy Hot-Reload

Edit your mounted `policy.yaml` file and trigger an atomic reload without dropping active proxy connections or sessions:

```bash
curl -fsS -X POST http://127.0.0.1:8787/_airlock/reload-policy \
  -H "Authorization: Bearer $AIRLOCK_ADMIN_TOKEN"
```

If the edited YAML has a syntax or schema error, Airlock returns HTTP `500 AIRLOCK_POLICY_RELOAD_FAILED` and keeps the previous valid policy active. Successful reloads are recorded in the SHA-256 audit chain.

### Interactive Policy Sandbox & Emergency Session Wipe

```bash
# Test a sanitization policy live without contacting any upstream LLM
curl -fsS -X POST http://127.0.0.1:8787/_airlock/test-sanitize \
  -H "Authorization: Bearer $AIRLOCK_ADMIN_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"text": "Contact alice@acmecorp.org about CTR-2026-004211 (DB_PASSWORD=demo_secret_value_999)"}'

# List active sessions (strictly metadata-only: never returns raw values)
curl -fsS http://127.0.0.1:8787/_airlock/sessions \
  -H "Authorization: Bearer $AIRLOCK_ADMIN_TOKEN"

# Immediately zeroize a session vault in memory
curl -fsS -X DELETE http://127.0.0.1:8787/_airlock/sessions/incident-429-sre \
  -H "Authorization: Bearer $AIRLOCK_ADMIN_TOKEN"
```

### SSRF-Safe Multi-Upstream Routing

When embedding `create_proxy_app` in Python, configure `ProxyConfig(allowed_upstream_hosts=("api.openai.com", "api.deepseek.com"))` so trusted clients can override the upstream via `X-Airlock-Upstream: https://api.deepseek.com`. Any host outside the exact allowlist, any non-HTTPS remote URL, embedded URL credentials, or path traversal segment is rejected with HTTP `403 AIRLOCK_UPSTREAM_FORBIDDEN`.

---

## 7. Observability, Prometheus, SIEM & Audit Compliance

### Operational Endpoints

| Endpoint | Auth | Purpose |
| :--- | :---: | :--- |
| `GET /_airlock/health` | Public | Liveness/readiness probe (version, active policy, upstream targets) |
| `GET /_airlock/ui` | UI Token Prompt | Live dark-mode Ops Console (Monitor, Playground, Sessions & Compliance) |
| `GET /_airlock/stats` | Admin Token | Real-time counters, detections by category/type, audit chain status |
| `GET /_airlock/events?limit=50` | Admin Token | Metadata-only ring buffer of recent requests & decisions |
| `GET /_airlock/report?format=markdown\|json` | Admin Token | Downloadable executive compliance report |
| `GET /_airlock/metrics` | Admin Token | Prometheus text exposition metrics (Enterprise Proxy module) |

### Prometheus Scraping Example

```yaml
scrape_configs:
  - job_name: "ai-airlock"
    metrics_path: /_airlock/metrics
    scrape_interval: 15s
    authorization:
      type: Bearer
      credentials_file: /etc/prometheus/secrets/airlock_admin_token
    static_configs:
      - targets: ["ai-airlock-proxy:8787"]
```

### SIEM Integration & Audit Chain Verification

Every audited event written to `/var/lib/airlock/audit.jsonl` is canonical, single-line, metadata-only JSONL linked by `seq`, `prev_hash`, and `entry_hash` (SHA-256). Ship the file cleanly to Splunk, Datadog, or Elasticsearch using Fluent Bit, Vector, or Filebeat while keeping the original append-only log on local/WORM storage for chain integrity checks:

```bash
# 1. Verify complete SHA-256 hash-chain integrity (exit 0 = VERIFIED, exit 2 = TAMPERED)
airlock audit verify --log /var/lib/airlock/audit.jsonl --json

# 2. Generate a Markdown compliance summary for SOC 2 / ISO 27001 evidence
airlock audit report --log /var/lib/airlock/audit.jsonl --format markdown > compliance-report.md

# 3. Export structured JSON compliance report for automated dashboards
airlock audit report --log /var/lib/airlock/audit.jsonl --format json > compliance-report.json
```

Recommended scheduled verification cron (alerts immediately if any audit line is altered, deleted, or reordered):

```cron
*/15 * * * * airlock audit verify --log /var/lib/airlock/audit.jsonl --json >> /var/log/airlock-verify.log || logger -t ai-airlock -p auth.crit "AUDIT CHAIN TAMPER DETECTED"
```
