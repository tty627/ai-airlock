"""Commercial unified CLI for AI Airlock v2.

Subcommands: ``wrap``, ``init``, ``doctor``, ``proxy``, ``mcp``, ``scan``,
``analyze``, ``audit``, and ``health``.
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import re
import socket
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from airlock.v2 import __version__
from airlock.v2.audit import (
    generate_compliance_report,
    render_compliance_markdown,
    verify_audit_file,
)
from airlock.v2.engine import AirlockEngine
from airlock.v2.mcp_server import run_stdio_server
from airlock.v2.policy import PolicyLoadError, load_policy_v2
from airlock.v2.wrapper import build_proxy_config, run_wrapped_command

_DOCTOR_REQUIRED_DEPS: tuple[str, ...] = (
    "yaml",
    "fastapi",
    "uvicorn",
    "httpx",
    "cryptography",
    "mcp",
    "tiktoken",
)


def _dump_json(payload: Any) -> str:
    return json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def _slugify_project_name(raw_name: str) -> str:
    cleaned = re.sub(r"[^a-zA-Z0-9._-]+", "-", raw_name.strip()).strip("-.")
    return cleaned.lower() if cleaned else "project"


def _render_policy_template(project_name: str) -> str:
    policy_name = f"{_slugify_project_name(project_name)}-enterprise"
    return (
        f"# AI Airlock v2 Enterprise Policy ({project_name})\n"
        "# Every key below is actively enforced by airlock-v2 (wrap, proxy, mcp, scan, analyze).\n"
        "policy:\n"
        f"  name: {policy_name}\n"
        "  actions:\n"
        "    secret: redact\n"
        "    pii: pseudonymize\n"
        "    internal_infra: pseudonymize\n"
        "    custom: pseudonymize\n"
        "    injection: isolate\n"
        "\n"
        "  enforcement:\n"
        "    block_on_private_key: false\n"
        "    block_on_prompt_injection: false\n"
        "    block_on_exfiltration_task: true\n"
        "    injection_block_threshold: 0.85\n"
        "    confirmation_risk_threshold: null\n"
        "\n"
        "  entropy:\n"
        "    enabled: true\n"
        "    min_threshold: 4.2\n"
        "    min_length: 20\n"
        "\n"
        "  rehydration:\n"
        "    allow_pii: true\n"
        "    allow_internal_infra: true\n"
        "    allow_custom: true\n"
        "    allow_secrets: false\n"
        "\n"
        "  vault:\n"
        "    ttl_seconds: 3600\n"
        "\n"
        "  limits:\n"
        "    max_files: 2000\n"
        "    max_file_bytes: 10485760\n"
        "    max_total_bytes: 104857600\n"
        "    max_capsule_tokens: 8000\n"
        "    max_evidence_rounds: 4\n"
        "    max_round_tokens: 4000\n"
        "    strict_complete: false\n"
        "\n"
        "  allowlists:\n"
        "    domains:\n"
        "      - example.com\n"
        "      - example.invalid\n"
        "      - localhost\n"
        "    values: []\n"
        "\n"
        "  custom_entities:\n"
        "    - name: INTERNAL_DOMAIN\n"
        "      pattern: '\\b[a-zA-Z0-9-]+(?:\\.[a-zA-Z0-9-]+)*\\.(?:internal|corp|local|lan)\\b'\n"
        "      category: internal_infra\n"
        "      severity: medium\n"
        "      action: pseudonymize\n"
        "      rehydratable: true\n"
        "      case_sensitive: false\n"
        "    - name: CONTRACT_ID\n"
        "      pattern: '\\b(?:CTR|NDA|CUST)-\\d{4}-\\d{4,8}\\b'\n"
        "      category: custom\n"
        "      severity: high\n"
        "      action: pseudonymize\n"
        "      rehydratable: true\n"
        "      case_sensitive: true\n"
    )


def _build_mcp_config_payload(target_dir: Path, policy_file: Path) -> dict[str, Any]:
    root_str = str(target_dir)
    policy_str = str(policy_file)
    audit_str = str(target_dir / ".airlock" / "audit.jsonl")
    return {
        "mcpServers": {
            "ai-airlock": {
                "command": "airlock-v2",
                "args": [
                    "mcp",
                    "--root",
                    root_str,
                    "--policy",
                    policy_str,
                    "--audit-log",
                    audit_str,
                ],
                "env": {
                    "AIRLOCK_WORKSPACE_ROOT": root_str,
                    "AIRLOCK_POLICY": policy_str,
                },
            }
        }
    }


def run_init(target_dir: str | Path = ".", *, force: bool = False) -> dict[str, Any]:
    """Initialize `.airlock.yaml` and `.airlock/mcp-config.json` in *target_dir*."""

    root = Path(target_dir).resolve()
    root.mkdir(parents=True, exist_ok=True)
    project_name = root.name or "project"

    policy_file = root / ".airlock.yaml"
    airlock_dir = root / ".airlock"
    mcp_config_file = airlock_dir / "mcp-config.json"

    file_statuses: list[dict[str, str]] = []

    if policy_file.exists() and not force:
        file_statuses.append({"path": str(policy_file), "status": "skipped_exists"})
    else:
        existed = policy_file.exists()
        policy_file.write_text(_render_policy_template(project_name), encoding="utf-8")
        file_statuses.append(
            {"path": str(policy_file), "status": "overwritten" if existed else "created"}
        )

    airlock_dir.mkdir(parents=True, exist_ok=True)
    if mcp_config_file.exists() and not force:
        file_statuses.append({"path": str(mcp_config_file), "status": "skipped_exists"})
    else:
        existed = mcp_config_file.exists()
        mcp_payload = _build_mcp_config_payload(root, policy_file)
        mcp_config_file.write_text(
            json.dumps(mcp_payload, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )
        file_statuses.append(
            {"path": str(mcp_config_file), "status": "overwritten" if existed else "created"}
        )

    quick_start = [
        "airlock-v2 wrap --policy .airlock.yaml --audit-log .airlock/audit.jsonl -- claude",
        "airlock-v2 proxy --policy .airlock.yaml --audit-log .airlock/audit.jsonl",
        "airlock-v2 mcp --root . --policy .airlock.yaml --audit-log .airlock/audit.jsonl",
        "airlock-v2 doctor --policy .airlock.yaml --audit-log .airlock/audit.jsonl",
    ]

    return {
        "schema_version": "2.0",
        "directory": str(root),
        "policy_path": str(policy_file),
        "mcp_config_path": str(mcp_config_file),
        "files": file_statuses,
        "quick_start": quick_start,
    }


def _render_init_human(payload: dict[str, Any]) -> str:
    lines = [
        f"AI Airlock v2 initialized in {payload['directory']}",
        "",
        "Files:",
    ]
    for item in payload["files"]:
        lines.append(f"  - [{item['status']}] {item['path']}")
    lines.extend(
        [
            "",
            "Quick Start (copy-paste):",
            "  # 1. Zero-friction wrapped AI coding agent (auto-starts local proxy + summary):",
            "  airlock-v2 wrap -- claude",
            "",
            "  # 2. Standalone transparent LLM Privacy Proxy + Live Web Console:",
            "  airlock-v2 proxy",
            "",
            "  # 3. Path-jailed MCP Security Gateway (or paste .airlock/mcp-config.json):",
            "  airlock-v2 mcp --root .",
            "",
            "  # 4. Run full environment & security health diagnostics:",
            "  airlock-v2 doctor --policy .airlock.yaml",
        ]
    )
    return "\n".join(lines)


def _check_port_available(host: str, port: int) -> tuple[bool, str]:
    if port < 1 or port > 65535:
        return False, f"Invalid TCP port: {port} (expected 1..65535)"
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.bind((host, port))
        return True, f"Port {port} on {host} is available"
    except OSError as exc:
        return False, f"Port {port} on {host} is unavailable: {exc}"
    finally:
        sock.close()


def run_doctor(
    *,
    policy_path: str | Path | None = None,
    audit_log: str | Path | None = None,
    port: int = 8787,
    host: str = "127.0.0.1",
) -> dict[str, Any]:
    """Run structured environment, policy, audit-chain, and port diagnostics."""

    checks: dict[str, dict[str, Any]] = {}

    # 1. Python version >= 3.11
    py_ver = f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}"
    py_ok = sys.version_info >= (3, 11)
    checks["python_version"] = {
        "ok": py_ok,
        "status": "ok" if py_ok else "error",
        "version": py_ver,
        "required": ">=3.11",
        "detail": f"Python {py_ver} ({'supported' if py_ok else 'requires >= 3.11'})",
    }

    # 2. Runtime dependencies
    installed = {
        dep: (importlib.util.find_spec(dep) is not None)
        for dep in _DOCTOR_REQUIRED_DEPS
    }
    missing = [dep for dep, present in installed.items() if not present]
    deps_ok = len(missing) == 0
    checks["dependencies"] = {
        "ok": deps_ok,
        "status": "ok" if deps_ok else "error",
        "installed": installed,
        "missing": missing,
        "detail": (
            f"All {len(_DOCTOR_REQUIRED_DEPS)} dependencies installed"
            if deps_ok
            else f"Missing dependencies: {', '.join(missing)}"
        ),
    }

    # 3. Policy validation
    effective_policy: str | Path | None = policy_path
    if effective_policy is None and Path(".airlock.yaml").is_file():
        effective_policy = Path(".airlock.yaml")
    try:
        loaded_policy = load_policy_v2(effective_policy)
        checks["policy_valid"] = {
            "ok": True,
            "status": "ok",
            "policy_name": loaded_policy.name,
            "policy_path": str(effective_policy) if effective_policy is not None else "<default>",
            "detail": f"Policy '{loaded_policy.name}' validated successfully",
        }
    except (PolicyLoadError, OSError, ValueError) as exc:
        checks["policy_valid"] = {
            "ok": False,
            "status": "error",
            "policy_path": str(effective_policy) if effective_policy is not None else "<default>",
            "detail": f"Invalid policy: {exc}",
        }

    # 4. Audit chain verification (when --audit-log is provided and exists)
    if audit_log is None:
        checks["audit_chain"] = {
            "ok": True,
            "status": "skipped",
            "verified": None,
            "detail": "No --audit-log provided (skipped)",
        }
    else:
        log_path = Path(audit_log)
        if not log_path.exists():
            checks["audit_chain"] = {
                "ok": True,
                "status": "skipped",
                "log": str(log_path),
                "verified": None,
                "detail": f"Audit log does not exist yet: {log_path}",
            }
        else:
            audit_ok, audit_err = verify_audit_file(log_path)
            checks["audit_chain"] = {
                "ok": audit_ok,
                "status": "ok" if audit_ok else "error",
                "log": str(log_path),
                "verified": audit_ok,
                "detail": "VERIFIED" if audit_ok else f"TAMPERED ({audit_err})",
            }

    # 5. Proxy bind port availability on 127.0.0.1
    port_ok, port_detail = _check_port_available(host, int(port))
    checks["proxy_port_available"] = {
        "ok": port_ok,
        "status": "ok" if port_ok else "error",
        "host": host,
        "port": int(port),
        "detail": port_detail,
    }

    healthy = all(item["ok"] for item in checks.values())
    return {
        "schema_version": "2.0",
        "version": __version__,
        "healthy": healthy,
        "status": "ok" if healthy else "error",
        "checks": checks,
    }


def _render_doctor_human(payload: dict[str, Any]) -> str:
    overall = "HEALTHY" if payload["healthy"] else "UNHEALTHY"
    lines = [
        f"AI Airlock v2 Doctor ({payload['version']}) — {overall}",
    ]
    for name, info in payload["checks"].items():
        badge = "PASS" if info["status"] == "ok" else (
            "SKIP" if info["status"] == "skipped" else "FAIL"
        )
        lines.append(f"  [{badge}] {name}: {info['detail']}")
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="airlock-v2",
        description=(
            "AI Airlock v2 — Transparent LLM Privacy Proxy, Context Compiler & MCP Security Gateway"
        ),
    )
    sub = parser.add_subparsers(dest="command", required=True)

    # health
    p_health = sub.add_parser("health", help="Show AI Airlock v2 runtime status and capabilities")
    p_health.add_argument("--policy", help="Optional v2 YAML policy file")
    p_health.add_argument("--json", action="store_true", help="Emit JSON output")

    # init
    p_init = sub.add_parser(
        "init",
        help="Initialize .airlock.yaml policy & .airlock/mcp-config.json for a project",
    )
    p_init.add_argument(
        "--dir",
        default=".",
        help="Target project directory (default: current directory)",
    )
    p_init.add_argument(
        "--force",
        action="store_true",
        help="Overwrite existing .airlock.yaml and .airlock/mcp-config.json",
    )
    p_init.add_argument("--json", action="store_true", help="Emit compact JSON")

    # doctor
    p_doctor = sub.add_parser(
        "doctor",
        help="Run environment, policy, audit-chain, and proxy port diagnostics",
    )
    p_doctor.add_argument("--policy", help="Optional v2 YAML policy file to validate")
    p_doctor.add_argument("--audit-log", help="Optional audit JSONL file to verify if present")
    p_doctor.add_argument(
        "--port",
        type=int,
        default=8787,
        help="Local proxy port to test on 127.0.0.1 (default: 8787)",
    )
    p_doctor.add_argument("--json", action="store_true", help="Emit compact JSON")

    # wrap
    p_wrap = sub.add_parser(
        "wrap",
        help="Run any AI agent/command behind an ephemeral local LLM privacy proxy",
    )
    p_wrap.add_argument("--policy", help="Optional v2 YAML policy file")
    p_wrap.add_argument("--audit-log", help="Optional tamper-evident JSONL audit log path")
    p_wrap.add_argument("--host", default="127.0.0.1", help="Bind host (default: 127.0.0.1)")
    p_wrap.add_argument(
        "--port",
        type=int,
        default=0,
        help="Explicit bind port (default: 0 = auto-select free port)",
    )
    p_wrap.add_argument(
        "--openai-upstream",
        default="https://api.openai.com",
        help="Upstream OpenAI-compatible base URL",
    )
    p_wrap.add_argument(
        "--anthropic-upstream",
        default="https://api.anthropic.com",
        help="Upstream Anthropic-compatible base URL",
    )
    p_wrap.add_argument(
        "--admin-token",
        default=None,
        help="Optional admin bearer token for /_airlock/* endpoints (if supported)",
    )
    p_wrap.add_argument(
        "--startup-timeout",
        type=float,
        default=10.0,
        help="Max seconds to wait for embedded proxy readiness (default: 10.0)",
    )
    p_wrap.add_argument(
        "--quiet",
        action="store_true",
        help="Suppress startup banner and Session Privacy Summary on stderr",
    )
    p_wrap.add_argument(
        "cmd",
        nargs=argparse.REMAINDER,
        help="Command to execute after '--' (e.g., -- claude)",
    )

    # scan
    p_scan = sub.add_parser("scan", help="Scan a local workspace with .gitignore & multi-encoding")
    p_scan.add_argument("--path", required=True, help="Target file or directory")
    p_scan.add_argument("--policy", help="Optional v2 YAML policy file")
    p_scan.add_argument("--audit-log", help="Optional tamper-evident JSONL audit log path")
    p_scan.add_argument(
        "--cache",
        default=None,
        help="Optional JSON scan cache path for incremental content-hash scans",
    )
    p_scan.add_argument(
        "--semantic",
        action="store_true",
        help="Enable local zero-download semantic prompt-injection classifier",
    )
    p_scan.add_argument("--json", action="store_true", help="Emit compact JSON")

    # analyze
    p_analyze = sub.add_parser("analyze", help="Compile a budgeted Safe Context Capsule")
    p_analyze.add_argument("--path", required=True, help="Target file or directory")
    p_analyze.add_argument("--task", required=True, help="Downstream task or diagnostic question")
    p_analyze.add_argument("--max-tokens", type=int, default=None, help="Optional round token cap")
    p_analyze.add_argument("--policy", help="Optional v2 YAML policy file")
    p_analyze.add_argument("--audit-log", help="Optional tamper-evident JSONL audit log path")
    p_analyze.add_argument(
        "--semantic",
        action="store_true",
        help="Enable local zero-download semantic prompt-injection classifier",
    )
    p_analyze.add_argument("--json", action="store_true", help="Emit compact JSON")

    # proxy
    p_proxy = sub.add_parser(
        "proxy",
        help="Start transparent HTTP/SSE LLM privacy proxy + live Web Console",
    )
    p_proxy.add_argument("--host", default="127.0.0.1", help="Bind host (default: 127.0.0.1)")
    p_proxy.add_argument("--port", type=int, default=8787, help="Bind port (default: 8787)")
    p_proxy.add_argument(
        "--openai-upstream",
        default="https://api.openai.com",
        help="Upstream OpenAI-compatible base URL",
    )
    p_proxy.add_argument(
        "--anthropic-upstream",
        default="https://api.anthropic.com",
        help="Upstream Anthropic-compatible base URL",
    )
    p_proxy.add_argument(
        "--admin-token",
        default=None,
        help="Optional admin bearer token for /_airlock/* endpoints (if supported)",
    )
    p_proxy.add_argument("--policy", help="Optional v2 YAML policy file")
    p_proxy.add_argument("--audit-log", help="Optional tamper-evident JSONL audit log path")
    p_proxy.add_argument(
        "--semantic",
        action="store_true",
        help="Enable local zero-download semantic prompt-injection classifier",
    )
    p_proxy.add_argument(
        "--webhook-url",
        default=None,
        help="Optional SIEM/ChatOps alert webhook URL for blocked/held requests",
    )
    p_proxy.add_argument(
        "--webhook-format",
        choices=("generic_json", "splunk_hec", "slack", "feishu", "dingtalk"),
        default="generic_json",
        help="Webhook payload format (default: generic_json)",
    )
    p_proxy.add_argument(
        "--webhook-secret",
        default=None,
        help="Optional HMAC-SHA256 signing secret for webhook alerts",
    )
    p_proxy.add_argument(
        "--enable-approvals",
        action="store_true",
        help="Enable human-in-the-loop approval queue for 409 confirmation holds",
    )
    p_proxy.add_argument(
        "--tenant-rpm",
        type=int,
        default=0,
        help="Optional default tenant requests-per-minute limit (0 = unlimited)",
    )

    # mcp
    p_mcp = sub.add_parser("mcp", help="Run path-jailed MCP Security Gateway over stdio")
    p_mcp.add_argument("--root", required=True, help="Authorized workspace root (strict path jail)")
    p_mcp.add_argument("--policy", help="Optional v2 YAML policy file")
    p_mcp.add_argument("--audit-log", help="Optional tamper-evident JSONL audit log path")
    p_mcp.add_argument(
        "--semantic",
        action="store_true",
        help="Enable local zero-download semantic prompt-injection classifier",
    )

    # benchmark
    p_bench = sub.add_parser(
        "benchmark",
        help="Run the 5-dimension commercial red-team & performance benchmark suite",
    )
    p_bench.add_argument(
        "--format",
        choices=("markdown", "json"),
        default="markdown",
        help="Output format (default: markdown)",
    )

    # audit
    p_audit = sub.add_parser("audit", help="Verify or report on tamper-evident audit hash chains")
    audit_sub = p_audit.add_subparsers(dest="audit_command", required=True)

    p_verify = audit_sub.add_parser("verify", help="Verify SHA-256 hash-chain integrity")
    p_verify.add_argument("--log", required=True, help="Audit JSONL file path")
    p_verify.add_argument("--json", action="store_true", help="Emit compact JSON")

    p_report = audit_sub.add_parser("report", help="Generate compliance report")
    p_report.add_argument("--log", required=True, help="Audit JSONL file path")
    p_report.add_argument(
        "--format",
        choices=("markdown", "json"),
        default="markdown",
        help="Output format (default: markdown)",
    )

    return parser


def _render_scan_human(result: dict[str, Any]) -> str:
    files = result["files"]
    sec = result["security"]
    lines = [
        f"AI Airlock v2 Scan ({result['policy']})",
        f"Decision: {result['decision']}  |  Risk: {result['risk_level']}",
        (
            f"Files: {files['inspected']} inspected, {files['skipped']} skipped "
            f"({files['total_bytes']:,} bytes) in {result['duration_ms']} ms"
        ),
        f"Findings: {sec['total_findings']} total",
    ]
    cache_info = result.get("cache")
    if isinstance(cache_info, dict):
        hits = cache_info.get("hits", 0)
        total = cache_info.get("total_lookups", 0)
        pct = float(cache_info.get("hit_rate", 0.0)) * 100.0
        lines.append(f"Cache: {hits}/{total} hits ({pct:.1f}%)")
    for cat, count in sorted(sec["counts_by_category"].items()):
        lines.append(f"  - {cat}: {count}")
    return "\n".join(lines)


def _render_analyze_human(result: dict[str, Any]) -> str:
    facts = result.get("facts", [])
    lines = [
        f"AI Airlock v2 Safe Context Capsule (case={result.get('case_id')})",
        f"Decision: {result.get('decision')}  |  Risk: {result.get('risk_level')}",
        (
            f"Round {result.get('round')}  |  Facts: {len(facts)}  |  "
            f"Budget remaining: {result.get('budget_remaining_tokens')} tokens  |  "
            f"Rounds remaining: {result.get('rounds_remaining')}"
        ),
    ]
    if result.get("coverage_warning"):
        lines.append(f"Warning: {result['coverage_warning']}")
    for fact in facts:
        preview = str(fact.get("text", "")).splitlines()[0][:120] if fact.get("text") else ""
        lines.append(
            f"  [{fact.get('evidence_id')}] ({fact.get('kind')}) "
            f"{fact.get('source')}:{fact.get('local_ref')} — {preview}"
        )
    return "\n".join(lines)


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)

    if args.command == "health":
        engine = AirlockEngine(policy_path=args.policy)
        payload = {
            "schema_version": "2.0",
            "status": "ok",
            "version": __version__,
            "policy": engine.policy.name,
            "capabilities": [
                "transparent_proxy_openai_anthropic",
                "sse_streaming_rehydration",
                "zero_friction_agent_wrapper",
                "incremental_content_hash_scan_cache",
                "local_semantic_injection_classifier",
                "rich_document_archive_extractors",
                "mcp_security_gateway",
                "drain_log_clustering",
                "tamper_evident_audit_chain",
                "reversible_aes256gcm_vault",
                "enterprise_webhooks_tenants_approvals",
                "prometheus_metrics",
            ],
        }
        if args.json:
            sys.stdout.write(_dump_json(payload) + "\n")
        else:
            sys.stdout.write(
                f"AI Airlock v2: ok ({__version__})\nPolicy: {engine.policy.name}\n"
                f"Capabilities: {', '.join(payload['capabilities'])}\n"
            )
        return 0

    if args.command == "init":
        payload = run_init(args.dir, force=bool(args.force))
        sys.stdout.write(
            (_dump_json(payload) if args.json else _render_init_human(payload)) + "\n"
        )
        return 0

    if args.command == "doctor":
        payload = run_doctor(
            policy_path=args.policy,
            audit_log=args.audit_log,
            port=args.port,
        )
        sys.stdout.write(
            (_dump_json(payload) if args.json else _render_doctor_human(payload)) + "\n"
        )
        return 0 if payload["healthy"] else 1

    if args.command == "wrap":
        raw_cmd = list(args.cmd or [])
        if raw_cmd and raw_cmd[0] == "--":
            raw_cmd = raw_cmd[1:]
        if not raw_cmd:
            sys.stderr.write(
                "airlock-v2 wrap: missing command. Example: airlock-v2 wrap -- claude\n"
            )
            return 2

        effective_policy = args.policy
        if effective_policy is None and Path(".airlock.yaml").is_file():
            effective_policy = ".airlock.yaml"

        try:
            wrap_result = run_wrapped_command(
                raw_cmd,
                policy_path=effective_policy,
                audit_log=args.audit_log,
                host=args.host,
                port=args.port,
                openai_upstream=args.openai_upstream,
                anthropic_upstream=args.anthropic_upstream,
                admin_token=args.admin_token,
                startup_timeout_seconds=args.startup_timeout,
                print_summary=not bool(args.quiet),
            )
        except FileNotFoundError as exc:
            sys.stderr.write(f"airlock-v2 wrap: command not found: {raw_cmd[0]} ({exc})\n")
            return 127
        return wrap_result.exit_code

    if args.command == "scan":
        engine = AirlockEngine(
            policy_path=args.policy,
            audit_log=args.audit_log,
            use_semantic_classifier=bool(args.semantic),
        )
        result = engine.scan(args.path, cache_path=args.cache)
        sys.stdout.write(
            (_dump_json(result) if args.json else _render_scan_human(result)) + "\n"
        )
        return 0

    if args.command == "analyze":
        engine = AirlockEngine(
            policy_path=args.policy,
            audit_log=args.audit_log,
            use_semantic_classifier=bool(args.semantic),
        )
        result = engine.analyze(args.path, args.task, max_tokens=args.max_tokens)
        sys.stdout.write(
            (_dump_json(result) if args.json else _render_analyze_human(result)) + "\n"
        )
        return 0

    if args.command == "proxy":
        import uvicorn

        from airlock.v2.enterprise import (
            ApprovalQueue,
            TenantConfig,
            TenantRegistry,
            WebhookDispatcher,
            WebhookFormat,
            WebhookTarget,
        )

        engine = AirlockEngine(
            policy_path=args.policy,
            audit_log=args.audit_log,
            use_semantic_classifier=bool(args.semantic),
        )
        cfg = build_proxy_config(
            openai_upstream=args.openai_upstream,
            anthropic_upstream=args.anthropic_upstream,
            admin_token=args.admin_token,
        )
        webhook_dispatcher = None
        if args.webhook_url:
            webhook_dispatcher = WebhookDispatcher(
                targets=[
                    WebhookTarget(
                        name="cli-webhook",
                        url=args.webhook_url,
                        fmt=WebhookFormat(args.webhook_format),
                        signing_secret=args.webhook_secret,
                    )
                ]
            )
        approval_queue = ApprovalQueue() if args.enable_approvals else None
        tenant_registry = None
        if int(args.tenant_rpm or 0) > 0:
            tenant_registry = TenantRegistry(
                default_tenant=TenantConfig(
                    tenant_id="default",
                    display_name="Default Tenant",
                    rpm_limit=int(args.tenant_rpm),
                )
            )
        app = engine.create_proxy_app(
            config=cfg,
            webhook_dispatcher=webhook_dispatcher,
            tenant_registry=tenant_registry,
            approval_queue=approval_queue,
        )
        sys.stderr.write(
            f"AI Airlock v2 Privacy Proxy listening on http://{args.host}:{args.port}\n"
            f"  Dashboard:     http://{args.host}:{args.port}/_airlock/ui\n"
            f"  Metrics:       http://{args.host}:{args.port}/_airlock/metrics\n"
            f"  OpenAI proxy:  OPENAI_BASE_URL=http://{args.host}:{args.port}/v1\n"
            f"  Anthropic:     ANTHROPIC_BASE_URL=http://{args.host}:{args.port}\n"
        )
        uvicorn.run(app, host=args.host, port=args.port, log_level="warning")
        return 0

    if args.command == "mcp":
        engine = AirlockEngine(
            policy_path=args.policy,
            audit_log=args.audit_log,
            use_semantic_classifier=bool(args.semantic),
        )
        gateway = engine.create_mcp_gateway(args.root)
        run_stdio_server(gateway)
        return 0

    if args.command == "benchmark":
        from airlock.v2.benchmark_v2 import render_benchmark_markdown, run_commercial_benchmark

        report = run_commercial_benchmark()
        if args.format == "json":
            sys.stdout.write(json.dumps(report, ensure_ascii=False, indent=2) + "\n")
        else:
            sys.stdout.write(render_benchmark_markdown(report) + "\n")
        return 0

    if args.command == "audit":
        log_path = Path(args.log)
        if args.audit_command == "verify":
            ok, error = verify_audit_file(log_path)
            payload = {
                "schema_version": "2.0",
                "log": str(log_path),
                "verified": ok,
                "status": "VERIFIED" if ok else "TAMPERED",
                "error": error,
            }
            if args.json:
                sys.stdout.write(_dump_json(payload) + "\n")
            else:
                msg = "VERIFIED" if ok else f"TAMPERED ({error})"
                sys.stdout.write(f"Audit Chain: {msg}\n")
            return 0 if ok else 2

        if args.audit_command == "report":
            report = generate_compliance_report(log_path)
            if args.format == "json":
                sys.stdout.write(json.dumps(report, ensure_ascii=False, indent=2) + "\n")
            else:
                sys.stdout.write(render_compliance_markdown(report) + "\n")
            return 0

    return 1


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
