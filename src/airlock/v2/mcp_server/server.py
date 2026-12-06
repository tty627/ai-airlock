"""AI Airlock v2 Enterprise MCP Security Gateway.

Exposes controlled, path-jailed, budget-enforced workspace overview, analysis,
incremental evidence retrieval, and risk scanning over standard MCP JSON-RPC 2.0
and optional FastMCP stdio transport.
"""

from __future__ import annotations

import json
import sys
import threading
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any, Final, TextIO

from airlock.v2.compiler.case_store import BudgetExceededError, CaseNotFoundError, CaseStore
from airlock.v2.compiler.ingestion import IngestionStrictError
from airlock.v2.contracts import (
    AuditChainProtocol,
    Decision,
    PolicyConfig,
    RiskLevel,
    SanitizerProtocol,
    VaultProtocol,
)

MCP_PROTOCOL_VERSION: Final[str] = "2024-11-05"
SERVER_NAME: Final[str] = "ai-airlock-v2"
SERVER_VERSION: Final[str] = "2.0.0"

_TOOL_SCHEMAS: Final[tuple[dict[str, Any], ...]] = (
    {
        "name": "airlock_workspace_overview",
        "description": (
            "Open or reuse a sanitized, path-jailed workspace snapshot inside the authorized root "
            "and return high-level coverage, top log clusters, security counts, and budget status."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "path_or_case_id": {
                    "type": "string",
                    "description": (
                        "Relative/jailed workspace path inside authorized_root, or an existing "
                        "case_id returned by a prior call."
                    ),
                },
            },
            "required": ["path_or_case_id"],
            "additionalProperties": False,
        },
    },
    {
        "name": "airlock_analyze",
        "description": (
            "Run round-1 (or next-round) budgeted evidence extraction on an open sanitized case "
            "snapshot and return a v2 Safe Context Capsule."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "case_id": {
                    "type": "string",
                    "description": "Case ID returned by airlock_workspace_overview or airlock_scan.",
                },
                "task": {
                    "type": "string",
                    "description": "User analysis task or diagnostic question.",
                },
                "max_tokens": {
                    "type": "integer",
                    "minimum": 1,
                    "description": (
                        "Optional requested token cap (server clamps to policy max_round_tokens "
                        "and remaining budget)."
                    ),
                },
            },
            "required": ["case_id", "task"],
            "additionalProperties": False,
        },
    },
    {
        "name": "airlock_fetch_evidence",
        "description": (
            "Retrieve incremental, unseen sanitized evidence chunks from the same frozen case "
            "snapshot under server-enforced round and token caps."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "case_id": {
                    "type": "string",
                    "description": "Case ID returned by airlock_workspace_overview or airlock_scan.",
                },
                "question": {
                    "type": "string",
                    "description": "Targeted follow-up question for additional evidence.",
                },
                "seen_ids": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Optional list of already-seen evidence_id values.",
                },
                "max_tokens": {
                    "type": "integer",
                    "minimum": 1,
                    "description": "Optional requested token cap (clamped server-side).",
                },
            },
            "required": ["case_id", "question"],
            "additionalProperties": False,
        },
    },
    {
        "name": "airlock_scan",
        "description": (
            "Scan a path inside authorized_root and return sanitized risk counts, skipped-file "
            "coverage reasons, and top log clusters without exposing raw secrets."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {
                    "type": "string",
                    "description": "Relative or jailed path inside authorized_root.",
                },
            },
            "required": ["path"],
            "additionalProperties": False,
        },
    },
)


class PathJailError(Exception):
    """Raised when a requested path escapes the server's pinned ``authorized_root``."""

    def __init__(self, message: str = "PATH_OUTSIDE_AUTHORIZED_ROOT") -> None:
        self.code = "PATH_OUTSIDE_AUTHORIZED_ROOT"
        super().__init__(message)


def _jsonrpc_error(
    req_id: Any,
    code: int,
    message: str,
    data: dict[str, Any] | None = None,
) -> dict[str, Any]:
    err: dict[str, Any] = {"code": code, "message": message}
    if data is not None:
        err["data"] = data
    return {"jsonrpc": "2.0", "id": req_id, "error": err}


class AirlockMCPGateway:
    """Protocol-agnostic MCP tool dispatcher with strict path-jail & budget enforcement."""

    def __init__(
        self,
        authorized_root: str | Path,
        *,
        case_store: CaseStore | None = None,
        sanitizer: SanitizerProtocol | None = None,
        vault: VaultProtocol | None = None,
        vault_factory: Callable[[str], VaultProtocol] | None = None,
        audit_chain: AuditChainProtocol | None = None,
        policy: PolicyConfig | None = None,
    ) -> None:
        root_path = Path(authorized_root)
        if not root_path.exists():
            raise FileNotFoundError(f"authorized_root does not exist: {authorized_root}")
        self._authorized_root = root_path.resolve(strict=True)
        self._policy = policy or PolicyConfig()
        self._audit_chain = audit_chain

        if case_store is not None:
            self._case_store = case_store
        elif sanitizer is not None:
            self._case_store = CaseStore(
                sanitizer=sanitizer,
                vault=vault,
                vault_factory=vault_factory,
                audit_chain=audit_chain,
                default_policy=self._policy,
            )
        else:
            raise ValueError("AirlockMCPGateway requires either 'case_store' or 'sanitizer'")

        self._lock = threading.RLock()
        self._path_to_case_id: dict[Path, str] = {}

    @property
    def authorized_root(self) -> Path:
        return self._authorized_root

    @property
    def case_store(self) -> CaseStore:
        return self._case_store

    def _audit_jail_violation(self, raw_path: str) -> None:
        if self._audit_chain is None:
            return
        self._audit_chain.record(
            session_id="mcp-gateway",
            operation="mcp_path_jail",
            decision=Decision.BLOCK,
            risk_level=RiskLevel.HIGH,
            counts_by_category={},
            counts_by_type={},
            duration_ms=0,
            metadata={"reason": "PATH_OUTSIDE_AUTHORIZED_ROOT", "requested_path": raw_path[:200]},
        )

    def _resolve_jailed_path(self, raw_path: str) -> Path:
        if not isinstance(raw_path, str):
            self._audit_jail_violation(repr(raw_path))
            raise PathJailError("PATH_OUTSIDE_AUTHORIZED_ROOT: path must be a string")

        cleaned = raw_path.strip()
        if not cleaned or "\x00" in cleaned:
            self._audit_jail_violation(raw_path)
            raise PathJailError("PATH_OUTSIDE_AUTHORIZED_ROOT: empty or null-byte path")

        candidate_input = Path(cleaned)
        # Guard against Windows drive-relative paths like "C:foo" that are not absolute.
        if candidate_input.drive and not candidate_input.is_absolute():
            self._audit_jail_violation(raw_path)
            raise PathJailError(
                f"PATH_OUTSIDE_AUTHORIZED_ROOT: drive-relative path rejected ({raw_path!r})"
            )

        if candidate_input.is_absolute():
            candidate = candidate_input
        else:
            candidate = self._authorized_root / candidate_input

        try:
            resolved = candidate.resolve(strict=False)
        except (OSError, RuntimeError):
            self._audit_jail_violation(raw_path)
            raise PathJailError(f"PATH_OUTSIDE_AUTHORIZED_ROOT: unresolvable path ({raw_path!r})")

        if not resolved.is_relative_to(self._authorized_root):
            self._audit_jail_violation(raw_path)
            raise PathJailError(
                f"PATH_OUTSIDE_AUTHORIZED_ROOT: {raw_path!r} is outside authorized root"
            )

        # Explicitly reject symlink entry points whose target escapes (or symlink root itself).
        try:
            if candidate.is_symlink():
                target_resolved = candidate.resolve(strict=False)
                if not target_resolved.is_relative_to(self._authorized_root):
                    self._audit_jail_violation(raw_path)
                    raise PathJailError(
                        f"PATH_OUTSIDE_AUTHORIZED_ROOT: symlink escape rejected ({raw_path!r})"
                    )
        except OSError:
            pass

        if not resolved.exists():
            raise FileNotFoundError(f"Path not found inside authorized root: {raw_path!r}")

        return resolved

    # ------------------------------------------------------------------
    # Direct tool methods
    # ------------------------------------------------------------------

    def workspace_overview(self, path_or_case_id: str) -> dict[str, Any]:
        """Open or reuse a jailed workspace case and return its sanitized overview."""

        if not isinstance(path_or_case_id, str) or not path_or_case_id.strip():
            raise ValueError("path_or_case_id must be a non-empty string")

        if self._case_store.has_case(path_or_case_id):
            return self._case_store.get_overview(path_or_case_id).to_dict()

        jailed = self._resolve_jailed_path(path_or_case_id)
        with self._lock:
            existing_cid = self._path_to_case_id.get(jailed)
            if existing_cid is not None and self._case_store.has_case(existing_cid):
                return self._case_store.get_overview(existing_cid).to_dict()

            snapshot = self._case_store.open_case(jailed, policy=self._policy)
            self._path_to_case_id[jailed] = snapshot.case_id
            return snapshot.overview.to_dict()

    def analyze(
        self,
        case_id: str,
        task: str,
        *,
        max_tokens: int | None = None,
    ) -> dict[str, Any]:
        """Run budgeted evidence analysis over an open case snapshot."""

        if not isinstance(case_id, str) or not case_id.strip():
            raise ValueError("case_id must be a non-empty string")
        if not isinstance(task, str) or not task.strip():
            raise ValueError("task must be a non-empty string")
        return self._case_store.analyze(case_id, task, max_tokens=max_tokens)

    def fetch_evidence(
        self,
        case_id: str,
        question: str,
        *,
        seen_ids: Sequence[str] | None = None,
        max_tokens: int | None = None,
    ) -> dict[str, Any]:
        """Retrieve incremental unseen evidence over an open case snapshot."""

        if not isinstance(case_id, str) or not case_id.strip():
            raise ValueError("case_id must be a non-empty string")
        if not isinstance(question, str) or not question.strip():
            raise ValueError("question must be a non-empty string")
        normalized_seen: tuple[str, ...] = ()
        if seen_ids is not None:
            if isinstance(seen_ids, (str, bytes)) or not isinstance(seen_ids, Sequence):
                raise ValueError("seen_ids must be a list of evidence ID strings")
            normalized_seen = tuple(str(item) for item in seen_ids)
        return self._case_store.fetch_evidence(
            case_id,
            question,
            seen_ids=normalized_seen,
            max_tokens=max_tokens,
        )

    def scan(self, path: str) -> dict[str, Any]:
        """Scan a path within ``authorized_root`` and return sanitized coverage & risk summary."""

        jailed = self._resolve_jailed_path(path)
        snapshot = self._case_store.open_case(jailed, policy=self._policy)
        with self._lock:
            self._path_to_case_id[jailed] = snapshot.case_id
        return self._case_store.get_scan_summary(snapshot.case_id)

    def list_tools(self) -> list[dict[str, Any]]:
        """Return MCP tool definitions with JSON Schemas."""

        return [dict(schema) for schema in _TOOL_SCHEMAS]

    def call_tool(self, name: str, arguments: Mapping[str, Any] | None = None) -> dict[str, Any]:
        """Invoke one registered MCP tool by name with validated arguments."""

        args = dict(arguments or {})
        if name == "airlock_workspace_overview":
            if "path_or_case_id" not in args:
                raise ValueError("Missing required argument: 'path_or_case_id'")
            return self.workspace_overview(args["path_or_case_id"])

        if name == "airlock_analyze":
            if "case_id" not in args or "task" not in args:
                raise ValueError("Missing required arguments: 'case_id' and 'task'")
            return self.analyze(
                args["case_id"],
                args["task"],
                max_tokens=args.get("max_tokens"),
            )

        if name == "airlock_fetch_evidence":
            if "case_id" not in args or "question" not in args:
                raise ValueError("Missing required arguments: 'case_id' and 'question'")
            return self.fetch_evidence(
                args["case_id"],
                args["question"],
                seen_ids=args.get("seen_ids"),
                max_tokens=args.get("max_tokens"),
            )

        if name == "airlock_scan":
            if "path" not in args:
                raise ValueError("Missing required argument: 'path'")
            return self.scan(args["path"])

        raise KeyError(f"Unknown tool: {name!r}")

    # ------------------------------------------------------------------
    # JSON-RPC 2.0 MCP message dispatcher
    # ------------------------------------------------------------------

    def handle_jsonrpc_message(self, msg: Mapping[str, Any]) -> dict[str, Any] | None:
        """Handle one decoded MCP JSON-RPC 2.0 request/notification message.

        Returns a JSON-RPC 2.0 response dict, or ``None`` for notifications.
        """

        if not isinstance(msg, Mapping):
            return _jsonrpc_error(None, -32600, "Invalid Request: expected JSON object")

        is_notification = "id" not in msg
        req_id = msg.get("id")

        if msg.get("jsonrpc") != "2.0":
            if is_notification:
                return None
            return _jsonrpc_error(req_id, -32600, "Invalid Request: jsonrpc must be '2.0'")

        method = msg.get("method")
        if not isinstance(method, str) or not method:
            if is_notification:
                return None
            return _jsonrpc_error(req_id, -32600, "Invalid Request: missing method")

        if is_notification:
            # Standard MCP notifications (e.g., notifications/initialized) expect no response.
            return None

        params = msg.get("params")
        if params is None:
            params = {}
        elif not isinstance(params, Mapping):
            return _jsonrpc_error(req_id, -32602, "Invalid params: expected object")

        if method == "initialize":
            client_version = params.get("protocolVersion")
            negotiated = (
                client_version
                if isinstance(client_version, str) and client_version
                else MCP_PROTOCOL_VERSION
            )
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": negotiated,
                    "capabilities": {"tools": {"listChanged": False}},
                    "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
                },
            }

        if method == "ping":
            return {"jsonrpc": "2.0", "id": req_id, "result": {}}

        if method == "tools/list":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"tools": self.list_tools()},
            }

        if method == "tools/call":
            tool_name = params.get("name")
            tool_args = params.get("arguments")
            if not isinstance(tool_name, str) or not tool_name:
                return _jsonrpc_error(req_id, -32602, "Invalid params: missing tool name")
            if tool_args is not None and not isinstance(tool_args, Mapping):
                return _jsonrpc_error(req_id, -32602, "Invalid params: arguments must be object")

            try:
                payload = self.call_tool(tool_name, tool_args or {})
            except KeyError as exc:
                return _jsonrpc_error(req_id, -32602, str(exc))
            except (PathJailError, CaseNotFoundError, BudgetExceededError, IngestionStrictError) as exc:
                error_body = {
                    "error_code": exc.code,
                    "message": str(exc),
                }
                if isinstance(exc, BudgetExceededError):
                    error_body["case_id"] = exc.case_id
                    error_body["rounds_remaining"] = exc.rounds_remaining
                    error_body["budget_remaining_tokens"] = exc.budget_remaining_tokens
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [
                            {"type": "text", "text": json.dumps(error_body, ensure_ascii=False)}
                        ],
                        "structuredContent": error_body,
                        "isError": True,
                    },
                }
            except (FileNotFoundError, ValueError) as exc:
                error_code = (
                    "PATH_NOT_FOUND" if isinstance(exc, FileNotFoundError) else "INVALID_ARGUMENTS"
                )
                error_body = {"error_code": error_code, "message": str(exc)}
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [
                            {"type": "text", "text": json.dumps(error_body, ensure_ascii=False)}
                        ],
                        "structuredContent": error_body,
                        "isError": True,
                    },
                }

            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [
                        {
                            "type": "text",
                            "text": json.dumps(payload, ensure_ascii=False, sort_keys=True),
                        }
                    ],
                    "structuredContent": payload,
                    "isError": False,
                },
            }

        return _jsonrpc_error(req_id, -32601, f"Method not found: {method}")


def build_fastmcp_server(gateway: AirlockMCPGateway) -> Any:
    """Build an official ``mcp.server.fastmcp.FastMCP`` server wrapping *gateway*.

    Uses lazy import so the gateway remains fully runnable even when the optional
    ``mcp`` extra is not installed.
    """

    from mcp.server.fastmcp import FastMCP

    server = FastMCP(
        name=SERVER_NAME,
        instructions=(
            "AI Airlock v2 Enterprise Security Gateway. All workspace access is strictly "
            "path-jailed, sanitized, and budget-limited server-side."
        ),
    )

    @server.tool(
        name="airlock_workspace_overview",
        description=_TOOL_SCHEMAS[0]["description"],
    )
    def airlock_workspace_overview(path_or_case_id: str) -> dict[str, Any]:
        return gateway.workspace_overview(path_or_case_id)

    @server.tool(
        name="airlock_analyze",
        description=_TOOL_SCHEMAS[1]["description"],
    )
    def airlock_analyze(
        case_id: str,
        task: str,
        max_tokens: int | None = None,
    ) -> dict[str, Any]:
        return gateway.analyze(case_id, task, max_tokens=max_tokens)

    @server.tool(
        name="airlock_fetch_evidence",
        description=_TOOL_SCHEMAS[2]["description"],
    )
    def airlock_fetch_evidence(
        case_id: str,
        question: str,
        seen_ids: list[str] | None = None,
        max_tokens: int | None = None,
    ) -> dict[str, Any]:
        return gateway.fetch_evidence(
            case_id,
            question,
            seen_ids=seen_ids,
            max_tokens=max_tokens,
        )

    @server.tool(
        name="airlock_scan",
        description=_TOOL_SCHEMAS[3]["description"],
    )
    def airlock_scan(path: str) -> dict[str, Any]:
        return gateway.scan(path)

    return server


def _run_stdlib_stdio_loop(
    gateway: AirlockMCPGateway,
    stdin: TextIO,
    stdout: TextIO,
) -> None:
    """Zero-dependency newline-delimited JSON-RPC 2.0 stdio transport loop."""

    for raw_line in stdin:
        line = raw_line.strip()
        if not line:
            continue
        try:
            message = json.loads(line)
        except json.JSONDecodeError as exc:
            err = _jsonrpc_error(None, -32700, f"Parse error: {exc.msg}")
            stdout.write(json.dumps(err, ensure_ascii=False) + "\n")
            stdout.flush()
            continue

        response = gateway.handle_jsonrpc_message(message)
        if response is not None:
            stdout.write(json.dumps(response, ensure_ascii=False) + "\n")
            stdout.flush()


def run_stdio_server(
    gateway: AirlockMCPGateway,
    *,
    use_fastmcp: bool = True,
    stdin: TextIO | None = None,
    stdout: TextIO | None = None,
) -> None:
    """Run the AI Airlock MCP Security Gateway over stdio.

    Prefers ``FastMCP`` when installed and using real process stdio; falls back
    seamlessly to the stdlib JSON-RPC stdio loop when ``mcp`` is absent or when
    explicit ``stdin``/``stdout`` streams are provided.
    """

    if use_fastmcp and stdin is None and stdout is None:
        try:
            server = build_fastmcp_server(gateway)
        except ImportError:
            pass
        else:
            server.run(transport="stdio")
            return

    _run_stdlib_stdio_loop(gateway, stdin or sys.stdin, stdout or sys.stdout)
