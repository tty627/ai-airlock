"""Zero-friction agent wrapper for AI Airlock v2 (``airlock-v2 wrap -- <cmd>``).

Starts an embedded FastAPI LLM Privacy Proxy on a free localhost TCP port in a
clean background ``uvicorn.Server`` thread, injects OpenAI/Anthropic/Airlock
environment variables into the wrapped child command, guarantees graceful
server shutdown even on ``KeyboardInterrupt`` or non-zero child exits, and
emits a strictly metadata-only Session Privacy Summary to ``stderr``.
"""

from __future__ import annotations

import inspect
import json
import os
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
import uuid
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, TextIO

from airlock.v2.contracts import PolicyConfig


def find_free_port(host: str = "127.0.0.1") -> int:
    """Bind an ephemeral TCP socket on *host* and return an available port."""

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind((host, 0))
        return int(sock.getsockname()[1])


def build_proxy_config(
    *,
    openai_upstream: str = "https://api.openai.com",
    anthropic_upstream: str = "https://api.anthropic.com",
    admin_token: str | None = None,
) -> Any:
    """Construct :class:`ProxyConfig` with graceful forward compatibility.

    Passes ``admin_token`` automatically when the installed ``ProxyConfig``
    supports it, while remaining cleanly compatible when it does not.
    """

    from airlock.v2.proxy import ProxyConfig

    kwargs: dict[str, Any] = {
        "openai_upstream": openai_upstream,
        "anthropic_upstream": anthropic_upstream,
    }
    if admin_token is not None:
        sig = inspect.signature(ProxyConfig)
        if "admin_token" in sig.parameters:
            kwargs["admin_token"] = admin_token
    return ProxyConfig(**kwargs)


@dataclass(frozen=True, slots=True)
class WrapResult:
    """Metadata-only summary of a wrapped command execution."""

    session_id: str
    command: tuple[str, ...]
    exit_code: int
    proxy_url: str
    dashboard_url: str
    duration_ms: int
    requests_proxied: int
    transformed_requests: int
    blocked_requests: int
    confirmation_required_requests: int
    spans_sanitized: int
    rehydrations: int
    detections_by_category: dict[str, int]
    detections_by_type: dict[str, int]
    audit_chain_status: str
    audit_chain_verified: bool
    audit_log: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "session_id": self.session_id,
            "command": list(self.command),
            "exit_code": self.exit_code,
            "proxy_url": self.proxy_url,
            "dashboard_url": self.dashboard_url,
            "duration_ms": self.duration_ms,
            "requests_proxied": self.requests_proxied,
            "transformed_requests": self.transformed_requests,
            "blocked_requests": self.blocked_requests,
            "confirmation_required_requests": self.confirmation_required_requests,
            "spans_sanitized": self.spans_sanitized,
            "rehydrations": self.rehydrations,
            "detections_by_category": dict(self.detections_by_category),
            "detections_by_type": dict(self.detections_by_type),
            "audit_chain_status": self.audit_chain_status,
            "audit_chain_verified": self.audit_chain_verified,
            "audit_log": self.audit_log,
        }


def format_wrap_summary(result: WrapResult) -> str:
    """Render a crisp, metadata-only Session Privacy Summary for stderr."""

    audit_suffix = f" ({result.audit_log})" if result.audit_log else ""
    lines = [
        f"[AI Airlock v2] Session Privacy Summary (session={result.session_id})",
        f"  Child exit code  : {result.exit_code}  (duration: {result.duration_ms} ms)",
        (
            f"  Requests proxied : {result.requests_proxied}  "
            f"(transformed: {result.transformed_requests}, "
            f"blocked: {result.blocked_requests}, "
            f"confirm-held: {result.confirmation_required_requests})"
        ),
        (
            f"  Privacy shields  : {result.spans_sanitized} spans sanitized, "
            f"{result.rehydrations} re-hydrated"
        ),
        f"  Audit chain      : {result.audit_chain_status}{audit_suffix}",
    ]
    if result.detections_by_category:
        breakdown = ", ".join(
            f"{cat}={count}" for cat, count in sorted(result.detections_by_category.items())
        )
        lines.append(f"  Detections       : {breakdown}")
    return "\n".join(lines) + "\n"


def _ensure_loopback_no_proxy(env: dict[str, str], connect_host: str) -> None:
    """Ensure local loopback traffic bypasses any ambient HTTP(S)_PROXY."""

    has_proxy = any(
        env.get(key)
        for key in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy", "ALL_PROXY")
    )
    if not has_proxy:
        return

    needed = {connect_host, "127.0.0.1", "localhost"}
    for key in ("NO_PROXY", "no_proxy"):
        existing = env.get(key, "")
        parts = [item.strip() for item in existing.split(",") if item.strip()]
        lowered = {item.lower() for item in parts}
        for host_item in sorted(needed):
            if host_item.lower() not in lowered:
                parts.append(host_item)
                lowered.add(host_item.lower())
        if key == "NO_PROXY" or key in env:
            env[key] = ",".join(parts)


def _wait_for_proxy_ready(
    *,
    health_url: str,
    server: Any,
    thread: threading.Thread,
    server_errors: list[BaseException],
    timeout_seconds: float,
) -> None:
    """Poll ``GET /_airlock/health`` with bounded timeout and no proxy hijack."""

    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    deadline = time.monotonic() + max(0.5, float(timeout_seconds))
    last_error: str | None = None

    while time.monotonic() < deadline:
        if server_errors:
            raise RuntimeError(
                f"AI Airlock proxy failed to start: {server_errors[0]}"
            ) from server_errors[0]
        if not thread.is_alive():
            raise RuntimeError(
                f"AI Airlock proxy thread exited before becoming ready ({last_error or 'unknown'})"
            )
        if getattr(server, "started", False):
            try:
                req = urllib.request.Request(health_url, method="GET")
                with opener.open(req, timeout=0.5) as resp:
                    if resp.status == 200:
                        payload = json.loads(resp.read().decode("utf-8"))
                        if isinstance(payload, dict) and payload.get("status") == "ok":
                            return
            except (OSError, urllib.error.URLError, ValueError) as exc:
                last_error = str(exc)
        time.sleep(0.025)

    raise TimeoutError(
        f"AI Airlock proxy did not become ready at {health_url} within {timeout_seconds:.1f}s"
    )


def run_wrapped_command(
    command: Sequence[str],
    *,
    policy: PolicyConfig | None = None,
    policy_path: str | Path | None = None,
    audit_log: str | Path | None = None,
    host: str = "127.0.0.1",
    port: int = 0,
    openai_upstream: str = "https://api.openai.com",
    anthropic_upstream: str = "https://api.anthropic.com",
    admin_token: str | None = None,
    session_id: str | None = None,
    startup_timeout_seconds: float = 10.0,
    shutdown_timeout_seconds: float = 5.0,
    cwd: str | Path | None = None,
    extra_env: Mapping[str, str] | None = None,
    print_summary: bool = True,
    stderr: TextIO | None = None,
) -> WrapResult:
    """Run *command* wrapped behind a live local AI Airlock v2 Privacy Proxy.

    1. Allocates an available localhost port (or binds explicit *port*).
    2. Launches ``AirlockEngine.create_proxy_app`` in a background uvicorn thread
       and waits for ``GET /_airlock/health`` readiness.
    3. Executes *command* via ``subprocess.run`` with OpenAI/Anthropic/Airlock
       base URLs and session ID injected into the child environment.
    4. Always stops the background proxy cleanly in ``finally:``.
    5. Emits a metadata-only Session Privacy Summary to *stderr* and returns
       :class:`WrapResult` containing the child's exact exit code.
    """

    cmd_tuple = tuple(str(arg) for arg in command)
    if not cmd_tuple:
        raise ValueError("Wrapped command must not be empty.")

    import uvicorn

    from airlock.v2.engine import AirlockEngine

    err_stream = stderr if stderr is not None else sys.stderr
    wrap_session_id = session_id or f"wrap_{uuid.uuid4().hex[:16]}"
    bind_host = host or "127.0.0.1"
    connect_host = "127.0.0.1" if bind_host in ("0.0.0.0", "::", "") else bind_host
    actual_port = int(port) if port and int(port) > 0 else find_free_port(bind_host)

    engine = AirlockEngine(
        policy=policy,
        policy_path=policy_path,
        audit_log=audit_log,
    )
    proxy_cfg = build_proxy_config(
        openai_upstream=openai_upstream,
        anthropic_upstream=anthropic_upstream,
        admin_token=admin_token,
    )
    app = engine.create_proxy_app(config=proxy_cfg)

    class _BackgroundUvicornServer(uvicorn.Server):
        def install_signal_handlers(self) -> None:  # pragma: no cover - thread safety hook
            return

    uvicorn_kwargs: dict[str, Any] = {
        "host": bind_host,
        "port": actual_port,
        "log_level": "error",
        "access_log": False,
    }
    uvicorn_sig = inspect.signature(uvicorn.Config).parameters
    if "timeout_graceful_shutdown" in uvicorn_sig:
        uvicorn_kwargs["timeout_graceful_shutdown"] = 2
    if "ws" in uvicorn_sig:
        uvicorn_kwargs["ws"] = "none"

    uv_config = uvicorn.Config(app, **uvicorn_kwargs)
    server = _BackgroundUvicornServer(uv_config)
    server_errors: list[BaseException] = []

    def _serve() -> None:
        try:
            server.run()
        except BaseException as exc:  # pragma: no cover - defensive thread error capture
            server_errors.append(exc)

    thread = threading.Thread(
        target=_serve,
        name=f"airlock-wrap-proxy-{actual_port}",
        daemon=True,
    )
    thread.start()

    proxy_url = f"http://{connect_host}:{actual_port}"
    dashboard_url = f"{proxy_url}/_airlock/ui"
    health_url = f"{proxy_url}/_airlock/health"

    started = time.perf_counter()
    exit_code = 1

    try:
        _wait_for_proxy_ready(
            health_url=health_url,
            server=server,
            thread=thread,
            server_errors=server_errors,
            timeout_seconds=startup_timeout_seconds,
        )

        child_env = os.environ.copy()
        if extra_env:
            for k, v in extra_env.items():
                child_env[str(k)] = str(v)

        child_env["OPENAI_BASE_URL"] = f"{proxy_url}/v1"
        child_env["OPENAI_API_BASE"] = f"{proxy_url}/v1"
        child_env["ANTHROPIC_BASE_URL"] = proxy_url
        child_env["AIRLOCK_PROXY_URL"] = proxy_url
        child_env["AIRLOCK_DASHBOARD_URL"] = dashboard_url
        child_env["AIRLOCK_SESSION_ID"] = wrap_session_id
        _ensure_loopback_no_proxy(child_env, connect_host)

        if print_summary:
            err_stream.write(
                f"[AI Airlock v2] Proxy active at {proxy_url} "
                f"(dashboard: {dashboard_url}, session: {wrap_session_id})\n"
            )
            err_stream.flush()

        try:
            completed = subprocess.run(
                list(cmd_tuple),
                env=child_env,
                cwd=str(cwd) if cwd is not None else None,
                check=False,
            )
            exit_code = int(completed.returncode)
        except KeyboardInterrupt:
            exit_code = 130
    finally:
        server.should_exit = True
        thread.join(timeout=max(0.5, float(shutdown_timeout_seconds)))

    duration_ms = max(0, int((time.perf_counter() - started) * 1000))
    metrics_obj = getattr(app.state, "metrics", None)
    snapshot: dict[str, Any] = (
        metrics_obj.snapshot() if metrics_obj is not None and hasattr(metrics_obj, "snapshot") else {}
    )
    audit_ok, _audit_err = engine.verify_audit()

    result = WrapResult(
        session_id=wrap_session_id,
        command=cmd_tuple,
        exit_code=exit_code,
        proxy_url=proxy_url,
        dashboard_url=dashboard_url,
        duration_ms=duration_ms,
        requests_proxied=int(snapshot.get("total_requests", 0)),
        transformed_requests=int(snapshot.get("transformed_requests", 0)),
        blocked_requests=int(snapshot.get("blocked_requests", 0)),
        confirmation_required_requests=int(snapshot.get("confirmation_required_requests", 0)),
        spans_sanitized=int(snapshot.get("total_sanitized_spans", 0)),
        rehydrations=int(snapshot.get("total_rehydrations", 0)),
        detections_by_category={
            str(k): int(v) for k, v in dict(snapshot.get("detections_by_category", {})).items()
        },
        detections_by_type={
            str(k): int(v) for k, v in dict(snapshot.get("detections_by_type", {})).items()
        },
        audit_chain_status="VERIFIED" if audit_ok else "TAMPERED",
        audit_chain_verified=bool(audit_ok),
        audit_log=str(audit_log) if audit_log is not None else None,
    )

    if print_summary:
        err_stream.write(format_wrap_summary(result))
        err_stream.flush()

    return result


__all__ = [
    "WrapResult",
    "build_proxy_config",
    "find_free_port",
    "format_wrap_summary",
    "run_wrapped_command",
]
