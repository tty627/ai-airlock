"""AI Airlock v2 transparent HTTP/SSE LLM privacy proxy & Live Web Console."""

from __future__ import annotations

from airlock.v2.proxy.app import (
    ApprovalQueueProtocol,
    ProxyAlertEvent,
    ProxyConfig,
    ProxyMetrics,
    TenantRegistryProtocol,
    WebhookDispatcherProtocol,
    create_proxy_app,
)
from airlock.v2.proxy.dashboard import render_dashboard_html

__all__ = [
    "ApprovalQueueProtocol",
    "ProxyAlertEvent",
    "ProxyConfig",
    "ProxyMetrics",
    "TenantRegistryProtocol",
    "WebhookDispatcherProtocol",
    "create_proxy_app",
    "render_dashboard_html",
]
