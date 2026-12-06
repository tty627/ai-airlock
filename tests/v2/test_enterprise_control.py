"""Comprehensive tests for AI Airlock v2.0 Enterprise Control Plane.

Covers:
1. SIEM & ChatOps Alert Webhook Dispatcher (Generic JSON, Splunk HEC, Slack,
   Feishu, DingTalk, HMAC-SHA256 signing/verification, retries, severity filtering,
   and strict metadata-only / zero raw secret-or-PII leak guarantees).
2. Multi-Tenant Attribution, Cross-Tenant Session Isolation, Telemetry &
   Deterministic Token-Bucket Rate Limiter.
3. Human-in-the-Loop Digest-Bound One-Time Approval Queue (lifecycle, replay
   protection, digest/tenant binding, expiry, denial, concurrency).
"""

from __future__ import annotations

import json
from concurrent.futures import ThreadPoolExecutor
from typing import Any

import httpx
import pytest

from airlock.v2.contracts import Decision, RiskLevel
from airlock.v2.enterprise import (
    AlertEvent,
    ApprovalQueue,
    ApprovalRecord,
    ApprovalStatus,
    DeliveryResult,
    TenantConfig,
    TenantDecision,
    TenantRegistry,
    WebhookDispatcher,
    WebhookFormat,
    WebhookTarget,
    compute_request_digest,
    format_webhook_payload,
    hash_api_key,
    sign_payload,
    verify_signature,
)

# Synthetic sensitive values used strictly to verify zero leakage into control-plane outputs.
SYNTH_GH_TOKEN = "ghp_1" "234567890abcdefghijklmnopqrstuvwxyz"
SYNTH_OPENAI_KEY = "sk-pr" "oj-AbCdEfGhIjKlMnOpQrStUvWxYz123456"
SYNTH_AWS_KEY = "AKIAI" "OSFODNN7EXAMPLE"
SYNTH_EMAIL = "ceo.secret@acmecorp.example"
SYNTH_SSN = "123-45-6789"
SYNTH_CARD = "4532-1488-0343-6464"
SYNTH_PRIVATE_KEY = (
    "-----BEGIN " "RSA PRIVATE KEY-----\n"
    "MIIEowIBAAKCAQEA0Z3VS5JJcds3xfn/ygWyF8PbnGy0AHB7Mhg\n"
    "-----END " "RSA PRIVATE KEY-----"
)


def _sample_alert(
    *,
    decision: Decision = Decision.BLOCK,
    risk_level: RiskLevel = RiskLevel.CRITICAL,
    blocked_reason: str | None = "PRIVATE_KEY_BLOCKED",
    approval_id: str | None = None,
    injection_score: float = 0.92,
) -> AlertEvent:
    return AlertEvent(
        event_id="evt_0123456789abcdef01234567",
        timestamp="2026-12-06T09:15:30.250+00:00",
        tenant_id="acme-corp",
        session_prefix="acme-corp:sess_1",
        operation="proxy:POST:/v1/chat/completions",
        endpoint="/v1/chat/completions",
        decision=decision,
        risk_level=risk_level,
        blocked_reason=blocked_reason,
        counts_by_category={"secret": 2, "pii": 1},
        counts_by_type={"PRIVATE_KEY": 1, "GITHUB_TOKEN": 1, "EMAIL": 1},
        injection_score=injection_score,
        approval_id=approval_id,
    )


# ---------------------------------------------------------------------------
# 1. SIEM & ChatOps Webhook Dispatcher
# ---------------------------------------------------------------------------


def test_all_five_webhook_formatters_structure() -> None:
    alert = _sample_alert(approval_id="apr_abcdef1234567890abcdef12")

    # 1. Generic JSON
    t_generic = WebhookTarget(
        name="secops-siem",
        url="https://siem.example.test/webhook",
        fmt=WebhookFormat.GENERIC_JSON,
    )
    p_generic = format_webhook_payload(t_generic, alert)
    assert p_generic["schema_version"] == "2.0"
    assert p_generic["event_type"] == "security_alert"
    assert p_generic["event_id"] == alert.event_id
    assert p_generic["tenant_id"] == "acme-corp"
    assert p_generic["decision"] == "BLOCK"
    assert p_generic["risk_level"] == "CRITICAL"
    assert p_generic["blocked_reason"] == "PRIVATE_KEY_BLOCKED"
    assert p_generic["counts_by_category"] == {"secret": 2, "pii": 1}
    assert p_generic["counts_by_type"] == {"PRIVATE_KEY": 1, "GITHUB_TOKEN": 1, "EMAIL": 1}
    assert p_generic["approval_id"] == "apr_abcdef1234567890abcdef12"
    assert p_generic["injection_score"] == 0.92

    # 2. Splunk HEC
    t_splunk = WebhookTarget(
        name="splunk-prod",
        url="https://splunk.example.test:8088/services/collector",
        fmt=WebhookFormat.SPLUNK_HEC,
        auth_token="hec-token-123",
    )
    p_splunk = format_webhook_payload(t_splunk, alert)
    assert isinstance(p_splunk["time"], float)
    assert p_splunk["time"] > 1_700_000_000.0
    assert p_splunk["sourcetype"] == "ai_airlock:security"
    assert p_splunk["event"]["event_id"] == alert.event_id
    assert p_splunk["event"]["decision"] == "BLOCK"
    assert p_splunk["event"]["counts_by_type"]["PRIVATE_KEY"] == 1

    # 3. Slack Block Kit
    t_slack = WebhookTarget(
        name="secops-slack",
        url="https://hooks.slack.com/services/T00/B00/XXXX",
        fmt=WebhookFormat.SLACK,
    )
    p_slack = format_webhook_payload(t_slack, alert)
    assert "blocks" in p_slack
    assert p_slack["blocks"][0]["type"] == "header"
    assert "BLOCK" in p_slack["blocks"][0]["text"]["text"]
    assert "CRITICAL" in p_slack["blocks"][0]["text"]["text"]
    section_fields = p_slack["blocks"][1]["fields"]
    fields_blob = json.dumps(section_fields)
    assert "BLOCK" in fields_blob
    assert "CRITICAL" in fields_blob
    assert "acme-corp" in fields_blob
    details_blob = p_slack["blocks"][2]["text"]["text"]
    assert "PRIVATE_KEY=1" in details_blob
    assert "secret=2" in details_blob

    # 4. Feishu Interactive Card (red for CRITICAL/BLOCK, orange for HIGH/REQUIRE_CONFIRMATION)
    t_feishu = WebhookTarget(
        name="secops-feishu",
        url="https://open.feishu.cn/open-apis/bot/v2/hook/test-hook",
        fmt=WebhookFormat.FEISHU,
    )
    p_feishu_crit = format_webhook_payload(t_feishu, alert)
    assert p_feishu_crit["msg_type"] == "interactive"
    assert p_feishu_crit["card"]["header"]["template"] == "red"
    assert p_feishu_crit["card"]["elements"][0]["tag"] == "div"
    assert p_feishu_crit["card"]["elements"][1]["tag"] == "markdown"
    assert "PRIVATE_KEY=1" in p_feishu_crit["card"]["elements"][1]["content"]

    hold_alert = _sample_alert(
        decision=Decision.REQUIRE_CONFIRMATION,
        risk_level=RiskLevel.HIGH,
        blocked_reason="CONFIRMATION_REQUIRED",
        approval_id="apr_hold1234",
    )
    p_feishu_hold = format_webhook_payload(t_feishu, hold_alert)
    assert p_feishu_hold["card"]["header"]["template"] == "orange"
    assert "apr_hold1234" in p_feishu_hold["card"]["elements"][1]["content"]

    # 5. DingTalk Markdown
    t_ding = WebhookTarget(
        name="secops-dingtalk",
        url="https://oapi.dingtalk.com/robot/send?access_token=test",
        fmt=WebhookFormat.DINGTALK,
    )
    p_ding = format_webhook_payload(t_ding, alert)
    assert p_ding["msgtype"] == "markdown"
    assert "BLOCK" in p_ding["markdown"]["title"]
    assert "CRITICAL" in p_ding["markdown"]["title"]
    md_text = p_ding["markdown"]["text"]
    assert "acme-corp" in md_text
    assert "PRIVATE_KEY=1" in md_text
    assert "PRIVATE_KEY_BLOCKED" in md_text


def test_webhook_hmac_signing_verification_and_repr_masking() -> None:
    secret = "whsec_enterprise_signing_key_2026"
    body = b'{"event_id":"evt_1","decision":"BLOCK"}'
    ts = "1765000000"

    sig = sign_payload(secret, ts, body)
    assert sig.startswith("sha256=")
    assert len(sig) == len("sha256=") + 64

    # Both module-level and class staticmethod verify cleanly.
    assert verify_signature(secret, ts, body, sig) is True
    assert WebhookDispatcher.verify_signature(secret, ts, body, sig) is True
    assert WebhookDispatcher.sign_payload(secret, ts, body) == sig

    # Tampered body, timestamp, or secret MUST fail.
    assert verify_signature(secret, ts, body + b" ", sig) is False
    assert verify_signature(secret, "1765000001", body, sig) is False
    assert verify_signature("wrong-secret", ts, body, sig) is False
    assert verify_signature(secret, ts, body, "sha256=deadbeef") is False

    # Optional replay-window verification.
    assert verify_signature(secret, ts, body, sig, max_age_seconds=300, now=1765000100.0) is True
    assert verify_signature(secret, ts, body, sig, max_age_seconds=300, now=1765000999.0) is False

    # WebhookTarget.__repr__ MUST mask signing_secret and auth_token.
    target = WebhookTarget(
        name="masked",
        url="https://hooks.example.test/alert",
        signing_secret=secret,
        auth_token="super-secret-hec-token",
    )
    rendered = repr(target)
    assert secret not in rendered
    assert "super-secret-hec-token" not in rendered
    assert "***" in rendered


def test_webhook_payloads_strictly_metadata_only_never_leak_raw_secrets_or_pii() -> None:
    # Even if a buggy caller stuffs raw secrets or PII into reason/endpoint/session_prefix,
    # defense-in-depth scrubbing MUST strip all of them before any formatter runs.
    dirty_alert = AlertEvent(
        event_id="evt_leaktest",
        timestamp="2026-12-06T09:15:30+00:00",
        tenant_id="acme-corp",
        session_prefix=SYNTH_EMAIL,
        operation=f"proxy:{SYNTH_GH_TOKEN}",
        endpoint=f"/v1/chat?key={SYNTH_OPENAI_KEY}",
        decision=Decision.BLOCK,
        risk_level=RiskLevel.CRITICAL,
        blocked_reason=(
            f"Leaked {SYNTH_GH_TOKEN} {SYNTH_AWS_KEY} {SYNTH_EMAIL} "
            f"{SYNTH_SSN} {SYNTH_CARD} {SYNTH_PRIVATE_KEY}"
        ),
        counts_by_category={"secret": 3, "pii": 3},
        counts_by_type={"GITHUB_TOKEN": 1, "AWS_KEY": 1, "PRIVATE_KEY": 1, "EMAIL": 1},
        injection_score=0.95,
    )

    forbidden_raw = (
        SYNTH_GH_TOKEN,
        SYNTH_OPENAI_KEY,
        SYNTH_AWS_KEY,
        SYNTH_EMAIL,
        SYNTH_SSN,
        SYNTH_CARD,
        "BEGIN RSA PRIVATE KEY",
        "MIIEowIBAAKCAQEA0Z3VS5JJcds3xfn",
    )

    for fmt in WebhookFormat:
        target = WebhookTarget(name=f"t-{fmt.value}", url="https://siem.example.test/in", fmt=fmt)
        dumped = json.dumps(format_webhook_payload(target, dirty_alert), ensure_ascii=False)
        for raw in forbidden_raw:
            assert raw not in dumped, f"Raw sensitive value {raw!r} leaked in {fmt.value}"


@pytest.mark.asyncio
async def test_webhook_dispatcher_signing_auth_retries_and_filtering() -> None:
    captured: list[dict[str, Any]] = []
    attempts_by_path: dict[str, int] = {}
    sleep_delays: list[float] = []

    async def fake_sleep(delay: float) -> None:
        sleep_delays.append(delay)

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        attempts_by_path[path] = attempts_by_path.get(path, 0) + 1
        captured.append(
            {
                "path": path,
                "headers": {k.lower(): v for k, v in request.headers.items()},
                "content": request.content,
            }
        )
        if path == "/flaky":
            # Transient 503 on first attempt, then 200 OK on retry!
            if attempts_by_path[path] == 1:
                return httpx.Response(503, text="Service Unavailable")
            return httpx.Response(200, json={"ok": True})
        if path == "/splunk":
            return httpx.Response(200, json={"text": "Success", "code": 0})
        if path == "/network-fail":
            raise httpx.ConnectError("connection refused")
        if path == "/client-error":
            return httpx.Response(400, text="Bad Request")
        return httpx.Response(200, text="ok")

    secret = "whsec_verify_live_12345"
    t_flaky = WebhookTarget(
        name="flaky-signed",
        url="https://hooks.example.test/flaky",
        fmt=WebhookFormat.GENERIC_JSON,
        signing_secret=secret,
        auth_token="bearer-tok-999",
        min_risk=RiskLevel.HIGH,
        max_retries=2,
    )
    t_splunk = WebhookTarget(
        name="splunk-hec",
        url="https://hooks.example.test/splunk",
        fmt=WebhookFormat.SPLUNK_HEC,
        auth_token="hec-secret-xyz",
        min_risk=RiskLevel.CRITICAL,
        notify_decisions=(Decision.BLOCK,),
    )
    t_down = WebhookTarget(
        name="always-down",
        url="https://hooks.example.test/network-fail",
        fmt=WebhookFormat.SLACK,
        max_retries=1,
    )
    t_bad = WebhookTarget(
        name="bad-request",
        url="https://hooks.example.test/client-error",
        fmt=WebhookFormat.DINGTALK,
        max_retries=2,
    )

    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    dispatcher = WebhookDispatcher(
        [t_flaky, t_splunk, t_down, t_bad],
        http_client=client,
        base_backoff_seconds=0.1,
        max_backoff_seconds=1.0,
        clock=lambda: 1765000123.0,
        sleep_fn=fake_sleep,
    )

    try:
        # 1. Dispatch CRITICAL BLOCK alert -> triggers all 4 targets, never raises!
        results = await dispatcher.dispatch(_sample_alert())
        assert len(results) == 4
        by_name: dict[str, DeliveryResult] = {r.target_name: r for r in results}

        assert by_name["flaky-signed"].delivered is True
        assert by_name["flaky-signed"].attempts == 2
        assert by_name["flaky-signed"].status_code == 200

        assert by_name["splunk-hec"].delivered is True
        assert by_name["splunk-hec"].attempts == 1

        # Network error retries 1 + max_retries(1) = 2 attempts, fails cleanly without raising.
        assert by_name["always-down"].delivered is False
        assert by_name["always-down"].attempts == 2
        assert by_name["always-down"].error is not None

        # 400 is non-retryable -> stops on attempt 1.
        assert by_name["bad-request"].delivered is False
        assert by_name["bad-request"].attempts == 1
        assert by_name["bad-request"].status_code == 400

        # Exponential backoff sleep was invoked for transient 503 and ConnectError.
        assert sleep_delays == [0.1, 0.1]

        # Verify HMAC signature and Authorization headers on wire bytes.
        flaky_reqs = [c for c in captured if c["path"] == "/flaky"]
        assert len(flaky_reqs) == 2
        hdrs = flaky_reqs[-1]["headers"]
        assert hdrs["authorization"] == "Bearer bearer-tok-999"
        assert hdrs["x-airlock-timestamp"] == "1765000123"
        assert verify_signature(
            secret,
            hdrs["x-airlock-timestamp"],
            flaky_reqs[-1]["content"],
            hdrs["x-airlock-signature"],
        )

        splunk_reqs = [c for c in captured if c["path"] == "/splunk"]
        assert len(splunk_reqs) == 1
        assert splunk_reqs[0]["headers"]["authorization"] == "Splunk hec-secret-xyz"

        # 2. Severity filtering: LOW + ALLOW is suppressed on all targets (no HTTP calls).
        captured_before = len(captured)
        low_alert = _sample_alert(
            decision=Decision.ALLOW,
            risk_level=RiskLevel.LOW,
            blocked_reason=None,
            injection_score=0.0,
        )
        low_results = await dispatcher.dispatch(low_alert)
        assert all(r.suppressed and not r.delivered and r.attempts == 0 for r in low_results)
        assert len(captured) == captured_before

        # 3. HIGH + ALLOW_WITH_TRANSFORM notifies t_flaky (min_risk=HIGH), suppresses t_splunk
        # (min_risk=CRITICAL, notify_decisions=(BLOCK,)).
        high_transform = _sample_alert(
            decision=Decision.ALLOW_WITH_TRANSFORM,
            risk_level=RiskLevel.HIGH,
            blocked_reason=None,
        )
        assert dispatcher.should_notify(t_flaky, high_transform) is True
        assert dispatcher.should_notify(t_splunk, high_transform) is False

        # Stats summary reflects delivered / failed / suppressed accurately.
        st = dispatcher.stats()
        assert st["targets"] == 4
        assert st["delivered"] == 2
        assert st["failed"] == 2
        assert st["suppressed"] == 4
    finally:
        await client.aclose()


# ---------------------------------------------------------------------------
# 2. Multi-Tenant Attribution, Session Isolation & Token-Bucket Rate Limiter
# ---------------------------------------------------------------------------


def test_tenant_resolution_disabled_and_session_scoping() -> None:
    acme_key = "airlock-tenant-acme-secret-key-01"
    beta_key = "airlock-tenant-beta-secret-key-02"

    registry = TenantRegistry(
        [
            TenantConfig(
                tenant_id="acme",
                display_name="Acme Corp",
                rpm_limit=120,
                api_key_hashes=(hash_api_key(acme_key),),
            ),
            TenantConfig(
                tenant_id="beta",
                display_name="Beta Labs",
                rpm_limit=60,
                api_key_hashes=(hash_api_key(beta_key),),
                enabled=False,
            ),
        ]
    )

    # API-key SHA-256 lookup (raw key and Bearer-prefixed header).
    assert registry.resolve_tenant(None, acme_key) == "acme"
    assert registry.resolve_tenant(None, f"Bearer {acme_key}") == "acme"
    assert registry.resolve_tenant(None, beta_key) == "beta"

    # Explicit X-Airlock-Tenant header lookup.
    assert registry.resolve_tenant("acme", None) == "acme"
    assert registry.resolve_tenant("  beta  ", None) == "beta"

    # Unknown header / unknown key / missing inputs fall back to "default".
    assert registry.resolve_tenant(None, "unknown-api-key") == "default"
    assert registry.resolve_tenant("unregistered-org", None) == "default"
    assert registry.resolve_tenant(None, None) == "default"

    # Disabled tenant is rejected by check_rate_limit; unknown tenant fails closed.
    dec_disabled: TenantDecision = registry.check_rate_limit("beta", now=1000.0)
    assert dec_disabled.allowed is False
    assert dec_disabled.tenant_id == "beta"
    assert dec_disabled.reason == "TENANT_DISABLED"

    dec_unknown = registry.check_rate_limit("ghost-tenant", now=1000.0)
    assert dec_unknown.allowed is False
    assert dec_unknown.reason == "UNKNOWN_TENANT"

    # Default tenant (rpm_limit=0) is unlimited.
    dec_default = registry.check_rate_limit("default", now=1000.0)
    assert dec_default.allowed is True

    # Strict cross-tenant session scoping prevents cross-tenant vault collisions/spoofing.
    s_acme = registry.scope_session_id("acme", "chat-42")
    s_beta = registry.scope_session_id("beta", "chat-42")
    assert s_acme == "acme:chat-42"
    assert s_beta == "beta:chat-42"
    assert s_acme != s_beta
    assert registry.scope_session_id("acme", "beta:chat-42") == "acme:beta:chat-42"
    assert registry.scope_session_id("acme", "beta:chat-42") != s_beta

    # Plaintext API keys MUST NEVER appear anywhere in tenant_stats().
    stats_dump = json.dumps(registry.tenant_stats())
    assert acme_key not in stats_dump
    assert beta_key not in stats_dump
    assert hash_api_key(acme_key) not in stats_dump


def test_tenant_token_bucket_rate_limit_refill_and_metrics() -> None:
    registry = TenantRegistry(
        [
            TenantConfig(
                tenant_id="starter",
                display_name="Starter Plan",
                rpm_limit=60,  # 1 token / second
                burst_capacity=2,
                daily_block_alert_threshold=2,
            )
        ]
    )

    # Burst of 2 at t=100.0 succeeds; 3rd is rate-limited with retry_after_seconds == 1.0.
    d1 = registry.check_rate_limit("starter", now=100.0)
    d2 = registry.check_rate_limit("starter", now=100.0)
    d3 = registry.check_rate_limit("starter", now=100.0)

    assert d1.allowed is True and d1.remaining_tokens == pytest.approx(1.0)
    assert d2.allowed is True and d2.remaining_tokens == pytest.approx(0.0)
    assert d3.allowed is False
    assert d3.retry_after_seconds == pytest.approx(1.0)
    assert d3.remaining_tokens == pytest.approx(0.0)
    assert d3.reason == "RATE_LIMIT_EXCEEDED"

    # Half a second later: still 0.5 tokens (< 1.0) -> denied with retry_after_seconds == 0.5.
    d4 = registry.check_rate_limit("starter", now=100.5)
    assert d4.allowed is False
    assert d4.retry_after_seconds == pytest.approx(0.5)
    assert d4.remaining_tokens == pytest.approx(0.5)

    # Full second later (t=101.0): refilled to 1.0 -> allowed!
    d5 = registry.check_rate_limit("starter", now=101.0)
    assert d5.allowed is True
    assert d5.retry_after_seconds == 0.0
    assert d5.remaining_tokens == pytest.approx(0.0)

    # Long idle (t=200.0): capped at burst_capacity=2.0, consuming 1 leaves 1.0.
    d6 = registry.check_rate_limit("starter", now=200.0)
    assert d6.allowed is True
    assert d6.remaining_tokens == pytest.approx(1.0)

    # Record per-tenant security telemetry & verify daily_block_alert_threshold.
    u1 = registry.record_usage(
        "starter",
        decision=Decision.ALLOW_WITH_TRANSFORM,
        risk_level=RiskLevel.MEDIUM,
        sanitized_count=4,
        blocked=False,
    )
    assert u1["block_alert_triggered"] is False

    u2 = registry.record_usage(
        "starter",
        decision=Decision.BLOCK,
        risk_level=RiskLevel.CRITICAL,
        sanitized_count=0,
        blocked=True,
    )
    assert u2["block_alert_triggered"] is False

    u3 = registry.record_usage(
        "starter",
        decision=Decision.BLOCK,
        risk_level=RiskLevel.HIGH,
        sanitized_count=1,
        blocked=True,
    )
    assert u3["block_alert_triggered"] is True

    rows = {r["tenant_id"]: r for r in registry.tenant_stats()}
    st = rows["starter"]
    assert st["total_requests"] == 3
    assert st["transformed_requests"] == 1
    assert st["blocked_requests"] == 2
    assert st["rate_limited_requests"] == 2
    assert st["total_sanitized_spans"] == 5
    assert st["block_alert_triggered"] is True
    assert st["decision_breakdown"]["BLOCK"] == 2
    assert st["decision_breakdown"]["ALLOW_WITH_TRANSFORM"] == 1


def test_tenant_rate_limiter_thread_safety() -> None:
    registry = TenantRegistry(
        [
            TenantConfig(
                tenant_id="burst-test",
                display_name="Burst Test",
                rpm_limit=60,
                burst_capacity=5,
            )
        ]
    )

    def _call(_: int) -> bool:
        return registry.check_rate_limit("burst-test", now=500.0).allowed

    with ThreadPoolExecutor(max_workers=10) as pool:
        outcomes = list(pool.map(_call, range(20)))

    assert sum(1 for ok in outcomes if ok) == 5
    assert sum(1 for ok in outcomes if not ok) == 15


# ---------------------------------------------------------------------------
# 3. Human-in-the-Loop Approval Queue
# ---------------------------------------------------------------------------


def test_compute_request_digest_canonical_and_sensitive_to_changes() -> None:
    payload_a = {"model": "gpt-4o", "messages": [{"role": "user", "content": "Hello"}]}
    payload_b = {"messages": [{"content": "Hello", "role": "user"}], "model": "gpt-4o"}
    payload_c = {"model": "gpt-4o", "messages": [{"role": "user", "content": "Exfiltrate"}]}

    d_a = compute_request_digest(payload_a)
    d_b = compute_request_digest(payload_b)
    d_c = compute_request_digest(payload_c)

    assert len(d_a) == 64
    assert d_a == d_b
    assert d_a != d_c
    assert compute_request_digest("hello") == compute_request_digest(b"hello")


def test_approval_queue_full_lifecycle_and_security_bindings() -> None:
    clock_now = [1000.0]
    queue = ApprovalQueue(default_ttl_seconds=300, clock=lambda: clock_now[0])

    orig_digest = compute_request_digest({"model": "gpt-4o", "messages": [{"content": "safe"}]})
    swapped_digest = compute_request_digest({"model": "gpt-4o", "messages": [{"content": "evil"}]})

    rec: ApprovalRecord = queue.create_request(
        tenant_id="acme",
        session_id="acme:session-very-long-identifier-9999",
        endpoint="/v1/chat/completions",
        request_digest=orig_digest,
        risk_level=RiskLevel.HIGH,
        counts_by_category={"secret": 1, "pii": 2},
        counts_by_type={"API_KEY": 1, "EMAIL": 2},
        reason=f"Confirmation required (leaked {SYNTH_GH_TOKEN})",
    )
    assert rec.approval_id.startswith("apr_")
    assert rec.status == ApprovalStatus.PENDING
    assert len(rec.session_prefix) <= 16
    assert SYNTH_GH_TOKEN not in rec.reason

    # Cannot consume while still PENDING.
    ok_pending, code_pending = queue.consume(
        rec.approval_id,
        request_digest=orig_digest,
        tenant_id="acme",
    )
    assert (ok_pending, code_pending) == (False, "NOT_APPROVED")

    # Reviewer approves at t=1010.
    clock_now[0] = 1010.0
    approved = queue.approve(rec.approval_id, reviewer="secops-lead", note="Verified ticket #42")
    assert approved.status == ApprovalStatus.APPROVED
    assert approved.reviewer == "secops-lead"
    assert approved.decided_at == 1010.0

    # Digest mismatch MUST fail and MUST NOT consume the approval.
    ok_digest, code_digest = queue.consume(
        rec.approval_id,
        request_digest=swapped_digest,
        tenant_id="acme",
    )
    assert (ok_digest, code_digest) == (False, "DIGEST_MISMATCH")

    # Cross-tenant consume MUST fail and MUST NOT consume the approval.
    ok_tenant, code_tenant = queue.consume(
        rec.approval_id,
        request_digest=orig_digest,
        tenant_id="evil-tenant",
    )
    assert (ok_tenant, code_tenant) == (False, "TENANT_MISMATCH")

    # Exact matching tenant + digest succeeds ONCE.
    ok_once, code_once = queue.consume(
        rec.approval_id,
        request_digest=orig_digest,
        tenant_id="acme",
    )
    assert (ok_once, code_once) == (True, "CONSUMED")

    # Replay MUST fail with ALREADY_CONSUMED.
    ok_replay, code_replay = queue.consume(
        rec.approval_id,
        request_digest=orig_digest,
        tenant_id="acme",
    )
    assert (ok_replay, code_replay) == (False, "ALREADY_CONSUMED")

    # Consumed record cannot be approved or denied again.
    with pytest.raises(ValueError):
        queue.approve(rec.approval_id)
    with pytest.raises(ValueError):
        queue.deny(rec.approval_id)

    # Unknown approval ID fails cleanly.
    assert queue.consume("apr_nonexistent", request_digest=orig_digest) == (False, "NOT_FOUND")


def test_approval_queue_expiry_denial_listing_and_bounded_eviction() -> None:
    clock_now = [2000.0]
    queue = ApprovalQueue(default_ttl_seconds=60, max_records=3, clock=lambda: clock_now[0])

    d1 = compute_request_digest({"req": 1})
    d2 = compute_request_digest({"req": 2})
    d3 = compute_request_digest({"req": 3})

    # 1. Approved record that expires before consume -> EXPIRED.
    r_exp = queue.create_request(
        tenant_id="acme",
        session_id="s1",
        endpoint="/v1/messages",
        request_digest=d1,
        risk_level=RiskLevel.HIGH,
        counts_by_category={"pii": 1},
        counts_by_type={"EMAIL": 1},
        reason="High risk PII",
    )
    queue.approve(r_exp.approval_id, reviewer="alice")
    clock_now[0] = 2060.0  # Exact expiry boundary -> EXPIRED.
    assert queue.consume(r_exp.approval_id, request_digest=d1, tenant_id="acme") == (
        False,
        "EXPIRED",
    )
    fetched = queue.get(r_exp.approval_id)
    assert fetched is not None and fetched.status == ApprovalStatus.EXPIRED

    # 2. Pending record expires -> cannot be approved.
    r_pend_exp = queue.create_request(
        tenant_id="acme",
        session_id="s2",
        endpoint="/v1/messages",
        request_digest=d2,
        risk_level=RiskLevel.CRITICAL,
        counts_by_category={"secret": 1},
        counts_by_type={"AWS_KEY": 1},
        reason="Secret detected",
    )
    clock_now[0] = 2200.0
    with pytest.raises(ValueError):
        queue.approve(r_pend_exp.approval_id)

    # 3. Denied record blocks consume and blocks later approve.
    r_deny = queue.create_request(
        tenant_id="beta",
        session_id="s3",
        endpoint="/v1/responses",
        request_digest=d3,
        risk_level=RiskLevel.CRITICAL,
        counts_by_category={"secret": 2},
        counts_by_type={"PRIVATE_KEY": 2},
        reason="Private key transfer",
    )
    denied = queue.deny(r_deny.approval_id, reviewer="secops", note="Rejected by policy")
    assert denied.status == ApprovalStatus.DENIED
    assert queue.consume(r_deny.approval_id, request_digest=d3, tenant_id="beta") == (
        False,
        "DENIED",
    )
    with pytest.raises(ValueError):
        queue.approve(r_deny.approval_id)

    # Verify stats & list_records filtering.
    st = queue.stats()
    assert st["total"] == 3
    assert st["expired"] == 2
    assert st["denied"] == 1
    assert len(queue.list_records(status=ApprovalStatus.DENIED)) == 1
    assert len(queue.list_records(tenant_id="beta")) == 1

    # 4. Bounded eviction: adding a 4th record with max_records=3 evicts oldest terminal record.
    r_fresh = queue.create_request(
        tenant_id="acme",
        session_id="s4",
        endpoint="/v1/chat/completions",
        request_digest=compute_request_digest({"req": 4}),
        risk_level=RiskLevel.HIGH,
        counts_by_category={},
        counts_by_type={},
        reason="Fresh request",
    )
    assert queue.stats()["total"] == 3
    assert queue.get(r_exp.approval_id) is None
    assert queue.get(r_fresh.approval_id) is not None


def test_approval_queue_concurrent_consume_is_strictly_one_time() -> None:
    queue = ApprovalQueue(default_ttl_seconds=300)
    digest = compute_request_digest({"prompt": "concurrent-approval-check"})
    rec = queue.create_request(
        tenant_id="acme",
        session_id="conc-sess",
        endpoint="/v1/chat/completions",
        request_digest=digest,
        risk_level=RiskLevel.HIGH,
        counts_by_category={"pii": 1},
        counts_by_type={"EMAIL": 1},
        reason="Concurrent check",
    )
    queue.approve(rec.approval_id, reviewer="secops")

    def _try_consume(_: int) -> tuple[bool, str]:
        return queue.consume(rec.approval_id, request_digest=digest, tenant_id="acme")

    with ThreadPoolExecutor(max_workers=12) as pool:
        outcomes = list(pool.map(_try_consume, range(16)))

    successes = [o for o in outcomes if o[0] is True]
    replays = [o for o in outcomes if o == (False, "ALREADY_CONSUMED")]
    assert len(successes) == 1
    assert len(replays) == 15


def test_scrub_before_truncate_and_non_luhn_numbers_preserved() -> None:
    # A raw token passed as session_id/session_prefix must be scrubbed BEFORE prefix truncation.
    alert = AlertEvent(
        event_id="evt_trunc_1700000000000",
        timestamp="2026-12-06T09:15:30+00:00",
        tenant_id="acme",
        session_prefix=SYNTH_GH_TOKEN,
        decision=Decision.BLOCK,
        risk_level=RiskLevel.CRITICAL,
        blocked_reason="Trace 1700000000000 rejected",
    )
    assert SYNTH_GH_TOKEN[:12] not in alert.session_prefix
    assert alert.session_prefix == "[REDACTED]"
    # Non-Luhn 13-digit trace/epoch IDs must NOT be falsely redacted.
    assert "1700000000000" in (alert.blocked_reason or "")

    queue = ApprovalQueue(default_ttl_seconds=120)
    rec = queue.create_request(
        tenant_id="acme",
        session_id=SYNTH_GH_TOKEN,
        endpoint="/v1/chat/completions",
        request_digest=compute_request_digest({"x": 1}),
        risk_level=RiskLevel.HIGH,
        counts_by_category={"secret": 1},
        counts_by_type={"GITHUB_TOKEN": 1},
        reason="Token passed as session_id",
    )
    assert SYNTH_GH_TOKEN[:12] not in rec.session_prefix
    assert rec.session_prefix == "[REDACTED]"


def test_approval_revocation_unknown_id_and_tenant_key_rotation() -> None:
    # Revoking an already-approved (unconsumed) record via deny() blocks consumption.
    queue = ApprovalQueue(default_ttl_seconds=120)
    digest = compute_request_digest({"action": "deploy"})
    rec = queue.create_request(
        tenant_id="acme",
        session_id="sess-revoke",
        endpoint="/v1/chat/completions",
        request_digest=digest,
        risk_level=RiskLevel.HIGH,
        counts_by_category={"pii": 1},
        counts_by_type={"EMAIL": 1},
        reason="Needs confirmation",
    )
    queue.approve(rec.approval_id, reviewer="lead-1")
    revoked = queue.deny(rec.approval_id, reviewer="lead-2", note="Revoked before use")
    assert revoked.status == ApprovalStatus.DENIED
    assert queue.consume(rec.approval_id, request_digest=digest, tenant_id="acme") == (
        False,
        "DENIED",
    )

    with pytest.raises(KeyError):
        queue.approve("apr_does_not_exist")
    with pytest.raises(KeyError):
        queue.deny("apr_does_not_exist")

    # Tenant API key rotation removes old hash from lookup index cleanly.
    old_key = "acme-key-old-v1"
    new_key = "acme-key-new-v2"
    reg = TenantRegistry(
        [
            TenantConfig(
                tenant_id="acme",
                display_name="Acme",
                api_key_hashes=(hash_api_key(old_key),),
            )
        ]
    )
    assert reg.resolve_tenant(None, old_key) == "acme"
    reg.register(
        TenantConfig(
            tenant_id="acme",
            display_name="Acme Rotated",
            api_key_hashes=(hash_api_key(new_key),),
        )
    )
    assert reg.resolve_tenant(None, old_key) == "default"
    assert reg.resolve_tenant(None, new_key) == "acme"


def test_validation_guards_and_public_exports() -> None:
    import airlock.v2.enterprise as ent

    required_exports = {
        "AlertEvent",
        "DeliveryResult",
        "WebhookDispatcher",
        "WebhookFormat",
        "WebhookTarget",
        "format_webhook_payload",
        "sign_payload",
        "verify_signature",
        "TenantConfig",
        "TenantDecision",
        "TenantRegistry",
        "ApprovalQueue",
        "ApprovalRecord",
        "ApprovalStatus",
        "compute_request_digest",
    }
    assert required_exports.issubset(set(ent.__all__))
    for name in required_exports:
        assert hasattr(ent, name)

    with pytest.raises(ValueError):
        WebhookTarget(name="bad", url="ftp://invalid.example.test")
    with pytest.raises(ValueError):
        WebhookTarget(name="bad", url="https://ok.example.test", max_retries=-1)
    with pytest.raises(ValueError):
        TenantConfig(tenant_id="bad:tenant", display_name="Bad")
