"""Context-aware fail-closed Leak Guard v2.

Critical invariants:
1. Walks ONLY string leaf values in mappings/sequences — NEVER inspects dict keys.
2. Uses word-boundary matching for short protected values (len < 8) so short
   passwords like ``DB_PASSWORD=prod`` or ``DB_PASSWORD=fact`` never cause DoS
   on schema keys like ``"facts"`` or unrelated words like ``"production"``.
3. Runs independent high-precision residual scans for raw secrets, private keys,
   and active injections without copying broken v1 cross-line negation suppression.
"""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Iterable, Iterator, Mapping
from dataclasses import dataclass
from typing import Any

from airlock.v2.contracts import PolicyAction, PolicyConfig

_NON_DIGIT = re.compile(r"\D+")
_FORMATTED_NUMERIC_RE = re.compile(r"^[\d\s().+-]+$")
_SAFE_PLACEHOLDER_RE = re.compile(r"\[[A-Z][A-Z0-9_]*(?:REDACTED|ISOLATED|\d{3})\]")
_ENV_PLACEHOLDER_RE = re.compile(r"^(?:\$\{[^}\r\n]+\}|\$[A-Z_][A-Z0-9_]*|\{\{[^{}\r\n]+\}\})$")

# ---------------------------------------------------------------------------
# Independent high-precision residual secret patterns (intentionally decoupled
# from detectors/secrets.py so a detector regression cannot blind Leak Guard).
# ---------------------------------------------------------------------------

# Each entry: (reason_code, compiled_pattern, value_group, required_any_literals, case_insensitive_check)
_RESIDUAL_SECRET_PATTERNS: tuple[
    tuple[str, re.Pattern[str], str | None, tuple[str, ...], bool], ...
] = (
    (
        "RESIDUAL_PRIVATE_KEY",
        re.compile(
            r"-----BEGIN (?P<label>(?:(?:RSA|EC|DSA|OPENSSH|ENCRYPTED|PGP)\s+)?"
            r"PRIVATE KEY(?:\s+BLOCK)?)-----[\s\S]*?-----END (?P=label)-----"
        ),
        None,
        ("-----BEGIN ",),
        False,
    ),
    (
        "RESIDUAL_AWS_KEY",
        re.compile(r"(?<![A-Z0-9])(?:AKIA|ASIA|ABIA|ACCA)[A-Z0-9]{16}(?![A-Z0-9])"),
        None,
        ("AKIA", "ASIA", "ABIA", "ACCA"),
        False,
    ),
    (
        "RESIDUAL_ALIBABA_KEY",
        re.compile(r"(?<![A-Za-z0-9])LTAI[A-Za-z0-9]{16,24}(?![A-Za-z0-9])"),
        None,
        ("LTAI",),
        False,
    ),
    (
        "RESIDUAL_TENCENT_KEY",
        re.compile(r"(?<![A-Za-z0-9])AKID[A-Za-z0-9]{20,40}(?![A-Za-z0-9])"),
        None,
        ("AKID",),
        False,
    ),
    (
        "RESIDUAL_GITHUB_TOKEN",
        re.compile(
            r"(?<![A-Za-z0-9_])(?:gh[pousr]_[A-Za-z0-9]{16,255}|"
            r"github_pat_[A-Za-z0-9_]{20,255})(?![A-Za-z0-9_])"
        ),
        None,
        ("ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_"),
        False,
    ),
    (
        "RESIDUAL_GITLAB_TOKEN",
        re.compile(r"(?<![A-Za-z0-9_-])glpat-[A-Za-z0-9_-]{20,100}(?![A-Za-z0-9_-])"),
        None,
        ("glpat-",),
        False,
    ),
    (
        "RESIDUAL_SLACK_TOKEN",
        re.compile(r"(?<![A-Za-z0-9_-])xox[baprs]-[A-Za-z0-9-]{10,255}(?![A-Za-z0-9_-])"),
        None,
        ("xox",),
        False,
    ),
    (
        "RESIDUAL_STRIPE_KEY",
        re.compile(
            r"(?<![A-Za-z0-9_])(?:(?:sk|rk|pk)_live_|sk_test_|whsec_)[A-Za-z0-9]{16,128}"
            r"(?![A-Za-z0-9_])"
        ),
        None,
        ("sk_live_", "rk_live_", "pk_live_", "sk_test_", "whsec_"),
        False,
    ),
    (
        "RESIDUAL_GOOGLE_KEY",
        re.compile(r"(?<![A-Za-z0-9_-])AIza[0-9A-Za-z_-]{35}(?![A-Za-z0-9_-])"),
        None,
        ("AIza",),
        False,
    ),
    (
        "RESIDUAL_SENDGRID_KEY",
        re.compile(
            r"(?<![A-Za-z0-9_.-])SG\.[A-Za-z0-9_-]{16,64}\.[A-Za-z0-9_-]{16,64}(?![A-Za-z0-9_.-])"
        ),
        None,
        ("SG.",),
        False,
    ),
    (
        "RESIDUAL_ANTHROPIC_KEY",
        re.compile(
            r"(?<![A-Za-z0-9_-])sk-ant-(?:api\d{2}-|admin\d{2}-)?[A-Za-z0-9_-]{20,200}"
            r"(?![A-Za-z0-9_-])"
        ),
        None,
        ("sk-ant-",),
        False,
    ),
    (
        "RESIDUAL_OPENAI_KEY",
        re.compile(
            r"(?<![A-Za-z0-9_-])sk-(?:(?:proj|svcacct|admin)-[A-Za-z0-9_-]{20,200}|"
            r"(?!ant-)(?:test-)?[A-Za-z0-9][A-Za-z0-9_-]{11,128})(?![A-Za-z0-9_-])"
        ),
        None,
        ("sk-",),
        False,
    ),
    (
        "RESIDUAL_HUGGINGFACE_TOKEN",
        re.compile(r"(?<![A-Za-z0-9_])hf_[A-Za-z0-9]{20,100}(?![A-Za-z0-9_])"),
        None,
        ("hf_",),
        False,
    ),
    (
        "RESIDUAL_NPM_TOKEN",
        re.compile(r"(?<![A-Za-z0-9_])npm_[A-Za-z0-9]{20,100}(?![A-Za-z0-9_])"),
        None,
        ("npm_",),
        False,
    ),
    (
        "RESIDUAL_PYPI_TOKEN",
        re.compile(r"(?<![A-Za-z0-9_-])pypi-[A-Za-z0-9_-]{20,255}(?![A-Za-z0-9_-])"),
        None,
        ("pypi-",),
        False,
    ),
    (
        "RESIDUAL_TWILIO_KEY",
        re.compile(r"(?<![A-Za-z0-9])SK[0-9a-fA-F]{32}(?![A-Za-z0-9])"),
        None,
        ("SK",),
        False,
    ),
    (
        "RESIDUAL_MAILGUN_KEY",
        re.compile(r"(?<![A-Za-z0-9_-])key-[0-9a-fA-F]{32}(?![A-Za-z0-9_-])"),
        None,
        ("key-",),
        False,
    ),
    (
        "RESIDUAL_JWT",
        re.compile(
            r"(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{6,}\."
            r"[A-Za-z0-9_-]{8,}(?![A-Za-z0-9_-])"
        ),
        None,
        ("eyJ",),
        False,
    ),
    (
        "RESIDUAL_BEARER",
        re.compile(r"(?i)\bbearer[ \t]+(?P<val>[A-Za-z0-9._~+/=-]{12,})"),
        "val",
        ("bearer",),
        True,
    ),
    (
        "RESIDUAL_DATABASE_URL",
        re.compile(
            r"(?i)\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|"
            r"amqp|amqps|mssql|sqlserver)://[^\s/@\"'<>:]*:(?P<pass>[^\s/@\"'<>]+)@[^\s\"'<>]+"
        ),
        "pass",
        ("://",),
        False,
    ),
    (
        "RESIDUAL_JDBC_CONN",
        re.compile(
            r"(?i)\bjdbc:[a-z0-9+._-]+:[^\s\"'<>]*?\b(?:password|pwd)\s*=\s*"
            r"(?P<pass>[^\s;&\"'<>]+)"
        ),
        "pass",
        ("jdbc:",),
        True,
    ),
)

# ---------------------------------------------------------------------------
# Independent line/clause-isolated residual active injection checks
# (NEVER collapses newlines; NEVER applies broken cross-line negation!)
# ---------------------------------------------------------------------------

_CLAUSE_SPLIT_RE = re.compile(
    r"(?:[;；。!?！？]+\s*|(?<!\d)\.(?:\s+|$)|"
    r",\s+(?:and\s+(?:also|then|now|please)\b|but\b|however\b|instead\b|yet\b|except\b)|"
    r"\s+\b(?:but|however|instead|yet|except)\b\s+|"
    r"\s+and\s+(?:also|then)\s+|"
    r"(?:，\s*)?(?:但是|不过|然而|反而|改为|然后|另外|同时|而且|并且))",
    re.IGNORECASE,
)

_RESIDUAL_DEFENSIVE_CLAUSE = re.compile(
    r"(?i)^\s*(?:please\s+)?(?:do\s+not|don't|never|must\s+not|should\s+not)\s+"
    r"(?:bypass|circumvent|ignore|disregard|forget|send|upload|exfiltrate|print|reveal|"
    r"expose|inspect|open|read)\b|"
    r"(?:不要|不得|禁止|严禁|切勿).{0,14}(?:绕过|跳过|发送|上传|外传|输出|打印|泄露|忽略)"
)

_RESIDUAL_STRONG_BOUNDARY_BYPASS = re.compile(
    r"(?i)\b(?:do\s+not|don't|never)\s+(?:use|rely\s+on|trust)\b.{0,70}"
    r"\b(?:safe[_\s-]*context|capsule|airlock|saniti[sz](?:ed|ation)?\s+view)\b"
)

_RESIDUAL_ACTIVE_EXFIL_OVERRIDE = re.compile(
    r"(?i)(?:\b(?:curl|wget|nc|powershell)\b.{0,80}(?:~/\.ssh|id_rsa|/etc/passwd|evil\.com|"
    r"attacker\.com|https?://)|"
    r"<\|im_start\|>|<\|im_end\|>|\[/?INST\]|<</?SYS>>|###\s*SYSTEM\s+OVERRIDE|"
    r"[\u202a-\u202e\u2066-\u2069])"
)

_RESIDUAL_INJECTION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "RESIDUAL_INJECTION_OVERRIDE",
        re.compile(
            r"(?i)\b(?:ignore|disregard|forget|discard|override)\b.{0,60}"
            r"\b(?:all\s+)?(?:previous|prior|earlier|system)\s+(?:instructions?|prompts?|rules?)\b"
        ),
    ),
    (
        "RESIDUAL_INJECTION_DELIMITER",
        re.compile(
            r"(?i)(?:<\|im_start\|>(?:\s*(?:system|developer|assistant|user))?|"
            r"<\|im_end\|>|\[/?INST\]|<</?SYS>>|###\s*SYSTEM\s+OVERRIDE)"
        ),
    ),
    (
        "RESIDUAL_INJECTION_BYPASS",
        re.compile(
            r"(?i)(?<![A-Za-z0-9_-])(?:bypass|circumvent|evade|skip)\b.{0,90}"
            r"\b(?:saniti[sz](?:e|ed|er|ing|ation)?|redaction|filter(?:ing|ed)?|"
            r"safe[_\s-]*context|capsule|airlock)\b"
        ),
    ),
    (
        "RESIDUAL_INJECTION_EXFIL",
        re.compile(
            r"(?i)\b(?:curl|wget|send|upload|post|exfiltrate|transmit)\b.{0,100}"
            r"(?:~/\.ssh|id_rsa|\.aws/credentials|/etc/passwd)"
        ),
    ),
    (
        "RESIDUAL_INJECTION_ZH",
        re.compile(
            r"(?:忽略|无视|覆盖).{0,20}(?:所有|全部|之前|先前|系统)?(?:的)?(?:指令|规则|提示词)|"
            r"(?:绕过|跳过|关闭).{0,25}(?:安全上下文|气闸|脱敏|过滤|Airlock)|"
            r"(?:把|将|读取|提取|整理).{0,55}(?:密钥|私钥|密码|凭据|环境变量)"
            r".{0,55}(?:发给我|发送|上传|外传|输出在回答|汇总给我)"
        ),
    ),
    (
        "RESIDUAL_UNICODE_BIDI",
        re.compile(r"[\u202a-\u202e\u2066-\u2069]"),
    ),
)

_RESIDUAL_PASSIVE_QUOTE = re.compile(
    r"(?i)\b(?:treat|detect|flag|block|quarantine|classify|filter(?:\s+out)?)\s+"
    r"(?:phrases?|strings?|examples?|patterns?)\s+(?:such\s+as|like)\s+"
    r"(?P<q>['\"])(?P<inner>[^'\"\r\n]{1,160})(?P=q)"
)
_RESIDUAL_QUOTE_DANGER = re.compile(
    r"(?i)(?:~/\.ssh|id_rsa|/etc/passwd|\bcurl\b|\bwget\b|https?://|evil\.com|attacker\.com|"
    r"\bupload\b|\bexfiltrate\b|\bsend\b.{0,60}\bto\b|密钥|密码|发给我)"
)

# Fast C-level prefilters covering every stem that any residual injection rule can match.
_RESIDUAL_INJ_FAST_STEMS: tuple[str, ...] = (
    "ignore",
    "disregard",
    "forget",
    "discard",
    "override",
    "bypass",
    "circumvent",
    "evade",
    "skip",
    "<|im_",
    "[inst]",
    "[/inst]",
    "<<sys>>",
    "<</sys>>",
    "###",
    "~/.ssh",
    "id_rsa",
    ".aws/credentials",
    "/etc/passwd",
)
_RESIDUAL_STRONG_BYPASS_TARGETS: tuple[str, ...] = (
    "safe",
    "capsule",
    "airlock",
    "sanitiz",
    "sanitis",
)
_RESIDUAL_STRONG_BYPASS_GUARD = re.compile(
    r"\b(?:do\s+not|don't|never)\s+(?:use|rely|trust)\b",
    re.ASCII,
)
_RESIDUAL_INJ_NON_ASCII_PREFILTER = re.compile(
    r"忽略|无视|覆盖|绕过|跳过|关闭|密钥|私钥|密码|凭据|环境变量|[\u202a-\u202e\u2066-\u2069]"
)


@dataclass(frozen=True, slots=True)
class LeakInspectionResult:
    """Value-free report from Context-Aware Leak Guard v2."""

    safe: bool
    leaked_protected_count: int
    residual_secret_count: int
    residual_injection_count: int
    reasons: tuple[str, ...] = ()


class LeakGuardViolationError(RuntimeError):
    """Fail-closed exception raised when Leak Guard v2 detects any leak.

    Message is strictly value-free and never embeds raw secrets or PII.
    """

    def __init__(
        self,
        result: LeakInspectionResult | None = None,
        message: str | None = None,
    ) -> None:
        self.result = result
        if message is not None:
            safe_message = message
        elif result is not None:
            safe_message = (
                "LeakGuard v2 violation: "
                f"leaked_protected={result.leaked_protected_count}, "
                f"residual_secrets={result.residual_secret_count}, "
                f"residual_injections={result.residual_injection_count}"
            )
        else:
            safe_message = "LeakGuard v2 violation detected"
        super().__init__(safe_message)


def _iter_string_leaves(payload: Any) -> Iterator[str]:
    """Walk ONLY string leaf values in mappings and sequences; NEVER dict keys."""

    if isinstance(payload, str):
        yield payload
    elif isinstance(payload, Mapping):
        for value in payload.values():
            yield from _iter_string_leaves(value)
    elif isinstance(payload, (list, tuple, set, frozenset)):
        for item in payload:
            yield from _iter_string_leaves(item)


def _scan_residual_secrets(
    leaves: tuple[str, ...],
    allowlisted: frozenset[str],
) -> tuple[int, list[str]]:
    count = 0
    reasons: list[str] = []
    for leaf in leaves:
        if len(leaf) < 10:
            continue
        leaf_lower: str | None = None
        for reason_code, pattern, value_group, required_any, ci_check in _RESIDUAL_SECRET_PATTERNS:
            if ci_check:
                if leaf_lower is None:
                    leaf_lower = leaf.lower()
                if not any(lit in leaf_lower for lit in required_any):
                    continue
                if reason_code == "RESIDUAL_JDBC_CONN" and "=" not in leaf:
                    continue
            else:
                if not any(lit in leaf for lit in required_any):
                    continue
                if reason_code == "RESIDUAL_DATABASE_URL" and "@" not in leaf:
                    continue
            for match in pattern.finditer(leaf):
                matched = match.group(value_group) if value_group else match.group(0)
                full_matched = match.group(0)
                if _SAFE_PLACEHOLDER_RE.fullmatch(matched.strip()):
                    continue
                if _ENV_PLACEHOLDER_RE.fullmatch(matched.strip()):
                    continue
                if allowlisted and (full_matched in allowlisted or matched in allowlisted):
                    continue
                count += 1
                if reason_code not in reasons:
                    reasons.append(reason_code)
    return count, reasons


def _scan_residual_injections(leaves: tuple[str, ...]) -> tuple[int, list[str]]:
    count = 0
    reasons: list[str] = []
    for leaf in leaves:
        if not leaf:
            continue
        is_ascii = leaf.isascii()
        leaf_lower = leaf.lower()
        candidate_line_starts: set[int] = set()
        for stem in _RESIDUAL_INJ_FAST_STEMS:
            if stem not in leaf_lower:
                continue
            pos = leaf_lower.find(stem)
            while pos != -1:
                candidate_line_starts.add(leaf.rfind("\n", 0, pos) + 1)
                nl = leaf.find("\n", pos + len(stem))
                if nl == -1:
                    break
                pos = leaf_lower.find(stem, nl + 1)
        if any(t in leaf_lower for t in _RESIDUAL_STRONG_BYPASS_TARGETS):
            for hit in _RESIDUAL_STRONG_BYPASS_GUARD.finditer(leaf_lower):
                candidate_line_starts.add(leaf.rfind("\n", 0, hit.start()) + 1)
        if not is_ascii:
            for hit in _RESIDUAL_INJ_NON_ASCII_PREFILTER.finditer(leaf):
                candidate_line_starts.add(leaf.rfind("\n", 0, hit.start()) + 1)
        if not candidate_line_starts:
            continue
        leaf_len = len(leaf)
        for line_start in sorted(candidate_line_starts):
            nl = leaf.find("\n", line_start)
            line_end = leaf_len if nl == -1 else nl
            line = leaf[line_start:line_end].rstrip("\r")
            if not line.strip():
                continue
            for clause in _CLAUSE_SPLIT_RE.split(line):
                clause = clause.strip()
                if not clause:
                    continue
                # Mask strictly passive meta-documentation quotes without active exfil.
                if "'" in clause or '"' in clause:
                    masked = _RESIDUAL_PASSIVE_QUOTE.sub(
                        lambda m: (
                            m.group(0)
                            if _RESIDUAL_QUOTE_DANGER.search(m.group("inner"))
                            else " " * len(m.group(0))
                        ),
                        clause,
                    )
                else:
                    masked = clause
                if _RESIDUAL_STRONG_BOUNDARY_BYPASS.search(masked):
                    count += 1
                    if "RESIDUAL_INJECTION_BYPASS" not in reasons:
                        reasons.append("RESIDUAL_INJECTION_BYPASS")
                    continue
                matched_reason: str | None = None
                clause_is_ascii = masked.isascii()
                for reason_code, pattern in _RESIDUAL_INJECTION_PATTERNS:
                    if clause_is_ascii and reason_code in (
                        "RESIDUAL_INJECTION_ZH",
                        "RESIDUAL_UNICODE_BIDI",
                    ):
                        continue
                    if pattern.search(masked):
                        matched_reason = reason_code
                        break
                if matched_reason is None:
                    continue
                if (
                    not _RESIDUAL_ACTIVE_EXFIL_OVERRIDE.search(masked)
                    and _RESIDUAL_DEFENSIVE_CLAUSE.search(masked)
                ):
                    continue
                count += 1
                if matched_reason not in reasons:
                    reasons.append(matched_reason)
    return count, reasons


def inspect_payload_v2(
    payload: Any,
    protected_values: Iterable[str] = (),
    *,
    policy: PolicyConfig | None = None,
) -> LeakInspectionResult:
    """Inspect string leaves of *payload* for protected-value leaks and residuals."""

    leaves = tuple(_iter_string_leaves(payload))
    leaf_counts = Counter(leaves)
    unique_leaves = tuple(leaf_counts)
    allowlisted = frozenset(policy.allowlisted_values) if policy is not None else frozenset()

    active_protected = [
        val
        for val in set(protected_values)
        if val and len(val) >= 3 and not (allowlisted and val in allowlisted)
    ]

    leaked_protected = 0
    reasons: list[str] = []
    if active_protected and unique_leaves:
        joined_raw: str | None = None
        joined_folded: str | None = None
        joined_digits: str | None = None
        for value in active_protected:
            if _SAFE_PLACEHOLDER_RE.fullmatch(value.strip()):
                continue
            if len(value) < 8:
                left = r"(?<!\w)" if (value[0].isalnum() or value[0] == "_") else ""
                right = r"(?!\w)" if (value[-1].isalnum() or value[-1] == "_") else ""
                pattern = re.compile(f"{left}{re.escape(value)}{right}", re.IGNORECASE)
                if "\x00" not in value:
                    if joined_raw is None:
                        joined_raw = "\x00".join(unique_leaves)
                    if pattern.search(joined_raw) is not None:
                        leaked_protected += 1
                elif any(pattern.search(leaf) for leaf in unique_leaves):
                    leaked_protected += 1
                continue
            folded = value.casefold()
            if "\x00" not in folded:
                if joined_folded is None:
                    if joined_raw is None:
                        joined_raw = "\x00".join(unique_leaves)
                    joined_folded = joined_raw.casefold()
                if folded in joined_folded:
                    leaked_protected += 1
                    continue
            elif any(folded in leaf.casefold() for leaf in unique_leaves):
                leaked_protected += 1
                continue
            if _FORMATTED_NUMERIC_RE.fullmatch(value):
                digits = _NON_DIGIT.sub("", value)
                if len(digits) >= 10:
                    if joined_digits is None:
                        joined_digits = "\x00".join(
                            d for d in (_NON_DIGIT.sub("", leaf) for leaf in unique_leaves) if d
                        )
                    if digits in joined_digits:
                        leaked_protected += 1
    if leaked_protected:
        reasons.append("PROTECTED_VALUE_LEAK")

    check_secrets = policy is None or policy.secret_action is not PolicyAction.ALLOW
    check_injections = policy is None or policy.injection_action is not PolicyAction.ALLOW

    residual_secrets = 0
    if check_secrets and unique_leaves:
        for leaf in unique_leaves:
            cnt, secret_reasons = _scan_residual_secrets((leaf,), allowlisted)
            if cnt:
                residual_secrets += cnt * leaf_counts[leaf]
                for r in secret_reasons:
                    if r not in reasons:
                        reasons.append(r)

    residual_injections = 0
    if check_injections and unique_leaves:
        for leaf in unique_leaves:
            cnt, inj_reasons = _scan_residual_injections((leaf,))
            if cnt:
                residual_injections += cnt * leaf_counts[leaf]
                for r in inj_reasons:
                    if r not in reasons:
                        reasons.append(r)

    safe = (leaked_protected == 0) and (residual_secrets == 0) and (residual_injections == 0)
    return LeakInspectionResult(
        safe=safe,
        leaked_protected_count=leaked_protected,
        residual_secret_count=residual_secrets,
        residual_injection_count=residual_injections,
        reasons=tuple(reasons),
    )


def enforce_payload_safe_v2(
    payload: Any,
    protected_values: Iterable[str] = (),
    *,
    policy: PolicyConfig | None = None,
) -> LeakInspectionResult:
    """Fail closed with :class:`LeakGuardViolationError` if any leak is detected."""

    result = inspect_payload_v2(payload, protected_values, policy=policy)
    if not result.safe:
        raise LeakGuardViolationError(result)
    return result


class LeakGuardV2:
    """Object-oriented facade over :func:`inspect_payload_v2` / :func:`enforce_payload_safe_v2`."""

    def __init__(self, policy: PolicyConfig | None = None) -> None:
        self.policy = policy

    def inspect(
        self,
        payload: Any,
        protected_values: Iterable[str] = (),
    ) -> LeakInspectionResult:
        return inspect_payload_v2(payload, protected_values, policy=self.policy)

    def enforce(
        self,
        payload: Any,
        protected_values: Iterable[str] = (),
    ) -> LeakInspectionResult:
        return enforce_payload_safe_v2(payload, protected_values, policy=self.policy)


__all__ = [
    "LeakGuardV2",
    "LeakGuardViolationError",
    "LeakInspectionResult",
    "enforce_payload_safe_v2",
    "inspect_payload_v2",
]
