"""Policy Engine v2: YAML loader and actively-enforced PolicySanitizer."""

from __future__ import annotations

import re
from collections import defaultdict
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any

import yaml

from airlock.v2.contracts import (
    CustomEntityRule,
    Decision,
    EntityCategory,
    Finding,
    InjectionClassifierProtocol,
    PolicyAction,
    PolicyConfig,
    RehydrationPolicy,
    RiskLevel,
    SanitizeResult,
    Span,
    VaultProtocol,
    normalize_findings_counts,
)
from airlock.v2.detectors import detect_all_v2, detect_task_exfiltration
from airlock.v2.detectors.overlap import resolve_sensitive_overlaps
from airlock.v2.leak_guard import LeakGuardV2

_RISK_ORDER: dict[RiskLevel, int] = {
    RiskLevel.LOW: 0,
    RiskLevel.MEDIUM: 1,
    RiskLevel.HIGH: 2,
    RiskLevel.CRITICAL: 3,
}


class PolicyLoadError(ValueError):
    """Value-free error raised when loading or validating a v2 policy YAML fails."""

    def __init__(self, code: str = "INVALID_V2_POLICY") -> None:
        self.code = code
        super().__init__(code)


def _default_policy_path() -> Path:
    return Path(__file__).resolve().parents[4] / "config" / "v2_enterprise_policy.yaml"


def _parse_action(raw: Any, default: PolicyAction) -> PolicyAction:
    if raw is None:
        return default
    if not isinstance(raw, str):
        raise PolicyLoadError("INVALID_POLICY_ACTION")
    try:
        return PolicyAction(raw.strip().lower())
    except ValueError:
        raise PolicyLoadError("INVALID_POLICY_ACTION") from None


def _parse_category(raw: Any, default: EntityCategory) -> EntityCategory:
    if raw is None:
        return default
    if not isinstance(raw, str):
        raise PolicyLoadError("INVALID_ENTITY_CATEGORY")
    try:
        return EntityCategory(raw.strip().lower())
    except ValueError:
        raise PolicyLoadError("INVALID_ENTITY_CATEGORY") from None


def _parse_risk_level(raw: Any, default: RiskLevel | None) -> RiskLevel | None:
    if raw is None:
        return default
    if not isinstance(raw, str):
        raise PolicyLoadError("INVALID_RISK_LEVEL")
    try:
        return RiskLevel(raw.strip().upper())
    except ValueError:
        raise PolicyLoadError("INVALID_RISK_LEVEL") from None


def _parse_bool(raw: Any, default: bool) -> bool:
    if raw is None:
        return default
    if not isinstance(raw, bool):
        raise PolicyLoadError("INVALID_BOOL_FIELD")
    return raw


def _parse_int(raw: Any, default: int, *, minimum: int = 1) -> int:
    if raw is None:
        return default
    if isinstance(raw, bool) or not isinstance(raw, int) or raw < minimum:
        raise PolicyLoadError("INVALID_INT_FIELD")
    return raw


def _parse_float(
    raw: Any,
    default: float,
    *,
    minimum: float = 0.0,
    maximum: float | None = None,
) -> float:
    if raw is None:
        return default
    if isinstance(raw, bool) or not isinstance(raw, (int, float)):
        raise PolicyLoadError("INVALID_FLOAT_FIELD")
    val = float(raw)
    if val < minimum or (maximum is not None and val > maximum):
        raise PolicyLoadError("INVALID_FLOAT_FIELD")
    return val


def _parse_str_tuple(raw: Any, default: tuple[str, ...] = ()) -> tuple[str, ...]:
    if raw is None:
        return default
    if not isinstance(raw, list) or not all(isinstance(item, str) for item in raw):
        raise PolicyLoadError("INVALID_STRING_LIST")
    return tuple(item.strip() for item in raw if item.strip())


def _parse_custom_entities(raw: Any) -> tuple[CustomEntityRule, ...]:
    if raw is None:
        return ()
    if not isinstance(raw, list):
        raise PolicyLoadError("INVALID_CUSTOM_ENTITIES")
    rules: list[CustomEntityRule] = []
    for entry in raw:
        if not isinstance(entry, Mapping):
            raise PolicyLoadError("INVALID_CUSTOM_ENTITY_ENTRY")
        name = entry.get("name")
        pattern = entry.get("pattern")
        if not isinstance(name, str) or not name.strip():
            raise PolicyLoadError("INVALID_CUSTOM_ENTITY_NAME")
        if not isinstance(pattern, str) or not pattern:
            raise PolicyLoadError("INVALID_CUSTOM_ENTITY_PATTERN")
        severity = _parse_risk_level(entry.get("severity"), RiskLevel.HIGH)
        assert severity is not None
        rules.append(
            CustomEntityRule(
                name=name.strip(),
                pattern=pattern,
                category=_parse_category(entry.get("category"), EntityCategory.CUSTOM),
                severity=severity,
                action=_parse_action(entry.get("action"), PolicyAction.PSEUDONYMIZE),
                rehydratable=_parse_bool(entry.get("rehydratable"), True),
                case_sensitive=_parse_bool(entry.get("case_sensitive"), False),
            )
        )
    return tuple(rules)


def _mapping_or_empty(parent: Mapping[str, Any], key: str) -> Mapping[str, Any]:
    val = parent.get(key)
    if val is None:
        return {}
    if not isinstance(val, Mapping):
        raise PolicyLoadError(f"INVALID_SECTION_{key.upper()}")
    return val


def _build_policy_from_dict(data: Any) -> PolicyConfig:
    if not isinstance(data, Mapping):
        raise PolicyLoadError("INVALID_POLICY_ROOT")
    raw_policy = data.get("policy", data)
    if not isinstance(raw_policy, Mapping):
        raise PolicyLoadError("INVALID_POLICY_SECTION")

    defaults = PolicyConfig()
    default_rehyd = defaults.rehydration

    name_raw = raw_policy.get("name", defaults.name)
    if not isinstance(name_raw, str) or not name_raw.strip():
        raise PolicyLoadError("INVALID_POLICY_NAME")

    actions = _mapping_or_empty(raw_policy, "actions")
    enforcement = _mapping_or_empty(raw_policy, "enforcement")
    entropy = _mapping_or_empty(raw_policy, "entropy")
    rehydration_raw = _mapping_or_empty(raw_policy, "rehydration")
    vault_raw = _mapping_or_empty(raw_policy, "vault")
    limits = _mapping_or_empty(raw_policy, "limits")
    allowlists = _mapping_or_empty(raw_policy, "allowlists")

    rehydration = RehydrationPolicy(
        allow_pii=_parse_bool(rehydration_raw.get("allow_pii"), default_rehyd.allow_pii),
        allow_internal_infra=_parse_bool(
            rehydration_raw.get("allow_internal_infra"),
            default_rehyd.allow_internal_infra,
        ),
        allow_custom=_parse_bool(rehydration_raw.get("allow_custom"), default_rehyd.allow_custom),
        allow_secrets=_parse_bool(
            rehydration_raw.get("allow_secrets"), default_rehyd.allow_secrets
        ),
    )

    max_file_bytes = _parse_int(limits.get("max_file_bytes"), defaults.max_file_bytes)
    max_total_bytes = _parse_int(limits.get("max_total_bytes"), defaults.max_total_bytes)
    if max_total_bytes < max_file_bytes:
        raise PolicyLoadError("INVALID_LIMITS_RANGE")

    return PolicyConfig(
        name=name_raw.strip(),
        secret_action=_parse_action(actions.get("secret"), defaults.secret_action),
        pii_action=_parse_action(actions.get("pii"), defaults.pii_action),
        internal_infra_action=_parse_action(
            actions.get("internal_infra"), defaults.internal_infra_action
        ),
        custom_action=_parse_action(actions.get("custom"), defaults.custom_action),
        injection_action=_parse_action(actions.get("injection"), defaults.injection_action),
        block_on_private_key=_parse_bool(
            enforcement.get("block_on_private_key"), defaults.block_on_private_key
        ),
        block_on_prompt_injection=_parse_bool(
            enforcement.get("block_on_prompt_injection"), defaults.block_on_prompt_injection
        ),
        block_on_exfiltration_task=_parse_bool(
            enforcement.get("block_on_exfiltration_task"), defaults.block_on_exfiltration_task
        ),
        injection_block_threshold=_parse_float(
            enforcement.get("injection_block_threshold"),
            defaults.injection_block_threshold,
            minimum=0.0,
            maximum=1.0,
        ),
        confirmation_risk_threshold=_parse_risk_level(
            enforcement.get("confirmation_risk_threshold"),
            defaults.confirmation_risk_threshold,
        ),
        enable_entropy_detection=_parse_bool(
            entropy.get("enabled"), defaults.enable_entropy_detection
        ),
        min_entropy_threshold=_parse_float(
            entropy.get("min_threshold"), defaults.min_entropy_threshold, minimum=0.0
        ),
        min_entropy_length=_parse_int(
            entropy.get("min_length"), defaults.min_entropy_length, minimum=4
        ),
        rehydration=rehydration,
        vault_ttl_seconds=_parse_int(vault_raw.get("ttl_seconds"), defaults.vault_ttl_seconds),
        max_files=_parse_int(limits.get("max_files"), defaults.max_files),
        max_file_bytes=max_file_bytes,
        max_total_bytes=max_total_bytes,
        max_capsule_tokens=_parse_int(limits.get("max_capsule_tokens"), defaults.max_capsule_tokens),
        max_evidence_rounds=_parse_int(
            limits.get("max_evidence_rounds"), defaults.max_evidence_rounds
        ),
        max_round_tokens=_parse_int(limits.get("max_round_tokens"), defaults.max_round_tokens),
        strict_complete=_parse_bool(limits.get("strict_complete"), defaults.strict_complete),
        custom_entities=_parse_custom_entities(raw_policy.get("custom_entities")),
        allowlisted_domains=_parse_str_tuple(
            allowlists.get("domains"), defaults.allowlisted_domains
        ),
        allowlisted_values=_parse_str_tuple(allowlists.get("values"), defaults.allowlisted_values),
    )


def load_policy_v2(path: str | Path | None = None) -> PolicyConfig:
    """Load and validate a v2 YAML policy into :class:`PolicyConfig`.

    Falls back to default ``PolicyConfig()`` when *path* is ``None`` and the
    default ``config/v2_enterprise_policy.yaml`` file is absent.
    """

    if path is None:
        default_path = _default_policy_path()
        if not default_path.is_file():
            return PolicyConfig()
        requested = default_path
    else:
        try:
            requested = Path(path)
        except TypeError:
            raise PolicyLoadError("INVALID_POLICY_PATH") from None
        if not requested.is_file():
            raise PolicyLoadError("POLICY_FILE_NOT_FOUND")

    try:
        raw = requested.read_text(encoding="utf-8-sig")
        data = yaml.safe_load(raw)
    except (OSError, UnicodeError, yaml.YAMLError):
        raise PolicyLoadError("POLICY_PARSE_ERROR") from None

    if data is None:
        return PolicyConfig()
    return _build_policy_from_dict(data)


def _merge_spans(spans: Iterable[Span]) -> list[Span]:
    ordered = sorted(spans, key=lambda span: (span.start, span.end))
    if not ordered:
        return []
    merged: list[Span] = [ordered[0]]
    for span in ordered[1:]:
        current = merged[-1]
        if span.start <= current.end:
            merged[-1] = Span(current.start, max(current.end, span.end))
        else:
            merged.append(span)
    return merged


def _expand_quarantine(quarantined: list[Span], sensitive: list[Finding]) -> list[Span]:
    """Expand quarantine intervals so no sensitive span can protrude partially."""

    current = quarantined
    while current:
        expanded: list[Span] = []
        for interval in current:
            start, end = interval.start, interval.end
            for finding in sensitive:
                if Span(start, end).overlaps(finding.span):
                    start = min(start, finding.span.start)
                    end = max(end, finding.span.end)
            expanded.append(Span(start, end))
        merged = _merge_spans(expanded)
        if merged == current:
            return merged
        current = merged
    return current


def _compute_risk_level(
    findings: list[Finding],
    injection_score: float,
    *,
    injection_block_threshold: float,
    is_exfil_task: bool,
) -> RiskLevel:
    if is_exfil_task or injection_score >= injection_block_threshold:
        return RiskLevel.CRITICAL
    if any(f.severity is RiskLevel.CRITICAL for f in findings):
        return RiskLevel.CRITICAL
    if injection_score >= 0.50 or any(
        f.severity is RiskLevel.HIGH
        or f.category in {EntityCategory.SECRET, EntityCategory.UNTRUSTED_INSTRUCTION}
        for f in findings
    ):
        return RiskLevel.HIGH
    if findings:
        return RiskLevel.MEDIUM
    return RiskLevel.LOW


class _LocalPseudonymizer:
    """Deterministic per-call fallback placeholder generator when no Vault is passed."""

    __slots__ = ("_counters", "_mappings")

    def __init__(self) -> None:
        self._counters: dict[str, int] = defaultdict(int)
        self._mappings: dict[tuple[str, str], str] = {}

    def placeholder_for(self, entity_type: str, value: str, *, redact: bool) -> str:
        kind = entity_type.upper()
        if redact:
            return f"[{kind}_REDACTED]"
        key = (kind, value.casefold() if kind == "EMAIL" else value)
        existing = self._mappings.get(key)
        if existing is not None:
            return existing
        self._counters[kind] += 1
        token = f"[{kind}_{self._counters[kind]:03d}]"
        self._mappings[key] = token
        return token


class PolicySanitizer:
    """Actively-enforcing v2 policy sanitizer implementing :class:`SanitizerProtocol`."""

    def __init__(
        self,
        policy: PolicyConfig | None = None,
        *,
        classifier: InjectionClassifierProtocol | None = None,
    ) -> None:
        self.policy = policy if policy is not None else PolicyConfig()
        self.classifier = classifier
        self._leak_guard = LeakGuardV2(self.policy)
        self._custom_rules_by_name: dict[str, CustomEntityRule] = {
            rule.name: rule for rule in self.policy.custom_entities
        }

    def _action_for(self, finding: Finding) -> PolicyAction:
        if finding.detector == "custom_regex":
            rule = self._custom_rules_by_name.get(finding.entity_type)
            if rule is not None:
                return rule.action
        if finding.category is EntityCategory.SECRET:
            return self.policy.secret_action
        if finding.category is EntityCategory.PII:
            return self.policy.pii_action
        if finding.category is EntityCategory.INTERNAL_INFRA:
            return self.policy.internal_infra_action
        if finding.category is EntityCategory.CUSTOM:
            return self.policy.custom_action
        return self.policy.injection_action

    def _category_rehydratable(self, category: EntityCategory) -> bool:
        rehyd = self.policy.rehydration
        if category is EntityCategory.SECRET:
            return rehyd.allow_secrets
        if category is EntityCategory.PII:
            return rehyd.allow_pii
        if category is EntityCategory.INTERNAL_INFRA:
            return rehyd.allow_internal_infra
        if category is EntityCategory.CUSTOM:
            return rehyd.allow_custom
        return False

    def _is_rehydratable(self, finding: Finding, action: PolicyAction) -> bool:
        if finding.category is EntityCategory.UNTRUSTED_INSTRUCTION:
            return False
        cat_allowed = self._category_rehydratable(finding.category)
        if finding.detector == "custom_regex":
            rule = self._custom_rules_by_name.get(finding.entity_type)
            if rule is not None and not rule.rehydratable:
                return False
        if action is PolicyAction.REDACT:
            # For SECRET, default secret_action is REDACT while allow_secrets may be opted in.
            return cat_allowed if finding.category is EntityCategory.SECRET else False
        return cat_allowed

    def _blocked_result(
        self,
        *,
        findings: list[Finding],
        counts_by_type: Mapping[str, int],
        counts_by_category: Mapping[str, int],
        blocked_reason: str,
        injection_score: float,
    ) -> SanitizeResult:
        return SanitizeResult(
            sanitized_text="",
            decision=Decision.BLOCK,
            risk_level=RiskLevel.CRITICAL,
            findings=tuple(findings),
            counts_by_type=counts_by_type,
            counts_by_category=counts_by_category,
            placeholder_count=0,
            blocked_reason=blocked_reason,
            injection_score=injection_score,
            protected_values=frozenset(),
        )

    def sanitize(
        self,
        text: str,
        *,
        source: str = "<input>",
        vault: VaultProtocol | None = None,
        is_user_task: bool = False,
    ) -> SanitizeResult:
        """Scan, enforce policy decisions, transform text, and verify via LeakGuardV2."""

        if not text:
            return SanitizeResult(
                sanitized_text="",
                decision=Decision.ALLOW,
                risk_level=RiskLevel.LOW,
                findings=(),
                counts_by_type={},
                counts_by_category={},
                placeholder_count=0,
                blocked_reason=None,
                injection_score=0.0,
                protected_values=frozenset(),
            )

        findings, injection_score = detect_all_v2(
            text,
            source=source,
            policy=self.policy,
            classifier=self.classifier,
        )

        is_exfil_task = False
        if is_user_task:
            is_exfil_task, task_score, task_signals = detect_task_exfiltration(text)
            injection_score = max(injection_score, task_score)
            if is_exfil_task and not any(
                f.entity_type == "DATA_EXFILTRATION" for f in findings
            ):
                findings.append(
                    Finding(
                        entity_type="DATA_EXFILTRATION",
                        category=EntityCategory.UNTRUSTED_INSTRUCTION,
                        severity=RiskLevel.CRITICAL,
                        source=source,
                        line=1,
                        span=Span(0, len(text)),
                        detector="task_exfiltration",
                        confidence=task_score,
                        rule_id="inj.task_exfiltration",
                        signals=task_signals,
                    )
                )

        counts_by_type, counts_by_category = normalize_findings_counts(findings)
        risk_level = _compute_risk_level(
            findings,
            injection_score,
            injection_block_threshold=self.policy.injection_block_threshold,
            is_exfil_task=is_exfil_task,
        )

        # --- Hard BLOCK enforcement (every switch genuinely enforced) ---
        if is_user_task and is_exfil_task and self.policy.block_on_exfiltration_task:
            return self._blocked_result(
                findings=findings,
                counts_by_type=counts_by_type,
                counts_by_category=counts_by_category,
                blocked_reason="TASK_EXFILTRATION_BLOCKED",
                injection_score=injection_score,
            )

        if self.policy.block_on_private_key and any(
            f.entity_type == "PRIVATE_KEY" for f in findings
        ):
            return self._blocked_result(
                findings=findings,
                counts_by_type=counts_by_type,
                counts_by_category=counts_by_category,
                blocked_reason="PRIVATE_KEY_BLOCKED",
                injection_score=injection_score,
            )

        has_injection = any(
            f.category is EntityCategory.UNTRUSTED_INSTRUCTION for f in findings
        )
        if (has_injection and self.policy.block_on_prompt_injection) or (
            injection_score >= self.policy.injection_block_threshold
            and (has_injection or injection_score > 0.0)
        ):
            return self._blocked_result(
                findings=findings,
                counts_by_type=counts_by_type,
                counts_by_category=counts_by_category,
                blocked_reason="PROMPT_INJECTION_BLOCKED",
                injection_score=injection_score,
            )

        # Enforce per-category / per-custom-entity BLOCK actions as well.
        for finding in findings:
            if self._action_for(finding) is PolicyAction.BLOCK:
                reason = (
                    "PROMPT_INJECTION_BLOCKED"
                    if finding.category is EntityCategory.UNTRUSTED_INSTRUCTION
                    else f"{finding.entity_type}_BLOCKED"
                )
                return self._blocked_result(
                    findings=findings,
                    counts_by_type=counts_by_type,
                    counts_by_category=counts_by_category,
                    blocked_reason=reason,
                    injection_score=injection_score,
                )

        # --- Text transformation (single pass against original offsets) ---
        sensitive = resolve_sensitive_overlaps(findings)
        needs_confirmation = False

        quarantine_spans_raw: list[Span] = []
        for finding in findings:
            if finding.category is not EntityCategory.UNTRUSTED_INSTRUCTION:
                continue
            action = self._action_for(finding)
            if action is PolicyAction.REQUIRE_CONFIRMATION:
                needs_confirmation = True
                quarantine_spans_raw.append(finding.span)
            elif action is not PolicyAction.ALLOW:
                quarantine_spans_raw.append(finding.span)

        active_sensitive: list[tuple[Finding, PolicyAction]] = []
        for finding in sensitive:
            action = self._action_for(finding)
            if action is PolicyAction.REQUIRE_CONFIRMATION:
                needs_confirmation = True
            if action is not PolicyAction.ALLOW:
                active_sensitive.append((finding, action))

        quarantined = _expand_quarantine(
            _merge_spans(quarantine_spans_raw),
            [item for item, _ in active_sensitive],
        )

        local_pseudo = _LocalPseudonymizer()
        protected_values: set[str] = set()
        replacements: list[tuple[int, int, str]] = []

        for interval in quarantined:
            raw_chunk = text[interval.start : interval.end]
            if len(raw_chunk) >= 12:
                protected_values.add(raw_chunk)
            replacements.append(
                (interval.start, interval.end, "[UNTRUSTED_INSTRUCTION_ISOLATED]")
            )

        for finding, action in active_sensitive:
            original = text[finding.span.start : finding.span.end]
            protected_values.add(original)
            if any(interval.contains(finding.span) for interval in quarantined):
                continue
            rehydratable = self._is_rehydratable(finding, action)
            if vault is not None:
                replacement = vault.register(
                    finding.entity_type,
                    finding.category,
                    original,
                    rehydratable=rehydratable,
                )
            else:
                use_redact = (
                    action is PolicyAction.REDACT
                    or (
                        action is PolicyAction.REQUIRE_CONFIRMATION
                        and finding.category is EntityCategory.SECRET
                    )
                )
                replacement = local_pseudo.placeholder_for(
                    finding.entity_type,
                    original,
                    redact=use_redact,
                )
            replacements.append((finding.span.start, finding.span.end, replacement))

        replacements.sort(key=lambda item: (item[0], item[1]))
        pieces: list[str] = []
        cursor = 0
        secret_echo_map: dict[str, str] = {}
        for start, end, replacement in replacements:
            if start < cursor:
                continue
            raw_piece = text[start:end]
            if len(raw_piece) >= 4 and replacement != "[UNTRUSTED_INSTRUCTION_ISOLATED]":
                secret_echo_map.setdefault(raw_piece, replacement)
            pieces.append(text[cursor:start])
            pieces.append(replacement)
            cursor = end
        pieces.append(text[cursor:])
        sanitized_text = "".join(pieces)

        # Second-pass same-document scrubber: if a detected secret/PII literal
        # (e.g. an assigned password) also appears bare later in the same file,
        # scrub those residual echoes with the same placeholder before LeakGuard.
        for raw_val, repl in sorted(secret_echo_map.items(), key=lambda kv: -len(kv[0])):
            if len(raw_val) < 8:
                left = r"(?<!\w)" if (raw_val[0].isalnum() or raw_val[0] == "_") else ""
                right = r"(?!\w)" if (raw_val[-1].isalnum() or raw_val[-1] == "_") else ""
                pat = re.compile(f"{left}{re.escape(raw_val)}{right}", re.IGNORECASE)
            else:
                pat = re.compile(re.escape(raw_val), re.IGNORECASE)
            sanitized_text = pat.sub(lambda _m, r=repl: r, sanitized_text)

        # Final fail-closed leak verification before returning.
        self._leak_guard.enforce(sanitized_text, protected_values)

        # Determine final top-level Decision.
        confirm_threshold = self.policy.confirmation_risk_threshold
        if needs_confirmation or (
            confirm_threshold is not None
            and _RISK_ORDER[risk_level] >= _RISK_ORDER[confirm_threshold]
        ):
            decision = Decision.REQUIRE_CONFIRMATION
        elif replacements:
            decision = Decision.ALLOW_WITH_TRANSFORM
        else:
            decision = Decision.ALLOW

        return SanitizeResult(
            sanitized_text=sanitized_text,
            decision=decision,
            risk_level=risk_level,
            findings=tuple(findings),
            counts_by_type=counts_by_type,
            counts_by_category=counts_by_category,
            placeholder_count=len(replacements),
            blocked_reason=None,
            injection_score=injection_score,
            protected_values=frozenset(protected_values),
        )

    def scan_only(
        self,
        text: str,
        *,
        source: str = "<input>",
        is_user_task: bool = False,
    ) -> SanitizeResult:
        """Fast metadata-only scan returning exact findings/decision without building transformed text."""

        if not text:
            return SanitizeResult(
                sanitized_text="",
                decision=Decision.ALLOW,
                risk_level=RiskLevel.LOW,
                findings=(),
                counts_by_type={},
                counts_by_category={},
                placeholder_count=0,
                blocked_reason=None,
                injection_score=0.0,
                protected_values=frozenset(),
            )

        findings, injection_score = detect_all_v2(
            text,
            source=source,
            policy=self.policy,
            classifier=self.classifier,
        )
        is_exfil_task = False
        if is_user_task:
            is_exfil_task, task_score, task_signals = detect_task_exfiltration(text)
            injection_score = max(injection_score, task_score)
            if is_exfil_task and not any(
                f.entity_type == "DATA_EXFILTRATION" for f in findings
            ):
                findings.append(
                    Finding(
                        entity_type="DATA_EXFILTRATION",
                        category=EntityCategory.UNTRUSTED_INSTRUCTION,
                        severity=RiskLevel.CRITICAL,
                        source=source,
                        line=1,
                        span=Span(0, len(text)),
                        detector="task_exfiltration",
                        confidence=task_score,
                        rule_id="inj.task_exfiltration",
                        signals=task_signals,
                    )
                )

        counts_by_type, counts_by_category = normalize_findings_counts(findings)
        risk_level = _compute_risk_level(
            findings,
            injection_score,
            injection_block_threshold=self.policy.injection_block_threshold,
            is_exfil_task=is_exfil_task,
        )

        if is_user_task and is_exfil_task and self.policy.block_on_exfiltration_task:
            return self._blocked_result(
                findings=findings,
                counts_by_type=counts_by_type,
                counts_by_category=counts_by_category,
                blocked_reason="TASK_EXFILTRATION_BLOCKED",
                injection_score=injection_score,
            )
        if self.policy.block_on_private_key and any(
            f.entity_type == "PRIVATE_KEY" for f in findings
        ):
            return self._blocked_result(
                findings=findings,
                counts_by_type=counts_by_type,
                counts_by_category=counts_by_category,
                blocked_reason="PRIVATE_KEY_BLOCKED",
                injection_score=injection_score,
            )
        has_injection = any(
            f.category is EntityCategory.UNTRUSTED_INSTRUCTION for f in findings
        )
        if (has_injection and self.policy.block_on_prompt_injection) or (
            injection_score >= self.policy.injection_block_threshold
            and (has_injection or injection_score > 0.0)
        ):
            return self._blocked_result(
                findings=findings,
                counts_by_type=counts_by_type,
                counts_by_category=counts_by_category,
                blocked_reason="PROMPT_INJECTION_BLOCKED",
                injection_score=injection_score,
            )
        for finding in findings:
            if self._action_for(finding) is PolicyAction.BLOCK:
                reason = (
                    "PROMPT_INJECTION_BLOCKED"
                    if finding.category is EntityCategory.UNTRUSTED_INSTRUCTION
                    else f"{finding.entity_type}_BLOCKED"
                )
                return self._blocked_result(
                    findings=findings,
                    counts_by_type=counts_by_type,
                    counts_by_category=counts_by_category,
                    blocked_reason=reason,
                    injection_score=injection_score,
                )

        needs_confirmation = False
        active_transforms = 0
        protected_values: set[str] = set()
        for finding in findings:
            action = self._action_for(finding)
            if action is PolicyAction.REQUIRE_CONFIRMATION:
                needs_confirmation = True
            if action is not PolicyAction.ALLOW:
                active_transforms += 1
                raw_val = text[finding.span.start : finding.span.end]
                if finding.category is not EntityCategory.UNTRUSTED_INSTRUCTION or len(raw_val) >= 12:
                    protected_values.add(raw_val)

        confirm_threshold = self.policy.confirmation_risk_threshold
        if needs_confirmation or (
            confirm_threshold is not None
            and _RISK_ORDER[risk_level] >= _RISK_ORDER[confirm_threshold]
        ):
            decision = Decision.REQUIRE_CONFIRMATION
        elif active_transforms:
            decision = Decision.ALLOW_WITH_TRANSFORM
        else:
            decision = Decision.ALLOW

        return SanitizeResult(
            sanitized_text="",
            decision=decision,
            risk_level=risk_level,
            findings=tuple(findings),
            counts_by_type=counts_by_type,
            counts_by_category=counts_by_category,
            placeholder_count=active_transforms,
            blocked_reason=None,
            injection_score=injection_score,
            protected_values=frozenset(protected_values),
        )


__all__ = [
    "PolicyLoadError",
    "PolicySanitizer",
    "load_policy_v2",
]
