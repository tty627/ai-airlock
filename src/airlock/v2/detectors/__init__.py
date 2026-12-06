"""Unified v2 detector pipeline and public exports."""

from __future__ import annotations

from airlock.v2.contracts import (
    EntityCategory,
    Finding,
    InjectionClassifierProtocol,
    PolicyConfig,
)
from airlock.v2.detectors.injection import (
    detect_injections_v2,
    detect_task_exfiltration,
    score_injection,
)
from airlock.v2.detectors.overlap import (
    CATEGORY_PRIORITY,
    TYPE_PRIORITY,
    LineIndex,
    line_number,
    resolve_overlaps,
    resolve_sensitive_overlaps,
)
from airlock.v2.detectors.pii import detect_pii, validate_chinese_id, validate_luhn
from airlock.v2.detectors.secrets import detect_secrets, shannon_entropy


def detect_all_v2(
    text: str,
    *,
    source: str = "<input>",
    policy: PolicyConfig | None = None,
    classifier: InjectionClassifierProtocol | None = None,
) -> tuple[list[Finding], float]:
    """Run all v2 detectors and return deterministically resolved findings + injection score."""

    if not text:
        return [], 0.0

    secret_findings = detect_secrets(text, source=source, policy=policy)
    pii_findings = detect_pii(text, source=source, policy=policy)
    injection_score, injection_findings = score_injection(
        text, classifier=classifier, source=source
    )

    combined = resolve_overlaps([*secret_findings, *pii_findings, *injection_findings])
    if policy is not None and policy.allowlisted_values:
        allowlisted = frozenset(policy.allowlisted_values)
        combined = [
            item
            for item in combined
            if item.category is EntityCategory.UNTRUSTED_INSTRUCTION
            or text[item.span.start : item.span.end] not in allowlisted
        ]
    return combined, injection_score


class DetectorPipeline:
    """Reusable configured detector facade bound to a PolicyConfig and optional classifier."""

    def __init__(
        self,
        policy: PolicyConfig | None = None,
        *,
        classifier: InjectionClassifierProtocol | None = None,
    ) -> None:
        self.policy = policy
        self.classifier = classifier

    def detect(self, text: str, *, source: str = "<input>") -> tuple[list[Finding], float]:
        return detect_all_v2(
            text,
            source=source,
            policy=self.policy,
            classifier=self.classifier,
        )


__all__ = [
    "CATEGORY_PRIORITY",
    "DetectorPipeline",
    "LineIndex",
    "TYPE_PRIORITY",
    "detect_all_v2",
    "detect_injections_v2",
    "detect_pii",
    "detect_secrets",
    "detect_task_exfiltration",
    "line_number",
    "resolve_overlaps",
    "resolve_sensitive_overlaps",
    "score_injection",
    "shannon_entropy",
    "validate_chinese_id",
    "validate_luhn",
]
