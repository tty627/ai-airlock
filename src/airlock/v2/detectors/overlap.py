"""Deterministic span overlap resolution and fast line indexing for v2 detectors."""

from __future__ import annotations

from bisect import bisect_right
from collections import defaultdict
from collections.abc import Iterable
from typing import Final

from airlock.v2.contracts import EntityCategory, Finding

# Lower rank wins when spans overlap.
CATEGORY_PRIORITY: Final[dict[EntityCategory, int]] = {
    EntityCategory.SECRET: 0,
    EntityCategory.CUSTOM: 1,
    EntityCategory.PII: 2,
    EntityCategory.INTERNAL_INFRA: 3,
    EntityCategory.UNTRUSTED_INSTRUCTION: 4,
}

# Lower rank wins when category and span length are equal.
TYPE_PRIORITY: Final[dict[str, int]] = {
    # Secrets (most structurally specific first)
    "PRIVATE_KEY": 0,
    "DATABASE_URL": 1,
    "CONNECTION_STRING": 2,
    "AWS_ACCESS_KEY": 3,
    "AWS_SECRET_KEY": 4,
    "ALIBABA_ACCESS_KEY": 5,
    "TENCENT_SECRET_ID": 6,
    "GITHUB_TOKEN": 7,
    "GITLAB_TOKEN": 8,
    "STRIPE_KEY": 9,
    "SLACK_TOKEN": 10,
    "SLACK_WEBHOOK": 11,
    "DISCORD_TOKEN": 12,
    "ANTHROPIC_API_KEY": 13,
    "OPENAI_API_KEY": 14,
    "GOOGLE_API_KEY": 15,
    "SENDGRID_KEY": 16,
    "HUGGINGFACE_TOKEN": 17,
    "NPM_TOKEN": 18,
    "PYPI_TOKEN": 19,
    "TWILIO_KEY": 20,
    "MAILGUN_KEY": 21,
    "AZURE_STORAGE_KEY": 22,
    "JWT": 23,
    "BEARER_TOKEN": 24,
    "URL_CREDENTIALS": 25,
    "PASSWORD": 26,
    "API_KEY": 27,
    "SECRET": 28,
    "HIGH_ENTROPY_SECRET": 29,
    # PII & internal infrastructure
    "CREDIT_CARD": 40,
    "CHINESE_ID": 41,
    "US_SSN": 42,
    "EMAIL": 43,
    "PHONE": 44,
    "IPV6": 45,
    "IPV4": 46,
    # Untrusted instructions
    "DATA_EXFILTRATION": 60,
    "PROMPT_INJECTION": 61,
}


class LineIndex:
    """O(log L) offset-to-1-based-line-number mapper for large documents."""

    __slots__ = ("_line_starts",)

    def __init__(self, text: str) -> None:
        starts = [0]
        pos = text.find("\n")
        while pos != -1:
            starts.append(pos + 1)
            pos = text.find("\n", pos + 1)
        self._line_starts = starts

    def line_of(self, offset: int) -> int:
        if offset <= 0:
            return 1
        return bisect_right(self._line_starts, offset)


def line_number(text: str, offset: int) -> int:
    """Return 1-based line number for character *offset* in *text*."""

    if offset <= 0:
        return 1
    return text.count("\n", 0, offset) + 1


def _preference(finding: Finding) -> tuple[int, int, int, float, int, int, str, str]:
    return (
        CATEGORY_PRIORITY.get(finding.category, 99),
        -finding.span.length,
        TYPE_PRIORITY.get(finding.entity_type, 10_000),
        -finding.confidence,
        finding.span.start,
        finding.span.end,
        finding.entity_type,
        finding.rule_id,
    )


def resolve_sensitive_overlaps(findings: Iterable[Finding]) -> list[Finding]:
    """Resolve overlapping sensitive spans deterministically per source.

    Priority order:
      1. Category: SECRET > CUSTOM > PII > INTERNAL_INFRA
      2. Longer span preferred
      3. Structural type specificity
      4. Higher confidence
      5. Stable lexical/offset tie-break

    ``UNTRUSTED_INSTRUCTION`` findings belong to a separate semantic layer and
    are excluded here (see :func:`resolve_overlaps`).
    """

    grouped: dict[str, list[Finding]] = defaultdict(list)
    for finding in findings:
        if finding.category is not EntityCategory.UNTRUSTED_INSTRUCTION:
            grouped[finding.source].append(finding)

    resolved: list[Finding] = []
    for source in sorted(grouped):
        accepted: list[Finding] = []
        seen: set[tuple[str, int, int]] = set()
        for candidate in sorted(grouped[source], key=_preference):
            identity = (candidate.entity_type, candidate.span.start, candidate.span.end)
            if identity in seen:
                continue
            seen.add(identity)
            if any(candidate.span.overlaps(existing.span) for existing in accepted):
                continue
            accepted.append(candidate)
        resolved.extend(
            sorted(
                accepted,
                key=lambda item: (
                    item.span.start,
                    item.span.end,
                    CATEGORY_PRIORITY.get(item.category, 99),
                    TYPE_PRIORITY.get(item.entity_type, 10_000),
                    item.entity_type,
                    item.rule_id,
                ),
            )
        )
    return resolved


def resolve_overlaps(findings: Iterable[Finding]) -> list[Finding]:
    """Resolve sensitive spans while keeping UNTRUSTED_INSTRUCTION on its own layer."""

    materialized = list(findings)
    sensitive = resolve_sensitive_overlaps(materialized)

    # Deduplicate identical instruction spans of the same entity_type while
    # merging their signal tags and keeping maximum confidence.
    instruction_buckets: dict[tuple[str, str, int, int], list[Finding]] = defaultdict(list)
    for finding in materialized:
        if finding.category is not EntityCategory.UNTRUSTED_INSTRUCTION:
            continue
        key = (finding.source, finding.entity_type, finding.span.start, finding.span.end)
        instruction_buckets[key].append(finding)

    instructions: list[Finding] = []
    for key in sorted(instruction_buckets):
        bucket = instruction_buckets[key]
        if len(bucket) == 1:
            instructions.append(bucket[0])
            continue
        best = max(bucket, key=lambda item: (item.confidence, len(item.signals), item.rule_id))
        merged_signals: list[str] = []
        seen_signals: set[str] = set()
        for item in bucket:
            for sig in item.signals:
                if sig not in seen_signals:
                    seen_signals.add(sig)
                    merged_signals.append(sig)
        instructions.append(
            Finding(
                entity_type=best.entity_type,
                category=best.category,
                severity=best.severity,
                source=best.source,
                line=best.line,
                span=best.span,
                detector=best.detector,
                confidence=best.confidence,
                rule_id=best.rule_id,
                signals=tuple(merged_signals),
            )
        )

    return sorted(
        [*sensitive, *instructions],
        key=lambda item: (
            item.source,
            item.span.start,
            item.span.end,
            CATEGORY_PRIORITY.get(item.category, 99),
            TYPE_PRIORITY.get(item.entity_type, 10_000),
            item.entity_type,
            item.rule_id,
        ),
    )


__all__ = [
    "CATEGORY_PRIORITY",
    "LineIndex",
    "TYPE_PRIORITY",
    "line_number",
    "resolve_overlaps",
    "resolve_sensitive_overlaps",
]
