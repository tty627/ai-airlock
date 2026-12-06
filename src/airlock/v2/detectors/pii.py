"""High-precision v2 PII, Smart IP, and Custom Enterprise Entity detector."""

from __future__ import annotations

import datetime
import functools
import ipaddress
import re
from collections.abc import Iterator
from dataclasses import dataclass

from airlock.v2.contracts import EntityCategory, Finding, PolicyConfig, RiskLevel, Span
from airlock.v2.detectors.overlap import LineIndex, resolve_sensitive_overlaps


@dataclass(frozen=True, slots=True)
class _PiiCandidate:
    rule_id: str
    entity_type: str
    category: EntityCategory
    severity: RiskLevel
    start: int
    end: int
    detector: str = "regex"
    confidence: float = 0.95


_EMAIL = re.compile(
    r"(?<![A-Za-z0-9._%+-])"
    r"[A-Za-z0-9_%+-](?:[A-Za-z0-9._%+-]{0,62}[A-Za-z0-9_%+-])?@"
    r"(?P<domain>(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63})"
    r"(?![A-Za-z0-9-])"
)

_CHINESE_PHONE = re.compile(
    r"(?<![0-9A-Za-z_])(?:\+?86[-.\s]?)?1[3-9]\d[-.\s]?\d{4}[-.\s]?\d{4}(?![0-9A-Za-z_])",
    re.ASCII,
)

_NORTH_AMERICAN_PHONE = re.compile(
    r"(?<![0-9A-Za-z_])(?:\+?1[-.\s]?)?(?:\([2-9]\d{2}\)|[2-9]\d{2})[-.\s]\d{3}[-.\s]\d{4}"
    r"(?![0-9A-Za-z_])",
    re.ASCII,
)

_INTERNATIONAL_PHONE = re.compile(
    r"(?<![0-9A-Za-z_+])\+[1-9]\d{0,2}(?:[-.\s]?\d){7,13}(?![0-9A-Za-z_])",
    re.ASCII,
)

_CHINESE_ID = re.compile(
    r"(?<![0-9A-Za-z])[1-9]\d{5}(?P<year>(?:18|19|20)\d{2})"
    r"(?P<month>0[1-9]|1[0-2])(?P<day>0[1-9]|[12]\d|3[01])"
    r"\d{3}[\dXx](?![0-9A-Za-z])",
    re.ASCII,
)

_CREDIT_CARD_CANDIDATE = re.compile(
    r"(?<![0-9A-Za-z-])(?:\d{4}(?:[ -]\d{4}){2,3}(?:[ -]\d{1,3})?|\d{4}[ -]\d{6}[ -]\d{5}|"
    r"\d{13,19})(?![0-9A-Za-z-])",
    re.ASCII,
)

_IPV6_CANDIDATE = re.compile(
    r"(?<![0-9A-Fa-f:])"
    r"(?:(?:[0-9A-Fa-f]{1,4}:){7}[0-9A-Fa-f]{1,4}|"
    r"(?:[0-9A-Fa-f]{1,4}:){1,7}:|"
    r"(?:[0-9A-Fa-f]{1,4}:){1,6}:[0-9A-Fa-f]{1,4}|"
    r"(?:[0-9A-Fa-f]{1,4}:){1,5}(?::[0-9A-Fa-f]{1,4}){1,2}|"
    r"(?:[0-9A-Fa-f]{1,4}:){1,4}(?::[0-9A-Fa-f]{1,4}){1,3}|"
    r"(?:[0-9A-Fa-f]{1,4}:){1,3}(?::[0-9A-Fa-f]{1,4}){1,4}|"
    r"(?:[0-9A-Fa-f]{1,4}:){1,2}(?::[0-9A-Fa-f]{1,4}){1,5}|"
    r"[0-9A-Fa-f]{1,4}:(?::[0-9A-Fa-f]{1,4}){1,6}|"
    r":(?::[0-9A-Fa-f]{1,4}){1,7}|"
    r"::)"
    r"(?![0-9A-Fa-f:])"
)

# Fast C-level prefilter & anchor helpers
_FOUR_DIGITS_RE = re.compile(r"\d{4}", re.ASCII)
_SEVENTEEN_DIGITS_RE = re.compile(r"[1-9]\d{16}", re.ASCII)
_IPV6_ANCHOR_RE = re.compile(r":[0-9A-Fa-f]{0,4}:")
_EMAIL_LOCAL_CHARS = frozenset(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._%+-"
)
_IPV6_CHARS = frozenset("0123456789ABCDEFabcdef:")
_US_SSN_RAW = re.compile(r"(?P<area>\d{3})-(?P<group>\d{2})-(?P<serial>\d{4})", re.ASCII)
_IPV4_RAW = re.compile(r"\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}", re.ASCII)
_ALNUM_DASH_CHARS = frozenset(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-"
)
_DIGIT_DOT_CHARS = frozenset("0123456789.")

# Version prefixes before an IPv4-shaped quad (e.g., `v1.2.3.4`, `version 1.2.3.4`, `sdk 2.3.4.5`).
_VERSION_CONTEXT_RE = re.compile(
    r"(?i)(?:"
    r"(?:^|[^A-Za-z0-9_])v|"
    r"\b(?:version|ver|release|rel|sdk|build|tag|rev|revision|pkg|package|app|client|"
    r"engine|runtime|kernel|driver|firmware|protocol|schema|spec|chrome|firefox|safari|"
    r"mozilla|webkit|nodejs|node\.js|python|java|golang|rust|openssl|nginx|apache|docker|"
    r"kubernetes|k8s|helm|chart|image)\s*(?:[:=/_-]|==|>=|<=|~=|!=|\^|~)?\s*v?|"
    r"(?:==|>=|<=|~=|@)\s*v?"
    r")$"
)

# Explicit internal / private / documentation IPv4 networks (deterministic across Python builds).
_INTERNAL_IPV4_NETWORKS: tuple[ipaddress.IPv4Network, ...] = (
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.168.0.0/16"),
    ipaddress.IPv4Network("100.64.0.0/10"),  # CGNAT RFC 6598
    ipaddress.IPv4Network("169.254.0.0/16"),  # Link-local
    ipaddress.IPv4Network("192.0.2.0/24"),  # TEST-NET-1 documentation
    ipaddress.IPv4Network("198.51.100.0/24"),  # TEST-NET-2 documentation
    ipaddress.IPv4Network("203.0.113.0/24"),  # TEST-NET-3 documentation
)

_INTERNAL_IPV6_NETWORKS: tuple[ipaddress.IPv6Network, ...] = (
    ipaddress.IPv6Network("fc00::/7"),  # Unique local
    ipaddress.IPv6Network("fe80::/10"),  # Link-local
    ipaddress.IPv6Network("2001:db8::/32"),  # Documentation
)

_NON_DIGIT = re.compile(r"\D+")

# GB 11643-1999 weights & check digit map.
_GB11643_WEIGHTS: tuple[int, ...] = (7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2)
_GB11643_CHECK_MAP = "10X98765432"


def validate_chinese_id(id_number: str) -> bool:
    """Validate an 18-character Chinese Resident ID with GB 11643-1999 checksum + date."""

    if len(id_number) != 18 or not id_number[:17].isdigit():
        return False
    check = id_number[17].upper()
    if check not in "0123456789X":
        return False
    try:
        year = int(id_number[6:10])
        month = int(id_number[10:12])
        day = int(id_number[12:14])
        datetime.date(year, month, day)
    except ValueError:
        return False
    if year < 1800 or year > 2099:
        return False
    total = sum(int(digit) * weight for digit, weight in zip(id_number[:17], _GB11643_WEIGHTS))
    return _GB11643_CHECK_MAP[total % 11] == check


def validate_luhn(number: str) -> bool:
    """Validate a payment card number with the standard Luhn (mod-10) algorithm."""

    digits = _NON_DIGIT.sub("", number)
    if not digits.isdigit() or not (13 <= len(digits) <= 19):
        return False
    if len(set(digits)) == 1:
        return False
    total = 0
    parity = len(digits) % 2
    for index, ch in enumerate(digits):
        d = int(ch)
        if index % 2 == parity:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def _valid_card_iin(digits: str) -> bool:
    """Verify major payment network IIN/BIN prefixes to prevent order-id/timestamp FPs."""

    length = len(digits)
    if digits.startswith("4") and length in (13, 16, 19):
        return True  # Visa
    if length == 16 and (
        51 <= int(digits[:2]) <= 55 or 2221 <= int(digits[:4]) <= 2720
    ):
        return True  # Mastercard
    if length == 15 and digits[:2] in ("34", "37"):
        return True  # American Express
    if length in (16, 17, 18, 19) and digits.startswith("62"):
        return True  # UnionPay
    if length in (16, 19) and (
        digits.startswith("6011") or digits.startswith("65") or 644 <= int(digits[:3]) <= 649
    ):
        return True  # Discover
    if length in (16, 17, 18, 19) and 3528 <= int(digits[:4]) <= 3589:
        return True  # JCB
    if length in (14, 15, 16, 17, 18, 19) and (
        300 <= int(digits[:3]) <= 305 or digits[:2] in ("36", "38", "39")
    ):
        return True  # Diners Club
    if length in (13, 14, 15, 16, 17, 18, 19) and digits[:2] in ("50", "56", "57", "58", "67"):
        return True  # Maestro
    return False


def _domain_allowlisted(domain: str, allowlisted_domains: tuple[str, ...]) -> bool:
    if not allowlisted_domains:
        return False
    folded = domain.casefold()
    for allowed in allowlisted_domains:
        entry = allowed.strip().casefold().lstrip(".")
        if not entry:
            continue
        if folded == entry or folded.endswith(f".{entry}"):
            return True
    return False


@functools.lru_cache(maxsize=2048)
def _classify_ipv4_value(candidate: str) -> int:
    """Return ``0`` if invalid/excluded, ``1`` if internal, ``2`` if public."""

    if candidate == "1.2.3.4" or candidate.startswith(("127.", "0.", "255.")):
        return 0
    try:
        addr = ipaddress.IPv4Address(candidate)
    except ValueError:
        return 0
    if addr.is_loopback or addr.is_unspecified or addr.packed[0] in (0, 255):
        return 0
    return 1 if _is_internal_ipv4(addr) else 2


def _has_version_prefix(text: str, start: int) -> bool:
    line_start = text.rfind("\n", 0, start) + 1
    prefix = text[max(line_start, start - 32) : start]
    return _VERSION_CONTEXT_RE.search(prefix) is not None


def _is_internal_ipv4(addr: ipaddress.IPv4Address) -> bool:
    return any(addr in net for net in _INTERNAL_IPV4_NETWORKS)


def _is_internal_ipv6(addr: ipaddress.IPv6Address) -> bool:
    return any(addr in net for net in _INTERNAL_IPV6_NETWORKS)


def _iter_pii_candidates(text: str, policy: PolicyConfig | None) -> Iterator[_PiiCandidate]:
    allowlisted_domains = policy.allowlisted_domains if policy is not None else ()
    text_len = len(text)

    # 1. Emails (jump directly to `@` signs instead of scanning every word)
    if "@" in text:
        at_pos = text.find("@")
        while at_pos != -1:
            local_start = at_pos
            while local_start > 0 and text[local_start - 1] in _EMAIL_LOCAL_CHARS:
                local_start -= 1
            if 0 < (at_pos - local_start) <= 64:
                match = _EMAIL.match(text, local_start)
                if match is not None:
                    domain = match.group("domain")
                    if not _domain_allowlisted(domain, allowlisted_domains):
                        yield _PiiCandidate(
                            rule_id="pii.email",
                            entity_type="EMAIL",
                            category=EntityCategory.PII,
                            severity=RiskLevel.MEDIUM,
                            start=match.start(),
                            end=match.end(),
                            confidence=0.98,
                        )
                    at_pos = text.find("@", match.end())
                    continue
            at_pos = text.find("@", at_pos + 1)

    has_4_digits = _FOUR_DIGITS_RE.search(text) is not None

    if has_4_digits:
        # 2. Chinese Resident ID (requires 17 consecutive digits + GB 11643-1999 checksum)
        if _SEVENTEEN_DIGITS_RE.search(text) is not None:
            for match in _CHINESE_ID.finditer(text):
                if validate_chinese_id(match.group(0)):
                    yield _PiiCandidate(
                        rule_id="pii.chinese_id",
                        entity_type="CHINESE_ID",
                        category=EntityCategory.PII,
                        severity=RiskLevel.HIGH,
                        start=match.start(),
                        end=match.end(),
                        confidence=0.99,
                    )

        # 3. Credit / Bank Cards (with REAL Luhn + payment network IIN validation)
        for match in _CREDIT_CARD_CANDIDATE.finditer(text):
            raw = match.group(0)
            # Reject mixed separators (e.g., both space and hyphen in one match).
            if " " in raw and "-" in raw:
                continue
            digits = _NON_DIGIT.sub("", raw)
            if _valid_card_iin(digits) and validate_luhn(digits):
                yield _PiiCandidate(
                    rule_id="pii.credit_card",
                    entity_type="CREDIT_CARD",
                    category=EntityCategory.PII,
                    severity=RiskLevel.HIGH,
                    start=match.start(),
                    end=match.end(),
                    confidence=0.98,
                )

        # 4. US SSN (excluding 000/666/9XX area, 00 group, 0000 serial)
        if "-" in text:
            for match in _US_SSN_RAW.finditer(text):
                ms, me = match.start(), match.end()
                if (ms > 0 and text[ms - 1] in _ALNUM_DASH_CHARS) or (
                    me < text_len and text[me] in _ALNUM_DASH_CHARS
                ):
                    continue
                area = match.group("area")
                group = match.group("group")
                serial = match.group("serial")
                if (
                    area in ("000", "666")
                    or area.startswith("9")
                    or group == "00"
                    or serial == "0000"
                ):
                    continue
                yield _PiiCandidate(
                    rule_id="pii.us_ssn",
                    entity_type="US_SSN",
                    category=EntityCategory.PII,
                    severity=RiskLevel.HIGH,
                    start=ms,
                    end=me,
                    confidence=0.96,
                )

        # 5a. Chinese & North American phones (both contain a 4-digit run)
        if "1" in text:
            for match in _CHINESE_PHONE.finditer(text):
                yield _PiiCandidate(
                    rule_id="pii.phone_cn",
                    entity_type="PHONE",
                    category=EntityCategory.PII,
                    severity=RiskLevel.MEDIUM,
                    start=match.start(),
                    end=match.end(),
                    confidence=0.95,
                )

        for match in _NORTH_AMERICAN_PHONE.finditer(text):
            yield _PiiCandidate(
                rule_id="pii.phone_na",
                entity_type="PHONE",
                category=EntityCategory.PII,
                severity=RiskLevel.MEDIUM,
                start=match.start(),
                end=match.end(),
                confidence=0.94,
            )

    # 5b. International E.164 phone (anchor directly on `+`)
    if "+" in text:
        plus_pos = text.find("+")
        while plus_pos != -1:
            match = _INTERNATIONAL_PHONE.match(text, plus_pos)
            if match is not None:
                digits = _NON_DIGIT.sub("", match.group(0))
                if 8 <= len(digits) <= 15:
                    yield _PiiCandidate(
                        rule_id="pii.phone_intl",
                        entity_type="PHONE",
                        category=EntityCategory.PII,
                        severity=RiskLevel.MEDIUM,
                        start=match.start(),
                        end=match.end(),
                        confidence=0.93,
                    )
                plus_pos = text.find("+", match.end())
            else:
                plus_pos = text.find("+", plus_pos + 1)

    # 6. Smart IPv4 (excludes loopback, unspecified, netmasks/broadcast, versions, 1.2.3.4)
    if text.count(".") >= 3:
        for match in _IPV4_RAW.finditer(text):
            ms, me = match.start(), match.end()
            if (ms > 0 and text[ms - 1] in _DIGIT_DOT_CHARS) or (
                me < text_len and text[me] in _DIGIT_DOT_CHARS
            ):
                continue
            candidate = match.group(0)
            kind = _classify_ipv4_value(candidate)
            if kind == 0:
                continue
            if _has_version_prefix(text, ms):
                continue
            if kind == 1:
                yield _PiiCandidate(
                    rule_id="pii.ipv4_internal",
                    entity_type="IPV4",
                    category=EntityCategory.INTERNAL_INFRA,
                    severity=RiskLevel.MEDIUM,
                    start=ms,
                    end=me,
                    confidence=0.96,
                )
            else:
                yield _PiiCandidate(
                    rule_id="pii.ipv4_public",
                    entity_type="IPV4",
                    category=EntityCategory.PII,
                    severity=RiskLevel.MEDIUM,
                    start=ms,
                    end=me,
                    confidence=0.95,
                )

    # 7. IPv6 (anchor on `:[0-9A-Fa-f]{0,4}:` to avoid scanning English words starting with a-f)
    if text.count(":") >= 2:
        last_tok_end = -1
        for anchor in _IPV6_ANCHOR_RE.finditer(text):
            a_start = anchor.start()
            if a_start < last_tok_end:
                continue
            tok_start = a_start
            while tok_start > 0 and text[tok_start - 1] in _IPV6_CHARS:
                tok_start -= 1
            tok_end = anchor.end()
            while tok_end < text_len and text[tok_end] in _IPV6_CHARS:
                tok_end += 1
            last_tok_end = tok_end
            if tok_end - tok_start > 39:
                continue
            # Reject identifier-embedded tokens such as `bundle.zip::config` or `std::cout`.
            if (tok_start > 0 and (text[tok_start - 1].isalnum() or text[tok_start - 1] == "_")) or (
                tok_end < text_len and (text[tok_end].isalnum() or text[tok_end] == "_")
            ):
                continue
            candidate = text[tok_start:tok_end]
            if "::" not in candidate and candidate.count(":") != 7:
                continue
            if _IPV6_CANDIDATE.fullmatch(candidate) is None:
                continue
            try:
                addr6 = ipaddress.IPv6Address(candidate)
            except ValueError:
                continue
            if addr6.is_loopback or addr6.is_unspecified:
                continue
            is_internal = _is_internal_ipv6(addr6)
            yield _PiiCandidate(
                rule_id="pii.ipv6_internal" if is_internal else "pii.ipv6_public",
                entity_type="IPV6",
                category=EntityCategory.INTERNAL_INFRA if is_internal else EntityCategory.PII,
                severity=RiskLevel.MEDIUM,
                start=tok_start,
                end=tok_end,
                confidence=0.96,
            )

    # 8. Policy-driven Custom Enterprise Entities
    if policy is not None and policy.custom_entities:
        for rule in policy.custom_entities:
            flags = 0 if rule.case_sensitive else re.IGNORECASE
            try:
                compiled = re.compile(rule.pattern, flags)
            except re.error:
                continue
            rule_id = f"custom.{rule.name.lower()}"
            for match in compiled.finditer(text):
                if match.end() <= match.start():
                    continue
                yield _PiiCandidate(
                    rule_id=rule_id,
                    entity_type=rule.name,
                    category=rule.category,
                    severity=rule.severity,
                    start=match.start(),
                    end=match.end(),
                    detector="custom_regex",
                    confidence=0.97,
                )


def detect_pii(
    text: str,
    source: str = "<input>",
    *,
    policy: PolicyConfig | None = None,
) -> list[Finding]:
    """Detect PII, smart IPv4/IPv6, and custom enterprise entities."""

    if not text:
        return []
    line_index: LineIndex | None = None
    allowlisted = frozenset(policy.allowlisted_values) if policy else frozenset()
    findings: list[Finding] = []
    for candidate in _iter_pii_candidates(text, policy):
        if allowlisted and text[candidate.start : candidate.end] in allowlisted:
            continue
        if line_index is None:
            line_index = LineIndex(text)
        findings.append(
            Finding(
                entity_type=candidate.entity_type,
                category=candidate.category,
                severity=candidate.severity,
                source=source,
                line=line_index.line_of(candidate.start),
                span=Span(candidate.start, candidate.end),
                detector=candidate.detector,
                confidence=candidate.confidence,
                rule_id=candidate.rule_id,
            )
        )
    return resolve_sensitive_overlaps(findings) if findings else []


__all__ = ["detect_pii", "validate_chinese_id", "validate_luhn"]
