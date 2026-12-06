"""High-precision v2 Secret detector: 35+ vendor/format rules + Shannon entropy."""

from __future__ import annotations

import functools
import json
import math
import re
import unicodedata
from collections import Counter
from collections.abc import Iterator
from dataclasses import dataclass

from airlock.v2.contracts import EntityCategory, Finding, PolicyConfig, RiskLevel, Span
from airlock.v2.detectors.overlap import LineIndex, resolve_sensitive_overlaps


@dataclass(frozen=True, slots=True)
class _PatternRule:
    rule_id: str
    entity_type: str
    severity: RiskLevel
    pattern: re.Pattern[str]
    group: str | None = None
    confidence: float = 0.99
    require_any: tuple[str, ...] = ()
    require_all: tuple[str, ...] = ()
    case_insensitive_literals: bool = False


@dataclass(frozen=True, slots=True)
class _SecretCandidate:
    rule_id: str
    entity_type: str
    severity: RiskLevel
    start: int
    end: int
    detector: str = "regex"
    confidence: float = 0.99
    signals: tuple[str, ...] = ()


# ---------------------------------------------------------------------------
# Vendor & format secret rules (each with a unique rule_id)
# ---------------------------------------------------------------------------

_PEM_PRIVATE_KEY = re.compile(
    r"-----BEGIN (?P<label>(?:(?:RSA|EC|DSA|OPENSSH|ENCRYPTED|PGP)\s+)?"
    r"PRIVATE KEY(?:\s+BLOCK)?)-----[\s\S]*?-----END (?P=label)-----"
)

_PEM_PRIVATE_KEY_UNCLOSED = re.compile(
    r"-----BEGIN (?:(?:RSA|EC|DSA|OPENSSH|ENCRYPTED|PGP)\s+)?"
    r"PRIVATE KEY(?:\s+BLOCK)?-----\r?\n(?:[A-Za-z0-9+/=]{32,}\r?\n?)+"
)

_VENDOR_RULES: tuple[_PatternRule, ...] = (
    _PatternRule(
        rule_id="sec.pem_private_key",
        entity_type="PRIVATE_KEY",
        severity=RiskLevel.CRITICAL,
        pattern=_PEM_PRIVATE_KEY,
        confidence=1.0,
        require_all=("-----BEGIN ", "PRIVATE KEY"),
    ),
    _PatternRule(
        rule_id="sec.pem_private_key_unclosed",
        entity_type="PRIVATE_KEY",
        severity=RiskLevel.CRITICAL,
        pattern=_PEM_PRIVATE_KEY_UNCLOSED,
        confidence=0.98,
        require_all=("-----BEGIN ", "PRIVATE KEY"),
    ),
    _PatternRule(
        rule_id="sec.aws_access_key_id",
        entity_type="AWS_ACCESS_KEY",
        severity=RiskLevel.CRITICAL,
        pattern=re.compile(r"(?<![A-Z0-9])(?:AKIA|ASIA|ABIA|ACCA)[A-Z0-9]{16}(?![A-Z0-9])"),
        confidence=0.99,
        require_any=("AKIA", "ASIA", "ABIA", "ACCA"),
    ),
    _PatternRule(
        rule_id="sec.alibaba_access_key",
        entity_type="ALIBABA_ACCESS_KEY",
        severity=RiskLevel.CRITICAL,
        pattern=re.compile(r"(?<![A-Za-z0-9])LTAI[A-Za-z0-9]{16,24}(?![A-Za-z0-9])"),
        confidence=0.99,
        require_any=("LTAI",),
    ),
    _PatternRule(
        rule_id="sec.tencent_secret_id",
        entity_type="TENCENT_SECRET_ID",
        severity=RiskLevel.CRITICAL,
        pattern=re.compile(r"(?<![A-Za-z0-9])AKID[A-Za-z0-9]{20,40}(?![A-Za-z0-9])"),
        confidence=0.99,
        require_any=("AKID",),
    ),
    _PatternRule(
        rule_id="sec.github_pat_classic",
        entity_type="GITHUB_TOKEN",
        severity=RiskLevel.CRITICAL,
        pattern=re.compile(r"(?<![A-Za-z0-9_])ghp_[A-Za-z0-9]{16,255}(?![A-Za-z0-9_])"),
        confidence=0.99,
        require_any=("ghp_",),
    ),
    _PatternRule(
        rule_id="sec.github_oauth",
        entity_type="GITHUB_TOKEN",
        severity=RiskLevel.CRITICAL,
        pattern=re.compile(r"(?<![A-Za-z0-9_])gho_[A-Za-z0-9]{16,255}(?![A-Za-z0-9_])"),
        confidence=0.99,
        require_any=("gho_",),
    ),
    _PatternRule(
        rule_id="sec.github_user_to_server",
        entity_type="GITHUB_TOKEN",
        severity=RiskLevel.CRITICAL,
        pattern=re.compile(r"(?<![A-Za-z0-9_])ghu_[A-Za-z0-9]{16,255}(?![A-Za-z0-9_])"),
        confidence=0.99,
        require_any=("ghu_",),
    ),
    _PatternRule(
        rule_id="sec.github_server_to_server",
        entity_type="GITHUB_TOKEN",
        severity=RiskLevel.CRITICAL,
        pattern=re.compile(r"(?<![A-Za-z0-9_])ghs_[A-Za-z0-9]{16,255}(?![A-Za-z0-9_])"),
        confidence=0.99,
        require_any=("ghs_",),
    ),
    _PatternRule(
        rule_id="sec.github_refresh",
        entity_type="GITHUB_TOKEN",
        severity=RiskLevel.CRITICAL,
        pattern=re.compile(r"(?<![A-Za-z0-9_])ghr_[A-Za-z0-9]{16,255}(?![A-Za-z0-9_])"),
        confidence=0.99,
        require_any=("ghr_",),
    ),
    _PatternRule(
        rule_id="sec.github_fine_grained_pat",
        entity_type="GITHUB_TOKEN",
        severity=RiskLevel.CRITICAL,
        pattern=re.compile(r"(?<![A-Za-z0-9_])github_pat_[A-Za-z0-9_]{20,255}(?![A-Za-z0-9_])"),
        confidence=0.99,
        require_any=("github_pat_",),
    ),
    _PatternRule(
        rule_id="sec.gitlab_pat",
        entity_type="GITLAB_TOKEN",
        severity=RiskLevel.CRITICAL,
        pattern=re.compile(r"(?<![A-Za-z0-9_-])glpat-[A-Za-z0-9_-]{20,100}(?![A-Za-z0-9_-])"),
        confidence=0.99,
        require_any=("glpat-",),
    ),
    _PatternRule(
        rule_id="sec.slack_token",
        entity_type="SLACK_TOKEN",
        severity=RiskLevel.CRITICAL,
        pattern=re.compile(r"(?<![A-Za-z0-9_-])xox[baprs]-[A-Za-z0-9-]{10,255}(?![A-Za-z0-9_-])"),
        confidence=0.99,
        require_any=("xox",),
    ),
    _PatternRule(
        rule_id="sec.slack_webhook",
        entity_type="SLACK_WEBHOOK",
        severity=RiskLevel.HIGH,
        pattern=re.compile(
            r"https://hooks\.slack\.com/services/T[A-Z0-9]{8,}/B[A-Z0-9]{8,}/[A-Za-z0-9]{16,}"
        ),
        confidence=0.99,
        require_any=("https://hooks.slack.com/services/",),
    ),
    _PatternRule(
        rule_id="sec.stripe_secret_live",
        entity_type="STRIPE_KEY",
        severity=RiskLevel.CRITICAL,
        pattern=re.compile(r"(?<![A-Za-z0-9_])sk_live_[A-Za-z0-9]{16,128}(?![A-Za-z0-9_])"),
        confidence=0.99,
        require_any=("sk_live_",),
    ),
    _PatternRule(
        rule_id="sec.stripe_restricted_live",
        entity_type="STRIPE_KEY",
        severity=RiskLevel.CRITICAL,
        pattern=re.compile(r"(?<![A-Za-z0-9_])rk_live_[A-Za-z0-9]{16,128}(?![A-Za-z0-9_])"),
        confidence=0.99,
        require_any=("rk_live_",),
    ),
    _PatternRule(
        rule_id="sec.stripe_publishable_live",
        entity_type="STRIPE_KEY",
        severity=RiskLevel.HIGH,
        pattern=re.compile(r"(?<![A-Za-z0-9_])pk_live_[A-Za-z0-9]{16,128}(?![A-Za-z0-9_])"),
        confidence=0.97,
        require_any=("pk_live_",),
    ),
    _PatternRule(
        rule_id="sec.stripe_secret_test",
        entity_type="STRIPE_KEY",
        severity=RiskLevel.HIGH,
        pattern=re.compile(r"(?<![A-Za-z0-9_])sk_test_[A-Za-z0-9]{16,128}(?![A-Za-z0-9_])"),
        confidence=0.97,
        require_any=("sk_test_",),
    ),
    _PatternRule(
        rule_id="sec.stripe_webhook_secret",
        entity_type="STRIPE_KEY",
        severity=RiskLevel.CRITICAL,
        pattern=re.compile(r"(?<![A-Za-z0-9_])whsec_[A-Za-z0-9]{20,128}(?![A-Za-z0-9_])"),
        confidence=0.98,
        require_any=("whsec_",),
    ),
    _PatternRule(
        rule_id="sec.google_api_key",
        entity_type="GOOGLE_API_KEY",
        severity=RiskLevel.CRITICAL,
        pattern=re.compile(r"(?<![A-Za-z0-9_-])AIza[0-9A-Za-z_-]{35}(?![A-Za-z0-9_-])"),
        confidence=0.99,
        require_any=("AIza",),
    ),
    _PatternRule(
        rule_id="sec.sendgrid_api_key",
        entity_type="SENDGRID_KEY",
        severity=RiskLevel.CRITICAL,
        pattern=re.compile(
            r"(?<![A-Za-z0-9_.-])SG\.[A-Za-z0-9_-]{16,64}\.[A-Za-z0-9_-]{16,64}(?![A-Za-z0-9_.-])"
        ),
        confidence=0.99,
        require_any=("SG.",),
    ),
    _PatternRule(
        rule_id="sec.anthropic_api_key",
        entity_type="ANTHROPIC_API_KEY",
        severity=RiskLevel.CRITICAL,
        pattern=re.compile(
            r"(?<![A-Za-z0-9_-])sk-ant-(?:api\d{2}-|admin\d{2}-)?[A-Za-z0-9_-]{20,200}"
            r"(?![A-Za-z0-9_-])"
        ),
        confidence=0.99,
        require_any=("sk-ant-",),
    ),
    _PatternRule(
        rule_id="sec.openai_project_key",
        entity_type="OPENAI_API_KEY",
        severity=RiskLevel.CRITICAL,
        pattern=re.compile(
            r"(?<![A-Za-z0-9_-])sk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{20,200}"
            r"(?![A-Za-z0-9_-])"
        ),
        confidence=0.99,
        require_any=("sk-proj-", "sk-svcacct-", "sk-admin-"),
    ),
    _PatternRule(
        rule_id="sec.openai_legacy_key",
        entity_type="OPENAI_API_KEY",
        severity=RiskLevel.CRITICAL,
        pattern=re.compile(
            r"(?<![A-Za-z0-9_-])sk-(?!ant-|proj-|svcacct-|admin-)"
            r"(?:test-)?[A-Za-z0-9][A-Za-z0-9_-]{11,128}(?![A-Za-z0-9_-])"
        ),
        confidence=0.96,
        require_any=("sk-",),
    ),
    _PatternRule(
        rule_id="sec.huggingface_token",
        entity_type="HUGGINGFACE_TOKEN",
        severity=RiskLevel.CRITICAL,
        pattern=re.compile(r"(?<![A-Za-z0-9_])hf_[A-Za-z0-9]{20,100}(?![A-Za-z0-9_])"),
        confidence=0.99,
        require_any=("hf_",),
    ),
    _PatternRule(
        rule_id="sec.npm_token",
        entity_type="NPM_TOKEN",
        severity=RiskLevel.CRITICAL,
        pattern=re.compile(r"(?<![A-Za-z0-9_])npm_[A-Za-z0-9]{20,100}(?![A-Za-z0-9_])"),
        confidence=0.99,
        require_any=("npm_",),
    ),
    _PatternRule(
        rule_id="sec.pypi_token",
        entity_type="PYPI_TOKEN",
        severity=RiskLevel.CRITICAL,
        pattern=re.compile(r"(?<![A-Za-z0-9_-])pypi-[A-Za-z0-9_-]{20,255}(?![A-Za-z0-9_-])"),
        confidence=0.99,
        require_any=("pypi-",),
    ),
    _PatternRule(
        rule_id="sec.twilio_api_key",
        entity_type="TWILIO_KEY",
        severity=RiskLevel.CRITICAL,
        pattern=re.compile(r"(?<![A-Za-z0-9])SK[0-9a-fA-F]{32}(?![A-Za-z0-9])"),
        confidence=0.97,
        require_any=("SK",),
    ),
    _PatternRule(
        rule_id="sec.mailgun_api_key",
        entity_type="MAILGUN_KEY",
        severity=RiskLevel.CRITICAL,
        pattern=re.compile(r"(?<![A-Za-z0-9_-])key-[0-9a-fA-F]{32}(?![A-Za-z0-9_-])"),
        confidence=0.97,
        require_any=("key-",),
    ),
    _PatternRule(
        rule_id="sec.azure_storage_key",
        entity_type="AZURE_STORAGE_KEY",
        severity=RiskLevel.CRITICAL,
        pattern=re.compile(r"(?i)\bAccountKey=(?P<value>[A-Za-z0-9+/]{40,120}={0,2})"),
        group="value",
        confidence=0.99,
        require_any=("accountkey=",),
        case_insensitive_literals=True,
    ),
    _PatternRule(
        rule_id="sec.jwt_token",
        entity_type="JWT",
        severity=RiskLevel.HIGH,
        pattern=re.compile(
            r"(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{6,}\."
            r"[A-Za-z0-9_-]{8,}(?![A-Za-z0-9_-])"
        ),
        confidence=0.98,
        require_any=("eyJ",),
    ),
)

_DISCORD_BOT_TOKEN = re.compile(
    r"(?<![A-Za-z0-9_.-])[MN][A-Za-z0-9]{23,28}\.[A-Za-z0-9_-]{6}\."
    r"[A-Za-z0-9_-]{27,40}(?![A-Za-z0-9_.-])"
)
_DISCORD_MID_ANCHOR = re.compile(r"\.[A-Za-z0-9_-]{6}\.")

_AWS_SECRET_ASSIGNMENT = re.compile(
    r"(?i)(?<![A-Za-z0-9_])"
    r"(?P<key_quote>[\"'])?"
    r"aws[_\-\s]*secret(?:(?:[_\-\s]*access)?[_\-\s]*key)?"
    r"(?(key_quote)(?P=key_quote))"
    r"\s*[:=]\s*"
    r"(?:\"(?P<double>(?:\\.|[^\"\\\r\n])+)\"|"
    r"'(?P<single>(?:\\.|[^'\\\r\n])+)'|"
    r"(?P<bare>[A-Za-z0-9/+=_-]{12,100}))"
)

_BEARER_TOKEN = re.compile(r"(?i)\bbearer[ \t]+(?P<value>[A-Za-z0-9._~+/=-]{12,})")

# Database URLs ONLY when non-empty password credentials are present (`user:pass@` or `:pass@`).
_DATABASE_URL_WITH_CREDS = re.compile(
    r"(?i)\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|"
    r"amqp|amqps|mssql|sqlserver|clickhouse|oracle|cockroachdb)://"
    r"(?P<user>[^\s/@\"'<>:]*):(?P<password>[^\s/@\"'<>]+)@[^\s\"'<>]+"
)

# HTTP/HTTPS/FTP URLs with embedded basic-auth credentials (`scheme://user:pass@host`).
_URL_BASIC_AUTH = re.compile(
    r"(?i)\b(?:https?|ftps?)://"
    r"(?P<user>[A-Za-z0-9._%+-]+):(?P<password>[^\s/@\"'<>]{4,})@[A-Za-z0-9.-]+(?::\d+)?"
    r"(?:/[^\s\"'<>]*)?"
)

# JDBC URLs containing password= / pwd=
_JDBC_CONNECTION_STRING = re.compile(
    r"(?i)\bjdbc:[a-z0-9+._-]+:[^\s\"'<>]*?\b(?:password|pwd)\s*=\s*"
    r"(?P<password>[^\s;&\"'<>]+)[^\s\"'<>]*"
)

# ODBC / ADO.NET connection strings containing password= / pwd=
_ODBC_CONNECTION_STRING = re.compile(
    r"(?im)(?=[^\r\n]{0,2048}\b(?:password|pwd)\s*=\s*(?P<password>[^\s;\"'\r\n]+))"
    r"\b(?:driver|server|data\s+source|host)\s*=[^\r\n]{1,2048}"
)
_ODBC_PWD_LINE_HINT = re.compile(r"(?i)\b(?:password|pwd)\s*=")

_ASSIGNED_CREDENTIAL = re.compile(
    r"(?<![A-Za-z0-9_])"
    r"(?P<key_quote>[\"'])?"
    r"(?P<key>[A-Za-z][A-Za-z0-9_-]{1,95})"
    r"(?(key_quote)(?P=key_quote))"
    r"[ \t]*[:=][ \t]*"
    r"(?:\"(?P<double>(?:\\.|[^\"\\\r\n])+)\"|"
    r"'(?P<single>(?:\\.|[^'\\\r\n])+)'|"
    r"(?P<bare>[^\s#;,\[\]{}\"']+))"
)
_CRED_KEY_STEMS: tuple[str, ...] = (
    "password",
    "passwd",
    "pwd",
    "passphrase",
    "secret",
    "token",
    "key",
    "dsn",
)
_ASCII_KEY_CHARS = frozenset(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-"
)
_ASCII_ENTROPY_KEY_CHARS = frozenset(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_.-"
)
_ASCII_ALPHA_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz")
_BARE_CODE_CALL = re.compile(r"^[A-Za-z_][A-Za-z0-9_.]*\([^)\s]*\)?$")

_JSON_STRING_PART = r'(?:\\(?:["\\/bfnrt]|u[0-9A-Fa-f]{4})|[^"\\\r\n])'
_JSON_ASSIGNED_CREDENTIAL = re.compile(
    rf'"(?P<json_key>{_JSON_STRING_PART}*)"\s*:\s*'
    rf'(?:"(?P<json_value>{_JSON_STRING_PART}+)"|'
    r"(?P<json_bare>[A-Za-z0-9][A-Za-z0-9._~+/=-]*))"
)
_JSON_CRED_KEY_OR_ESC_RE = re.compile(
    r'(?i)(?:(?:password|passwd|pwd|passphrase|secret|token|key|dsn)[_.-]*|'
    r'\\u[0-9a-f]{4}[^"\r\n]*|[^\x00-\x7f][^"\r\n]*)"\s*:'
)
_LABELED_PREFIXES: tuple[str, ...] = (
    "SECRET_",
    "SECRET-",
    "PASSWORD_",
    "PASSWORD-",
    "TOKEN_",
    "TOKEN-",
)

_LABELED_SECRET_TOKEN = re.compile(
    r"(?<![A-Z0-9_-])"
    r"(?P<value>(?P<namespace>(?:[A-Z][A-Z0-9]*[_-])+?)"
    r"(?P<label>SECRET|PASSWORD|TOKEN)[_-]"
    r"(?P<suffix>(?=[A-Z0-9]{5,}(?![A-Z0-9_-]))"
    r"(?=[A-Z0-9]*\d[A-Z])[A-Z0-9]{5,}))"
    r"(?![A-Z0-9_-])"
)
_SYMBOLIC_STATUS_SUFFIX = re.compile(
    r"E?\d{3,5}(?:BADREQUEST|CONFLICT|DENIED|ERROR|FAILED|FORBIDDEN|GONE|"
    r"NOTFOUND|OK|RATELIMITED|TIMEOUT|UNAUTHORIZED|UNAVAILABLE)"
)

_CAMEL_BOUNDARY = re.compile(r"(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])")

_KEY_SENSITIVE_QUALIFIERS = frozenset(
    {
        "api",
        "access",
        "secret",
        "private",
        "signing",
        "encryption",
        "encrypt",
        "master",
        "auth",
        "authentication",
        "service",
        "openai",
        "anthropic",
        "claude",
        "gemini",
        "stripe",
        "aws",
        "aliyun",
        "alibaba",
        "tencent",
        "gcp",
        "google",
        "azure",
        "github",
        "gitlab",
        "slack",
        "discord",
        "sendgrid",
        "twilio",
        "mailgun",
        "huggingface",
        "hf",
        "deepseek",
        "cohere",
        "mistral",
        "groq",
        "bearer",
        "client",
        "app",
        "license",
        "webhook",
        "hmac",
        "jwt",
        "session",
        "kms",
        "ssh",
        "gpg",
        "pgp",
        "oauth",
        "refresh",
        "id",
        "npm",
        "pypi",
    }
)

_SAFE_REPLACEMENT = re.compile(r"\[[A-Z][A-Z0-9_]*(?:REDACTED|ISOLATED|\d{3})\]")
_ENV_TEMPLATE_VALUE = re.compile(
    r"^(?:\$\{[^}\r\n]+\}|\$[A-Z_][A-Z0-9_]*|\{\{[^{}\r\n]+\}\}|<[A-Za-z0-9_ .:-]{1,64}>)$"
)
_REPEATED_MASK_VALUE = re.compile(r"^[*xX._-]{3,}$")
_NON_CREDENTIAL_STATES = frozenset(
    {
        "~",
        "absent",
        "changeme",
        "change_me",
        "change-me",
        "disabled",
        "dummy",
        "empty",
        "enabled",
        "example",
        "false",
        "masked",
        "missing",
        "na",
        "n/a",
        "nil",
        "none",
        "not configured",
        "not set",
        "not-configured",
        "not-set",
        "not_configured",
        "not_set",
        "notconfigured",
        "notset",
        "null",
        "off",
        "on",
        "placeholder",
        "redacted",
        "removed",
        "replace_me",
        "replace-me",
        "sample",
        "todo",
        "true",
        "unconfigured",
        "undefined",
        "unset",
        "unknown",
        "your_api_key",
        "your-api-key",
        "your_api_key_here",
        "your-api-key-here",
        "your_secret",
        "your-secret",
        "your_token",
        "your-token",
    }
)

# ---------------------------------------------------------------------------
# Shannon entropy helpers & false-positive filters
# ---------------------------------------------------------------------------

_UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
_PURE_HEX_RE = re.compile(r"^[0-9a-fA-F]+$")
_URL_SCHEME_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*://")
_URL_WITH_PASSWORD_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*://[^\s/@:]*:[^\s/@]+@")
_BASE64_MEDIA_PREFIXES = (
    "data:image/",
    "data:audio/",
    "data:video/",
    "data:font/",
    "iVBORw0KGgo",  # PNG
    "/9j/",  # JPEG
    "R0lGOD",  # GIF
    "UklGR",  # WEBP
    "PHN2Zy",  # SVG
    "JVBERi0",  # PDF
)
_FILE_PATH_EXT_RE = re.compile(
    r"\.(?:py|pyi|ts|tsx|js|jsx|mjs|cjs|json|ya?ml|toml|ini|cfg|md|txt|log|csv|xml|"
    r"html?|css|scss|png|jpe?g|gif|webp|svg|ico|pdf|zip|tar|gz|whl|so|dll|exe|bin|lock)$",
    re.IGNORECASE,
)
_NON_SECRET_CONTEXT_KEYS = frozenset(
    {
        "accept",
        "avatar",
        "blob",
        "branch",
        "checksum",
        "class",
        "comment",
        "commit",
        "commit_sha",
        "content_type",
        "correlation_id",
        "description",
        "digest",
        "dir",
        "directory",
        "domain",
        "endpoint",
        "etag",
        "file",
        "filename",
        "filepath",
        "git_sha",
        "guid",
        "hash",
        "host",
        "hostname",
        "href",
        "icon",
        "id",
        "image",
        "integrity",
        "label",
        "md5",
        "message",
        "method",
        "module",
        "package",
        "parent",
        "path",
        "pattern",
        "query",
        "regex",
        "request_id",
        "rev",
        "revision",
        "sha",
        "sha1",
        "sha256",
        "sha512",
        "span_id",
        "sql",
        "src",
        "summary",
        "title",
        "trace_id",
        "tree",
        "uri",
        "url",
        "user_agent",
        "uuid",
        "version",
        "xpath",
    }
)
_SECRET_LIKE_ENTROPY_HINTS = frozenset(
    {
        "api",
        "apikey",
        "auth",
        "bearer",
        "cred",
        "credential",
        "credentials",
        "dsn",
        "encrypt",
        "encryption",
        "hmac",
        "jwt",
        "key",
        "oauth",
        "pass",
        "passwd",
        "password",
        "private",
        "pwd",
        "salt",
        "secret",
        "session",
        "sign",
        "signing",
        "token",
        "webhook",
    }
)


def shannon_entropy(value: str) -> float:
    """Compute Shannon entropy in bits per character."""

    if not value:
        return 0.0
    length = len(value)
    counts = Counter(value)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


_KEY_VALID_RE = re.compile(r"[A-Za-z][A-Za-z0-9_.-]{1,95}")
_KEY_SPLIT_RE = re.compile(r"[_.-]+")


@functools.lru_cache(maxsize=4096)
def _key_tokens(key: str) -> tuple[str, ...]:
    normalized = key if key.isascii() else unicodedata.normalize("NFKC", key)
    if not _KEY_VALID_RE.fullmatch(normalized):
        return ()
    pieces: list[str] = []
    for segment in _KEY_SPLIT_RE.split(normalized):
        pieces.extend(part.casefold() for part in _CAMEL_BOUNDARY.split(segment) if part)
    return tuple(pieces)


@functools.lru_cache(maxsize=4096)
def _credential_kind(key: str) -> str | None:
    tokens = _key_tokens(key)
    if not tokens:
        return None
    last = tokens[-1]
    if last in {"password", "passwd", "pwd", "passphrase"}:
        return "PASSWORD"
    if last == "secret":
        return "SECRET"
    if last == "apikey":
        return "API_KEY"
    if last == "token":
        if len(tokens) >= 2 and tokens[-2] in {
            "max",
            "min",
            "prompt",
            "completion",
            "total",
            "input",
            "output",
            "budget",
            "round",
            "capsule",
        }:
            return None
        return "API_KEY"
    if last == "key" and len(tokens) >= 2 and tokens[-2] in _KEY_SENSITIVE_QUALIFIERS:
        return "API_KEY"
    if last == "dsn":
        return "DATABASE_URL"
    return None


def _decode_json_string(value: str) -> str | None:
    if "\\" not in value and value.isprintable():
        return value
    try:
        decoded = json.loads(f'"{value}"')
    except (json.JSONDecodeError, RecursionError, UnicodeError):
        return None
    return decoded if isinstance(decoded, str) else None


def _is_placeholder_or_non_secret(value: str) -> bool:
    stripped = value.strip()
    if not stripped:
        return True
    if _SAFE_REPLACEMENT.fullmatch(stripped):
        return True
    if _ENV_TEMPLATE_VALUE.fullmatch(stripped):
        return True
    if _REPEATED_MASK_VALUE.fullmatch(stripped):
        return True
    if stripped.casefold() in _NON_CREDENTIAL_STATES:
        return True
    if len(stripped) >= 2 and stripped[0] == "<" and stripped[-1] == ">":
        inner = stripped[1:-1].strip().casefold()
        if inner in _NON_CREDENTIAL_STATES or "placeholder" in inner or "your" in inner:
            return True
    return False


def _is_supported_assigned_value(
    entity_type: str, value: str, *, json_string: bool = False
) -> bool:
    decoded = _decode_json_string(value) if json_string else value
    if decoded is None or _is_placeholder_or_non_secret(decoded):
        return False
    if entity_type == "DATABASE_URL":
        # DSN values that are URLs must contain credentials (`@` or `password=`).
        if _URL_SCHEME_RE.match(decoded):
            return "@" in decoded or "password=" in decoded.casefold()
        return len(decoded) >= 12
    if entity_type == "PASSWORD":
        return bool(decoded.strip())
    return len(decoded) >= 8


def _is_supported_labeled_marker(match: re.Match[str]) -> bool:
    suffix = match.group("suffix")
    if _SYMBOLIC_STATUS_SUFFIX.fullmatch(suffix):
        return False
    transitions = sum(
        left.isdigit() != right.isdigit() for left, right in zip(suffix, suffix[1:], strict=False)
    )
    minimum = 3 if match.group("label") == "TOKEN" else 2
    return transitions >= minimum


def _group_span(match: re.Match[str], *names: str) -> tuple[int, int]:
    for name in names:
        if match.groupdict().get(name) is not None:
            return match.span(name)
    return match.span()


def _looks_like_file_path(value: str) -> bool:
    if value.startswith(("/", "./", "../", "~/", "\\\\")):
        return True
    if len(value) >= 3 and value[1] == ":" and value[2] in ("/", "\\"):
        return True
    if ("/" in value or "\\" in value) and _FILE_PATH_EXT_RE.search(value):
        return True
    return value.count("/") >= 3 and "://" not in value


@functools.lru_cache(maxsize=4096)
def _entropy_key_classification(key: str) -> tuple[bool, bool]:
    """Return ``(is_eligible, key_is_secret_like)`` for Shannon entropy scanning."""

    key_lower = key.casefold().replace("-", "_")
    if key_lower in _NON_SECRET_CONTEXT_KEYS:
        return False, False
    tokens = _key_tokens(key)
    key_is_secret_like = any(tok in _SECRET_LIKE_ENTROPY_HINTS for tok in tokens)
    is_custom_header = bool(tokens) and tokens[0] == "x" and len(tokens) >= 2
    if not key_is_secret_like and not is_custom_header and not key.isupper():
        return False, False
    return True, key_is_secret_like


def _has_two_char_classes(value: str) -> bool:
    has_lower = False
    has_upper = False
    has_digit = False
    has_sym = False
    classes = 0
    for ch in value:
        if ch.islower():
            if not has_lower:
                has_lower = True
                classes += 1
        elif ch.isupper():
            if not has_upper:
                has_upper = True
                classes += 1
        elif ch.isdigit():
            if not has_digit:
                has_digit = True
                classes += 1
        else:
            if not has_sym:
                has_sym = True
                classes += 1
        if classes >= 2:
            return True
    return False


def _looks_like_entropy_fp(key: str, value: str) -> bool:
    eligible, key_is_secret_like = _entropy_key_classification(key)
    if not eligible:
        return True
    if _is_placeholder_or_non_secret(value):
        return True
    if _UUID_RE.fullmatch(value):
        return True
    if value.startswith(_BASE64_MEDIA_PREFIXES):
        return True
    if _looks_like_file_path(value):
        return True
    if "://" in value and _URL_SCHEME_RE.match(value) and not _URL_WITH_PASSWORD_RE.match(value):
        return True
    if not key_is_secret_like and _PURE_HEX_RE.fullmatch(value):
        # Pure hex blobs (e.g. 40-char git commit SHAs or 64-char SHA-256 digests)
        # without an explicitly secret-like key name are not secrets.
        return True
    if not _has_two_char_classes(value):
        return True
    return False


@functools.lru_cache(maxsize=8)
def _entropy_sep_value_regex(min_val_len: int) -> re.Pattern[str]:
    lo = max(12, min_val_len)
    return re.compile(
        rf"[:=][ \t]*(?:"
        rf'"(?P<double>[^"\\\r\n]{{{lo},512}})"|'
        rf"'(?P<single>[^'\\\r\n]{{{lo},512}})'|"
        rf"(?P<bare>[^\s#;,\[\]{{}}\"']{{{lo},512}}))"
    )


def _extract_entropy_key(text: str, sep_pos: int) -> str | None:
    """Extract the key immediately preceding a ``[:=]`` separator."""

    i = sep_pos
    while i > 0 and text[i - 1] in " \t":
        i -= 1
    if i == 0:
        return None
    quote: str | None = None
    if text[i - 1] in "\"'":
        quote = text[i - 1]
        i -= 1
    end = i
    while i > 0 and text[i - 1] in _ASCII_ENTROPY_KEY_CHARS:
        i -= 1
    if quote is not None:
        if i == 0 or text[i - 1] != quote:
            return None
        key = text[i:end]
        if len(key) < 2 or len(key) > 64 or key[0] not in _ASCII_ALPHA_CHARS:
            return None
        return key
    key = text[i:end]
    if len(key) > 64:
        key = key[-64:]
    start_idx = 0
    klen = len(key)
    while start_idx < klen and key[start_idx] not in _ASCII_ALPHA_CHARS:
        start_idx += 1
    if start_idx:
        key = key[start_idx:]
    if len(key) < 2:
        return None
    return key


def _iter_entropy_candidates(
    text: str,
    *,
    min_entropy: float,
    min_length: int,
) -> Iterator[_SecretCandidate]:
    sep_val_re = _entropy_sep_value_regex(min_length)
    consumed_end = 0
    for match in sep_val_re.finditer(text):
        sep_pos = match.start()
        if sep_pos < consumed_end:
            continue
        key = _extract_entropy_key(text, sep_pos)
        if key is None:
            continue
        consumed_end = match.end()
        eligible, key_is_secret_like = _entropy_key_classification(key)
        if not eligible:
            continue
        start, end = _group_span(match, "double", "single", "bare")
        value = text[start:end]
        if len(value) < min_length or len(value) > 512:
            continue
        if (
            _is_placeholder_or_non_secret(value)
            or _UUID_RE.fullmatch(value)
            or value.startswith(_BASE64_MEDIA_PREFIXES)
            or _looks_like_file_path(value)
            or (
                "://" in value
                and _URL_SCHEME_RE.match(value)
                and not _URL_WITH_PASSWORD_RE.match(value)
            )
            or (not key_is_secret_like and _PURE_HEX_RE.fullmatch(value))
            or not _has_two_char_classes(value)
        ):
            continue
        entropy = shannon_entropy(value)
        if entropy < min_entropy:
            continue
        yield _SecretCandidate(
            rule_id="sec.high_entropy_secret",
            entity_type="HIGH_ENTROPY_SECRET",
            severity=RiskLevel.HIGH,
            start=start,
            end=end,
            detector="entropy",
            confidence=min(0.95, round(0.70 + (entropy - min_entropy) * 0.25, 4)),
            signals=(f"shannon_entropy:{entropy:.2f}",),
        )


def _iter_secret_candidates(text: str, policy: PolicyConfig | None) -> Iterator[_SecretCandidate]:
    text_lower = text.lower()
    has_eq = "=" in text
    has_colon = ":" in text
    has_assign = has_eq or has_colon

    # 1. Fixed vendor/format rules (fast literal-prefix prefilter + anchored str.find)
    for rule in _VENDOR_RULES:
        haystack = text_lower if rule.case_insensitive_literals else text
        if rule.require_all and not all(lit in haystack for lit in rule.require_all):
            continue
        if rule.require_any:
            present = [lit for lit in rule.require_any if lit in haystack]
            if not present:
                continue
            if not rule.case_insensitive_literals and len(present) == 1 and rule.group is None:
                lit = present[0]
                lit_len = len(lit)
                pos = text.find(lit)
                while pos != -1:
                    match = rule.pattern.match(text, pos)
                    if match is not None:
                        start, end = match.span()
                        if start < end:
                            yield _SecretCandidate(
                                rule_id=rule.rule_id,
                                entity_type=rule.entity_type,
                                severity=rule.severity,
                                start=start,
                                end=end,
                                confidence=rule.confidence,
                            )
                        pos = text.find(lit, end)
                    else:
                        pos = text.find(lit, pos + lit_len)
                continue
        for match in rule.pattern.finditer(text):
            start, end = match.span(rule.group) if rule.group else match.span()
            if start < end:
                yield _SecretCandidate(
                    rule_id=rule.rule_id,
                    entity_type=rule.entity_type,
                    severity=rule.severity,
                    start=start,
                    end=end,
                    confidence=rule.confidence,
                )

    # 1b. Discord bot tokens (anchored on mandatory `.XXXXXX.` middle segment)
    if "." in text and ("M" in text or "N" in text):
        seen_discord: set[tuple[int, int]] = set()
        text_len = len(text)
        for mid in _DISCORD_MID_ANCHOR.finditer(text):
            win_start = max(0, mid.start() - 32)
            win_end = min(text_len, mid.end() + 45)
            for match in _DISCORD_BOT_TOKEN.finditer(text, win_start, win_end):
                span = match.span()
                if span not in seen_discord:
                    seen_discord.add(span)
                    yield _SecretCandidate(
                        rule_id="sec.discord_bot_token",
                        entity_type="DISCORD_TOKEN",
                        severity=RiskLevel.CRITICAL,
                        start=span[0],
                        end=span[1],
                        confidence=0.97,
                    )

    # 2. AWS secret access key assignments
    if has_assign and "aws" in text_lower and "secret" in text_lower:
        for match in _AWS_SECRET_ASSIGNMENT.finditer(text):
            start, end = _group_span(match, "double", "single", "bare")
            candidate = text[start:end]
            if match.group("double") is not None:
                candidate = _decode_json_string(candidate) or candidate
            if not _is_placeholder_or_non_secret(candidate) and len(candidate) >= 12:
                yield _SecretCandidate(
                    rule_id="sec.aws_secret_access_key",
                    entity_type="AWS_SECRET_KEY",
                    severity=RiskLevel.CRITICAL,
                    start=start,
                    end=end,
                    confidence=0.98,
                )

    # 3. Bearer tokens
    if "bearer" in text_lower:
        for match in _BEARER_TOKEN.finditer(text):
            start, end = match.span("value")
            val = text[start:end]
            if not _is_placeholder_or_non_secret(val):
                yield _SecretCandidate(
                    rule_id="sec.bearer_token",
                    entity_type="BEARER_TOKEN",
                    severity=RiskLevel.HIGH,
                    start=start,
                    end=end,
                    confidence=0.97,
                )

    # 4 & 5. Credentialed database URLs and HTTP/FTP basic-auth URLs (jump on `://`)
    if "://" in text and "@" in text:
        text_len = len(text)
        seen_url_spans: set[tuple[str, int, int]] = set()
        sep_pos = text.find("://")
        while sep_pos != -1:
            line_start = text.rfind("\n", 0, sep_pos) + 1
            nl = text.find("\n", sep_pos + 3)
            line_end = text_len if nl == -1 else nl
            # Only run URL regexes on lines that actually have `@` after `://`!
            if text.find("@", sep_pos + 3, line_end) != -1:
                win_start = max(line_start, sep_pos - 20)
                for match in _DATABASE_URL_WITH_CREDS.finditer(text, win_start, line_end):
                    password = match.group("password")
                    if _is_placeholder_or_non_secret(password):
                        continue
                    start, end = match.span()
                    while end > start and text[end - 1] in ".,;)]}":
                        end -= 1
                    key_id = ("db", start, end)
                    if end > start and key_id not in seen_url_spans:
                        seen_url_spans.add(key_id)
                        yield _SecretCandidate(
                            rule_id="sec.database_url_credentials",
                            entity_type="DATABASE_URL",
                            severity=RiskLevel.CRITICAL,
                            start=start,
                            end=end,
                            confidence=0.99,
                        )
                for match in _URL_BASIC_AUTH.finditer(text, win_start, line_end):
                    password = match.group("password")
                    if _is_placeholder_or_non_secret(password):
                        continue
                    start, end = match.span()
                    while end > start and text[end - 1] in ".,;)]}":
                        end -= 1
                    key_id = ("http", start, end)
                    if end > start and key_id not in seen_url_spans:
                        seen_url_spans.add(key_id)
                        yield _SecretCandidate(
                            rule_id="sec.url_basic_auth",
                            entity_type="URL_CREDENTIALS",
                            severity=RiskLevel.HIGH,
                            start=start,
                            end=end,
                            confidence=0.96,
                        )
            sep_pos = text.find("://", sep_pos + 3)

    # 6. JDBC and ODBC/ADO.NET connection strings containing password=/pwd=
    has_pwd_hint = has_eq and ("password" in text_lower or "pwd" in text_lower)
    if has_pwd_hint and "jdbc:" in text_lower:
        for match in _JDBC_CONNECTION_STRING.finditer(text):
            password = match.group("password")
            if _is_placeholder_or_non_secret(password):
                continue
            start, end = match.span()
            while end > start and text[end - 1] in ".,;)]}":
                end -= 1
            if end > start:
                yield _SecretCandidate(
                    rule_id="sec.jdbc_connection_string",
                    entity_type="CONNECTION_STRING",
                    severity=RiskLevel.CRITICAL,
                    start=start,
                    end=end,
                    confidence=0.98,
                )

    if has_pwd_hint and any(kw in text_lower for kw in ("driver", "server", "data", "host")):
        seen_odbc_lines: set[int] = set()
        text_len = len(text)
        for hint in _ODBC_PWD_LINE_HINT.finditer(text):
            line_start = text.rfind("\n", 0, hint.start()) + 1
            if line_start in seen_odbc_lines:
                continue
            seen_odbc_lines.add(line_start)
            nl = text.find("\n", hint.end())
            line_end = text_len if nl == -1 else nl
            for match in _ODBC_CONNECTION_STRING.finditer(text, line_start, line_end):
                password = match.group("password")
                if _is_placeholder_or_non_secret(password):
                    continue
                yield _SecretCandidate(
                    rule_id="sec.odbc_connection_string",
                    entity_type="CONNECTION_STRING",
                    severity=RiskLevel.CRITICAL,
                    start=match.start(),
                    end=match.end(),
                    confidence=0.97,
                )

    present_cred_stems = (
        tuple(stem for stem in _CRED_KEY_STEMS if stem in text_lower) if has_assign else ()
    )

    # 7. Generic key=value / YAML key: value credential assignments
    #    Jump via C fastsearch on ONLY the stems present in text_lower!
    if present_cred_stems:
        seen_assigned: set[tuple[int, int]] = set()
        text_len = len(text)
        for stem in present_cred_stems:
            stem_len = len(stem)
            pos = text_lower.find(stem)
            while pos != -1:
                after = pos + stem_len
                # Skip trailing `_`/`-`, optional closing quote, optional spaces/tabs, then `:` or `=`
                j = after
                while j < text_len and text[j] in "_-":
                    j += 1
                if j < text_len and text[j] in "\"'":
                    j += 1
                while j < text_len and text[j] in " \t":
                    j += 1
                if j < text_len and text[j] in ":=":
                    k = pos
                    while k > 0 and text[k - 1] in _ASCII_KEY_CHARS:
                        k -= 1
                    match: re.Match[str] | None = None
                    if k > 0 and text[k - 1] in "\"'":
                        match = _ASSIGNED_CREDENTIAL.match(text, k - 1)
                    if match is None:
                        match = _ASSIGNED_CREDENTIAL.match(text, k)
                    if match is None and pos - k > 96:
                        nl = text.find("\n", j + 1)
                        line_end = text_len if nl == -1 else nl
                        match = _ASSIGNED_CREDENTIAL.search(text, max(k, pos - 97), line_end)
                    if match is not None:
                        mspan = match.span()
                        if mspan not in seen_assigned:
                            seen_assigned.add(mspan)
                            entity_type = _credential_kind(match.group("key"))
                            if entity_type is not None:
                                start, end = _group_span(match, "double", "single", "bare")
                                candidate = text[start:end]
                                if not (
                                    match.group("bare") is not None
                                    and _BARE_CODE_CALL.fullmatch(candidate)
                                ):
                                    if match.group("double") is not None:
                                        candidate = _decode_json_string(candidate) or candidate
                                    if _is_supported_assigned_value(entity_type, candidate):
                                        yield _SecretCandidate(
                                            rule_id="sec.assigned_credential",
                                            entity_type=entity_type,
                                            severity=RiskLevel.HIGH,
                                            start=start,
                                            end=end,
                                            confidence=0.92,
                                        )
                pos = text_lower.find(stem, after)

    # 8. JSON "key": "value" credential assignments (handles JSON escape sequences)
    if has_colon and '"' in text:
        needs_esc_scan = ("\\u" in text) or (not text.isascii())
        if needs_esc_scan or present_cred_stems:
            seen_json_pos: set[int] = set()
            text_len = len(text)
            candidate_json_starts: list[int] = []
            if not needs_esc_scan:
                for stem in present_cred_stems:
                    stem_len = len(stem)
                    pos = text_lower.find(stem)
                    while pos != -1:
                        after = pos + stem_len
                        j = after
                        while j < text_len and text[j] in "_.-":
                            j += 1
                        if j < text_len and text[j] == '"':
                            j += 1
                            while j < text_len and text[j] in " \t\r\n":
                                j += 1
                            if j < text_len and text[j] == ":":
                                candidate_json_starts.append(pos)
                        pos = text_lower.find(stem, after)
            else:
                for hit in _JSON_CRED_KEY_OR_ESC_RE.finditer(text):
                    candidate_json_starts.append(hit.start())
            for hit_pos in candidate_json_starts:
                line_start = text.rfind("\n", 0, hit_pos) + 1
                open_q = text.rfind('"', line_start, hit_pos)
                if open_q == -1 or open_q in seen_json_pos:
                    continue
                seen_json_pos.add(open_q)
                match = _JSON_ASSIGNED_CREDENTIAL.match(text, open_q)
                if match is None:
                    continue
                decoded_key = _decode_json_string(match.group("json_key"))
                entity_type = _credential_kind(decoded_key) if decoded_key is not None else None
                if entity_type is None:
                    continue
                start, end = _group_span(match, "json_value", "json_bare")
                if _is_supported_assigned_value(
                    entity_type,
                    text[start:end],
                    json_string=match.group("json_value") is not None,
                ):
                    yield _SecretCandidate(
                        rule_id="sec.json_assigned_credential",
                        entity_type=entity_type,
                        severity=RiskLevel.HIGH,
                        start=start,
                        end=end,
                        confidence=0.93,
                    )

    # 9. Labeled synthetic/generated secret markers in prose
    if any(prefix in text for prefix in _LABELED_PREFIXES):
        for match in _LABELED_SECRET_TOKEN.finditer(text):
            if not _is_supported_labeled_marker(match):
                continue
            entity_type = "PASSWORD" if match.group("label") == "PASSWORD" else "API_KEY"
            start, end = match.span("value")
            yield _SecretCandidate(
                rule_id="sec.labeled_secret_marker",
                entity_type=entity_type,
                severity=RiskLevel.HIGH,
                start=start,
                end=end,
                confidence=0.90,
            )

    # 10. Context-aware Shannon entropy detection
    enable_entropy = True if policy is None else policy.enable_entropy_detection
    if enable_entropy and has_assign:
        min_entropy = 4.2 if policy is None else policy.min_entropy_threshold
        min_length = 20 if policy is None else policy.min_entropy_length
        yield from _iter_entropy_candidates(
            text,
            min_entropy=min_entropy,
            min_length=min_length,
        )


def detect_secrets(
    text: str,
    source: str = "<input>",
    *,
    policy: PolicyConfig | None = None,
) -> list[Finding]:
    """Detect and deterministically deduplicate secrets (value-free Findings)."""

    if not text:
        return []
    line_index: LineIndex | None = None
    allowlisted = frozenset(policy.allowlisted_values) if policy else frozenset()
    findings: list[Finding] = []
    for candidate in _iter_secret_candidates(text, policy):
        if allowlisted and text[candidate.start : candidate.end] in allowlisted:
            continue
        if line_index is None:
            line_index = LineIndex(text)
        findings.append(
            Finding(
                entity_type=candidate.entity_type,
                category=EntityCategory.SECRET,
                severity=candidate.severity,
                source=source,
                line=line_index.line_of(candidate.start),
                span=Span(candidate.start, candidate.end),
                detector=candidate.detector,
                confidence=candidate.confidence,
                rule_id=candidate.rule_id,
                signals=candidate.signals,
            )
        )
    return resolve_sensitive_overlaps(findings) if findings else []


__all__ = ["detect_secrets", "shannon_entropy"]
