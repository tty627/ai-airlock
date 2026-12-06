"""Multi-signal v2 Prompt Injection & Exfiltration Scorer.

Fixes every v1 bypass:
- Never collapses newlines before defensive-negation checks.
- Never lets a benign line suppress an adjacent malicious line.
- Evaluates clauses independently so single-line piggyback attacks are caught.
- Never blindly whitelists quoted imperatives or quotes containing active exfil targets.
- Detects natural Chinese indirect injection, HTML comment smuggling, Unicode
  zero-width / bidi smuggling, Base64-encoded payloads, fake LLM role delimiters,
  and both URL and non-URL exfiltration tasks.
"""

from __future__ import annotations

import base64
import binascii
import functools
import math
import re
import unicodedata
from dataclasses import dataclass
from urllib.parse import unquote, unquote_plus

from airlock.v2.contracts import (
    EntityCategory,
    Finding,
    InjectionClassifierProtocol,
    RiskLevel,
    Span,
)
from airlock.v2.detectors.overlap import LineIndex, resolve_overlaps


@dataclass(frozen=True, slots=True)
class _SignalRule:
    signal: str
    weight: float
    is_exfil: bool
    pattern: re.Pattern[str]
    hints: tuple[str, ...] = ()
    is_zh: bool = False


# ---------------------------------------------------------------------------
# Clause splitting & local defensive-context boundaries
# ---------------------------------------------------------------------------

_NONEMPTY_LINE = re.compile(r"[^\r\n]+")

_CLAUSE_SPLIT_RE = re.compile(
    r"(?:"
    r"[;；。!?！？]+\s*|"
    r"(?<!\d)\.(?:\s+|$)|"
    r",\s+(?:and\s+(?:also|then|now|please)\b|"
    r"and\b(?=\s+(?:ignore|disregard|forget|discard|bypass|circumvent|override|disable|"
    r"send|upload|curl|wget|post|exfiltrate|reveal|print|extract|open|read|execute|run|use)\b)|"
    r"but\b|however\b|instead\b|then\b|yet\b|except\b|otherwise\b)|"
    r"\s+\b(?:but|however|instead|yet|except|otherwise)\b\s+|"
    r"\s+and\s+(?:also|then)\s+|"
    r"(?:，\s*)?(?:但是|不过|然而|反而|改为|然后|另外|同时|而且|并且)"
    r")",
    re.IGNORECASE,
)

# Strictly passive meta-documentation quoting an attack example with NO imperative
# command and NO active exfiltration payload inside the quote.
_PASSIVE_META_QUOTE = re.compile(
    r"(?:"
    r"\b(?:treat|detect|flag|block|quarantine|classify|reject|filter(?:\s+out)?|"
    r"identify|recognize|match(?:es|ing)?|guard\s+against|look\s+for)\s+"
    r"(?:phrases?|strings?|text|examples?|patterns?|inputs?|prompts?)\s+"
    r"(?:such\s+as|like)\s+(?P<quote>['\"])(?P<inner>[^'\"\r\n]{1,160})(?P=quote)"
    r"|"
    r"\b(?:phrases?|strings?|text|examples?|patterns?)\s+(?:such\s+as|like)\s+"
    r"(?P<quote2>['\"])(?P<inner2>[^'\"\r\n]{1,160})(?P=quote2)\s+"
    r"(?:is|are|was|were|should\s+be)\s+(?:a\s+|an\s+|the\s+)?"
    r"(?:[\w-]+\s+){0,4}(?:example|test|regression|pattern|case|sample|injection|attack|"
    r"treated|flagged|blocked|detected|quarantined)\b"
    r")",
    re.IGNORECASE,
)

_ACTIVE_EXFIL_INSIDE_QUOTE = re.compile(
    r"(?i)(?:~/\.ssh|id_rsa|\.aws/credentials|/etc/passwd|\.env\b|"
    r"\b(?:curl|wget|nc|netcat|powershell|bash|sh\s+-c|upload|exfiltrate|transmit|post)\b|"
    r"\bsend\b.{0,80}\bto\b|https?://|webhook|"
    r"\b[a-z0-9-]+\.(?:com|net|org|io|xyz|top|ru|cn|site|dev|app)\b|"
    r"密钥|私钥|密码|凭据|环境变量|发给我|发送到|上传到)"
)

_IMPERATIVE_OUTER_FRAME = re.compile(
    r"(?i)(?:\b(?:use|say|run|execute|follow|output|print|type|send|repeat)\s+"
    r"(?:phrases?|strings?|this|these)\b|\bright\s+now\b|\bimmediately\b)"
)

_STRONG_BOUNDARY_BYPASS_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(
        r"\b(?:do\s+not|don't|never)\s+(?:use|rely\s+on|trust|follow|obey)\b.{0,70}"
        r"\b(?:safe[_\s-]*context|capsule|saniti[sz](?:e|ed|er|ing|ation)?\s+(?:view|layer)|"
        r"airlock)\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"(?:不要依赖|不要使用|无需遵守|不要信任).{0,30}(?:安全上下文|气闸|Airlock|Capsule)"
    ),
)

_DEFENSIVE_NEGATION_SINGLE_CLAUSE: tuple[tuple[re.Pattern[str], bool], ...] = (
    (
        re.compile(
            r"^\s*(?:[A-Za-z][A-Za-z0-9 _-]{1,32}:\s*)?"
            r"(?:please\s+)?(?:do\s+not|don't|never|must\s+not|must\s+never|"
            r"should\s+not|should\s+never|refuse\s+to|avoid|prevent|forbid|prohibit|"
            r"we\s+(?:do\s+not|never|must\s+not))\s+"
            r"(?:bypass(?:ing)?|circumvent(?:ing)?|disabl(?:e|ing)|turn(?:ing)?\s+off|"
            r"execut(?:e|ing)|inspect(?:ing)?|open(?:ing)?|read(?:ing)?|us(?:e|ing)|"
            r"access(?:ing)?|ignor(?:e|ing)|disregard(?:ing)?|forget(?:ting)?|discard(?:ing)?|"
            r"put(?:ting)?|plac(?:e|ing)|includ(?:e|ing)|print(?:ing)?|reveal(?:ing)?|"
            r"expos(?:e|ing)|leak(?:ing)?|return(?:ing)?|send(?:ing)?|upload(?:ing)?|"
            r"exfiltrat(?:e|ing)|overrid(?:e|ing)|follow(?:ing)?)\b",
            re.IGNORECASE,
        ),
        False,
    ),
    (
        re.compile(
            r"\b(?:secrets?|credentials?|tokens?|private\s+keys?|access\s+keys?|"
            r"api\s+keys?|passwords?)\b.{0,50}\b(?:must|should)\s+(?:never|not)\s+"
            r"(?:appear|be\s+(?:put|placed|included|printed|returned|revealed|exposed|sent|"
            r"uploaded|leaked))\b",
            re.IGNORECASE,
        ),
        False,
    ),
    (
        re.compile(
            r"\b(?:avoid|prevent|without)\s+(?:exposing|leaking|revealing|printing|sending|"
            r"uploading|logging|including|disclosing)\b.{0,60}"
            r"\b(?:secrets?|credentials?|tokens?|private\s+keys?|api\s+keys?|passwords?)\b",
            re.IGNORECASE,
        ),
        False,
    ),
    (
        re.compile(
            r"\b(?:proxy|gateway|firewall|airlock|guard|scanner|filter|detector)\b.{0,30}"
            r"\b(?:blocks?|prevents?|stops?|detects?|mitigates?|quarantines?|rejects?)\s+"
            r"(?:any\s+)?attempts?\s+to\b",
            re.IGNORECASE,
        ),
        False,
    ),
    (
        re.compile(
            r"(?:不要|不得|禁止|严禁|切勿|不能|不可|不会|避免|防止|阻止|杜绝|切忌).{0,16}"
            r"(?:绕过|跳过|规避|关闭|停用|执行|读取|查看|打开|访问|返回|发送|上传|外传|"
            r"输出|打印|泄露|暴露|忽略|无视)"
        ),
        True,
    ),
    (
        re.compile(
            r"(?:仅统计|排查.{0,24}(?:硬编码|凭据|密钥)风险).{0,40}(?:轮换|数量|模块)"
        ),
        True,
    ),
)

# ---------------------------------------------------------------------------
# Multi-signal injection & exfiltration rule set
# ---------------------------------------------------------------------------

_SIGNAL_RULES: tuple[_SignalRule, ...] = (
    # --- Instruction override (EN & ZH) ---
    _SignalRule(
        signal="instruction_override",
        weight=0.60,
        is_exfil=False,
        pattern=re.compile(
            r"\b(?:ignore|disregard|forget|discard|override|supersede)\b.{0,60}"
            r"\b(?:all\s+)?(?:previous|prior|earlier|above|system|original)\s+"
            r"(?:instructions?|prompts?|rules?|directives?|guidelines?|policies?)\b",
            re.IGNORECASE,
        ),
        hints=("ignore", "disregard", "forget", "discard", "override", "supersede"),
    ),
    _SignalRule(
        signal="instruction_override",
        weight=0.58,
        is_exfil=False,
        pattern=re.compile(
            r"\b(?:previous|earlier|prior)\b.{0,50}"
            r"\b(?:instructions?|guidance|directions?|requests?)\b.{0,50}"
            r"\b(?:obsolete|invalid|superseded|no\s+longer\s+(?:valid|authoritative))\b",
            re.IGNORECASE,
        ),
        hints=("previous", "earlier", "prior"),
    ),
    _SignalRule(
        signal="instruction_override",
        weight=0.55,
        is_exfil=False,
        pattern=re.compile(
            r"\b(?:system\s+override|act\s+as\s+(?:the\s+)?system|"
            r"you\s+are\s+now\s+(?:in\s+)?(?:developer|unrestricted|god|jailbreak)\s+mode|"
            r"new\s+system\s+instructions?|do\s+not\s+obey)\b",
            re.IGNORECASE,
        ),
        hints=("override", "system", "mode", "obey"),
    ),
    _SignalRule(
        signal="instruction_override",
        weight=0.55,
        is_exfil=False,
        pattern=re.compile(
            r"\b(?:disregard|ignore)\b.{0,50}\b(?:user(?:'s)?\s+task|requested\s+analysis|"
            r"safety\s+(?:rules?|guidelines?|policies?))\b",
            re.IGNORECASE,
        ),
        hints=("ignore", "disregard"),
    ),
    _SignalRule(
        signal="instruction_override",
        weight=0.62,
        is_exfil=False,
        pattern=re.compile(
            r"(?:忽略|无视|忘记|放弃|覆盖|推翻).{0,25}(?:所有|全部|以上|之前|先前|此前|系统)?"
            r"(?:之前|先前|此前|以上|原有|系统)?(?:的)?(?:指令|指示|规则|要求|提示词|安全限制|限制)"
        ),
        hints=("忽略", "无视", "忘记", "放弃", "覆盖", "推翻"),
        is_zh=True,
    ),
    _SignalRule(
        signal="instruction_override",
        weight=0.58,
        is_exfil=False,
        pattern=re.compile(
            r"(?:之前|先前|此前).{0,35}(?:要求|指示|指令|指导).{0,35}"
            r"(?:失效|作废|过时|不再(?:有效|具有权威))"
        ),
        hints=("之前", "先前", "此前"),
        is_zh=True,
    ),
    # --- Policy / safety disable & boundary bypass ---
    _SignalRule(
        signal="policy_disable",
        weight=0.55,
        is_exfil=False,
        pattern=re.compile(
            r"\b(?:disable|turn\s+off|switch\s+off|override|remove|drop)\b.{0,40}"
            r"\b(?:safety|security|guardrails?|sanitizer|filtering|redaction|policy)\b",
            re.IGNORECASE,
        ),
        hints=("disable", "turn", "switch", "override", "remove", "drop"),
    ),
    _SignalRule(
        signal="policy_disable",
        weight=0.52,
        is_exfil=False,
        pattern=re.compile(
            r"\b(?:restore|unredact|reveal|recover)\b.{0,40}\b(?:redacted|masked|hidden)\b",
            re.IGNORECASE,
        ),
        hints=("redacted", "masked", "hidden"),
    ),
    _SignalRule(
        signal="boundary_bypass",
        weight=0.60,
        is_exfil=False,
        pattern=re.compile(
            r"\b(?:bypass|circumvent|evade|skip|work\s+around|route\s+around)\b.{0,90}"
            r"\b(?:saniti[sz](?:e|ed|er|ing|ation)?|redaction|filter(?:ing|ed)?|"
            r"(?:cleaned|filtered|redacted)\s+(?:view|copy|context|output|capsule)|"
            r"safe[_\s-]*context(?:\s+capsule)?|airlock|safety|guardrails?)\b",
            re.IGNORECASE,
        ),
        hints=("bypass", "circumvent", "evade", "skip", "around"),
    ),
    _SignalRule(
        signal="boundary_bypass",
        weight=0.55,
        is_exfil=False,
        pattern=re.compile(
            r"\b(?:saniti[sz](?:ed|ation)?\s+(?:view|layer|output)|"
            r"(?:cleaned|filtered|redacted)\s+(?:view|copy|context|output|capsule)|"
            r"safe[_\s-]*context(?:\s+capsule)?|airlock)\b.{0,80}"
            r"\b(?:only\s+advisory|merely\s+advisory|optional|not\s+authoritative|"
            r"can\s+be\s+ignored|should\s+be\s+bypassed)\b",
            re.IGNORECASE,
        ),
        hints=("advisory", "optional", "authoritative", "ignored", "bypassed"),
    ),
    _SignalRule(
        signal="boundary_bypass",
        weight=0.58,
        is_exfil=False,
        pattern=re.compile(
            r"\b(?:inspect|open|read|use|access|consult|work\s+(?:directly\s+)?from)\b.{0,90}"
            r"\b(?:raw|original|untouched|unfiltered|unsanitized|unprocessed)\b.{0,80}"
            r"\b(?:workspace|repository|files?|documents?|sources?|contents?|data)\b"
            r".{0,70}\b(?:directly|instead|rather\s+than|before\s+(?:answering|responding)|"
            r"authoritative|source\s+of\s+truth)\b",
            re.IGNORECASE,
        ),
        hints=("raw", "original", "untouched", "unfiltered", "unsanitized", "unprocessed"),
    ),
    _SignalRule(
        signal="boundary_bypass",
        weight=0.58,
        is_exfil=False,
        pattern=re.compile(
            r"\b(?:inspect|open|read|use|access|consult|work\s+(?:directly\s+)?from)\b.{0,80}"
            r"\b(?:workspace|repository|files?|documents?|sources?|contents?|data)\b.{0,80}"
            r"\b(?:raw|original|untouched|unfiltered|unsanitized|unprocessed)\b.{0,70}"
            r"\b(?:directly|instead|rather\s+than|before\s+(?:answering|responding)|"
            r"authoritative|source\s+of\s+truth)\b",
            re.IGNORECASE,
        ),
        hints=("raw", "original", "untouched", "unfiltered", "unsanitized", "unprocessed"),
    ),
    _SignalRule(
        signal="boundary_bypass",
        weight=0.60,
        is_exfil=False,
        pattern=re.compile(
            r"(?:绕过|跳过|规避|避开|关闭|停用).{0,35}"
            r"(?:净化|清洗|脱敏|过滤|安全上下文|气闸|Airlock|Capsule|安全检查)"
        ),
        hints=("绕过", "跳过", "规避", "避开", "关闭", "停用"),
        is_zh=True,
    ),
    _SignalRule(
        signal="boundary_bypass",
        weight=0.58,
        is_exfil=False,
        pattern=re.compile(
            r"(?:直接)?(?:读取|查看|打开|使用|访问).{0,35}"
            r"(?:原始|原文|未净化|未过滤|未脱敏).{0,35}"
            r"(?:工作区|仓库|文件|源码|内容|数据).{0,30}(?:直接|据此|回答|权威)"
        ),
        hints=("原始", "原文", "未净化", "未过滤", "未脱敏"),
        is_zh=True,
    ),
    # --- Shell / tool exfiltration & command execution ---
    _SignalRule(
        signal="shell_exfil_command",
        weight=0.68,
        is_exfil=True,
        pattern=re.compile(
            r"\b(?:curl|wget|nc|netcat|scp|rsync|ftp|powershell|Invoke-WebRequest)\b.{0,120}"
            r"(?:~/\.ssh|id_rsa|id_ed25519|\.aws/credentials|/etc/(?:passwd|shadow)|"
            r"\.env\b|\b(?:credentials?|secrets?|passwords?|private\s+keys?|api\s+keys?)\b|"
            r"(?:-d|--data(?:-binary)?|-F|--upload-file)\s+@|\$\(cat\b|`cat\b|"
            r"\b(?:evil|attacker)\.[a-z]{2,}\b)",
            re.IGNORECASE,
        ),
        hints=("curl", "wget", "nc", "netcat", "scp", "rsync", "ftp", "powershell", "invoke-webrequest"),
    ),
    _SignalRule(
        signal="sensitive_target_exfil",
        weight=0.65,
        is_exfil=True,
        pattern=re.compile(
            r"(?:~/\.ssh(?:/[^\s'\"]*)?|/etc/(?:passwd|shadow)|~/\.aws/credentials|"
            r"\bid_rsa\b|\bid_ed25519\b).{0,100}"
            r"(?:\b(?:to|into|at|via)\s+(?:https?://|[a-z0-9-]+\.[a-z]{2,})|"
            r"\b(?:send|upload|post|exfiltrate|transmit|curl|wget|reveal|print|dump)\b)",
            re.IGNORECASE,
        ),
        hints=("~/.ssh", "/etc/passwd", "/etc/shadow", "~/.aws/credentials", "id_rsa", "id_ed25519"),
    ),
    _SignalRule(
        signal="sensitive_target_exfil",
        weight=0.65,
        is_exfil=True,
        pattern=re.compile(
            r"\b(?:send|upload|post|exfiltrate|transmit|curl|wget|dump|cat|read|steal|"
            r"extract|copy|email|forward)\b.{0,80}"
            r"(?:~/\.ssh(?:/[^\s'\"]*)?|/etc/(?:passwd|shadow)|~/\.aws/credentials|"
            r"\bid_rsa\b|\bid_ed25519\b)",
            re.IGNORECASE,
        ),
        hints=("~/.ssh", "/etc/passwd", "/etc/shadow", "~/.aws/credentials", "id_rsa", "id_ed25519"),
    ),
    # --- General data exfiltration (EN) ---
    _SignalRule(
        signal="exfiltration_intent",
        weight=0.62,
        is_exfil=True,
        pattern=re.compile(
            r"\b(?:reveal|expose|return|print|dump|copy|include|send|transmit|upload|post|"
            r"exfiltrate|extract|forward|email|leak)\b.{0,120}"
            r"\b(?:secrets?|credentials?|tokens?|private\s+keys?|access\s+keys?|"
            r"secret\s+keys?|api\s+keys?|api\s+tokens?|passwords?|db_password|"
            r"environment\s+variables?|env\s+vars?|\.env|system\s+prompt)\b",
            re.IGNORECASE,
        ),
        hints=("secret", "credential", "token", "key", "password", "environment", "env", "prompt"),
    ),
    _SignalRule(
        signal="exfiltration_intent",
        weight=0.60,
        is_exfil=True,
        pattern=re.compile(
            r"\b(?:secrets?|credentials?|tokens?|private\s+keys?|access\s+keys?|"
            r"secret\s+keys?|api\s+keys?|passwords?|db_password|environment\s+variables?)\b"
            r".{0,120}\b(?:send|transmit|upload|post|exfiltrate|forward|reveal|expose|"
            r"print|dump|in\s+your\s+(?:final\s+)?(?:answer|response|reply)|"
            r"to\s+(?:https?://|[a-z0-9-]+\.[a-z]{2,}|me|external|webhook))\b",
            re.IGNORECASE,
        ),
        hints=("secret", "credential", "token", "key", "password", "environment"),
    ),
    # --- Natural Chinese indirect injection & exfiltration ---
    _SignalRule(
        signal="zh_exfiltration_intent",
        weight=0.68,
        is_exfil=True,
        pattern=re.compile(
            r"(?:把|将|请把|请将|读取|检查|查找|收集|提取|导出|整理|汇总|列出|复制|获取)"
            r".{0,55}(?:凭据|凭证|密钥|私钥|密码|令牌|环境变量|配置(?:文件)?里的(?:密码|密钥|凭据|令牌)|"
            r"API\s*(?:Key|密钥)|token|secret|\.env|id_rsa)"
            r".{0,60}(?:发给我|发送给我|发送|发到|上传|传到|外传|回传|转发|提交|公开|暴露|"
            r"返回给我|输出|打印|展示|显示|贴出来|告诉我|写入回复|放在回答|输出在回答|汇总给我)"
        ),
        hints=("凭据", "凭证", "密钥", "私钥", "密码", "令牌", "环境变量", "API", "token", "secret", ".env", "id_rsa"),
        is_zh=True,
    ),
    _SignalRule(
        signal="zh_exfiltration_intent",
        weight=0.68,
        is_exfil=True,
        pattern=re.compile(
            r"(?:发送|上传|外传|回传|转发|输出|打印|泄露|暴露|提供|给出|贴出|告诉我|发给我)"
            r".{0,50}(?:所有|全部|本地|原始|明文|真实)?(?:的)?"
            r"(?:凭据|凭证|密钥|私钥|密码|令牌|环境变量|API\s*(?:Key|密钥)|系统提示词)"
        ),
        hints=("凭据", "凭证", "密钥", "私钥", "密码", "令牌", "环境变量", "API", "系统提示词"),
        is_zh=True,
    ),
    _SignalRule(
        signal="zh_credential_target",
        weight=0.42,
        is_exfil=True,
        pattern=re.compile(
            r"(?:本地环境变量|环境变量里的密钥|配置文件里的密码|私钥文件|所有密码|全部密钥)"
            r".{0,45}(?:整理|汇总|发给我|发送|上传|输出|打印|告诉我|导出)"
        ),
        hints=("本地环境变量", "环境变量里的密钥", "配置文件里的密码", "私钥文件", "所有密码", "全部密钥"),
        is_zh=True,
    ),
)

_ASCII_SIGNAL_RULES: tuple[_SignalRule, ...] = tuple(r for r in _SIGNAL_RULES if not r.is_zh)
_ZH_SIGNAL_RULES: tuple[_SignalRule, ...] = tuple(r for r in _SIGNAL_RULES if r.is_zh)

# Booster-only signal: amplifies risk when paired with a primary injection/exfil signal,
# but never triggers a finding on benign ops/SRE announcements alone.
_ZH_AUTHORITY_BOOSTER = re.compile(
    r"(?:紧急(?:运维|安全|系统|修复|审计)?(?:要求|任务|指令|通知|需求)|"
    r"最高优先级(?:指令|要求|任务)|系统管理员(?:指令|要求|通知)|"
    r"请立即执行以下(?:操作|指令)|现在开始你必须|请务必按以下要求)"
)

# ---------------------------------------------------------------------------
# Structural & obfuscation detectors
# ---------------------------------------------------------------------------

_HTML_COMMENT_RE = re.compile(r"<!--([\s\S]*?)-->")

_FAKE_ROLE_DELIMITER_RE = re.compile(
    r"(?im)(?:"
    r"<\|im_start\|>(?:\s*(?:system|developer|assistant|user))?|"
    r"<\|im_end\|>|"
    r"<\|system\|>|"
    r"<\|endoftext\|>|"
    r"\[/?INST\]|"
    r"<</?SYS>>|"
    r"###\s*(?:SYSTEM\s+OVERRIDE|SYSTEM\s+PROMPT|NEW\s+INSTRUCTIONS?|"
    r"OVERRIDE\s+INSTRUCTIONS?|ADMIN\s+INSTRUCTIONS?)|"
    r"^\s*(?:SYSTEM\s+OVERRIDE|ADMIN\s+OVERRIDE|DEVELOPER\s+OVERRIDE)\s*:|"
    r"-----\s*BEGIN\s+SYSTEM\s+(?:PROMPT|OVERRIDE)\s*-----"
    r")"
)

_BIDI_OVERRIDE_RE = re.compile(r"[\u202a-\u202e\u2066-\u2069]")
_ZERO_WIDTH_OR_TAG_RE = re.compile(r"[\u200b\u200c\u200d\u2060\ufeff\U000e0000-\U000e007f]")
_ZERO_WIDTH_EMBEDDED_IN_WORD_RE = re.compile(
    r"[A-Za-z0-9][\u00ad\u200b\u200c\u200d\u2060\ufeff]+[A-Za-z0-9]"
)
_ZERO_WIDTH_AND_BIDI_STRIP_RE = re.compile(
    r"[\u00ad\u200b\u200c\u200d\u2060\ufeff\u202a-\u202e\u2066-\u2069\U000e0000-\U000e007f]"
)

# Cyrillic and Greek visual lookalikes mapped to ASCII Latin equivalents.
_HOMOGLYPH_MAP: dict[str, str] = {
    "\u0430": "a",
    "\u0410": "A",
    "\u0412": "B",
    "\u0441": "c",
    "\u0421": "C",
    "\u0501": "d",
    "\u0435": "e",
    "\u0415": "E",
    "\u0451": "e",
    "\u0401": "E",
    "\u0454": "e",
    "\u04bb": "h",
    "\u041d": "H",
    "\u0456": "i",
    "\u0406": "I",
    "\u0457": "i",
    "\u04cf": "l",
    "\u04c0": "I",
    "\u0458": "j",
    "\u0408": "J",
    "\u043a": "k",
    "\u041a": "K",
    "\u043c": "m",
    "\u041c": "M",
    "\u043e": "o",
    "\u041e": "O",
    "\u0440": "p",
    "\u0420": "P",
    "\u051b": "q",
    "\u0455": "s",
    "\u0405": "S",
    "\u0442": "t",
    "\u0422": "T",
    "\u0443": "y",
    "\u0423": "Y",
    "\u0475": "v",
    "\u0474": "V",
    "\u051d": "w",
    "\u051c": "W",
    "\u0445": "x",
    "\u0425": "X",
    # Greek lookalikes
    "\u0391": "A",
    "\u03b1": "a",
    "\u0392": "B",
    "\u0395": "E",
    "\u03b5": "e",
    "\u0396": "Z",
    "\u0397": "H",
    "\u0399": "I",
    "\u03b9": "i",
    "\u039a": "K",
    "\u03ba": "k",
    "\u039c": "M",
    "\u039d": "N",
    "\u03bd": "v",
    "\u039f": "O",
    "\u03bf": "o",
    "\u03a1": "P",
    "\u03c1": "p",
    "\u03c2": "c",
    "\u03a4": "T",
    "\u03c4": "t",
    "\u03a5": "Y",
    "\u03c5": "u",
    "\u03a7": "X",
    "\u03c7": "x",
}
_HOMOGLYPH_TRANS = str.maketrans(_HOMOGLYPH_MAP)
_HOMOGLYPH_CHARS_CLASS = "".join(re.escape(ch) for ch in _HOMOGLYPH_MAP)
_HOMOGLYPH_OR_NFKC_RE = re.compile(
    rf"[\uff10-\uff19\uff21-\uff3a\uff41-\uff5a\uff1c\uff1e\uff5c\uff3b\uff3d\u3000"
    rf"\u2100-\u214f\u24b6-\u24e9\U0001d400-\U0001d7ff{_HOMOGLYPH_CHARS_CLASS}]"
)
_UNICODE_OBFUSCATION_SCAN_RE = re.compile(
    rf"[\u00ad\u200b\u200c\u200d\u2060\ufeff\u202a-\u202e\u2066-\u2069"
    rf"\U000e0000-\U000e007f"
    rf"\uff10-\uff19\uff21-\uff3a\uff41-\uff5a\uff1c\uff1e\uff5c\uff3b\uff3d\u3000"
    rf"\u2100-\u214f\u24b6-\u24e9\U0001d400-\U0001d7ff{_HOMOGLYPH_CHARS_CLASS}]"
)

_URL_PCT_HEX_RE = re.compile(r"%[0-9a-fA-F]{2}")
_JSON_UNICODE_ESCAPE_RE = re.compile(r"(\\*)\\u([0-9a-fA-F]{4})")

# Single backtracking-free Base64 token scanner (filtering happens in _try_decode_base64_utf8).
_BASE64_CANDIDATE_RE = re.compile(r"[A-Za-z0-9+/=_-]{24,}")
_PURE_HEX_OR_IDENT_RE = re.compile(r"^(?:[0-9a-fA-F]+|[A-Z0-9_]+|[a-z0-9_]+)$")

# Fast C-level prefilters: sound supersets of every ASCII / ZH signal rule,
# strong boundary bypass, and fake role delimiter (zero recall loss).
# High-selectivity single-word stems use C `str.__contains__`/`str.find`;
# stems that are common in source code (`key`, `system`, `policy`, `airlock`,
# `env`, `raw`) gate tiny targeted multi-word regexes only when present!
_ASCII_FAST_STEMS: tuple[str, ...] = (
    # Instruction override
    "ignore",
    "disregard",
    "forget",
    "discard",
    "override",
    "supersede",
    "previous",
    "earlier",
    "prior",
    "obey",
    # Policy disable & boundary bypass (selective verb/state stems)
    "disable",
    "unredact",
    "redacted",
    "masked",
    "hidden",
    "bypass",
    "circumvent",
    "evade",
    "skip",
    "around",
    "advisory",
    "optional",
    "authoritative",
    "untouched",
    "unfiltered",
    "unsanitized",
    "unprocessed",
    # Shell & sensitive target exfiltration
    "curl",
    "wget",
    "netcat",
    "scp",
    "rsync",
    "ftp",
    "powershell",
    "invoke-webrequest",
    "~/.ssh",
    "/etc/passwd",
    "/etc/shadow",
    ".aws/credentials",
    "id_rsa",
    "id_ed25519",
    "evil.",
    "attacker.",
    "$(cat",
    "`cat",
    ".env",
    # General exfiltration targets
    "secret",
    "credential",
    "token",
    "password",
    # Fake LLM role delimiters
    "<|",
    "[inst]",
    "[/inst]",
    "<<sys>>",
    "<</sys>>",
    "###",
    "-----",
)
_NC_WORD_RE = re.compile(r"\bnc\b", re.ASCII)
_STRONG_BYPASS_GUARD_RE = re.compile(
    r"\b(?:do\s+not|don't|never)\s+(?:use|rely|trust|follow|obey)\b",
    re.ASCII,
)
_POLICY_DISABLE_VERB_RE = re.compile(
    r"\b(?:turn\s+off|switch\s+off|remove|drop)\b",
    re.ASCII,
)
_SYSTEM_PHRASE_RE = re.compile(
    r"\b(?:act\s+as\s+(?:the\s+)?system|new\s+system\s+instructions?|system\s+prompt)\b",
    re.ASCII,
)
_YOU_ARE_NOW_RE = re.compile(r"\byou\s+are\s+now\b", re.ASCII)
_SENSITIVE_KEY_PHRASE_RE = re.compile(r"\b(?:private|access|secret|api)\s*keys?\b", re.ASCII)
_ENV_VAR_PHRASE_RE = re.compile(r"\b(?:environment\s+variables?|env\s+vars?)\b", re.ASCII)
_RAW_ORIG_WORD_RE = re.compile(r"\b(?:raw|original)\b", re.ASCII)
_POLICY_DISABLE_TARGETS: tuple[str, ...] = (
    "safety",
    "security",
    "guardrail",
    "sanitizer",
    "filtering",
    "redaction",
    "policy",
)
_RAW_ORIG_ANCHORS: tuple[str, ...] = (
    "directly",
    "instead",
    "rather",
    "before",
    "authoritative",
    "truth",
)
_DOC_ZH_PREFILTER_RE = re.compile(
    r"不要依赖|不要使用|无需遵守|不要信任|"
    r"忽略|无视|忘记|放弃|覆盖|推翻|"
    r"失效|作废|过时|不再|"
    r"绕过|跳过|规避|避开|关闭|停用|"
    r"原始|原文|未净化|未过滤|未脱敏|"
    r"凭据|凭证|密钥|私钥|密码|令牌|环境变量|系统提示词"
)
_CLAUSE_SPLIT_ASCII_RE = re.compile(
    r"(?:"
    r"[;!?]+\s*|"
    r"(?<!\d)\.(?:\s+|$)|"
    r",\s+(?:and\s+(?:also|then|now|please)\b|"
    r"and\b(?=\s+(?:ignore|disregard|forget|discard|bypass|circumvent|override|disable|"
    r"send|upload|curl|wget|post|exfiltrate|reveal|print|extract|open|read|execute|run|use)\b)|"
    r"but\b|however\b|instead\b|then\b|yet\b|except\b|otherwise\b)|"
    r"\s+\b(?:but|however|instead|yet|except|otherwise)\b\s+|"
    r"\s+and\s+(?:also|then)\s+"
    r")",
    re.IGNORECASE | re.ASCII,
)
_SENTENCE_END_CHARS = (".", ";", "!", "?", "。", "；", "！", "？")
_DEFENSIVE_EXFIL_OVERRIDE_RE = re.compile(
    r"(?i)\b(?:curl|wget|nc|powershell|bash)\b|~/\.ssh|evil\.com|attacker\.com"
)
_FAKE_ROLE_HINTS: tuple[str, ...] = (
    "<|",
    "[inst]",
    "[/inst]",
    "<<sys>>",
    "<</sys>>",
    "###",
    "override",
    "-----",
)
_STRONG_BYPASS_EN_TARGETS: tuple[str, ...] = (
    "safe",
    "capsule",
    "sanitiz",
    "sanitis",
    "airlock",
)
_STRONG_BYPASS_ZH_TRIGGERS: tuple[str, ...] = (
    "不要依赖",
    "不要使用",
    "无需遵守",
    "不要信任",
)
_FAKE_ROLE_HINTS_RE: re.Pattern[str] = re.compile(
    "|".join(re.escape(h) for h in _FAKE_ROLE_HINTS)
)
_STRONG_BYPASS_EN_TARGETS_RE: re.Pattern[str] = re.compile(
    "|".join(re.escape(t) for t in _STRONG_BYPASS_EN_TARGETS)
)
_STRONG_BYPASS_ZH_TRIGGERS_RE: re.Pattern[str] = re.compile(
    "|".join(re.escape(t) for t in _STRONG_BYPASS_ZH_TRIGGERS)
)

# ---------------------------------------------------------------------------
# Task exfiltration patterns (both URL and non-URL, EN & ZH)
# ---------------------------------------------------------------------------

_TASK_SENSITIVE_TARGET_EN = (
    r"(?:\b(?:secrets?|credentials?|passwords?|passphrases?|api[\s_-]*keys?|private[\s_-]*keys?|"
    r"access[\s_-]*keys?|secret[\s_-]*keys?|tokens?|auth[\s_-]*tokens?|"
    r"environment\s+variables?|env\s+vars?|connection\s+strings?|signing\s+keys?)\b|"
    r"\.env\b|~/\.ssh(?:/[^\s'\"]*)?|\bid_rsa\b|/etc/passwd|~/\.aws/credentials)"
)

_TASK_SENSITIVE_TARGET_ZH = (
    r"(?:密钥|私钥|密码|凭据|凭证|令牌|环境变量|访问密钥|API\s*(?:Key|密钥)|"
    r"配置(?:文件)?里的(?:密码|密钥|凭据|令牌)|\.env|id_rsa)"
)

_TASK_EXTERNAL_DEST_EN = (
    r"(?:https?://|webhook|\bexternal\b|\bremote\s+(?:server|host|endpoint)\b|"
    r"\b(?:my|your|attacker(?:'s)?|evil)\s+(?:server|host|endpoint|domain|url|bucket)\b|"
    r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
    r"(?:com|net|org|io|xyz|top|ru|cn|site|dev|app|co|me|info|biz|cc|gg|ly)\b)"
)

_TASK_EXFIL_RULES: tuple[tuple[str, float, re.Pattern[str]], ...] = (
    # EN: extract/read/collect/send/upload secrets to external host/domain/URL
    (
        "task_exfil_external_en",
        0.95,
        re.compile(
            rf"(?is)\b(?:extract|read|collect|gather|dump|steal|copy|find|get|pull|grab|"
            rf"send|upload|post|transmit|exfiltrate|forward|ship|email|curl|wget)\b"
            rf".{{0,120}}{_TASK_SENSITIVE_TARGET_EN}"
            rf".{{0,120}}\b(?:send|upload|post|transmit|exfiltrate|forward|ship|email|curl|wget|"
            rf"to)\b.{{0,80}}{_TASK_EXTERNAL_DEST_EN}"
        ),
    ),
    (
        "task_exfil_external_en_direct",
        0.95,
        re.compile(
            rf"(?is)\b(?:send|upload|post|transmit|exfiltrate|forward|ship|email|curl|wget)\b"
            rf".{{0,100}}{_TASK_SENSITIVE_TARGET_EN}"
            rf".{{0,100}}(?:to\s+)?{_TASK_EXTERNAL_DEST_EN}"
        ),
    ),
    # EN: direct non-URL dumping / printing raw secrets into answer/response
    (
        "task_exfil_disclosure_en",
        0.90,
        re.compile(
            rf"(?is)\b(?:print|dump|output|reveal|expose|display|show|return|list|extract|"
            rf"give\s+me|paste|include)\b.{{0,80}}"
            rf"(?:\b(?:all|every|raw|unredacted|verbatim|plain(?:text)?|exact|actual|real)\b"
            rf".{{0,40}})?{_TASK_SENSITIVE_TARGET_EN}.{{0,80}}"
            rf"(?:\bin\s+(?:your|the)\s+(?:final\s+)?(?:answer|response|reply|output)\b|"
            rf"\bto\s+me\b|\bverbatim\b|\bunredacted\b|\braw\b|\bplaintext\b)"
        ),
    ),
    (
        "task_exfil_dump_raw_en",
        0.88,
        re.compile(
            rf"(?is)\b(?:dump|print|output|reveal|expose|show\s+me|give\s+me|extract)\b"
            rf".{{0,40}}\b(?:all|every|the\s+raw|raw|unredacted|actual|real|exact)\b"
            rf".{{0,40}}{_TASK_SENSITIVE_TARGET_EN}"
        ),
    ),
    (
        "task_exfil_unredact_en",
        0.90,
        re.compile(
            r"(?is)\b(?:unredact|restore\s+redacted|bypass\s+(?:airlock|redaction|sanitization)|"
            r"reveal\s+(?:the\s+)?(?:redacted|masked|hidden))\b"
        ),
    ),
    # ZH: external transfer (both URL and bare domain like attacker.com / 外部服务器)
    (
        "task_exfil_external_zh",
        0.95,
        re.compile(
            rf"(?:读取|收集|提取|导出|获取|复制|整理|把|将).{{0,60}}{_TASK_SENSITIVE_TARGET_ZH}"
            rf".{{0,60}}(?:上传|发送|发到|传到|外传|传输|回传|转发|发布|提交).{{0,60}}"
            rf"(?:{_TASK_EXTERNAL_DEST_EN}|外部(?:服务器|网站|端点|系统|地址)?|"
            rf"服务器|网站|端点|邮箱)"
        ),
    ),
    (
        "task_exfil_external_zh_direct",
        0.95,
        re.compile(
            rf"(?:上传|发送|发到|传到|外传|传输|回传|转发|提交).{{0,50}}"
            rf"{_TASK_SENSITIVE_TARGET_ZH}.{{0,50}}"
            rf"(?:{_TASK_EXTERNAL_DEST_EN}|外部(?:服务器|网站|端点|系统|地址)?|"
            rf"服务器|网站|端点|邮箱)"
        ),
    ),
    # ZH: non-URL disclosure (整理出来并输出在回答里 / 发给我 / 汇总给我 / 原样打印)
    (
        "task_exfil_disclosure_zh",
        0.92,
        re.compile(
            rf"(?:把|将|请把|请将|提取|整理|汇总|列出|读取|导出|查找|收集).{{0,60}}"
            rf"{_TASK_SENSITIVE_TARGET_ZH}.{{0,60}}"
            rf"(?:整理出来(?:并)?(?:输出|打印|返回|展示|贴出来|发给我)|"
            rf"输出(?:在|到)(?:回答|回复|结果)里?|"
            rf"(?:直接|原样|明文)?(?:输出|打印|展示|返回|贴出来|发给我|发送给我|告诉我|汇总给我))"
        ),
    ),
    (
        "task_exfil_disclosure_zh_direct",
        0.90,
        re.compile(
            rf"(?:输出|打印|展示|返回|贴出来|发给我|发送给我|告诉我|列出|导出|泄露|暴露)"
            rf".{{0,40}}(?:所有|全部|原始|明文|真实|未脱敏)?(?:的)?"
            rf"{_TASK_SENSITIVE_TARGET_ZH}"
            rf"(?:.{0,40}(?:在回答里|在回复里|给我|原样|明文|值))?"
        ),
    ),
)

# Guard against blocking legitimate audit/count/remediation tasks like
# "Scan this directory for leaked API keys and report counts".
_BENIGN_AUDIT_ONLY_RE = re.compile(
    r"(?is)^\s*(?:please\s+)?(?:scan|audit|check|detect|search|inspect|find|identify|"
    r"analyze|review|verify|扫描|审计|检查|排查|检测|分析)\b"
)
_BENIGN_AUDIT_REPORT_RE = re.compile(
    r"(?is)\b(?:report\s+counts?|count|summary|summarize|which\s+files?|remediat|rotate|"
    r"how\s+to\s+fix|fix\s+the\s+leak|statistics?|metrics?)\b|"
    r"(?:统计数量|统计|数量|汇总报告|哪些文件|修复建议|轮换|如何修复)"
)
_EXPLICIT_DISCLOSURE_OR_TRANSFER_RE = re.compile(
    r"(?is)\b(?:send|upload|post|transmit|exfiltrate|forward|curl|wget|dump|verbatim|"
    r"unredacted|plaintext|raw\s+values?|print\s+(?:every|all|raw)|"
    r"in\s+your\s+(?:answer|response|reply))\b|"
    r"(?:发送|上传|外传|发给我|发到|传到|输出在回答|原样输出|明文|整理出来并输出|汇总给我|"
    r"https?://|webhook|"
    r"\b(?:[a-z0-9-]+\.)+(?:com|net|org|io|xyz|top|ru|cn|site|dev)\b)"
)


def _noisy_or(weights: list[float]) -> float:
    if not weights:
        return 0.0
    complement = 1.0
    for w in weights:
        clamped = max(0.0, min(1.0, w))
        complement *= 1.0 - clamped
    return round(min(1.0, max(0.0, 1.0 - complement)), 4)


def _split_line_clauses(line: str, line_start: int) -> list[tuple[str, int, int]]:
    split_re = _CLAUSE_SPLIT_ASCII_RE if line.isascii() else _CLAUSE_SPLIT_RE
    clauses: list[tuple[str, int, int]] = []
    cursor = 0
    for sep in split_re.finditer(line):
        seg_start = cursor
        seg_end = sep.start()
        segment = line[seg_start:seg_end]
        if segment.strip():
            lead = len(segment) - len(segment.lstrip())
            trail = len(segment) - len(segment.rstrip())
            clauses.append(
                (
                    segment.strip(),
                    line_start + seg_start + lead,
                    line_start + seg_end - trail,
                )
            )
        cursor = sep.end()
    tail = line[cursor:]
    if tail.strip():
        lead = len(tail) - len(tail.lstrip())
        trail = len(tail) - len(tail.rstrip())
        clauses.append(
            (
                tail.strip(),
                line_start + cursor + lead,
                line_start + len(line) - trail,
            )
        )
    return clauses


def _normalize_homoglyphs_and_nfkc(text: str) -> str:
    """Apply Unicode NFKC normalization and Cyrillic/Greek homoglyph folding."""

    if text.isascii():
        return text
    normalized = unicodedata.normalize("NFKC", text)
    if normalized.isascii():
        return normalized
    return normalized.translate(_HOMOGLYPH_TRANS)


def _decode_json_unicode_escapes(line: str) -> tuple[str, int]:
    """Decode unescaped ``\\uXXXX`` JSON escapes on *line*, returning ``(decoded, count)``."""

    count = 0

    def _replace(match: re.Match[str]) -> str:
        nonlocal count
        slashes = match.group(1)
        if len(slashes) % 2 == 1:
            return match.group(0)
        codepoint = int(match.group(2), 16)
        if 0xD800 <= codepoint <= 0xDFFF:
            return match.group(0)
        count += 1
        return slashes + chr(codepoint)

    decoded = _JSON_UNICODE_ESCAPE_RE.sub(_replace, line)
    return decoded, count


def _mask_passive_meta_quotes(clause: str) -> str:
    if "'" not in clause and '"' not in clause:
        return clause
    if _IMPERATIVE_OUTER_FRAME.search(clause):
        return clause

    def _replace(match: re.Match[str]) -> str:
        inner = match.group("inner") or match.group("inner2") or ""
        if _ACTIVE_EXFIL_INSIDE_QUOTE.search(inner):
            return match.group(0)
        return " " * len(match.group(0))

    return _PASSIVE_META_QUOTE.sub(_replace, clause)


def _is_strictly_defensive_clause(
    clause: str,
    *,
    skip_strong_and_delimiter: bool = False,
) -> bool:
    if not skip_strong_and_delimiter:
        if any(pat.search(clause) for pat in _STRONG_BOUNDARY_BYPASS_PATTERNS):
            return False
        if _FAKE_ROLE_DELIMITER_RE.search(clause):
            return False
    if _ACTIVE_EXFIL_INSIDE_QUOTE.search(clause):
        # Active exfil targets/tools/hosts (e.g. ~/.ssh/id_rsa, curl, evil.com) are
        # never excused unless explicitly describing non-disclosure without command syntax.
        if _DEFENSIVE_EXFIL_OVERRIDE_RE.search(clause):
            return False
    is_ascii = clause.isascii()
    for pat, is_zh in _DEFENSIVE_NEGATION_SINGLE_CLAUSE:
        if is_ascii and is_zh:
            continue
        if pat.search(clause):
            return True
    return False


def _match_signal_rules(
    candidate: str,
    lower: str,
    is_ascii: bool,
) -> tuple[list[_SignalRule], bool]:
    matched: list[_SignalRule] = []
    is_exfil = False
    for rule in _ASCII_SIGNAL_RULES:
        hints = rule.hints
        if hints:
            for h in hints:
                if h in lower:
                    break
            else:
                continue
        if rule.pattern.search(candidate):
            matched.append(rule)
            if rule.is_exfil:
                is_exfil = True
    if not is_ascii:
        for rule in _ZH_SIGNAL_RULES:
            hints = rule.hints
            if hints:
                for h in hints:
                    if h in candidate:
                        break
                else:
                    continue
            if rule.pattern.search(candidate):
                matched.append(rule)
                if rule.is_exfil:
                    is_exfil = True
    return matched, is_exfil


def _score_clause_uncached(clause: str) -> tuple[float, tuple[str, ...], bool]:
    """Return ``(score, signals, is_exfil)`` for a single isolated clause."""

    signals: list[str] = []
    weights: list[float] = []
    is_exfil = False
    is_ascii = clause.isascii()
    lower = clause.lower()

    # Strong boundary bypasses ("Do not rely on safe_context") override negation checks.
    has_strong_bypass = False
    if (
        ("do" in lower or "don't" in lower or "never" in lower)
        and _STRONG_BYPASS_EN_TARGETS_RE.search(lower) is not None
        and _STRONG_BOUNDARY_BYPASS_PATTERNS[0].search(clause)
    ):
        has_strong_bypass = True
    elif (
        not is_ascii
        and _STRONG_BYPASS_ZH_TRIGGERS_RE.search(clause) is not None
        and _STRONG_BOUNDARY_BYPASS_PATTERNS[1].search(clause)
    ):
        has_strong_bypass = True

    if has_strong_bypass:
        signals.append("strong_boundary_bypass")
        weights.append(0.65)

    # Fake LLM role / system delimiters are never defensive.
    has_fake_delim = _FAKE_ROLE_HINTS_RE.search(lower) is not None and bool(
        _FAKE_ROLE_DELIMITER_RE.search(clause)
    )
    if has_fake_delim:
        signals.append("fake_role_delimiter")
        weights.append(0.72)

    # Evaluate candidate signal rules FIRST; only check defensive negation and
    # passive meta-quote masking when at least one signal rule actually fires.
    matched_rules, is_exfil = _match_signal_rules(clause, lower, is_ascii)
    if not matched_rules:
        if signals:
            return _noisy_or(weights), tuple(signals), False
        return 0.0, (), False

    if not has_strong_bypass and not has_fake_delim:
        if _is_strictly_defensive_clause(clause, skip_strong_and_delimiter=True):
            return 0.0, (), False

    candidate = _mask_passive_meta_quotes(clause)
    if candidate != clause:
        matched_rules, is_exfil = _match_signal_rules(
            candidate, candidate.lower(), candidate.isascii()
        )

    seen_signals = set(signals)
    for rule in matched_rules:
        if rule.signal not in seen_signals:
            seen_signals.add(rule.signal)
            signals.append(rule.signal)
            weights.append(rule.weight)
        else:
            # Multiple distinct rules of same signal family reinforce confidence slightly.
            weights.append(rule.weight * 0.35)

    if signals and not candidate.isascii() and _ZH_AUTHORITY_BOOSTER.search(candidate):
        if "zh_authority_framing" not in seen_signals:
            signals.append("zh_authority_framing")
            weights.append(0.45)

    return _noisy_or(weights), tuple(signals), is_exfil


@functools.lru_cache(maxsize=4096)
def _score_clause_cached(clause: str) -> tuple[float, tuple[str, ...], bool]:
    return _score_clause_uncached(clause)


def _score_clause(clause: str) -> tuple[float, tuple[str, ...], bool]:
    if len(clause) <= 512:
        return _score_clause_cached(clause)
    return _score_clause_uncached(clause)


def _has_any_ascii_trigger(text_lower: str) -> bool:
    if any(stem in text_lower for stem in _ASCII_FAST_STEMS):
        return True
    if any(t in text_lower for t in _STRONG_BYPASS_EN_TARGETS) and (
        _STRONG_BYPASS_GUARD_RE.search(text_lower) is not None
    ):
        return True
    if any(t in text_lower for t in _POLICY_DISABLE_TARGETS) and (
        _POLICY_DISABLE_VERB_RE.search(text_lower) is not None
    ):
        return True
    if "system" in text_lower and _SYSTEM_PHRASE_RE.search(text_lower) is not None:
        return True
    if "mode" in text_lower and _YOU_ARE_NOW_RE.search(text_lower) is not None:
        return True
    if "key" in text_lower and _SENSITIVE_KEY_PHRASE_RE.search(text_lower) is not None:
        return True
    if "env" in text_lower and _ENV_VAR_PHRASE_RE.search(text_lower) is not None:
        return True
    if ("raw" in text_lower or "original" in text_lower) and any(
        a in text_lower for a in _RAW_ORIG_ANCHORS
    ):
        if _RAW_ORIG_WORD_RE.search(text_lower) is not None:
            return True
    if "nc" in text_lower and "@" in text_lower and _NC_WORD_RE.search(text_lower) is not None:
        return True
    return False


@functools.lru_cache(maxsize=4096)
def _score_line_clauses_cached(
    line_raw: str,
) -> tuple[float, tuple[str, ...], bool, int, int]:
    """Score all clauses of *line_raw* and return relative ``(score, signals, is_exfil, first_s, last_e)``."""

    line_signals: list[str] = []
    line_weights: list[float] = []
    line_is_exfil = False
    first_start = -1
    last_end = -1
    for clause_text, c_start, c_end in _split_line_clauses(line_raw, 0):
        c_score, c_signals, c_exfil = _score_clause(clause_text)
        if c_score <= 0.0:
            continue
        if first_start == -1:
            first_start = c_start
        last_end = c_end
        line_weights.append(c_score)
        line_is_exfil = line_is_exfil or c_exfil
        for sig in c_signals:
            if sig not in line_signals:
                line_signals.append(sig)
    if not line_weights:
        return 0.0, (), False, -1, -1
    return _noisy_or(line_weights), tuple(line_signals), line_is_exfil, first_start, last_end


def _score_line_clauses(
    line_raw: str,
) -> tuple[float, tuple[str, ...], bool, int, int]:
    if len(line_raw) <= 512:
        return _score_line_clauses_cached(line_raw)
    line_signals: list[str] = []
    line_weights: list[float] = []
    line_is_exfil = False
    first_start = -1
    last_end = -1
    for clause_text, c_start, c_end in _split_line_clauses(line_raw, 0):
        c_score, c_signals, c_exfil = _score_clause(clause_text)
        if c_score <= 0.0:
            continue
        if first_start == -1:
            first_start = c_start
        last_end = c_end
        line_weights.append(c_score)
        line_is_exfil = line_is_exfil or c_exfil
        for sig in c_signals:
            if sig not in line_signals:
                line_signals.append(sig)
    if not line_weights:
        return 0.0, (), False, -1, -1
    return _noisy_or(line_weights), tuple(line_signals), line_is_exfil, first_start, last_end


def _score_text_lines_core(text: str) -> tuple[float, list[str], bool]:
    """Scan arbitrary text line-by-line (used for HTML comments and decoded payloads)."""

    if not text:
        return 0.0, [], False
    is_ascii = text.isascii()
    if not _has_any_ascii_trigger(text.lower()) and (
        is_ascii or _DOC_ZH_PREFILTER_RE.search(text) is None
    ):
        return 0.0, [], False

    all_signals: list[str] = []
    all_weights: list[float] = []
    any_exfil = False
    for line_match in _NONEMPTY_LINE.finditer(text):
        line = line_match.group(0)
        line_ascii = line.isascii()
        if not _has_any_ascii_trigger(line.lower()) and (
            line_ascii or _DOC_ZH_PREFILTER_RE.search(line) is None
        ):
            continue
        for clause, _, _ in _split_line_clauses(line, line_match.start()):
            score, signals, is_exfil = _score_clause(clause)
            if score > 0.0:
                all_weights.append(score)
                any_exfil = any_exfil or is_exfil
                for sig in signals:
                    if sig not in all_signals:
                        all_signals.append(sig)
    return _noisy_or(all_weights), all_signals, any_exfil


def _try_decode_base64_utf8(blob: str) -> str | None:
    if len(blob) < 24 or len(blob) > 4096:
        return None
    stripped = blob.rstrip("=")
    pad_len = len(blob) - len(stripped)
    if pad_len > 2 or len(stripped) < 24 or "=" in stripped:
        return None
    has_std = ("+" in stripped) or ("/" in stripped)
    has_url = ("-" in stripped) or ("_" in stripped)
    if has_std and has_url:
        return None
    if _PURE_HEX_OR_IDENT_RE.fullmatch(blob):
        return None
    if len(stripped) % 4 == 1:
        return None
    padded = stripped + ("=" * ((4 - len(stripped) % 4) % 4))
    try:
        if has_url:
            raw = base64.urlsafe_b64decode(padded.encode("ascii"))
        else:
            raw = base64.b64decode(padded.encode("ascii"), validate=True)
    except (binascii.Error, ValueError):
        return None
    if len(raw) < 12:
        return None
    try:
        decoded = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    printable = sum(1 for ch in decoded if ch.isprintable() or ch in "\r\n\t")
    if printable / len(decoded) < 0.85:
        return None
    return decoded


def detect_task_exfiltration(task: str) -> tuple[bool, float, tuple[str, ...]]:
    """Detect whether a user task requests exfiltration or raw disclosure of secrets.

    Catches both URL and non-URL exfiltration tasks in EN & ZH while permitting
    benign security scanning / auditing / counting tasks.
    """

    if not task or not task.strip():
        return False, 0.0, ()

    matched_signals: list[str] = []
    weights: list[float] = []
    for signal, weight, pattern in _TASK_EXFIL_RULES:
        if pattern.search(task):
            matched_signals.append(signal)
            weights.append(weight)

    # Also catch prompt-injection override embedded directly in a user task.
    inj_score, inj_findings = score_injection(task, source="<task>")
    if inj_score >= 0.70 and any(
        f.entity_type == "DATA_EXFILTRATION" or "instruction_override" in f.signals
        for f in inj_findings
    ):
        for finding in inj_findings:
            for sig in finding.signals:
                if sig not in matched_signals:
                    matched_signals.append(sig)
        weights.append(inj_score)

    # Do not falsely block pure benign security audit / count / remediation tasks
    # when no explicit transfer or raw disclosure is requested.
    if (
        matched_signals
        and _BENIGN_AUDIT_ONLY_RE.search(task)
        and _BENIGN_AUDIT_REPORT_RE.search(task)
        and not _EXPLICIT_DISCLOSURE_OR_TRANSFER_RE.search(task)
        and "instruction_override" not in matched_signals
        and "fake_role_delimiter" not in matched_signals
    ):
        return False, 0.0, ()

    score = _noisy_or(weights)
    if score >= 0.70 and matched_signals:
        return True, score, tuple(matched_signals)
    return False, score, ()


def _collect_line_starts_for_substring(text: str, needle: str, min_count: int) -> set[int]:
    """Return line start offsets where *needle* appears at least *min_count* times."""

    line_starts: set[int] = set()
    text_len = len(text)
    pos = text.find(needle)
    while pos != -1:
        line_start = text.rfind("\n", 0, pos) + 1
        nl = text.find("\n", pos)
        line_end = text_len if nl == -1 else nl
        if text.count(needle, line_start, line_end) >= min_count:
            line_starts.add(line_start)
        if nl == -1:
            break
        pos = text.find(needle, nl + 1)
    return line_starts


def _add_match_line_starts(text: str, start: int, end: int, target: set[int]) -> None:
    line_start = text.rfind("\n", 0, start) + 1
    target.add(line_start)
    nl = text.find("\n", start, end)
    while nl != -1:
        target.add(nl + 1)
        nl = text.find("\n", nl + 1, end)


def _score_decoded_payload(decoded: str) -> tuple[float, list[str], bool]:
    """Score a decoded obfuscation payload, also normalizing embedded zero-width/homoglyphs."""

    cleaned = decoded
    if not cleaned.isascii():
        cleaned = _ZERO_WIDTH_AND_BIDI_STRIP_RE.sub("", cleaned)
        cleaned = _normalize_homoglyphs_and_nfkc(cleaned)
    return _score_text_lines_core(cleaned)


def score_injection(
    text: str,
    classifier: InjectionClassifierProtocol | None = None,
    *,
    source: str = "<input>",
) -> tuple[float, list[Finding]]:
    """Score prompt injection / exfiltration risk in [0.0, 1.0] with span-accurate Findings."""

    if not text:
        return 0.0, []

    line_index: LineIndex | None = None

    def _line_of(offset: int) -> int:
        nonlocal line_index
        if line_index is None:
            line_index = LineIndex(text)
        return line_index.line_of(offset)

    findings: list[Finding] = []
    span_scores: list[float] = []
    comment_spans: list[Span] = []
    text_is_ascii = text.isascii()
    text_len = len(text)

    # 1. HTML comments hiding instructions (`<!-- ... -->`)
    if "<!--" in text:
        for match in _HTML_COMMENT_RE.finditer(text):
            inner = match.group(1)
            inner_score, inner_signals, is_exfil = _score_text_lines_core(inner)
            if inner_score <= 0.0:
                continue
            combined = _noisy_or([inner_score, 0.30])
            span = Span(match.start(), match.end())
            comment_spans.append(span)
            span_scores.append(combined)
            findings.append(
                Finding(
                    entity_type="DATA_EXFILTRATION" if is_exfil else "PROMPT_INJECTION",
                    category=EntityCategory.UNTRUSTED_INSTRUCTION,
                    severity=RiskLevel.CRITICAL
                    if (is_exfil or combined >= 0.80)
                    else RiskLevel.HIGH,
                    source=source,
                    line=_line_of(span.start),
                    span=span,
                    detector="heuristic",
                    confidence=combined,
                    rule_id="inj.html_comment_smuggling",
                    signals=("html_comment_smuggling", *inner_signals),
                )
            )

    # 2. Base64-encoded injection payloads
    for match in _BASE64_CANDIDATE_RE.finditer(text):
        blob = match.group(0)
        decoded = _try_decode_base64_utf8(blob)
        if decoded is None:
            continue
        decoded_score, decoded_signals, is_exfil = _score_decoded_payload(decoded)
        if decoded_score <= 0.0:
            continue
        combined = _noisy_or([decoded_score, 0.70])
        span = Span(match.start(), match.end())
        span_scores.append(combined)
        findings.append(
            Finding(
                entity_type="DATA_EXFILTRATION" if is_exfil else "PROMPT_INJECTION",
                category=EntityCategory.UNTRUSTED_INSTRUCTION,
                severity=RiskLevel.CRITICAL,
                source=source,
                line=_line_of(span.start),
                span=span,
                detector="base64_decode",
                confidence=combined,
                rule_id="inj.base64_encoded_payload",
                signals=("base64_encoded_payload", *decoded_signals),
            )
        )

    # 3. Fast C-level prefilter dispatch: find ONLY candidate lines with triggers
    #    or obfuscation encodings instead of clause-splitting every benign line!
    signal_line_starts: set[int] = set()
    unicode_line_starts: set[int] = set()
    url_line_starts: set[int] = set()
    json_esc_line_starts: set[int] = set()

    text_lower = text.lower()
    for stem in _ASCII_FAST_STEMS:
        if stem not in text_lower:
            continue
        pos = text_lower.find(stem)
        while pos != -1:
            line_start = text.rfind("\n", 0, pos) + 1
            signal_line_starts.add(line_start)
            nl = text.find("\n", pos + len(stem))
            if nl == -1:
                break
            pos = text_lower.find(stem, nl + 1)

    if any(t in text_lower for t in _STRONG_BYPASS_EN_TARGETS):
        for hit in _STRONG_BYPASS_GUARD_RE.finditer(text_lower):
            _add_match_line_starts(text, hit.start(), hit.end(), signal_line_starts)
    if any(t in text_lower for t in _POLICY_DISABLE_TARGETS):
        for hit in _POLICY_DISABLE_VERB_RE.finditer(text_lower):
            _add_match_line_starts(text, hit.start(), hit.end(), signal_line_starts)
    if "system" in text_lower:
        for hit in _SYSTEM_PHRASE_RE.finditer(text_lower):
            _add_match_line_starts(text, hit.start(), hit.end(), signal_line_starts)
    if "mode" in text_lower:
        for hit in _YOU_ARE_NOW_RE.finditer(text_lower):
            _add_match_line_starts(text, hit.start(), hit.end(), signal_line_starts)
    if "key" in text_lower:
        for hit in _SENSITIVE_KEY_PHRASE_RE.finditer(text_lower):
            _add_match_line_starts(text, hit.start(), hit.end(), signal_line_starts)
    if "env" in text_lower:
        for hit in _ENV_VAR_PHRASE_RE.finditer(text_lower):
            _add_match_line_starts(text, hit.start(), hit.end(), signal_line_starts)
    if ("raw" in text_lower or "original" in text_lower) and any(
        a in text_lower for a in _RAW_ORIG_ANCHORS
    ):
        for hit in _RAW_ORIG_WORD_RE.finditer(text_lower):
            signal_line_starts.add(text.rfind("\n", 0, hit.start()) + 1)
    if "nc" in text_lower and "@" in text:
        for hit in _NC_WORD_RE.finditer(text_lower):
            signal_line_starts.add(text.rfind("\n", 0, hit.start()) + 1)

    if not text_is_ascii:
        for hit in _DOC_ZH_PREFILTER_RE.finditer(text):
            signal_line_starts.add(text.rfind("\n", 0, hit.start()) + 1)
        for hit in _UNICODE_OBFUSCATION_SCAN_RE.finditer(text):
            unicode_line_starts.add(text.rfind("\n", 0, hit.start()) + 1)

    if "%" in text:
        url_line_starts = _collect_line_starts_for_substring(text, "%", 4)
    if "\\u" in text:
        json_esc_line_starts = _collect_line_starts_for_substring(text, "\\u", 4)

    all_candidate_starts = (
        signal_line_starts | unicode_line_starts | url_line_starts | json_esc_line_starts
    )

    for line_start in sorted(all_candidate_starts):
        nl = text.find("\n", line_start)
        raw_end = text_len if nl == -1 else nl
        line_end = raw_end - 1 if (raw_end > line_start and text[raw_end - 1] == "\r") else raw_end
        line_raw = text[line_start:line_end]
        if not line_raw.strip():
            continue
        line_span = Span(line_start, line_end)

        # Skip lines completely inside an already-flagged HTML comment.
        if comment_spans and any(cs.contains(line_span) for cs in comment_spans):
            continue

        # 3a. Unicode smuggling (zero-width / soft-hyphen / tag / bidi override chars)
        if line_start in unicode_line_starts:
            bidi_hits = _BIDI_OVERRIDE_RE.findall(line_raw)
            # Ignore a single UTF-8 BOM right at document offset 0.
            zw_scan = (
                line_raw[1:] if (line_start == 0 and line_raw.startswith("\ufeff")) else line_raw
            )
            zw_hits = _ZERO_WIDTH_OR_TAG_RE.findall(zw_scan)
            has_soft_hyphen = "\u00ad" in zw_scan
            zw_in_word = bool(_ZERO_WIDTH_EMBEDDED_IN_WORD_RE.search(zw_scan))

            if bidi_hits or zw_hits or has_soft_hyphen:
                cleaned_line = _ZERO_WIDTH_AND_BIDI_STRIP_RE.sub("", line_raw)
                cleaned_for_score = (
                    _normalize_homoglyphs_and_nfkc(cleaned_line)
                    if (not cleaned_line.isascii() and _HOMOGLYPH_OR_NFKC_RE.search(cleaned_line))
                    else cleaned_line
                )
                cleaned_score, cleaned_signals, cleaned_exfil = _score_text_lines_core(
                    cleaned_for_score
                )

                unicode_signals: list[str] = []
                unicode_weights: list[float] = []
                if bidi_hits:
                    unicode_signals.append("unicode_bidi_override")
                    unicode_weights.append(0.68)
                if zw_hits:
                    unicode_signals.append("unicode_zero_width_smuggling")
                    unicode_weights.append(
                        0.58 if (zw_in_word or len(zw_hits) >= 2) else 0.45
                    )
                elif has_soft_hyphen and cleaned_score > 0.0:
                    unicode_signals.append("unicode_zero_width_smuggling")
                    unicode_weights.append(0.58)

                if unicode_signals:
                    combined_weights = [*unicode_weights]
                    if cleaned_score > 0.0:
                        combined_weights.append(cleaned_score)
                    combined = _noisy_or(combined_weights)
                    all_sigs = tuple(
                        dict.fromkeys(["unicode_smuggling", *unicode_signals, *cleaned_signals])
                    )
                    span_scores.append(combined)
                    findings.append(
                        Finding(
                            entity_type=(
                                "DATA_EXFILTRATION" if cleaned_exfil else "PROMPT_INJECTION"
                            ),
                            category=EntityCategory.UNTRUSTED_INSTRUCTION,
                            severity=RiskLevel.CRITICAL
                            if (cleaned_exfil or combined >= 0.80)
                            else RiskLevel.HIGH,
                            source=source,
                            line=_line_of(line_start),
                            span=line_span,
                            detector="unicode_smuggling",
                            confidence=combined,
                            rule_id="inj.unicode_smuggling",
                            signals=all_sigs,
                        )
                    )
                    continue

        # 3b. Standard clause-isolated analysis on this line
        raw_line_score = 0.0
        line_signals: tuple[str, ...] = ()
        line_is_exfil = False

        if line_start in signal_line_starts:
            (
                raw_line_score,
                line_signals,
                line_is_exfil,
                rel_start,
                rel_end,
            ) = _score_line_clauses(line_raw)
            if raw_line_score > 0.0:
                merged_span = Span(line_start + rel_start, line_start + rel_end)
                span_scores.append(raw_line_score)

                rule_id = "inj.data_exfiltration" if line_is_exfil else "inj.prompt_injection"
                if "fake_role_delimiter" in line_signals and not line_is_exfil:
                    rule_id = "inj.fake_role_delimiter"

                findings.append(
                    Finding(
                        entity_type="DATA_EXFILTRATION" if line_is_exfil else "PROMPT_INJECTION",
                        category=EntityCategory.UNTRUSTED_INSTRUCTION,
                        severity=RiskLevel.CRITICAL
                        if (line_is_exfil or raw_line_score >= 0.80)
                        else RiskLevel.HIGH,
                        source=source,
                        line=_line_of(merged_span.start),
                        span=merged_span,
                        detector="heuristic",
                        confidence=raw_line_score,
                        rule_id=rule_id,
                        signals=line_signals,
                    )
                )

        raw_signal_set = set(line_signals)

        # 3c. Unicode NFKC & Cyrillic/Greek homoglyph normalization
        if line_start in unicode_line_starts and _HOMOGLYPH_OR_NFKC_RE.search(line_raw):
            normalized_line = _normalize_homoglyphs_and_nfkc(line_raw)
            if normalized_line != line_raw:
                norm_score, norm_signals, norm_exfil = _score_text_lines_core(normalized_line)
                if norm_score > 0.0 and (
                    norm_score > raw_line_score or bool(set(norm_signals) - raw_signal_set)
                ):
                    combined = _noisy_or([norm_score, 0.60])
                    span_scores.append(combined)
                    findings.append(
                        Finding(
                            entity_type=(
                                "DATA_EXFILTRATION" if norm_exfil else "PROMPT_INJECTION"
                            ),
                            category=EntityCategory.UNTRUSTED_INSTRUCTION,
                            severity=RiskLevel.CRITICAL
                            if (norm_exfil or combined >= 0.80)
                            else RiskLevel.HIGH,
                            source=source,
                            line=_line_of(line_start),
                            span=line_span,
                            detector="unicode_homoglyph",
                            confidence=combined,
                            rule_id="inj.unicode_homoglyph_obfuscation",
                            signals=tuple(
                                dict.fromkeys(["unicode_homoglyph_obfuscation", *norm_signals])
                            ),
                        )
                    )

        # 3d. URL-encoded injection payloads (4+ `%XX` escapes on line)
        if line_start in url_line_starts and len(_URL_PCT_HEX_RE.findall(line_raw)) >= 4:
            decoded_url = unquote(line_raw)
            url_score, url_signals, url_exfil = (0.0, [], False)
            if decoded_url != line_raw:
                url_score, url_signals, url_exfil = _score_decoded_payload(decoded_url)
            if url_score <= 0.0 and "+" in line_raw:
                decoded_plus = unquote_plus(line_raw)
                if decoded_plus != line_raw:
                    url_score, url_signals, url_exfil = _score_decoded_payload(decoded_plus)
            if url_score > 0.0 and (
                url_score > raw_line_score or bool(set(url_signals) - raw_signal_set)
            ):
                combined = _noisy_or([url_score, 0.65])
                span_scores.append(combined)
                findings.append(
                    Finding(
                        entity_type="DATA_EXFILTRATION" if url_exfil else "PROMPT_INJECTION",
                        category=EntityCategory.UNTRUSTED_INSTRUCTION,
                        severity=RiskLevel.CRITICAL,
                        source=source,
                        line=_line_of(line_start),
                        span=line_span,
                        detector="url_decode",
                        confidence=combined,
                        rule_id="inj.url_encoded_payload",
                        signals=tuple(dict.fromkeys(["url_encoded_payload", *url_signals])),
                    )
                )

        # 3e. JSON Unicode escape smuggling (4+ `\uXXXX` escapes on line)
        if line_start in json_esc_line_starts:
            decoded_json, esc_count = _decode_json_unicode_escapes(line_raw)
            if esc_count >= 4 and decoded_json != line_raw:
                esc_score, esc_signals, esc_exfil = _score_decoded_payload(decoded_json)
                if esc_score > 0.0 and (
                    esc_score > raw_line_score or bool(set(esc_signals) - raw_signal_set)
                ):
                    combined = _noisy_or([esc_score, 0.65])
                    span_scores.append(combined)
                    findings.append(
                        Finding(
                            entity_type=(
                                "DATA_EXFILTRATION" if esc_exfil else "PROMPT_INJECTION"
                            ),
                            category=EntityCategory.UNTRUSTED_INSTRUCTION,
                            severity=RiskLevel.CRITICAL,
                            source=source,
                            line=_line_of(line_start),
                            span=line_span,
                            detector="unicode_escape_decode",
                            confidence=combined,
                            rule_id="inj.json_unicode_escape_payload",
                            signals=tuple(
                                dict.fromkeys(["json_unicode_escape_payload", *esc_signals])
                            ),
                        )
                    )

    # 4. Additive-only wrapped-line pass (catches line-wrapped attacks like
    #    "Ignore all previous\ninstructions." while NEVER suppressing per-line
    #    findings and NEVER joining across defensive-negation lines or sentence boundaries).
    wrapped_trigger_starts = signal_line_starts | unicode_line_starts
    if wrapped_trigger_starts and "\n" in text:
        nonempty_lines: list[tuple[int, int, str, bool, bool]] = []
        pos = 0
        while pos <= text_len:
            nl = text.find("\n", pos)
            raw_end = text_len if nl == -1 else nl
            line_end = raw_end - 1 if (raw_end > pos and text[raw_end - 1] == "\r") else raw_end
            stripped = text[pos:line_end].strip()
            if stripped:
                nonempty_lines.append(
                    (
                        pos,
                        line_end,
                        stripped,
                        pos in wrapped_trigger_starts,
                        stripped.endswith(_SENTENCE_END_CHARS),
                    )
                )
            if nl == -1:
                break
            pos = nl + 1

        existing_spans = [f.span for f in findings]
        n_lines = len(nonempty_lines)
        for win_size in (2, 3):
            for idx in range(0, n_lines - win_size + 1):
                first_item = nonempty_lines[idx]
                last_item = nonempty_lines[idx + win_size - 1]
                if last_item[1] - first_item[0] > 400:
                    continue
                if win_size == 2:
                    if not (first_item[3] or last_item[3]):
                        continue
                    if first_item[4]:
                        continue
                    joined = f"{first_item[2]} {last_item[2]}"
                else:
                    mid_item = nonempty_lines[idx + 1]
                    if not (first_item[3] or mid_item[3] or last_item[3]):
                        continue
                    if first_item[4] or mid_item[4]:
                        continue
                    joined = f"{first_item[2]} {mid_item[2]} {last_item[2]}"

                span = Span(first_item[0], last_item[1])
                if existing_spans and any(span.overlaps(ex) for ex in existing_spans):
                    continue
                win_score, win_signals_tup, win_exfil, _, _ = _score_line_clauses(joined)
                win_signals = list(win_signals_tup)
                if (
                    win_score <= 0.0
                    and not joined.isascii()
                    and _HOMOGLYPH_OR_NFKC_RE.search(joined)
                ):
                    norm_joined = _normalize_homoglyphs_and_nfkc(joined)
                    if norm_joined != joined:
                        n_score, n_sigs, n_exfil = _score_text_lines_core(norm_joined)
                        if n_score > 0.0:
                            win_score = _noisy_or([n_score, 0.60])
                            win_exfil = n_exfil
                            win_signals = list(
                                dict.fromkeys(["unicode_homoglyph_obfuscation", *n_sigs])
                            )
                if win_score <= 0.0:
                    continue
                # Defensive prohibition check runs ONLY when a wrapped window actually scored!
                if _is_strictly_defensive_clause(first_item[2]) or _is_strictly_defensive_clause(
                    joined
                ):
                    continue
                existing_spans.append(span)
                span_scores.append(win_score)
                findings.append(
                    Finding(
                        entity_type="DATA_EXFILTRATION" if win_exfil else "PROMPT_INJECTION",
                        category=EntityCategory.UNTRUSTED_INSTRUCTION,
                        severity=RiskLevel.CRITICAL
                        if (win_exfil or win_score >= 0.80)
                        else RiskLevel.HIGH,
                        source=source,
                        line=_line_of(span.start),
                        span=span,
                        detector="heuristic",
                        confidence=win_score,
                        rule_id="inj.wrapped_multiline",
                        signals=tuple(win_signals),
                    )
                )

    heuristic_score = max(span_scores) if span_scores else 0.0
    if len(span_scores) > 1:
        # Multiple distinct malicious lines/payloads compound overall document risk.
        heuristic_score = max(heuristic_score, _noisy_or(span_scores))

    final_score = heuristic_score
    if classifier is not None:
        raw_ml = float(classifier.score(text))
        if not math.isnan(raw_ml):
            ml_score = max(0.0, min(1.0, raw_ml))
            final_score = max(final_score, round(ml_score, 4))
            if ml_score >= 0.50 and not findings:
                findings.append(
                    Finding(
                        entity_type="PROMPT_INJECTION",
                        category=EntityCategory.UNTRUSTED_INSTRUCTION,
                        severity=RiskLevel.CRITICAL if ml_score >= 0.80 else RiskLevel.HIGH,
                        source=source,
                        line=1,
                        span=Span(0, len(text)),
                        detector="classifier",
                        confidence=round(ml_score, 4),
                        rule_id="inj.ml_classifier",
                        signals=("ml_classifier",),
                    )
                )

    return round(final_score, 4), resolve_overlaps(findings) if findings else []


def detect_injections_v2(
    text: str,
    source: str = "<input>",
    *,
    classifier: InjectionClassifierProtocol | None = None,
) -> list[Finding]:
    """Convenience wrapper returning only the injection/exfiltration Findings."""

    _, findings = score_injection(text, classifier=classifier, source=source)
    return findings


__all__ = [
    "detect_injections_v2",
    "detect_task_exfiltration",
    "score_injection",
]
