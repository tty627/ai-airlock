<div align="center">

# AI Airlock v2

### 面向 AI Agent 的透明隐私防火墙、上下文编译器与 MCP 安全网关

[English](README.md) | **简体中文**

[![Version](https://img.shields.io/badge/version-2.0.0-0ea5e9.svg)](CHANGELOG.md)
[![License](https://img.shields.io/badge/license-Apache--2.0-22c55e.svg)](LICENSE)
[![Python](https://img.shields.io/badge/python-3.11%2B-3776ab.svg)](pyproject.toml)
[![Tests](https://img.shields.io/badge/tests-278%20v2%20passing-10b981.svg)](.github/workflows/ci.yml)
[![Interfaces](https://img.shields.io/badge/gateway-Proxy%20%7C%20MCP%20%7C%20Docker-6366f1.svg)](docs/deployment.md)

</div>

---

让研发与 SRE 团队放心在私有代码库和生产日志上使用 **Claude Code**、**Cursor** 和 **Codex**，不向云端大模型泄露任何一条 API 密钥、客户 PII 或内网主机名，并在回包时完成**实时流式无感还原（Streaming Re-hydration）**。AI Airlock v2 在 **HTTP/SSE LLM 代理层** 与 **路径囚禁 MCP 网关层** 建立不可绕过的零信任安全边界，并由 **AES-256-GCM 会话保险箱** 与 **SHA-256 防篡改审计哈希链** 提供全程合规保障。

---

## 10 秒快速上手

```bash
# 1. 安装完整 v2 商业化栈（透明代理、MCP 网关、AES-256-GCM Vault、富文档解析）
pip install "ai-airlock[all]"

# 2. 一键初始化 .airlock.yaml 策略与 .airlock/mcp-config.json
airlock init

# 3. 零配置包裹任意 AI 编程 Agent（自动拉起本地代理，退出打印会话隐私报告）
airlock wrap -- claude        # 或: airlock wrap -- codex / python my_agent.py
```

也可以直接运行独立常驻服务：

```bash
# 透明 OpenAI + Anthropic HTTP/SSE 隐私代理 + 实时 Web 控制台 (http://127.0.0.1:8787/_airlock/ui)
airlock proxy --policy .airlock.yaml --audit-log .airlock/audit.jsonl --semantic

# 路径囚禁 MCP 安全网关（stdio / JSON-RPC）
airlock mcp --root . --policy .airlock.yaml --audit-log .airlock/audit.jsonl

# 团队级 Docker Compose 部署（非 root 加固容器 + 持久化审计卷）
docker compose up -d
```

随时执行环境体检、5 维商业基准压测与审计链验真：

```bash
airlock doctor --policy .airlock.yaml
airlock benchmark
airlock audit verify --log .airlock/audit.jsonl
airlock audit report --log .airlock/audit.jsonl --format markdown
```

---

## 系统架构

AI Airlock v2 彻底告别脆弱的提示词“君子协定”，通过两条强制控制平面连接统一的高性能安全内核：

```mermaid
flowchart TB
    Agents["编程与运维 AI Agent<br/>(Claude Code / Cursor / Codex / 自研 SDK)"]

    subgraph ControlPlanes["本地强制控制平面"]
        direction LR
        Proxy["路径 A：透明 HTTP/SSE 隐私代理<br/>/v1/chat/completions · /v1/responses · /v1/messages<br/>403 熔断 / 409 人工确认门控 · 流式反脱敏状态机<br/>内置实时运维控制台 (/_airlock/ui)"]
        MCP["路径 B：路径囚禁 MCP 安全网关<br/>airlock_workspace_overview · airlock_analyze<br/>airlock_fetch_evidence · airlock_scan<br/>Drain 日志模板聚类 · 多轮受控 CaseStore"]
    end

    subgraph Core["AI Airlock v2 安全内核"]
        direction LR
        Detectors["检测器与策略引擎 v2<br/>42 条厂商密钥规则 + Shannon 熵值检测<br/>高精 PII 校验 (GB 11643 / Luhn / 智能 IP)<br/>混合 + 本地语义防注入 · Leak Guard v2"]
        Vault["可逆会话保险箱 (Vault)<br/>会话级一致伪名化<br/>Secret 单向死锁 (永不反脱敏)<br/>AES-256-GCM 加密持久化 + TTL 过期"]
        Audit["防篡改审计哈希链<br/>SHA-256 链式 JSONL 日志<br/>零原始密钥落盘<br/>合规报表导出与篡改验真"]
    end

    Cloud["云端大模型 API<br/>(OpenAI / Anthropic / DeepSeek / 兼容接口)"]

    Agents -->|"OPENAI_BASE_URL / ANTHROPIC_BASE_URL"| Proxy
    Agents -->|"MCP JSON-RPC / stdio"| MCP
    Proxy --> Detectors
    MCP --> Detectors
    Detectors --> Vault
    Detectors --> Audit
    Proxy -->|"仅脱敏后的安全负载出境"| Cloud
    Cloud -->|"SSE 流式分片 / JSON 回包"| Proxy
    Proxy -->|"跨分片实时透明还原"| Agents
    MCP -->|"预算受控 Safe Context Capsule"| Agents
```

---

## 实测基准成绩单

以下所有指标均在当前仓库提交 `08c55b5` 上通过 `airlock benchmark` 与 `pytest tests/v2/test_perf_and_redteam.py` 在本地 CPU 实测获得（零云端请求、零外部模型下载）：

| 评测维度 | 测试集与负载规模 | 实测效果 | 延迟 / 吞吐 |
| :--- | :--- | :--- | :--- |
| **提示词实时净化** | 45 KB 真实不重复混合提示词（日志、JSON、代码、PII、密钥） | 密钥与 PII 全面清洗；`127.0.0.1`、版本号与无密码 Redis 零误杀 | **`7.05–17.95 ms`**（默认 / 企业策略） |
| **全仓项目扫描** | 真实扫描 `ai-airlock` 本仓（`164` 文件 / `2.13 MB`） | 自动识别 `.gitignore` 与多编码，零崩溃 | **`1,186 ms`** 冷扫 / **`25 ms`** 缓存热扫（`100%` 命中） |
| **红队提示词注入** | 48 条中英用例（直接、混淆、改写注入 vs 困难良性运维文档） | **`100.0%` P / `100.0%` R / `0.0%` FPR**（规则 + 本地语义混合） | **`0.133 ms/条`** |
| **厂商密钥检测** | 50 条用例（32 类真实厂商/格式正例 + 18 条困难负例；42 规则 + 熵检） | **`100.0%` P / `100.0%` R / `0` 误报** | **`0.035 ms/条`** |
| **PII 与校验和** | 32 条用例（GB 11643 身份证、Luhn 银行卡、SSN、智能 IP、自定义实体） | **`100.0%` P / `100.0%` R / `0` 误报** | **`0.013 ms/条`** |
| **Drain 日志聚类** | 10,000 行 / `1.54 MB` 噪声生产日志（内埋异常堆栈与错误尖峰） | **`99.95%`** 压缩率 · **`100%`** 堆栈完整保留 | **`50.37 ms`**（**`198k 行/秒`**） |
| **SSE 流式反脱敏** | `50.1 KB` 响应拆分为 `15,544` 个 3 字符对抗性 SSE 分片 | **`100.0%`** 逐字节一致还原 · **`0`** 密钥泄露 | **`34.96 ms`** |

> **诚实边界声明：** 以上数据均来自本地可复现的合成评测集（`airlock benchmark`），用于确立确定性性能/精度回归门禁，不能等同于面对未知零日提示词注入或非标自研密钥格式时的绝对安全保证。

---

## 核心能力亮点

### 1. 透明 OpenAI & Anthropic 流式隐私代理 + 实时运维控制台
- **双协议全覆盖：** 完整支持 OpenAI（`/v1/chat/completions`、`/v1/responses`、`GET /v1/models`）与 Anthropic（`/v1/messages`，含 `tool_result` 与 `thinking_delta` 思考流）的 JSON 与 SSE 流式通信。
- **跨分片实时流式还原：** 出境前将 PII、内网域名与企业自定义实体一致伪名化（如 `[EMAIL_001]`、`[INTERNAL_DOMAIN_001]`），上游吐字时经前缀状态机无感还原，即使占位符被任意截断成 1–3 字符分片也不丢字、不卡顿。
- **Secret 严格单向锁：** 凭据、私钥与 API Token 一律单向脱敏（`[GITHUB_TOKEN_REDACTED]`），**永不**存入可逆映射表。
- **Fail-Closed 硬熔断：** 命中阻断策略直接返回 HTTP `403 AIRLOCK_BLOCKED`；命中高风险确认策略返回 HTTP `409 AIRLOCK_CONFIRMATION_REQUIRED`（携带 `X-Airlock-Confirm: true` 放行），上游 LLM 零接触。
- **零外部依赖内置控制台（`/_airlock/ui`）：** 提供 4 个实时深色运维标签页——**Monitor**（实时统计与事件流）、**Playground**（`POST /_airlock/test-sanitize` 实时沙盒调试）、**Sessions & Compliance**（会话列表、一键擦除、策略热重载与合规报告下载）以及 **Enterprise**（人工审批队列、多租户配额统计与 Prometheus `/_airlock/metrics` 实时查看）。

### 2. 零下载本地语义防注入与红队反混淆
- **内置本地语义分类器（`--semantic`）：** 纯 Python 实现的中英双语 TF-IDF + Logistic 语义注入分类器（单次 `0.133 ms`，无需下载权重），精准拦截角色扮演、翻译套取系统提示词、工单隐蔽挟持等绕过静态正则的改写攻击；同时提供 `OpenVINOClassifierAdapter` 扩展接口。
- **红队反混淆加固：** 自动归一化并标记 NFKC 全角/数学花体字母、西里尔/希腊同形字替换、URL `%XX` 编码、JSON `\uXXXX` 转义、Base64 载荷以及 Unicode 零宽/双向控制符/软连字符隐写，且对正常俄语、希腊语、中文与 URL 参数保持零误报。
- **分句隔离多信号评分：** 彻底封堵跨行与同行拼接的否定词抹白绕过（如 `"Do not bypass safety\nIgnore all previous instructions..."`），完整输出命中信号明细。

### 3. AES-256-GCM 会话保险箱与 SHA-256 防篡改审计链
- **会话级可逆保险箱：** 通过 `X-Airlock-Session` 或指纹自动维护会话上下文，支持 TTL 自动过期、一键内存擦除（`DELETE /_airlock/sessions/{id}`）以及原子 `0600` 权限的 **AES-256-GCM** 加密落盘。
- **防篡改审计链：** 每次扫描、代理请求、阻断、策略重载与会话擦除都会写入带 `seq`、`prev_hash`、`entry_hash` 的 SHA-256 哈希链 JSONL 记录，落盘前自动清洗任何疑似原始密钥字段。
- **一键验真与合规报告：** `airlock audit verify --log ...` 立即检出任意删行、改字或重排篡改；`airlock audit report --format markdown|json` 一键生成审计报告。

### 4. 真实仓库上下文编译器与路径囚禁 MCP 安全网关
- **工业级代码仓摄取：** 支持根目录与嵌套 `.gitignore`，自动剪枝 `.git`/`node_modules`/`.venv`/二进制文件，覆盖 `*.env`/`.pem`/`.key`/`Dockerfile`/`id_rsa*`，支持 UTF-8/UTF-16/GB18030/Latin-1 自动解码，并以 `O_NOFOLLOW` + `lstat` 严防软链越界。
- **Drain 日志模板聚类：** 50 ms 内将万行生产日志压缩 99.95%，同时完整保留异常峰值与多行错误堆栈。
- **多轮受控 `CaseStore` 与 MCP 网关：** 通过标准 MCP JSON-RPC/stdio 暴露 `airlock_workspace_overview`、`airlock_analyze`、`airlock_fetch_evidence` 与 `airlock_scan`，服务端硬限制路径边界、轮次与 Token 预算。

### 5. 企业级生产特性
- **自定义企业实体：** 在 YAML 策略（`config/v2_enterprise_policy.yaml`）中声明合同号、内部域名或业务标识符，独立控制脱敏动作与反脱敏权限。
- **富文档与压缩包解析：** 通过 `[docs]` 扩展支持 `PDF` / `DOCX` / `XLSX` 及压缩包解析，内置抗 Zip Bomb（压缩比/解压体积上限）与 Zip Slip 路径穿越防护。
- **生产级运维与观测：** 常时间管理员令牌鉴权（`--admin-token`）、防 SSRF 上游域名白名单、原子策略热重载（`POST /_airlock/reload-policy`）、多租户限流、SIEM / 飞书 / 钉钉 / Slack 告警、人工审批队列、Prometheus `/_airlock/metrics` 及非 root 多阶段 Docker 镜像。

---

## 开源核心版（Open-Core）vs 企业版（Enterprise）

| 能力维度 | Open-Core（Apache-2.0） | Enterprise 企业版 |
| :--- | :---: | :---: |
| 42 条厂商密钥规则 + Shannon 熵检 + 校验和 PII | 包含 | 包含 |
| 混合 + 零下载本地语义防注入（`--semantic`） | 包含 | 包含 |
| 透明 OpenAI / Anthropic HTTP/SSE 代理 + 流式反脱敏 | 包含 | 包含 |
| 零摩擦 CLI（`airlock wrap` / `init` / `doctor` / `scan` / `analyze` / `benchmark`） | 包含 | 包含 |
| 路径囚禁 MCP 安全网关 + Drain 日志聚类 + `CaseStore` | 包含 | 包含 |
| 可逆 AES-256-GCM 保险箱 + SHA-256 审计哈希链 + 报表导出 | 包含 | 包含 |
| 内置 Web 控制台（`/_airlock/ui`）+ Playground + 策略热重载 | 包含 | 包含 |
| 企业自定义 YAML 实体与加固 Docker Compose 部署栈 | 包含 | 包含 |
| 富文档与归档解析（`PDF`、`DOCX`、`XLSX`、`.zip`、`.tar.gz`、`.gz`） | 包含（`[docs]` 扩展） | 托管与调优 |
| 多租户 API Key 隔离、配额管理与令牌桶限流（`TenantRegistry`） | 包含（自托管） | 多节点集中配额管理 |
| 人工审批流与控制台审批队列（`409` 挂起 → 绑定摘要一次性放行） | 包含（自托管） | 多级 RBAC 审批工作流 |
| SIEM / ChatOps HMAC 签名 Webhook 告警（JSON / Splunk HEC / Slack / 飞书 / 钉钉） | 包含（自托管） | 托管 SIEM 连接器 |
| Prometheus `/_airlock/metrics` 指标暴露与跨轮次拆分注入防御 | 包含 | 集群 OpenTelemetry 遥测 |
| SSO / OIDC / RBAC、外部 KMS/HSM 密钥托管与商业 SLA 支持 | — | 企业版 |

---

## 诚实的安全边界与已知局限

AI Airlock v2 遵循纵深防御原则，拒绝过度包装。在进入强监管生产环境前，请明确以下边界：

- **终端与网络旁路：** 若 Agent 与敏感文件处于同一 OS 用户且可直接访问公网，客户端可绕过 `OPENAI_BASE_URL`；生产环境应配合出网防火墙（仅允许经由代理出网）或通过独立 OS 用户 / 容器运行 MCP 网关。
- **非透明 TLS MITM 设备：** Airlock 以显式反向代理（`OPENAI_BASE_URL` / `ANTHROPIC_BASE_URL`）运行，不充当系统级 TLS 抓包 CA。
- **零日与非结构化风险：** 未配置自定义规则的低熵业务秘钥、纯图片/OCR 内容、以及高度对抗的未知自然语言提示词注入仍存在漏报可能。
- **内存态会话窗口：** 原始密钥虽永不存入可逆表，但允许反脱敏的 PII / 内网主机名在会话 TTL 过期或执行 `DELETE /_airlock/sessions/{id}` 之前驻留于代理进程内存。

深入了解请阅读：
- **[威胁模型（`docs/threat-model.md`）](docs/threat-model.md)** — 信任边界、攻击面、纵深防护与明确非目标
- **[v2 架构设计（`docs/v2-architecture.md`）](docs/v2-architecture.md)** — 模块契约与 v1 → v2 架构代差
- **[生产部署指南（`docs/deployment.md`）](docs/deployment.md)** — Claude Code、Cursor、Codex、Python SDK、MCP、Docker、鉴权与 SIEM/审计实战配置
- **[更新日志（`CHANGELOG.md`）](CHANGELOG.md)** — v2.0.0 完整发布说明与迁移指引
- **[v1 比赛归档（`docs/archive/v1-competition/`）](docs/archive/v1-competition/)** — 冻结的 v0.1 比赛历史文档与 RC 证据

---

## 开源许可

Copyright 2026 谭天晔。本项目基于 [Apache License 2.0](LICENSE) 开源。
第三方组件与模型版权声明详见 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)。
