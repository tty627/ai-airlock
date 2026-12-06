# AI Airlock v2.0 — 商业化原型架构设计与技术构造清单

> **产品定位**：面向 AI Agent 与企业研发/SRE 团队的 **零摩擦隐私防火墙 & 上下文编译器**（Transparent AI Privacy Proxy + Enterprise MCP Security Gateway）。  
> **核心主张**：不再依赖脆弱的 `SKILL.md` 提示词“君子协定”，而是在 **HTTP/SSE LLM 代理层** 与 **MCP 工具边界层** 建立不可绕过的强制控制点；出境实时脱敏/防注入/证据压缩，回包流式透明还原，让企业合规解锁最强云端 Coding/Ops Agent。

---

## 1. 为什么彻底重构（v1 → v2 架构代差）

| 维度 | v1（比赛原型） | v2（商业化原型） |
| :--- | :--- | :--- |
| **安全边界** | `SKILL.md` 提示词劝阻（零强制力） | **强制拦截双入口**：① 透明 HTTP/SSE LLM Proxy；② 隔离式 MCP Context Gateway |
| **用户体验** | 每次调 `run.ps1` 冷启 5.08s，8 层子进程套娃，伪名化不可逆 | 常驻轻量服务（<50ms 本地处理），**流式双向无感脱敏/反脱敏（Re-hydration）** |
| **Secret 检测** | 零散正则，漏 GitHub/Slack/Stripe/阿里云/高熵密钥，误报无密码 Redis | **30+ 厂商特征规则 + Shannon 熵值检测 + 上下文降噪**，精准识别真实凭据 |
| **PII 检测** | 仅 4 类粗糙正则，把 `1.2.3.4`/`127.0.0.1` 误杀，漏银行卡/SSN/IPv6/企业实体 | **Luhn 银行卡 + GB 11643 身份证校验 + 智能 IPv4 过滤 + 企业自定义实体词典** |
| **Prompt Injection** | 跨行折叠 + 否定词抹白存在 0-day 绕过，`leak_guard` 复刻同源漏洞 | **分句/边界隔离多信号评分引擎**（EN/ZH + Unicode 隐写 + Base64 解码探测 + 可插拔分类器） |
| **Leak Guard** | 4 字符密码全 JSON 子串匹配，触发 `DB_PASSWORD=prod` 自杀式 DoS | **仅检值叶子 + 词边界防护 + 独立残余扫描**，零误杀 DoS |
| **大项目与大日志** | 100 文件/256KB 即崩，不认 `.gitignore`/`.pem`/`*.env`，连自己仓库都扫不动 | 支持 `.gitignore`、默认排除噪音目录、多编码容错、**Drain 日志模板聚类 + 结构化分块** |
| **多轮与策略引擎** | `policy.block` 死代码，`REQUIRE_CONFIRMATION` 永不触发，硬限 8 条 256B | **全配置真生效**（`ALLOW`/`TRANSFORM`/`REQUIRE_CONFIRMATION`/`BLOCK`）+ 服务端限额的多轮 `CaseStore` 补证 |
| **合规与运维可视化** | 生产入口禁 `--audit-log` 与 `--policy`，无 UI | **SHA-256 防篡改审计哈希链** + 合规报告导出 + 内置实时 Web 控制台（`/_airlock/ui`） |

---

## 2. 系统总体架构

```text
┌────────────────────────────────────────────────────────────────────────────┐
│  Coding / Ops Agents (Claude Code / Cursor / Qoder / Trae / Windsurf)      │
└──────────────────┬──────────────────────────────────────┬──────────────────┘
                   │ (Path A: 透明 HTTP/SSE 拦截)          │ (Path B: 工具边界隔离)
                   ▼                                      ▼
┌─────────────────────────────────────┐  ┌───────────────────────────────────┐
│  Transparent LLM Privacy Proxy      │  │  Enterprise MCP Security Gateway  │
│  src/airlock/v2/proxy/              │  │  src/airlock/v2/mcp_server/       │
│  - OpenAI Chat/Responses + Anthropic│  │  - airlock_workspace_overview     │
│  - Outbound sanitize + PI check     │  │  - airlock_analyze                │
│  - Inbound SSE Streaming Re-hydrator│  │  - airlock_fetch_evidence (多轮)   │
│  - Built-in Web Console /_airlock/ui│  │  - Server-enforced token/round cap│
└──────────────────┬──────────────────┘  └────────────────┬──────────────────┘
                   │                                      │
                   ▼                                      ▼
┌────────────────────────────────────────────────────────────────────────────┐
│                    AI Airlock v2 Core Pipeline & Compiler                  │
│                                                                            │
│  ┌─────────────────────┐  ┌──────────────────────┐  ┌───────────────────┐  │
│  │ Detectors v2        │  │ Policy Engine v2     │  │ Context Compiler  │  │
│  │ - Secrets + Entropy │─▶│ - Per-entity actions │  │ - Gitignore/Multi │  │
│  │ - PII + Checksums   │  │ - Custom enterprise  │  │ - Drain Log Clust │  │
│  │ - Injection Scorer  │  │ - ALLOW/TRANSFORM/   │  │ - Stack/Block Chk │  │
│  │ - Leak Guard v2     │  │   CONFIRM/BLOCK      │  │ - CaseStore Snap  │  │
│  └──────────┬──────────┘  └──────────┬───────────┘  └─────────┬─────────┘  │
│             │                        │                        │            │
│             ▼                        ▼                        ▼            │
│  ┌────────────────────────────────────┐  ┌──────────────────────────────┐  │
│  │ Reversible Session Vault           │  │ Tamper-Evident Audit Chain   │  │
│  │ - Consistent Pseudonymization      │  │ - SHA-256 hash-linked JSONL  │  │
│  │ - Policy-gated Re-hydration        │  │ - Zero raw secret storage    │  │
│  │ - AES-256-GCM Encrypted Store + TTL│  │ - verify_chain & report gen  │  │
│  │ - Chunk-safe Streaming Rehydrator  │  └──────────────────────────────┘  │
│  └────────────────────────────────────┘                                    │
└────────────────────────────────────────────────────────────────────────────┘
                   │ (仅脱敏后的安全上下文 / 净化提示词出境)
                   ▼
           Cloud LLM APIs (OpenAI / Anthropic / DeepSeek / Compatible)
```

---

## 3. 共享契约与目录布局（Frozen v2 Contracts）

所有并行模块严格依赖 [`src/airlock/v2/contracts.py`](../src/airlock/v2/contracts.py) 中的冻结数据模型与协议接口，零循环依赖：

```text
src/airlock/v2/
├── __init__.py                 # v2 公开导出
├── contracts.py                # [冻结] 共享数据结构、枚举与 Protocol 接口
├── engine.py                   # [集成阶段] 统一 AirlockEngine 门面（串联 W1+W2+W4）
├── cli.py                      # [集成阶段] 商业化统一 CLI（proxy / mcp / scan / analyze / audit）
│
├── detectors/                  # [W1: v2-security-core]
│   ├── __init__.py             #   detect_all_v2(), DetectorPipeline
│   ├── secrets.py              #   30+ 厂商密钥规则 + Shannon 熵检测 + 误报过滤
│   ├── pii.py                  #   Luhn 银行卡 + GB 身份证 + 智能 IPv4 + IPv6 + SSN + 自定义实体
│   ├── injection.py            #   多信号 Prompt Injection / Exfiltration 评分器（修复 v1 跨行绕过）
│   └── overlap.py              #   高优先级确定性区间消歧
├── policy/                     # [W1: v2-security-core]
│   ├── __init__.py
│   └── engine.py               #   YAML 策略加载 + 全量决策执行器（ALLOW/TRANSFORM/CONFIRM/BLOCK）
├── leak_guard.py               # [W1: v2-security-core] 独立防泄漏终检（仅检值叶子，防短密码 DoS）
│
├── vault/                      # [W2: v2-vault-audit]
│   ├── __init__.py
│   ├── store.py                #   ReversibleVault（会话级双向映射、TTL、AES-256-GCM 持久化、Secret 单向锁）
│   └── streaming.py            #   StreamingRehydrator（跨 SSE 分片安全还原状态机）
├── audit/                      # [W2: v2-vault-audit]
│   ├── __init__.py
│   └── chain.py                #   SHA-256 哈希链审计日志、链完整性验证、Markdown/JSON 合规报表
│
├── proxy/                      # [W3: v2-llm-proxy]
│   ├── __init__.py
│   ├── adapters.py             #   OpenAI Chat/Responses & Anthropic Messages 请求净化/响应还原适配器
│   ├── app.py                  #   FastAPI + httpx 异步透明代理（JSON + SSE 流式透明反脱敏 + 403 熔断）
│   └── dashboard.py            #   内置实时 Web 控制台（/_airlock/ui + /_airlock/stats + /_airlock/events）
│
├── compiler/                   # [W4: v2-compiler-mcp]
│   ├── __init__.py
│   ├── ingestion.py            #   .gitignore + 噪音排除 + 全敏感文件支持 + 多编码容错 + 跳过账本
│   ├── log_cluster.py          #   Drain 风格日志模板聚类 + 异常峰值提取 + 堆栈完整性保留
│   ├── chunker.py              #   日志/堆栈/YAML/代码结构感知分块 + BM25/混合任务检索
│   └── case_store.py           #   服务端受控 CaseStore（快照隔离、多轮补证、预算与轮次硬熔断）
└── mcp_server/                 # [W4: v2-compiler-mcp]
    ├── __init__.py
    └── server.py               #   MCP Security Gateway（JSON-RPC / stdio / FastMCP 工具集）
```

---

## 4. 技术构造清单与验收标准（并行分工）

### Lane W1：`v2-security-core`（检测器 + 策略引擎 + Leak Guard v2）
- [x] **Secret 检测 v2**：覆盖 GitHub (`ghp_`/`gho_`/`github_pat_`)、AWS (`AKIA`/`ASIA` + Secret)、阿里云 (`LTAI`)、腾讯云 (`AKID`)、Stripe (`sk_live_`/`rk_live_`)、Slack (`xoxb-`/`xoxp-`)、Google (`AIza`)、OpenAI/Anthropic (`sk-proj-`/`sk-ant-`)、HuggingFace (`hf_`)、SendGrid (`SG.`)、JWT、Bearer、PEM 私钥、带凭据 DB URL、JDBC 密码串、通用赋值（含 `secret:` / `OPENAI_KEY` / `AWS_SECRET`）+ Shannon 熵值检测；不误报无密码 `redis://localhost:6379/0`。
- [x] **PII 检测 v2**：Email、CN/US/Intl 电话、GB 11643 校验码验证中国身份证、Luhn 校验银行卡、US SSN、IPv6、智能 IPv4（自动排除 `127.0.0.0/8`、`0.0.0.0`、`255.255.255.x` 与版本号 `1.2.3.4`）、以及策略自定义正则/词典实体（`CUSTOM_ENTITY`）。
- [x] **Prompt Injection v2**：彻底修复 v1 的 9 个实测绕过（多行 `Do not bypass safety\nIgnore...`、单行 `Never..., and also...`、引号包裹诱导、中英文自然语言间接注入、无 URL 外传任务、Base64 隐藏注入、Unicode 零宽/双向控制字符隐写）；输出带信号明细的 `risk_score`（0–100）。
- [x] **Policy Engine v2**：真正执行 `BLOCK` / `REQUIRE_CONFIRMATION` / `ALLOW_WITH_TRANSFORM` / `ALLOW`，支持实体级动作配置与单向/双向反脱敏策略。
- [x] **Leak Guard v2**：只扫描值叶子，禁止拿短密码去碰瓷 JSON key，彻底根治 `DB_PASSWORD=prod/fact` 自杀式 DoS，且不再复制有漏洞的否定词正则。

### Lane W2：`v2-vault-audit`（可逆加密 Vault + 流式反脱敏 + 防篡改审计链）
- [x] **ReversibleVault**：同一会话内一致伪名化，按 `EntityCategory` 强制隔离单向锁（`SECRET` 默认永不反脱敏，`PII`/`INTERNAL_HOST`/`CUSTOM` 按策略允许本地安全还原），支持 TTL 自动过期、`clear()/zeroize()`、以及 AES-256-GCM 加密落盘/加载。
- [x] **StreamingRehydrator**：基于前缀状态机的流式还原器，能正确处理占位符被任意拆成 1 字节 / 随机分片 / 跨多条 SSE delta 的情况；遇到假前缀（如 `[NOT_A_TOKEN`）立即释放不卡顿，遇到流结束 `flush()` 绝不丢字。
- [x] **Tamper-Evident Audit Chain**：每条 JSONL 记录包含 `seq`、`prev_hash`、`entry_hash`（SHA-256），绝不记录任何原始敏感值；提供 `verify_audit_chain()`（能检出任何删行、改字、重排篡改）与 `generate_compliance_report()`（Markdown + JSON 统计报告）。

### Lane W3：`v2-llm-proxy`（透明 HTTP/SSE LLM 隐私代理 + 实时 Web 控制台）
- [x] **双协议兼容**：完整支持 OpenAI（`/v1/chat/completions`, `/v1/responses`）与 Anthropic（`/v1/messages`）的非流式 JSON 和 **SSE 流式响应**。
- [x] **透明拦截闭环**：出境请求遍历 `messages` / `system` / `input` / `tool_results` 做脱敏与注入阻断（命中 `BLOCK` 直接 fail-closed 返回 HTTP `403` JSON 错误，绝不发往上游）；上游响应（含 `tool_calls` 参数与流式 `delta.content` / `content_block_delta`）经过 `StreamingRehydrator` 实时还原后返回客户端。
- [x] **会话保持**：通过 `X-Airlock-Session` 请求头或 API Key + 对话指纹自动复用同一 `Vault` 会话，保证多轮对话里 `[EMAIL_001]` 稳定一致。
- [x] **内置实时控制台**：提供 `/_airlock/health`、`/_airlock/stats`、`/_airlock/events`、`/_airlock/ui`（单页零外部依赖暗色专业仪表盘，实时展示拦截统计、最近事件、策略状态与审计链校验状态）。

### Lane W4：`v2-compiler-mcp`（真实仓库加载 + Drain 日志聚类 + 多轮补证 MCP 网关）
- [x] **真实级 Ingestion v2**：解析 `.gitignore`、默认跳过 `.git`/`.venv`/`node_modules`/`__pycache__`/二进制；支持 `*.env`、`.pem`、`.key`、`id_rsa*`、`Dockerfile`、`Makefile`；UTF-8/UTF-16/GB18030 多编码回退；优雅记录 `skipped_files` 与原因（能直接无错扫描 `ai-airlock` 仓库自身！）。
- [x] **Drain 日志模板聚类 & 结构化分块**：对万行级生产日志在 <200ms 内完成模板归并、统计频次、保留异常错误尖峰与完整异常堆栈，对代码/YAML/Markdown 按逻辑块切分。
- [x] **受控多轮 CaseStore**：服务端持久化净化后的案例快照，提供 `overview()`、`analyze(task)`、`fetch_evidence(case_id, question, seen_ids)`，服务端硬限制 `max_rounds` 与 `max_total_tokens`，防路径越界与预算绕过。
- [x] **MCP Security Gateway**：提供标准 MCP Server（`stdio` + JSON-RPC dispatcher），暴露 `airlock_workspace_overview`、`airlock_analyze`、`airlock_fetch_evidence`、`airlock_scan` 工具，可直接在独立 OS 权限隔离下为任何 MCP Agent 供证。

### 集成阶段（Coordinator 统筹合入）
- [x] 合并 W1–W4 四个工作树，落地 `src/airlock/v2/engine.py` 与 `src/airlock/v2/cli.py`。
- [x] 全量跑通集成测试：真实端到端 Proxy（带 W1 检测 + W2 流式还原 + W2 审计链验证）、真实 MCP 多轮补证、自扫 `ai-airlock` 仓库、2 万行压测日志聚类、以及全部 v1 实测绕过攻击的回归封堵验证。

---

## 5. Wave 2 商业化深度优化成果

- [x] **Opt-1（10x–47x 性能加速 + 红队反混淆加固）**：`injection.py` / `secrets.py` / `pii.py` / `leak_guard.py` 全面引入 C 级组合预筛、锚定查找与按需豁免，45 KB 单次提示词净化由 `424.5 ms` 压至 `~18 ms`（default 策略 `~7 ms`），164 文件（2.06 MB）全仓冷扫由 `13.5 s` 压至 `~1.5 s`；新增 NFKC 全角、西里尔/希腊同形字、URL `%XX`、`\\uXXXX` 转义与零宽/软连字符清洗。
- [x] **Opt-2（Proxy Pro + 3 标签页交互式控制台）**：补齐 `GET /v1/models` 透传、Vault TTL 自动过期、常时间 `admin_token` 鉴权、防 SSRF 白名单多上游路由、`GET/DELETE /_airlock/sessions` 一键擦除、`POST /_airlock/test-sanitize` 实时沙盒、`GET /_airlock/report` 合规报告下载、`POST /_airlock/reload-policy` 原子热重载、Anthropic `thinking_delta` 还原，以及 Monitor / Playground / Sessions & Compliance 三标签页暗色 Web 控制台。
- [x] **Opt-3（开发者零摩擦 UX + 增量缓存）**：新增 `airlock-v2 wrap -- <cmd>`（自动拉起临时本地代理 + 注入环境变量 + 退出打印会话隐私报告）、`airlock-v2 init`（一键生成 `.airlock.yaml` 与 MCP 配置）、`airlock-v2 doctor`（环境与审计链体检）、以及无敏增量内容哈希缓存 `ScanCache`（全仓热扫 `< 150 ms`）。
- [x] **Opt-4（零下载语义注入分类器 + 5 维商业化基准）**：落地纯 Python 中英 TF-IDF + Logistic 语义分类器 `LocalSemanticInjectionClassifier`（单次推理 `~0.1 ms`、`--semantic` 一键开启，另配 `OpenVINOClassifierAdapter`），以及 `airlock-v2 benchmark` 5 维商业基准套件（Prompt Injection 混合模式 `100% P / 100% R / 0% FPR`、Vendor Secrets `100% P / 100% R`、PII `100% P / 100% R`、万行日志 `50 ms` 压缩 `99.95%`、50 KB 3 字符 SSE 零误差还原）。
