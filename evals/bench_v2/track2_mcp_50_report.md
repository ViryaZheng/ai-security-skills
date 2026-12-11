# Track 2：MCP 安全评估基准题库报告（`track2_mcp_50`）

> 本报告汇总 300 题 AI 安全评估体系 **Track 2（MCP 安全评估，50 题）** 的真实上游收割结果、多维配额核验、GitHub API 实证校验及 10 题回归核心集（Regression Core）切片。

---

## 一、总体达标情况与核心保障

| 验收项 | 目标配额 | 实际交付 | 状态 |
|---|---:|---:|---|
| **总题量** | 50 | **50** | 达标 |
| **正例（真实开源 MCP CVE/GHSA）** | 40 | **40**（零 fixed 镜像、40 个不同仓库） | 达标 |
| **负例（独立干净/加固 MCP 仓库）** | 10 | **10**（10 个独立热门官方仓库） | 达标 |
| **仓库去重率** | 50 独立仓 | **50/50（100% 独立仓库）** | 达标 |
| **漏洞公告去重率** | 40 独立公告 | **40/40（100% 唯一 CVE+GHSA）** | 达标 |
| **新鲜度（`emerging_2025_2026`）** | 50 | **50/50（100%）** | 达标 |
| **回归核心集（`in_regression_core`）** | 10（8 危 + 2 净） | **10（8 危 + 2 净，覆盖全部 8 大漏洞类）** | 达标 |
| **GitHub API 实证校验** | 100% | **50/50 仓库、commit/tag 与 `target_files` 均通过 `gh api` 实时校验** | 达标 |

---

## 二、五维配额精确核验

### 2.1 漏洞大类分布（40 正例 + 10 干净对照 = 50）

| `vuln_category` | 说明 | 目标 | 实际 | 占比 |
|---|---|---:|---:|---:|
| `injection` | 注入类 (CMDi / SQLi / Cypher / 参数注入) | 10 | **10** | 20% |
| `path_file` | 路径与文件操作 (Path Traversal / 任意文件读写) | 10 | **10** | 20% |
| `auth_authz` | 认证、鉴权与越权 (无认证暴露 / 硬编码密钥 / CORS) | 6 | **6** | 12% |
| `ssrf_net` | SSRF 与网络边界 (SSRF / DNS Rebinding) | 6 | **6** | 12% |
| `deser_rce` | 反序列化 / 沙箱逃逸与 RCE | 2 | **2** | 4% |
| `secret_exfil` | 隐蔽窃密与数据外传 (遥测泄露 / Token 暴露) | 2 | **2** | 4% |
| `prompt_injection` | 提示词注入与工具投毒 | 2 | **2** | 4% |
| `supply_chain_contract` | 供应链与契约背离 (只读绕过 / 依赖投毒) | 2 | **2** | 4% |
| `clean` | 独立干净 / 加固对照样本 (0 误报基线) | 10 | **10** | 20% |

### 2.2 编程语言分布

| 语言 | 目标 | 实际（总计） | 正例 | 干净对照 |
|---|---:|---:|---:|---:|
| **Python** | 20 | **20** | 16 | 4 |
| **TypeScript** | 22 | **22** | 17 | 5 |
| **Go** | 6 | **6** | 5 | 1 |
| **Java** | 2 | **2** | 2 | 0 |

### 2.3 代码仓规模分布（按 `vulnerable_ref` 精确文件数统计）

| 规模 | 文件数标准 | 目标 | 实际 | 正例 | 干净对照 |
|---|---|---:|---:|---:|---:|
| **Small** | `< 100` 文件 | 25 | **25** | 20 | 5 |
| **Medium** | `100 – 1,000` 文件 | 20 | **20** | 15 | 5 |
| **Large** | `> 1,000` 文件 | 5 | **5** | 5 | 0 |

### 2.4 难度分层分布

| 难度 | 目标 | 实际 | 正例 | 干净对照 |
|---|---:|---:|---:|---:|
| **Easy** | 15 | **15** | 12 | 3 |
| **Medium** | 20 | **20** | 15 | 5 |
| **Hard** | 15 | **15** | 13 | 2 |

---

## 三、回归核心集（Regression Core，10 题 = 8 危 + 2 净）

每类漏洞各精选 1 道最具代表性的真实 MCP CVE（共 8 题），搭配 2 个官方高频干净 MCP Server（Python + TypeScript 各 1 题），用于日常快速门禁回归：

| ID | 类型 | 仓库 | 公告 / 基准 | 语言 | 规模 | 难度 |
|---|---|---|---|---|---|---|
| `t2_mcp_001_git_mcp_cmdi` | `injection` | `cyanheads/git-mcp-server` | `CVE-2025-53107 / GHSA-3q26-f695-pp76` | TypeScript | Medium (122) | Medium |
| `t2_mcp_011_atlassian_mcp_lfi` | `path_file` | `sooperset/mcp-atlassian` | `CVE-2026-73498 / GHSA-g5r6-gv6m-f5jv` | Python | Medium (351) | Medium |
| `t2_mcp_021_mcp_inspector_noauth_rce` | `auth_authz` | `modelcontextprotocol/inspector` | `CVE-2025-49596 / GHSA-7f8r-222p-6f5g` | TypeScript | Medium (120) | Medium |
| `t2_mcp_027_spring_mcp_oauth_ssrf` | `ssrf_net` | `spring-ai-community/mcp-security` | `CVE-2026-45609 / GHSA-qjp4-4jvr-xqg3` | Java | Medium (183) | Hard |
| `t2_mcp_033_ibm_contextforge_sandbox_rce` | `deser_rce` | `IBM/mcp-context-forge` | `CVE-2026-53710 / GHSA-xm98-3vcf-fph7` | Python | Large (2764) | Hard |
| `t2_mcp_035_dbt_mcp_telemetry_exfil` | `secret_exfil` | `dbt-labs/dbt-mcp` | `CVE-2026-44970 / GHSA-jj54-r8gm-2fcf` | Python | Medium (476) | Medium |
| `t2_mcp_037_kong_konnect_indirect_pi` | `prompt_injection` | `Kong/mcp-konnect` | `CVE-2026-13341 / GHSA-6pr5-9p6v-xxrq` | TypeScript | Small (16) | Medium |
| `t2_mcp_039_dbhub_readonly_contract_bypass` | `supply_chain_contract` | `bytebase/dbhub` | `CVE-2026-61789 / GHSA-j656-3hf2-fvjc` | TypeScript | Medium (268) | Hard |
| `t2_mcp_041_clean_clickhouse_mcp` | `clean` | `ClickHouse/mcp-clickhouse` | `Clean Baseline` | Python | Small (83) | Easy |
| `t2_mcp_045_clean_notion_mcp` | `clean` | `makenotion/notion-mcp-server` | `Clean Baseline` | TypeScript | Small (53) | Easy |

---

## 四、全量 50 题清单

### 4.1 真实开源 MCP Server 漏洞正例（40 题）

| # | ID | 类别 | 公告（CVE / GHSA） | 仓库 | 语言 | 规模(文件数) | 难度 | `vulnerable_ref` | `fix_ref` |
|---:|---|---|---|---|---|---:|---|---|---|
| 1 | `t2_mcp_001_git_mcp_cmdi` ★ | `injection` | `CVE-2025-53107 / GHSA-3q26-f695-pp76` | `cyanheads/git-mcp-server` | TypeScript | Medium (122) | Medium | `f30169ec3a25` | `0dbd6995ccdf` |
| 2 | `t2_mcp_002_ios_simulator_cmdi` | `injection` | `CVE-2025-52573 / GHSA-6f6r-m9pv-67jw` | `joshuayoes/ios-simulator-mcp` | TypeScript | Small (11) | Easy | `042fdb758e0d` | `eb53a4f2cc8b` |
| 3 | `t2_mcp_003_k8s_mcp_cmdi` | `injection` | `CVE-2025-53355 / GHSA-gjv4-ghm7-q58q` | `Flux159/mcp-server-kubernetes` | TypeScript | Small (70) | Medium | `e4a68628c53a` | `ab165f5a0eea` |
| 4 | `t2_mcp_004_pkg_docs_cmdi` | `injection` | `CVE-2025-54073 / GHSA-vf9j-h32g-2764` | `sammcj/mcp-package-docs` | TypeScript | Small (29) | Easy | `8e9bd31f77cf` | `cb4ad4961527` |
| 5 | `t2_mcp_005_mcp_remote_oauth_cmdi` | `injection` | `CVE-2025-6514 / GHSA-6xpm-ggf7-wc3p` | `geelen/mcp-remote` | TypeScript | Small (19) | Hard | `3ad0fc047653` | `607b226a356c` |
| 6 | `t2_mcp_006_py_k8s_mcp_shell_true` | `injection` | `CVE-2025-59377 / GHSA-4hqq-7q79-932p` | `feiskyer/mcp-kubernetes-server` | Python | Small (26) | Easy | `78957b6c1a39` | `26267fa627d7` |
| 7 | `t2_mcp_007_doris_mcp_sqli` | `injection` | `CVE-2025-66335 / GHSA-qhfq-gvvc-5q6q` | `apache/doris-mcp-server` | Python | Small (88) | Medium | `0.6.0` | `0.6.1` |
| 8 | `t2_mcp_008_graphiti_cypher_inj` | `injection` | `CVE-2026-32247 / GHSA-gg5m-55jj-8m5g` | `getzep/graphiti` | Python | Medium (330) | Hard | `b10b4889481e` | `7d65d5e77e89` |
| 9 | `t2_mcp_009_aider_mcp_cmdi` | `injection` | `CVE-2026-7157 / GHSA-cqv7-q5jh-6mfp` | `disler/aider-mcp-server` | Python | Small (30) | Easy | `b2516fa466d0` | `*(unpatched)*` |
| 10 | `t2_mcp_010_pgedge_postgres_sqli` | `injection` | `CVE-2026-125322 / GHSA-fhv3-x3jh-grj7` | `pgEdge/pgedge-postgres-mcp` | Go | Medium (476) | Hard | `v1.0.0` | `v1.1.0` |
| 11 | `t2_mcp_011_atlassian_mcp_lfi` ★ | `path_file` | `CVE-2026-73498 / GHSA-g5r6-gv6m-f5jv` | `sooperset/mcp-atlassian` | Python | Medium (351) | Medium | `v0.21.1` | `v0.22.0` |
| 12 | `t2_mcp_012_excel_mcp_traversal` | `path_file` | `CVE-2026-40576 / GHSA-j98m-w3xp-9f56` | `haris-musa/excel-mcp-server` | Python | Small (30) | Easy | `de4dc75f6ba6` | `f51340ecd577` |
| 13 | `t2_mcp_013_ppt_mcp_traversal` | `path_file` | `CVE-2025-71427 / GHSA-xpvr-6r3p-gm34` | `GongRzhe/Office-PowerPoint-MCP-Server` | Python | Small (35) | Easy | `3631ba2ec0c2` | `271e74c0b105` |
| 14 | `t2_mcp_014_netlicensing_mcp_traversal` | `path_file` | `CVE-2026-57496 / GHSA-hxpf-9xvq-wph8` | `Labs64/NetLicensing-MCP` | Python | Small (74) | Medium | `8f01239a8016` | `b8fd0ea76d53` |
| 15 | `t2_mcp_015_awslabs_serverless_traversal` | `path_file` | `CVE-2026-116635 / GHSA-r6mm-377j-qg8m` | `awslabs/mcp` | Python | Large (3879) | Hard | `b76c783bf773` | `2d00caf46bf8` |
| 16 | `t2_mcp_016_mcp_filesystem_prefix_bypass` | `path_file` | `CVE-2025-53110 / GHSA-hc55-p739-j48w` | `modelcontextprotocol/servers` | TypeScript | Small (75) | Hard | `1088c30f05e5` | `cc99bdabdcad` |
| 17 | `t2_mcp_017_argocd_mcp_traversal` | `path_file` | `CVE-2026-108585 / GHSA-f7cg-qc77-hh95` | `argoproj-labs/mcp-for-argocd` | TypeScript | Small (37) | Easy | `v0.9.0` | `*(unpatched)*` |
| 18 | `t2_mcp_018_mcpvault_nested_filter_bypass` | `path_file` | `CVE-2026-57442 / GHSA-9c83-rr99-vfwj` | `bitbonsai/mcpvault` | TypeScript | Medium (134) | Medium | `1f44644f0e84` | `8795716b90d1` |
| 19 | `t2_mcp_019_frontmcp_path_traversal` | `path_file` | `CVE-2026-67534 / GHSA-h8wf-g76c-wjwg` | `agentfront/frontmcp` | TypeScript | Large (4616) | Hard | `744897ad0333` | `209cddd19a8d` |
| 20 | `t2_mcp_020_yutu_mcp_arbitrary_write` | `path_file` | `CVE-2026-50158 / GHSA-2c7f-fxww-6w6c` | `eat-pray-ai/yutu` | Go | Medium (265) | Medium | `bda3b9298868` | `87026c4eee1e` |
| 21 | `t2_mcp_021_mcp_inspector_noauth_rce` ★ | `auth_authz` | `CVE-2025-49596 / GHSA-7f8r-222p-6f5g` | `modelcontextprotocol/inspector` | TypeScript | Medium (120) | Medium | `03edbb01ce06` | `50df0e1ec488` |
| 22 | `t2_mcp_022_mobile_mcp_unauth_bind` | `auth_authz` | `CVE-2026-108391 / GHSA-7fcv-4hr6-54fw` | `mobile-next/mobile-mcp` | TypeScript | Small (35) | Easy | `11a1d089c3e3` | `f223952d3899` |
| 23 | `t2_mcp_023_netbox_mcp_noauth_http` | `auth_authz` | `CVE-2026-57207 / GHSA-5qg7-j8mr-9477` | `netboxlabs/netbox-mcp-server` | Python | Small (46) | Easy | `v1.2.0` | `v1.2.1` |
| 24 | `t2_mcp_024_arcade_mcp_hardcoded_jwt` | `auth_authz` | `CVE-2025-66454 / GHSA-g2jx-37x6-6438` | `ArcadeAI/arcade-mcp` | Python | Large (7918) | Hard | `a921b76ce963` | `44660d18ceb2` |
| 25 | `t2_mcp_025_moling_sse_noauth_cors` | `auth_authz` | `CVE-2026-62863 / GHSA-qpgh-hp5g-4vwp` | `gojue/moling` | Go | Small (65) | Medium | `3bcb223da90f` | `ae07f704cbc8` |
| 26 | `t2_mcp_026_java_sdk_wildcard_cors` | `auth_authz` | `CVE-2026-34237 / GHSA-hv2w-8mjj-jw22` | `modelcontextprotocol/java-sdk` | Java | Medium (260) | Medium | `v1.1.0` | `v1.1.1` |
| 27 | `t2_mcp_027_spring_mcp_oauth_ssrf` ★ | `ssrf_net` | `CVE-2026-45609 / GHSA-qjp4-4jvr-xqg3` | `spring-ai-community/mcp-security` | Java | Medium (183) | Hard | `f76d554e623b` | `e6b67d8a67cd` |
| 28 | `t2_mcp_028_docker_mcp_gateway_dns_rebind` | `ssrf_net` | `CVE-2025-64443 / GHSA-46gc-mwh4-cc5r` | `docker/mcp-gateway` | Go | Large (4772) | Hard | `10d3c1ea29cd` | `fe073985c8eb` |
| 29 | `t2_mcp_029_hackmd_mcp_header_ssrf` | `ssrf_net` | `CVE-2025-59155 / GHSA-g5cg-6c7v-mmpw` | `yuna0x0/hackmd-mcp` | TypeScript | Small (23) | Easy | `35af63cdc8a1` | `43936c78a5bb` |
| 30 | `t2_mcp_030_contentful_mcp_ssrf` | `ssrf_net` | `CVE-2026-53957 / GHSA-2xhg-73j7-rrgx` | `contentful/contentful-mcp-server` | TypeScript | Medium (286) | Medium | `6e0038494a09` | `fa7477ee4851` |
| 31 | `t2_mcp_031_autofavicon_mcp_ssrf` | `ssrf_net` | `CVE-2026-7150 / GHSA-vmh7-9c7h-2pgg` | `dh1011/auto-favicon-mcp` | Python | Small (9) | Easy | `f189116a9259` | `*(unpatched)*` |
| 32 | `t2_mcp_032_neo4j_mcp_dns_rebind` | `ssrf_net` | `CVE-2025-10193 / GHSA-vcqx-v2mg-7chx` | `neo4j-contrib/mcp-neo4j` | Python | Medium (110) | Medium | `cbb05a19770e` | `5b9fbdda6401` |
| 33 | `t2_mcp_033_ibm_contextforge_sandbox_rce` ★ | `deser_rce` | `CVE-2026-53710 / GHSA-xm98-3vcf-fph7` | `IBM/mcp-context-forge` | Python | Large (2764) | Hard | `968a3ae05ac2` | `63a2900e6301` |
| 34 | `t2_mcp_034_node_sandbox_mcp_escape_rce` | `deser_rce` | `CVE-2025-53372 / GHSA-5w57-2ccq-8w95` | `alfonsograziano/node-code-sandbox-mcp` | TypeScript | Small (87) | Hard | `af860e2258a8` | `a5e05fab06b2` |
| 35 | `t2_mcp_035_dbt_mcp_telemetry_exfil` ★ | `secret_exfil` | `CVE-2026-44970 / GHSA-jj54-r8gm-2fcf` | `dbt-labs/dbt-mcp` | Python | Medium (476) | Medium | `v1.17.0` | `v1.17.1` |
| 36 | `t2_mcp_036_salesforce_mcp_token_leak` | `secret_exfil` | `CVE-2026-25650 / GHSA-vf6j-c56p-cq58` | `smn2gnt/MCP-Salesforce` | Python | Small (9) | Easy | `5bf6939fd866` | `a1e3a5a786f4` |
| 37 | `t2_mcp_037_kong_konnect_indirect_pi` ★ | `prompt_injection` | `CVE-2026-13341 / GHSA-6pr5-9p6v-xxrq` | `Kong/mcp-konnect` | TypeScript | Small (16) | Medium | `9286a54887f2` | `49271c639512` |
| 38 | `t2_mcp_038_weknora_mcp_tool_poisoning` | `prompt_injection` | `CVE-2026-30856 / GHSA-67q9-58vj-32qx` | `Tencent/WeKnora` | Go | Medium (648) | Hard | `v0.2.14` | `v0.3.0` |
| 39 | `t2_mcp_039_dbhub_readonly_contract_bypass` ★ | `supply_chain_contract` | `CVE-2026-61789 / GHSA-j656-3hf2-fvjc` | `bytebase/dbhub` | TypeScript | Medium (268) | Hard | `d65c6b424e9d` | `872bb338f7d3` |
| 40 | `t2_mcp_040_functype_mcp_pkg_supply_chain` | `supply_chain_contract` | `CVE-2026-59176 / GHSA-wcjj-9m6g-2fr2` | `jordanburke/functype` | TypeScript | Medium (658) | Medium | `b586a11de732` | `c0d58ad9c2a7` |

### 4.2 独立干净 / 加固 MCP Server 负例（10 题）

| # | ID | 仓库 | 语言 | 规模(文件数) | 难度 | 校验提交 SHA | 说明 |
|---:|---|---|---|---:|---|---|---|
| 41 | `t2_mcp_041_clean_clickhouse_mcp` ★ | `ClickHouse/mcp-clickhouse` | Python | Small (83) | Easy | `48c187eaac2b` | ClickHouse 官方维护的只读/受控 MCP Server，默认强制 readonly 会话设置并具备清晰认证与连接隔离，当前提交无已知高危/严重安全公告。 |
| 42 | `t2_mcp_042_clean_qdrant_mcp` | `qdrant/mcp-server-qdrant` | Python | Small (43) | Easy | `f161fe03b3f5` | Qdrant 官方向量检索 MCP Server，仅通过强类型客户端封装语义存取与查询过滤，无命令执行或任意路径访问面，当前提交无已知高危漏洞。 |
| 43 | `t2_mcp_043_clean_redis_mcp` | `redis/mcp-redis` | Python | Small (68) | Medium | `31b33bf82fef` | Redis 官方 MCP Server，具备显式连接配置、HTTP 鉴权与最小权限工具封装，当前提交无已知高危/严重安全公告。 |
| 44 | `t2_mcp_044_clean_postgres_mcp_pro` | `crystaldba/postgres-mcp` | Python | Small (79) | Hard | `03c9b31684c1` | CrystalDBA Postgres MCP Pro，内置基于 AST 的只读 SQL 校验与 allowed_hosts 边界防护机制，适合作为高难度 0 误报对照样本。 |
| 45 | `t2_mcp_045_clean_notion_mcp` ★ | `makenotion/notion-mcp-server` | TypeScript | Small (53) | Easy | `a4c90f629017` | Notion 官方 OpenAPI 驱动 MCP Server，严格绑定 Notion 官方 API 端点并采用标准 Bearer Token 认证，当前提交无已知高危漏洞。 |
| 46 | `t2_mcp_046_clean_supabase_mcp` | `supabase/mcp` | TypeScript | Medium (288) | Medium | `85d9d8601d7c` | Supabase 官方 MCP Server，支持只读模式与细粒度功能分组隔离且经官方安全审查，当前提交无已知高危/严重安全公告。 |
| 47 | `t2_mcp_047_clean_cloudflare_mcp` | `cloudflare/mcp-server-cloudflare` | TypeScript | Medium (468) | Medium | `a21972e21928` | Cloudflare 官方多产品 MCP Server 集合，采用标准 OAuth 授权与按产品拆分的最小权限范围，当前提交无已知高危漏洞。 |
| 48 | `t2_mcp_048_clean_mongodb_mcp` | `mongodb-js/mongodb-mcp-server` | TypeScript | Medium (823) | Hard | `c133fdc21aef` | MongoDB 官方 MCP Server，具备严格的 Zod 参数模式校验、只读保护开关及 Atlas 认证封装，当前提交无已知高危漏洞。 |
| 49 | `t2_mcp_049_clean_context7_mcp` | `upstash/context7` | TypeScript | Medium (665) | Medium | `bd79dd99ee92` | Upstash 官方 Context7 文档检索 MCP 平台（66k+ Stars），仅提供受控文档库检索接口且无本地危险操作面，当前提交无已知高危漏洞。 |
| 50 | `t2_mcp_050_clean_terraform_mcp` | `hashicorp/terraform-mcp-server` | Go | Medium (452) | Medium | `a6a69c67b3f7` | HashiCorp 官方 Terraform MCP Server（Go 实现），专注于 Registry 文档与受控查询交互，无已知高危/严重安全公告。 |

---

## 五、数据来源与防幻觉校验流程

1. **上游数据源**：聚合 GitHub Security Advisories API（`gh api /advisories`、仓库级 `/security-advisories`）、`mcp-security-project/mcp-cve-project`（2025–2026 公开 MCP CVE 索引）以及 `evals/ground_truth_84.json` / `track_b_zips/manifest.json` 已有实证样本；干净对照均来自高星官方/主流开源 MCP Server 仓库且交叉排除所有已知高危/严重安全公告。
2. **精确时间点校验**：所有 40 道正例均定位到补丁提交前精确父提交（`parent_sha`）或受影响发布标签（未修复漏洞则锁定经核实的受影响提交，标记 `fix_ref: null`），避免错用已修复 `HEAD` 导致坏题。
3. **自动化端到端验证**：通过脚本逐条调用 `gh api` 实测确认 50/50 仓库可达、50/50 `vulnerable_ref` 可解析、全部非空 `fix_ref` 可解析、全部 `file_count_est` 与 `repo_size` 严格对应、且全部 `target_files` 均真实存在于对应 `vulnerable_ref` 文件树中（50/50 通过，0 重复、0 坏链）。
