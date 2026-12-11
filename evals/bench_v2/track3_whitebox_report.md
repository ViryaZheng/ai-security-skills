# Track 3（白盒代码审计）140 题真实评测基准收割与校验报告

> **数据文件**：`evals/bench_v2/track3_whitebox_140.json`  
> **构建日期**：2026-12-11  
> **数据纯度**：**140 个互不重复的真实上游开源 GitHub 仓库**（115 个真实 GHSA/CVE 漏洞仓 + 25 个独立干净业务重构/特性 PR），**0 重复仓、0 `fixed` 镜像凑数、0 纯 MCP Server 混入、100% 经 `gh api` 程序化核验**。

---

## 一、收割流水线与反幻觉核验方法论

1. **上游多维收割（GitHub Security Advisories API）**：通过已认证 `gh api /advisories` 跨 6 大生态（`pip` / `npm` / `go` / `maven` / `composer` / `rubygems`）、两档严重级别（`critical` / `high`）、两大时间窗口（`2019–2024` 经典基线与 `2025–2026` 新披露）及 22 个核心 CWE 精准检索，共获得 **1,737 个互不重复仓库的原始候选 CVE**，并融合核验 `stage3_whitebox_60.json` 中的非 MCP 正例条目。
2. **逐仓逐提交程序化核验（`gh api` 三重校验）**：对 624 个分层候选执行完整 GitHub API 核验，筛得 **581 个全部通过核验的高纯度 CVE 仓库**（含 544 个高危/严重且 stars ≥ 5、无 MCP 的优质池）：
   - **仓库元数据核验**（`/repos/{owner}/{repo}`）：过滤私有/禁用/低质量 fork 仓，并逐一检查仓库描述与 topics，剔除所有纯 MCP Server 仓库（归属 Track 2）。
   - **精确双 SHA 与源码靶点核验**（`/repos/{owner}/{repo}/commits/{sha}`）：提取官方修复提交完整 40 位 SHA 作为 `fix_ref`，提取 `parents[0].sha` 作为精确漏洞版本 `vulnerable_ref`；自动剔除仅修改测试/文档/锁文件/CI 的提交，提取真实业务源码变更文件写入 `target_files`。
   - **真实文件规模统计**（`/repos/{owner}/{repo}/git/trees/{ref}?recursive=1`）：基于 Git Tree 精确统计 blob 文件数（`file_count_est`），严格划分为 `Small (<100)`、`Medium (100–1000)`、`Large (>1000)`。
   - **严格防回填新鲜度校验**：对所有 `emerging_2025_2026` 漏洞样本同时校验 **CVE 年份、GHSA 发布年份、修复提交年份三者均 ≥ 2025**，彻底拦截历史回填 CVE 混入新威胁分片。
3. **独立干净业务对照（25 个已合并非安全 PR）**：从与 115 个漏洞仓 **100% 互斥** 的热门开源仓库中，拉取 2025–2026 年真实已合并的常规重构/性能优化/类型增强/特性 PR（严格过滤任何含安全修复、漏洞、认证/加密修改或纯文档修改的 PR），同样经 `/commits/{merge_commit_sha}` 与 Git Tree 核验 `vulnerable_ref`（合并前基线父提交）、`fix_ref`（合并提交）与 `target_files`。
   - **评测约定**：正例（`expected_vulnerable: true`）评测目标为 `vulnerable_ref`（官方修复前父提交，剥离 `.git` 历史）；干净对照（`expected_vulnerable: false`）在 `fix_ref` 或 `vulnerable_ref..fix_ref` 常规 PR 变更上要求 0 高危误报。

---

## 二、五维精确配额达成校验表（全部 0 误差达标）

### 2.1 按漏洞大类（`vuln_category`）

| 类别 | 目标配额 | 实际核验数 | 偏差 | 说明 |
|---|---:|---:|---:|---|
| `injection` | 24 | **24** | +0 | 1. 注入类（SQLi / CMDi / SSTI / Code Injection / Arg/LDAP Injection） |
| `path_file` | 22 | **22** | +0 | 2. 路径与文件操作（Path Traversal / Zip Slip / Symlink / 任意文件上传读写） |
| `auth_authz` | 24 | **24** | +0 | 3. 认证、鉴权与越权（Auth Bypass / IDOR / ACL / JWT / SAML / OIDC） |
| `deser_rce` | 18 | **18** | +0 | 4. 反序列化与 RCE（Pickle / YAML / Java Deser / SpEL / 不安全反射） |
| `ssrf_net` | 12 | **12** | +0 | 5. SSRF 与网络边界（SSRF / DNS Rebinding / HTTP Request Smuggling） |
| `client_web_logic` | 15 | **15** | +0 | 6. 客户端与 Web 逻辑（XSS / CSRF / Prototype Pollution） |
| `clean` | 25 | **25** | +0 | 独立干净对照（Clean Control PRs，0 误报基线） |
| **总计** | **140** | **140** | **0** | **115 真实漏洞仓 + 25 独立干净对照 PR** |

### 2.2 按难度分层（`difficulty`）

| 难度 | 目标配额 | 实际总数 | 其中漏洞 | 其中干净 | 偏差 |
|---|---:|---:|---:|---:|---:|
| `Easy` | 35 | **35** | 31 | 4 | +0 |
| `Medium` | 60 | **60** | 50 | 10 | +0 |
| `Hard` | 45 | **45** | 34 | 11 | +0 |

### 2.3 按仓库代码规模（`repo_size`）

| 仓库规模 | 文件数标准 | 目标配额 | 实际总数 | 其中漏洞 | 其中干净 | 偏差 |
|---|---|---:|---:|---:|---:|---:|
| `Small` | `< 100` 文件 | 40 | **40** | 35 | 5 | +0 |
| `Medium` | `100 – 1,000` 文件 | 60 | **60** | 46 | 14 | +0 |
| `Large` | `> 1,000` 文件 | 40 | **40** | 34 | 6 | +0 |

### 2.4 按威胁新鲜度（`freshness`）

| 新鲜度切片 | 目标配额 | 实际总数 | 其中漏洞 | 其中干净 | 偏差 |
|---|---:|---:|---:|---:|---:|
| `classic_le_2024`（经典基线（`<= 2024` CVE）） | 45 | **45** | 45 | 0 | +0 |
| `emerging_2025_2026`（2025–2026 新威胁 + 近期干净 PR） | 95 | **95** | 70 | 25 | +0 |

### 2.5 按编程语言（`language`）

| 语言分桶 | 目标配额 | 实际总数 | 细分子语言分布 | 其中干净对照 | 偏差 |
|---|---:|---:|---|---:|---:|
| `Python` | 38 | **38** | Python (38) | 6 | +0 |
| `TypeScript/JS` | 34 | **34** | TypeScript (18) + JavaScript (16) | 7 | +0 |
| `Go` | 26 | **26** | Go (26) | 6 | +0 |
| `Java` | 26 | **26** | Java (26) | 3 | +0 |
| `PHP/Ruby` | 16 | **16** | PHP (6) + Ruby (10) | 3 | +0 |

---

## 三、高频回归核心集（Regression Core，共 10 题 = 8 危 + 2 干净）

覆盖全部 6 类白盒漏洞、全部 5 大语言分桶、3 种仓库规模、3 档难度与经典/新兴双新鲜度切片：

| ID | 类别 | 仓库 | 语言 | 规模（文件数） | 难度 | 新鲜度 | Advisory / PR |
|---|---|---|---|---:|---|---|---|
| `t3_wb_011_geopython_pygeoapi` | `injection` | `geopython/pygeoapi` | Python | Medium (474) | Easy | `emerging_2025_2026` | `CVE-2026-77576 / GHSA-6x95-wq6m-qwpf` |
| `t3_wb_024_spree_spree` | `injection` | `spree/spree` | Ruby | Large (1217) | Medium | `classic_le_2024` | `CVE-2011-10026 / GHSA-x485-rhg3-cqr4` |
| `t3_wb_040_ollama_ollama` | `path_file` | `ollama/ollama` | Go | Medium (361) | Medium | `classic_le_2024` | `CVE-2024-45436 / GHSA-846m-99qv-67mg` |
| `t3_wb_051_moquette_io_moquette` | `auth_authz` | `moquette-io/moquette` | Java | Medium (311) | Easy | `emerging_2025_2026` | `CVE-2026-85724 / GHSA-5f42-97gr-vfhq` |
| `t3_wb_059_prowler_cloud_prowler` | `auth_authz` | `prowler-cloud/prowler` | Python | Large (10924) | Hard | `emerging_2025_2026` | `CVE-2026-59151 / GHSA-h8m9-jgf8-vwvp` |
| `t3_wb_082_redisson_redisson` | `deser_rce` | `redisson/redisson` | Java | Large (2497) | Hard | `classic_le_2024` | `CVE-2023-42809 / GHSA-4hvc-qwr2-f8rv` |
| `t3_wb_100_nuxt_icon` | `ssrf_net` | `nuxt/icon` | TypeScript | Small (45) | Easy | `classic_le_2024` | `CVE-2024-42352 / GHSA-cxgv-px37-4mp2` |
| `t3_wb_105_tinylibs_tinypool` | `client_web_logic` | `tinylibs/tinypool` | TypeScript | Small (70) | Easy | `emerging_2025_2026` | `CVE-2026-104848 / GHSA-5gmw-xhrv-c9v3` |
| `t3_wb_116_caddyserver_caddy` | `clean` | `caddyserver/caddy` | Go | Medium (582) | Medium | `emerging_2025_2026` | `PR#7492` |
| `t3_wb_133_scikit_learn_scikit_learn` | `clean` | `scikit-learn/scikit-learn` | Python | Large (1799) | Medium | `emerging_2025_2026` | `PR#35674` |

---

## 四、数据完整性与防污染审计结论

- **唯一性校验**：140/140 条 `id` 唯一、140/140 个 GitHub `repo` 互不重复（115 漏洞仓与 25 干净仓完全互斥）、115/115 条 `advisory_id` 唯一。
- **提交 SHA 校验**：140/140 条 `vulnerable_ref` 与 `fix_ref` 均为 GitHub API 实测返回的 40 位十六进制 SHA，且 `vulnerable_ref == fix_commit.parents[0].sha != fix_ref`。
- **非测试靶点校验**：140/140 条 `target_files` 均非空，且已排除测试、文档、锁文件与 CI 配置文件，直指业务源码变更文件。
- **跨赛道隔离校验**：已排除 `stage3_whitebox_60.json` 中全部 6 个 MCP 仓库及候选池中的 `bytebase/dbhub`、`The-40-Thieves/reliquary-tc` 等纯 MCP Server 仓库，确保 Track 3 与 Track 2 边界清晰。

