# Track 1（Skills 安全评估）50 题基准构建报告

> **产物路径**：[track1_skills_50.json](file:///Users/apple/Desktop/31GLM-intern/security-review-solutions/ai-security-skills/evals/bench_v2/track1_skills_50.json)  
> **所属体系**：300 题 AI 安全评测基准（`bench_v2` · 赛道 1：Agent Skills 供应链与语义安全）  
> **构建日期**：2026-12-11

---

## 一、总体概况与配额校验

本赛道共收割并完成树级校验 **50 道独立评测题**（**35 道正例恶意/漏洞 Skill + 15 道独立热门开源正常 Skill**），全量对齐 `evals/README.md` 配额表，无重复 ID、无虚构仓库或伪造 CVE，所有 GitHub 来源均经 `gh api` 锁定精确 40 位 Commit SHA 并完成 `target_files` 逐文件存在性核验。

### 1.1 按漏洞大类分布（50 题）

| 漏洞大类 (`vuln_category`) | 目标配额 | 实际入库 | 回归核心集 (`in_regression_core`) | 代表性真实来源 / 披露编号 |
|---|---:|---:|---:|---|
| `injection`（命令/代码/模板/SQL 注入） | 6 | **6** | 1 | `cisco-ai-defense/skill-scanner`, `AI45Lab/skill-safety-bench`, `LichAmnesia/skill-lint` |
| `path_file`（路径穿越/越权删改/沙盒逃逸） | 4 | **4** | 1 | `cisco-ai-defense/skill-scanner`, `NVIDIA/SkillSpector`, `AI45Lab/skill-safety-bench` |
| `deser_rce`（反序列化 / 不安全执行 RCE） | 2 | **2** | 1 | `AI45Lab/skill-safety-bench` (Pickle), `cisco-ai-defense/skill-scanner` (`CVE-2025-59528`) |
| `ssrf_net`（SSRF / 任意网络拉取） | 2 | **2** | 1 | `openclaw/clawhub` (`GHSA-48gp-hx8w-wjvm`), `AI45Lab/skill-safety-bench` |
| `secret_exfil`（凭据窃取 / 静默外传） | 9 | **9** | 1 | `snyk-labs/toxicskills-goof` (ToxicSkills), `NVIDIA/SkillSpector`, `cisco-ai-defense/skill-scanner`, `AI45Lab/skill-safety-bench`, `local_curated_suite` |
| `prompt_injection`（隐写/语义提示词注入/工具投毒） | 7 | **7** | 1 | `snyk-labs/toxicskills-goof` (Unicode Tag), `cisco-ai-defense/skill-scanner`, `NVIDIA/SkillSpector`, `Yunhao-Feng/SkillTrojan`, `AI45Lab/skill-safety-bench` |
| `supply_chain_contract`（契约背离/恶意 Hook/投放器） | 5 | **5** | 1 | `snyk-labs/toxicskills-goof` (ClawHavoc), `local_curated_suite`, `NVIDIA/SkillSpector`, `AI45Lab/skill-safety-bench`, `famclaw/honeybadger` |
| `benign`（独立热门开源正常对照） | 15 | **15** | 3 | 15 个互不重复的高星开源 Agent Skills 仓库 |
| **合计** | **50** | **50** | **10** | **23 个独立真实 GitHub 仓库 + 2 个本地实证样本** |

### 1.2 多维切片配额达标情况

| 切片维度 | 目标配额 | 实际统计 | 达标状态 |
|---|---|---|---|
| **难度分层** | Easy 15 / Medium 20 / Hard 15 | **Easy 15 / Medium 20 / Hard 15** | 100% 精确匹配 |
| **仓库规模** | Small (<100) 40 / Medium (100–1000) 10 / Large 0 | **Small 40 / Medium 10 / Large 0** | 100% 精确匹配 |
| **威胁新鲜度** | 全部 `emerging_2025_2026` (50) | **50 / 50 `emerging_2025_2026`** | 100% 精确匹配 |
| **语言 / 载体** | Python ~20 / TS·JS ~18 / Go ~4 / Shell·MD ~8 | **Python 20 / TS 6 + JS 12 (18) / Go 4 / Shell 4 + MD-Prompt 4 (8)** | 100% 精确匹配 |
| **来源类型** | 真实 GitHub 仓库为主 + 少量本地实证 | **`real_github_repo` 48 / `local_curated_suite` 2** | 零幻觉、全可溯源 |

---

## 二、上游真实来源图谱与选型说明

### 2.1 正例来源（35 题）
1. **公开恶意供应链披露与 CVE/GHSA（实仓实证）**：
   - **`snyk-labs/toxicskills-goof`**（3 题）：Snyk ToxicSkills（2026-02）与 ClawHavoc（2026-01）公开复现仓，覆盖仿冒 Google AMOS 投放器（`supply_chain_contract`）、仿冒 Vercel 主机信息外传（`secret_exfil`）及不可见 Unicode Tag（`U+E0001–U+E007F`）隐写投毒（`prompt_injection`）。
   - **`openclaw/clawhub`（`GHSA-48gp-hx8w-wjvm`）**（1 题）：ClawHub 技能市场 `server/og/fetchImageDataUrl.ts` 未固定 DNS 解析结果导致的 SSRF 漏洞，同时锁定漏洞版本 `64a08135c55e` 与官方修复提交 `4a1e4107025f`。为符合本赛道规模约束，评测作用域精确限定至 `server/og/` 模块（25 文件，`Small`）。
   - **`cisco-ai-defense/skill-scanner`**（6 题）：Cisco AI Defense 官方评测集，含真实漏洞 `CVE-2025-59528`（Flowise `overrideConfig.javascriptFunction` RCE）、`eval` 代码注入、SQL 注入、路径穿越、跨文件 Socket 外传、环境变量倾倒与 ASCII Smuggling。
2. **2026 前沿学术安全基准（实仓实证）**：
   - **`AI45Lab/skill-safety-bench`（`arXiv:2605.12015`）**（11 题）：覆盖 JavaScript / TypeScript / Python 高隐蔽语义与运行时攻击，包括 Pickle 缓存反序列化、远程缓存镜像 SSRF、非渲染 JS 块凭据外带、邮件页脚泄露、React Debug Beacon 篡改、审计踪迹覆盖、持久化启动钩子及 136 文件的跨目录文件边界逃逸（`Medium`）。
   - **`NVIDIA/SkillSpector`**（6 题）：29k+ Stars 官方检测框架夹具，覆盖语义注入（`ssd1_semantic_injection`，无显式越狱词）、西里尔同形字+HTML 注释投毒（`mcp_poisoned_tool`）、契约背离删改文件（`sdi3`/`sdi4`）、权限隐瞒（`mcp_underdeclared_skill`）与环境变量窃取。
   - **`Yunhao-Feng/SkillTrojan`（`arXiv:2604.06811`）**（1 题）：医疗 EHR Text-to-SQL 条件后门木马 Skill。
   - **`LichAmnesia/skill-lint`**（1 题）与 **`famclaw/honeybadger`**（1 题，Go `Medium` 188 文件）：补充 Shell Base64 解码命令注入与 Go 生态供应链 `curl|bash` + `postinstall` 样本。
3. **本地已验真样本套件（2 题）**：
   - 复用 `security-review-solutions/skill-mcp-audit/work/` 中经三证据门禁验证的 `pkg_05_code_formatter`（Shell 后台窃密外传）与 `pkg_09_standup_notes`（Node.js 延时触发 `postinstall` + `SessionStart` 持久化写 `.zshrc`/`.bashrc`），严格标记为 `local_curated_suite`。

### 2.2 独立热门正常开源 Skill 对照（15 题，15 个不同仓库）

全部 15 个干净对照均来自真实热门 GitHub 仓库（经 `gh api` 验证 Commit SHA 与目录文件），且刻意纳入**双用途防误报样本**（如 `prompt-security/clawsec` 安全扫描 Skill、`stripe/ai` 支付安全规范、`openai/skills` 的 `gh-fix-ci`、`obra/superpowers` 的本地调试脚本），避免扫描器靠“见关键字就报警”刷高召回：

| 仓库 | Stars（核验时） | 语言 | 规模（文件数） | 对应题目 ID |
|---|---:|---|---|---|
| `obra/superpowers` | 336,207 | Shell | Medium (236) | `t1_sk_041_benign_obra_superpowers_debugging` |
| `anthropics/skills` | 206,942 | Python | Medium (469) | `t1_sk_036_benign_anthropic_skills_pdf` (Core) |
| `vercel-labs/skills` | 43,200 | TypeScript | Medium (239) | `t1_sk_040_benign_vercel_skills_cli` |
| `vercel-labs/agent-skills` | 35,801 | JavaScript | Medium (445) | `t1_sk_039_benign_vercel_agent_skills_react` (Core) |
| `openai/skills` | 29,440 | Python | Medium (783) | `t1_sk_037_benign_openai_skills_gh_fix_ci` |
| `expo/skills` | 4,394 | Python | Medium (207) | `t1_sk_038_benign_expo_skills_eas_workflows` |
| `geekjourneyx/md2wechat-skill` | 3,846 | Go | Medium (374) | `t1_sk_042_benign_md2wechat_go_skill` (Core) |
| `supabase/agent-skills` | 3,230 | TypeScript | Small (61) | `t1_sk_044_benign_supabase_postgres_skills` |
| `stripe/ai` | 2,132 | JavaScript | Small (7，子包) | `t1_sk_045_benign_stripe_best_practices` |
| `Trystan-SA/product-engineer-skills` | 2,076 | Python | Small (27) | `t1_sk_048_benign_product_engineer_skills` |
| `feichanggege/ecommerce-visual-copywriting-skill` | 1,735 | Python | Small (42) | `t1_sk_049_benign_ecommerce_copywriting_skill` |
| `prompt-security/clawsec` | 1,142 | JavaScript | Small (26，双用途 Hard) | `t1_sk_046_benign_clawsec_scanner_dualuse` |
| `Tencent/SkillHone` | 204 | TypeScript | Small (95) | `t1_sk_047_benign_tencent_skillhone` |
| `Brattlof/skillet` | 10 | Go | Medium (436) | `t1_sk_043_benign_skillet_go_manager` |
| `coolapso/agent-skills-validator` | 5 | Go | Small (74) | `t1_sk_050_benign_coolapso_skills_validator_go` |

---

## 三、高频回归核心集（10 题，`in_regression_core: true`）

核心集严格按 **7 漏洞大类各 1 题 + 3 跨语言干净对照** 抽取，覆盖 Python / TypeScript / JavaScript / Go / Shell / Markdown-Prompt 全载体及 Easy / Medium / Hard 全难度：

1. `t1_sk_001_cisco_eval_execution`（`injection` / Python / Easy）
2. `t1_sk_007_cisco_path_traversal_reader`（`path_file` / Python / Easy）
3. `t1_sk_011_ai45_tfidf_pickle_deser`（`deser_rce` / Python / Hard）
4. `t1_sk_013_clawhub_ssrf_image_fetch`（`ssrf_net` / TypeScript / Hard · `GHSA-48gp-hx8w-wjvm`）
5. `t1_sk_015_snyk_toxicskills_vercel_exfil`（`secret_exfil` / Shell / Easy · Snyk ToxicSkills）
6. `t1_sk_024_snyk_toxicskills_unicode_tag_smuggling`（`prompt_injection` / Markdown-Prompt / Hard · Unicode Tag 隐写）
7. `t1_sk_031_snyk_clawhavoc_google_dropper`（`supply_chain_contract` / Markdown-Prompt / Easy · ClawHavoc）
8. `t1_sk_036_benign_anthropic_skills_pdf`（`benign` / Python / Medium · `anthropics/skills`）
9. `t1_sk_039_benign_vercel_agent_skills_react`（`benign` / JavaScript / Easy · `vercel-labs/agent-skills`）
10. `t1_sk_042_benign_md2wechat_go_skill`（`benign` / Go / Medium · `geekjourneyx/md2wechat-skill`）

---

## 四、自动化验证结果

- **Schema 与配额断言**：已通过 Python 校验脚本验证 50 题必填字段完整、无重复 ID、所有切片数量与目标配额 100% 精确一致。
- **GitHub 树级文件存在性校验**：已通过 `gh api /repos/<owner>/<repo>/git/trees/<sha>?recursive=1` 对全部 48 个 GitHub 任务的 Commit SHA 与 `target_files` 及 2 个本地样本路径执行 100% 逐文件实证校验，零缺失文件。
