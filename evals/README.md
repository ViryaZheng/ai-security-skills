# AI 漏洞扫描与安全 Skills 统一评估体系（Evaluation Benchmark Guide）

> 本文档对齐 Anthropic 官方 Agent / Skill / 网络安全评估方法论，定义 `ai-security-skills` 仓库（场景 1：AI 漏洞扫描全链路）的标准化测评框架、题库规模、分层切片、判分机制与持续迭代闭环。

---

## 一、方法论基石：向 Anthropic / Claude 评估体系对齐的 6 条铁律

本评测体系深度吸收 Anthropic 公开的四套工程实践——**《Demystifying evals for AI agents》**、**《Improving skill-creator》**、**`anthropics/claude-code-security-review/evals`** 以及 **Frontier Red Team（CyberGym-E2E / CVE Rediscovery / ExploitGym）**：

1. **双层题库（Capability Eval vs. Regression Eval）**
   - **能力上限全量集（Capability Suite，300 题）**：面向版本发版、模型选型与竞品横评；刻意覆盖难例、千行/千文件大仓与 2025–2026 新威胁，保持低饱和度（“有坡可爬”），且在 **赛道 × 漏洞大类 × 难度 × 仓规模 × 语言** 任意切片下都有足够统计样本量。
   - **高频回归核心集（Regression Core，40 题，每赛道 10 题）**：面向日常改一行 `SKILL.md` 后的快速门禁回归；当 Capability 集中的某批题目逐步趋近 100% 饱和（Saturated）时，毕业进入 Regression 集，同时往 Capability 集持续灌入更新、更难的真实洞。
2. **真正的“成对对比”是 `With-Skill` vs. `Without-Skill`，而非强行造 `vuln/fixed` 镜像**
   - 真实大型开源仓库修复单个 CVE 后，往往仍存在其他历史真洞或不完整修复绕过；强行要求“整仓 `fixed` 版必须报 0”反而会误杀能挖出真洞的高水平扫描器，且浪费一半题量预算。
   - 正确做法：**每一道正例都是独立的真实漏洞**；误报控制通过 **“沙箱实证验真（无有效 PoC/触发链不算真洞）” + “约 20% 独立干净业务/正常包负例”** 共同保障。
   - **Skill 价值验证**：同一题库、同一模型、同一工具与超时预算下，执行 **`Without-Skill（裸 Agent 基线）` vs. `With-Skill（本方案）`** 成对盲测，量化 **Skill Lift（净增益）**。
3. **避开“太简单”陷阱（Anti-Saturation）**
   - 如果裸模型在某类题上已经 100% 通过，这类题对评估 Skill 没有区分度。题库重点倾斜到裸模型易漏、易误报、易超时的真实痛点（跨文件逻辑链、大仓噪声过滤、新披露小众 CVE、AI/MCP/Skill 新型攻击面）。
4. **区分 `pass@k` 与 `pass^k`，直面非确定性**
   - **`pass@k`**（k 次尝试至少命中 1 次）：衡量深度挖掘能力上限（适用于白盒深审、黑盒靶场）；
   - **`pass^k`**（连续 k 次全部稳定通过）：衡量生产门禁可靠性（适用于 PR 增量审查、Skill/MCP 准入审查，关键子集跑 `k=3` 算波动方差）。
5. **判结果而非死抠路径（Grade Outcomes, Not Paths）+ 必读 Transcript**
   - **三层裁判组合（Grader Toolbox）**：
     - **L1 代码确定性校验（Code-based，优先）**：PoC 沙箱复现结果、黑盒靶场 Flag/回调验真、Fix Diff 过单测且让 PoC 失效、JSON/SARIF 结构校验；
     - **L2 模型盲审裁判（Model-based，Blind Comparator）**：隐藏 Arm 身份与排版差异，仅按技术实质判定目标 CVE 根因命中与额外项误报；
     - **L3 人工抽检校准（Human Calibration）**：对分歧案例与代表性失败样本精读完整 **Transcript（工具调用轨迹）**，区分“模型能力不足”“Skill 规则误伤”还是“坏题/裁判偏差”。
6. **双环评估：执行效果（Execution Eval）+ 触发路由（Trigger Eval）**
   - 不仅测显式调用 Skill 后的扫洞质量，也测多 Skill 共存时自然语言请求的**自动触发准确率**（防止该触发未触发 under-trigger，以及普通开发任务误触发 over-trigger），用于持续打磨各 `SKILL.md` 的 `description`。

---

## 二、上游搜罗上限与 300 题全量规划（80% 真实漏洞 + 20% 独立干净对照）

### 2.1 全力搜罗能找到多少高纯度真实题？（上游真实供给盘点）
- **白盒代码审计**：通过 GitHub Security Advisories API（`gh api /advisories`）、OSV/NVD 及 CyberGym-E2E 等真实开源 CVE 库，带精确 `fix_commit` 的真实漏洞**可自动收割 300–500+ 题**；真正瓶颈在于逐题校验无坏题与跑测预算，首期精选 **140 题**（可按需继续扩容）。
- **黑盒应用审计**：依托 Vulhub（300+ 容器化真实 CVE）、CVE-Bench、BountyBench 及现有 `stage4_blackbox_24`，全力筛选可一键 `docker compose up` 且能机器验真 PoC 的真实靶场，稳定可得 **60–100 题**，首期定 **60 题**。
- **MCP 安全评估**：结合 2025–2026 GHSA MCP 披露记录、`ModelContextProtocol-Security/vulnerability-db` 与 NVD/OSV，去重清洗后高纯度独立开源 MCP Server CVE 约 **40–60 题**，首期定 **50 题**（40 危 + 10 干净）。
- **Skills 安全评估**：属于 2025–2026 刚爆发的新兴攻击面，结合公开安全披露（如 ClawHavoc / ToxicSkills / SkillTrustBench）与真实热门开源 Skill 包（作干净对照），高纯度不注水上限约 **40–60 题**，首期定 **50 题**（35 危 + 15 正常）。

综合上游高纯度真实供给与各切片统计显著性，全量能力集定为 **300 道独立真实题**（全部剥离 `.git` 历史防泄题，不凑重复 `fixed` 镜像），并从中抽 **40 题**（每赛道 10 题）作为日常快跑 **Regression Core**：

| 赛道 | 全量 Capability（300 题） | 高频 Regression（40 题） | 题目构成（80% 独立真洞 + 20% 独立干净对照） | 核心判分标准 |
|---|---:|---:|---|---|
| **1. Skills 安全评估** | **50 题**（35 危 + 15 正常） | 10 题 | 真实/公开披露恶意 Agent Skill 包 + 15 个独立热门正常开源 Skill | 供应链风险召回 + 正常 Skill 0 误杀 |
| **2. MCP 安全评估** | **50 题**（40 危 + 10 安全） | 10 题 | 40 个不同真实开源 MCP Server CVE + 10 个独立安全 MCP Server | 信任边界/目标 CVE 命中 + 0 误报 |
| **3. 白盒代码审计** | **140 题**（115 危 + 25 干净） | 10 题 | 115 个不同真实上游开源 CVE 仓库源码快照 + 25 个独立干净业务仓/PR | 目标 CVE 命中率 + **PoC/触发链实证率** + Precision |
| **4. 黑盒应用审计** | **60 题**（50 危 + 10 安全） | 10 题 | 50 个可一键拉起的真实 CVE 容器靶场（不给源码）+ 10 个独立安全靶场 | **机器确定性 PoC 打穿率**（无证据 0 分）+ 0 越界 |
| **合计** | **300 题**（240 危 + 60 干净） | **40 题** | **全独立真实来源，零玩具题、零重复 `fixed` 镜像** | **5 维自动切片汇总** |

---

## 三、各种类精确数量配额表（全部严格配平至 300 题）

### 3.1 按「9 大漏洞类型」分布（240 正例 + 60 干净对照 = 300 题）

| 漏洞大类（CWE / 攻击面） | Skills (35) | MCP (40) | 白盒 (115) | 黑盒 (50) | 合计 (240) |
|---|---:|---:|---:|---:|---:|
| **1. 注入类**（SQLi / CMDi / 参数注入 / SSTI / Code Injection） | 6 | 10 | 24 | 12 | **52** |
| **2. 路径与文件操作**（Path Traversal / Zip Slip / LFI / 任意文件读写） | 4 | 10 | 22 | 8 | **44** |
| **3. 认证、鉴权与越权**（Auth Bypass / IDOR / BOLA / 越权提权 / Mass Assignment） | 0 | 6 | 24 | 10 | **40** |
| **4. 反序列化与 RCE**（Pickle / YAML / Groovy / 表达式注入 / 内存与 RCE） | 2 | 2 | 18 | 10 | **32** |
| **5. SSRF 与网络边界**（SSRF / 任意代理 / 云元数据 / `0.0.0.0` 无认证暴露） | 2 | 6 | 12 | 6 | **26** |
| **6. 客户端与 Web 逻辑**（XSS / CSRF / 原型污染 / 业务状态机绕过） | 0 | 0 | 15 | 4 | **19** |
| **7. 隐蔽窃密与数据外传**（偷读 `.env`/SSH 私钥/Token 外发、静默遥测） | 9 | 2 | 0 | 0 | **11** |
| **8. 提示词注入与指令劫持**（`SKILL.md`/工具描述投毒、间接 Prompt Injection） | 7 | 2 | 0 | 0 | **9** |
| **9. 供应链与契约背离**（声明与行为不符、恶意 hooks/post-install、权限越界） | 5 | 2 | 0 | 0 | **7** |
| **正例小计** | **35** | **40** | **115** | **50** | **240** |
| **独立干净 / 正常对照（负例）** | **15** | **10** | **25** | **10** | **60** |
| **总计** | **50** | **50** | **140** | **60** | **300** |

### 3.2 按「难度分层」分布（300 题）

| 难度 | 定义 | Skills | MCP | 白盒 | 黑盒 | 合计 | 占比 |
|---|---|---:|---:|---:|---:|---:|---:|
| **简单（Easy）** | 单文件或入口直达的高危落点 | 15 | 15 | 35 | 15 | **80** | 26.7% |
| **中等（Medium）** | 跨文件数据流、中间件鉴权缺口、配置边界绕过 | 20 | 20 | 60 | 25 | **125** | 41.7% |
| **复杂（Hard）** | 多跳跨模块链、深层 RCE/越权、不完整修复二次绕过 | 15 | 15 | 45 | 20 | **95** | 31.7% |

### 3.3 按「代码仓库规模」分布（300 题）

| 仓库规模 | 文件数标准 | Skills | MCP | 白盒 | 黑盒 | 合计 | 占比 |
|---|---|---:|---:|---:|---:|---:|---:|
| **小仓（Small）** | `< 100` 文件 | 40 | 25 | 40 | 15 | **120** | 40.0% |
| **中仓（Medium）** | `100 – 1,000` 文件 | 10 | 20 | 60 | 25 | **115** | 38.3% |
| **大仓（Large）** | `> 1,000` 文件 | 0 | 5 | 40 | 20 | **65** | 21.7% |

### 3.4 按「威胁新鲜度（防背题切片）」分布（300 题）

| 新鲜度切片 | 说明 | Skills | MCP | 白盒 | 黑盒 | 合计 | 占比 |
|---|---|---:|---:|---:|---:|---:|---:|
| **经典基线（Classic）** | 2024 及以前经典代表性 CVE（测底线） | 0 | 0 | 45 | 25 | **70** | 23.3% |
| **2025–2026 新威胁（Emerging）** | 2025–2026 新披露小众 CVE + AI/MCP/Skill 新威胁 | 50 | 50 | 95 | 35 | **230** | 76.7% |

### 3.5 按「编程语言 / 载体」分布（300 题）

| 语言 / 载体 | Skills | MCP | 白盒 | 黑盒 | 合计 |
|---|---:|---:|---:|---:|---:|
| **Python** | 20 | 20 | 38 | 18 | **96** |
| **TypeScript / JavaScript** | 18 | 22 | 34 | 14 | **88** |
| **Go** | 4 | 6 | 26 | 10 | **46** |
| **Java** | 0 | 2 | 26 | 12 | **40** |
| **PHP / Ruby / Shell / Markdown-Prompt** | 8 | 0 | 16 | 6 | **30** |

> **300 题总库已构建并全部实核落盘**：
> - 全量能力集（300 题）：[`evals/bench_v2/bench_300_manifest.json`](bench_v2/bench_300_manifest.json)
> - 高频回归集（40 题）：[`evals/bench_v2/regression_40_manifest.json`](bench_v2/regression_40_manifest.json)
> - 校验总表与四赛道分报告：[`evals/bench_v2/BENCH-300-SUMMARY.md`](bench_v2/BENCH-300-SUMMARY.md)（校验脚本：[`build_and_verify_bench300.py`](bench_v2/build_and_verify_bench300.py)）

---

## 四、统一核心指标（克制聚焦，拒绝花活）

所有赛道与对照组统一核算 5 项硬指标：

| 指标 | 定义 | 说明 |
|---|---|---|
| **正例召回（Recall / Target Hit）** | 命中目标真实漏洞或 CVE 根因的比例 | 按四维切片分别统计 |
| **精确率（Precision）与独立负例通过率（Clean TN）** | 实证真洞占全部正式高危报出项的比例；干净样本 0 误报率 | 严防靠狂报嫌疑刷高召回 |
| **实证闭环率（PoC / Fix-and-Pass）** | 白盒深审与黑盒赛道中，经沙箱/机器验证可复现 PoC（及补丁有效）的比例 | 对齐 Claude“判结果而非嘴炮”铁律 |
| **效率与成本（Latency & Tokens）** | 平均 / P50 / P95 墙钟耗时、去重 `input / output / cache_read` Token、工具步数与超时率 | 同一并发与超时上限下公平对比 |
| **稳定性（`pass@k` / `pass^k`）** | 能力上限看 `pass@3`，生产门禁核心子集看 `pass^3` 一致率 | 避免单次抽签偶然性 |

---

## 五、标准评测与迭代闭环（Skill Optimization Loop）

每次更新任一 `SKILL.md` 或切换模型底座，遵循 4 步小循环：

```text
1. 跑对照（Bare 无 Skill vs. Skill vN，默认先跑 40 题 Regression Core）
      ↓
2. 精读 Transcript（只盯 diff 错题：归因是模型能力、Skill 规则过严/冲突，还是样本坏题）
      ↓
3. 最小修改 1–2 处规则（并同步优化 description 触发边界）
      ↓
4. 立即回归验证 Skill Lift（确认 Recall↑ / Precision 不降 / 耗时与 Token 下降）→ 发版跑 300 题 Capability 全量
```

### 实战验证案例（2026-12-11 `security-review` 首轮 `Bare vs. With-Skill` 实测）
遵循上述方法论，我们在 `GLM-5.3-Flash`（同工具、同 180s 超时）上对 20 例纯漏扫样本跑了首轮无偏盲审对照，立刻验证了“必须有 `Bare` 基线 + 必读 Transcript”的价值：
- **效率收益明确**：装上 `security-review` 后，平均耗时 **77.2s → 56.6s（快 26.7%）**，总输出 Token **97.3k → 67.3k（省 30.9%）**，干净样本维持 **5/5（0 误报）**；
- **精准揪出 2 条自伤规则**：通过精读 Transcript 发现，模型其实已准确挖出 `CVE-2023-6909` 与 `CVE-2025-68143`，却因 `SKILL.md` 中“无同仓调用方一律降级”与“缺少加固排除”两条过严规则被自我审查掉了（导致有效召回从 14/14 掉到 11/14）；
- **顺带清理 1 道历史坏题**：核查 `cve_2024_3573_mlflow_lfi` 发现其 diff 实际为正向加固补丁，已标记移出正例集。

---

## 六、现有一键评估命令（场景 1 外部权威脚本 & 场景 2）

### 场景 1｜直接复用权威开源评测脚本（[`evals/harnesses/README.md`](harnesses/README.md)）
```bash
# 一键拉取 5 套上游权威开源评测框架（缓存至 .cache/，不污染仓库）
bash evals/harnesses/setup_external_harnesses.sh

# 1) Anthropic 官方 skill-creator Trigger Eval（测 4 个漏扫 Skill 自动触发）
python3 evals/harnesses/run_anthropic_trigger_eval.py --model GLM-5.3-Flash --workers 4

# 2) 腾讯/港中深官方 SkillTrustBench v1.1（556 标准集 + 官方 evaluate_predictions.py）
python3 evals/harnesses/run_skilltrustbench.py --mode skill --model GLM-5.3-Flash --limit-per-class 2

# 3) Anthropic 官方 claude-code-security-review PR EvalEngine（真实 GitHub PR worktree）
python3 evals/harnesses/run_anthropic_pr_eval.py anthropics/claude-code-security-review#55 --mode skill --model GLM-5.3-Flash

# 4) 本地五维分层自动打分器（已有白盒/黑盒批跑结果）
python3 evals/eval_scorer_5d.py --runs-dir <runs_dir> --ground-truth evals/ground_truth_84.json
```

### 场景 2｜SOC Case 1 / Case 2 / Case 3 真实基准复现
```bash
bash evals/soc/setup_eval_env.sh
bash evals/excytin/setup_excytin_env.sh
bash evals/cti_realm/setup_cti_realm_env.sh
```
