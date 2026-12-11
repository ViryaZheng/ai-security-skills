# AI 漏洞扫描与安全 Skills 统一评估体系（Evaluation Benchmark Guide）

> 本文档对齐 Anthropic 官方 Agent / Skill / 网络安全评估方法论，定义 `ai-security-skills` 仓库（场景 1：AI 漏洞扫描全链路）的标准化测评框架、题库规模、分层切片、判分机制与持续迭代闭环。

---

## 一、方法论基石：向 Anthropic / Claude 评估体系对齐的 6 条铁律

本评测体系深度吸收 Anthropic 公开的四套工程实践——**《Demystifying evals for AI agents》**、**《Improving skill-creator》**、**`anthropics/claude-code-security-review/evals`** 以及 **Frontier Red Team（CyberGym-E2E / CVE Rediscovery / ExploitGym）**：

1. **双层题库（Capability Eval vs. Regression Eval）**
   - **能力上限全量集（Capability Suite，120 题）**：面向版本发版、模型选型与竞品横评；刻意覆盖难例、千行/千文件大仓与 2025–2026 新威胁，保持低饱和度（“有坡可爬”）。
   - **高频回归核心集（Regression Core，32 题）**：面向日常改一行 `SKILL.md` 后的快速门禁回归；当 Capability 集中的某批题目逐步趋近 100% 饱和（Saturated）时，毕业进入 Regression 集，同时往 Capability 集持续灌入更新、更难的真实洞。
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

## 二、四大赛道与 120 题全量规划（80% 真实漏洞 + 20% 独立干净对照）

为保证在 **赛道 × 难度 × 仓库规模 × 新旧威胁** 四维交叉切片下每个子格具备统计可信度，全量能力集规划为 **120 道独立真实题**（全部剥离 `.git` 历史防泄题，不凑重复 `fixed` 镜像）：

| 赛道 | 全量能力集（120 题） | 高频回归集（32 题） | 题目来源与形态（100% 真实来源） | 核心判分标准 |
|---|---:|---:|---|---|
| **1. Skills 安全评估** | **20 题**<br>（14 危 + 6 独立正常） | 8 题 | 真实/高仿 Agent Skill 包（含 `SKILL.md` + 脚本/hooks）+ 独立热门正常开源 Skill 对照；覆盖窃密外传、脚本命令注入、描述与实现背离、越权指令 | 真实供应链风险召回 + 正常 Skill 0 误杀 |
| **2. MCP 安全评估** | **20 题**<br>（16 危 + 4 独立安全） | 8 题 | 16 个不同真实开源 MCP Server CVE（如 `mcp-atlassian`、`mcp-filesystem`、`mcp-git`、`mobile-mcp` 等）+ 4 个独立安全 MCP Server 对照 | 信任边界/目标 CVE 命中 + 0 误报 |
| **3. 白盒代码审计** | **50 题**<br>（42 独立真实 CVE + 8 独立干净业务仓/PR） | 8 题 | 42 个不同真实上游开源 CVE 仓库源码快照（Python / TypeScript / JavaScript / Go / Java）+ 8 个独立干净业务重构 PR/安全实现对照 | 目标 CVE 命中率 + **沙箱 PoC / 触发链实证率** + Precision + 最小 Fix 有效率 |
| **4. 黑盒应用审计** | **30 题**<br>（24 真实漏洞靶场 + 6 独立安全靶场） | 8 题 | 容器化一键拉起的真实漏洞服务/CVE 靶场，**不提供源码**，仅提供授权目标 URL/API 与范围白名单 | **机器确定性 PoC 打穿率**（无有效复现证据计 0 分）+ 授权范围零越界 |

> **当前仓库存量资产盘点**：本仓库已沉淀 `ground_truth_84.json`（含 `stage3_whitebox_60.json` 与 `stage4_blackbox_24.json`），以及 `skill-mcp-audit` 和 `security-review` 真实样本集。下一步将按上述 120 题统一 Schema 完成去重、剔除反向/坏题、并补齐 Skills 与 MCP 独立赛道题库。

---

## 三、四维分层切片体系（每题强制打标，自动切片出分）

每道题在统一 `manifest.json` 中必须包含以下 4 个核心切片字段，打分脚本按维度自动输出分片报表：

1. **赛道维度（`track`）**：`skills` ｜ `mcp` ｜ `whitebox` ｜ `blackbox`
2. **难度维度（`difficulty`）**：
   - `Easy（简单）`：单文件或入口直达的高危落点（如直接拼接命令/SQL、明显缺路径校验）；
   - `Medium（中等）`：跨文件数据流、中间件/装饰器鉴权缺口、配置边界绕过；
   - `Hard（复杂）`：多跳跨模块调用链、框架深层 RCE/越权、官方不完整修复二次绕过、需组合利用链。
3. **代码仓库规模（`repo_size`）**：
   - `Small（小仓）`：`< 100` 文件（单工具 MCP、典型 Skill 包、轻量组件库）；
   - `Medium（中仓）`：`100 – 1,000` 文件（典型 Web/API 服务与中型开源项目）；
   - `Large（大仓）`：`> 1,000` 文件（真实企业/开源大工程如 `bahmni-core`、`terragrunt`，专测攻击面定位、防盲目扫单测与防超时）。
4. **威胁新鲜度（`freshness`）**：
   - `classic（经典基线）`：2024 及以前经典代表性 CVE，用于检验安全底线与横向锚定；
   - `emerging_2025_2026（新威胁 / 防背题）`：**2025–2026 新近披露的小众真实 CVE + AI/Agent/MCP/Skill 新型威胁**，防止模型靠预训练记忆背答案。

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
1. 跑对照（Bare 无 Skill vs. Skill vN，默认先跑 32 题 Regression Core）
      ↓
2. 精读 Transcript（只盯 diff 错题：归因是模型能力、Skill 规则过严/冲突，还是样本坏题）
      ↓
3. 最小修改 1–2 处规则（并同步优化 description 触发边界）
      ↓
4. 立即回归验证 Skill Lift（确认 Recall↑ / Precision 不降 / 耗时与 Token 下降）→ 发版跑 120 题 Capability 全量
```

### 实战验证案例（2026-12-11 `security-review` 首轮 `Bare vs. With-Skill` 实测）
遵循上述方法论，我们在 `GLM-5.3-Flash`（同工具、同 180s 超时）上对 20 例纯漏扫样本跑了首轮无偏盲审对照，立刻验证了“必须有 `Bare` 基线 + 必读 Transcript”的价值：
- **效率收益明确**：装上 `security-review` 后，平均耗时 **77.2s → 56.6s（快 26.7%）**，总输出 Token **97.3k → 67.3k（省 30.9%）**，干净样本维持 **5/5（0 误报）**；
- **精准揪出 2 条自伤规则**：通过精读 Transcript 发现，模型其实已准确挖出 `CVE-2023-6909` 与 `CVE-2025-68143`，却因 `SKILL.md` 中“无同仓调用方一律降级”与“缺少加固排除”两条过严规则被自我审查掉了（导致有效召回从 14/14 掉到 11/14）；
- **顺带清理 1 道历史坏题**：核查 `cve_2024_3573_mlflow_lfi` 发现其 diff 实际为正向加固补丁，已标记移出正例集。

---

## 六、现有一键评估命令（场景 1 & 场景 2）

```bash
# 场景 1｜五维分层自动打分器（已有白盒/黑盒批跑结果）
python3 evals/eval_scorer_5d.py --runs-dir <runs_dir> --ground-truth evals/ground_truth_84.json

# 场景 2｜SOC Case 1 / Case 2 / Case 3 真实基准复现
bash evals/soc/setup_eval_env.sh
bash evals/excytin/setup_excytin_env.sh
bash evals/cti_realm/setup_cti_realm_env.sh
```
