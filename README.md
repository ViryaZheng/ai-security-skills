# 全生命周期中文 AI 安全 Skills 总仓（`ai-security-skills`）

一个仓库收齐 **「1 个公共环境配置底座 + 场景 1（AI 漏扫 5 阶段）+ 场景 2（AI 安全运营：Case 1 告警降噪 + Case 2 事件溯源 + Case 3 检测规则工程与调优）+ 全真实上游评估集」**。每个 Skill 独立成目录，支持一行装全套或按需单装。

---

## 一、30 秒傻瓜上手（一行安装 → 配一次 Key → 直接用）

```bash
# 1) 一行安装全套中文安全 Skills（自动注册到 ~/.agents/skills/ 与 ~/.zcode/skills/）
curl -fsSL https://raw.githubusercontent.com/ViryaZheng/ai-security-skills/main/install.sh | bash

# 2) 按需只装「场景 2｜AI 安全运营」（环境底座 + Case 1 告警降噪 + Case 2 威胁溯源 + Case 3 检测规则工程）
curl -fsSL https://raw.githubusercontent.com/ViryaZheng/ai-security-skills/main/install.sh | bash -s -- --only glm-env-setup,alert-log-analysis,incident-investigation,detection-rule-engineering
```

安装完成后，在 ZCode / Claude Code / Antigravity 中：
1. 首次使用先跑一次 **`/glm-env-setup`**（公有云 ZDR / 企业 VPC / 国企纯内网三档任选，后续全部 Skill 自动复用 `~/.config/sec-audit/env`）；
2. **代码/应用漏扫**：输入 `/security-review`、`/whitebox-deep-audit` 或 `/blackbox-deep-audit`；
3. **告警降噪与日志分析（Case 1）**：直接输入 **`/alert-log-analysis <日志文件或目录>`**（支持 SIEM/WAF/EDR/NDR/CloudTrail/Syslog 的 JSONL/JSON/CSV/文本）；
4. **事件调查与跨源溯源（Case 2）**：输入 **`/incident-investigation <只读日志库或线索>`**（支持离线 SQLite/MySQL 多表日志与在线 Wazuh/Elastic MCP）；
5. **检测规则工程与误报调优（Case 3）**：输入 **`/detection-rule-engineering`**（把 CTI/攻击行为描述转化为合规 Sigma v2 规则，自动经 `pySigma` 编译与历史日志回放调优）。

---

## 二、全套中文 Skills 总览

| 目录 | 所属场景 | 解决什么问题（一句话看懂） |
|---|---|---|
| [`skills/glm-env-setup/`](skills/glm-env-setup/SKILL.md) | **公共配置底座** | 一次性配好公有云 ZDR / 企业集群 / 国企纯内网 GLM 地址（`0600` 权限），所有安全 Skill 共用 |
| [`skills/skill-mcp-audit/`](skills/skill-mcp-audit/SKILL.md) | **场景 1｜阶段 0 准入** | 第三方 Skill / MCP / 插件安装前只读审查（三证据契约门禁，0 幻觉） |
| [`skills/security-review/`](skills/security-review/SKILL.md) | **场景 1｜阶段 1/2 门禁** | 本地编码上线前自检 + PR 增量门禁（最小修复 + 0 干净误报） |
| [`skills/whitebox-deep-audit/`](skills/whitebox-deep-audit/SKILL.md) | **场景 1｜阶段 3 白盒** | 本地 Docker + MA 云原生版；强制沙盒实证 + CWE 抓本质归并，直出中文修复建议 |
| [`skills/blackbox-deep-audit/`](skills/blackbox-deep-audit/SKILL.md) | **场景 1｜阶段 4 黑盒** | 本地 Docker + MA 云原生版；强制授权白名单硬拦截 + 硬预算 + 沙盒实证 |
| [`skills/alert-log-analysis/`](skills/alert-log-analysis/SKILL.md) | **场景 2｜Case 1 告警降噪** | **L1 海量告警挡洪与日志分析**：L0 规则瘦身 + `GLM-5.3-Flash(low)` 极速扛单条告警 + 跨主机复杂链路上报 `GLM-5.4(max)` 终审；强制 `file:line` 证据门禁 + 抗日志 Prompt Injection + HITL 止血建议 |
| [`skills/incident-investigation/`](skills/incident-investigation/SKILL.md) | **场景 2｜Case 2 威胁溯源** | **L2 跨源多跳事件调查与 HITL 处置闭环**：动态 L0 表结构导航 + 自适应字段瘦身 + 四步蓝队多跳查数 SOP + 步数预算收敛；支持离线 SQLite/MySQL 与在线 SIEM MCP 只读接入 |
| [`skills/detection-rule-engineering/`](skills/detection-rule-engineering/SKILL.md) | **场景 2｜Case 3 规则工程** | **L3 Sigma v2 检测规则编写与误报调优**：L0 动态字段与枚举画像 + SigmaHQ v2 避坑铁律 + `pySigma` 编译校验与历史日志回放 `filter_*` 调优 + `5.3-Flash → 5.4 max` 质量门禁升级 |

---

## 三、真实评估集与实测成绩（`evals/`）

### 3.1 场景 2｜AI 安全运营（`evals/soc/` & `evals/excytin/` & `evals/cti_realm/`）
- **Case 1｜权威公开榜 `SecAlertBench` 官方标准 2,000 条盲测**（3 家中国大企业真实 SOC 告警，`1,000 Attack + 1,000 Non-Attack`，盲测种子 `seed=2026`，零失败）：
  - **`GLM-5.3-Flash (low) + 本 Skill v2`**：**`F1 = 91.43%`** ｜ **`召回率 TPR = 98.1%`（漏报率 FNR `1.9% < 2%` 红线）** ｜ **`误报率 FPR = 16.5%`（降噪率 `83.5%`）** ｜ 平均 **`1.86 秒/条`**、**`963 tokens/条`**；
  - 领先官方榜第 1 名 `Gemini-3-Flash (87.1%)` **+4.33%**、领先 `GPT-5.1 (79.4%)` **+12.03%**、领先上一代 `GLM-4.7 (76.4%)` **+15.03%**、领先 `Claude Sonnet 4.5 (73.4%)` **+18.03%**。
- **Case 1｜16 例真实上游多源脏日志套件**（`splunk/attack_data` + `logpai/loghub`）：v2 跳级路由实现 **9/9 真实攻击 0 漏报、Precision 81.8%**，详见 [`evals/soc/ROUND1-REAL-TRAJECTORY-AUDIT.md`](evals/soc/ROUND1-REAL-TRAJECTORY-AUDIT.md)。
- **Case 2｜微软 ICML 2026 `ExCyTIn-Bench` 64 题未见过盲测**（官方 `o1/v1/test` 全 8 起企业事件分层抽样，`seed=2026`，同裁判严格 A/B）：
  - **裸 `GLM-5.3-Flash (low)` Baseline**（原版微软 `O1_PROMPT`）：`65.62%`（42/64），均 `7.89 步`，单题均耗 `79,040 tokens`；
  - **`GLM-5.3-Flash (low)` + `incident-investigation` Skill v1**：`70.31%`（45/64，+4.69 pts），均 **`6.05 步`（-23.3%）**，单题均耗 **`33,141 tokens`（直省 58.1%）**；
  - **`GLM-5.3-Flash (low) → GLM-5.4 (max)` + `incident-investigation` Skill v2**（跨表一键反查 `search_entity` + 提交前反思门禁 + 疑难上报 `5.4 max`）：**`79.69%`（51/64，较裸 Baseline 暴涨 +14.07 pts！）**，单题均耗 **`65,071 tokens`（仍比裸 Flash 省 17.7%）**。详见 [`evals/excytin/results/excytin_benchmark_summary.json`](evals/excytin/results/excytin_benchmark_summary.json)。
- **Case 3｜微软 & UK AISI `CTI-REALM` 未触碰 Blind23 盲测**（官方 `cti_realm_50 \ cti_realm_25`，零 LLM 裁判，100% 确定性 `pySigma` 编译 + 77.4 万行真实 Linux/AKS/Azure 遥测日志回放）：
  - **裸 `GLM-5.3-Flash (low)` One-Shot**：编译通过率 `43.48%` ｜ **Macro F1 `8.83%`** ｜ Recall `8.76%` ｜ `F1 ≥ 0.80` 仅 `8.70%`；
  - **裸 ReAct Agent（相同工具无 Skill）**：编译率 `95.65%` ｜ **Macro F1 `37.60%`** ｜ Recall `48.84%` ｜ Precision `58.47%` ｜ 均 `25.1s/条`；
  - **`GLM-5.3-Flash (low)` + `detection-rule-engineering` Skill v1**：**Macro F1 `47.91%`（较 Bare Agent +10.31 pts，较 One-Shot 提升 5.4×！）** ｜ Recall `56.93%` ｜ Precision **`67.79%`** ｜ `F1 ≥ 0.80` `34.78%` ｜ 均 **`18.2s/条`（提速 27.6%）**；
  - **`GLM-5.3-Flash (low) → GLM-5.4 (max)` + Skill v2（质量门禁升级）**：**编译率 `100.0%`（23/23 零报错）** ｜ **Macro Recall `62.37%`（+13.53 pts）** ｜ 平均误报率 FPR 较 v1 **直降 88.1%**（`0.667% → 0.079%`）。详见 [`evals/cti_realm/cti_realm_benchmark_summary.json`](evals/cti_realm/cti_realm_benchmark_summary.json)。

```bash
# 一键复现 Case 1 真实评测环境与跑分
bash evals/soc/setup_eval_env.sh
python3 evals/soc/run_real_eval.py --modes flash,5.3,auto --workers 2

# 一键复现 Case 2 微软 ExCyTIn-Bench（零 Docker，68 秒建 8 个只读 SQLite 库）
bash evals/excytin/setup_excytin_env.sh

# 一键复现 Case 3 微软 CTI-REALM（零 Docker，76 秒建 77.4 万行遥测 SQLite 库）
bash evals/cti_realm/setup_cti_realm_env.sh
```

### 3.2 场景 1｜AI 漏扫（`evals/`）
所有评估题 **100% 来自真实 GitHub Security Advisories（0 自造玩具题）**，重点覆盖 **2025–2026 年小众真实开源 Web/API/MCP 新洞（防预训练背题）**：
- **阶段 3 白盒（[`evals/stage3_whitebox_60.json`](evals/stage3_whitebox_60.json)）**：60 例（30 对真实 CVE 漏洞/修复 commit）；
- **阶段 4 黑盒（[`evals/stage4_blackbox_24.json`](evals/stage4_blackbox_24.json)）**：24 例（20 例 2026 小众真实新洞 + 4 例经典基线）；
- **五维自动打分器**：[`evals/ground_truth_84.json`](evals/ground_truth_84.json) · [`evals/eval_scorer_5d.py`](evals/eval_scorer_5d.py)。

```bash
# 部署中文 Skills 到 BigModel MA 云端并跑批评估
python3 ma-cloud/scripts/deploy_to_ma.py
python3 ma-cloud/scripts/ma_batch_runner.py --targets evals/stage4_blackbox_24.json --runs-dir runs/stage4_bb_eval --max-tasks 24 --concurrency 3 --max-session-seconds 1800
python3 evals/eval_scorer_5d.py --runs-dir runs/stage4_bb_eval
```

---

## 四、合规与许可说明
本套件严格面向合法授权蓝队防御与安全审计场景，底层沙箱引擎许可归属详见 [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md)（Apache-2.0），默认关闭所有第三方遥测（`STRIX_TELEMETRY=false`）。
