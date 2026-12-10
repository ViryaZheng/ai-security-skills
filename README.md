# 全生命周期中文 AI 安全 Skills 总仓（`ai-security-skills`）

一个仓库收齐 **「1 个公共环境配置底座 + 场景 1（AI 漏扫 5 阶段）+ 场景 2（AI 安全运营：告警降噪与日志分析）+ 全真实上游评估集」**。每个 Skill 独立成目录，支持一行装全套或按需单装。

---

## 一、30 秒傻瓜上手（一行安装 → 配一次 Key → 直接用）

```bash
# 1) 一行安装全套中文安全 Skills（自动注册到 ~/.agents/skills/ 与 ~/.zcode/skills/）
curl -fsSL https://raw.githubusercontent.com/ViryaZheng/ai-security-skills/main/install.sh | bash

# 2) 按需只装「场景 2｜AI 安全运营」（环境底座 + 告警降噪与日志分析）
curl -fsSL https://raw.githubusercontent.com/ViryaZheng/ai-security-skills/main/install.sh | bash -s -- --only glm-env-setup,alert-log-analysis
```

安装完成后，在 ZCode / Claude Code / Antigravity 中：
1. 首次使用先跑一次 **`/glm-env-setup`**（公有云 ZDR / 企业 VPC / 国企纯内网三档任选，后续全部 Skill 自动复用 `~/.config/sec-audit/env`）；
2. **代码/应用漏扫**：输入 `/security-review`、`/whitebox-deep-audit` 或 `/blackbox-deep-audit`；
3. **告警降噪与日志分析**：直接输入 **`/alert-log-analysis <日志文件或目录>`**（支持 SIEM/WAF/EDR/NDR/CloudTrail/Syslog 的 JSONL/JSON/CSV/文本）。

---

## 二、全套中文 Skills 总览

| 目录 | 所属场景 | 解决什么问题（一句话看懂） |
|---|---|---|
| [`skills/glm-env-setup/`](skills/glm-env-setup/SKILL.md) | **公共配置底座** | 一次性配好公有云 ZDR / 企业集群 / 国企纯内网 GLM 地址（`0600` 权限），所有安全 Skill 共用 |
| [`skills/skill-mcp-audit/`](skills/skill-mcp-audit/SKILL.md) | **场景 1｜阶段 0 准入** | 第三方 Skill / MCP / 插件安装前只读审查（三证据契约门禁，0 幻觉） |
| [`skills/security-review/`](skills/security-review/SKILL.md) | **场景 1｜阶段 1/2 门禁** | 本地编码上线前自检 + PR 增量门禁（最小修复 + 0 干净误报） |
| [`skills/whitebox-deep-audit/`](skills/whitebox-deep-audit/SKILL.md) | **场景 1｜阶段 3 白盒** | 本地 Docker + MA 云原生版；强制沙盒实证 + CWE 抓本质归并，直出中文修复建议 |
| [`skills/blackbox-deep-audit/`](skills/blackbox-deep-audit/SKILL.md) | **场景 1｜阶段 4 黑盒** | 本地 Docker + MA 云原生版；强制授权白名单硬拦截 + 硬预算 + 沙盒实证 |
| [`skills/alert-log-analysis/`](skills/alert-log-analysis/SKILL.md) | **场景 2｜AI 安全运营** | **告警降噪、日志分析与攻击链溯源**：L0 规则瘦身 + `GLM-5.3-Flash(low)` 极速扛海量单条告警 + 跨主机复杂链路上报 `GLM-5.4(max)` 终审；强制 `file:line` 证据门禁 + 抗日志 Prompt Injection + HITL 人工止血建议 |

---

## 三、真实评估集与实测成绩（`evals/`）

### 3.1 场景 2｜AI 安全运营（`evals/soc/`）
- **权威公开榜 `SecAlertBench` 官方标准 2,000 条盲测**（3 家中国大企业真实 SOC 告警，`1,000 Attack + 1,000 Non-Attack`，盲测种子 `seed=2026`，零失败）：
  - **`GLM-5.3-Flash (low) + 本 Skill v2`**：**`F1 = 91.43%`** ｜ **`召回率 TPR = 98.1%`（漏报率 FNR `1.9% < 2%` 红线）** ｜ **`误报率 FPR = 16.5%`（降噪率 `83.5%`）** ｜ 平均 **`1.86 秒/条`**、**`963 tokens/条`**；
  - 领先官方榜第 1 名 `Gemini-3-Flash (87.1%)` **+4.33%**、领先 `GPT-5.1 (79.4%)` **+12.03%**、领先上一代 `GLM-4.7 (76.4%)` **+15.03%**、领先 `Claude Sonnet 4.5 (73.4%)` **+18.03%**。
- **16 例真实上游多源脏日志套件**（`splunk/attack_data` AWS CloudTrail / Linux Auditd / Windows 4688 / Confluence & CrushFTP CVE + `logpai/loghub`）：v2 跳级路由实现 **9/9 真实攻击 0 漏报、Precision 81.8%**，详见 [`evals/soc/ROUND1-REAL-TRAJECTORY-AUDIT.md`](evals/soc/ROUND1-REAL-TRAJECTORY-AUDIT.md)。

```bash
# 一键复现场景 2 真实评测环境与跑分
bash evals/soc/setup_eval_env.sh
python3 evals/soc/run_real_eval.py --modes flash,5.3,auto --workers 2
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
