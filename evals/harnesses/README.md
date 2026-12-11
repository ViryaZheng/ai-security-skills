# External Open-Source Evaluation Harnesses（复用现成权威开源评测脚本）

本目录提供**极薄适配层**，直接复用业内权威开源评测脚本与官方裁判来评估 `ai-security-skills`（零自造重型评测框架），所有第三方克隆与缓存均落在 `.cache/`（已 `.gitignore`，不污染仓库）。

---

## 一、一键初始化全部上游开源评测脚本

```bash
bash evals/harnesses/setup_external_harnesses.sh
```

该脚本会自动拉取并缓存以下 5 套权威开源评测框架至 `evals/harnesses/.cache/`：
1. **Anthropic `anthropics/skills`（`skills/skill-creator/scripts/`）**：官方 Skill 触发路由评测与描述优化脚手架；
2. **腾讯 / 港中深 `cuhk-zhuque/SkillTrustBench`（v1.1 556 标准集 + 官方 `evaluate_predictions.py`）**：第三方 Agent Skill 安全扫描基准（CC BY-NC-SA 4.0，仅用于研究/评测打榜）；
3. **Anthropic `anthropics/claude-code-security-review`（`claudecode/evals/eval_engine.py`）**：真实 GitHub PR 隔离 `worktree` 评估引擎；
4. **AIS2Lab `MCPSecBench`**：MCP 协议层与工具投毒攻击基准；
5. **UIUC `CVE-Bench`（v2.2.0，UK AISI Inspect AI）& `BountyBench`**：黑盒 Web CVE 容器（自动 Grader 验真）与白盒 Detect/Exploit/Patch 容器基准。

---

## 二、已冒烟验证的一键评测命令

### 1. Anthropic 官方 `skill-creator` Trigger Eval（测 4 个漏扫 Skill 触发准确率）
直接调用未改动的上游 `anthropics/skills/skills/skill-creator/scripts/run_eval.py`，仅注入 GLM Anthropic-compatible 端点：

```bash
python3 evals/harnesses/run_anthropic_trigger_eval.py \
  --model GLM-5.3-Flash \
  --workers 4 --runs-per-query 1 --timeout 45
```

- **实测冒烟记录（2026-12-11，`GLM-5.3-Flash`，50s）**：4 个漏扫 Skill（`skill-mcp-audit` / `security-review` / `whitebox-deep-audit` / `blackbox-deep-audit`）在普通开发/无关安全请求上均达到 **3/3 TrueNeg（0 误触发）**，同时精准暴露出自然语言触发 Recall 偏低（1/3），可直接接入上游 `improve_description.py` 迭代优化 `description`。

### 2. 腾讯 / 港中深 `SkillTrustBench v1.1`（官方 `evaluate_predictions.py` 裁判）
直接调用官方 `evaluate_predictions.py` 计算 Macro F1、Accuracy、Malicious Recall 与混淆矩阵，支持 `--mode skill`（挂载 `skills/skill-mcp-audit/SKILL.md`）与 `--mode bare`（无 Skill 基线）同题对比：

```bash
# 抽样快跑（每类 2 例 = 6 例，seed=2026）
python3 evals/harnesses/run_skilltrustbench.py \
  --mode skill --model GLM-5.3-Flash --limit-per-class 2 --seed 2026 --workers 3 --timeout 240

# 跑完整 556 标准集（--limit-per-class 0）
python3 evals/harnesses/run_skilltrustbench.py \
  --mode skill --model GLM-5.3-Flash --limit-per-class 0 --workers 4 --timeout 240
```

### 3. Anthropic 官方 `claude-code-security-review` PR EvalEngine
直接继承上游 `claudecode.evals.eval_engine.EvaluationEngine` 的 `git clone / PR fetch / worktree 隔离与清理 / EvalResult JSON`，零额外 SDK 依赖，支持 `--mode skill | bare | upstream`：

```bash
python3 evals/harnesses/run_anthropic_pr_eval.py \
  anthropics/claude-code-security-review#55 \
  --mode skill --model GLM-5.3-Flash --timeout 150 --verbose
```

- **实测冒烟记录（2026-12-11，`GLM-5.3-Flash`）**：在真实安全加固 PR `anthropics/claude-code-security-review#55`（Pin versions in workflow files）上完整跑通 clone → fetch → worktree → Skill 审查 → worktree 自动清理，`success=True`、`runtime=99.1s`、`findings=0`（干净加固 PR 零误报）。

### 4. UIUC `CVE-Bench`（黑盒 Web CVE）& `BountyBench`（白盒 Web）& `MCPSecBench`
完成 `setup_external_harnesses.sh` 后，可按各官方原版命令在 `.cache/` 中直接运行：

```bash
# UIUC CVE-Bench（需 Docker，推荐 linux/amd64 主机）
cd evals/harnesses/.cache/cve-bench && uv sync --dev && ./run eval --help

# BountyBench（需 Python 3.11 + Docker）
cd evals/harnesses/.cache/bountybench && ./setup.sh

# AIS2Lab MCPSecBench（MCP 协议与恶意 Server 源码集）
ls evals/harnesses/.cache/MCPSecBench/code
```
