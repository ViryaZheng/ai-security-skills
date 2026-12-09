# 全生命周期中文 AI 安全审计 Skills 总仓（`ai-security-skills`）

一个仓库收齐 **「1 个公共环境配置底座 + 5 阶段全中文安全 Skills（本地 Docker 版 + BigModel MA 云原生版）+ 84 例五维分层防背题真实漏洞评估集」**。每个 Skill 独立成目录，既支持一行命令装全套，也支持按需单装任意一个 Skill。

---

## 一、一键安装（支持全套或按需单装）

```bash
# 1) 安装全套 1+5 中文 Skills（自动注册到 ~/.agents/skills/ 与 ~/.zcode/skills/）
curl -fsSL https://raw.githubusercontent.com/ViryaZheng/ai-security-skills/main/install.sh | bash

# 2) 按需只装其中几个（例如只装环境配置 + 白盒 + 黑盒）
curl -fsSL https://raw.githubusercontent.com/ViryaZheng/ai-security-skills/main/install.sh | bash -s -- --only glm-env-setup,whitebox-deep-audit,blackbox-deep-audit
```

---

## 二、拆开的独立 Skills 目录总览

| 目录 | 定位与阶段 | 核心能力与护栏 |
|---|---|---|
| [`skills/glm-env-setup/`](skills/glm-env-setup/SKILL.md) | **公共配置底座** | 一次性配好公有云 ZDR / 企业专属集群 / 国企纯内网私有化地址并测通（`0600` 权限 + 离线镜像导入指南）；业务 Skill 无需重复配 API |
| [`skills/skill-mcp-audit/`](skills/skill-mcp-audit/SKILL.md) | **阶段 0｜外部扩展准入** | 第三方 Skill / MCP / 插件安装前只读审查（三证据契约门禁，0 幻觉） |
| [`skills/security-review/`](skills/security-review/SKILL.md) | **阶段 1/2｜代码与 PR 门禁** | 本地编码上线前自检 + PR 增量门禁（最小修复 + 0 干净误报） |
| [`skills/whitebox-deep-audit/`](skills/whitebox-deep-audit/SKILL.md) | **阶段 3｜白盒深度审计** | 含本地 Docker 版与 [`ma-cloud/SKILL.md`](skills/whitebox-deep-audit/ma-cloud/SKILL.md) 云原生版；强制**沙盒实证 + CWE 抓本质归并 + 零遥测 + 预算触顶防虚假绿灯**，本地直出中文 Fix 建议 |
| [`skills/blackbox-deep-audit/`](skills/blackbox-deep-audit/SKILL.md) | **阶段 4｜授权黑盒深扫** | 含本地 Docker 版与 [`ma-cloud/SKILL.md`](skills/blackbox-deep-audit/ma-cloud/SKILL.md) 云原生版；强制**授权白名单硬拦截 + 硬预算上限 + 非破坏性 + 沙盒实证 + CWE 抓本质** |

---

## 三、BigModel MA 云端持续评估与五维防背题题库（`evals/`）

所有评估题 **100% 来自真实 GitHub Security Advisories（0 自造玩具题）**，重点筛选 **2025–2026 年新披露的小众真实开源 Web/API/MCP 项目（防预训练背题）**，每道题均标注 **5 个分层维度**（新鲜度防背题 × 难度 × 仓库代码量 × 语言 × CWE 漏洞场景族）：

- **阶段 3 白盒评估集（[`evals/stage3_whitebox_60.json`](evals/stage3_whitebox_60.json)）**：**60 例**（30 对真实 CVE 漏洞 commit + 官方修复 commit，其中 **40 例为 2026 小众新洞防背题切片**，覆盖 Python / TypeScript / JavaScript / Go / Java）。
- **阶段 4 黑盒评估集（[`evals/stage4_blackbox_24.json`](evals/stage4_blackbox_24.json)）**：**24 例**（**20 例 2026 小众真实开源 Web/API/MCP 服务新洞** + 4 例经典 OWASP 基线，全部严守隔离沙箱 `127.0.0.1` 回环白名单与非破坏性约束）。
- **冻结答案与五维自动打分器**：[`evals/ground_truth_84.json`](evals/ground_truth_84.json) · [`evals/eval_scorer_5d.py`](evals/eval_scorer_5d.py)。

```bash
# 1) 10 秒把中文 Skills 部署到你自己的 BigModel MA 云端账号
python3 ma-cloud/scripts/deploy_to_ma.py

# 2) 在 MA 云端按低并发波次接力跑 60 例白盒或 24 例黑盒真实评估集
python3 ma-cloud/scripts/ma_batch_runner.py \
  --targets evals/stage4_blackbox_24.json \
  --runs-dir runs/stage4_bb_eval \
  --max-tasks 24 --concurrency 3 --max-session-seconds 1800

# 3) 随时 7 天断点拉回报告并按五维自动出成绩单
python3 ma-cloud/scripts/ma_batch_runner.py --runs-dir runs/stage4_bb_eval --collect
python3 evals/eval_scorer_5d.py --runs-dir runs/stage4_bb_eval
```

---

## 四、合规与许可说明
本套件遵循开源合规惯例，底层本地沙箱引擎许可归属详见 [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md)（Apache-2.0），且默认强制关闭所有第三方遥测（`STRIX_TELEMETRY=false`）。
