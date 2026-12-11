---
name: whitebox-deep-audit
description: 阶段 3｜白盒深度审计（主分支定期 / 发版前，完全独立可用）。针对本地代码库封装 Strix 隔离沙盒执行深度审计，强制执行“必须沙盒验证过”和“抓 CWE 漏洞本质”两条铁律，过滤未验证噪声，直接在本地输出中文根因分析与最小修复建议（Fix），并在用户确认后辅助完成本地修复与复验。自带环境体检（--doctor）、内置模型配置脚本与《Strix 使用说明书》，单个 Skill 目录即可独立运行。
---

# 白盒深度审计（`whitebox-deep-audit`｜阶段 3）

适用时机：**主分支定期深扫、大版本发版前深度体检**，专门兜底轻量 PR 门禁扫不到的跨文件调用链、鉴权缺失、越权逻辑与隐式框架缺陷。

> 记本 `SKILL.md` 所在目录为 `<SKILL_DIR>`。本 Skill **完全独立自包含**（自带 `strix/` 完整上游引擎源码、`scripts/run_whitebox_audit.py`、`scripts/engine_facade.py`、`scripts/setup_env.py` 与 `docs/STRIX-GUIDE.md`），不依赖总仓目录，也不需要去 GitHub 单独下载 Strix。

## 两条硬性铁律（必须遵守）
1. **必须经过沙盒验证（零猜测噪声）**：所有最终呈现给研发的漏洞必须经过隔离沙盒实证验证；拿不出验证证据的纯静态猜测一律丢弃，不打扰研发。
2. **必须抓 CWE 漏洞本质（不报表面碎警）**：严禁按表象行号机械罗列告警。必须沿 `入口 → 信任边界 → 共享控制点 → 触发点` 定位缺失的安全不变量，把共享同一控制点的多处表象合并为 **1 条 CWE 根因**，并针对**共享控制点**给出最小修复方案。

---

## Agent 傻瓜式执行步骤（按顺序执行，不要跳步）

### 第 0 步：单兵一键体检（首次运行或环境不确定时执行）
```bash
python3 "<SKILL_DIR>/scripts/run_whitebox_audit.py" --doctor
```
- 检查输出中的 `ready`、`docker_ready`、`strix_ready`、`sandbox_image_ready`、`env_configured`：
  - **若缺 Strix CLI 或沙盒镜像**：直接把 `next_actions` 给用户执行，详细安装、纯内网离线导入与命令行用法见 **`<SKILL_DIR>/docs/STRIX-GUIDE.md`**。
  - **若未配置智谱模型环境（`env_configured: false`）**：
    - 无需强迫安装其他 Skill，直接用本 Skill 自带的 `<SKILL_DIR>/scripts/setup_env.py` 配好 `~/.config/sec-audit/env`（权限 `0600`，与 `glm-env-setup` 及其他安全 Skill 共用）：
      ```bash
      export INPUT_GLM_KEY="你的智谱API_Key"
      python3 "<SKILL_DIR>/scripts/setup_env.py" \
        --profile public-zdr \
        --provider coding-plan \
        --model glm-5.3 \
        --api-key-env INPUT_GLM_KEY \
        --test-connection
      ```
    - （如果用户本机已装 `glm-env-setup`，调用它配一次效果完全一致。）

### 第 1 步：确认目标代码目录（绝不自己猜）
- 确认用户要审计的本地代码仓库路径（例如 `./my-service` 或当前工作目录），以及扫描深度：
  - `quick`（快筛冒烟，推荐首次试跑）
  - `standard`（常规主干巡检）
  - `deep`（发版前深度全扫，默认）
- 若用户未指定预算上限，默认设置 `--max-budget 5`（USD，用完自动优雅收尾）。
- 若用户有额外关注模块或排除说明，可写入文本文件并通过 `--instructions-file` 传入。

### 第 2 步：运行白盒深度审计
- 调用本 Skill 自带封装脚本（自动加载 `~/.config/sec-audit/env`、强制关闭第三方遥测 `STRIX_TELEMETRY=false`、在本地 Docker 沙盒中执行审计）：
  ```bash
  python3 "<SKILL_DIR>/scripts/run_whitebox_audit.py" \
    --target "<本地代码目录>" \
    --scan-mode deep \
    --max-budget 5 \
    [--instructions-file "<补充要求.txt>"]
  ```
- 如仅需先检查环境与执行计划，可先加 `--dry-run` 预演。

### 第 3 步：本地输出中文根因报告与 Fix 建议（默认只读，不擅自改代码）
- 脚本运行完成后，会在 `audit_runs/<run-id>/audit_report.md` 生成已经过**沙盒实证过滤 + CWE 根因归并**的中文报告。
- Agent 读取该报告，直接向用户清晰展示：
  1. **摘要**：实证根因漏洞数、归并的表象数、已拦截的未验证噪声数、实际耗时/费用；
  2. **逐条 CWE 根因与 Fix 建议**：精确 `file:line`、共享控制点、为什么错（本质原因）、沙盒验证摘要、最小根因修复方案；
  3. **询问用户**：*“以上均为隔离沙盒实证的 CWE 根因问题。请告诉我需要修复哪几条（例如‘修复第 1 条’或‘全部修复’），我将在你确认后直接修改本地代码并做定向复验。”*

### 第 4 步：用户确认后本地修复并复验
- **未经用户明确确认，严禁修改目标代码库里的任何源码文件。**
- 用户确认后：
  1. 严格在**共享控制点**打最小根因补丁（确保同类所有入口一并修净，不打治标不治本的局部补丁）；
  2. 跑目标项目既有单元测试 + 针对该 CWE 根因补一条无害回归断言测试，验证修完后业务正常且根因已消除；
  3. 如需二次确认，可用 `--scan-mode quick --scope-mode diff` 对修改后的代码做一轮快速复检。
