---
name: whitebox-deep-audit
description: 阶段 3｜白盒深度审计（主分支定期 / 发版前）。本目录自带 Strix 源码，运行 run.py 自动检查并补齐环境，强制执行“必须沙盒验证过”和“抓 CWE 漏洞本质”两条铁律，输出中文根因与最小修复建议，并在用户确认后本地修复复验。
---

# 白盒深度审计（`whitebox-deep-audit`｜阶段 3）

> 记本文件所在目录为 `<SKILL_DIR>`。目录内已自带 `strix/` 源码，**无需用户手动下载 Strix**；运行 `run.py` 会自动检查环境，未安装时自动用自带 `./strix` 源码装好依赖并直接开扫。

## 两条硬性铁律
1. **必须沙盒实证（零猜测噪声）**：仅呈现经过隔离沙盒实证的漏洞，未验证猜测一律丢弃。
2. **必须抓 CWE 漏洞本质**：沿 `入口 → 信任边界 → 共享控制点 → 触发点` 合并重复表象为 1 条 CWE 根因，并给出最小修复方案。

---

## 执行步骤

### 1. 确认目标与档位
向用户确认：本地代码目录、扫描深度（`quick` / `standard` / `deep`，默认 `deep`）、预算上限（默认 `$5`）。

### 2. 直接运行（自动检查并安装自带 `./strix`）
```bash
python3 "<SKILL_DIR>/run.py" --target "<本地代码目录>" --scan-mode deep --max-budget 5
```
- **首次运行缺 Strix 依赖**：脚本自动用 `<SKILL_DIR>/strix` 源码创建 `.venv` 并安装依赖（内网可传 `--pip-index-url <企业PyPI源>`）。
- **首次运行缺 GLM 配置**：直接执行一次自带 `--setup`（写入 `~/.config/sec-audit/env`，权限 `0600`，与其他安全 Skill 共用）：
  ```bash
  export INPUT_GLM_KEY="你的智谱Key"
  python3 "<SKILL_DIR>/run.py" --setup --profile public-zdr --provider coding-plan --model glm-5.3 --test-connection
  # 内网私有化：--profile onprem-airgap --api-base https://glm.intranet.corp/v1 --sandbox-image <内网镜像>
  ```
- **仅预演体检**：加 `--dry-run`。

### 3. 输出中文根因报告（默认只读）
读取 `audit_runs/<run-id>/audit_report.md`，向用户展示：
1. 摘要（实证根因数、归并表象数、已过滤未验证噪声数）；
2. 逐条 CWE 根因、共享控制点、沙盒验证摘要与最小 Fix 方案；
3. 询问用户需要修复哪几条（**未经用户确认，严禁修改目标代码**）。

### 4. 用户确认后本地修复并复验
在共享控制点打最小补丁 → 跑项目单测并补一条回归测试 → 可选 `--scan-mode quick --scope-mode diff` 快速复验。
