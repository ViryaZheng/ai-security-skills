---
name: blackbox-deep-audit
description: 阶段 4｜授权黑盒深度审计（预发/测试环境巡检）。本目录自带 Strix 源码，运行 run.py 自动检查并补齐环境，强制校验授权白名单与预算上限，只报沙盒实证的 CWE 根因暴露面并输出中文修复建议。
---

# 授权黑盒深度审计（`blackbox-deep-audit`｜阶段 4）

> 记本文件所在目录为 `<SKILL_DIR>`。目录内已自带 `strix/` 源码，**无需用户手动下载 Strix**；运行 `run.py` 会自动检查环境，未安装时自动用自带 `./strix` 源码装好依赖并直接开扫。

## 三条硬性铁律
1. **必须先有授权白名单 + 预算上限**：未列入 `scope.json` 的主机一律硬拦截，严禁破坏性测试。
2. **必须沙盒实证（零猜测噪声）**：无实证证据的猜测一律丢弃。
3. **必须抓 CWE 漏洞本质**：同一网关/鉴权缺陷在多路由触发时归并为 1 条 CWE 根因并给出 Fix 建议。

---

## 执行步骤

### 1. 确认授权范围与预算
向用户确认：授权目标 URL、白名单文件（可复制 `<SKILL_DIR>/scope.example.json` 修改）、扫描深度（`quick`/`standard`/`deep`）与预算上限（推荐 `$8`），并请用户确认已获授权且为非破坏性测试环境。

### 2. 直接运行（自动检查并安装自带 `./strix`）
```bash
python3 "<SKILL_DIR>/run.py" \
  --target "<已授权目标URL>" \
  --scope-file "<scope.json路径>" \
  --authorized \
  --scan-mode standard \
  --max-budget 8
```
- **首次运行缺 Strix 依赖**：脚本自动用 `<SKILL_DIR>/strix` 源码创建 `.venv` 并安装依赖（内网可传 `--pip-index-url <企业PyPI源>`）。
- **首次运行缺 GLM 配置**：直接执行一次自带 `--setup`（写入 `~/.config/sec-audit/env`，权限 `0600`）：
  ```bash
  export INPUT_GLM_KEY="你的智谱Key"
  python3 "<SKILL_DIR>/run.py" --setup --profile public-zdr --provider coding-plan --model glm-5.3 --test-connection
  ```
- **仅预演校验**：加 `--dry-run`。

### 3. 输出中文根因报告
读取 `audit_runs/<run-id>/audit_report.md`，汇报摘要、逐条 CWE 根因与 Fix 建议；若本地打开了对应源码/网关配置，经用户确认后再辅助修复复验。
