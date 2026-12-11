---
name: blackbox-deep-audit
description: 阶段 4｜授权黑盒深度审计（上线运行后 / 预发环境巡检，完全独立可用）。在显式授权白名单与硬预算上限约束下，封装 Strix 隔离沙盒对授权测试/预发环境做持续黑盒安全验证，强制执行“必须沙盒验证过”和“抓 CWE 漏洞本质”两条铁律，过滤未验证噪声，直接在本地输出中文实锤暴露面与修复建议（若本地有对应源码/配置，可在用户确认后辅助修复）。自带环境体检（--doctor）、内置模型配置脚本与《Strix 使用说明书》，单个 Skill 目录即可独立运行。
---

# 授权黑盒深度审计（`blackbox-deep-audit`｜阶段 4）

适用时机：**业务上线后的历史旧债排查、运行时配置缺陷核查、预发/测试环境按固定预算定期体检**，专门兜底白盒看不到的网关配置、运行时暴露面与遗留接口风险。

> 记本 `SKILL.md` 所在目录为 `<SKILL_DIR>`。本 Skill **完全独立自包含**（自带 `strix/` 完整上游引擎源码、`scripts/run_blackbox_audit.py`、`scripts/engine_facade.py`、`scripts/setup_env.py`、`templates/authorized_scope.example.json` 与 `docs/STRIX-GUIDE.md`），不依赖总仓目录，也不需要去 GitHub 单独下载 Strix。

## 三条硬性铁律（必须遵守）
1. **必须先有显式授权白名单 + 硬预算上限**：**严禁扫描任何未列入授权白名单文件（`authorized_scope.json`）的目标**，严禁对未授权公网站点或生产写接口发起测试；每次执行必须显式指定 `--max-budget` 硬预算天花板（如 `$5`），用完自动收尾。
2. **必须经过沙盒验证（零猜测噪声）**：所有上报暴露面必须经过隔离沙盒实证验证；拿不出验证证据的纯猜测一律丢弃。
3. **必须抓 CWE 漏洞本质（不报表面碎警）**：严禁把同一个网关/鉴权配置缺陷在 10 个路由上的表象拆成 10 条碎警。必须归并到 **CWE 根因与共享控制点**，直接给出最小根因修复方案（Fix 建议）。

---

## Agent 傻瓜式执行步骤（按顺序执行，不要跳步）

### 第 0 步：单兵一键体检（首次运行或环境不确定时执行）
```bash
python3 "<SKILL_DIR>/scripts/run_blackbox_audit.py" --doctor
```
- 检查输出中的 `ready`、`docker_ready`、`strix_ready`、`sandbox_image_ready`、`env_configured`：
  - **若缺 Strix CLI 或沙盒镜像**：按 `next_actions` 安装，完整教程与纯内网离线方案见 **`<SKILL_DIR>/docs/STRIX-GUIDE.md`**。
  - **若未配置智谱模型环境（`env_configured: false`）**：直接用本 Skill 自带的 `<SKILL_DIR>/scripts/setup_env.py` 配好 `~/.config/sec-audit/env`（权限 `0600`，与 `glm-env-setup` 及其他安全 Skill 共享）：
    ```bash
    export INPUT_GLM_KEY="你的智谱API_Key"
    python3 "<SKILL_DIR>/scripts/setup_env.py" \
      --profile public-zdr \
      --provider coding-plan \
      --model glm-5.3 \
      --api-key-env INPUT_GLM_KEY \
      --test-connection
    ```

### 第 1 步：确认授权范围与预算（缺一不可）
- 向用户确认以下 3 项（绝不私自猜测）：
  1. **授权目标地址**（必须是明确授权的测试/预发环境，例如 `http://localhost:8080` 或 `https://staging.corp.internal`）；
  2. **授权范围白名单文件**（可从 `<SKILL_DIR>/templates/authorized_scope.example.json` 复制修改，写明 `allowed_hosts`、`authorization_owner`、`environment`）；
  3. **单次预算上限**（实测推荐 `--max-budget 8` USD 以上以完成完整实证闭环；快速冒烟可用 `5`）与扫描档位（`quick` / `standard` / `deep`）。
- 可选的 **本次补充要求**：用户点名要重点看的方向、明确不能碰的接口、专用测试账号，可写入文本文件并通过 `--instructions-file` 传入（补充要求不能扩大授权范围，不写真实用户/管理员凭据）。
- 明确向用户二次确认：“请确认目标 `<target>` 已获得内部书面/工单授权且为非破坏性测试环境，确认后我将启动隔离验证。”用户在对话里已经明确写过这句确认的，不用再问一遍。

### 第 2 步：运行授权黑盒深扫
- 调用本 Skill 自带封装脚本（自动校验授权白名单、强锁预算、关闭第三方遥测 `STRIX_TELEMETRY=false`，并在本地 Docker 隔离沙盒中运行）：
  ```bash
  python3 "<SKILL_DIR>/scripts/run_blackbox_audit.py" \
    --target "<已授权目标URL>" \
    --scope-file "<authorized_scope.json路径>" \
    --authorized \
    --scan-mode standard \
    --max-budget 8 \
    [--instructions-file "<补充要求.txt>"]
  ```
- 如仅需先校验授权白名单与执行计划，可先加 `--dry-run`。

### 第 3 步：本地输出中文根因报告与 Fix 建议
- 脚本运行完成后，会在 `audit_runs/<run-id>/audit_report.md` 生成经过**沙盒实证过滤 + CWE 根因归并**的中文报告。
- Agent 读取报告并向用户展示：
  1. **摘要**：实证根因暴露面数、归并的表象接口数、已过滤的未验证噪声数、预算消耗；
  2. **逐条 CWE 根因与修复建议**：精确接口/控制点、本质原因、沙盒验证摘要、配置或代码级最小 Fix 方案；
  3. **本地自修引导**：若用户本机同时打开了对应的后端源码或网关配置仓库，询问用户是否需要确认后直接在本地改代码/改配置并做定向复验（未经确认严禁改文件）。
