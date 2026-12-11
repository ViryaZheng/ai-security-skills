---
name: blackbox-deep-audit
description: 对已获显式书面授权的测试/预发环境、API 网关或靶场执行非破坏性隔离沙盒黑盒深度安全审计，输出经过实证的 CWE 根因暴露面与中文修复建议。当用户输入 /blackbox-deep-audit，或要求对授权 URL、预发环境、API 网关执行黑盒渗透验证、配置与暴露面巡检时使用。不用于纯源码本地审查（用 whitebox-deep-audit 或 security-review），严禁用于任何未授权公网或生产写接口。
license: Apache-2.0
compatibility: Requires Python 3.12+ and Docker. Bundles Strix v1.8.0 source under ./strix (auto-installs on first run).
---

# 授权黑盒深度审计（`blackbox-deep-audit`）

> 记本文件所在目录为 `<SKILL_DIR>`。目录内置 `strix/` 源码，运行 [run.py](./run.py) 自动检查并安装依赖，无需手动下载 Strix。

**开箱示例（直接对 Agent 这样说）：**
- `用 blackbox-deep-audit 扫描已授权预发环境 https://staging.corp.internal，白名单 ./authorized_scope.json，预算 8 美元`
- `用 blackbox-deep-audit 结合 ./openapi.yaml 对 http://127.0.0.1:8080 做契约驱动黑盒验证`

## 硬红线（严禁违反）
1. **强制授权白名单 + 非破坏性**：未列入 `scope.json` 的主机由脚本硬拦截（exit 2）；严禁 DoS、删库或测试生产写接口。
2. **必须沙盒实证**：严禁凭版本号或响应头猜洞；无无害实证证据的一律丢弃。
3. **按 CWE 共享控制点归并**：同一网关、CORS 或鉴权缺陷在多路由触发时合并为 1 条 CWE 根因，并区分应用代码层与网关配置层修复。

## 执行清单（按顺序推进）
- [ ] **1. 收集必填 3 项 + 追问提效 3 项**：
  - 必填：① 授权目标 URL；② 白名单文件（可复制 [scope.example.json](./scope.example.json) 修改）；③ 档位（`quick`/`standard`/`deep`）与预算（推荐 `$8`）。
  - 提效追问（有哪项就用对应参数）：有没有 **OpenAPI/Swagger/Postman**？有没有 **双测试账号**（严禁生产管理员号）？本地有没有 **后端源码** 可做灰盒联审？
  - 二次确认授权：“请确认目标 `<target>` 已获内部授权且为非破坏性测试环境。”（用户已明确写过则不重复问。）
- [ ] **2. 启动验证（先 `--dry-run` 校验白名单与计划，再正式运行）**：调用 [run.py](./run.py)（自动关遥测、设 GLM 缓存块 `64`、缺 Strix 自动用 `./strix` 源码装依赖）。
- [ ] **3. 中文汇报与联动修复**：读取 `audit_runs/<run-id>/audit_report.md` 与 `findings.json`，按下方模板汇报；若本机同时打开了对应源码/网关配置，经用户确认后再辅助修改与复验。

## 核心命令与按场景加参

**默认主命令：**
```bash
python3 "<SKILL_DIR>/run.py" \
  --target "<已授权目标URL>" \
  --scope-file "<authorized_scope.json路径>" \
  --authorized \
  --scan-mode standard \
  --max-budget 8
```

**按场景按需附加参数（可组合）：**

| 场景 | 附加参数 |
|---|---|
| OpenAPI / Swagger / Postman 契约驱动（强烈推荐） | `--api-spec "./openapi.yaml" --skills "api_spec_testing,authentication_jwt,idor,broken_function_level_authorization"` |
| 双测试账号认证态越权测试 | `--instruction "使用测试号 userA:passA 与 userB:passB 测越权与 IDOR；禁止调用删除/重置接口"` |
| 敏感预发环境防破坏护栏 | `--action-approvals`（开启 Strix 原生高危动作自动审批拦截） |
| 灰盒联审（同时有本地后端源码） | `--source-dir "./backend-repo"` |
| GLM 三档分层省钱提速 | `--effort-models "glm-5.3-flash,glm-5.3,glm-5.4" --dedupe-model "glm-5.3-flash"` |
| 投递自定义字典 / 规则说明 | `--workspace-file "./wordlist.txt:lists/wordlist.txt"` |
| 预算触顶 / 中断续扫 | `--resume "<上次run_name>" --resume-work-dir "<上次_engine_work>" --max-budget 10` |
| 预演校验 / 本地看板 | 加 `--dry-run`（不发包）｜或单独运行 `python3 "<SKILL_DIR>/run.py" --view` |

## 失败处理与自愈规则
- **授权白名单拦截（exit 2）**：立即停止，核对目标主机名是否准确写入 `allowed_hosts` 及 `non_destructive_only` 为 `true`，**严禁擅自绕过或替用户伪造授权**。
- **提示缺智谱 GLM 环境**：引导设置环境变量并用自带 `--setup` 写入 `~/.config/sec-audit/env`（权限 `0600`）：
  ```bash
  export INPUT_GLM_KEY="你的智谱Key"
  python3 "<SKILL_DIR>/run.py" --setup --profile public-zdr --provider coding-plan --model glm-5.3 --test-connection
  ```
- **纯内网自动装 `./strix` 失败**：附加 `--pip-index-url <企业PyPI源>`；异常退出时读 `audit_runs/<run-id>/engine.log` 末尾 50 行定位。
- **报告提示“触达预算上限提前中止”**：**严禁宣布安全通过**，明示未测完并给出 `--resume` 续扫命令。

## 汇报格式
1. **摘要**：授权工单、是否完整测完、实证 CWE 根因暴露面数、归并接口数、拦截噪声数、实耗费用。
2. **逐条根因与修复**：`CWE-NNN`、严重度、接口/共享控制点、沙盒无害验证摘要、应用代码层修复 + 网关/配置层缓解。
3. **联动确认**：若本机存在对应源码或网关配置，询问用户是否需要确认后在本地修复并复验。

> **按需查阅**：需要挑选黑盒 `--skills` 完整技能名、查看纯内网离线部署或排查报错时，再读取 [STRIX-GUIDE.md](./STRIX-GUIDE.md)。
