# 授权黑盒深度审计｜Strix 使用说明书

> 适用对象：使用 `blackbox-deep-audit` 对已获内部授权的测试/预发环境、API 网关或靶场执行非破坏性黑盒安全验证的安全与研发工程师。
> 本目录已直接自带 **Strix v1.8.0 源码（`./strix`）**，无需单独去 GitHub 下载 Strix。

## 目录
- [一、这个 Skill 目录里有什么？](#一这个-skill-目录里有什么)
- [二、1 分钟环境与授权白名单准备](#二1-分钟环境与授权白名单准备)
- [三、黑盒审计 6 种高频实战命令](#三黑盒审计-6-种高频实战命令)
- [四、Strix 黑盒内置技能速查表（`--skills` 点菜用）](#四strix-黑盒内置技能速查表--skills-点菜用)
- [五、直接裸用 Strix CLI 速查](#五直接裸用-strix-cli-速查不用-runpy-时)
- [六、产物说明与常见问题速查](#六产物说明与常见问题速查)

---

## 一、这个 Skill 目录里有什么？

```text
blackbox-deep-audit/
├── SKILL.md            # 给 Agent（ZCode / Claude Code / Antigravity）看的操作指南
├── run.py              # 唯一执行入口：授权白名单硬拦截 + 自动装自带源码 + 调 Strix + 中文报告
├── scope.example.json  # 授权白名单模板（复制后填入已授权主机名）
├── STRIX-GUIDE.md      # 本说明书
└── strix/              # 内置的上游 Strix 完整源码（Apache-2.0，含 containers/Dockerfile）
```

---

## 二、1 分钟环境与授权白名单准备

### 1. 复制并填写授权白名单（必填，硬护栏）
```bash
cp scope.example.json ./authorized_scope.json
```
编辑 `authorized_scope.json`，确保：
- `allowed_hosts` 包含精确的目标主机名（如 `"staging.corp.internal"` 或 `"localhost"`）；
- `non_destructive_only` 保持为 `true`；
- 填写 `authorization_id` 与 `authorization_owner` 留痕。

### 2. 确认 Docker 已启动并准备沙盒镜像
```bash
docker info --format '{{.ServerVersion}}'
# 外网环境拉取镜像（纯内网用 docker save / docker load 摆渡导入）
docker pull ghcr.io/usestrix/strix-sandbox:1.4.2
```

### 3. 配置智谱 GLM 模型（配一次，全套安全 Skill 共用）
```bash
export INPUT_GLM_KEY="你的智谱API_Key"
python3 run.py --setup --profile public-zdr --provider coding-plan --model glm-5.3 --test-connection
# 纯内网私有化：--profile onprem-airgap --api-base https://glm.intranet.corp/v1 --sandbox-image <内网镜像>
```

### 4. Strix 依赖自动安装
首次运行 `run.py` 时会自动用同目录 `./strix` 源码创建 `./strix/.venv` 并安装依赖；纯内网加 `--pip-index-url https://pypi.intranet.corp/simple`。

---

## 三、黑盒审计 6 种高频实战命令

### 1. OpenAPI / Swagger / Postman 契约驱动扫描（命中率最高）
不再靠黑盒盲猜路径，直接照着接口文档逐个验证鉴权、越权与注入：
```bash
python3 run.py \
  --target "https://staging.corp.internal" \
  --api-spec "./openapi.yaml" \
  --scope-file "./authorized_scope.json" \
  --authorized \
  --scan-mode standard \
  --skills "api_spec_testing,authentication_jwt,idor,broken_function_level_authorization,mass_assignment" \
  --effort-models "glm-5.3-flash,glm-5.3,glm-5.4" \
  --dedupe-model "glm-5.3-flash" \
  --max-budget 8
```

### 2. 双测试账号认证态越权 + 高危动作审批护栏
用两个专用普通测试账号验证水平越权（IDOR）、垂直提权与业务逻辑漏洞，并开启 `--action-approvals` 防破坏：
```bash
python3 run.py \
  --target "https://staging.corp.internal" \
  --scope-file "./authorized_scope.json" \
  --authorized \
  --scan-mode standard \
  --skills "authentication_jwt,idor,broken_function_level_authorization,business_logic,csrf" \
  --instruction "使用专用测试账号 userA:TestPass1 与 userB:TestPass2 测试跨账号数据越权与角色提权；禁止调用 /api/reset 或批量删除接口" \
  --action-approvals \
  --max-budget 8
```

### 3. 灰盒联审（预发环境 + 本地源码同时上）
```bash
python3 run.py \
  --target "https://staging.corp.internal" \
  --source-dir "./backend-repo" \
  --scope-file "./authorized_scope.json" \
  --authorized \
  --scan-mode standard \
  --skills "idor,ssrf,sql_injection,business_logic" \
  --max-budget 10
```

### 4. 纯黑盒外围暴露面与配置巡检（支持投递自定义字典）
```bash
python3 run.py \
  --target "https://staging.corp.internal" \
  --scope-file "./authorized_scope.json" \
  --authorized \
  --scan-mode standard \
  --workspace-file "./wordlist.txt:lists/wordlist.txt" \
  --skills "idor,authentication_jwt,ssrf,sql_injection,xss,information_disclosure" \
  --max-budget 8
```

### 5. 预算触顶 / 中断 → 断点续扫
```bash
python3 run.py \
  --resume "<上次输出的run_name>" \
  --resume-work-dir "<上次输出的_engine_work目录>" \
  --max-budget 10
```

### 6. 预演校验 & 本地离线看板
```bash
# 仅校验授权白名单、预算、模型配置和参数（不发任何网络请求）
python3 run.py --target "https://staging.corp.internal" --scope-file ./authorized_scope.json --authorized --dry-run

# 打开 Strix 本地可视化看板查看多 Agent 协作图与验证过程
python3 run.py --view
```

---

## 四、Strix 黑盒内置技能速查表（`--skills` 点菜用）

| 分类 | 可选技能名（均为 Strix 源码实查有效值） |
|---|---|
| **API 与鉴权越权** | `api_spec_testing`、`authentication_jwt`、`oauth`、`idor`、`broken_function_level_authorization`、`mass_assignment`、`business_logic`、`weak_password_detection` |
| **服务端高危漏洞** | `sql_injection`、`nosql_injection`、`ssrf`、`ssti`、`xxe`、`rce`、`path_traversal_lfi_rfi`、`insecure_deserialization`、`insecure_file_uploads`、`race_conditions`、`http_request_smuggling` |
| **前端与协议** | `xss`、`csrf`、`browser_security`、`open_redirect`、`header_injection`、`information_disclosure`、`graphql`、`subdomain_takeover` |
| **AI / 云与监控暴露面** | `llm_applications`、`llm_prompt_injection`、`agentic_system_security`、`kubernetes`、`grafana_prometheus`、`supabase`、`firebase`、`auth0` |
| **侦察与工具专项** | `asset_discovery`、`infrastructure_lifecycle`、`internal_network`、`agent_browser`、`nuclei`、`httpx`、`ffuf`、`katana` |

---

## 五、直接裸用 Strix CLI 速查（不用 `run.py` 时）

> 注意：直接裸跑 `strix` 不会经过 `run.py` 的授权白名单硬拦截，请务必自行确认目标已获授权！

```bash
export STRIX_LLM="openai/glm-5.3"
export STRIX_EFFORT_LLMS="openai/glm-5.3-flash,openai/glm-5.3,openai/glm-5.4"
export STRIX_DEDUPE_MODEL="openai/glm-5.3-flash"
export LLM_API_BASE="https://api.z.ai/api/coding/paas/v4"
export LLM_API_KEY="你的智谱API_Key"
export STRIX_REASONING_EFFORT="high"
export STRIX_CACHE_BLOCK_TOKENS="64"
export STRIX_TELEMETRY="false"
export DO_NOT_TRACK="1"
export STRIX_ACTION_APPROVALS="true"
export STRIX_ACTION_APPROVAL_MODE="auto"

./strix/.venv/bin/strix -n --target ./openapi.yaml --target https://staging.corp.internal --scan-mode standard --max-budget 8
```

---

## 六、产物说明与常见问题速查

### 产物目录（默认在 `audit_runs/bb-<时间戳>/`）
- `audit_report.md`：过滤未实证噪声、按 CWE 共享控制点归并后的中文报告
- `findings.json` / `scan-manifest.json`：结构化结果与元数据
- `engine.log`：完整执行日志（排查异常必看）
- `_engine_work/strix_runs/`：Strix 原始记录（供 `--resume` 续扫与 `--view` 查看）

### 常见问题速查

| 现象 / 报错 | 原因与解决方法 |
|---|---|
| `目标主机 '...' 不在授权白名单中` | 授权护栏生效：确认目标已授权后，将准确主机名写入 `authorized_scope.json` 的 `allowed_hosts` 并传入 `--authorized`。 |
| `本地 Docker 未启动或未安装` | 启动 Docker Desktop / `dockerd`，确认 `docker info` 正常。 |
| `自动安装自带 ./strix 失败` | 纯内网请传 `--pip-index-url <企业PyPI源>`，确认 Python `>= 3.12`。 |
| 报告显示“因触达预算上限提前中止” | **不可视为安全通过**，用终端输出的 `--resume` 命令追加预算续扫。 |
| 黑盒扫不到需要登录的业务接口 | 用打法 1（提供 `openapi.yaml`）或打法 2（通过 `--instruction` 提供专用测试账号）。 |
