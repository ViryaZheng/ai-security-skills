# 白盒深度审计｜Strix 使用说明书

> 适用对象：使用 `whitebox-deep-audit` 对本地代码库做白盒深度审计、MR/PR 增量扫描、灰盒联审与修复复验的研发与安全工程师。
> 本目录已直接自带 **Strix v1.8.0 源码（`./strix`）**，无需单独去 GitHub 下载 Strix。

## 目录
- [一、这个 Skill 目录里有什么？](#一这个-skill-目录里有什么)
- [二、1 分钟环境准备（Docker / GLM / 内网离线）](#二1-分钟环境准备)
- [三、白盒审计 6 种高频实战命令](#三白盒审计-6-种高频实战命令)
- [四、Strix 白盒内置技能速查表（`--skills` 点菜用）](#四strix-白盒内置技能速查表--skills-点菜用)
- [五、直接裸用 Strix CLI 速查](#五直接裸用-strix-cli-速查不用-runpy-时)
- [六、产物说明与常见问题速查](#六产物说明与常见问题速查)

---

## 一、这个 Skill 目录里有什么？

```text
whitebox-deep-audit/
├── SKILL.md           # 给 Agent（ZCode / Claude Code / Antigravity）看的操作指南
├── run.py             # 唯一执行入口：自动查环境/装自带源码 + 调 Strix + 过滤噪声出中文报告
├── STRIX-GUIDE.md     # 本说明书
└── strix/             # 内置的上游 Strix 完整源码（Apache-2.0，含 containers/Dockerfile）
```

---

## 二、1 分钟环境准备

### 1. 确认 Docker 已启动并准备沙盒镜像
Strix 会在 Docker 隔离沙盒里动态跑项目和验证 PoC：
```bash
# 检查 Docker 是否正常运行
docker info --format '{{.ServerVersion}}'

# 外网环境：提前拉取隔离沙盒镜像（首次运行也会自动拉取）
docker pull ghcr.io/usestrix/strix-sandbox:1.4.2
```
**纯内网环境（无外网）**：
- 在可联网准备机执行 `docker save -o strix-sandbox-1.4.2.tar ghcr.io/usestrix/strix-sandbox:1.4.2`；
- 拷入内网后执行 `docker load -i strix-sandbox-1.4.2.tar`（也可使用自带 `./strix/containers/Dockerfile` 自建内网镜像）。

### 2. 配置智谱 GLM 模型（配一次，全套安全 Skill 共用）
配置以 `0600` 权限写入 `~/.config/sec-audit/env`，并默认强制关闭第三方遥测（`STRIX_TELEMETRY=false`）：
```bash
export INPUT_GLM_KEY="你的智谱API_Key"

# 1) 公有云零留存（Coding Plan 或 open.bigmodel.cn）
python3 run.py --setup \
  --profile public-zdr \
  --provider coding-plan \
  --model glm-5.3 \
  --test-connection

# 2) 企业专属 VPC / 纯内网私有化 GLM
python3 run.py --setup \
  --profile onprem-airgap \
  --api-base https://glm.intranet.corp/v1 \
  --model glm-5.3 \
  --sandbox-image registry.intranet.corp/sec/strix-sandbox:1.4.2
```

### 3. Strix 依赖自动安装（免手动折腾）
首次执行 `run.py --target ...` 时，如果本机还没有 `strix` 运行环境，脚本会**自动用同目录的 `./strix` 源码创建 `./strix/.venv` 并安装依赖**；企业内网只需加上 `--pip-index-url https://pypi.intranet.corp/simple`（或提前设置环境变量 `PIP_INDEX_URL`）。

---

## 三、白盒审计 6 种高频实战命令

### 1. 常规 / 发版前全仓深扫（精准点菜 `--skills` + GLM 三档分层省钱）
先看一眼项目用了什么框架和组件，挑 **2–5 个最匹配的技能**（见第四节技能表），再开启 GLM 三档分层：
```bash
python3 run.py \
  --target /path/to/your-repo \
  --scan-mode standard \
  --skills "springboot,authentication_jwt,idor,sql_injection,dependency_cve_scanning" \
  --effort-models "glm-5.3-flash,glm-5.3,glm-5.4" \
  --dedupe-model "glm-5.3-flash" \
  --max-budget 8
```
- **为什么这么配最省钱高效？** 侦察、静态快筛与漏洞去重自动用 `glm-5.3-flash`，常规挖掘用 `glm-5.3`，只有复杂跨文件攻击链才调用 `glm-5.4`；同时 `run.py` 默认打开 GLM 专属缓存块 `STRIX_CACHE_BLOCK_TOKENS=64`。

### 2. MR / PR 增量变更 / 修完漏洞精准复验（几分钟出结果）
只扫描相对基准分支改动的范围，适合重要 MR/PR 卡点或打完补丁后快速复测：
```bash
python3 run.py \
  --target /path/to/your-repo \
  --scan-mode quick \
  --scope-mode diff \
  --diff-base origin/main \
  --fail-on high \
  --max-budget 3
```
*(若在 CI 中使用，`--fail-on high` 会在检出 High/Critical 实证漏洞时返回非零退出码。)*

### 3. 灰盒联审（本地源码 + 已部署测试环境同时上）
如果本地有源码、同时测试环境也已跑起来，直接传 `--extra-target`，让 Strix 边读源码边往测试环境打实证 PoC：
```bash
python3 run.py \
  --target /path/to/your-repo \
  --extra-target "http://localhost:8080" \
  --skills "fastapi,idor,business_logic,api_spec_testing" \
  --max-budget 8
```

### 4. 注入业务规则、接口文档或定向聚焦要求
不想改原仓库、又想让 Strix 读到业务安全边界（`policy.md`）或 OpenAPI 文档：
```bash
python3 run.py \
  --target /path/to/your-repo \
  --extra-target "./openapi.yaml" \
  --workspace-file "./policy.md:policy.md" \
  --instruction "重点检查多租户数据隔离与文件上传路径穿越，跳过 tests/ 与 mock/ 目录" \
  --max-budget 8
```

### 5. 预算触顶 / 中途中断 → 断点续扫（不重头白烧钱）
每次跑完终端都会打印 Strix 原始运行目录名称，如果因预算上限提前暂停，直接续跑：
```bash
python3 run.py \
  --resume "<上次输出的run_name>" \
  --resume-work-dir "<上次输出的_engine_work目录>" \
  --max-budget 10
```

### 6. 预演体检 & 本地离线可视化看板
```bash
# 只校验环境、GLM 配置和最终生成的 Strix 参数，不发包不扣费
python3 run.py --target /path/to/your-repo --dry-run

# 启动 Strix 自带本地 Web 看板（查看多 Agent 团队图与完整实证过程，数据不出本机）
python3 run.py --view
```

---

## 四、Strix 白盒内置技能速查表（`--skills` 点菜用）

> 每次按项目实际情况挑 **2–5 个**逗号拼接传给 `--skills`，精准命中技术栈，避免盲扫浪费预算。

| 分类 | 可选技能名（均为 Strix 源码实查有效值） |
|---|---|
| **后端/全栈框架** | `springboot`、`fastapi`、`django`、`nestjs`、`nextjs` |
| **鉴权与越权** | `authentication_jwt`、`oauth`、`idor`、`broken_function_level_authorization`、`mass_assignment`、`business_logic` |
| **注入与服务端高危** | `sql_injection`、`nosql_injection`、`query_language_injection`、`rce`、`argument_injection`、`ssrf`、`ssti`、`xxe`、`path_traversal_lfi_rfi`、`insecure_deserialization`、`insecure_file_uploads`、`race_conditions` |
| **前端与协议** | `xss`、`csrf`、`prototype_pollution`、`browser_security`、`graphql`、`http_request_smuggling`、`semantic_confusion` |
| **AI / 云原生 / 桌面端** | `llm_applications`、`llm_prompt_injection`、`agentic_system_security`、`kubernetes`、`aws`、`azure`、`gcp`、`supabase`、`firebase`、`auth0`、`electron_desktop_apps` |
| **白盒源码与依赖专项** | `source_aware_sast`（静态基线）、`dependency_cve_scanning`（Trivy 依赖漏洞）、`api_spec_testing`（OpenAPI/Postman）、`npx_confusion` |

---

## 五、直接裸用 Strix CLI 速查（不用 `run.py` 时）

如果想直接在终端调用 Strix 原始命令（例如交互式 TUI 模式），导出以下环境变量即可接入智谱 GLM 并关闭遥测：
```bash
export STRIX_LLM="openai/glm-5.3"
export STRIX_EFFORT_LLMS="openai/glm-5.3-flash,openai/glm-5.3,openai/glm-5.4"
export STRIX_DEDUPE_MODEL="openai/glm-5.3-flash"
export LLM_API_BASE="https://api.z.ai/api/coding/paas/v4"   # 国内开放平台用 https://open.bigmodel.cn/api/paas/v4
export LLM_API_KEY="你的智谱API_Key"
export STRIX_REASONING_EFFORT="high"
export STRIX_CACHE_BLOCK_TOKENS="64"
export STRIX_TELEMETRY="false"
export DO_NOT_TRACK="1"

# 使用本目录自带源码安装出的 strix 直接运行
./strix/.venv/bin/strix -n --target ./your-repo --scan-mode standard --max-budget 5
```

---

## 六、产物说明与常见问题速查

### 产物目录（默认在当前目录下 `audit_runs/wb-<时间戳>/`）
- `audit_report.md`：**给研发直接看的中文报告**（已自动过滤未实证猜测噪声，并按 CWE 共享控制点归并根因与 Fix 方案）
- `findings.json`：结构化 JSON（含已实证根因列表与被过滤的未验证噪声记录）
- `scan-manifest.json`：本次扫描元数据、预算上限与遥测关闭标记
- `engine.log`：Strix 执行完整日志（排错用）
- `_engine_work/strix_runs/`：Strix 原始产物（可用于 `--resume` 断点续扫或 `strix view` 可视化）

### 常见问题速查

| 现象 / 报错 | 原因与解决方法 |
|---|---|
| `本地 Docker 未启动或未安装` | 打开 Docker Desktop 或启动 `dockerd`，确认 `docker info` 正常返回。 |
| `自动安装自带 ./strix 失败` | 纯内网机器需要指定企业内部 PyPI 源：`--pip-index-url https://pypi.intranet.corp/simple`；并确认 Python 版本 `>= 3.12`。 |
| 拉取 `ghcr.io` 沙盒镜像慢或超时 | 外网准备机 `docker save` 导出后，内网 `docker load -i` 导入，并在 `--setup` 时用 `--sandbox-image` 指定镜像名。 |
| `HTTP 401 / 404` 接口报错 | 检查 `AUDIT_API_BASE` 末尾不要多写 `/chat/completions`，运行 `python3 run.py --setup ... --test-connection` 秒级验证。 |
| 报告提示“因触达预算上限提前中止” | **切勿视为安全通过**，使用终端打印的 `--resume` 命令追加预算继续跑完。 |
| `--skills` 报未知技能名 | 对照第四节技能速查表检查拼写（严格使用英文下划线名）。 |
