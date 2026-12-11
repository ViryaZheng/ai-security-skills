---
name: blackbox-deep-audit
description: 阶段 4｜授权黑盒深度审计（预发/测试环境巡检）。本目录自带 Strix 源码，运行 run.py 自动检查并补齐环境。强制授权白名单与预算上限，熟练运用 Strix 的 OpenAPI/Postman 契约驱动扫描、认证态双账号越权测试、多目标灰盒联审、高危动作审批护栏、GLM 三档分层与断点续扫，只报沙盒实证的 CWE 根因暴露面并输出中文修复建议。
---

# 授权黑盒深度审计（`blackbox-deep-audit`｜阶段 4）

> 记本文件所在目录为 `<SKILL_DIR>`。目录内已自带 `strix/` 完整源码，**无需用户手动去 GitHub 下载 Strix**；运行 `run.py` 会自动检查环境，未安装时自动用自带 `./strix` 源码创建 `.venv` 装依赖（内网可传 `--pip-index-url <企业PyPI源>`），并强制关闭遥测、设置 GLM 缓存块 `STRIX_CACHE_BLOCK_TOKENS=64`。

## 三条硬性铁律
1. **必须先有显式授权白名单 + 硬预算上限**：未列入 `scope.json` 的主机一律由脚本硬拦截（exit 2），严禁扫描未授权公网站点或执行破坏性操作。
2. **必须沙盒实证（零猜测噪声）**：严禁凭响应头或版本号猜洞，拿不出验证证据的一律丢弃。
3. **必须抓 CWE 漏洞本质**：同一网关、CORS 或鉴权缺陷在多路由触发时归并为 1 条 CWE 根因，并分清“应用层根因修复”与“网关/配置层临时缓解”。

---

## 一、扫前确认（多问 3 句，黑盒命中率翻倍）

先向用户确认 **3 项必填**：
1. **授权目标 URL**（如 `http://localhost:8080` 或 `https://staging.corp.internal`）；
2. **授权白名单文件**（可从 `<SKILL_DIR>/scope.example.json` 复制，写明 `allowed_hosts`、`authorization_owner`、`environment`）；
3. **扫描档位与预算上限**（快速冒烟 `quick / $5`，常规实证推荐 `standard / $8`，深度巡检 `deep / $12`）。

再主动追问 **3 项高价值提效信息**（有哪项就用上对应 Strix 高阶玩法）：
- **有没有 OpenAPI / Swagger（`.yaml`/`.json`）或 Postman 集合？** → 有就直接契约驱动测全量接口，避免黑盒盲猜路径！
- **有没有专用测试账号（最好给 2 个同级/不同级普通测试号）？** → 有才能测出真正的登录后 IDOR、水平越权、垂直提权与业务逻辑漏洞（严禁使用真实生产管理员账号）！
- **本机有没有对应后端源码目录？** → 有就可以直接加 `--source-dir` 开启**灰盒联审**！

最后向用户二次确认：“请确认目标 `<target>` 已获得内部授权且为非破坏性测试环境，确认后我将启动隔离验证。”（用户已在对话中明确确认的无需重复询问。）

---

## 二、把 Strix 黑盒用溜：5 种高频实战打法

首次运行若提示未配 GLM 环境，直接执行自带 `--setup`（写入 `~/.config/sec-audit/env`，权限 `0600`）：
```bash
export INPUT_GLM_KEY="你的智谱Key"
python3 "<SKILL_DIR>/run.py" --setup --profile public-zdr --provider coding-plan --model glm-5.3 --test-connection
```

### 打法 1：OpenAPI / Swagger / Postman 契约驱动扫描（强烈推荐）
直接把接口文档喂给 Strix，它会逐个测试文档里声明的所有端点，不再盲爬：
```bash
python3 "<SKILL_DIR>/run.py" \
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

### 打法 2：双测试账号认证态 + 越权与业务逻辑深测
```bash
python3 "<SKILL_DIR>/run.py" \
  --target "https://staging.corp.internal" \
  --scope-file "./authorized_scope.json" \
  --authorized \
  --scan-mode standard \
  --skills "authentication_jwt,idor,broken_function_level_authorization,business_logic,csrf" \
  --instruction "使用专用测试账号 userA:TestPass1 与 userB:TestPass2 重点测试登录态越权、跨账号订单读写(IDOR)与角色字段批量赋值；禁止调用 /api/admin/reset 或批量删除接口" \
  --action-approvals \
  --max-budget 8
```
*(`--action-approvals` 开启 Strix 原生高危动作自动审批护栏，在敏感预发环境多加一道防破坏保险。)*

### 打法 3：灰盒联审（预发环境 + 本地源码同时上）
```bash
python3 "<SKILL_DIR>/run.py" \
  --target "https://staging.corp.internal" \
  --source-dir "./backend-repo" \
  --scope-file "./authorized_scope.json" \
  --authorized \
  --scan-mode standard \
  --skills "idor,ssrf,sql_injection,business_logic" \
  --max-budget 10
```

### 打法 4：纯黑盒暴露面、注入与配置巡检（可带自定义字典）
按目标形态精准选 `--skills`（每次选 2–5 个）：
- **常规 Web / API**：`idor`、`authentication_jwt`、`sql_injection`、`ssrf`、`xss`、`xxe`、`ssti`、`path_traversal_lfi_rfi`、`open_redirect`、`information_disclosure`、`http_request_smuggling`
- **GraphQL / OAuth / 浏览器前端**：`graphql`、`oauth`、`browser_security`、`csrf`、`information_disclosure`
- **AI 应用 / 云服务暴露面**：`llm_applications`、`llm_prompt_injection`、`kubernetes`、`grafana_prometheus`、`supabase`、`firebase`
- 有专属路径字典或规则说明时，加 `--workspace-file ./wordlist.txt:lists/wordlist.txt` 投递进沙盒。

### 打法 5：预演校验、断点续扫与本地看板
- 先校验白名单与计划不发包：加 `--dry-run`。
- 预算耗尽或中途中断时，直接接续上次侦察成果：
  ```bash
  python3 "<SKILL_DIR>/run.py" --resume "<上次的run_name>" --resume-work-dir "<上次的_engine_work目录>" --max-budget 10
  ```
- 打开 Strix 本地可视化面板查看交互证据与 Agent 图：`python3 "<SKILL_DIR>/run.py" --view`。

---

## 三、中文根因汇报与联动修复

读取 `audit_runs/<run-id>/audit_report.md` 和 `findings.json`，向用户展示：
1. **摘要**：实证根因暴露面数、归并接口数、拦截未验证噪声数、预算消耗（如触达预算上限须明示未扫完，并给出 `--resume` 命令）；
2. **逐条 CWE 根因与 Fix 建议**：精确接口/控制点、本质原因、沙盒无害验证观测摘要、应用代码层修复 + 网关/配置层缓解；
3. **本地自修引导**：若用户本机打开了对应后端源码或网关配置仓库，询问是否确认后直接修改本地文件并定向复验（未经确认严禁改文件）。
