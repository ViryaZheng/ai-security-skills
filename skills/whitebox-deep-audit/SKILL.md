---
name: whitebox-deep-audit
description: 阶段 3｜白盒深度审计（主分支定期 / 发版前 / PR 增量深扫）。本目录自带 Strix 源码，运行 run.py 自动检查并补齐环境。Agent 会先摸清项目技术栈与变更范围，再熟练组合 Strix 的定向 --skills、diff 增量扫描、GLM 三档分层、灰盒联审、--workspace-file 与断点续扫等高阶能力，强制沙盒实证并按 CWE 共享控制点输出中文根因修复建议。
---

# 白盒深度审计（`whitebox-deep-audit`｜阶段 3）

> 记本文件所在目录为 `<SKILL_DIR>`。目录内已自带 `strix/` 完整源码与 `STRIX-GUIDE.md` 白盒使用说明书，**无需用户手动去 GitHub 下载 Strix**；运行 `run.py` 会自动检查环境，未安装时自动用自带 `./strix` 源码创建 `.venv` 装依赖（内网可传 `--pip-index-url <企业PyPI源>`），并自动关闭遥测、设置 GLM 专属缓存块（`STRIX_CACHE_BLOCK_TOKENS=64`）。

## 两条硬性铁律
1. **必须沙盒实证（零猜测噪声）**：仅呈现经过隔离沙盒实证的漏洞，未验证猜测一律丢弃。
2. **必须抓 CWE 漏洞本质**：沿 `入口 → 信任边界 → 共享控制点 → 触发点` 合并重复表象为 1 条 CWE 根因，针对共享控制点给最小修复方案。

---

## 一、扫前 15 秒摸底（决定怎么“智慧地用 Strix”）

**不要一上来就盲敲 `--scan-mode deep` 烧预算！** 先花 15 秒只读浏览目标仓库根目录（`package.json`、`pom.xml`、`pyproject.toml`、`go.mod`、`Dockerfile` 等），向用户确认并快速判断 4 件事：

1. **扫描场景**：
   - 全仓发版前深扫（`--scan-mode deep --scope-mode full`）
   - 常规主干巡检（`--scan-mode standard --scope-mode full`）
   - **PR / 改完代码精准复验**（`--scan-mode quick --scope-mode diff --diff-base origin/main`）
2. **技术栈与重点风险**（用于精准点菜 `--skills`，每次选 **2–5 个最匹配的**，别乱堆）：
   - **框架**：`springboot`、`fastapi`、`django`、`nestjs`、`nextjs`
   - **鉴权与越权**：`authentication_jwt`、`oauth`、`idor`、`broken_function_level_authorization`、`mass_assignment`、`business_logic`
   - **注入与服务端高危**：`sql_injection`、`nosql_injection`、`query_language_injection`、`rce`、`argument_injection`、`ssrf`、`ssti`、`xxe`、`path_traversal_lfi_rfi`、`insecure_deserialization`、`insecure_file_uploads`、`race_conditions`
   - **前端与协议**：`xss`、`csrf`、`prototype_pollution`、`browser_security`、`graphql`、`http_request_smuggling`
   - **AI / Agent / 云原生 / 依赖**：`llm_applications`、`llm_prompt_injection`、`agentic_system_security`、`kubernetes`、`aws`、`azure`、`gcp`、`supabase`、`firebase`、`electron_desktop_apps`、`dependency_cve_scanning`、`source_aware_sast`
3. **有没有加分上下文**：
   - 仓库里有没有 `openapi.yaml` / `swagger.json`？（可用 `--extra-target ./openapi.yaml` 喂给 Strix）
   - 有没有安全边界文档 `policy.md` 或重点关注模块说明？（用 `--workspace-file ./policy.md:policy.md` 安全投进沙盒，不改原仓库）
   - 有没有已授权的本地/预发运行环境？（用 `--extra-target https://staging...` 直接开启**灰盒联审**）
4. **预算与 GLM 分层**：默认 `--max-budget 5`（大仓建议 `8–12`）；如用户同时有 Flash / 5.3 / 5.4 权限，优先启用 **GLM 三档分层省钱提速**。

---

## 二、把 Strix 白盒用溜：5 种高频实战打法

首次运行若提示未配 GLM 环境，直接执行一次自带 `--setup`（写入 `~/.config/sec-audit/env`，权限 `0600`，与其他安全 Skill 共享）：
```bash
export INPUT_GLM_KEY="你的智谱Key"
python3 "<SKILL_DIR>/run.py" --setup --profile public-zdr --provider coding-plan --model glm-5.3 --test-connection
# 企业内网私有化：--profile onprem-airgap --api-base https://glm.intranet.corp/v1 --sandbox-image <内网镜像>
```

### 打法 1：技术栈精准点菜 + GLM 三档分层（最省钱高效的日常主力）
```bash
python3 "<SKILL_DIR>/run.py" \
  --target "<本地代码目录>" \
  --scan-mode standard \
  --skills "springboot,authentication_jwt,idor,sql_injection,dependency_cve_scanning" \
  --effort-models "glm-5.3-flash,glm-5.3,glm-5.4" \
  --dedupe-model "glm-5.3-flash" \
  --max-budget 8
```
*(侦察、常规检查和漏洞去重自动走便宜快速的 `glm-5.3-flash`，中层走 `glm-5.3`，复杂跨文件攻击链才拉 `glm-5.4`。)*

### 打法 2：PR 增量变更 / 修复后精准复验（几分钟出结果）
```bash
python3 "<SKILL_DIR>/run.py" \
  --target "<本地代码目录>" \
  --scan-mode quick \
  --scope-mode diff \
  --diff-base origin/main \
  --fail-on high \
  --max-budget 3
```

### 打法 3：灰盒联审 + 投递业务规则 / 接口文档
当本地既有源码又有已授权测试环境（或有 `policy.md` / `openapi.yaml`）时：
```bash
python3 "<SKILL_DIR>/run.py" \
  --target "<本地代码目录>" \
  --extra-target "http://localhost:8080" \
  --workspace-file "./policy.md:policy.md" \
  --skills "fastapi,idor,business_logic,api_spec_testing" \
  --instruction "重点排查多租户越权和文件上传路径穿越，跳过 tests/ 目录" \
  --max-budget 8
```

### 打法 4：预算触顶 / 中途中断 → 断点续扫（绝不重头白烧钱）
运行结束时会打印 `Strix 原始运行目录` 与续扫命令，直接续跑即可保留已完成的侦察与线索：
```bash
python3 "<SKILL_DIR>/run.py" \
  --resume "<上次的run_name>" \
  --resume-work-dir "<上次的_engine_work目录>" \
  --max-budget 10
```

### 打法 5：本地离线 Web 看板 + 预演体检
- 只检查参数、环境与生成的 Strix 命令而不发包：加 `--dry-run`。
- 打开 Strix 自带本地可视化面板（查看多 Agent 协作图与实证详情，100% 本地不外发）：
  ```bash
  python3 "<SKILL_DIR>/run.py" --view
  ```

---

## 三、扫后汇报与源码复核（默认只读，不擅自改代码）

脚本完成后读取 `audit_runs/<run-id>/audit_report.md` 和 `findings.json`：
1. **先核验是否完整跑完**：若报告提示“因触达预算上限提前中止”，明确告知用户**不可视为安全通过**，并直接给出 `--resume` 续扫命令；
2. **源码逐条复核**：打开对应 `file:line` 快速确认是真实公开入口可达、且共享控制点确实缺少校验，核实补丁行号准确；
3. **清晰汇报**：① 摘要（实证根因数、归并表象数、拦截噪声数、实耗费用）；② 逐条 CWE 根因、共享控制点、沙盒验证摘要与最小 Fix 方案；
4. **询问确认**：*“以上均为隔离沙盒实证的 CWE 根因问题。请告诉我需要修复哪几条（如‘修复第 1 条’或‘全部修复’），确认后我在本地修改并复验。”*

---

## 四、用户确认后本地修复并复验

- **未经用户明确确认，严禁修改目标仓库任何源码。**
- 确认后：① 严格在**共享控制点**打最小补丁（避免局部创可贴）；② 运行项目既有单元测试并补一条无害回归断言；③ 使用打法 2（`--scope-mode diff --diff-base HEAD --scan-mode quick`）或重放原 PoC 完成定向复验并汇报结果。
