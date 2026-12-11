# Strix 隔离安全审计引擎｜安装与使用说明书

> 适用对象：单独使用 `whitebox-deep-audit` / `blackbox-deep-audit` 的研发与安全工程师，以及希望直接把 **Strix** 当命令行工具接入智谱 GLM 模型的用户。
> 上游开源仓库：<https://github.com/usestrix/strix>（Apache-2.0 开源许可）。

---

## 一、Strix 是什么？和我们 Skill 是什么关系？

- **Strix 是底座工具**：一个基于 Docker 隔离沙盒的开源 AI 安全验证引擎（支持白盒代码审计与黑盒 Web/API 动态验证）。
- **我们的 Skill 是企业级最佳实践包装层**：你可以把 Strix **直接当命令行工具裸用**，也可以通过我们的 `whitebox-deep-audit` / `blackbox-deep-audit` Skill 来调用它——我们的包装层自动帮你补齐：
  1. **智谱 GLM 一键接入**：自动映射 OpenAI 兼容端点、模型名与自定义 Token 单价（让预算上限真实生效）；
  2. **强制零遥测**：默认锁死 `STRIX_TELEMETRY=false` 与 `DO_NOT_TRACK=1`，不向第三方外发信标；
  3. **企业安全硬护栏**：黑盒强制校验 `--authorized` + `authorized_scope.json` 主机白名单，杜绝误扫未授权站点；
  4. **实证过滤 + CWE 根因归并 + 中文 Fix 报告**：自动丢弃未经过沙盒验证的猜测噪声，按“CWE + 共享控制点”把多处表象合并为 1 条根因，并输出中文最小修复建议。

---

## 二、3 分钟快速安装（外网环境）

### 第 1 步：确认 Docker 已启动
```bash
docker info --format '{{.ServerVersion}}'
```
若提示未安装或未启动，请先安装并打开 Docker Desktop（macOS / Windows）或启动 `dockerd` 服务（Linux）。

### 第 2 步：安装 Strix CLI（已内置源码，无需访问 GitHub）
`whitebox-deep-audit` 与 `blackbox-deep-audit` 目录下的 **`strix/` 文件夹已直接包含完整的 Strix 源码与 `containers/` 构建文件**，直接本地安装即可：
```bash
# 方式 1（推荐·直接用 Skill 自带源码本地安装，支持内网私有 PyPI）
pip install ./strix
# 企业内网可指定私有 PyPI 源：
# pip install ./strix -i https://pypi.intranet.corp/simple

# 或隔离装进自带目录 strix/.venv（不污染系统 Python，脚本会自动优先识别它）：
python3 -m venv ./strix/.venv && ./strix/.venv/bin/pip install ./strix

# 方式 2（有外网时也可用官方脚本）
curl -sSL https://strix.ai/install | bash
```
安装完成后确认命令可用（若装在 `./strix/.venv` 中，我们的 `run_*_audit.py` 会自动优先调用，无需配置 PATH）：
```bash
strix --version
```
> 若全局安装后提示 `command not found`，把 `~/.local/bin` 加入 `~/.zshrc` 或 `~/.bashrc`：`export PATH="$HOME/.local/bin:$PATH"` 后重启终端。

### 第 3 步：提前拉取隔离沙盒镜像
```bash
docker pull ghcr.io/usestrix/strix-sandbox:1.4.2
```
*(若上游已更新默认镜像版本，也可拉取 `ghcr.io/usestrix/strix-sandbox:latest`，或通过 `~/.config/sec-audit/env` 中的 `AUDIT_SANDBOX_IMAGE` 显式锁定版本。)*

### 第 4 步：一键体检验收
在你的 `whitebox-deep-audit` 或 `blackbox-deep-audit` Skill 目录下执行：
```bash
python3 scripts/run_whitebox_audit.py --doctor
# 或黑盒：
python3 scripts/run_blackbox_audit.py --doctor
```
当输出 JSON 中的 `"docker_ready": true`、`"strix_ready": true`、`"sandbox_image_ready": true`、`"env_configured": true` 全部为 `true` 时，即表示底座已 100% 就绪。

---

## 三、接入智谱 GLM 模型（两种配置方式）

### 方式 A（推荐）：用 Skill 自带脚本写入 `~/.config/sec-audit/env`（权限 `0600`）
配好一次，白盒、黑盒及其他安全 Skill 全部自动复用，无需每次手敲环境变量：

```bash
export INPUT_GLM_KEY="你的智谱API_Key"

# 1) 公有云零留存（Coding Plan 或 open.bigmodel.cn）
python3 scripts/setup_env.py \
  --profile public-zdr \
  --provider coding-plan \
  --model glm-5.3 \
  --api-key-env INPUT_GLM_KEY \
  --test-connection

# 2) 企业专属 VPC 网关 / 国企纯内网私有化
python3 scripts/setup_env.py \
  --profile onprem-airgap \
  --api-base https://glm.intranet.corp/v1 \
  --model glm-5.3 \
  --sandbox-image registry.intranet.corp/sec/strix-sandbox:1.4.2 \
  --api-key-env INPUT_GLM_KEY \
  --print-airgap-guide
```

### 方式 B（直接裸用 Strix CLI 时）：手动导出环境变量
如果你不想经过封装脚本、想在终端直接调用 `strix` 命令，导出以下环境变量即可接入智谱 GLM 并关闭遥测：

```bash
# 模型标识（OpenAI 兼容接口需加 openai/ 前缀）
export STRIX_LLM="openai/glm-5.3"
export LLM_API_BASE="https://api.z.ai/api/coding/paas/v4"   # 国内开放平台用 https://open.bigmodel.cn/api/paas/v4
export LLM_API_KEY="你的智谱API_Key"
export STRIX_REASONING_EFFORT="high"

# 强制关闭第三方遥测
export STRIX_TELEMETRY="false"
export DO_NOT_TRACK="1"

# 可选：自定义 Token 单价（USD / MTok），确保 --max-budget 预算上限在自有端点上准确生效
export STRIX_LLM_INPUT_COST_PER_MTOK="1.00"
export STRIX_LLM_OUTPUT_COST_PER_MTOK="3.20"
export STRIX_LLM_CACHED_INPUT_COST_PER_MTOK="0.20"

# 可选：锁定本地/内网沙盒镜像
export STRIX_IMAGE="ghcr.io/usestrix/strix-sandbox:1.4.2"
```

---

## 四、两种使用方式速查

### 用法 1（推荐）：通过我们的 Skill 封装调用
**白盒深度审计（本地代码仓库）：**
```bash
python3 scripts/run_whitebox_audit.py \
  --target /path/to/your-repo \
  --scan-mode standard \
  --max-budget 5
```
*先只做体检与命令预演，可加 `--dry-run`；只审 PR 增量改动，可加 `--scope-mode diff`。*

**授权黑盒深度审计（测试/预发环境）：**
1. 复制白名单模板并填入已授权主机名：
   ```bash
   cp templates/authorized_scope.example.json ./authorized_scope.json
   ```
2. 执行授权扫描：
   ```bash
   python3 scripts/run_blackbox_audit.py \
     --target "http://localhost:8080" \
     --scope-file ./authorized_scope.json \
     --authorized \
     --scan-mode standard \
     --max-budget 8
   ```
产物统一落在 `audit_runs/<run-id>/audit_report.md`（已过滤未实证噪声 + 按 CWE 共享控制点归并 + 中文最小 Fix 建议）。

### 用法 2：直接裸用 Strix 命令行
```bash
# 1) 本地代码库白盒扫描（非交互模式 -n）
strix -n --target ./my-service --scan-mode quick --max-budget 5

# 2) 只审当前 Git 改动（CI / PR 门禁）
strix -n --target ./my-service --scan-mode quick --scope-mode diff --max-budget 3

# 3) 对已授权测试环境做黑盒验证
strix -n --target https://staging.example.internal --scan-mode standard --max-budget 8

# 4) 注入自定义中文审计规则文件（可直接复用我们 Skill 里的 directive）
strix -n --target ./my-service --instruction-file prompts/whitebox_directive.md --max-budget 5
```

| 常用参数 | 含义 | 推荐取值 |
|---|---|---|
| `-n` | 非交互模式（适合脚本/Agent/CI 自动运行） | 推荐始终带上 |
| `--target` | 本地代码目录路径（白盒）或已授权 URL（黑盒） | 必填 |
| `--scan-mode` | 扫描深度档位 | `quick`（冒烟）/ `standard`（常规）/ `deep`（发版前） |
| `--scope-mode` | 代码扫描范围（仅白盒） | `full`（全量）/ `diff`（增量）/ `auto` |
| `--max-budget` | 硬预算天花板（美元），用完自动收尾 | 白盒 `5`–`8`，黑盒 `8`–`12` |
| `--max-turns` | 单 Agent 最大轮次上限 | 默认 `120` |
| `--instruction-file` | 附加执行指令文件（例如中文 CWE 根因与非破坏性规则） | `prompts/whitebox_directive.md` 等 |

> **退出码约定**：`0` = 扫描完成且未发现漏洞；`2` = 扫描完成且检出漏洞；其他非零值 = 执行异常（查看日志）。

---

## 五、央国企 / 纯内网离线部署指南（0 字节出内网）

1. **在外网准备机上打包沙盒镜像**：
   ```bash
   docker pull ghcr.io/usestrix/strix-sandbox:1.4.2
   docker save -o strix-sandbox-1.4.2.tar ghcr.io/usestrix/strix-sandbox:1.4.2
   ```
2. **（可选）打包 Strix CLI 离线 Wheel**：
   ```bash
   mkdir -p strix-wheels
   pip download strix-agent -d strix-wheels
   ```
3. **通过摆渡机导入内网机器**：
   ```bash
   # 导入沙盒镜像
   docker load -i strix-sandbox-1.4.2.tar

   # 离线安装 CLI（若内网已有私有 PyPI 可直接 pip install -i <内网源> strix-agent）
   pip install --no-index --find-links=./strix-wheels strix-agent
   ```
4. **写入内网私有化模型配置**：
   使用 `setup_env.py --profile onprem-airgap --api-base <内网GLM地址> --sandbox-image ghcr.io/usestrix/strix-sandbox:1.4.2`，封装脚本会自动强制设置 `STRIX_TELEMETRY=false` 与 `DO_NOT_TRACK=1`。

---

## 六、常见问题速查

| 现象 / 报错 | 原因与解决方法 |
|---|---|
| `Docker 未启动或未安装` | 打开 Docker Desktop 或执行 `sudo systemctl start docker`，用 `docker info` 确认正常。 |
| `strix: command not found` | 运行 `curl -sSL https://strix.ai/install | bash`，并确认 `~/.local/bin` 已在 `PATH` 中。 |
| 拉取 `ghcr.io` 镜像慢或超时 | 配置国内/企业镜像加速，或按第五节在可联网机器 `docker save` 后离线 `docker load`。 |
| `HTTP 401 / 404` 模型报错 | 检查 `AUDIT_API_BASE` 是否以 `/v4` 或 `/v1` 结尾（不要多写 `/chat/completions`），确认 `AUDIT_MODEL` 名称与 Key 权限匹配，可用 `setup_env.py --test-connection` 秒级验证。 |
| 报告显示“预算耗尽（非安全通过）” | 预算上限触发导致扫描提前中止，不代表代码没漏洞。调高 `--max-budget`（如 `8`–`12`）或改用 `--scan-mode quick` 重跑。 |
| 黑盒报错“目标主机不在授权白名单中” | 这是安全硬护栏生效：请确认目标确实已获授权，将其主机名写入 `authorized_scope.json` 的 `allowed_hosts` 数组并传入 `--authorized`。 |
