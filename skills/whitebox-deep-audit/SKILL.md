---
name: whitebox-deep-audit
description: 对本地代码仓库执行隔离沙盒白盒深度安全审计，输出经过 PoC 实证的 CWE 根因分析与中文最小修复建议。当用户输入 /whitebox-deep-audit，或要求对主分支、发版前完整代码库、核心后端源码做白盒深度审计、沙盒验证漏洞并修复时使用。不用于日常 2 分钟轻量 PR 静态审查（用 security-review）或无源码在线 URL 黑盒测试（用 blackbox-deep-audit）。
license: Apache-2.0
compatibility: Requires Python 3.12+ and Docker. Bundles Strix v1.8.0 source under ./strix (auto-installs on first run).
---

# 白盒深度审计（`whitebox-deep-audit`）

> 记本文件所在目录为 `<SKILL_DIR>`。目录内置 `strix/` 源码，运行 [run.py](./run.py) 自动检查并安装依赖，无需手动下载 Strix。

**开箱示例（直接对 Agent 这样说）：**
- `用 whitebox-deep-audit 对 ./my-service 做发版前白盒深度审计，预算 8 美元`
- `用 whitebox-deep-audit 只扫相对 origin/main 的改动，quick 档快速复验`

## 硬红线（严禁违反）
1. **必须沙盒实证**：仅报告隔离沙盒实证的漏洞；无验证证据的静态猜测一律丢弃。
2. **按 CWE 共享控制点归并**：沿 `入口 → 信任边界 → 共享控制点 → 触发点` 合并重复表象为 1 条 CWE 根因，不刷表象碎警。
3. **默认只读**：未经用户明确确认，严禁修改目标仓库任何源码文件。

## 执行清单（按顺序推进）
- [ ] **1. 确认目标与 15 秒摸底**：明确本地代码目录、范围（全量 / `diff`）、档位（`quick`/`standard`/`deep`）和预算（默认 `$5`）；快速读根目录配置（`pom.xml`/`package.json`/`pyproject.toml`/`go.mod` 等）识别技术栈，检查是否有 `openapi.yaml` 或 `policy.md`。
- [ ] **2. 启动扫描（先用 `--dry-run` 校验，再正式运行）**：调用 [run.py](./run.py)（自动关遥测、设 GLM 缓存块 `64`、缺 Strix 自动用 `./strix` 源码装依赖）。
- [ ] **3. 源码复核与中文汇报**：读取 `audit_runs/<run-id>/audit_report.md` 与 `findings.json`，逐条核对源码真实 `file:line` 和入口可达性，按下方模板汇报并询问修哪几条。
- [ ] **4. 确认后修复并 diff 复验**：仅修改用户点名的条目 → 在共享控制点打最小补丁 → 跑既有单测并补 1 条回归断言 → 用 `diff` 模式或重放原 PoC 复验。

## 核心命令与按场景加参

**默认主命令：**
```bash
python3 "<SKILL_DIR>/run.py" --target "<本地代码目录>" --scan-mode standard --max-budget 5
```

**按场景按需附加参数（可组合）：**

| 场景 | 附加参数 |
|---|---|
| 按技术栈精准提效（推荐，每次挑 2–4 个） | `--skills "springboot,authentication_jwt,idor,sql_injection"`（全表见 [STRIX-GUIDE.md](./STRIX-GUIDE.md) 第四节） |
| GLM 三档分层省钱提速 | `--effort-models "glm-5.3-flash,glm-5.3,glm-5.4" --dedupe-model "glm-5.3-flash"` |
| PR 增量 / 修复后精准复验 | `--scan-mode quick --scope-mode diff --diff-base origin/main --fail-on high --max-budget 3` |
| 灰盒联审（同时有测试环境） | `--extra-target "http://localhost:8080"` |
| 投递业务规则或接口文档 | `--workspace-file "./policy.md:policy.md"` 或 `--extra-target "./openapi.yaml"` |
| 预算触顶 / 中断续扫 | `--resume "<上次run_name>" --resume-work-dir "<上次_engine_work>" --max-budget 10` |
| 预演体检 / 启动本地看板 | 加 `--dry-run`（不扣费）｜或单独运行 `python3 "<SKILL_DIR>/run.py" --view` |

## 失败处理与自愈规则
- **提示缺智谱 GLM 环境**：不要卡住，直接引导用户设置环境变量并用自带 `--setup` 写入 `~/.config/sec-audit/env`（权限 `0600`）：
  ```bash
  export INPUT_GLM_KEY="你的智谱Key"
  python3 "<SKILL_DIR>/run.py" --setup --profile public-zdr --provider coding-plan --model glm-5.3 --test-connection
  ```
- **纯内网自动装 `./strix` 失败**：附加 `--pip-index-url <企业PyPI源>` 重试；镜像拉取失败见 [STRIX-GUIDE.md](./STRIX-GUIDE.md) 第二节离线导入指南。
- **脚本异常退出（退出码非 0/2）**：读取 `audit_runs/<run-id>/engine.log` 末尾 50 行定位原因，不要盲目重试。
- **报告提示“触达预算上限提前中止”**：**严禁宣布安全通过**，明确告知未审完并给出 `--resume` 续扫命令。

## 汇报格式与修复前确认
1. **摘要**：审计是否完整完成、实证 CWE 根因数、归并表象数、拦截未验证噪声数、实际耗时/费用。
2. **逐条根因与修复**：`CWE-NNN`、严重度、精确 `file:line`、共享控制点、沙盒验证摘要、最小 Fix 方案。
3. **收尾提问**：*“以上均为沙盒实证的 CWE 根因问题。请告诉我需要修复哪几条（如‘修复第 1 条’或‘全部修复’），确认后我再修改本地代码并复验。”*

> **按需查阅**：需要挑选 `--skills` 完整技能名、查看纯内网离线部署步骤或排查错误时，再读取 [STRIX-GUIDE.md](./STRIX-GUIDE.md)。
