# 发版深度白盒与灰盒攻防验收（`whitebox-deep-audit`）使用指南

> **一句话定位**：面向**定期全仓体检、大版本发版前专项审计、核心后端灰盒攻防验收**的重装实证引擎——“带源码视野的黑盒攻防”，**必须配好 Docker 容器或预发测试环境，真起服打穿才算数**。推荐模型分层：**`GLM-5.3`（广：架构/入口摸排与常规验证）+ `GLM-5.4 Max`（深：高危复杂利用链容器真打穿）**。

---

## 一、什么时候用它？（以及什么时候别用它）

### ✅ 推荐用 `whitebox-deep-audit`
- **定期全仓安全体检（最推荐）**：例如每周/双周夜间定时 Cron 或 GitLab CI / GitHub Actions 流水线全自动跑一遍主分支，兜底日常 MR/PR 审查可能遗漏的跨模块复杂链。
- **大版本发版前专项审计**：核心后端、多服务/复杂鉴权链上线前，要求在隔离容器里把真实应用跑起来发真实载荷打穿，出零嘴炮实证报告。
- **灰盒攻防验收（效果最好）**：同时提供本地源码 + 已部署的预发/测试环境 URL（或 `openapi.yaml`），省去复杂中间件起服摩擦，兼顾源码精准导航与真实运行时流量打穿。

### ❌ 不适用场景（请换对应 Skill）
- **日常 MR/PR Diff 快审 / Vibe Coding 一键扫修 / 无 Docker 环境（含 MA 云端）** → 用 [`security-review`](../security-review/README.md)（零依赖、分钟级、走 `GLM-5.3-Flash`）。
- **无源码在线 URL / API 网关纯黑盒测试** → 用 [`blackbox-deep-audit`](../blackbox-deep-audit/SKILL.md)。
- **安装第三方 Skill / MCP 插件前准入检查** → 用 [`skill-mcp-audit`](../skill-mcp-audit/SKILL.md)。

---

## 二、前置环境准备（一次性配好，3 分钟）

1. **启动 Docker**：确保 `docker info` 正常返回（本机 Mac Apple Silicon / Linux `x86_64` 均可，内置沙盒镜像原生支持双架构）。
2. **配置智谱 GLM 环境**（统一写入 `~/.config/sec-audit/env`，权限 `0600`）：
   ```bash
   export INPUT_GLM_KEY="你的_BigModel_或_Coding_Plan_Key"
   python3 skills/whitebox-deep-audit/run.py --setup \
     --profile public-zdr \
     --provider coding-plan \
     --model glm-5.3 \
     --reasoning-effort high \
     --test-connection
   ```
   *(企业专属 VPC 或央国企纯内网离线部署参数详见 [`STRIX-GUIDE.md`](./STRIX-GUIDE.md)；封装层已强制关闭全部第三方遥测、更新检查与远程价格表拉取，满足纯内网 0 外联要求。)*
3. **预检就绪**：
   ```bash
   python3 skills/whitebox-deep-audit/run.py --target /path/to/your-repo --dry-run
   ```

---

## 三、怎么用？（3 种标准模式）

### 方式 1：IDE / Coding Agent 交互全闭环（查 → 容器打穿 → 源码核对 → 修 → 秒级复测）
```text
# 1. 白盒全仓深度审计
/whitebox-deep-audit /path/to/your-repo

# 2. 灰盒联审（源码 + 已启动测试环境 URL + 业务安全规则）
/whitebox-deep-audit /path/to/your-repo --extra-target http://host.docker.internal:8000 --workspace-file ./policy.md:policy.md

# 3. 确认修复后，Agent 自动在共享控制点打最小补丁，并调 --mode verify-only 重放原 PoC 验收
修
```

### 方式 2：无人值守定期全仓 / 灰盒深度扫（Cron / 夜间 CI，无需外部 IDE）
`run.py` 的 `--mode full` 完整内置了瘦身后的伪代码 Loop（Root 用 `GLM-5.3` 摸清入口与控制面 → 派生并行 Subagents 用 `GLM-5.3` / `GLM-5.4 Max` 在共享容器里并发打穿），可直接配成每周定时任务：

```bash
# 例：每周六凌晨 02:00 定期扫主分支，产出中文实证报告 audit_runs/wb-*/audit_report.md
python3 skills/whitebox-deep-audit/run.py \
  --mode full \
  --target /srv/repos/core-backend \
  --extra-target http://staging-api.internal:8080 \
  --workspace-file /srv/repos/core-backend/policy.md:policy.md \
  --effort-models "glm-5.3,glm-5.4" \
  --dedupe-model "glm-5.3-flash" \
  --max-budget 8 \
  --fail-on high
```

### 方式 3：修复后秒级重放复测 / 单点候选验真（`--mode verify-only`）
修完补丁后或已锁定 1–3 个具体高危线索时，用单 Agent 直入容器复测，跳过多 Agent 调度与全仓侦察：
```bash
python3 skills/whitebox-deep-audit/run.py \
  --mode verify-only \
  --target /path/to/your-repo \
  --workspace-file ./candidates.md:candidates.md \
  --max-budget 2
```

---

## 四、底层运行机制（为什么比原生重型引擎省 60%+ 且真能打穿）
1. **瘦身装入我们的伪代码 Loop（零修改上游 `./strix` 源码）**：通过 Strix 原生 `replace_root_scan_prompt` + 瘦身子技能 + `select_tools` 裁剪，砍掉原生 150KB 重型静态全家桶提示词与冗余工具，只保留「Root 快速摸清架构与入口 → 并行 Subagents 共享热容器 + Caido 抓包真起服打穿 → 结构化实证上报」。
2. **三档模型各司其职**：Root 规划与常规攻击面用 **`GLM-5.3`**，高危复杂链打穿用 **`GLM-5.4 Max`**，去重裁判用 **`GLM-5.3-Flash`**，并统一按各自真实单价计入预算护栏。
3. **只报容器真打穿的共享控制点根因**：所有未实证项自动拦截归入 `dropped_unverified`（外层按需作线索），预算触顶或截断时绝不输出“安全通过”，直接给出 `--resume` 续扫命令。
