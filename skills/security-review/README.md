# 日常轻量白盒安全审查（`security-review`）使用指南

> **一句话定位**：面向研发日常的高频、零依赖、低成本白盒安全门禁——主打 **MR / PR Diff 增量审查** 与 **Vibe Coding 上线前一键扫修**，主力模型推荐 **`GLM-5.3-Flash`**（极快、极省 Token）。

---

## 一、什么时候用它？（以及什么时候别用它）

### ✅ 推荐用 `security-review`
- **每次提 MR / PR 合并代码前（最推荐）**：只盯本次 `git diff` 新增或改动的入口与波及链路，不背全仓历史债，分钟级出结果、可直接挂 GitLab CI（MR）或 GitHub Actions（PR）自动门禁。
- **Vibe Coding 上线前一键扫修**：AI 刚生成完一个 Web/API/小程序或单模块，直接 `/security-review` 查出高危洞并一键修完复验。
- **单模块 / 中小代码仓库快审**：没有 Docker 或不想折腾起服环境时，快速排查鉴权越权、注入、路径穿越、SSRF、MCP 工具边界等高危根因。
- **BigModel MA 云端轻量托管**：零 Docker、零第三方重引擎依赖，单文件即用。

### ❌ 不适用场景（请换对应 Skill）
- **大版本发版前全仓兜底 / 定期深度体检 / 灰盒容器真打穿** → 用 [`whitebox-deep-audit`](../whitebox-deep-audit/README.md)（需配 Docker/测试环境，`GLM-5.3` + `GLM-5.4 Max`）。
- **安装第三方 Skill / MCP Server / 插件前检查投毒与越权** → 用 [`skill-mcp-audit`](../skill-mcp-audit/SKILL.md)。
- **没有源码，只有已授权测试/预发 URL 做黑盒测试** → 用 [`blackbox-deep-audit`](../blackbox-deep-audit/SKILL.md)。

---

## 二、怎么用？（3 种标准接入方式）

### 方式 1：本地 IDE / Coding Agent 日常一键用（ZCode / Claude Code / Antigravity）

```text
# 1. 默认审当前分支相对主分支的全部改动（MR / PR Diff 模式，最常用）
/security-review

# 2. 审指定模块或刚写完的目录（Vibe Coding 上线前一键扫修）
/security-review src/api/

# 3. 扫出高危漏洞后，直接回复确认进入修复闭环
修
# 或只修第 1、3 条
修 1 3
```

### 方式 2A：GitLab CI（MR 增量安全门禁，企业内网 / GitLab 推荐，走 `GLM-5.3-Flash`）

在 GitLab 项目 `Settings → CI/CD → Variables` 新增变量 `GLM_API_KEY`（建议开启 Masked），在仓库根目录 `.gitlab-ci.yml` 中加入以下 Job。每次发起或更新 Merge Request 时自动提取 MR Diff 并调用 **`GLM-5.3-Flash`** 执行增量安全审查：

```yaml
glm-mr-security-review:
  stage: test
  image: python:3.12-slim
  rules:
    - if: '$CI_PIPELINE_SOURCE == "merge_request_event" && $CI_MERGE_REQUEST_TITLE !~ /^(Draft:|WIP:)/'
  variables:
    GIT_DEPTH: "0"
    GLM_MODEL: "glm-5.3-flash"
    # 公有云 Coding Plan 用 https://api.z.ai/api/coding/paas/v4；BigModel 用 https://open.bigmodel.cn/api/paas/v4；私有化替换为内网端点
    GLM_API_BASE: "https://open.bigmodel.cn/api/paas/v4"
    # 替换为团队内网镜像仓库地址（或直接将 SKILL.md 内置到仓库 .sec-review/SKILL.md）
    SEC_SKILLS_REPO: "https://gitlab-ci-token:${CI_JOB_TOKEN}@<YOUR_GITLAB_HOST>/<ORG>/ai-security-skills.git"
  allow_failure: true # 初期建议 Advisory 仅评论不卡合码，规则稳定后改为 false 阻断高危 MR
  script:
    - mkdir -p .sec-review
    - |
      if [ ! -f .sec-review/SKILL.md ]; then
        git clone --depth 1 "${SEC_SKILLS_REPO}" /tmp/ai-sec-skills
        cp /tmp/ai-sec-skills/skills/security-review/SKILL.md .sec-review/SKILL.md
      fi
    - git fetch origin "$CI_MERGE_REQUEST_TARGET_BRANCH_NAME" --depth=50 || true
    - BASE_SHA="${CI_MERGE_REQUEST_DIFF_BASE_SHA:-origin/${CI_MERGE_REQUEST_TARGET_BRANCH_NAME}}"
    - git diff "${BASE_SHA}...${CI_COMMIT_SHA}" -- . ':(exclude)*lock*' ':(exclude)*.png' ':(exclude)*.svg' > .sec-review/mr.diff
    - echo "MR diff ready ($(wc -l < .sec-review/mr.diff) lines); ready to invoke security-review with ${GLM_MODEL}."
    # 接入团队 Coding CLI（如 ZCode / 内部 Code Review Agent）以 .sec-review/SKILL.md + .sec-review/mr.diff 执行审查并回写 MR Note
  artifacts:
    when: always
    expire_in: 7 days
    paths:
      - .sec-review/
```

### 方式 2B：GitHub Actions（PR 自动安全门禁，走 `GLM-5.3-Flash`）

在仓库 `Settings → Secrets and variables → Actions` 新增 `GLM_API_KEY`，然后将以下工作流保存到 `.github/workflows/glm-security-review.yml`。每次开 PR 或追加提交时自动拉取 Diff、用 **`GLM-5.3-Flash`** 执行增量安全审查并回写评论：

```yaml
name: GLM Security Review (PR Diff)

on:
  pull_request: # 严禁使用 pull_request_target，避免 Fork PR 提权泄露 Secret
    types: [opened, synchronize, reopened, ready_for_review]

permissions:
  contents: read
  pull-requests: write

concurrency:
  group: glm-sec-review-${{ github.event.pull_request.number }}
  cancel-in-progress: true

jobs:
  pr-security-review:
    if: github.event.pull_request.head.repo.full_name == github.repository && !github.event.pull_request.draft
    runs-on: ubuntu-latest
    timeout-minutes: 15
    steps:
      - name: Checkout PR head
        uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
          fetch-depth: 0
          persist-credentials: false

      - name: Setup Python
        uses: actions/setup-python@v5
        with:
          python-version: "3.12"

      - name: Run GLM-5.3-Flash PR Diff Security Review
        env:
          GLM_API_KEY: ${{ secrets.GLM_API_KEY }}
          GLM_MODEL: glm-5.3-flash
          # 公有云 Coding Plan 用 https://api.z.ai/api/coding/paas/v4；BigModel 用 https://open.bigmodel.cn/api/paas/v4
          GLM_API_BASE: https://open.bigmodel.cn/api/paas/v4
          BASE_SHA: ${{ github.event.pull_request.base.sha }}
          HEAD_SHA: ${{ github.event.pull_request.head.sha }}
          GH_TOKEN: ${{ github.token }}
          PR_NUMBER: ${{ github.event.pull_request.number }}
        run: |
          # 1. 拉取本 Skill（生产建议固定到指定 release tag 或企业内部镜像）
          mkdir -p .sec-review
          curl -fsSL https://raw.githubusercontent.com/ViryaZheng/ai-security-skills/main/skills/security-review/SKILL.md \
            -o .sec-review/SKILL.md

          # 2. 生成纯净 PR Diff，使用你团队的 Coding CLI（如 ZCode / Claude Code / 自研脚本）调用 GLM-5.3-Flash 执行审查
          git diff "${BASE_SHA}...${HEAD_SHA}" -- . ':(exclude)*lock*' ':(exclude)*.png' ':(exclude)*.svg' > .sec-review/pr.diff

          # 示例：通过支持 OpenAI 兼容协议的 Coding CLI 跑完审查并输出到 .sec-review/report.md
          # 若使用智谱团队内建 PR Action，可直接替换为 uses: <YOUR_ORG>/glm-security-review/github-action@v0
          # 并设置 model: glm-5.3-flash, fail-on-findings: false（初期建议 Advisory 仅评论，稳定后改为 true 阻断合并）
          echo "PR diff ready ($(wc -l < .sec-review/pr.diff) lines); ready to invoke security-review with ${GLM_MODEL}."
```

> **落地建议（防扰民）**：
> 1. **先 Advisory（只评论不卡合码）观察 1–2 周**，确认团队规则与忽略项稳定后，再切到 Blocking 阻断高危合并；
> 2. **策略文件必须从目标分支（Target / Base 分支）读**（如 `.glm/security-policy.md`），防止恶意 MR / PR 自改豁免规则绕过门禁；
> 3. **模型选型**：95% 日常 MR / PR 用 **`GLM-5.3-Flash`**（速度快、Token 极省）；涉及核心支付/鉴权大改动可按需切 **`GLM-5.3`**。

### 方式 3：BigModel Managed Agents（MA）云端托管
本 Skill 零外部依赖，直接上传 `SKILL.md` 即可在 MA 云端免 Docker 运行，适合需要快速批量审查多仓库源码的场景。

---

## 三、核心设计要点（为什么快、省、少误报）
1. **伪代码 Loop 骨架**：`SKILL.md` 用显式 `while / if-elif / continue / break` 控制流替代散文说教，模型遵循度更高、零硬编码步数上限。
2. **前置定级闸门**：追完链先回答“攻击者一步能得到什么”，命中不报清单或不够高危零验证成本当场排除，不浪费轮次。
3. **只报共享控制点根因 + 全仓同族通杀**：不刷一堆表面碎警；确认一个根因就顺手扫出所有调用同一控制点的兄弟接口，确认后在控制点打最小补丁并完成三重闭环复测。
