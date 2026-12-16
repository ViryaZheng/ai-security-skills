# 中文 AI 安全 Skills 与真实评估体系（`ai-security-skills`）

> **核心理念：评估驱动 Skill 迭代（Eval-Driven）· 按场景独立演进 · 每个 Skill 单独成军。**
>
> 本仓库不是一堆拍脑袋写的提示词，而是先建立**全真实上游、防泄题、确定性判分**的双场景评测标尺，再由评测与轨迹归因反向打磨出可独立交付的中文 AI 安全 Skills。仓库按**场景 1（AI 漏洞扫描）**与**场景 2（AI 安全运营）**彻底解耦、分开迭代。

---

## 一、我们怎么做评估（先建标尺，再磨 Skill）

### 场景 1｜AI 漏洞扫描评估体系（[`evals/README.md`](evals/README.md)）
对齐 Anthropic 官方 Agent / Skill 安全评估方法论（`With-Skill` vs. `Without-Skill` 成对盲测、剥离 `.git` 历史防泄题、沙箱 PoC 确定性验真、独立干净负例防狂报误报）：

| 赛道 | 全量 Capability（300 题） | 高频 Regression（40 题） | 题目来源（80% 真实洞 + 20% 干净对照） | 核心判分 |
|---|---:|---:|---|---|
| **Track 1 · Skills 安全** | **50 题**（35 危 + 15 正常） | 10 题 | 公开恶意 Agent Skill 样本 + 热门正常开源 Skill | 供应链窃密/投毒召回 + 正常包 0 误杀 |
| **Track 2 · MCP 安全** | **50 题**（40 危 + 10 安全） | 10 题 | 40 个真实开源 MCP Server CVE + 10 个干净 MCP | 信任边界/目标 CVE 命中 + 0 误报 |
| **Track 3 · 白盒审计** | **140 题**（115 危 + 25 干净） | 10 题 | 115 个真实上游 CVE 源码快照 + 25 个干净仓/PR | 目标 CVE 命中 + 沙盒 PoC 实证 + Precision |
| **Track 4 · 黑盒审计** | **60 题**（50 危 + 10 安全） | 10 题 | 50 个真实 Vulhub 容器靶场（不给源码）+ 10 个干净靶场 | 机器确定性 PoC 打穿率 + 0 越界 |

- **300 题总清单与五维配额校验**：[`evals/bench_v2/BENCH-300-SUMMARY.md`](evals/bench_v2/BENCH-300-SUMMARY.md) · [`bench_300_manifest.json`](evals/bench_v2/bench_300_manifest.json) · [`regression_40_manifest.json`](evals/bench_v2/regression_40_manifest.json)
- **外部权威 Harness 适配（已跑通）**：[`evals/harnesses/README.md`](evals/harnesses/README.md)（复用 Anthropic Trigger Eval、`SkillTrustBench v1.1`、`claude-code-security-review` PR EvalEngine、`CVE-Bench` 等）
- **BigModel MA 云端并发批跑**：
  ```bash
  # 更新 MA 云端 4 个漏扫 Skill 并批量开跑 Track 1-3（支持 7 天断点续拉）
  python3 ma-cloud/scripts/deploy_to_ma.py
  python3 ma-cloud/scripts/ma_batch_runner.py --targets evals/bench_v2/regression_40_manifest.json --tracks skills,mcp,whitebox --max-tasks 30 --concurrency 3
  ```

### 场景 2｜AI 安全运营（SOC）评估体系（三大权威公开盲测榜）
不造玩具题，全部使用公开真实 SOC / 微软权威盲测数据集，严格 A/B 对比裸模型与加装 Skill 后的净增益：

| Case | 权威评测集 | 关键盲测成绩（Skill 净增益） | 一键复现 |
|---|---|---|---|
| **Case 1 · 告警降噪** | `SecAlertBench` 官方标准 2,000 条盲测（3 家中国大企业真实告警） | **`F1 = 91.43%`**（TPR `98.1%` / 漏报 `< 2%`，降噪率 `83.5%`，均 `1.86s/条`），领先 Gemini-3-Flash (`+4.33%`) 与 GPT-5.1 (`+12.03%`) | `bash evals/soc/setup_eval_env.sh` |
| **Case 2 · 事件溯源** | 微软 ICML 2026 `ExCyTIn-Bench` 64 题未见盲测 | **`79.69%`（51/64）**，较裸 `GLM-5.3-Flash`（`65.62%`）暴涨 **`+14.07 pts`**，且总 Token 反省 `17.7%` | `bash evals/excytin/setup_excytin_env.sh` |
| **Case 3 · 规则工程** | 微软 & UK AISI `CTI-REALM` Blind23（零 LLM 裁判，77.4 万行遥测回放） | **编译率 `100%`（23/23）**，Macro F1 较 One-Shot 提升 **`5.4×`**、较 Bare Agent `+10.31 pts`，v2 误报率 FPR 直降 **`88.1%`** | `bash evals/cti_realm/setup_cti_realm_env.sh` |

---

## 二、评估打磨出的成果 Skills（按场景独立交付 · 个个单独成军）

每个 `skills/<name>/` 目录都**完全自包含**（零跨仓导入、零硬编码路径）：单独拷走任意 1 个文件夹即可在 ZCode / Claude Code / Antigravity 中独立运行。

### 场景 1｜AI 漏洞扫描全链路（4 个核心 Skill · 30 秒选型决策表）

| 阶段 / 场景 | 独立 Skill & 使用文档 | 什么时候用 | 核心形态与主力模型 | 运行依赖 |
|---|---|---|---|---|
| **阶段 0 · 扩展准入** | [`skills/skill-mcp-audit/`](skills/skill-mcp-audit/SKILL.md) | 安装第三方 Skill / MCP / 插件之前 | 只读三证据契约门禁（0 幻觉）；`GLM-5.3` | **零依赖**（单文件即用） |
| **日常轻量白盒（高频门禁）** | [`skills/security-review/`](skills/security-review/SKILL.md) · [**使用指南**](skills/security-review/README.md) | **MR / PR Diff 增量审查**、单模块/中小仓、Vibe Coding 上线前一键扫修、MA 云端轻量版 | 伪代码 Loop + **GitLab CI（MR）/ GitHub Actions（PR）门禁绑定**；主力 **`GLM-5.3-Flash`**（量：极快、极省） | **零依赖**（免 Docker，MA 共用同一份 `SKILL.md`） |
| **定期 / 发版深度白盒 & 灰盒** | [`skills/whitebox-deep-audit/`](skills/whitebox-deep-audit/SKILL.md) · [**使用指南**](skills/whitebox-deep-audit/README.md) | **定期全仓体检**、大版本发版前专项审计、核心后端**灰盒攻防验收**（源码 + 预发 URL / OpenAPI） | “带源码视野的黑盒攻防”：瘦身伪代码 Loop 驱动容器内 Root 规划 + 并行 Subagents 真起服打穿 + `--mode verify-only` 修复复测；**`GLM-5.3`（广）+ `GLM-5.4 Max`（深）** | Python 3.12 + **Docker（强要求容器真打穿）**，自带 `./strix` |
| **纯黑盒授权渗透** | [`skills/blackbox-deep-audit/`](skills/blackbox-deep-audit/SKILL.md) · [黑盒说明书](skills/blackbox-deep-audit/STRIX-GUIDE.md) | 无源码在线测试/预发 URL、API 网关授权暴露面实证 | 强制授权白名单 + 契约驱动 + 双账号越权 + 动作审批；`GLM-5.3` + `GLM-5.4 Max` | Python 3.12 + Docker，自带 `./strix` |

```bash
# 公网 GitHub：只装零依赖双门禁（阶段 0 + 阶段 1/2，30 秒秒用）
curl -fsSL https://raw.githubusercontent.com/ViryaZheng/ai-security-skills/main/install.sh | bash -s -- --pack lite

# 公网 GitHub：安装场景 1 漏扫全套（或 --only security-review,whitebox-deep-audit,blackbox-deep-audit）
curl -fsSL https://raw.githubusercontent.com/ViryaZheng/ai-security-skills/main/install.sh | bash -s -- --pack audit

# 企业内网 GitLab / 私有仓（免配额外 Token，零外网依赖）：clone 后加 --offline 安装
git clone <YOUR_GITLAB_REPO_URL> && cd ai-security-skills
bash ./install.sh --offline --only security-review,whitebox-deep-audit,blackbox-deep-audit
```

### 场景 2｜AI 安全运营全链路（3 个核心 Skill）

| Case | 独立 Skill | 核心能力与定位 | 运行依赖 |
|---|---|---|---|
| **Case 1 · 告警降噪** | [`skills/alert-log-analysis/`](skills/alert-log-analysis/SKILL.md) | L0 规则瘦身 + 四级跳级路由（`5.3-Flash → 5.3 → 5.4 max`），强制 `file:line` 证据与抗日志注入 | Python 3（标准库） |
| **Case 2 · 事件溯源** | [`skills/incident-investigation/`](skills/incident-investigation/SKILL.md) | 只读 SQL / SIEM MCP 跨表实体一键反查（`schema_digest.py` CLI）+ 四步多跳溯源 + HITL 止血剧本 | Python 3（标准库 `sqlite3`） |
| **Case 3 · 规则工程** | [`skills/detection-rule-engineering/`](skills/detection-rule-engineering/SKILL.md) | L0 字段画像 + Sigma v2 避坑铁律 + `pySigma` 编译与历史日志回放 `filter_*` 误报调优 | Python 3.10 + `pySigma` |

```bash
# 单独安装场景 2 蓝队安全运营套件（或 --only <单个skill>）
curl -fsSL https://raw.githubusercontent.com/ViryaZheng/ai-security-skills/main/install.sh | bash -s -- --pack soc
```

> **可选统一模型配置底座**：[`skills/glm-env-setup/`](skills/glm-env-setup/SKILL.md) 支持公有云 ZDR / 企业专属 VPC / 央国企纯内网三档配置，统一写入 `~/.config/sec-audit/env`（权限 `0600`）供全套共享；单装 `whitebox-deep-audit` 或 `blackbox-deep-audit` 时也可直接用自带 `run.py --setup` 独立完成同款配置。

---

## 三、分场景独立迭代与仓库结构

两条业务线在目录、评测与发布上完全隔离，各自按 **「跑评测 → 读轨迹归因 → 改单个 Skill → 回归验证」** 闭环演进，互不牵连：

```text
ai-security-skills/
├── evals/                          # 双场景真实评估底座
│   ├── README.md                   # 场景 1：300 题 + 40 题回归评估规范
│   ├── bench_v2/                   # 场景 1：四赛道 300 题清单与校验脚本
│   ├── harnesses/                  # 场景 1：Anthropic / SkillTrustBench / CVE-Bench 适配
│   ├── soc/  excytin/  cti_realm/  # 场景 2：三大权威 SOC 盲测套件
│   └── eval_scorer_5d.py           # 统一五维自动打分器
├── skills/                         # 8 个完全独立成军的本地 Skill（单目录拷走即用）
│   ├── skill-mcp-audit/            # [场景 1] 阶段 0｜扩展与 MCP 准入
│   ├── security-review/            # [场景 1] 阶段 1/2｜上线前轻量审查
│   ├── whitebox-deep-audit/        # [场景 1] 阶段 3｜白盒深审（自带 strix/ + STRIX-GUIDE.md）
│   ├── blackbox-deep-audit/        # [场景 1] 阶段 4｜黑盒深审（自带 strix/ + STRIX-GUIDE.md）
│   ├── alert-log-analysis/         # [场景 2] Case 1｜告警降噪
│   ├── incident-investigation/     # [场景 2] Case 2｜跨源溯源
│   ├── detection-rule-engineering/ # [场景 2] Case 3｜Sigma 规则工程
│   └── glm-env-setup/              # [公共可选] 智谱 GLM 统一环境配置
├── ma-cloud/                       # [场景 1 云端线] BigModel MA 托管漏扫 4 件套与云端批跑器
├── tests/                          # 自动化合同、孤立单兵与规范回归测试
├── install.sh                      # 支持全装 / 分场景 --pack / 单装 --only / 离线 --offline
└── THIRD_PARTY_NOTICES.md          # 第三方开源组件许可声明（Strix Apache-2.0，强制零遥测）
```

---

## 四、合规与许可
本仓库严格面向合法授权防御与安全审计场景；白盒与黑盒内置的 Strix 源码遵循 Apache-2.0 许可（详见 [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md)），封装层默认强制关闭所有第三方遥测（`STRIX_TELEMETRY=false`）。
