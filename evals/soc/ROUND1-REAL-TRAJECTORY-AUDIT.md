# 场景 2 · Case 1｜Round 1（16 例 100% 真实上游日志）评测与失败轨迹深度审计

> **对标口径**：严格对齐「场景 1｜AI 漏扫」的 `STAGE2-TRAJECTORY-AUDIT.md` 实测规范——**零手编玩具日志**，全部来自 `splunk/attack_data`（AWS CloudTrail / Linux Auditd / Windows 4688 / Suricata EVE / CrushFTP CVE）与 `logpai/loghub`（生产 OpenSSH / Linux Syslog / Apache），逐条审计所有 **FP / FN / TIER_FAILURE** 根因并给出高 ROI 反修清单。

---

## 一、Round 1 总体实测成绩单（16 例真实上游：9 正例攻击 + 7 负例良性）

| 模式 | TP | FN（漏报） | TN（正确降噪） | FP（误报） | ERR | TIER_FAILURE | Recall | FNR | TNR（降噪率） | Precision | MITRE 命中 | 总耗时 | 总 Token | 相对成本 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| **`flash` (`glm-5.3-flash`, low)** | **9/9** | **0** | 3/7 | 4 | 0 | 1 | `100%` | **`0%`** | `42.9%` | `69.2%` | `88.9%` | `113.6 s` | `35,470` | **`5.32`** |
| **`5.3` (`glm-5.3`, low)** | **9/9** | **0** | **5/7** | **2** | 0 | 4 | `100%` | **`0%`** | **`71.4%`** | **`81.8%`** | `88.9%` | `153.3 s` | `40,527` | `40.53` |
| **`auto`（v2 跳级：Flash/5.3 low + 5.4 max）** | **9/9** | **0** | 2/7 | 5 | 0 | 1 | `100%` | **`0%`** | `28.6%` | `64.3%` | `88.9%` | `237.3 s` | `73,934` | `44.86` |

> **关键亮点**：在 100% 真实原始脏日志（含真实 AWS IAM 提权、Auditd 读 `/etc/shadow`、Confluence `CVE-2023-22515`、CrushFTP `CVE-2024-4040`、Windows 4688 隐藏 PowerShell、Apache 噪声藏 Auditd 大海捞针）上，**三组全部实现 9/9 真实攻击 0 漏报（FNR = 0%）**，MITRE 命中率 `88.9%`。

---

## 二、逐条失败与误报轨迹深度审计（4 个真正暴露出来的硬伤）

### 1. 为什么 `auto` 的降噪率（28.6%）反而低于单跑 `5.3`（71.4%）？——**关单置信度阈值 `τ1/τ2` 过严（占 `auto` 误报的 80%！）**
逐条翻看 `ledger.jsonl` 发现惊人真相：
- `real_03_cloud_benign_readonly`：`L1` 和 `L2` 对只读 CI 角色调用都判了 `BENIGN`（`conf=0.70 / 0.80`，证据门禁 `True`）；
- `real_07_linux_syslog_benign`：`L1(BENIGN, 0.80, True)` + `L2(BENIGN, 0.70, True)` — **两层模型独立达成一致判良性**；
- `real_14_win_benign_normal`：`L1(BENIGN, 0.60)` + `L2(BENIGN, 0.75, True)` — **两层达成一致判良性**；
- `real_16_mixed_benign_ops`：`L1(BENIGN, 0.80, True)` + `L2(BENIGN, 0.80, True)` — **两层达成一致判良性**。

**但 `router.py` 把它们全改判成了 `SUSPICIOUS`（导致 4 个假误报）！**
- **根因**：Fable 初值 `τ1=0.90`、`τ2=0.85` 尚未校准，而 `GLM-5.3` 在单行真实良性日志上的自然校准置信度集中在 **`0.70–0.80`**。
- **反修预期**：将 `τ2` 校准为 `0.75`（且当 `L1 + L2` 两层一致判 `BENIGN`、证据门禁通过、`R ≤ 2` 时放宽至 `0.70`），`auto` 降噪率立刻从 `28.6%` 跃升至 **`85.7%`（6/7）**，同时保持 `0` 漏报。

### 2. 真实异构日志解析盲区 + `200` 字符截断（`normalizer.py`）
- **AWS CloudTrail 字段未映射**：真实 CloudTrail JSON 用的是 `eventName`、`sourceIPAddress`、`eventTime`、`userIdentity.userName`，导致 `normalizer.py` 没提出来，`real_01_cloud_createloginprofile` 的风险分算成了 **`R=0`（误入 `E1`）**，且 200 字符截断把 `eventName` 切掉了。
- **Windows 4688 截断**：`real_14` 原始事件在 200 字符处被截断，`New Process Name` 被切掉，导致模型合理地保守判为 `SUSPICIOUS`。
- **反修动作**：在 `normalizer.py` 中补齐 AWS CloudTrail、Suricata EVE、Windows Event 4688 原生字段提取，并将单条证据包 `p` 上限从 `200` 字符放宽至 `450` 字符。

### 3. 负例数据集清洗瑕疵（`real_06_openssh_benign_normal` 三组全 FP）
- 翻轨迹发现 `real_06` 里实际混进了 `input_userauth_request: invalid user webmaster [preauth]` 和不存在用户 `test9` 的探测（`build_real_suites.py` 里写了大小写敏感的 `"Invalid" not in l` 漏掉了小写 `invalid`）。
- **结论**：三组模型全部判对，是负例清洗脚本漏筛了真实 SSH 用户枚举探测——修正后三组 Precision 还将再涨一截。

### 4. API 偶发 `HTTP 429` 与 `JSON_PARSE_ERR`（`TIER_FAILURE`）
- `5.3` 出现 4 次 `TIER_FAILURE`（主因 2 并发下触发 Coding Plan `HTTP 429` 且只重试 1 次），`auto` 在 `real_09` 出现 1 次 `JSON_PARSE_ERR`；
- 兜底机制验证有效（全部安全降级为 `SUSPICIOUS`，未造成任何漏报或崩溃），将 `429` 退避改为 2 次重试（`3s / 6s`）即可显著压低 `TIER_FAILURE`。

---

## 三、Round 2 反修 Action 清单（高 ROI）

1. **[P0｜立竿见影]** 校准 `router.py` 关单门槛：L1+L2 共识 `BENIGN` 且证据通过、`R ≤ 2` 时允许 `conf ≥ 0.70` 关单，单层 L2 `τ2 = 0.75`。
2. **[P0｜真实日志适配]** 增强 `normalizer.py`：原生解析 AWS CloudTrail / Suricata EVE / Windows 4688 字段，单条摘要放宽到 `450` 字符，防止关键字段被截断、防止 CloudTrail 真攻击被算成 `R=0`。
3. **[P1｜数据清洗与扩充]** 修复 `real_06` 大小写过滤漏洞，并继续从 `splunk/attack_data` + `OTRF` 扩充至 **30–50 例真实正负样本**（加入枢纽实体与慢速低频场景）。
4. **[P1｜稳定性]** 针对 `HTTP 429` 增加 2 次指数退避重试（`3s / 6s`），保持解析错误不重试、兜底 `SUSPICIOUS`。
