---
name: incident-investigation
description: 蓝队事件调查、跨源威胁溯源与 HITL 处置闭环（场景 2 · Case 2）。针对 Case 1 升级的真实威胁或任意安全线索，通过只读 SQL / SIEM MCP（SQLite / MySQL / Wazuh / Elastic / Splunk）跨多张异构日志表自主多跳追查，输出带表名、查询语句与原始行证据的 MITRE ATT&CK 攻击链时间线及待人工审批止血剧本。用户输入 /incident-investigation <日志库或线索>，或要求做威胁溯源、跨源攻击链还原、安全事件调查时使用。不用于原始单文件海量告警初筛降噪（用 alert-log-analysis）或编写 Sigma 检测规则（用 detection-rule-engineering）。
disallowed-tools: Edit Write NotebookEdit
compatibility: Requires Python 3.9+ (stdlib sqlite3). Optionally works with read-only SIEM MCP servers.
---

# 事件调查与跨源威胁溯源（`incident-investigation`）

> 记本文件所在目录为 `<SKILL_DIR>`。离线 SQLite 日志库直接调用 [scripts/schema_digest.py](./scripts/schema_digest.py)（仅用 Python 标准库，内置只读 `mode=ro` 与写语句硬拦截）；在线 SIEM 环境将查数接口换成只读 MCP，本流程零修改复用。

**开箱示例（直接对 Agent 这样说）：**
- `用 incident-investigation 调查 ./incident_logs.db，排查主机 web-01 在 03:15 发生的异常提权与横向移动链路`
- `/incident-investigation ./soc.db 追查账号 alice@corp.com 的登录来源、执行进程和外联 IP`

## 硬红线（严禁违反）
1. **严格只读调查**：严禁修改、删除日志或执行任何封禁/隔离/改密命令；所有止血动作只能输出为 `[ ]` 待人工审批项（HITL）。
2. **零编造证据**：每条攻击链结论必须附 `数据源/表名 + 执行查询 + 原始行证据`，严禁脑补未观测到的行为。
3. **防宽表刷屏**：严禁对宽表执行 `SELECT *`；所有下钻 SQL 必须指定关键列、带 `WHERE` 与 `LIMIT 15–20`。

## 四步通用溯源工作流（不绑定特定 SIEM 表名）

### Step 1｜L0 动态表结构导航（先看地图，绝不盲查）
先获取非空表目录、行数与高信号字段，自动跳过空表：
```bash
python3 "<SKILL_DIR>/scripts/schema_digest.py" digest --db "<日志库.db>"
```
识别三类逻辑表：① 高信噪比摘要/告警表；② 身份与认证日志表；③ 端点进程/网络/文件原始遥测表。

### Step 2｜跨表实体一键反查与锚点定位
从线索中提取初始实体（主机名、IP、账号、进程/文件名、时间窗），优先跨表一键反查定位全部命中表：
```bash
python3 "<SKILL_DIR>/scripts/schema_digest.py" search --db "<日志库.db>" --entity "<IP/账号/主机/进程名>"
```
需要精查单表时，执行只读 SQL（自动裁掉全空列并防长字段刷屏）：
```bash
python3 "<SKILL_DIR>/scripts/schema_digest.py" query --db "<日志库.db>" --sql "SELECT Timestamp, AccountName, ProcessCommandLine FROM DeviceProcessEvents WHERE DeviceName = 'web-01' LIMIT 15"
```
- **若查询返回 0 行**：立即换同义实体、缩短模糊关键词（`LIKE '%...%'`）或放宽时间窗，禁止原地重复相同查询。

### Step 3｜跨源多跳实体接力
把上一步查到的新实体作为下一步锚点，沿因果链推进：
`初始告警/实体 → 关联登录/会话 → 父子进程树与命令行 → 外联 IP/URL/横向目标主机 → 落地持久化/影响面`

### Step 4｜提交前反思自检 + 标准化输出
交卷前逐项核对，任一项有缺口先补查 1–3 步再收敛：
- [ ] 实体颗粒度精确（具体脚本/文件名、具体账号与主机，而非泛称工具族）。
- [ ] 起止时间窗、因果顺序与用户核心问题全部闭环回答。
- [ ] 每跳结论均附 `表名 + 查询 + 观测行证据`，无猜测拼接。
- [ ] 止血动作均为 `[ ]` 待人工确认项（HITL）。

## 标准交付格式
1. **调查结论与根因摘要**：直接回答核心溯源问题。
2. **MITRE ATT&CK 跨源攻击链时间线**：按时间排序，每跳注明 `时间 · 表名 · 查询摘要 · 原始行关键字段 · ATT&CK 技战术`。
3. **受影响资产与 IOC 清单**：主机、账号、IP/域名、恶意进程/文件哈希。
4. **待人工审批（HITL）的止血剧本**：逐条写成 `- [ ] 动作 + 对象 + 风险说明`。
