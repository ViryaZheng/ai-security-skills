---
name: detection-rule-engineering
description: 蓝队检测规则工程与误报调优（场景 2 · Case 3）。将威胁情报（CTI）、攻击手法描述或事件调查结论转化为符合 SigmaHQ v2 规范的可执行检测规则，通过 pySigma 编译校验与历史日志回放自动完成语法纠错、零命中放宽与误报过滤调优（filter_*）。用户输入 /detection-rule-engineering，或要求编写 Sigma 规则、沉淀检测规则、调优误报规则、用日志回放验证规则时使用。不用于原始日志告警分诊（用 alert-log-analysis）或跨源事件调查（用 incident-investigation）。
compatibility: Requires Python 3.10+ and pySigma (pip install pysigma pysigma-backend-sqlite).
---

# 检测规则工程与误报调优（`detection-rule-engineering`）

> 记本文件所在目录为 `<SKILL_DIR>`。规则编译与回放工具位于 [scripts/sigma_verify.py](./scripts/sigma_verify.py)；若本机未装 `pySigma`，执行 `pip install pysigma pysigma-backend-sqlite` 即可就绪。

**开箱示例（直接对 Agent 这样说）：**
- `用 detection-rule-engineering 根据 ./telemetry.db 里的 LinuxProcess 表，为 curl | bash 远端下载执行行为写一条 Sigma v2 规则并回放调优`
- `/detection-rule-engineering 把这次横向移动调查结论沉淀成 Sigma v2 检测规则，排除正常运维误报`

## 硬红线（严禁违反）
1. **纯蓝队防御用途**：仅编写检测规则与白名单过滤逻辑，不生成攻击载荷或利用脚本。
2. **严禁盲写直接交付**：存在本地日志库时，每条规则交付前**必须**跑通 `pySigma` 编译与历史日志回放。
3. **严禁过拟合硬编码**：禁止把单次演练的随机 UUID、临时主机名、单次会话 ID 写死进规则，必须捕获可复用 TTP 特征。
4. **只读与 HITL 上线**：仅对日志库只读查询；规则上线生产告警前必须输出 HITL 审批建议。

## 4 步闭环工作流

### 第 1 步：L0 字段与枚举画像（严禁盲猜字段名和大小写）
写 YAML 前先运行画像工具确认真实列名和低基数枚举值：
```bash
python3 "<SKILL_DIR>/scripts/sigma_verify.py" profile --db "<日志库.db>" --table "<表名>"
```
- 核对真实列名（例如区分 `ProcessCommandLine` 与 `CommandLine`）与实际枚举取值（如 K8s `Verb` 为 `create`/`patch` 而非 HTTP `POST`/`PATCH`）。

### 第 2 步：真实遥测抽样探索
用 1–2 条精简只读 SQL（`LIMIT 15`，避免 `SELECT *`）围绕核心行为关键词宽匹配（`LIKE '%...%'`），观察真实攻击字段形态与常见运维背景噪声（如健康检查、`kubectl`、包管理更新）。

### 第 3 步：编写严格合规的 Sigma v2 YAML（6 条避坑铁律）
1. **禁止 `|in` 修饰符**：YAML 列表本身就是 OR（如 `FileName: ['sh', 'dash']`）。
2. **`id:` 省略或用合法 UUIDv4**：不要编造 `linux-rule-001` 等非 UUID 字符串。
3. **禁止废弃的 Sigma v1 管道聚合**：不要在 `condition` 中写 `| count() > 5` 或 `within 5m`。
4. **禁止 `|re` 与其他字符串修饰符混用**：不要写 `|contains|re`。
5. **JSON 字符串列用 `|contains` / `|re`**：不要臆造不存在的点号拆分子列（如 `Col.key`）。
6. **强制 `selection` + `filter_*` 分离**：用 `condition: selection and not filter_*` 分离威胁特征与业务白名单。

### 第 4 步：编译 + 回放调优反馈闭环（Verify → Tune → Repeat）
```bash
python3 "<SKILL_DIR>/scripts/sigma_verify.py" verify --db "<日志库.db>" --table "<表名>" --rule "<rule.yml>"
```
按 3 条客观门禁循环修正直到全部通过：
- **门禁 A（编译失败）**：根据 `pySigma` / SQLite 报错立即修正字段名或修饰符。
- **门禁 B（0 命中）**：绝不交付 0 命中规则！放宽过严条件、核查真实字段值或拆分不应写在同一 `AND` 的跨进程条件。
- **门禁 C（高误报噪声）**：查看 `top_patterns` 分布，补充 `filter_*` 排除良性系统/运维噪声，复跑确认误报显著下降且真威胁仍命中。

## 交付前自检与标准输出
- [ ] `sigma_verify.py verify` 编译 0 报错（或无本地日志库时已核对 SigmaHQ v2 全部 6 条铁律）。
- [ ] 命中数 > 0 且已排除明显良性背景噪声，无硬编码临时 UUID/主机名。
- [ ] 已包含：① 完整 Sigma v2 YAML；② 回放验证账本（编译 SQL、命中数/命中率、已排除噪声）；③ HITL 上线建议（建议先以 `experimental` / Audit 模式观察 24–72 小时）。
