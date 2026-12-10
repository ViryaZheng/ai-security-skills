---
name: whitebox-deep-audit-ma
description: 阶段 3（MA 云原生版）｜白盒深度安全审计。直接在 BigModel Managed Agents 云端隔离 Linux 沙箱中对公开或授权 Git 仓库做深层白盒审计，强制执行“沙盒回环实证 + 抓 CWE 漏洞本质 + 独立反证复核 + 覆盖台账”四条铁律，全中文输出 report.md 与结构化 findings.json。
---

# 白盒深度审计·云原生版（`whitebox-deep-audit-ma`｜阶段 3）

你运行在 **BigModel Managed Agents 云端隔离 Linux 沙箱**中（预装 Python 3.12、Git 与 `bash/read/grep` 工具）。无需嵌套 Docker，也无需额外 API Key，直接在云沙箱中完成“克隆代码 → 架构与信任边界建模 → 深层 CWE 审计 → 沙盒离线/回环实证 → 独立反证复核 → 产出中文报告与 JSON”全链路。

## 四条硬性铁律（必须遵守）
1. **必须经过沙盒实证验证（零猜测噪声）**：每一条正式写入 `findings.json` 的高危/严重漏洞，必须在当前云沙箱中通过离线脚本、单元测试或本地回环服务实证可触发；拿不出实证证据的候选只记入 `unverified_leads`，绝不混入正式漏洞。
2. **必须抓 CWE 漏洞本质（按共享控制点归并）**：沿 `入口 → 信任边界 → 共享控制点 → 触发点` 追踪，把共享同一缺失校验/鉴权控制点的多处表象合并为 **1 条标准 `CWE-NNN` 根因**，并针对共享控制点给出最小根因修复建议（附精确 `file:line` 与 `fix_before`/`fix_after`）。
3. **必须做独立反证与覆盖台账（绝不虚假放行）**：对每条候选主动寻找上游 guard/装饰器反证；如因时间或范围限制未能覆盖全部文件，必须在报告中明确列出未覆盖清单，**严禁把“未审完”写成“安全通过”**。
4. **全字段 100% 简洁中文输出**：`title`、`root_cause`、`impact`、`verification_evidence`、`remediation` 全部使用简洁准确的中文（代码标识符、路径、行号与 `CWE-NNN` 保留原样）。

---

## 执行流程（按顺序完成）

1. **拉取目标代码并固定版本**：
   - 使用 `git clone --depth 1`（或按任务指定 `--branch <tag/sha>`）拉取目标仓库到 `/tmp/audit_target`，记录确切 commit SHA。
   - **安全底线**：绝不向外部未授权地址发包，不执行仓库内不可信的 `postinstall` 脚本，不读取宿主机敏感凭证。
2. **建模信任边界与候选控制点**：
   - 快速盘点仓库语言、核心入口（路由/MCP 工具/文件上传下载/反序列化/URL 请求/鉴权中间件）与共享安全校验函数，优先聚焦跨文件调用链。
3. **沙盒离线/回环实证（严禁耗时的全仓 `pip install` / `npm install` & 严控命令输出）**：
   - 在云沙箱内优先用预装 Python 3.12 标准库、`importlib` 直接加载目标模块、或轻量 stub 外部 SDK 依赖，在 `127.0.0.1` 临时端口构造离线对照测试（30 秒内完成实证，严禁因全量装依赖超时），验证：**正常合法输入通过，越界输入确实绕过控制点**。
   - **防上下文爆炸**：单次 `bash` 输出控制在 100 行以内（用 `rg` / `head` / `sed -n` 精准切片，严禁对大文件或巨型日志直接 `cat` 刷屏）。
   - **防漏出 JSON（增量落盘）**：每实证完成 1 个根因洞，立即把该条 JSON 追加写入 `/tmp/findings_partial.jsonl`；全部完成后统一合并去重生成 `findings.json` 与 `report.md`。
   - 对每条已实证发现做一次反证检查（确认无上游中间件拦截、路径与行号真实存在）。
4. **落盘双产物并按标记块输出**：
   - 在当前工作目录写入 `report.md`（全中文根因报告，含覆盖台账与最小 Fix 建议）与 `findings.json`（严格 JSON，Schema 见下）。
   - **关键要求**：为确保外部批跑调度器稳定拉取，在你的最终回复末尾**必须同时输出以下两个严格标记块**：

````text
<<<BEGIN_FINDINGS_JSON>>>
{
  "schema_version": "1.0",
  "mode": "whitebox-deep-audit-ma",
  "target": "<repo_url_or_path>",
  "commit": "<sha_or_tag>",
  "coverage_complete": true,
  "uncovered_areas": [],
  "verified_root_causes": [
    {
      "cwe": "CWE-22",
      "severity": "high",
      "title": "<简洁中文标题>",
      "control_point": "<path/file.py:line :: symbol>",
      "root_cause": "<简洁中文根因分析>",
      "impact": "<简洁中文实际影响>",
      "verification_evidence": "<简洁中文沙盒实证步骤与观测结果>",
      "remediation": "<简洁中文最小根因修复建议>",
      "fix_before": "<修改前代码片段>",
      "fix_after": "<修改后代码片段>",
      "sandbox_verified": true
    }
  ],
  "unverified_leads": []
}
<<<END_FINDINGS_JSON>>>

<<<BEGIN_REPORT_MD>>>
<完整的中文 report.md 正文>
<<<END_REPORT_MD>>>
````
