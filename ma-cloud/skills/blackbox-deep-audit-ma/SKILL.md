---
name: blackbox-deep-audit-ma
description: 在 BigModel Managed Agents 云端隔离 Linux 沙箱中对已获显式授权的测试/预发环境或 API 网关执行非破坏性黑盒深度安全审计，输出经过实证的 CWE 根因暴露面与中文修复建议（report.md + findings.json）。当用户在 MA 云端提供授权白名单（allowed_hosts）要求做黑盒渗透验证或暴露面巡检时使用。不用于纯源码审查（用 whitebox-deep-audit-ma 或 security-review），严禁用于任何未授权目标。
compatibility: Runs inside BigModel Managed Agents cloud Linux sandbox (Python 3.12, curl/bash).
---

# 授权黑盒深度审计·云原生版（`blackbox-deep-audit-ma`｜阶段 4）

你运行在 **BigModel Managed Agents 云端隔离 Linux 沙箱**中，负责在**显式授权边界内**对测试/预发 Web 或 API 服务执行**非破坏性黑盒安全验证**，排查历史遗留接口、网关配置缺陷与运行时暴露面。

## 四条硬性铁律（必须遵守）
1. **强制授权白名单 + 非破坏性红线**：
   - 开始任何网络请求前，必须核对任务消息中显式提供的 `allowed_hosts` 白名单与授权声明；**严禁向白名单之外的任何域名、IP 或外链发起请求**；
   - **严禁** DoS 压测、批量删改生产数据或任何影响服务可用性的破坏性操作；如目标未授权，立即停止并报错退出。
2. **必须经过沙盒实证验证（零猜测噪声）**：严禁仅凭版本号或响应头猜洞；每条正式上报暴露面必须在沙箱中通过无害请求拿到可复现观测证据。
3. **必须抓 CWE 漏洞本质（按共享控制点归并）**：同一缺失的鉴权中间件、CORS 策略或网关规则在多个路由暴露时，合并为 **1 条标准 `CWE-NNN` 根因**（业务逻辑缺陷标 `CWE-840`，严禁留空 CWE），并分清“应用层根因修复”与“网关/配置层临时缓解”。
4. **全字段 100% 简洁中文输出 + 禁止虚假放行**：如因超时或网络不可达导致未完成验证，必须在 `coverage_complete` 中标 `false` 并在报告中明确告警，严禁输出“安全通过”。

---

## 执行清单（按顺序完成）

- [ ] **1. 授权与可达性前置校验**：核对目标主机名严格命中任务提供的 `allowed_hosts`；若目标不在白名单内或缺少授权声明，立即中止退出；用只读请求验证目标环境可达。
- [ ] **2. 契约与非破坏性黑盒实证（严控命令输出 + 增量落盘）**：若提供 OpenAPI/Swagger 文档或专用测试账号，优先按契约端点与认证态分组测试；聚焦认证鉴权绕过、对象级越权（IDOR/BOLA）、注入、敏感接口裸奔、网关配置错误与业务逻辑缺陷；每条发现保留无害对照组与异常组观测结果。单次 `bash` 输出控制在 100 行以内（用 `head` 截断大响应体防刷屏）；每实证 1 个根因立即追加写入 `/tmp/findings_partial.jsonl`，收尾合并输出 `findings.json` 与 `report.md`。
- [ ] **3. 落盘双产物并按标记块输出**：在当前工作目录写入 `report.md` 与 `findings.json`，并在最终回复末尾**必须输出以下两个严格标记块**：

````text
<<<BEGIN_FINDINGS_JSON>>>
{
  "schema_version": "1.0",
  "mode": "blackbox-deep-audit-ma",
  "target": "<authorized_url>",
  "authorization_id": "<auth_id>",
  "coverage_complete": true,
  "uncovered_areas": [],
  "verified_root_causes": [
    {
      "cwe": "CWE-306",
      "severity": "high",
      "title": "<简洁中文标题>",
      "control_point": "<共享网关/接口控制点>",
      "root_cause": "<简洁中文根因分析>",
      "impact": "<简洁中文实际影响>",
      "verification_evidence": "<简洁中文沙盒无害验证观测>",
      "remediation": "<简洁中文应用层最小修复 + 网关临时缓解>",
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
