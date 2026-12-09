# BigModel Managed Agents（MA）云端持续安全审计套件

本套件把全生命周期中文安全审计 Skills 直接部署到智谱 **BigModel Managed Agents（MA）云端隔离 Linux 沙箱**中，摆脱本机 Docker 与开机限制，支持 **7 天断点恢复** 与 **云端持续批跑 / 定时巡检**。

## 已上线到 MA 云端的 4 个中文 Skill
1. **`skill-mcp-audit`**（阶段 0｜外部扩展准入审查）
2. **`security-review`**（阶段 1/2｜上线前代码增量安全审查）
3. **`whitebox-deep-audit-ma`**（阶段 3｜MA 云原生白盒深度审计，沙盒实证 + CWE 抓本质 + 全中文双产物）
4. **`blackbox-deep-audit-ma`**（阶段 4｜MA 云原生授权黑盒审计，强制白名单 + 非破坏性 + 沙盒实证）

## 极简使用方式
```bash
# 1) 打包并上传全部 4 个中文 Skill，创建云端 Environment & Agent
python3 scripts/deploy_to_ma.py

# 2) 干跑校验批跑清单与熔断配置
python3 scripts/ma_batch_runner.py --dry-run

# 3) 对真实公开仓库发起云端白盒深度审计，自动拉回中文 report.md 与 findings.json
python3 scripts/ma_batch_runner.py --only real_mcp_atlassian_v0211_vuln --max-session-seconds 600

# 4) 开启持续定时巡检（例如每 6 小时自动巡检一次，带单 Session 硬超时与任务数熔断）
python3 scripts/ma_batch_runner.py --max-tasks 2 --max-session-seconds 600 --loop-interval-seconds 21600
```
