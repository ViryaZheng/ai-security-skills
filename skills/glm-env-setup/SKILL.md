---
name: glm-env-setup
description: 智谱 GLM 模型环境一键配置与连通性体检向导（可独立运行）。用于一次性配置智谱公有云 ZDR、企业专属集群或央国企纯内网私有化模型接口，生成全套安全审计 Skills 共用的 ~/.config/sec-audit/env（权限 0600）。当用户输入 /glm-env-setup，或要求配置智谱 API Key、切换内网/私有化模型地址、排查模型连接 401/404/超时问题时使用。注：单独使用 whitebox-deep-audit 或 blackbox-deep-audit 时也可直接用其自带的 run.py --setup 完成同款配置。
compatibility: Requires Python 3.9+ (stdlib only).
---

# 智谱模型环境一键配置（`glm-env-setup`）

> 记本文件所在目录为 `<SKILL_DIR>`，配置脚本位于 [scripts/setup_env.py](./scripts/setup_env.py)（纯 Python 标准库，可独立运行）。配完一次后，所有安全 Skill 共用 `~/.config/sec-audit/env`。

**开箱示例（直接对 Agent 这样说）：**
- `帮我用 glm-env-setup 配置智谱 Coding Plan 公有云环境并测通连接`
- `用 glm-env-setup 切换到内网私有化 GLM 地址 https://glm.intranet.corp/v1`

## 三档接入模式

| 档位 | 适用场景 | 需准备什么 |
|---|---|---|
| `public-zdr` | 个人开发者 / 互联网团队（最省事） | 智谱 API Key（支持 `coding-plan` 或国内 `bigmodel`） |
| `enterprise-vpc` | 中大厂 / 金融 / 车企专属 VPC | 公司专属网关地址（`https://...`）+ 专属 Key |
| `onprem-airgap` | 央国企 / 政务纯内网（彻底断外网） | 内网 GLM 地址 + Key +（可选）内网沙盒镜像名 |

## 执行清单（按顺序完成）
- [ ] **1. 先查当前状态**（不回显明文 Key）：
  ```bash
  python3 "<SKILL_DIR>/scripts/setup_env.py" --status
  ```
  若已配置且正常，先告知当前档位、模型名与脱敏后的地址，询问是否覆盖修改。
- [ ] **2. 收集接入档位与必要参数**：
  - `public-zdr`：确认 `coding-plan`（`api.z.ai/api/coding/paas/v4`）或 `bigmodel`（`open.bigmodel.cn/api/paas/v4`），默认模型 `glm-5.3`。
  - `enterprise-vpc` / `onprem-airgap`：收集 `API Base URL`、模型名与内网镜像名。
  - **密钥安全红线**：让用户通过 `export INPUT_GLM_KEY="..."` 传入，**严禁在命令行参数或回复中明文打印密钥**。
- [ ] **3. 写入配置并测通连接**：
  ```bash
  # 公有云示例
  python3 "<SKILL_DIR>/scripts/setup_env.py" \
    --profile public-zdr --provider coding-plan --model glm-5.3 \
    --api-key-env INPUT_GLM_KEY --test-connection

  # 纯内网私有化示例（附生成离线镜像导入命令）
  python3 "<SKILL_DIR>/scripts/setup_env.py" \
    --profile onprem-airgap --api-base https://glm.intranet.corp/v1 \
    --model glm-5.3 --sandbox-image registry.intranet.corp/sec/strix-sandbox:1.4.2 \
    --api-key-env INPUT_GLM_KEY --print-airgap-guide
  ```
- [ ] **4. 汇报验收摘要**：汇报配置文件路径与 `0600` 权限、当前档位与模型、接口连通性结果，以及本地 Docker/Strix 就绪状态。

## 常见连接报错速查
- **`HTTP 401`**：Key 无效、过期或通道选错（`coding-plan` Key 不能直连 `open.bigmodel.cn`，反之亦然）。
- **`HTTP 404`**：`--api-base` 末尾多写了 `/chat/completions`，或模型名拼写与该网关提供的 ID 不一致。
- **连接超时**：企业/内网环境需检查代理设置或确认内网网关端口放通。
