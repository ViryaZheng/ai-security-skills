#!/usr/bin/env bash
set -euo pipefail

REPO_URL="${AI_SEC_REPO_URL:-https://github.com/ViryaZheng/ai-security-skills.git}"
INSTALL_DIR="${AI_SEC_INSTALL_DIR:-$HOME/.local/share/ai-security-skills}"
SANDBOX_IMAGE="${AUDIT_SANDBOX_IMAGE:-ghcr.io/usestrix/strix-sandbox:1.4.2}"
DRY_RUN=0
OFFLINE=0
OFFLINE_SRC=""
COPY_MODE=0
SETUP_STRIX=0
ONLY=""
PACK=""

ALL_SKILLS="glm-env-setup skill-mcp-audit security-review whitebox-deep-audit blackbox-deep-audit alert-log-analysis incident-investigation detection-rule-engineering"
LITE_SKILLS="skill-mcp-audit security-review"
AUDIT_SKILLS="glm-env-setup skill-mcp-audit security-review whitebox-deep-audit blackbox-deep-audit"
SOC_SKILLS="glm-env-setup alert-log-analysis incident-investigation detection-rule-engineering"

usage() {
  cat <<'EOF'
全生命周期中文 AI 安全 Skills 安装器（每个 Skill 均完全独立成军，支持单装/分包/全装/离线装）

用法:
  # 1) 一行安装全套 8 个独立 Skill
  curl -fsSL https://raw.githubusercontent.com/ViryaZheng/ai-security-skills/main/install.sh | bash

  # 2) 按需只装任意 1 个或多个独立 Skill（单独可用，不依赖其他 Skill）
  curl -fsSL https://raw.githubusercontent.com/ViryaZheng/ai-security-skills/main/install.sh | bash -s -- --only whitebox-deep-audit
  curl -fsSL https://raw.githubusercontent.com/ViryaZheng/ai-security-skills/main/install.sh | bash -s -- --only skill-mcp-audit,security-review

  # 3) 按场景分包安装：lite(零依赖双门禁) | audit(漏扫5件套) | soc(蓝队运营4件套) | all
  curl -fsSL https://raw.githubusercontent.com/ViryaZheng/ai-security-skills/main/install.sh | bash -s -- --pack lite

  # 4) 离线安装（解压仓库包后在纯内网执行）
  bash ./install.sh --offline --only whitebox-deep-audit

选项:
  --only <s1,s2>      仅安装指定的一个或多个 Skill（逗号分隔）
  --pack <name>       按预设包安装：lite / audit / soc / all
  --copy              以独立副本拷贝安装（而非软链），拷贝后可删除仓库目录
  --offline [dir]     纯内网离线模式：从当前/指定本地目录安装，不联网访问 GitHub
  --setup-strix       若安装了白盒/黑盒深度审计，自动检测并安装 Strix CLI 与沙盒镜像
  --dry-run           仅预演安装计划，不修改任何本地文件
  -h, --help          显示本帮助
EOF
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --dry-run) DRY_RUN=1; shift ;;
    --copy) COPY_MODE=1; shift ;;
    --setup-strix) SETUP_STRIX=1; shift ;;
    --offline)
      OFFLINE=1
      if [ "${2:-}" != "" ] && [ "${2#-}" = "$2" ]; then
        OFFLINE_SRC="$2"
        shift 2
      else
        shift
      fi
      ;;
    --only) ONLY="${2:-}"; shift 2 ;;
    --pack) PACK="${2:-}"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "未知参数: $1" >&2; usage; exit 2 ;;
  esac
done

if [ -n "$ONLY" ]; then
  TARGET_SKILLS="$(echo "$ONLY" | tr ',' ' ')"
elif [ -n "$PACK" ]; then
  case "$PACK" in
    lite)  TARGET_SKILLS="$LITE_SKILLS" ;;
    audit) TARGET_SKILLS="$AUDIT_SKILLS" ;;
    soc)   TARGET_SKILLS="$SOC_SKILLS" ;;
    all)   TARGET_SKILLS="$ALL_SKILLS" ;;
    *) echo "❌ 未知分包名: $PACK（可选：lite / audit / soc / all）" >&2; exit 2 ;;
  esac
else
  TARGET_SKILLS="$ALL_SKILLS"
fi

if [ "$OFFLINE" -eq 1 ]; then
  if [ -n "$OFFLINE_SRC" ]; then
    SRC_ROOT="$(cd "$OFFLINE_SRC" && pwd)"
  else
    SRC_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
  fi
else
  SRC_ROOT="$INSTALL_DIR"
fi

# 自动发现本机客户端 Skills 目录
CLIENT_DIRS=("$HOME/.agents/skills" "$HOME/.zcode/skills")
if [ -d "$HOME/.claude" ]; then
  CLIENT_DIRS+=("$HOME/.claude/skills")
fi

echo "=== 全生命周期中文 AI 安全 Skills 安装器（独立成军版） ==="
if [ "$OFFLINE" -eq 1 ]; then
  echo "安装模式: 纯内网离线（源目录: ${SRC_ROOT}）"
else
  echo "仓库源  : $REPO_URL"
  echo "本地缓存: $INSTALL_DIR"
fi
echo "落盘方式: $([ "$COPY_MODE" -eq 1 ] && echo "独立副本拷贝 (--copy)" || echo "软链注册")"
echo "目标清单: $TARGET_SKILLS"
echo "注册目录: ${CLIENT_DIRS[*]}"

if [ "$DRY_RUN" -eq 1 ]; then
  echo "[dry-run] 预演通过，未修改任何本地文件。"
  exit 0
fi

if [ "$OFFLINE" -eq 0 ]; then
  mkdir -p "$(dirname "$INSTALL_DIR")"
  if [ -d "$INSTALL_DIR/.git" ]; then
    git -C "$INSTALL_DIR" pull --ff-only
  else
    rm -rf "$INSTALL_DIR"
    git clone --depth 1 "$REPO_URL" "$INSTALL_DIR"
  fi
fi

if [ ! -d "$SRC_ROOT/skills" ]; then
  echo "❌ 找不到 skills 目录：$SRC_ROOT/skills" >&2
  exit 2
fi

install_one() {
  local src="$1"
  local dst="$2"
  # 防止 macOS/Linux 上 ln -sfn 遇到已有实体目录时产生目录套娃；备份移到 skills 扫描目录之外
  if [ -L "$dst" ]; then
    rm -f "$dst"
  elif [ -d "$dst" ]; then
    local backup_root="$HOME/.local/share/ai-security-skills-backups/$(date +%Y%m%d%H%M%S)"
    mkdir -p "$backup_root"
    local client_tag
    client_tag="$(basename "$(dirname "$(dirname "$dst")")")"
    local backup="$backup_root/${client_tag}_$(basename "$dst")"
    mv "$dst" "$backup"
    echo "  ℹ️ 已将原有实体目录备份到 skills 目录之外: $backup"
  fi

  if [ "$COPY_MODE" -eq 1 ]; then
    cp -R "$src" "$dst"
  else
    ln -sfn "$src" "$dst"
  fi
}

for dir in "${CLIENT_DIRS[@]}"; do
  mkdir -p "$dir"
done

HAS_DEEP=0
HAS_SOC_RULE=0
for s in $TARGET_SKILLS; do
  if [ -d "$SRC_ROOT/skills/$s" ]; then
    for dir in "${CLIENT_DIRS[@]}"; do
      install_one "$SRC_ROOT/skills/$s" "$dir/$s"
    done
    echo "  ✅ 已安装独立 Skill: $s"
    if [ "$s" = "whitebox-deep-audit" ] || [ "$s" = "blackbox-deep-audit" ]; then
      HAS_DEEP=1
    fi
    if [ "$s" = "detection-rule-engineering" ]; then
      HAS_SOC_RULE=1
    fi
  else
    echo "  ⚠️ 跳过未知 Skill: $s"
  fi
done

if [ "$SETUP_STRIX" -eq 1 ] && [ "$HAS_DEEP" -eq 1 ]; then
  echo ""
  echo "=== 正在检查/配置深度审计底座（Docker + Strix + 沙盒镜像） ==="
  if ! command -v strix >/dev/null 2>&1; then
    echo "👉 正在安装 Strix CLI..."
    curl -sSL https://strix.ai/install | bash
  else
    echo "  ✅ Strix CLI 已就绪: $(command -v strix)"
  fi
  if command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
    echo "👉 正在拉取隔离沙盒镜像: $SANDBOX_IMAGE"
    docker pull "$SANDBOX_IMAGE"
  else
    echo "  ⚠️ 本地 Docker 未启动，请启动 Docker 后手动执行: docker pull $SANDBOX_IMAGE"
  fi
fi

echo ""
echo "=== 安装完成 · 单兵就绪检查 ==="
echo "• 零依赖即用（无需 Docker / 无需配 Key）：skill-mcp-audit、security-review"
if [ "$HAS_DEEP" -eq 1 ]; then
  DOCKER_OK="未启动/未安装"
  if command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
    DOCKER_OK="就绪"
  fi
  STRIX_OK="未安装（执行 curl -sSL https://strix.ai/install | bash）"
  if command -v strix >/dev/null 2>&1; then
    STRIX_OK="就绪 ($(command -v strix))"
  fi
  echo "• 白盒/黑盒深度审计底座体检："
  echo "    - Docker : $DOCKER_OK"
  echo "    - Strix  : $STRIX_OK"
  echo "    - 说明书 : ${SRC_ROOT}/docs/STRIX-GUIDE.md（每个深度审计 Skill 的 docs/ 内亦自带副本）"
  echo "    - 体检命令: python3 ~/.agents/skills/whitebox-deep-audit/scripts/run_whitebox_audit.py --doctor"
fi
if [ "$HAS_SOC_RULE" -eq 1 ]; then
  echo "• 检测规则工程（detection-rule-engineering）：如尚未安装 pySigma，请执行 pip install pysigma pysigma-backend-sqlite"
fi
echo ""
echo "👉 直接在 ZCode / Claude Code / Antigravity 中按 /<skill名> 调用即可（每个 Skill 均可独立使用）。"
