#!/usr/bin/env bash
set -euo pipefail

REPO_URL="${AI_SEC_REPO_URL:-https://github.com/ViryaZheng/ai-security-skills.git}"
INSTALL_DIR="${AI_SEC_INSTALL_DIR:-$HOME/.local/share/ai-security-skills}"
DRY_RUN=0
ONLY=""

while [ "$#" -gt 0 ]; do
  case "$1" in
    --dry-run) DRY_RUN=1; shift ;;
    --only) ONLY="${2:-}"; shift 2 ;;
    -h|--help)
      echo "用法: curl -fsSL https://raw.githubusercontent.com/ViryaZheng/ai-security-skills/main/install.sh | bash [-s -- --only glm-env-setup,whitebox-deep-audit --dry-run]"
      exit 0
      ;;
    *) shift ;;
  esac
done

ALL_SKILLS="glm-env-setup skill-mcp-audit security-review whitebox-deep-audit blackbox-deep-audit alert-log-analysis incident-investigation detection-rule-engineering"
if [ -n "$ONLY" ]; then
  TARGET_SKILLS="$(echo "$ONLY" | tr ',' ' ')"
else
  TARGET_SKILLS="$ALL_SKILLS"
fi

echo "=== 全生命周期中文安全 Skills 套件（ai-security-skills）安装器 ==="
echo "仓库源: $REPO_URL"
echo "安装目录: $INSTALL_DIR"
echo "安装清单: $TARGET_SKILLS"

if [ "$DRY_RUN" -eq 1 ]; then
  echo "[dry-run] 将克隆/更新到 $INSTALL_DIR 并软链上述 Skills 到 ~/.agents/skills/ 与 ~/.zcode/skills/"
  exit 0
fi

mkdir -p "$(dirname "$INSTALL_DIR")"
if [ -d "$INSTALL_DIR/.git" ]; then
  git -C "$INSTALL_DIR" pull --ff-only
else
  rm -rf "$INSTALL_DIR"
  git clone --depth 1 "$REPO_URL" "$INSTALL_DIR"
fi

mkdir -p "$HOME/.agents/skills" "$HOME/.zcode/skills"
for s in $TARGET_SKILLS; do
  if [ -d "$INSTALL_DIR/skills/$s" ]; then
    ln -sfn "$INSTALL_DIR/skills/$s" "$HOME/.agents/skills/$s"
    ln -sfn "$INSTALL_DIR/skills/$s" "$HOME/.zcode/skills/$s"
    echo "  ✅ 已注册 Skill: $s"
  else
    echo "  ⚠️ 跳过未知 Skill: $s"
  fi
done

echo "✅ 安装完成！配一次 glm-env-setup 即可在 ZCode / Agent 中直接调用全套中文安全 Skills。"
