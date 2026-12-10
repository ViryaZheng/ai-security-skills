#!/usr/bin/env bash
set -euo pipefail

# One-click setup for Case 2 (incident-investigation) ExCyTIn-Bench evaluation
# Downloads Microsoft SecRL repo + Hugging Face anonymized incident logs (1.57 GB),
# then builds 8 lightweight read-only SQLite databases (no Docker required).

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WORK_DIR="${EXCYTIN_WORK_DIR:-$ROOT_DIR/.excytin_work}"
mkdir -p "$WORK_DIR"

if [ ! -d "$WORK_DIR/SecRL" ]; then
  echo "[1/3] Cloning microsoft/SecRL (official questions & protocol)..."
  git clone --depth 1 https://github.com/microsoft/SecRL.git "$WORK_DIR/SecRL"
else
  echo "[1/3] microsoft/SecRL already exists at $WORK_DIR/SecRL"
fi

TAR_PATH="$WORK_DIR/data_anonymized.tar.gz"
if [ ! -f "$TAR_PATH" ]; then
  echo "[2/3] Downloading ExCyTIn-Bench data_anonymized.tar.gz (~1.57 GB) from Hugging Face..."
  curl -L --fail --retry 3 -o "$TAR_PATH" \
    "https://huggingface.co/datasets/anandmudgerikar/excytin-bench/resolve/main/data_anonymized.tar.gz"
else
  echo "[2/3] data_anonymized.tar.gz already downloaded."
fi

echo "[3/3] Building 8 read-only SQLite databases (exact official 'alert' layer)..."
python3 "$ROOT_DIR/build_excytin_sqlite.py" \
  --tar "$TAR_PATH" \
  --extract-dir "$WORK_DIR/extracted" \
  --sqlite-dir "$WORK_DIR/sqlite"

echo ""
echo "Done! Run blind A/B test (64 stratified questions from official o1/v1/test):"
echo "  python3 $ROOT_DIR/eval_excytin.py --repo-dir $WORK_DIR/SecRL --sqlite-dir $WORK_DIR/sqlite --split test --limit 64 --seed 2026 --mode skill --model glm-5.3-flash --reasoning-effort low --out $WORK_DIR/test64_skill_flash.json"
