#!/usr/bin/env bash
set -euo pipefail

# One-click zero-Docker setup for Microsoft CTI-REALM Case 3 evaluation
# Downloads official metadata + 10 real telemetry JSONL tables from Hugging Face
# (arjun180-new/cti_realm) and builds local cti_realm.sqlite + gt_labels.json.

TARGET_DIR="${1:-./cti_realm_workspace}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

echo "[1/4] Installing pySigma + SQLite backend..."
python3 -m pip install -q pysigma pysigma-backend-sqlite

echo "[2/4] Downloading CTI-REALM metadata (50 stratified tasks)..."
mkdir -p "$TARGET_DIR/data" "$TARGET_DIR/kusto_data"
BASE_URL="https://huggingface.co/datasets/arjun180-new/cti_realm/resolve/main/cti_realm"
for f in dataset_samples_stratified_50.jsonl dataset_answers_stratified_50.jsonl dataset_samples_stratified_25.jsonl dataset_answers_stratified_25.jsonl sigma_rules.json; do
  curl -sL "$BASE_URL/data/$f" -o "$TARGET_DIR/data/$f"
done

echo "[3/4] Downloading 10 real telemetry JSONL files (~1.85 GB) in parallel..."
python3 - "$TARGET_DIR/kusto_data" "$BASE_URL/kusto_data" <<'PY'
import os, sys, urllib.request
from concurrent.futures import ThreadPoolExecutor

out_dir, base = sys.argv[1], sys.argv[2]
files = [
  "aadserviceprincipalsigninlogs.jsonl",
  "auditlogs.jsonl",
  "azurediagnostics.jsonl",
  "signinlogs.jsonl",
  "aksaudit.jsonl",
  "devicefileevents.jsonl",
  "deviceprocessevents.jsonl",
  "azureactivity.jsonl",
  "microsoftgraphactivitylogs.jsonl",
  "storageboblogs.jsonl",
]
def dl(f):
    dst = os.path.join(out_dir, f)
    if os.path.exists(dst) and os.path.getsize(dst) > 10000:
        return f"SKIP {f}"
    urllib.request.urlretrieve(f"{base}/{f}", dst + ".part")
    os.replace(dst + ".part", dst)
    return f"OK {f} ({os.path.getsize(dst)/1e6:.1f}MB)"

with ThreadPoolExecutor(max_workers=4) as ex:
    for r in ex.map(dl, files):
        print(" ", r, flush=True)
PY

echo "[4/4] Building SQLite DB & objective ground-truth labels..."
cp "$SCRIPT_DIR/build_cti_realm_sqlite.py" "$TARGET_DIR/"
python3 -c "
import pathlib
p = pathlib.Path('$TARGET_DIR/build_cti_realm_sqlite.py')
txt = p.read_text().replace('/Users/apple/Desktop/31GLM-intern/ai-soc-solutions/evals/cti_realm', str(pathlib.Path('$TARGET_DIR').resolve()))
p.write_text(txt)
"
python3 "$TARGET_DIR/build_cti_realm_sqlite.py"
echo "CTI-REALM zero-Docker evaluation environment ready in $TARGET_DIR!"
