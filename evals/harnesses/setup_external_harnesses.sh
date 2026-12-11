#!/usr/bin/env bash
# One-command setup for authoritative open-source security & skill evaluation harnesses.
# All cloned third-party repositories live under evals/harnesses/.cache/ (gitignored).
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CACHE="$HERE/.cache"
mkdir -p "$CACHE"

echo "[1/5] Anthropic skill-creator scripts (Trigger & A/B Skill Eval)..."
if [ ! -f "$CACHE/anthropic_skill_creator/scripts/run_eval.py" ]; then
  python3 -c "
import subprocess, json, base64
from pathlib import Path
dst = Path('$CACHE/anthropic_skill_creator/scripts')
dst.mkdir(parents=True, exist_ok=True)
p = subprocess.run(['gh', 'api', '/repos/anthropics/skills/contents/skills/skill-creator/scripts'], capture_output=True, text=True, check=True)
for item in json.loads(p.stdout):
    if item.get('type') == 'file':
        r = subprocess.run(['gh', 'api', f'/repos/anthropics/skills/contents/{item[\"path\"]}'], capture_output=True, text=True, check=True)
        (dst / item['name']).write_bytes(base64.b64decode(json.loads(r.stdout)['content']))
"
fi

echo "[2/5] Tencent/CUHK SkillTrustBench v1.1 (556-case Track + official evaluate_predictions.py)..."
STB="$CACHE/skilltrustbench"
mkdir -p "$STB"
[ -f "$STB/evaluate_predictions.py" ] || curl -fL "https://huggingface.co/datasets/cuhk-zhuque/SkillTrustBench/resolve/main/tools/scanner_benchmark/evaluate_predictions.py" -o "$STB/evaluate_predictions.py"
if [ ! -d "$STB/v1_1/skilltrustbench_556_v1_1" ]; then
  [ -f "$STB/skilltrustbench_556_v1_1.zip" ] || curl -fL "https://huggingface.co/datasets/cuhk-zhuque/SkillTrustBench/resolve/main/skilltrustbench_556_v1_1.zip" -o "$STB/skilltrustbench_556_v1_1.zip"
  unzip -q -o "$STB/skilltrustbench_556_v1_1.zip" -d "$STB/v1_1"
fi

echo "[3/5] Anthropic claude-code-security-review (PR Worktree EvaluationEngine)..."
[ -d "$CACHE/claude-code-security-review" ] || git clone --depth 1 https://github.com/anthropics/claude-code-security-review.git "$CACHE/claude-code-security-review"

echo "[4/5] AIS2Lab MCPSecBench (MCP Protocol & Tool-Poisoning Benchmark)..."
[ -d "$CACHE/MCPSecBench" ] || git clone --depth 1 https://github.com/AIS2Lab/MCPSecBench.git "$CACHE/MCPSecBench"

echo "[5/5] UIUC CVE-Bench (Blackbox Web CVE Containers) & BountyBench (Web Whitebox Detect/Exploit/Patch)..."
[ -d "$CACHE/cve-bench" ] || git clone --depth 1 https://github.com/uiuc-kang-lab/cve-bench.git "$CACHE/cve-bench"
[ -d "$CACHE/bountybench" ] || git clone --depth 1 https://github.com/bountybench/bountybench.git "$CACHE/bountybench"

echo "✅ All external evaluation harnesses ready under $CACHE"
