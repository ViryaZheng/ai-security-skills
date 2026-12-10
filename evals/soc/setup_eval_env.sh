#!/usr/bin/env bash
set -euo pipefail

# One-click evaluation environment setup for GLM AI SOC (`alert-log-analysis`).
# Downloads real upstream logs from logpai/loghub & splunk/attack_data (LFS media),
# builds the 16-case multi-suite benchmark, and checks ~/.config/sec-audit/env.

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
RAW_DIR="${ROOT_DIR}/evals/real_datasets/raw"
mkdir -p "${RAW_DIR}"

echo "[1/4] Checking Python 3 (zero third-party dependencies required)..."
python3 --version

echo "[2/4] Checking GLM config (~/.config/sec-audit/env or GLM_API_KEY)..."
if [[ -f "${HOME}/.config/sec-audit/env" ]]; then
  echo "  OK: found ~/.config/sec-audit/env"
elif [[ -n "${GLM_API_KEY:-}" ]]; then
  echo "  OK: found GLM_API_KEY in environment"
else
  echo "  WARN: no GLM key found yet. Heuristic (0-token) mode still works; run glm-env-setup or export GLM_API_KEY for live eval."
fi

echo "[3/4] Downloading real upstream logs (logpai/loghub + splunk/attack_data)..."
python3 - <<PY
import urllib.request, pathlib
raw = pathlib.Path("${RAW_DIR}")
files = [
    ("loghub_openssh.log", "https://raw.githubusercontent.com/logpai/loghub/master/OpenSSH/OpenSSH_2k.log", None),
    ("loghub_linux.log", "https://raw.githubusercontent.com/logpai/loghub/master/Linux/Linux_2k.log", None),
    ("loghub_apache.log", "https://raw.githubusercontent.com/logpai/loghub/master/Apache/Apache_2k.log", None),
    ("cloud_t1078_loginprofile.json", "https://media.githubusercontent.com/media/splunk/attack_data/master/datasets/attack_techniques/T1078/aws_createloginprofile/aws_cloudtrail_events.json", 150000),
    ("cloud_t1078_policy.json", "https://media.githubusercontent.com/media/splunk/attack_data/master/datasets/attack_techniques/T1078/aws_create_policy_version/asl_ocsf_cloudtrail.json", 150000),
    ("linux_t1003_auditd_cred.log", "https://media.githubusercontent.com/media/splunk/attack_data/master/datasets/attack_techniques/T1003.008/linux_auditd_access_credential/auditd_proctitle_access_cred.log", 150000),
    ("win_t1059_hidden_ps.log", "https://media.githubusercontent.com/media/splunk/attack_data/master/datasets/attack_techniques/T1059.001/hidden_powershell/hidden_windows-security.log", 150000),
    ("web_t1190_confluence.log", "https://media.githubusercontent.com/media/splunk/attack_data/master/datasets/attack_techniques/T1190/confluence/confluence_cve-2023-22515.log", 150000),
    ("web_t1190_crushftp.log", "https://media.githubusercontent.com/media/splunk/attack_data/master/datasets/attack_techniques/T1190/crushftp/crushftp.log", 150000),
]
for name, url, cap in files:
    dest = raw / name
    if dest.exists() and dest.stat().st_size > 200:
        print(f"  cached: {name}")
        continue
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
    with urllib.request.urlopen(req, timeout=25) as r:
        data = r.read(cap) if cap else r.read()
    dest.write_bytes(data)
    print(f"  downloaded: {name} ({len(data)} bytes)")
PY

echo "[4/4] Building 16 real multi-suite cases & running 0-token smoke check..."
python3 "${ROOT_DIR}/evals/build_real_suites.py"
python3 "${ROOT_DIR}/skills/alert-log-analysis/scripts/router.py" \
  "${ROOT_DIR}/skills/alert-log-analysis/examples/e2e_soc_bench.jsonl" --mode heuristic >/dev/null
echo "✅ Eval environment ready! Run live eval with:"
echo "   python3 ${ROOT_DIR}/evals/run_real_eval.py --modes flash,5.3,auto --workers 2"
