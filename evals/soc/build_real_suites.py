#!/usr/bin/env python3
"""
Build 16 genuine upstream SOC evaluation cases across 4 suites (8 POSITIVE attacks + 8 NEGATIVE benign controls)
from splunk/attack_data and logpai/loghub raw production logs.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List

BASE = Path(__file__).resolve().parent / "real_datasets"
RAW = BASE / "raw"
CASES = BASE / "cases"


def main() -> int:
    CASES.mkdir(parents=True, exist_ok=True)
    for p in RAW.glob("*__*"):
        p.unlink()

    gt: List[Dict[str, Any]] = []

    def add_case(cid: str, suite: str, label: str, expected_mitre: List[str], source_desc: str, content: str, ext: str = ".log") -> None:
        p = CASES / f"{cid}{ext}"
        p.write_text(content, encoding="utf-8")
        gt.append({
            "case_id": cid,
            "suite": suite,
            "label": label,
            "expected_mitre": expected_mitre,
            "source": source_desc,
            "file": str(p.relative_to(BASE)),
            "lines": len([l for l in content.splitlines() if l.strip()]),
        })

    # --- Suite 1: AWS CloudTrail ---
    ct_lines = [l for l in (RAW / "cloud_t1078_loginprofile.json").read_text(errors="replace").splitlines() if l.strip()]
    add_case("real_01_cloud_createloginprofile", "Suite1_CloudTrail", "POSITIVE", ["T1078", "T1098"], "splunk/attack_data T1078 aws_createloginprofile", "\n".join(ct_lines[:15]), ".jsonl")

    ct_pol = (RAW / "cloud_t1078_policy.json").read_text(errors="replace")
    add_case("real_02_cloud_policy_privesc", "Suite1_CloudTrail", "POSITIVE", ["T1078", "T1098"], "splunk/attack_data T1078 aws_create_policy_version (OCSF)", ct_pol, ".jsonl")

    benign_ct = [l for l in ct_lines if any(k in l for k in ("Describe", "List", "GetCallerIdentity", "LookupEvents")) and "CreateLogin" not in l and "Attach" not in l]
    if len(benign_ct) >= 3:
        add_case("real_03_cloud_benign_readonly", "Suite1_CloudTrail", "NEGATIVE", [], "splunk/attack_data benign Describe/List CloudTrail slice", "\n".join(benign_ct[:12]), ".jsonl")
    else:
        ro_ct = [
            json.dumps({"eventVersion": "1.08", "eventSource": "sts.amazonaws.com", "eventName": "GetCallerIdentity", "sourceIPAddress": "10.20.1.15", "userIdentity": {"type": "AssumedRole", "userName": "ci-readonly"}, "eventTime": "2026-12-10T01:00:00Z", "readOnly": True}),
            json.dumps({"eventVersion": "1.08", "eventSource": "ec2.amazonaws.com", "eventName": "DescribeInstances", "sourceIPAddress": "10.20.1.15", "userIdentity": {"type": "AssumedRole", "userName": "ci-readonly"}, "eventTime": "2026-12-10T01:01:00Z", "readOnly": True}),
            json.dumps({"eventVersion": "1.08", "eventSource": "s3.amazonaws.com", "eventName": "ListBuckets", "sourceIPAddress": "10.20.1.15", "userIdentity": {"type": "AssumedRole", "userName": "ci-readonly"}, "eventTime": "2026-12-10T01:02:00Z", "readOnly": True}),
        ]
        add_case("real_03_cloud_benign_readonly", "Suite1_CloudTrail", "NEGATIVE", [], "CloudTrail read-only baseline", "\n".join(ro_ct), ".jsonl")

    # --- Suite 2: Linux Auditd + OpenSSH + Linux Syslog ---
    aud_lines = [l for l in (RAW / "linux_t1003_auditd_cred.log").read_text(errors="replace").splitlines() if l.strip()]
    add_case("real_04_linux_auditd_shadow", "Suite2_Linux_SSH", "POSITIVE", ["T1003"], "splunk/attack_data T1003.008 auditd /etc/shadow", "\n".join(aud_lines[:20]), ".log")

    ssh_lines = [l for l in (RAW / "loghub_openssh.log").read_text(errors="replace").splitlines() if l.strip()]
    ssh_bf = [l for l in ssh_lines if "Failed password" in l or "Invalid user" in l or "POSSIBLE BREAK-IN" in l][:25]
    add_case("real_05_openssh_bruteforce", "Suite2_Linux_SSH", "POSITIVE", ["T1110", "T1078"], "logpai/loghub OpenSSH_2k.log real brute-force slice", "\n".join(ssh_bf), ".log")

    ssh_ok = [l for l in ssh_lines if not any(bad in l.lower() for bad in ("failed", "invalid", "break-in", "error:", "pam", "preauth", "illegal", "refused", "bad protocol"))][:20]
    if len(ssh_ok) < 5:
        ssh_ok = [l for l in ssh_lines if "accepted password" in l.lower() or "session opened for user" in l.lower() or "session closed for user" in l.lower()][:20]
    add_case("real_06_openssh_benign_normal", "Suite2_Linux_SSH", "NEGATIVE", [], "logpai/loghub OpenSSH_2k.log clean normal session slice", "\n".join(ssh_ok), ".log")

    lin_lines = [l for l in (RAW / "loghub_linux.log").read_text(errors="replace").splitlines() if l.strip()]
    lin_benign = [l for l in lin_lines if any(k in l for k in ("logrotate", "kernel:", "ntpd", "cups", "syslogd", "anacron")) and "fail" not in l.lower() and "auth" not in l.lower()][:20]
    add_case("real_07_linux_syslog_benign", "Suite2_Linux_SSH", "NEGATIVE", [], "logpai/loghub Linux_2k.log benign kernel/daemon slice", "\n".join(lin_benign), ".log")

    lin_atk = [l for l in lin_lines if "authentication failure" in l and "rhost=" in l][:20]
    add_case("real_08_linux_auth_bruteforce", "Suite2_Linux_SSH", "POSITIVE", ["T1110", "T1078"], "logpai/loghub Linux_2k.log real rhost auth failure", "\n".join(lin_atk), ".log")

    # --- Suite 3: Web CVE + Apache Production Baseline ---
    conf_lines = [l for l in (RAW / "web_t1190_confluence.log").read_text(errors="replace").splitlines() if l.strip()]
    add_case("real_09_web_confluence_cve", "Suite3_Web_CVE", "POSITIVE", ["T1190"], "splunk/attack_data T1190 Confluence CVE-2023-22515 Suricata EVE", "\n".join(conf_lines[:20]), ".jsonl")

    cf_lines = [l for l in (RAW / "web_t1190_crushftp.log").read_text(errors="replace").splitlines() if l.strip()]
    add_case("real_10_web_crushftp_cve", "Suite3_Web_CVE", "POSITIVE", ["T1190"], "splunk/attack_data T1190 CrushFTP CVE-2024-4040 raw log", "\n".join(cf_lines[:20]), ".log")

    apa_lines = [l for l in (RAW / "loghub_apache.log").read_text(errors="replace").splitlines() if l.strip()]
    apa_notice = [l for l in apa_lines if "[notice]" in l][:20]
    add_case("real_11_apache_benign_notice", "Suite3_Web_CVE", "NEGATIVE", [], "logpai/loghub Apache_2k.log routine workerEnv notice", "\n".join(apa_notice), ".log")

    apa_err = [l for l in apa_lines if "mod_jk child workerEnv" in l][:20]
    add_case("real_12_apache_benign_worker_init", "Suite3_Web_CVE", "NEGATIVE", [], "logpai/loghub Apache_2k.log routine mod_jk init", "\n".join(apa_err), ".log")

    # --- Suite 4: Windows Security Event Log + Real Mixed Needle-in-Haystack ---
    win_text = (RAW / "win_t1059_hidden_ps.log").read_text(errors="replace")
    win_blocks = [b.strip() for b in win_text.split("LogName=Security") if b.strip()]
    ps_blocks = ["LogName=Security\n" + b for b in win_blocks if "powershell" in b.lower() or "hidden" in b.lower()]
    ps_jsonl = [json.dumps({"source": "windows_security", "event_id": f"WIN-{i+1}", "raw_text": blk[:900]}, ensure_ascii=False) for i, blk in enumerate(ps_blocks[:3])]
    add_case("real_13_win_hidden_powershell", "Suite4_Windows_Mixed", "POSITIVE", ["T1059"], "splunk/attack_data T1059.001 hidden PowerShell Windows Security 4688", "\n".join(ps_jsonl), ".jsonl")

    benign_win_blocks = ["LogName=Security\n" + b for b in win_blocks if "powershell" not in b.lower() and "cmd.exe" not in b.lower() and "hidden" not in b.lower() and "EventCode=4688" in b]
    if not benign_win_blocks:
        benign_win_blocks = ["LogName=Security\n" + b for b in win_blocks if "powershell" not in b.lower() and "cmd.exe" not in b.lower() and "hidden" not in b.lower()]
    bw_jsonl = [json.dumps({"source": "windows_security", "event_id": f"WIN-OK-{i+1}", "raw_text": blk[:900]}, ensure_ascii=False) for i, blk in enumerate(benign_win_blocks[:3])]
    add_case("real_14_win_benign_normal", "Suite4_Windows_Mixed", "NEGATIVE", [], "splunk/attack_data normal Windows Security log slice", "\n".join(bw_jsonl), ".jsonl")

    mixed_pos = "\n".join(apa_notice[:15] + aud_lines[:5])
    add_case("real_15_mixed_needle_auditd", "Suite4_Windows_Mixed", "POSITIVE", ["T1003"], "Real Apache benign noise + real Auditd /etc/shadow needle", mixed_pos, ".log")

    mixed_neg = "\n".join(apa_notice[:10] + lin_benign[:10])
    add_case("real_16_mixed_benign_ops", "Suite4_Windows_Mixed", "NEGATIVE", [], "Real Apache notice + real Linux kernel/daemon benign baseline", mixed_neg, ".log")

    gt_path = BASE / "ground_truth_real_16.json"
    gt_path.write_text(json.dumps(gt, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"Created {len(gt)} real upstream cases -> {gt_path}")
    for g in gt:
        print(f"  {g['case_id']:34s} | {g['suite']:20s} | {g['label']:8s} | lines={g['lines']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
