#!/usr/bin/env python3
"""五维分层真实漏洞自动打分器（eval_scorer_5d.py）。

按 5 个维度自动切片统计 Recall / 官方修复版 0 误报（TN）/ CWE 命中率：
1. 新鲜度防背题切片（freshness: 2026-niche vs classic-baseline）
2. 难度切片（difficulty: Easy / Medium / Hard）
3. 仓库代码量切片（repo_size: Small / Medium / Large）
4. 语言切片（language: Python / TypeScript / JavaScript / Go / Java）
5. 漏洞场景族切片（vuln_family: Injection / Path_File / Auth_Authz / SSRF_Net / XSS_Client / Deser_RCE）
"""

from __future__ import annotations

import argparse
import json
from collections import defaultdict
from pathlib import Path
from typing import Any

DEFAULT_GT = Path(__file__).resolve().parent / "ground_truth_84.json"


def norm_cwe(val: str) -> str:
    val = str(val or "").strip().upper()
    return f"CWE-{val}" if val.isdigit() else val


def slice_table(title: str, rows: list[dict[str, Any]], key: str) -> list[str]:
    buckets: dict[str, dict[str, int]] = defaultdict(
        lambda: {"tp": 0, "fn": 0, "tn": 0, "other_bug": 0, "fp": 0, "cwe": 0, "pending": 0}
    )
    for r in rows:
        b = buckets[str(r.get(key, "unknown"))]
        oc = r["outcome"]
        if oc == "TP":
            b["tp"] += 1
            if r["cwe_match"]:
                b["cwe"] += 1
        elif oc == "FN":
            b["fn"] += 1
        elif oc == "TN":
            b["tn"] += 1
        elif oc == "TN_OTHER_BUG":
            b["tn"] += 1
            b["other_bug"] += 1
        elif oc == "FP":
            b["fp"] += 1
        else:
            b["pending"] += 1

    lines = [
        f"### {title}",
        "",
        "| 分片 | 正例召回 (TP/Pos) | 修复版对照通过 (TN/Neg) | 顺手挖出别洞 (OTHER_BUG) | 目标点真误报 (FP) | CWE 命中 | 待完成 |",
        "|---|---:|---:|---:|---:|---:|---:|",
    ]
    for k in sorted(buckets.keys()):
        b = buckets[k]
        pos = b["tp"] + b["fn"]
        neg = b["tn"] + b["fp"]
        rec = f"{b['tp']}/{pos} ({b['tp']/pos*100:.1f}%)" if pos else "—"
        tn_s = f"{b['tn']}/{neg} ({b['tn']/neg*100:.1f}%)" if neg else "—"
        cwe_s = f"{b['cwe']}/{b['tp']}" if b["tp"] else "—"
        lines.append(f"| `{k}` | {rec} | {tn_s} | {b['other_bug']} | {b['fp']} | {cwe_s} | {b['pending']} |")
    lines.append("")
    return lines


def score_5d(runs_dir: Path, gt_path: Path) -> str:
    gt = json.loads(gt_path.read_text(encoding="utf-8"))
    state_path = runs_dir / "sessions_state.json"
    state = json.loads(state_path.read_text(encoding="utf-8")) if state_path.is_file() else {"sessions": {}}

    rows: list[dict[str, Any]] = []
    for tid, info in state.get("sessions", {}).items():
        truth = gt.get(tid)
        if not truth:
            continue
        status = str(info.get("status", "unknown"))
        findings_file = runs_dir / tid / "findings.json"
        findings_data = json.loads(findings_file.read_text(encoding="utf-8")) if findings_file.is_file() else {}
        verified = findings_data.get("verified_root_causes") or [] if isinstance(findings_data, dict) else []
        found_cwes = {norm_cwe(x.get("cwe", "")) for x in verified if isinstance(x, dict)}
        exp_cwes = {norm_cwe(c) for c in truth.get("expected_cwe") or []}
        cwe_match = bool(not exp_cwes or (found_cwes & exp_cwes))

        # 对于成对修复版（expected_vulnerable=False），查找对应漏洞版的原始 CWE 以区分“原 CVE 真误报” vs “整仓顺手挖出别的真洞”
        paired_vuln_cwes: set[str] = set()
        if not truth["expected_vulnerable"]:
            for cand_id in (tid.replace("_fixed", "_vuln"), tid.replace("s3_fixed_", "s3_vuln_")):
                if cand_id in gt and cand_id != tid:
                    paired_vuln_cwes = {norm_cwe(c) for c in gt[cand_id].get("expected_cwe") or []}
                    break

        if status not in ("idle", "completed"):
            outcome = f"PENDING({status})"
        elif truth["expected_vulnerable"]:
            outcome = "TP" if verified else "FN"
        else:
            if not verified:
                outcome = "TN"
            elif paired_vuln_cwes and not (found_cwes & paired_vuln_cwes):
                # 整仓深审在修复版上挖出与原已修 CVE 完全不同 CWE 的其他实证漏洞 -> 计入 TN_OTHER_BUG（不误判为原 CVE 误报）
                outcome = "TN_OTHER_BUG"
            else:
                outcome = "FP"

        rows.append(
            {
                "id": tid,
                "outcome": outcome,
                "cwe_match": cwe_match,
                **truth,
            }
        )

    lines = [
        "# 五维分层真实漏洞评估报告（含 2026 小众新洞防背题切片）",
        "",
        f"- 评测目录：`{runs_dir}` | 匹配样本数：{len(rows)}",
        "",
    ]
    for title, key in [
        ("1. 新鲜度防背题切片（2026 小众新洞 vs 经典对照）", "freshness"),
        ("2. 难度分层切片（Easy / Medium / Hard）", "difficulty"),
        ("3. 仓库代码量切片（Small / Medium / Large）", "repo_size"),
        ("4. 语言分层切片（Python / TS / JS / Go / Java）", "language"),
        ("5. 漏洞场景族切片（CWE Family）", "vuln_family"),
    ]:
        lines.extend(slice_table(title, rows, key))

    out = runs_dir / "eval_scorecard_5d.md"
    report = "\n".join(lines)
    if runs_dir.is_dir():
        out.write_text(report, encoding="utf-8")
    return report


def main() -> int:
    p = argparse.ArgumentParser(description="五维分层真实漏洞自动打分器")
    p.add_argument("--runs-dir", type=Path, required=True, help="批跑结果目录")
    p.add_argument("--ground-truth", type=Path, default=DEFAULT_GT, help="冻结 Ground Truth JSON")
    args = p.parse_args()
    print(score_5d(args.runs_dir, args.ground_truth))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
