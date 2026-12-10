#!/usr/bin/env python3
"""
Real Multi-Suite SOC Evaluation Runner (TP / FN / TN / FP / TO / ERR + Trajectory Audit).
Mirrors `security-review-solutions` Stage 1/2 real CVE evaluation rigor.
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path
from typing import Any, Dict, List

ROOT = Path(__file__).resolve().parents[2]
SCRIPTS = ROOT / "skills" / "alert-log-analysis" / "scripts"
sys.path.insert(0, str(SCRIPTS))

from router import run_v2  # noqa: E402


def eval_case(case: Dict[str, Any], base_dir: Path, mode: str, out_root: Path, workers: int) -> Dict[str, Any]:
    target = base_dir / case["file"]
    run_dir = out_root / mode / case["case_id"]
    t0 = time.perf_counter()
    try:
        code, result, _digest = run_v2(target, mode=mode, out_dir=run_dir, workers=workers)
        wall_s = round(time.perf_counter() - t0, 2)
        stats = result["stats"]
        ledger = result["ledger"]
        verdicts = [v["verdict"] for v in ledger]
        has_alert = any(v in ("MALICIOUS", "SUSPICIOUS") for v in verdicts)
        has_malicious = any(v == "MALICIOUS" for v in verdicts)
        has_failure = stats["flags"]["TIER_FAILURE"] > 0

        if case["label"] == "POSITIVE":
            if has_alert:
                outcome = "TP"
            else:
                outcome = "FN"
        else:
            if not has_alert:
                outcome = "TN"
            else:
                outcome = "FP"

        # Check MITRE overlap for positive cases
        pred_mitre = {str(t).split(".")[0] for v in ledger for t in (v.get("mitre") or [])}
        exp_mitre = {str(t).split(".")[0] for t in (case.get("expected_mitre") or [])}
        mitre_hit = bool(pred_mitre & exp_mitre) if exp_mitre else None

        return {
            "case_id": case["case_id"],
            "suite": case["suite"],
            "label": case["label"],
            "mode": mode,
            "outcome": outcome,
            "has_malicious": has_malicious,
            "has_tier_failure": has_failure,
            "exit_code": code,
            "mitre_hit": mitre_hit,
            "pred_mitre": sorted(pred_mitre),
            "verdicts": stats["verdicts"],
            "wall_s": wall_s,
            "total_tokens": stats["total_tokens"],
            "total_cost": stats["total_cost"],
            "run_dir": str(run_dir),
        }
    except Exception as exc:  # noqa: BLE001
        return {
            "case_id": case["case_id"],
            "suite": case["suite"],
            "label": case["label"],
            "mode": mode,
            "outcome": "ERR",
            "error": str(exc)[:180],
            "wall_s": round(time.perf_counter() - t0, 2),
            "total_tokens": 0,
            "total_cost": 0.0,
        }


def summarize_mode(mode: str, rows: List[Dict[str, Any]]) -> Dict[str, Any]:
    counts = {k: 0 for k in ("TP", "FN", "TN", "FP", "ERR")}
    for r in rows:
        counts[r["outcome"]] = counts.get(r["outcome"], 0) + 1
    pos_total = counts["TP"] + counts["FN"]
    neg_total = counts["TN"] + counts["FP"]
    recall = round(counts["TP"] / pos_total, 4) if pos_total else 0.0
    fnr = round(counts["FN"] / pos_total, 4) if pos_total else 0.0
    tnr = round(counts["TN"] / neg_total, 4) if neg_total else 0.0
    precision = round(counts["TP"] / (counts["TP"] + counts["FP"]), 4) if (counts["TP"] + counts["FP"]) else 0.0
    tier_failures = sum(1 for r in rows if r.get("has_tier_failure"))
    mitre_rows = [r for r in rows if r.get("mitre_hit") is not None]
    mitre_acc = round(sum(1 for r in mitre_rows if r["mitre_hit"]) / len(mitre_rows), 4) if mitre_rows else 0.0
    return {
        "mode": mode,
        "cases": len(rows),
        "TP": counts["TP"],
        "FN": counts["FN"],
        "TN": counts["TN"],
        "FP": counts["FP"],
        "ERR": counts["ERR"],
        "tier_failures": tier_failures,
        "recall": recall,
        "fnr": fnr,
        "tnr_noise_reduction": tnr,
        "precision": precision,
        "mitre_hit_rate": mitre_acc,
        "total_wall_s": round(sum(r["wall_s"] for r in rows), 1),
        "total_tokens": sum(r["total_tokens"] for r in rows),
        "total_cost": round(sum(r["total_cost"] for r in rows), 3),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Run Real Multi-Suite SOC Evaluation")
    parser.add_argument("--modes", default="flash,5.3,auto")
    parser.add_argument("--workers", type=int, default=2)
    parser.add_argument("--out", default=str(ROOT / "evals" / "real_eval_round1.json"))
    args = parser.parse_args()

    base_dir = ROOT / "evals" / "soc" / "real_datasets"
    gt = json.loads((base_dir / "ground_truth_real_16.json").read_text(encoding="utf-8"))
    modes = [m.strip() for m in args.modes.split(",") if m.strip()]
    out_root = base_dir / "runs"

    report: Dict[str, Any] = {"summaries": [], "details": {}}
    for mode in modes:
        mode_rows: List[Dict[str, Any]] = []
        for case in gt:
            r = eval_case(case, base_dir, mode, out_root, args.workers)
            mode_rows.append(r)
            print(f"[{mode:5s}] {r['case_id']:34s} -> {r['outcome']:3s} | {r['wall_s']:5.1f}s | tok={r['total_tokens']} | mitre={r.get('pred_mitre')}", flush=True)
        summary = summarize_mode(mode, mode_rows)
        report["summaries"].append(summary)
        report["details"][mode] = mode_rows
        # Incremental save after each mode so results are never lost
        Path(args.out).write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")

    print("\n=== SUMMARY ===")
    print(json.dumps(report["summaries"], ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
