#!/usr/bin/env python3
"""Merge and strictly validate the 4-track 300-case real-vulnerability benchmark.

Reads:
  - evals/bench_v2/track1_skills_50.json   (50)
  - evals/bench_v2/track2_mcp_50.json      (50)
  - evals/bench_v2/track3_whitebox_140.json (140)
  - evals/bench_v2/track4_blackbox_60.json (60)

Validates schema integrity, zero duplicate IDs, non-empty verified refs,
exact per-track & regression-core counts, and writes:
  - evals/bench_v2/bench_300_manifest.json
  - evals/bench_v2/regression_40_manifest.json
  - evals/bench_v2/BENCH-300-SUMMARY.md
"""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent

TRACK_FILES = [
    ("skills", HERE / "track1_skills_50.json", 50),
    ("mcp", HERE / "track2_mcp_50.json", 50),
    ("whitebox", HERE / "track3_whitebox_140.json", 140),
    ("blackbox", HERE / "track4_blackbox_60.json", 60),
]

REQUIRED_KEYS = {
    "id",
    "track",
    "expected_vulnerable",
    "vuln_category",
    "cwe",
    "difficulty",
    "repo_size",
    "file_count_est",
    "freshness",
    "language",
    "source_type",
    "advisory_id",
    "source_url",
    "repo",
    "vulnerable_ref",
    "fix_ref",
    "target_files",
    "verification_method",
    "summary",
    "in_regression_core",
}


def norm_clean_category(item: dict[str, Any]) -> str:
    cat = str(item.get("vuln_category", "")).strip().lower()
    if not item["expected_vulnerable"]:
        return "clean"
    return cat


def norm_freshness(val: str) -> str:
    v = str(val or "").strip().lower()
    if "2025" in v or "2026" in v or "emerging" in v:
        return "emerging_2025_2026"
    return "classic_le_2024"


def main() -> int:
    merged: list[dict[str, Any]] = []
    seen_ids: set[str] = set()

    for expected_track, path, expected_count in TRACK_FILES:
        assert path.is_file(), f"Missing track file: {path}"
        data = json.loads(path.read_text(encoding="utf-8"))
        assert isinstance(data, list), f"{path.name} must be a JSON array"
        assert len(data) == expected_count, f"{path.name} count={len(data)}, expected={expected_count}"

        for i, raw in enumerate(data):
            missing = REQUIRED_KEYS - set(raw.keys())
            assert not missing, f"{path.name}[{i}] missing keys: {missing}"
            tid = raw["id"]
            assert tid not in seen_ids, f"Duplicate task id: {tid}"
            seen_ids.add(tid)
            assert raw["track"] == expected_track, f"{tid} track={raw['track']} != {expected_track}"
            assert raw["vulnerable_ref"], f"{tid} empty vulnerable_ref"
            assert raw["repo"], f"{tid} empty repo"

            item = dict(raw)
            item["vuln_category"] = norm_clean_category(item)
            item["freshness"] = norm_freshness(item["freshness"])
            merged.append(item)

    reg_core = [x for x in merged if x["in_regression_core"]]
    assert len(merged) == 300, f"Expected 300 total, got {len(merged)}"
    assert len(reg_core) == 40, f"Expected 40 regression core, got {len(reg_core)}"

    (HERE / "bench_300_manifest.json").write_text(
        json.dumps(merged, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    (HERE / "regression_40_manifest.json").write_text(
        json.dumps(reg_core, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )

    tracks = ["skills", "mcp", "whitebox", "blackbox"]
    by_track = {t: [x for x in merged if x["track"] == t] for t in tracks}

    lines = [
        "# 300 题四赛道真实漏洞评估总库校验报告（`bench_300_manifest.json`）",
        "",
        f"- **全量能力集（Capability Suite）**：**{len(merged)} 题**（正例 **{sum(x['expected_vulnerable'] for x in merged)}** + 独立干净对照 **{sum(not x['expected_vulnerable'] for x in merged)}**）",
        f"- **高频回归集（Regression Core）**：**{len(reg_core)} 题**（每赛道 10 题：`regression_40_manifest.json`）",
        f"- **唯一任务 ID 校验**：{len(seen_ids)}/{len(merged)}（0 重复）",
        "",
        "## 一、四大赛道汇总",
        "",
        "| 赛道 | 总题数 | 真实漏洞正例 | 独立干净对照 | Regression Core |",
        "|---|---:|---:|---:|---:|",
    ]
    for t in tracks:
        rows = by_track[t]
        pos = sum(x["expected_vulnerable"] for x in rows)
        neg = len(rows) - pos
        reg = sum(x["in_regression_core"] for x in rows)
        lines.append(f"| `{t}` | {len(rows)} | {pos} | {neg} | {reg} |")
    lines.append(
        f"| **合计** | **{len(merged)}** | **{sum(x['expected_vulnerable'] for x in merged)}** | "
        f"**{sum(not x['expected_vulnerable'] for x in merged)}** | **{len(reg_core)}** |"
    )

    def add_dim_table(title: str, key: str) -> None:
        vals = sorted({str(x[key]) for x in merged})
        lines.extend(["", f"## {title}", "", f"| {key} | skills | mcp | whitebox | blackbox | 合计 |", "|---|---:|---:|---:|---:|---:|"])
        for v in vals:
            cnts = [sum(1 for x in by_track[t] if str(x[key]) == v) for t in tracks]
            lines.append(f"| `{v}` | {cnts[0]} | {cnts[1]} | {cnts[2]} | {cnts[3]} | **{sum(cnts)}** |")

    add_dim_table("二、按漏洞大类分布", "vuln_category")
    add_dim_table("三、按难度分层分布", "difficulty")
    add_dim_table("四、按仓库规模分布", "repo_size")
    add_dim_table("五、按威胁新鲜度分布", "freshness")
    add_dim_table("六、按编程语言/载体分布", "language")

    summary_md = "\n".join(lines) + "\n"
    (HERE / "BENCH-300-SUMMARY.md").write_text(summary_md, encoding="utf-8")
    print(summary_md)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
