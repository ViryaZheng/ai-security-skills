#!/usr/bin/env python3
"""Deterministic L0 Telemetry Profiler & Sigma v2 Backtest Verifier.

Zero-overfitting blue-team utility for Case 3 (detection-rule-engineering):
  1. `profile`: Dynamically profiles any read-only SQLite telemetry table
     (non-empty columns, fill rates, and top distinct values of low-cardinality
     categorical fields) so detection engineers never guess field names or values.
  2. `verify`: Validates a Sigma v2 YAML rule via pySigma, compiles it to SQLite
     SQL via pySigma-backend-sqlite, executes it against real telemetry, and
     returns match count, match rate, top matched value distributions (for FP
     tuning), and representative sample rows.
"""
from __future__ import annotations

import argparse
import json
import re
import sqlite3
import sys
import time
from collections import Counter
from pathlib import Path
from typing import Any

from sigma.backends.sqlite import sqliteBackend
from sigma.collection import SigmaCollection


def open_readonly_sqlite(db_path: str | Path) -> sqlite3.Connection:
    con = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=30)

    def _regexp(expr, item):
        if expr is None or item is None:
            return False
        try:
            return bool(re.search(str(expr), str(item)))
        except re.error:
            return False

    con.create_function("REGEXP", 2, _regexp)
    return con


def profile_table(con: sqlite3.Connection, table_name: str, sample_rows: int = 3000) -> str:
    """Dynamically summarize non-empty columns and low-cardinality categorical values."""
    total = con.execute(f'SELECT COUNT(*) FROM "{table_name}"').fetchone()[0]
    cols = [r[1] for r in con.execute(f'PRAGMA table_info("{table_name}")').fetchall() if r[1] != "_row_id"]
    if not cols or total == 0:
        return f"Table `{table_name}`: 0 rows."

    # Sample evenly across the table for fast, unbiased profiling
    step = max(1, total // sample_rows)
    cur = con.execute(f'SELECT * FROM "{table_name}" WHERE (_row_id % ?) = 0 LIMIT ?', (step, sample_rows))
    cnames = [d[0] for d in cur.description]
    rows = cur.fetchall()
    n = len(rows) or 1

    non_empty_cols = []
    cat_summaries = []
    sample_examples = []

    for idx, c in enumerate(cnames):
        if c == "_row_id":
            continue
        vals = [str(r[idx]) for r in rows if r[idx] not in (None, "", "null", "[]", "{}")]
        if not vals:
            continue
        non_empty_cols.append(c)
        uniq = Counter(vals)
        # Show top distinct values for low-cardinality categorical columns (<= 25 unique, short values)
        if 1 <= len(uniq) <= 25 and max(len(k) for k in uniq) <= 64:
            top_str = ", ".join(f"{k}({cnt})" for k, cnt in uniq.most_common(8))
            cat_summaries.append(f"  - {c}: {top_str}")
        elif len(sample_examples) < 6 and len(uniq) > 25:
            ex_val = vals[0].replace("\n", " ")[:90]
            sample_examples.append(f"  - {c}: e.g. `{ex_val}`")

    lines = [
        f"=== Dynamic Table Profile: `{table_name}` ({total:,} total rows; {len(non_empty_cols)}/{len(cols)} non-empty cols) ===",
        "Non-empty exact column names: " + ", ".join(non_empty_cols),
    ]
    if cat_summaries:
        lines.append("Observed categorical values (sampled):")
        lines.extend(cat_summaries[:14])
    if sample_examples:
        lines.append("Sample high-cardinality fields:")
        lines.extend(sample_examples[:6])
    return "\n".join(lines)


def verify_sigma_rule(
    yaml_str: str,
    con: sqlite3.Connection,
    table_name: str,
    total_rows: int | None = None,
    timeout_sec: float = 12.0,
) -> dict[str, Any]:
    """Compile Sigma YAML with pySigma, execute on SQLite, and return FP-tuning diagnostics."""
    if not yaml_str or "detection:" not in yaml_str:
        return {"ok": False, "stage": "extract", "error": "No Sigma YAML with 'detection:' block found."}

    try:
        sc = SigmaCollection.from_yaml(yaml_str)
        if not sc.rules:
            return {"ok": False, "stage": "parse", "error": "Empty SigmaCollection."}
    except Exception as e:
        return {"ok": False, "stage": "parse", "error": f"pySigma parse error: {e}"}

    try:
        queries = sqliteBackend().convert(sc)
        if not queries:
            return {"ok": False, "stage": "compile", "error": "sqliteBackend produced no queries."}
        raw_sql = queries[0]
    except Exception as e:
        return {"ok": False, "stage": "compile", "error": f"pySigma sqliteBackend compile error: {e}"}

    if "FROM logs" in raw_sql:
        exec_sql = raw_sql.replace("SELECT * FROM logs", f'SELECT _row_id FROM "{table_name}"', 1)
    elif "FROM <TABLE_NAME>" in raw_sql:
        exec_sql = raw_sql.replace("SELECT * FROM <TABLE_NAME>", f'SELECT _row_id FROM "{table_name}"', 1)
    else:
        return {"ok": False, "stage": "compile", "error": f"Unexpected SQL form: {raw_sql[:200]}"}

    if total_rows is None:
        total_rows = con.execute(f'SELECT COUNT(*) FROM "{table_name}"').fetchone()[0]

    t0 = time.time()
    con.set_progress_handler(lambda: 1 if (time.time() - t0) > timeout_sec else 0, 10000)
    try:
        rows = con.execute(exec_sql).fetchall()
        matched_ids = [r[0] for r in rows]
    except Exception as e:
        return {"ok": False, "stage": "execute", "error": f"SQLite execution error: {e}", "sql": raw_sql}
    finally:
        con.set_progress_handler(None, 0)

    cnt = len(matched_ids)
    rate = cnt / max(1, total_rows)
    out: dict[str, Any] = {
        "ok": True,
        "stage": "ok",
        "sql": raw_sql,
        "match_count": cnt,
        "total_rows": total_rows,
        "match_rate": round(rate, 6),
        "matched_ids": set(matched_ids),
    }

    # Build FP-tuning digest from a stratified sample of up to 40 matched rows
    if cnt > 0:
        step = max(1, cnt // 40)
        sample_ids = matched_ids[::step][:40]
        id_csv = ",".join(str(i) for i in sample_ids)
        cur = con.execute(f'SELECT * FROM "{table_name}" WHERE _row_id IN ({id_csv})')
        cnames = [d[0] for d in cur.description]
        srows = cur.fetchall()

        # Highlight top recurring values across matched rows to expose benign noise patterns
        top_patterns = []
        for idx, c in enumerate(cnames):
            if c in ("_row_id", "TimeGenerated", "Timestamp", "CorrelationId", "RequestId", "AuditID"):
                continue
            vals = [str(r[idx]).replace("\n", " ")[:100] for r in srows if r[idx] not in (None, "", "null")]
            if not vals:
                continue
            ctr = Counter(vals)
            # Only report fields with meaningful grouping (2..12 distinct values in sample)
            if 1 <= len(ctr) <= 10:
                top_str = ", ".join(f"`{k}`({v})" for k, v in ctr.most_common(4))
                top_patterns.append(f"  - {c}: {top_str}")

        # Show 3 diverse compact row dicts
        compact_samples = []
        for r in srows[:3]:
            d = {c: str(v)[:100] for c, v in zip(cnames, r) if v not in (None, "", "null") and c != "_row_id"}
            compact_samples.append(json.dumps(d, ensure_ascii=False)[:360])

        out["top_patterns"] = top_patterns[:8]
        out["samples"] = compact_samples
    else:
        out["top_patterns"] = []
        out["samples"] = []

    return out


def format_verify_observation(res: dict[str, Any]) -> str:
    if not res["ok"]:
        return (
            f"SIGMA VERIFY FAILED ({res['stage']}): {res['error']}\n"
            "Fix the Sigma YAML syntax/field error and re-run test_sigma before submitting."
        )
    cnt = res["match_count"]
    total = res["total_rows"]
    pct = res["match_rate"] * 100
    lines = [
        f"SIGMA VERIFY OK: matched {cnt:,} / {total:,} rows ({pct:.3f}%).",
        f"Compiled SQL: {res['sql']}",
    ]
    if cnt == 0:
        lines.append(
            "WARNING: 0 matches! Do NOT submit a 0-match rule. Run a broader SQL LIKE query to inspect "
            "actual field names, casing, and values in the table, then relax over-constrained clauses."
        )
    else:
        if pct > 2.0:
            lines.append(
                f"WARNING: High match rate ({pct:.2f}%) suggests possible false-positive noise. "
                "Inspect the top matched patterns below and tighten selection or add `filter_*` exclusions."
            )
        if res.get("top_patterns"):
            lines.append("Top recurring values among matched rows (use to spot benign noise for `filter_*`):")
            lines.extend(res["top_patterns"])
        if res.get("samples"):
            lines.append("Representative matched rows (up to 4):")
            lines.extend(res["samples"])
    return "\n".join(lines)


def main():
    ap = argparse.ArgumentParser(description="Deterministic Telemetry Profiler & Sigma v2 Verifier")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_prof = sub.add_parser("profile", help="Profile a SQLite telemetry table")
    p_prof.add_argument("--db", required=True)
    p_prof.add_argument("--table", required=True)

    p_ver = sub.add_parser("verify", help="Validate, compile, and backtest a Sigma YAML file")
    p_ver.add_argument("--db", required=True)
    p_ver.add_argument("--table", required=True)
    p_ver.add_argument("--rule", required=True, help="Path to Sigma YAML file")

    args = ap.parse_args()
    con = open_readonly_sqlite(args.db)
    try:
        if args.cmd == "profile":
            print(profile_table(con, args.table))
        elif args.cmd == "verify":
            yaml_str = Path(args.rule).read_text(encoding="utf-8")
            res = verify_sigma_rule(yaml_str, con, args.table)
            print(format_verify_observation(res))
            sys.exit(0 if res["ok"] and res["match_count"] > 0 else 1)
    finally:
        con.close()


if __name__ == "__main__":
    main()
