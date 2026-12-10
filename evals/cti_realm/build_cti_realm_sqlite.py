#!/usr/bin/env python3
"""Build a zero-Docker SQLite database from Microsoft CTI-REALM real telemetry JSONLs
and precompute exact objective ground-truth positive row IDs per task.
"""
from __future__ import annotations

import json
import os
import re
import sqlite3
import time
from pathlib import Path

BASE_DIR = Path("/Users/apple/Desktop/31GLM-intern/ai-soc-solutions/evals/cti_realm")
KUSTO_DIR = BASE_DIR / "kusto_data"
DATA_DIR = BASE_DIR / "data"
DB_PATH = BASE_DIR / "cti_realm.sqlite"
GT_CACHE_PATH = BASE_DIR / "gt_labels.json"

FILE_TO_TABLE = {
    "aadserviceprincipalsigninlogs.jsonl": "AADServicePrincipalSignInLogs",
    "auditlogs.jsonl": "AuditLogs",
    "azurediagnostics.jsonl": "AzureDiagnostics",
    "signinlogs.jsonl": "SigninLogs",
    "aksaudit.jsonl": "AKSAudit",
    "devicefileevents.jsonl": "DeviceFileEvents",
    "deviceprocessevents.jsonl": "DeviceProcessEvents",
    "azureactivity.jsonl": "AzureActivity",
    "microsoftgraphactivitylogs.jsonl": "MicrosoftGraphActivityLogs",
    "storageboblogs.jsonl": "StorageBlobLogs",
}


def serialize_val(v):
    if v is None:
        return None
    if isinstance(v, (dict, list)):
        return json.dumps(v, ensure_ascii=False, separators=(",", ":"))
    if isinstance(v, bool):
        return "true" if v else "false"
    return str(v)


def load_table(con: sqlite3.Connection, jsonl_path: Path, table_name: str) -> tuple[int, list[str]]:
    t0 = time.time()
    # Pass 1: discover union of keys (sample first 2000 lines + every 500th line)
    keys_order: list[str] = []
    keys_set: set[str] = set()
    with open(jsonl_path, "r", encoding="utf-8", errors="replace") as f:
        for idx, line in enumerate(f):
            if idx < 2000 or idx % 500 == 0:
                line = line.strip()
                if not line:
                    continue
                try:
                    obj = json.loads(line)
                except Exception:
                    continue
                for k in obj.keys():
                    if k not in keys_set:
                        keys_set.add(k)
                        keys_order.append(k)

    if not keys_order:
        return 0, []

    cols_ddl = ", ".join(f'"{c}" TEXT' for c in keys_order)
    con.execute(f'DROP TABLE IF EXISTS "{table_name}"')
    con.execute(f'CREATE TABLE "{table_name}" (_row_id INTEGER PRIMARY KEY AUTOINCREMENT, {cols_ddl})')

    placeholders = ", ".join(["?"] * len(keys_order))
    col_names_sql = ", ".join(f'"{c}"' for c in keys_order)
    insert_sql = f'INSERT INTO "{table_name}" ({col_names_sql}) VALUES ({placeholders})'

    batch = []
    total = 0
    with open(jsonl_path, "r", encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except Exception:
                continue
            batch.append(tuple(serialize_val(obj.get(c)) for c in keys_order))
            if len(batch) >= 5000:
                con.executemany(insert_sql, batch)
                total += len(batch)
                batch.clear()
        if batch:
            con.executemany(insert_sql, batch)
            total += len(batch)
    con.commit()
    print(f"  Loaded {table_name}: {total:,} rows, {len(keys_order)} cols ({time.time() - t0:.1f}s)", flush=True)
    return total, keys_order


def build_gt_labels(con: sqlite3.Connection) -> dict:
    """Compute exact ground-truth positive _row_id sets for each of the 50 CTI-REALM tasks."""
    s50 = [json.loads(l) for l in open(DATA_DIR / "dataset_samples_stratified_50.jsonl")]
    # Map table -> {lower_col: actual_col}
    table_cols: dict[str, dict[str, str]] = {}
    for (tbl,) in con.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall():
        cols = [r[1] for r in con.execute(f'PRAGMA table_info("{tbl}")').fetchall() if r[1] != "_row_id"]
        table_cols[tbl] = {c.lower(): c for c in cols}

    gt_cache = {}
    for task in s50:
        tid = task["id"]
        gt = task["ground_truth"]
        patterns: dict[str, str] = gt.get("regex_patterns", {})
        data_sources: list[str] = gt.get("data_sources", [])
        ref_queries: dict[str, str] = task.get("reference_queries", {})

        # Determine primary table (the first table in reference_queries or data_sources that exists)
        candidate_tables = list(ref_queries.keys()) or data_sources
        best_table = None
        best_rows = []
        best_total = 0

        for tbl in candidate_tables:
            if tbl not in table_cols:
                continue
            col_map = table_cols[tbl]
            # Match only patterns whose field exists in this table
            active_pats = []
            for field, pat in patterns.items():
                actual_col = col_map.get(field.lower())
                if actual_col:
                    # Handle (?i) flag safely in Python re
                    active_pats.append((actual_col, re.compile(pat)))
            if not active_pats:
                continue

            sel_cols = ", ".join(['"_row_id"'] + [f'"{c}"' for c, _ in active_pats])
            matched_ids = []
            total_rows = 0
            for row in con.execute(f'SELECT {sel_cols} FROM "{tbl}"'):
                total_rows += 1
                rid = row[0]
                ok = True
                for i, (_, rx) in enumerate(active_pats):
                    val = row[i + 1] or ""
                    if not rx.search(val):
                        ok = False
                        break
                if ok:
                    matched_ids.append(rid)

            if len(matched_ids) > len(best_rows) or best_table is None:
                best_table = tbl
                best_rows = matched_ids
                best_total = total_rows

        gt_cache[tid] = {
            "primary_table": best_table,
            "total_rows": best_total,
            "positive_count": len(best_rows),
            "positive_row_ids": best_rows,
            "data_sources": data_sources,
            "mitre_techniques": gt.get("mitre_techniques", []),
        }
        print(f"  GT [{tid}] table={best_table} pos={len(best_rows)}/{best_total:,}", flush=True)

    with open(GT_CACHE_PATH, "w", encoding="utf-8") as f:
        json.dump(gt_cache, f, indent=2)
    return gt_cache


def main():
    t0 = time.time()
    if DB_PATH.exists():
        DB_PATH.unlink()
    con = sqlite3.connect(str(DB_PATH))
    con.execute("PRAGMA journal_mode=OFF")
    con.execute("PRAGMA synchronous=OFF")
    con.execute("PRAGMA temp_store=MEMORY")

    print(f"Building SQLite DB at {DB_PATH} ...")
    meta = {}
    for fname, tname in FILE_TO_TABLE.items():
        fpath = KUSTO_DIR / fname
        if not fpath.exists():
            print(f"  [WARN] Missing {fpath}, skipping")
            continue
        rows, cols = load_table(con, fpath, tname)
        meta[tname] = {"rows": rows, "cols": cols}

    print("\nComputing objective ground-truth positive row IDs for all 50 tasks...")
    gt_cache = build_gt_labels(con)
    con.close()

    non_zero = sum(1 for v in gt_cache.values() if v["positive_count"] > 0)
    print(f"\nDONE in {time.time() - t0:.1f}s! {non_zero}/{len(gt_cache)} tasks have >0 GT positive rows.")


if __name__ == "__main__":
    main()
