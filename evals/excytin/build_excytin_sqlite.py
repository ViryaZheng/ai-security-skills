#!/usr/bin/env python3
"""
Build lightweight read-only SQLite databases for the 8 ExCyTIn-Bench incidents
directly from data_anonymized.tar.gz (exact official 'alert' layer: skips only
AzureDiagnostics and LAQueryLogs, all columns stored as TEXT matching MySQL setup).
"""
import argparse
import csv
import json
import os
import sqlite3
import subprocess
import sys

csv.field_size_limit(min(sys.maxsize, 2**30))

SEPARATOR = "❖"
SKIP_TABLES = {"AzureDiagnostics", "LAQueryLogs"}
INCIDENTS = [
    "incident_5",
    "incident_34",
    "incident_38",
    "incident_39",
    "incident_55",
    "incident_134",
    "incident_166",
    "incident_322",
]


def quote_ident(name: str) -> str:
    return '"' + str(name).replace('"', '""') + '"'


def read_delimited_file(csv_path: str):
    """Stream rows from a '❖'-separated file, handling multiline fields cleanly."""
    with open(csv_path, "r", encoding="utf-8-sig", errors="replace") as f:
        header_line = f.readline()
        if not header_line:
            return [], []
        header = [c.strip().strip('"') for c in header_line.rstrip("\r\n").split(SEPARATOR)]
        ncols = len(header)
        rows = []
        buf = ""
        for raw in f:
            line = raw.rstrip("\r\n")
            if not buf:
                parts = line.split(SEPARATOR)
                if len(parts) == ncols:
                    rows.append([p.strip('"') if len(p) >= 2 and p[0] == '"' and p[-1] == '"' else p for p in parts])
                elif len(parts) > ncols:
                    rows.append(parts[: ncols - 1] + [SEPARATOR.join(parts[ncols - 1 :])])
                else:
                    buf = line
            else:
                buf += "\n" + line
                parts = buf.split(SEPARATOR)
                if len(parts) >= ncols:
                    if len(parts) == ncols:
                        rows.append([p.strip('"') if len(p) >= 2 and p[0] == '"' and p[-1] == '"' else p for p in parts])
                    else:
                        rows.append(parts[: ncols - 1] + [SEPARATOR.join(parts[ncols - 1 :])])
                    buf = ""
        if buf:
            parts = buf.split(SEPARATOR)
            if len(parts) < ncols:
                parts += [""] * (ncols - len(parts))
            rows.append(parts[:ncols])
        return header, rows


def load_incident_to_sqlite(csv_folder: str, sqlite_path: str):
    if os.path.exists(sqlite_path):
        os.remove(sqlite_path)
    os.makedirs(os.path.dirname(sqlite_path), exist_ok=True)

    conn = sqlite3.connect(sqlite_path)
    cur = conn.cursor()
    cur.execute("PRAGMA synchronous = OFF;")
    cur.execute("PRAGMA journal_mode = OFF;")
    cur.execute("PRAGMA temp_store = MEMORY;")

    tables_loaded = 0
    total_rows = 0

    for entry in sorted(os.listdir(csv_folder)):
        if entry.startswith("._") or entry.startswith(".DS_Store") or entry.endswith(".meta"):
            continue
        full_path = os.path.join(csv_folder, entry)
        if entry.endswith(".csv") and os.path.isfile(full_path):
            table_name = entry[:-4]
            if table_name in SKIP_TABLES:
                continue
            csv_files = [full_path]
            meta_path = os.path.join(csv_folder, f"{table_name}.meta")
        elif os.path.isdir(full_path):
            table_name = entry
            if table_name in SKIP_TABLES:
                continue
            csv_files = [
                os.path.join(full_path, f)
                for f in sorted(os.listdir(full_path))
                if f.endswith(".csv") and not f.startswith("._")
            ]
            meta_path = os.path.join(full_path, f"{table_name}_0.meta")
        else:
            continue

        if not csv_files:
            continue

        columns = None
        if os.path.exists(meta_path):
            try:
                with open(meta_path, "r", encoding="utf-8") as mf:
                    meta = json.load(mf)
                if isinstance(meta, dict) and "columns" in meta:
                    columns = list(meta["columns"])
                elif isinstance(meta, dict):
                    columns = list(meta.keys())
            except Exception:
                columns = None

        all_rows = []
        for cf in csv_files:
            hdr, rows = read_delimited_file(cf)
            if not columns and hdr:
                columns = hdr
            if not columns:
                continue
            ncols = len(columns)
            for r in rows:
                if len(r) < ncols:
                    r = r + [""] * (ncols - len(r))
                elif len(r) > ncols:
                    r = r[:ncols]
                all_rows.append(r)

        if not columns:
            continue

        # Deduplicate column names case-insensitively (SQLite is case-insensitive on column names)
        seen = {}
        clean_cols = []
        for c in columns:
            key = c.lower()
            if key in seen:
                seen[key] += 1
                clean_cols.append(f"{c}_{seen[key]}")
            else:
                seen[key] = 0
                clean_cols.append(c)

        col_defs = ", ".join(f"{quote_ident(c)} TEXT" for c in clean_cols)
        cur.execute(f"CREATE TABLE {quote_ident(table_name)} ({col_defs});")
        if all_rows:
            placeholders = ", ".join(["?"] * len(clean_cols))
            cur.executemany(
                f"INSERT INTO {quote_ident(table_name)} VALUES ({placeholders});",
                all_rows,
            )
        tables_loaded += 1
        total_rows += len(all_rows)

    conn.commit()
    conn.close()
    return tables_loaded, total_rows


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--tar", required=True, help="Path to data_anonymized.tar.gz")
    parser.add_argument("--extract-dir", required=True, help="Directory to extract incidents CSVs")
    parser.add_argument("--sqlite-dir", required=True, help="Directory to write SQLite files")
    parser.add_argument("--incidents", nargs="*", default=INCIDENTS)
    args = parser.parse_args()

    os.makedirs(args.extract_dir, exist_ok=True)
    os.makedirs(args.sqlite_dir, exist_ok=True)

    # Check if incidents folder already extracted
    incidents_root = os.path.join(args.extract_dir, "data_anonymized", "incidents")
    if not os.path.isdir(incidents_root):
        print(f"Extracting data_anonymized/incidents from {args.tar} ...")
        subprocess.run(
            ["tar", "-xzf", args.tar, "-C", args.extract_dir, "data_anonymized/incidents"],
            check=True,
        )

    for inc in args.incidents:
        inc_csv_dir = os.path.join(incidents_root, inc)
        if not os.path.isdir(inc_csv_dir):
            print(f"[SKIP] Missing {inc_csv_dir}")
            continue
        out_db = os.path.join(args.sqlite_dir, f"{inc}.sqlite")
        ntables, nrows = load_incident_to_sqlite(inc_csv_dir, out_db)
        size_mb = os.path.getsize(out_db) / (1024 * 1024)
        print(f"[OK] {inc:12s}: {ntables:2d} tables, {nrows:7d} rows -> {out_db} ({size_mb:.1f} MB)")


if __name__ == "__main__":
    main()
