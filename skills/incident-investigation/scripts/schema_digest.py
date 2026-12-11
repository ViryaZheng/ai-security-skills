#!/usr/bin/env python3
"""
Universal L0 Schema Digest & Observation Slimmer for Read-Only SOC Investigations.
Zero dataset-specific hardcoding: dynamically profiles any SQLite database,
skips 0-row tables, highlights key entity/time columns, and trims giant observations
so LLM agents never drown in wide-table SELECT * dumps.
"""
import re
import sqlite3
from typing import List, Tuple

WRITE_GUARD = re.compile(
    r"\b(INSERT|UPDATE|DELETE|DROP|ALTER|CREATE|REPLACE|ATTACH|DETACH|VACUUM|REINDEX|PRAGMA\s+\w+\s*=)\b",
    re.IGNORECASE,
)

# Generic high-signal SOC column keywords (vendor-agnostic)
HIGH_SIGNAL_COL_HINTS = (
    "time", "date", "alert", "incident", "title", "name", "type", "action",
    "severity", "category", "device", "host", "computer", "ip", "addr", "port",
    "url", "domain", "user", "account", "upn", "mail", "sid", "process", "file",
    "command", "cmd", "parent", "initiat", "sha", "hash", "remote", "src", "dst",
    "target", "entity", "role", "threat", "status", "result", "message", "desc",
)


def _rank_col(col: str) -> int:
    low = col.lower()
    for i, kw in enumerate(HIGH_SIGNAL_COL_HINTS):
        if kw in low:
            return i
    return 999


def build_schema_digest(conn: sqlite3.Connection, max_cols_per_table: int = 14) -> str:
    """Dynamically summarize non-empty tables, row counts, and key columns."""
    cur = conn.cursor()
    cur.execute("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name")
    tables = [r[0] for r in cur.fetchall()]

    lines = ["=== DATABASE SCHEMA DIGEST (non-empty tables only) ==="]
    empty_count = 0
    for tbl in tables:
        try:
            cur.execute(f'SELECT COUNT(*) FROM "{tbl}"')
            cnt = cur.fetchone()[0]
        except Exception:
            continue
        if cnt == 0:
            empty_count += 1
            continue
        cur.execute(f'PRAGMA table_info("{tbl}")')
        cols = [r[1] for r in cur.fetchall()]
        # Preserve important columns first, keep compact
        ranked = sorted(cols, key=lambda c: (_rank_col(c), cols.index(c)))
        shown = ranked[:max_cols_per_table]
        extra = len(cols) - len(shown)
        col_str = ", ".join(shown) + (f" (+{extra} more)" if extra > 0 else "")
        lines.append(f"- {tbl} ({cnt} rows): {col_str}")

    if empty_count:
        lines.append(f"({empty_count} empty tables omitted; use DESCRIBE <table> if you need all columns of a specific table.)")
    return "\n".join(lines)


def slim_rows_observation(
    cols: List[str],
    rows: List[Tuple],
    max_rows: int = 15,
    max_cell_chars: int = None,
    max_total_chars: int = None,
) -> str:
    """
    Format SQL query results compactly with adaptive cell budgets:
    - Drop columns that are empty/NULL across ALL returned rows
    - Give generous cell budgets (up to 3,000 chars) for targeted 1-3 row queries
      so nested JSON / entity / command-line fields are never chopped off
    - Cap wide multi-row dumps to prevent quadratic token explosion
    """
    total_rows = len(rows)
    if total_rows == 0:
        return "0 rows returned. (Tip: try LIKE '%...%', check case/format, or pivot to a related entity/table.)"

    display_rows = rows[:max_rows]
    if max_cell_chars is None:
        if len(display_rows) <= 3:
            max_cell_chars = 3000
        elif len(display_rows) <= 8:
            max_cell_chars = 1200
        else:
            max_cell_chars = 500
    if max_total_chars is None:
        max_total_chars = 14000 if len(display_rows) <= 3 else 11000
    # Keep only columns that have at least one non-empty value in display_rows
    non_empty_indices = []
    for idx in range(len(cols)):
        if any(r[idx] not in (None, "", "{}", "[]", "null", "None") for r in display_rows):
            non_empty_indices.append(idx)
    if not non_empty_indices:
        non_empty_indices = list(range(min(len(cols), 10)))

    kept_cols = [cols[i] for i in non_empty_indices]
    dropped = len(cols) - len(kept_cols)

    header = f"Returned {total_rows} rows"
    if total_rows > max_rows:
        header += f" (showing first {max_rows}; refine WHERE or add LIMIT)"
    if dropped > 0:
        header += f" | {len(kept_cols)} non-empty cols ({dropped} empty cols omitted)"

    out_lines = [header]
    used_chars = len(header)
    for r_idx, r in enumerate(display_rows, 1):
        parts = []
        for col_name, idx in zip(kept_cols, non_empty_indices):
            val = r[idx]
            if val in (None, "", "{}", "[]"):
                continue
            s = str(val).replace("\r", " ").replace("\n", " ")
            if len(s) > max_cell_chars:
                s = s[:max_cell_chars] + "...[trunc]"
            parts.append(f"{col_name}={s}")
        line = f"[{r_idx}] " + " | ".join(parts)
        if used_chars + len(line) > max_total_chars:
            out_lines.append(
                f"... [observation capped at {max_total_chars} chars; select fewer specific columns or add stricter WHERE filters]"
            )
            break
        out_lines.append(line)
        used_chars += len(line) + 1

    return "\n".join(out_lines)


def search_entity_across_tables(
    conn: sqlite3.Connection,
    entity_value: str,
    max_tables_hit: int = 12,
    sample_rows_per_table: int = 2,
    max_rows_scan: int = 120000,
) -> str:
    """
    Universal cross-table entity pivot (vendor-agnostic):
    Searches all non-empty tables (up to max_rows_scan rows per table to stay fast)
    for a substring match on entity_value across high-signal text columns,
    returning a compact hit-map + sample rows so the investigator can pivot in 1 step
    instead of 5 blind SQL probes.
    """
    needle = entity_value.strip().strip("'").strip('"')
    if len(needle) < 2:
        return "Error: search_entity value too short (need >= 2 chars)."

    cur = conn.cursor()
    cur.execute("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name")
    tables = [r[0] for r in cur.fetchall()]

    like_pat = f"%{needle}%"
    hits = []
    skipped_large = []

    for tbl in tables:
        try:
            cur.execute(f'SELECT COUNT(*) FROM "{tbl}"')
            cnt = cur.fetchone()[0]
        except Exception:
            continue
        if cnt == 0:
            continue
        if cnt > max_rows_scan:
            skipped_large.append(f"{tbl}({cnt})")
            continue

        cur.execute(f'PRAGMA table_info("{tbl}")')
        cols = [r[1] for r in cur.fetchall()]
        if not cols:
            continue

        # Build OR predicate across all columns (fast on <=120k rows in SQLite)
        where_expr = " OR ".join(f'"{c}" LIKE ?' for c in cols)
        params = [like_pat] * len(cols)
        try:
            cur.execute(f'SELECT * FROM "{tbl}" WHERE {where_expr} LIMIT {sample_rows_per_table + 1}', params)
            rows = cur.fetchall()
        except Exception:
            continue
        if not rows:
            continue

        more_flag = "+" if len(rows) > sample_rows_per_table else ""
        show_rows = rows[:sample_rows_per_table]
        # Format compactly showing only columns that actually match or are high-signal
        row_snips = []
        for r in show_rows:
            matched_parts = []
            ctx_parts = []
            for c, v in zip(cols, r):
                if v in (None, "", "{}", "[]"):
                    continue
                sv = str(v).replace("\r", " ").replace("\n", " ")
                if needle.lower() in sv.lower():
                    # Keep window around the match if long
                    if len(sv) > 360:
                        pos = sv.lower().find(needle.lower())
                        lo = max(0, pos - 140)
                        hi = min(len(sv), pos + len(needle) + 180)
                        sv = ("..." if lo > 0 else "") + sv[lo:hi] + ("..." if hi < len(sv) else "")
                    matched_parts.append(f"{c}={sv}")
                elif _rank_col(c) <= 15 and len(ctx_parts) < 5:
                    ctx_parts.append(f"{c}={sv[:120]}")
            snip = " | ".join((matched_parts + ctx_parts)[:7])
            row_snips.append(f"    * {snip}")
        hits.append(f"- {tbl} (total={cnt}, matched>={len(show_rows)}{more_flag}):\n" + "\n".join(row_snips))
        if len(hits) >= max_tables_hit:
            break

    lines = [f'=== CROSS-TABLE ENTITY SEARCH: "{needle}" ===']
    if hits:
        lines.extend(hits)
    else:
        lines.append("No matches found in scanned tables. Try a shorter substring or query large tables directly with SQL.")
    if skipped_large:
        lines.append(f"(Skipped >{max_rows_scan}-row tables for speed: {', '.join(skipped_large[:8])}; query them directly with SQL WHERE if needed.)")
    return "\n".join(lines)


def _open_readonly_sqlite(db_path: str) -> sqlite3.Connection:
    from pathlib import Path
    resolved = Path(db_path).expanduser().resolve()
    if not resolved.is_file():
        raise FileNotFoundError(f"SQLite database not found: {db_path}")
    return sqlite3.connect(f"file:{resolved}?mode=ro", uri=True)


def execute_readonly_sql(conn: sqlite3.Connection, sql: str, max_rows: int = 20) -> str:
    """Execute a strictly read-only SQL query and return slimmed observation text."""
    cleaned = sql.strip().rstrip(";")
    if not cleaned:
        return "Error: empty SQL query."
    if WRITE_GUARD.search(cleaned):
        return "Error: write/DDL statements are blocked in read-only investigation mode."
    cur = conn.cursor()
    cur.execute(cleaned)
    cols = [d[0] for d in (cur.description or [])]
    rows = cur.fetchall()
    return slim_rows_observation(cols, rows, max_rows=max_rows)


def main() -> int:
    import argparse
    import sys

    parser = argparse.ArgumentParser(description="Read-only SOC SQLite investigation helper (digest / search / query)")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_dig = sub.add_parser("digest", help="Print non-empty table schema digest")
    p_dig.add_argument("--db", required=True, help="Path to SQLite log database")

    p_sea = sub.add_parser("search", help="Cross-table search for an entity (IP/user/host/process/file)")
    p_sea.add_argument("--db", required=True, help="Path to SQLite log database")
    p_sea.add_argument("--entity", required=True, help="Entity string to search across all tables")

    p_qry = sub.add_parser("query", help="Run a strictly read-only SQL query with slimmed output")
    p_qry.add_argument("--db", required=True, help="Path to SQLite log database")
    p_qry.add_argument("--sql", required=True, help="Read-only SELECT/PRAGMA query")
    p_qry.add_argument("--max-rows", type=int, default=20)

    args = parser.parse_args()
    try:
        conn = _open_readonly_sqlite(args.db)
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    try:
        if args.cmd == "digest":
            print(build_schema_digest(conn))
        elif args.cmd == "search":
            print(search_entity_across_tables(conn, args.entity))
        elif args.cmd == "query":
            out = execute_readonly_sql(conn, args.sql, max_rows=args.max_rows)
            print(out)
            if out.startswith("Error:"):
                return 2
    finally:
        conn.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

