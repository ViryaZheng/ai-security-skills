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
