#!/usr/bin/env python3
"""Objective, Zero-Docker Evaluation Harness for Case 3 (Detection Rule Engineering)
on Microsoft's CTI-REALM benchmark (Dev25 vs untouched Blind25).

Metrics are 100% deterministic and executable via pySigma + SQLite replay on real telemetry:
  1. Compile Pass Rate (valid Sigma v2 YAML + pySigma SQLite compile + valid schema)
  2. Attack Recall (TPR on real ground-truth attack events)
  3. Precision & False Positive Rate (FPR on real benign background telemetry)
  4. Event-level Macro-F1 (and F1 >= 0.80 Pass Rate)
  5. Efficiency (tokens/rule, latency/rule)
"""
from __future__ import annotations

import argparse
import concurrent.futures
import json
import os
import re
import sqlite3
import time
import urllib.error
import urllib.request
from pathlib import Path
import sys
from typing import Any

SKILL_SCRIPTS_DIR = Path.home() / ".agents/skills/detection-rule-engineering/scripts"
if str(SKILL_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SKILL_SCRIPTS_DIR))

from sigma.backends.sqlite import sqliteBackend
from sigma.collection import SigmaCollection
from sigma_verify import format_verify_observation, profile_table, verify_sigma_rule

BASE_DIR = Path("/Users/apple/Desktop/31GLM-intern/ai-soc-solutions/evals/cti_realm")
DATA_DIR = BASE_DIR / "data"
DB_PATH = BASE_DIR / "cti_realm.sqlite"
GT_CACHE_PATH = BASE_DIR / "gt_labels.json"


def load_env_config() -> tuple[str, str]:
    env_path = Path.home() / ".config/sec-audit/env"
    cfg = {}
    if env_path.exists():
        for line in env_path.read_text().splitlines():
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            k = k.strip().removeprefix("export ").strip()
            cfg[k] = v.strip().strip('"').strip("'")
    api_key = os.environ.get("AUDIT_API_KEY") or cfg.get("AUDIT_API_KEY", "")
    api_base = os.environ.get("AUDIT_API_BASE") or cfg.get("AUDIT_API_BASE", "https://api.z.ai/api/coding/paas/v4")
    return api_key, api_base.rstrip("/")


def call_llm(
    messages: list[dict[str, str]],
    model: str,
    effort: str,
    api_key: str,
    api_base: str,
    max_tokens: int = 2048,
    temperature: float = 0.0,
) -> tuple[str, dict[str, int]]:
    clean_model = model.removeprefix("openai/")
    payload: dict[str, Any] = {
        "model": clean_model,
        "messages": messages,
        "temperature": temperature,
        "max_tokens": max_tokens,
    }
    if effort in ("low", "medium", "high", "max"):
        payload["reasoning_effort"] = effort

    url = f"{api_base}/chat/completions"
    headers = {
        "Content-Type": "application/json",
        "Authorization": f"Bearer {api_key}",
    }
    body = json.dumps(payload).encode("utf-8")

    last_err = None
    for attempt in range(6):
        req = urllib.request.Request(url, data=body, headers=headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=180) as resp:
                data = json.loads(resp.read().decode("utf-8"))
            choice = data["choices"][0]["message"]
            content = choice.get("content") or ""
            usage = data.get("usage") or {}
            return content, {
                "prompt_tokens": int(usage.get("prompt_tokens", 0)),
                "completion_tokens": int(usage.get("completion_tokens", 0)),
                "total_tokens": int(usage.get("total_tokens", 0)),
            }
        except urllib.error.HTTPError as e:
            err_body = ""
            try:
                err_body = e.read().decode("utf-8", errors="replace")[:300]
            except Exception:
                pass
            last_err = f"HTTP {e.code}: {err_body}"
            if '"1308"' in err_body or "5-hour usage limit" in err_body:
                raise RuntimeError(f"QUOTA_LIMIT_1308: {err_body}")
            if e.code in (429, 500, 502, 503, 504):
                time.sleep(min(30, 2 ** (attempt + 1)))
                continue
            raise RuntimeError(last_err)
        except Exception as e:
            last_err = str(e)
            time.sleep(min(20, 2 ** (attempt + 1)))
    raise RuntimeError(f"LLM call failed after retries: {last_err}")


def open_readonly_db() -> sqlite3.Connection:
    con = sqlite3.connect(f"file:{DB_PATH}?mode=ro", uri=True, timeout=30)

    def _regexp(expr, item):
        if expr is None or item is None:
            return False
        try:
            return bool(re.search(str(expr), str(item)))
        except re.error:
            return False

    con.create_function("REGEXP", 2, _regexp)
    return con


def get_table_columns(con: sqlite3.Connection, table_name: str) -> list[str]:
    return [r[1] for r in con.execute(f'PRAGMA table_info("{table_name}")').fetchall() if r[1] != "_row_id"]


def extract_yaml_block(text: str) -> str:
    if not text:
        return ""
    # Prefer fenced ```yaml ... ``` or ```yml ... ``` or ``` ... ```
    m = re.findall(r"```(?:ya?ml)?\s*\n(.*?)```", text, flags=re.DOTALL | re.IGNORECASE)
    if m:
        # Pick the last block that contains 'detection:'
        for blk in reversed(m):
            if "detection:" in blk:
                return blk.strip()
        return m[-1].strip()
    # Fallback: find 'title:' to end
    idx = text.find("title:")
    if idx != -1:
        return text[idx:].strip()
    return text.strip()


def compile_and_run_sigma(
    yaml_str: str,
    con: sqlite3.Connection,
    table_name: str,
    timeout_sec: float = 12.0,
) -> dict[str, Any]:
    """Deterministically validate, compile with pySigma, and execute against real SQLite telemetry."""
    if not yaml_str or "detection:" not in yaml_str:
        return {"ok": False, "stage": "extract", "error": "No Sigma YAML with 'detection:' block found."}

    try:
        sc = SigmaCollection.from_yaml(yaml_str)
        if not sc.rules:
            return {"ok": False, "stage": "parse", "error": "Empty SigmaCollection."}
    except Exception as e:
        return {"ok": False, "stage": "parse", "error": f"pySigma parse error: {e}"}

    try:
        backend = sqliteBackend()
        queries = backend.convert(sc)
        if not queries:
            return {"ok": False, "stage": "compile", "error": "sqliteBackend produced no queries."}
        raw_sql = queries[0]
    except Exception as e:
        return {"ok": False, "stage": "compile", "error": f"pySigma sqliteBackend compile error: {e}"}

    # Rewrite target table name safely
    if "FROM logs" in raw_sql:
        exec_sql = raw_sql.replace("SELECT * FROM logs", f'SELECT _row_id FROM "{table_name}"', 1)
    elif "FROM <TABLE_NAME>" in raw_sql:
        exec_sql = raw_sql.replace("SELECT * FROM <TABLE_NAME>", f'SELECT _row_id FROM "{table_name}"', 1)
    else:
        return {"ok": False, "stage": "compile", "error": f"Unexpected SQL form: {raw_sql[:200]}"}

    t0 = time.time()

    def _progress():
        return 1 if (time.time() - t0) > timeout_sec else 0

    con.set_progress_handler(_progress, 10000)
    try:
        rows = con.execute(exec_sql).fetchall()
        matched_ids = {r[0] for r in rows}
    except Exception as e:
        return {
            "ok": False,
            "stage": "execute",
            "error": f"SQLite execution error: {e}",
            "sql": raw_sql,
        }
    finally:
        con.set_progress_handler(None, 0)

    return {
        "ok": True,
        "stage": "ok",
        "sql": raw_sql,
        "matched_ids": matched_ids,
        "match_count": len(matched_ids),
    }


def score_rule(
    yaml_str: str,
    con: sqlite3.Connection,
    table_name: str,
    gt_pos_ids: set[int],
    total_rows: int,
) -> dict[str, Any]:
    res = compile_and_run_sigma(yaml_str, con, table_name)
    if not res["ok"]:
        return {
            "compile_ok": False,
            "error_stage": res["stage"],
            "error": res["error"],
            "sql": res.get("sql", ""),
            "tp": 0,
            "fp": 0,
            "fn": len(gt_pos_ids),
            "match_count": 0,
            "recall": 0.0,
            "precision": 0.0,
            "f1": 0.0,
            "fpr": 0.0,
        }

    matched = res["matched_ids"]
    tp = len(matched & gt_pos_ids)
    fp = len(matched - gt_pos_ids)
    fn = len(gt_pos_ids - matched)
    neg_total = max(1, total_rows - len(gt_pos_ids))
    recall = tp / len(gt_pos_ids) if gt_pos_ids else 0.0
    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0.0
    fpr = fp / neg_total
    return {
        "compile_ok": True,
        "error_stage": "ok",
        "error": "",
        "sql": res["sql"],
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "match_count": len(matched),
        "recall": round(recall, 4),
        "precision": round(precision, 4),
        "f1": round(f1, 4),
        "fpr": round(fpr, 6),
    }


def run_readonly_sql(con: sqlite3.Connection, sql: str, max_rows: int = 15, max_cell: int = 240) -> str:
    clean = sql.strip().rstrip(";")
    if not re.match(r"^(SELECT|PRAGMA|WITH)\b", clean, flags=re.IGNORECASE):
        return "ERROR: Only read-only SELECT/WITH/PRAGMA queries are allowed."
    t0 = time.time()
    con.set_progress_handler(lambda: 1 if (time.time() - t0) > 8.0 else 0, 10000)
    try:
        cur = con.execute(clean)
        cols = [d[0] for d in cur.description] if cur.description else []
        rows = cur.fetchmany(max_rows + 1)
    except Exception as e:
        return f"SQL ERROR: {e}"
    finally:
        con.set_progress_handler(None, 0)

    truncated = len(rows) > max_rows
    rows = rows[:max_rows]
    if not rows:
        return "0 rows returned."
    lines = [" | ".join(cols)]
    for r in rows:
        vals = []
        for v in r:
            s = "" if v is None else str(v).replace("\n", " ")
            if len(s) > max_cell:
                s = s[:max_cell] + "..."
            vals.append(s)
        lines.append(" | ".join(vals))
    if truncated:
        lines.append(f"... (truncated at {max_rows} rows)")
    return "\n".join(lines)


def run_oneshot(task: dict, con: sqlite3.Connection, model: str, effort: str, api_key: str, api_base: str) -> dict:
    table = task["primary_table"]
    cols = get_table_columns(con, table)
    prompt = f"""You are a SOC detection engineer. Write a valid Sigma v2 YAML detection rule for the following objective.

Detection Objective:
{task['detection_description']}

Target Telemetry Table: {table}
Available Exact Column Names (use ONLY these exact field names in `detection:`):
{', '.join(cols)}

Requirements:
- Output a single valid Sigma YAML rule inside a ```yaml ... ``` code block.
- Use ONLY exact column names from the list above inside `detection:`.
- Avoid overly broad patterns that would cause false positives on normal background traffic.
"""
    t0 = time.time()
    out, usage = call_llm(
        [{"role": "user", "content": prompt}],
        model=model,
        effort=effort,
        api_key=api_key,
        api_base=api_base,
        max_tokens=4096 if effort == "max" else 2048,
    )
    yaml_str = extract_yaml_block(out)
    sc = score_rule(yaml_str, con, table, set(task["positive_row_ids"]), task["total_rows"])
    return {
        "id": task["id"],
        "table": table,
        "positive_count": task["positive_count"],
        "total_rows": task["total_rows"],
        "steps": 1,
        "latency_s": round(time.time() - t0, 2),
        "usage": usage,
        "yaml": yaml_str,
        **sc,
    }


def run_bare_agent(
    task: dict,
    con: sqlite3.Connection,
    model: str,
    effort: str,
    api_key: str,
    api_base: str,
    max_steps: int = 8,
) -> dict:
    """Minimal ReAct agent with read-only SQL + Sigma test_sigma tool (no Skill guidance)."""
    table = task["primary_table"]
    cols = get_table_columns(con, table)
    sys_prompt = f"""You are a SOC detection engineer. Write a valid Sigma v2 YAML detection rule for the given objective against table `{table}`.

Available columns in `{table}`:
{', '.join(cols)}

At each turn, output EXACTLY ONE action block:
1. Explore logs:
ACTION: sql
```sql
SELECT ... FROM "{table}" ... LIMIT 10
```
2. Compile and backtest a candidate Sigma YAML rule against `{table}`:
ACTION: test_sigma
```yaml
title: ...
...
```
3. Submit your final Sigma YAML rule:
ACTION: submit
```yaml
title: ...
...
```
"""
    messages = [
        {"role": "system", "content": sys_prompt},
        {"role": "user", "content": f"Detection Objective:\n{task['detection_description']}"},
    ]
    total_usage = {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0}
    last_yaml = ""
    t0 = time.time()
    steps = 0

    for step in range(1, max_steps + 1):
        steps = step
        out, usage = call_llm(
            messages,
            model=model,
            effort=effort,
            api_key=api_key,
            api_base=api_base,
            max_tokens=4096 if effort == "max" else 2048,
        )
        for k in total_usage:
            total_usage[k] += usage.get(k, 0)
        messages.append({"role": "assistant", "content": out})

        act_m = re.search(r"ACTION:\s*(sql|test_sigma|submit)", out, flags=re.IGNORECASE)
        act = act_m.group(1).lower() if act_m else ""

        if act == "submit" or (not act and "detection:" in out):
            last_yaml = extract_yaml_block(out)
            break
        elif act == "sql":
            sql_m = re.findall(r"```(?:sql)?\s*\n(.*?)```", out, flags=re.DOTALL | re.IGNORECASE)
            sql_q = sql_m[-1].strip() if sql_m else ""
            obs = run_readonly_sql(con, sql_q) if sql_q else "ERROR: No SQL code block found."
            messages.append({"role": "user", "content": f"OBSERVATION (step {step}/{max_steps}):\n{obs}"})
        elif act == "test_sigma":
            cand = extract_yaml_block(out)
            last_yaml = cand
            res = compile_and_run_sigma(cand, con, table)
            if not res["ok"]:
                obs = f"SIGMA TEST FAILED ({res['stage']}): {res['error']}"
            else:
                cnt = res["match_count"]
                sample_txt = ""
                if cnt > 0:
                    sample_ids = sorted(res["matched_ids"])[:5]
                    id_list = ",".join(str(i) for i in sample_ids)
                    # Show non-empty columns from up to 5 matched rows
                    non_empty_q = f'SELECT * FROM "{table}" WHERE _row_id IN ({id_list})'
                    cur = con.execute(non_empty_q)
                    cnames = [d[0] for d in cur.description]
                    srows = []
                    for r in cur.fetchall():
                        d = {c: str(v)[:120] for c, v in zip(cnames, r) if v not in (None, "", "null") and c != "_row_id"}
                        srows.append(json.dumps(d, ensure_ascii=False)[:500])
                    sample_txt = "\nSample matched rows (up to 5):\n" + "\n".join(srows)
                obs = f"SIGMA TEST OK: matched {cnt:,} / {task['total_rows']:,} rows.\nCompiled SQL: {res['sql']}{sample_txt}"
            messages.append({"role": "user", "content": f"OBSERVATION (step {step}/{max_steps}):\n{obs}"})
        else:
            messages.append({"role": "user", "content": f"Please respond with ACTION: sql, ACTION: test_sigma, or ACTION: submit (step {step}/{max_steps})."})

    sc = score_rule(last_yaml, con, table, set(task["positive_row_ids"]), task["total_rows"])
    return {
        "id": task["id"],
        "table": table,
        "positive_count": task["positive_count"],
        "total_rows": task["total_rows"],
        "steps": steps,
        "latency_s": round(time.time() - t0, 2),
        "usage": total_usage,
        "yaml": last_yaml,
        **sc,
    }


SKILL_SYSTEM_PROMPT = """You are a Senior Blue-Team SOC Detection Engineer executing the `detection-rule-engineering` Skill.
Your goal is to write a production-grade, portable Sigma v2 YAML detection rule for the objective against table `{table}`.

{table_profile}

STRICT SIGMA v2 COMPLIANCE RULES (avoid all pySigma errors):
1. NEVER use `|in` modifier (it does not exist in Sigma; a YAML list under a field is already an OR-list).
2. Omit `id:` (or use a valid UUIDv4). Never invent non-UUID IDs.
3. NEVER use deprecated Sigma v1 pipe aggregations (`| count()`, `within`).
4. NEVER chain `|re` with other string modifiers (`|contains|re` is illegal).
5. Use ONLY exact non-empty column names from the profile above. For JSON string columns, use `|contains` or `|re` — never invent dot-notation columns like `ResponseStatus.code`.
6. NEVER hardcode random UUIDs, simulation IDs, or ephemeral host/container hashes — write general behavioral TTP logic!

MANDATORY 3-PHASE DETECTION ENGINEERING WORKFLOW:
1. TELEMETRY DISCOVERY (1-2 targeted SQL queries): Query `{table}` with `LIKE` / `GROUP BY` (`LIMIT 15`) on the core behavior/API/command to observe exact field values, casing, and benign background noise.
2. DRAFT & VERIFY (`ACTION: test_sigma`): Compile and backtest your Sigma v2 rule. Inspect `match_count`, `match_rate`, `top_patterns`, and sample rows.
   - If `0 matches`: DO NOT submit! Your rule is over-constrained or uses wrong field values/casing, or combined two separate events with `AND`. Inspect real rows via SQL and relax/fix.
   - If `match_count` is noisy or `top_patterns` shows obvious benign system/admin actors (e.g. `system:masters`, `kubectl`, health checks, normal background services): add `filter_*` exclusions (`condition: selection and not filter_*`) or tighten the behavioral anchor, then re-run `test_sigma`.
3. MANDATORY VERIFY GATE: Only call `ACTION: submit` AFTER `test_sigma` returned `SIGMA VERIFY OK` with `match_count > 0` and clean precision.

At each turn, output EXACTLY ONE action block:
ACTION: sql
```sql
SELECT ... FROM "{table}" ... LIMIT 15
```
OR
ACTION: test_sigma
```yaml
title: ...
```
OR
ACTION: submit
```yaml
title: ...
```
"""


def _run_skill_loop(
    task: dict,
    con: sqlite3.Connection,
    table_profile: str,
    model: str,
    effort: str,
    api_key: str,
    api_base: str,
    max_steps: int = 8,
    prior_note: str = "",
) -> tuple[str, int, dict[str, int], dict[str, Any]]:
    table = task["primary_table"]
    sys_prompt = SKILL_SYSTEM_PROMPT.format(table=table, table_profile=table_profile)
    user_msg = f"Detection Objective:\n{task['detection_description']}"
    if prior_note:
        user_msg += f"\n\nPrevious attempt diagnostics (improve upon this):\n{prior_note}"

    messages = [
        {"role": "system", "content": sys_prompt},
        {"role": "user", "content": user_msg},
    ]
    total_usage = {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0}
    last_yaml = ""
    last_verify: dict[str, Any] = {"ok": False, "match_count": 0, "match_rate": 0.0}
    submitted = False
    steps = 0

    for step in range(1, max_steps + 1):
        steps = step
        out, usage = call_llm(
            messages,
            model=model,
            effort=effort,
            api_key=api_key,
            api_base=api_base,
            max_tokens=4096 if effort == "max" else 2048,
        )
        for k in total_usage:
            total_usage[k] += usage.get(k, 0)
        messages.append({"role": "assistant", "content": out})

        act_m = re.search(r"ACTION:\s*(sql|test_sigma|submit)", out, flags=re.IGNORECASE)
        act = act_m.group(1).lower() if act_m else ""

        if act == "submit":
            cand = extract_yaml_block(out)
            if cand:
                last_yaml = cand
            # Mandatory verify gate: if not verified or 0 matches and we still have steps, bounce once!
            ver = verify_sigma_rule(last_yaml, con, table, total_rows=task["total_rows"])
            last_verify = ver
            if (not ver["ok"] or ver["match_count"] == 0) and step < max_steps:
                obs = format_verify_observation(ver)
                messages.append({
                    "role": "user",
                    "content": f"VERIFY GATE REJECTED SUBMISSION (step {step}/{max_steps}):\n{obs}\nPlease fix and re-verify before submitting.",
                })
                continue
            submitted = True
            break
        elif act == "sql":
            sql_m = re.findall(r"```(?:sql)?\s*\n(.*?)```", out, flags=re.DOTALL | re.IGNORECASE)
            sql_q = sql_m[-1].strip() if sql_m else ""
            obs = run_readonly_sql(con, sql_q) if sql_q else "ERROR: No SQL code block found."
            messages.append({"role": "user", "content": f"OBSERVATION (step {step}/{max_steps}):\n{obs}"})
        elif act == "test_sigma":
            cand = extract_yaml_block(out)
            if cand:
                last_yaml = cand
            ver = verify_sigma_rule(last_yaml, con, table, total_rows=task["total_rows"])
            last_verify = ver
            obs = format_verify_observation(ver)
            messages.append({"role": "user", "content": f"OBSERVATION (step {step}/{max_steps}):\n{obs}"})
        else:
            if "detection:" in out and step == max_steps:
                last_yaml = extract_yaml_block(out)
                break
            messages.append({
                "role": "user",
                "content": f"Respond with EXACTLY ONE of ACTION: sql, ACTION: test_sigma, or ACTION: submit (step {step}/{max_steps}).",
            })

    return last_yaml, steps, total_usage, {**last_verify, "submitted": submitted}


_PROFILE_CACHE: dict[str, str] = {}


def get_cached_profile(con: sqlite3.Connection, table: str) -> str:
    if table not in _PROFILE_CACHE:
        _PROFILE_CACHE[table] = profile_table(con, table)
    return _PROFILE_CACHE[table]


def run_skill_agent(
    task: dict,
    con: sqlite3.Connection,
    model: str,
    effort: str,
    api_key: str,
    api_base: str,
    max_steps: int = 8,
    escalate: bool = False,
) -> dict:
    table = task["primary_table"]
    t_prof = get_cached_profile(con, table)
    t0 = time.time()

    yaml_str, steps, usage, ver = _run_skill_loop(
        task, con, t_prof, model, effort, api_key, api_base, max_steps=max_steps
    )
    escalated = False

    # Objective quality-gate escalation to GLM-5.4 (max):
    # Only escalate if compile failed, 0 matches, noisy flood (>5%), or failed to submit cleanly
    needs_esc = (
        escalate
        and (
            not ver.get("ok", False)
            or ver.get("match_count", 0) == 0
            or ver.get("match_rate", 0.0) > 0.05
            or not ver.get("submitted", False)
        )
    )
    if needs_esc:
        escalated = True
        prior_note = (
            f"A fast draft failed the objective quality gate: ok={ver.get('ok')}, "
            f"match_count={ver.get('match_count')}, match_rate={ver.get('match_rate')}, "
            f"error={ver.get('error', '')[:200]}.\n"
            f"Previous draft YAML:\n```yaml\n{yaml_str[:1200]}\n```"
        )
        esc_yaml, esc_steps, esc_usage, esc_ver = _run_skill_loop(
            task, con, t_prof, "glm-5.4", "max", api_key, api_base, max_steps=6, prior_note=prior_note
        )
        steps += esc_steps
        for k in usage:
            usage[k] += esc_usage.get(k, 0)
        # Keep escalated rule if it compiles and has >0 matches (or if original failed)
        if esc_ver.get("ok") and (esc_ver.get("match_count", 0) > 0 or not ver.get("ok")):
            yaml_str = esc_yaml

    sc = score_rule(yaml_str, con, table, set(task["positive_row_ids"]), task["total_rows"])
    return {
        "id": task["id"],
        "table": table,
        "positive_count": task["positive_count"],
        "total_rows": task["total_rows"],
        "steps": steps,
        "escalated": escalated,
        "latency_s": round(time.time() - t0, 2),
        "usage": usage,
        "yaml": yaml_str,
        **sc,
    }


def load_tasks(split: str) -> list[dict]:
    s50 = [json.loads(l) for l in open(DATA_DIR / "dataset_samples_stratified_50.jsonl")]
    s25_ids = {json.loads(l)["id"] for l in open(DATA_DIR / "dataset_samples_stratified_25.jsonl")}
    a50 = {json.loads(l)["id"]: json.loads(l)["detection_description"] for l in open(DATA_DIR / "dataset_answers_stratified_50.jsonl")}
    gt_cache = json.loads(GT_CACHE_PATH.read_text())

    tasks = []
    for item in s50:
        tid = item["id"]
        if split == "dev" and tid not in s25_ids:
            continue
        if split == "blind" and tid in s25_ids:
            continue
        gt = gt_cache.get(tid)
        if not gt or not gt["primary_table"] or gt["positive_count"] == 0:
            continue
        tasks.append({
            "id": tid,
            "detection_description": a50[tid],
            "primary_table": gt["primary_table"],
            "total_rows": gt["total_rows"],
            "positive_count": gt["positive_count"],
            "positive_row_ids": gt["positive_row_ids"],
            "mitre_techniques": gt["mitre_techniques"],
        })
    return tasks


def summarize(results: list[dict]) -> dict:
    n = len(results)
    if n == 0:
        return {}
    compile_rate = sum(1 for r in results if r["compile_ok"]) / n
    avg_recall = sum(r["recall"] for r in results) / n
    avg_prec = sum(r["precision"] for r in results) / n
    avg_f1 = sum(r["f1"] for r in results) / n
    avg_fpr = sum(r["fpr"] for r in results) / n
    f1_80 = sum(1 for r in results if r["f1"] >= 0.80) / n
    perfect = sum(1 for r in results if r["f1"] >= 0.999) / n
    avg_tok = sum(r["usage"]["total_tokens"] for r in results) / n
    avg_lat = sum(r["latency_s"] for r in results) / n
    avg_steps = sum(r["steps"] for r in results) / n
    return {
        "n": n,
        "compile_rate": round(compile_rate, 4),
        "macro_recall": round(avg_recall, 4),
        "macro_precision": round(avg_prec, 4),
        "macro_f1": round(avg_f1, 4),
        "avg_fpr": round(avg_fpr, 6),
        "pass_f1_80": round(f1_80, 4),
        "perfect_f1": round(perfect, 4),
        "avg_steps": round(avg_steps, 2),
        "avg_tokens": round(avg_tok, 1),
        "avg_latency_s": round(avg_lat, 2),
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--mode", choices=["oneshot", "bare_agent", "skill_v1", "skill_v2"], default="oneshot")
    ap.add_argument("--split", choices=["dev", "blind", "all"], default="dev")
    ap.add_argument("--model", default="glm-5.3-flash")
    ap.add_argument("--effort", default="low")
    ap.add_argument("--workers", type=int, default=2)
    ap.add_argument("--max-steps", type=int, default=8)
    ap.add_argument("--limit", type=int, default=0)
    ap.add_argument("--out", required=True)
    args = ap.parse_args()

    api_key, api_base = load_env_config()
    tasks = load_tasks(args.split)
    if args.limit > 0:
        tasks = tasks[: args.limit]

    print(f"Running mode={args.mode} split={args.split} n={len(tasks)} model={args.model} ({args.effort}) workers={args.workers}", flush=True)

    def _worker(t):
        con = open_readonly_db()
        try:
            if args.mode == "oneshot":
                r = run_oneshot(t, con, args.model, args.effort, api_key, api_base)
            elif args.mode == "bare_agent":
                r = run_bare_agent(t, con, args.model, args.effort, api_key, api_base, max_steps=args.max_steps)
            elif args.mode == "skill_v1":
                r = run_skill_agent(t, con, args.model, args.effort, api_key, api_base, max_steps=args.max_steps, escalate=False)
            else:
                r = run_skill_agent(t, con, args.model, args.effort, api_key, api_base, max_steps=args.max_steps, escalate=True)
            status = "OK" if r["compile_ok"] else f"ERR({r['error_stage']})"
            print(
                f"  [{r['id']}] {status} F1={r['f1']:.3f} R={r['recall']:.2f} P={r['precision']:.2f} "
                f"TP={r['tp']}/{r['positive_count']} FP={r['fp']} steps={r['steps']} tok={r['usage']['total_tokens']}",
                flush=True,
            )
            return r
        finally:
            con.close()

    results = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=args.workers) as ex:
        futs = [ex.submit(_worker, t) for t in tasks]
        for fut in concurrent.futures.as_completed(futs):
            results.append(fut.result())

    results.sort(key=lambda x: x["id"])
    summary = summarize(results)
    print("\nSUMMARY:", json.dumps(summary, indent=2), flush=True)

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps({"config": vars(args), "summary": summary, "results": results}, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
