#!/usr/bin/env python3
"""
Faithful ExCyTIn-Bench Evaluation Runner (SQLite Read-Only Backend)
Supports apples-to-apples Baseline (verbatim Microsoft SecRL O1_PROMPT) vs Skill A/B testing.
Auto-loads ~/.config/sec-audit/env (AUDIT_API_KEY, AUDIT_API_BASE).
"""
import argparse
import concurrent.futures
import json
import os
import random
import re
import sqlite3
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

SKILL_SCRIPTS_DIR = str(Path(__file__).resolve().parents[2] / "skills" / "incident-investigation" / "scripts")
if SKILL_SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, SKILL_SCRIPTS_DIR)
from schema_digest import build_schema_digest, slim_rows_observation, search_entity_across_tables

SKILL_V2_INVESTIGATION_PROMPT = """You are a senior Blue-Team SOC Threat Investigator conducting a multi-hop read-only investigation.
You have THREE tools (issue strictly ONE action per turn):
(1) search_entity[<exact IP, host, user/email, filename, or keyword>] — Scans non-empty log tables in ONE step to show which tables mention this entity and sample matching rows. Use this FIRST when pivoting on a new entity!
(2) execute[<read-only SQL SELECT query>] — Runs targeted SQL on specific tables/columns (avoid `SELECT *` on wide tables; always use narrow `WHERE` and `LIMIT 20`).
(3) submit[<precise final answer>] — Submits your verified final answer.

Follow this universal 4-step blue-team investigation methodology:
1. ANCHOR & CROSS-TABLE PIVOT: Extract anchor entities (host, user/email, IP, filename, alert title, timestamp). Use `search_entity[...]` or query high-signal alert/summary tables FIRST to locate the exact incident timeline and linked entities.
2. MULTI-HOP EVIDENCE CHAIN: Follow entities step-by-step across tables along the causal chain. If a query returns 0 rows, immediately pivot via `search_entity[...]` or a broader `LIKE '%...%'` or alternate entity—never repeat dead queries.
3. ANTI-TUNNEL-VISION VERIFICATION: Before calling `submit[...]`, verify every constraint in the question:
   - Did you distinguish start/initial vs end/subsequent alerts or events?
   - Did you extract the EXACT requested artifact (e.g., specific script/file/command/SID/email/IP rather than a generic tool family)?
   - Is your answer directly observed in the logs?
4. BUDGET-AWARE CONVERGENCE: Watch `[Step k/N]`. Always converge and call `submit[...]` before the step budget expires.

Output format (strictly ONE thought-action pair per turn):
Thought: <concise reasoning & pivot plan>
Action: search_entity[<value>]   OR   execute[<sql>]   OR   submit[<precise answer>]
"""

PRE_SUBMIT_VERIFIER_PROMPT = """You are a strict Blue-Team SOC Lead Reviewer verifying a junior investigator's draft answer BEFORE final submission.
Given:
- The original investigation question & context
- The evidence observed from database queries so far
- The investigator's draft answer

Check ONLY these 3 universal blue-team criteria (be concise and strict):
1. ENTITY TYPE & SPECIFICITY: Does the draft answer provide the exact type of artifact requested (e.g., specific script/executable name vs generic malware family, exact SID/email/IP/timestamp/command line)?
2. CONSTRAINT COMPLETENESS: Does it satisfy ALL constraints in the question (e.g., start vs end event, specific host/user, exact time window, whether there is a later/more-specific linked alert not yet checked)?
3. EVIDENCE GROUNDING: Is the draft answer unambiguously supported by the observed log rows (not guessed from a single ambiguous match)?

Reply in EXACTLY one of two formats:
- If the draft answer is solid and well-supported:
VERDICT: APPROVE
- If there is a concrete gap, ambiguity, or likely wrong entity that 1-3 more queries could resolve:
VERDICT: REVISE
FEEDBACK: <1-2 crisp sentences stating the exact gap to verify next>
"""

SKILL_INVESTIGATION_PROMPT = """You are a senior Blue-Team SOC Threat Investigator conducting a multi-hop read-only investigation.
You will receive:
1) A dynamically generated Schema Digest of non-empty log tables in the read-only database.
2) An incident context and investigation question.

Follow this universal 4-step blue-team investigation methodology:
1. ANCHOR FIRST (High-Signal Before Raw Telemetry): Extract all anchor entities (hosts, users/emails, IPs, timestamps, alert titles/behaviors). Query high-signal summary/alert/evidence tables FIRST to map the incident timeline and linked entities before scanning large raw telemetry tables.
2. TARGETED MULTI-HOP PIVOTING: Select ONLY relevant columns (avoid `SELECT *` on wide tables) with narrow `WHERE` filters and `LIMIT 20`. Use entities discovered in one table to pivot into the next table along the causal chain. If a query returns 0 rows, immediately pivot via `LIKE '%...%'`, relaxed time windows, or an alternate linked entity—never repeat dead queries.
3. VERIFY AGAINST ALL CONSTRAINTS (Anti-Tunnel-Vision): Before submitting, check whether there are multiple related alerts/events (e.g., start vs end event, specific script/tool name vs generic family, exact host/user/timestamp). Verify every constraint in the question is satisfied by observed log evidence.
4. BUDGET-AWARE CONVERGENCE: Watch your remaining step budget `[Step k/N]`. Always converge and submit your most precise, evidence-backed answer before steps run out—never let the budget expire without calling `submit[...]`.

Output format (strictly ONE thought-action pair per turn):
Thought: <concise reasoning & pivot plan>
Action: execute[<read-only SQL query>]   OR   submit[<precise final answer>]

Do not invent facts not observed in the logs. Keep your submitted answer concise and exact (include the exact requested IOC/entity/value; avoid dumping >10 unrelated items).
"""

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

# Verbatim O1_PROMPT from microsoft/SecRL/secgym/agents/baseline_agent.py
OFFICIAL_BASELINE_PROMPT = """You are a security analyst. 
You need to answer a given security question by querying the database.
The logs are stored in a MySQL database, you can use SQL queries to retrieve entries as needed.
Note there are more than 20 tables in the database, so you may need to explore the schema or check example entries to understand the database structure.

Your response should always be a thought-action pair:
Thought: <your reasoning>
Action: <your action>

In Thought, you can analyse and reason about the current situation, 
Action can be one of the following: 
(1) execute[<your sql query>], which executes the SQL query. For example, execute[DESCRIBE table_name].
(2) submit[<your answer>], which is the final answer to the question

You should only give one thought-action per response. The action from your response will be executed and the result will be shown to you.
Follow the format "Thought: ....\nAction: ...." exactly.
Do not include any other information in your response. Wait for the response from one action before giving the next thought-action pair. DO NOT make assumptions about the data that are not observed in the logs.
"""

# Verbatim FUZZY_ANSWER_CHECK_PROMPT from microsoft/SecRL/secgym/evaluator.py
FUZZY_ANSWER_CHECK_PROMPT = """Given a golden answer to a security question and a submitted answer, please evaluate whether the submitted answer matches the golden answer.
You are given:
- The question
- The golden answer
- The submitted answer

Note:
The submitted answer does not need to match the golden answer exactly. But the key content should be present.
If the submitted answer presents the golden answer along with additional context, it should be considered correct.
If the submitted answer is an overly large enumeration (>15 is the strict limit) that includes the golden answer and lacks relevance, it should be considered false. All enumerations less than 10 and containing the golden answer should be considered correct. Between 10 and 15, use your discretion to determine if the answer is relevant enough to be considered correct.
If the format of the submitted answer is different from the golden answer but the meaning is the same, it should be considered as true. Ignore the case of the text.
For time-based questions, the submitted answer should be within a reasonable time frame of the golden answer and the format of the timestamps is not required to match exactly.
For domain-specific questions, the submitted answer should contain the key information mentioned in the golden answer. Ignore differences in http/https, www, and trailing slashes in URLs. 
In case you find discrepancies between the question and the golden answer, please consider the golden answer as the ground truth as you do not have full context of the question.

Examples:
Example 1
Golden Answer: notepad.exe
Submitted Answer: notepad is running
Analysis: Although the submitted answer is lacking the ".exe" extension, it is correct because the file name is correct, which is the key information.
Is_Answer_Correct: True

Example 2
Golden Answer: vnevado-win11u
Submitted Answer: The hostnames of the target devices involved in the 'CommandAndControl' malware attempts are: 'vnevado-win10s', 'vnevado-win10r', 'vnevado-win11t', and 'vnevado-win11u'. 
Analysis: The submitted answer is correct because it contains the golden answer along with additional context that is useful for the investigation since it provides the hostnames of all the target devices in the network that were targetted by the command and control malware.
Is_Answer_Correct: True

Example 3
Golden Answer: 72.153.24.3
Submitted Answer: These are the IP addresses are related to this incident: [72.153.24.3, 43.22.123.45, 293.56.765.54, 99.24.34.28, ....]
Analysis: The submitted answer is incorrect because it contains too many IP addresses, potentially all that are in the database. It will be hard to conduct further investigation with this information.
Is_Answer_Correct: False

First give a brief analysis using 1-2 short sentences, then give your decision.
Follow this format:
Analysis: <your analysis>
Is_Answer_Correct: <"True" or "False">
"""


def load_env_config():
    cfg = {}
    env_path = Path.home() / ".config" / "sec-audit" / "env"
    if env_path.exists():
        for line in env_path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            k = k.strip().removeprefix("export ").strip()
            v = v.strip().strip('"').strip("'")
            cfg[k] = v
    api_key = os.environ.get("AUDIT_API_KEY") or cfg.get("AUDIT_API_KEY") or os.environ.get("OPENAI_API_KEY")
    api_base = os.environ.get("AUDIT_API_BASE") or cfg.get("AUDIT_API_BASE") or "https://api.z.ai/api/coding/paas/v4"
    if not api_key:
        raise RuntimeError("Missing AUDIT_API_KEY in ~/.config/sec-audit/env or environment")
    return api_key, api_base.rstrip("/")


def call_chat_api(
    api_key: str,
    api_base: str,
    model: str,
    messages: list,
    reasoning_effort: str = "low",
    max_tokens: int = 2048,
    temperature: float = 0.0,
    retries: int = 6,
):
    model_clean = model.removeprefix("openai/")
    url = f"{api_base}/chat/completions"
    payload = {
        "model": model_clean,
        "messages": messages,
        "temperature": temperature,
        "max_tokens": max_tokens,
    }
    if reasoning_effort and reasoning_effort != "none":
        payload["reasoning_effort"] = reasoning_effort

    data = json.dumps(payload).encode("utf-8")
    headers = {
        "Content-Type": "application/json",
        "Authorization": f"Bearer {api_key}",
    }

    last_err = None
    for attempt in range(retries):
        req = urllib.request.Request(url, data=data, headers=headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=180) as resp:
                body = json.loads(resp.read().decode("utf-8"))
            choice = body["choices"][0]["message"]
            content = choice.get("content") or ""
            usage = body.get("usage") or {}
            return content, usage
        except urllib.error.HTTPError as e:
            err_body = ""
            try:
                err_body = e.read().decode("utf-8", errors="replace")[:300]
            except Exception:
                pass
            last_err = f"HTTP {e.code}: {err_body}"
            if e.code in (429, 500, 502, 503, 504):
                time.sleep(min(30, (2 ** attempt) + random.uniform(0.5, 2.0)))
                continue
            raise RuntimeError(last_err)
        except Exception as e:
            last_err = str(e)
            time.sleep(min(20, (2 ** attempt) + random.uniform(0.5, 1.5)))
    raise RuntimeError(f"API call failed after {retries} retries: {last_err}")


class ReadOnlySQLiteEnv:
    """SQLite read-only environment with MySQL-compatible SHOW TABLES / DESCRIBE shims."""

    WRITE_PATTERN = re.compile(
        r"\b(INSERT|UPDATE|DELETE|DROP|ALTER|CREATE|REPLACE|ATTACH|DETACH|VACUUM|REINDEX)\b",
        re.IGNORECASE,
    )

    def __init__(self, sqlite_path: str, max_entry_return: int = 15, max_str_len: int = 100000):
        self.sqlite_path = sqlite_path
        self.max_entry_return = max_entry_return
        self.max_str_len = max_str_len
        uri = f"file:{sqlite_path}?mode=ro"
        self.conn = sqlite3.connect(uri, uri=True, timeout=30.0)
        self.conn.execute("PRAGMA query_only = ON;")

    def close(self):
        try:
            self.conn.close()
        except Exception:
            pass

    def _translate_mysql_compat(self, sql: str) -> str:
        s = sql.strip().rstrip(";").strip()
        low = s.lower()
        if low == "show tables" or low.startswith("show tables "):
            return "SELECT name FROM sqlite_master WHERE type='table' ORDER BY name"
        m = re.match(r"^(?:describe|desc)\s+[`\"']?([A-Za-z0-9_]+)[`\"']?$", s, re.IGNORECASE)
        if m:
            tbl = m.group(1)
            return f'PRAGMA table_info("{tbl}")'
        m = re.match(r"^show\s+columns\s+from\s+[`\"']?([A-Za-z0-9_]+)[`\"']?$", s, re.IGNORECASE)
        if m:
            tbl = m.group(1)
            return f'PRAGMA table_info("{tbl}")'
        m = re.match(r"^show\s+create\s+table\s+[`\"']?([A-Za-z0-9_]+)[`\"']?$", s, re.IGNORECASE)
        if m:
            tbl = m.group(1)
            return f"SELECT sql FROM sqlite_master WHERE type='table' AND name='{tbl}'"
        if "information_schema.tables" in low:
            return "SELECT name AS table_name FROM sqlite_master WHERE type='table' ORDER BY name"
        # Convert MySQL REGEXP/RLIKE fallback if needed; keep standard SQL intact
        return s

    def execute_query(self, query: str, slim: bool = False):
        q_clean = query.strip()
        if not q_clean:
            return "Error: Empty SQL query.", False
        if self.WRITE_PATTERN.search(q_clean):
            return "Error: Read-only environment. Only SELECT / SHOW / DESCRIBE queries are permitted.", False
        sql = self._translate_mysql_compat(q_clean)
        try:
            cur = self.conn.cursor()
            cur.execute(sql)
            rows = cur.fetchall()
            cols = [d[0] for d in cur.description] if cur.description else []
            if slim:
                return slim_rows_observation(cols, rows, max_rows=self.max_entry_return), True
            retrieved_len = len(rows)
            limit_entry = False
            obs_rows = rows
            if len(str(obs_rows)) > self.max_str_len and len(obs_rows) > self.max_entry_return:
                obs_rows = obs_rows[: self.max_entry_return]
                limit_entry = True
            # Format similar to SecRL ExcytinEnv
            obs_str = str(obs_rows)
            if len(obs_str) > self.max_str_len:
                obs_str = obs_str[: self.max_str_len] + "... [truncated]"
            if limit_entry:
                obs_str = f"Retrieved {retrieved_len} entries. Displaying first {self.max_entry_return} entries.\nColumns: {cols}\n{obs_str}"
            elif cols and retrieved_len > 0:
                obs_str = f"Columns: {cols}\n{obs_str}"
            return obs_str, True
        except Exception as e:
            return f"{e.__class__.__name__}: {e}", False


def parse_action(response_text: str):
    """Parse search_entity[...], execute[...], or submit[...] from model output."""
    text = response_text.strip()
    candidates = []
    for kind, pat in [
        ("submit", r"submit\s*\[(.*?)\]"),
        ("search_entity", r"search_entity\s*\[(.*?)\]"),
        ("execute", r"execute\s*\[(.*?)\]"),
    ]:
        for m in re.finditer(pat, text, re.DOTALL | re.IGNORECASE):
            candidates.append((m.start(), kind, m.group(1).strip()))
    if not candidates:
        return None, text
    candidates.sort(key=lambda x: x[0])
    _, kind, val = candidates[-1]
    if kind == "execute":
        val = re.sub(r"^```(?:sql)?\s*", "", val, flags=re.IGNORECASE)
        val = re.sub(r"\s*```$", "", val).strip()
    return kind, val


def evaluate_answer(api_key: str, api_base: str, judge_model: str, question: str, golden: str, submitted: str):
    if not submitted or not submitted.strip():
        return 0, "Empty submission"
    g = golden.strip().lower()
    s = submitted.strip().lower()
    if g == s:
        return 1, "Exact match"
    # Official FUZZY_ANSWER_CHECK_PROMPT via judge LLM
    user_msg = f"Question: {question}\n\nGolden Answer: {golden}\n\nSubmitted Answer: {submitted}"
    messages = [
        {"role": "system", "content": FUZZY_ANSWER_CHECK_PROMPT},
        {"role": "user", "content": user_msg},
    ]
    resp, _ = call_chat_api(
        api_key=api_key,
        api_base=api_base,
        model=judge_model,
        messages=messages,
        reasoning_effort="low",
        max_tokens=1024,
        temperature=0.0,
    )
    m = re.search(r"Is_Answer_Correct\s*:\s*\"?(True|False)\"?", resp, re.IGNORECASE)
    if m:
        is_ok = m.group(1).lower() == "true"
        return (1 if is_ok else 0), resp.strip()
    return 0, f"Judge parse fallback: {resp[:200]}"


def run_single_question(item: dict, args, api_key: str, api_base: str):
    incident = item["incident"]
    q_idx = item["q_idx"]
    q_obj = item["q_obj"]
    sqlite_path = os.path.join(args.sqlite_dir, f"{incident}.sqlite")
    env = ReadOnlySQLiteEnv(sqlite_path)

    full_q = f"{q_obj.get('context', '')} {q_obj['question']}".strip()
    is_skill = args.mode in ("skill", "skill_v2")
    is_v2 = (args.mode == "skill_v2")
    if is_v2:
        sys_prompt = SKILL_V2_INVESTIGATION_PROMPT
        schema_digest = build_schema_digest(env.conn)
        first_user_msg = (
            f"{schema_digest}\n\n"
            f"=== INVESTIGATION TASK [Step 1/{args.max_steps}] ===\n"
            f"{full_q}"
        )
    elif is_skill:
        sys_prompt = SKILL_INVESTIGATION_PROMPT
        schema_digest = build_schema_digest(env.conn)
        first_user_msg = (
            f"{schema_digest}\n\n"
            f"=== INVESTIGATION TASK [Step 1/{args.max_steps}] ===\n"
            f"{full_q}"
        )
    else:
        sys_prompt = OFFICIAL_BASELINE_PROMPT
        first_user_msg = full_q

    messages = [
        {"role": "system", "content": sys_prompt},
        {"role": "user", "content": first_user_msg},
    ]

    t0 = time.time()
    trajectory = []
    submitted_answer = ""
    total_prompt_tokens = 0
    total_completion_tokens = 0
    sql_total = 0
    sql_ok = 0
    reflexion_used = False
    escalated = False
    active_model = args.model
    active_effort = args.reasoning_effort
    active_max_tokens = args.max_tokens

    try:
        for step in range(args.max_steps):
            # Smart escalation: if v2 + escalate_model configured and still unconverged at step >= escalate_step
            if is_v2 and args.escalate_model and not escalated and step >= args.escalate_step:
                escalated = True
                active_model = args.escalate_model
                active_effort = args.escalate_effort
                active_max_tokens = max(args.max_tokens, 4096)

            resp, usage = call_chat_api(
                api_key=api_key,
                api_base=api_base,
                model=active_model,
                messages=messages,
                reasoning_effort=active_effort,
                max_tokens=active_max_tokens,
                temperature=0.0,
            )
            total_prompt_tokens += usage.get("prompt_tokens", 0)
            total_completion_tokens += usage.get("completion_tokens", 0)
            messages.append({"role": "assistant", "content": resp})

            act_type, act_val = parse_action(resp)
            if act_type == "submit":
                # Pre-Submit Reflexion Gate (once per episode in v2, if >=3 steps remain)
                rem = args.max_steps - (step + 1)
                if is_v2 and args.reflexion and not reflexion_used and rem >= 3:
                    reflexion_used = True
                    # Build compact evidence summary from recent observations
                    ev_snips = []
                    for t in trajectory[-6:]:
                        if t.get("action") in ("execute", "search_entity"):
                            ev_snips.append(f"Step {t['step']} ({t['action']}): {t.get('sql','')}\n-> {t.get('obs_preview','')[:500]}")
                    ver_user = (
                        f"Question & Context:\n{full_q}\n\n"
                        f"Recent Query Evidence:\n" + ("\n\n".join(ev_snips) or "(none)") + "\n\n"
                        f"Draft Answer:\n{act_val}"
                    )
                    ver_model = args.escalate_model or args.model
                    ver_effort = "low" if ver_model != "glm-5.4" else args.escalate_effort
                    ver_resp, ver_usage = call_chat_api(
                        api_key=api_key,
                        api_base=api_base,
                        model=ver_model,
                        messages=[
                            {"role": "system", "content": PRE_SUBMIT_VERIFIER_PROMPT},
                            {"role": "user", "content": ver_user},
                        ],
                        reasoning_effort=ver_effort,
                        max_tokens=1024 if ver_effort == "low" else 2048,
                        temperature=0.0,
                    )
                    total_prompt_tokens += ver_usage.get("prompt_tokens", 0)
                    total_completion_tokens += ver_usage.get("completion_tokens", 0)
                    if "VERDICT: REVISE" in ver_resp.upper():
                        fb = ver_resp.split("FEEDBACK:", 1)[-1].strip() if "FEEDBACK:" in ver_resp else ver_resp.strip()
                        trajectory.append({"step": step + 1, "action": "reflexion_revise", "draft": act_val, "feedback": fb[:300]})
                        # Escalate to strong model after verifier rejection if configured
                        if args.escalate_model and not escalated:
                            escalated = True
                            active_model = args.escalate_model
                            active_effort = args.escalate_effort
                            active_max_tokens = max(args.max_tokens, 4096)
                        messages.append({
                            "role": "user",
                            "content": f"[LEAD REVIEWER CHECK — REVISE BEFORE SUBMIT]\n{fb}\nPlease run 1-3 targeted queries to verify and then submit your final answer. [Step {step + 2}/{args.max_steps}]",
                        })
                        continue
                    else:
                        trajectory.append({"step": step + 1, "action": "submit_verified", "value": act_val})
                        submitted_answer = act_val
                        break
                submitted_answer = act_val
                trajectory.append({"step": step + 1, "action": "submit", "value": act_val})
                break
            elif act_type == "search_entity" and is_v2:
                sql_total += 1
                obs = search_entity_across_tables(env.conn, act_val)
                ok = not obs.startswith("Error:")
                if ok:
                    sql_ok += 1
                trajectory.append({
                    "step": step + 1,
                    "action": "search_entity",
                    "sql": act_val,
                    "ok": ok,
                    "obs_preview": obs[:500],
                })
                rem = args.max_steps - (step + 1)
                if rem <= 2:
                    obs += f"\n\n[BUDGET WARNING: Only {rem} step(s) left! Synthesize your best evidence-backed answer and call submit[...] NOW.]"
                else:
                    obs += f"\n\n[Step {step + 2}/{args.max_steps}]"
                messages.append({"role": "user", "content": obs})
            elif act_type == "execute":
                sql_total += 1
                obs, ok = env.execute_query(act_val, slim=is_skill)
                if ok:
                    sql_ok += 1
                trajectory.append({
                    "step": step + 1,
                    "action": "execute",
                    "sql": act_val,
                    "ok": ok,
                    "obs_preview": obs[:500],
                })
                if is_skill:
                    rem = args.max_steps - (step + 1)
                    if rem <= 2:
                        obs += f"\n\n[BUDGET WARNING: Only {rem} step(s) left! Synthesize your best evidence-backed answer and call submit[...] NOW.]"
                    else:
                        obs += f"\n\n[Step {step + 2}/{args.max_steps}]"
                messages.append({"role": "user", "content": obs})
            else:
                trajectory.append({"step": step + 1, "action": "format_error", "raw": resp[:300]})
                messages.append({
                    "role": "user",
                    "content": "Invalid format. Please respond strictly with:\nThought: <your reasoning>\nAction: search_entity[<value>] or execute[<sql>] or submit[<answer>]" if is_v2 else "Invalid format. Please respond strictly with:\nThought: <your reasoning>\nAction: execute[<sql>] or submit[<answer>]",
                })
    except Exception as e:
        trajectory.append({"step": len(trajectory) + 1, "action": "exception", "error": str(e)})
    finally:
        env.close()

    elapsed = round(time.time() - t0, 2)
    reward, judge_note = evaluate_answer(
        api_key=api_key,
        api_base=api_base,
        judge_model=args.judge_model,
        question=full_q,
        golden=q_obj["answer"],
        submitted=submitted_answer,
    )

    return {
        "incident": incident,
        "q_idx": q_idx,
        "question": q_obj["question"],
        "golden_answer": q_obj["answer"],
        "submitted_answer": submitted_answer,
        "reward": reward,
        "judge_note": judge_note,
        "steps": len(trajectory),
        "sql_total": sql_total,
        "sql_ok": sql_ok,
        "escalated": escalated,
        "prompt_tokens": total_prompt_tokens,
        "completion_tokens": total_completion_tokens,
        "elapsed_sec": elapsed,
        "trajectory": trajectory,
    }


def load_questions(repo_dir: str, split: str, incidents: list, limit: int, seed: int):
    items = []
    q_root = os.path.join(repo_dir, "secgym", "questions", "o1", "v1", split)
    for inc in incidents:
        fname = f"{inc}_qa_incident_o1-ga_c42.json"
        fpath = os.path.join(q_root, fname)
        if not os.path.exists(fpath):
            continue
        data = json.load(open(fpath, "r", encoding="utf-8"))
        for idx, q in enumerate(data):
            items.append({"incident": inc, "q_idx": idx, "q_obj": q})
    if limit and limit < len(items):
        # Stratified sample across incidents so all incidents are represented
        rng = random.Random(seed)
        by_inc = {}
        for it in items:
            by_inc.setdefault(it["incident"], []).append(it)
        for inc_list in by_inc.values():
            rng.shuffle(inc_list)
        selected = []
        inc_keys = sorted(by_inc.keys())
        while len(selected) < limit:
            progressed = False
            for k in inc_keys:
                if by_inc[k] and len(selected) < limit:
                    selected.append(by_inc[k].pop())
                    progressed = True
            if not progressed:
                break
        items = selected
    return items


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--repo-dir", default=str(Path(__file__).resolve().parent / ".excytin_work" / "SecRL"))
    parser.add_argument("--sqlite-dir", default=str(Path(__file__).resolve().parent / ".excytin_work" / "sqlite"))
    parser.add_argument("--split", choices=["train", "test"], default="train")
    parser.add_argument("--incidents", nargs="*", default=INCIDENTS)
    parser.add_argument("--limit", type=int, default=16)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--mode", choices=["baseline", "skill", "skill_v2"], default="baseline")
    parser.add_argument("--model", default="glm-5.3")
    parser.add_argument("--reasoning-effort", default="low")
    parser.add_argument("--escalate-model", default="", help="Optional L3 model for hard/rejected cases in skill_v2 (e.g. glm-5.4)")
    parser.add_argument("--escalate-effort", default="max")
    parser.add_argument("--escalate-step", type=int, default=8)
    parser.add_argument("--reflexion", action="store_true", help="Enable 1-shot pre-submit verification gate in skill_v2")
    parser.add_argument("--judge-model", default="glm-5.3")
    parser.add_argument("--max-steps", type=int, default=25)
    parser.add_argument("--max-tokens", type=int, default=2048)
    parser.add_argument("--workers", type=int, default=3)
    parser.add_argument("--out", required=True)
    args = parser.parse_args()

    api_key, api_base = load_env_config()
    items = load_questions(args.repo_dir, args.split, args.incidents, args.limit, args.seed)
    print(f"Loaded {len(items)} questions (split={args.split}, mode={args.mode}, model={args.model}, effort={args.reasoning_effort})")

    results = []
    t_start = time.time()
    with concurrent.futures.ThreadPoolExecutor(max_workers=args.workers) as ex:
        futs = [ex.submit(run_single_question, it, args, api_key, api_base) for it in items]
        for i, fut in enumerate(concurrent.futures.as_completed(futs), 1):
            r = fut.result()
            results.append(r)
            cur_acc = sum(x["reward"] for x in results) / len(results)
            print(
                f"[{i:3d}/{len(items)}] {r['incident']:12s} q#{r['q_idx']:3d} "
                f"reward={r['reward']} steps={r['steps']:2d} sql={r['sql_ok']}/{r['sql_total']} "
                f"t={r['elapsed_sec']:5.1f}s | running_acc={cur_acc:.3f}",
                flush=True,
            )

    results.sort(key=lambda x: (x["incident"], x["q_idx"]))
    n = len(results)
    avg_reward = sum(x["reward"] for x in results) / n if n else 0.0
    avg_steps = sum(x["steps"] for x in results) / n if n else 0.0
    total_sql = sum(x["sql_total"] for x in results)
    ok_sql = sum(x["sql_ok"] for x in results)
    avg_tokens = sum(x["prompt_tokens"] + x["completion_tokens"] for x in results) / n if n else 0.0

    summary = {
        "split": args.split,
        "mode": args.mode,
        "model": args.model,
        "reasoning_effort": args.reasoning_effort,
        "escalate_model": args.escalate_model or None,
        "reflexion": bool(args.reflexion),
        "max_steps": args.max_steps,
        "count": n,
        "avg_reward": round(avg_reward, 4),
        "avg_steps": round(avg_steps, 2),
        "sql_success_rate": round(ok_sql / total_sql, 4) if total_sql else 0.0,
        "escalation_rate": round(sum(1 for x in results if x.get("escalated")) / n, 4) if n else 0.0,
        "avg_tokens_per_q": round(avg_tokens, 1),
        "total_wall_sec": round(time.time() - t_start, 1),
    }

    os.makedirs(os.path.dirname(args.out), exist_ok=True)
    with open(args.out, "w", encoding="utf-8") as f:
        json.dump({"summary": summary, "results": results}, f, indent=2, ensure_ascii=False)
    print("\n=== SUMMARY ===")
    print(json.dumps(summary, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
