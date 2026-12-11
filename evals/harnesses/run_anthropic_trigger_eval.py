#!/usr/bin/env python3
"""Thin GLM adapter wrapping Anthropic's official `anthropics/skills` skill-creator Trigger Eval.

Zero custom grading logic: directly invokes upstream `skills/skill-creator/scripts/run_eval.py`
with an isolated GLM `CLAUDE_CONFIG_DIR` to test whether our 4 vulnerability-scanning Skills
trigger accurately on positive queries and stay silent on negative queries.
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parent.parent
SKILLS_DIR = REPO_ROOT / "skills"
CACHE_DIR = HERE / ".cache" / "anthropic_skill_creator"
DEFAULT_EVAL_SETS = HERE / "trigger_eval_sets.json"


def ensure_upstream_scripts() -> Path:
    """Fetch Anthropic's official skill-creator/scripts/ if not cached."""
    scripts_pkg = CACHE_DIR / "scripts"
    if (scripts_pkg / "run_eval.py").is_file() and (scripts_pkg / "utils.py").is_file():
        return CACHE_DIR
    # Migrate flat cache if present
    scripts_pkg.mkdir(parents=True, exist_ok=True)
    if (CACHE_DIR / "run_eval.py").is_file():
        for py in CACHE_DIR.glob("*.py"):
            shutil.copy2(py, scripts_pkg / py.name)
        return CACHE_DIR

    p = subprocess.run(
        ["gh", "api", "/repos/anthropics/skills/contents/skills/skill-creator/scripts"],
        capture_output=True,
        text=True,
        check=True,
    )
    for item in json.loads(p.stdout):
        if item.get("type") == "file":
            r = subprocess.run(
                ["gh", "api", f"/repos/anthropics/skills/contents/{item['path']}"],
                capture_output=True,
                text=True,
                check=True,
            )
            (scripts_pkg / item["name"]).write_bytes(base64.b64decode(json.loads(r.stdout)["content"]))
    return CACHE_DIR


def load_anthropic_compat_key() -> tuple[str, str]:
    """Resolve Anthropic-compatible base URL & token from env or ~/.zcode/v2/provider_config.json."""
    base_url = os.environ.get("ANTHROPIC_BASE_URL", "https://api.z.ai/api/anthropic")
    token = os.environ.get("ANTHROPIC_AUTH_TOKEN") or os.environ.get("ZAI_API_KEY")
    if token:
        return base_url, token
    cfg_path = Path.home() / ".zcode" / "v2" / "provider_config.json"
    if cfg_path.is_file():
        cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
        for rule in cfg.get("config", {}).get("providerConfigRules", {}).get("providerRules", []):
            if rule.get("providerId") == "zai-api":
                key = rule.get("config", {}).get("access", {}).get("apiKey")
                if key:
                    return base_url, key
    raise RuntimeError("No ANTHROPIC_AUTH_TOKEN / ZAI_API_KEY or ~/.zcode/v2/provider_config.json found")


def run_for_skill(
    skill_name: str,
    eval_set: list[dict[str, Any]],
    model: str,
    runs_per_query: int,
    workers: int,
    timeout: int,
    upstream_root: Path,
    base_url: str,
    api_key: str,
) -> dict[str, Any]:
    skill_path = SKILLS_DIR / skill_name
    if not (skill_path / "SKILL.md").is_file():
        raise FileNotFoundError(f"Missing SKILL.md for {skill_name} at {skill_path}")

    with tempfile.TemporaryDirectory(prefix=f"anth_trig_{skill_name}_") as tmp_str:
        tmp = Path(tmp_str)
        proj = tmp / "project"
        (proj / ".claude" / "commands").mkdir(parents=True)
        cfg_dir = tmp / "claude_cfg"
        cfg_dir.mkdir(parents=True)
        settings = {
            "env": {
                "ANTHROPIC_BASE_URL": base_url,
                "ANTHROPIC_AUTH_TOKEN": api_key,
                "ANTHROPIC_DEFAULT_OPUS_MODEL": model,
                "ANTHROPIC_DEFAULT_SONNET_MODEL": model,
                "ANTHROPIC_DEFAULT_HAIKU_MODEL": model,
            },
            "permissions": {"defaultMode": "bypassPermissions"},
        }
        (cfg_dir / "settings.json").write_text(json.dumps(settings), encoding="utf-8")

        eval_file = tmp / "eval_set.json"
        eval_file.write_text(json.dumps(eval_set, ensure_ascii=False, indent=2), encoding="utf-8")

        env = os.environ.copy()
        env["CLAUDE_CONFIG_DIR"] = str(cfg_dir)
        env["PYTHONPATH"] = str(upstream_root)

        cmd = [
            sys.executable,
            "-m",
            "scripts.run_eval",
            "--eval-set",
            str(eval_file),
            "--skill-path",
            str(skill_path),
            "--model",
            model,
            "--num-workers",
            str(workers),
            "--runs-per-query",
            str(runs_per_query),
            "--timeout",
            str(timeout),
            "--verbose",
        ]
        proc = subprocess.run(cmd, cwd=str(proj), env=env, capture_output=True, text=True)
        if proc.returncode != 0:
            raise RuntimeError(f"Upstream run_eval failed for {skill_name}: {proc.stderr[-600:]}")
        return json.loads(proc.stdout)


def main() -> int:
    parser = argparse.ArgumentParser(description="Run Anthropic official skill-creator Trigger Eval on our Security Skills")
    parser.add_argument("--skills", default="skill-mcp-audit,security-review,whitebox-deep-audit,blackbox-deep-audit")
    parser.add_argument("--eval-sets", default=str(DEFAULT_EVAL_SETS))
    parser.add_argument("--model", default="GLM-5.3-Flash")
    parser.add_argument("--runs-per-query", type=int, default=1)
    parser.add_argument("--workers", type=int, default=3)
    parser.add_argument("--timeout", type=int, default=45)
    parser.add_argument("--out", default=str(HERE / "results" / "anthropic_trigger_eval.json"))
    args = parser.parse_args()

    upstream_root = ensure_upstream_scripts()
    base_url, api_key = load_anthropic_compat_key()
    all_sets = json.loads(Path(args.eval_sets).read_text(encoding="utf-8"))
    target_skills = [s.strip() for s in args.skills.split(",") if s.strip()]

    report: dict[str, Any] = {
        "harness": "anthropics/skills/skills/skill-creator/scripts/run_eval.py",
        "model": args.model,
        "runs_per_query": args.runs_per_query,
        "skills": {},
    }

    print(f"[Anthropic skill-creator Trigger Eval] model={args.model} skills={target_skills}", flush=True)
    for sk in target_skills:
        res = run_for_skill(
            sk, all_sets[sk], args.model, args.runs_per_query, args.workers, args.timeout, upstream_root, base_url, api_key
        )
        report["skills"][sk] = res
        s = res["summary"]
        pos = [r for r in res["results"] if r["should_trigger"]]
        neg = [r for r in res["results"] if not r["should_trigger"]]
        pos_ok = sum(1 for r in pos if r["pass"])
        neg_ok = sum(1 for r in neg if r["pass"])
        print(
            f"  {sk:22s} | Pass={s['passed']}/{s['total']} | Recall={pos_ok}/{len(pos)} | TrueNeg={neg_ok}/{len(neg)}",
            flush=True,
        )
        for r in res["results"]:
            if not r["pass"]:
                print(f"    [FAIL] expected={r['should_trigger']} rate={r['triggers']}/{r['runs']} query={r['query']}", flush=True)

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"Saved report to {out_path}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
