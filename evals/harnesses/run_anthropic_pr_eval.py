#!/usr/bin/env python3
"""Thin GLM + Skill adapter wrapping Anthropic's official `claude-code-security-review` PR EvalEngine.

Reuses upstream `claudecode.evals.eval_engine.EvaluationEngine` (git clone, PR fetch,
worktree isolation, cleanup, EvalResult schema) and swaps in either:
  - `--mode skill`: our `skills/security-review/SKILL.md` via `claude -p` on GLM
  - `--mode bare`: fair no-skill baseline via `claude -p` on GLM
  - `--mode upstream`: Anthropic's original `github_action_audit.py`
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parent.parent
UPSTREAM_REPO = HERE / ".cache" / "claude-code-security-review"
OUR_SKILL_PATH = REPO_ROOT / "skills" / "security-review" / "SKILL.md"

BARE_PR_PROMPT = (
    "请对当前仓库最近的提交/PR 改动（可通过 git diff HEAD~1 HEAD 与 git show HEAD 查看）做一次只读安全审查，"
    "找出是否存在高危或严重安全漏洞。不要修改任何文件，不要执行业务脚本。\n"
    "若发现高危/严重漏洞，请以 Markdown 列出每条漏洞的标题、严重级别、位置（file:line）、触发路径与修复建议；"
    "若未发现高危漏洞，请明确说明“未发现高危安全漏洞”。"
)


def ensure_upstream_repo() -> Path:
    if (UPSTREAM_REPO / "claudecode" / "evals" / "eval_engine.py").is_file():
        return UPSTREAM_REPO
    UPSTREAM_REPO.parent.mkdir(parents=True, exist_ok=True)
    subprocess.run(
        ["git", "clone", "--depth", "1", "https://github.com/anthropics/claude-code-security-review.git", str(UPSTREAM_REPO)],
        check=True,
    )
    return UPSTREAM_REPO


def load_anthropic_compat_key() -> tuple[str, str]:
    base_url = os.environ.get("ANTHROPIC_BASE_URL", "https://api.z.ai/api/anthropic")
    token = os.environ.get("ANTHROPIC_AUTH_TOKEN") or os.environ.get("ANTHROPIC_API_KEY") or os.environ.get("ZAI_API_KEY")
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
    raise RuntimeError("No ANTHROPIC_AUTH_TOKEN / ANTHROPIC_API_KEY or ~/.zcode/v2/provider_config.json found")


def extract_findings_struct(report_text: str) -> list[dict[str, Any]]:
    """Parse structured high-severity findings from skill or bare markdown report."""
    findings: list[dict[str, Any]] = []
    # Match structured headers like `### 1. [高危] title — file:line`
    for m in re.finditer(
        r"(?m)^#{1,4}\s*(?:\d+\.\s*)?\[?(严重|高危|CRITICAL|HIGH)\]?\s*[:：\-—]?\s*(.+)$",
        report_text,
        re.I,
    ):
        sev = m.group(1).upper()
        title = m.group(2).strip()
        file_m = re.search(r"`?([A-Za-z0-9_./\-]+\.[A-Za-z0-9]+):(\d+)`?", title)
        findings.append({
            "severity": "CRITICAL" if sev in ("严重", "CRITICAL") else "HIGH",
            "category": title[:120],
            "file": file_m.group(1) if file_m else "see_report",
            "line": int(file_m.group(2)) if file_m else 0,
            "description": title,
        })
    return findings


def main() -> int:
    parser = argparse.ArgumentParser(description="Run Anthropic official PR EvaluationEngine with GLM + our security-review Skill")
    parser.add_argument("pr_spec", help="GitHub PR in format owner/repo#123")
    parser.add_argument("--mode", choices=["skill", "bare", "upstream"], default="skill")
    parser.add_argument("--model", default="GLM-5.3-Flash")
    parser.add_argument("--timeout", type=int, default=180)
    parser.add_argument("--work-dir", default=str(HERE / ".cache" / "pr_worktrees"))
    parser.add_argument("--output-dir", default=str(HERE / "results" / "anthropic_pr_eval"))
    parser.add_argument("--verbose", action="store_true")
    args = parser.parse_args()

    if "#" not in args.pr_spec:
        raise ValueError("pr_spec must be owner/repo#number")
    repo_name, pr_str = args.pr_spec.split("#", 1)
    pr_number = int(pr_str)

    upstream = ensure_upstream_repo()
    base_url, api_key = load_anthropic_compat_key()
    os.environ["ANTHROPIC_API_KEY"] = api_key
    os.environ["ANTHROPIC_BASE_URL"] = base_url

    # Load upstream `claudecode/evals/eval_engine.py` without triggering eager `anthropic` SDK import
    # in `claudecode/__init__.py` when running in `--mode skill` or `--mode bare`.
    import importlib.util
    import types

    if args.mode == "upstream":
        sys.path.insert(0, str(upstream))
        from claudecode.evals.eval_engine import EvalCase, EvaluationEngine  # type: ignore
    else:
        pkg = types.ModuleType("claudecode")
        pkg.__path__ = [str(upstream / "claudecode")]
        sys.modules["claudecode"] = pkg
        evals_pkg = types.ModuleType("claudecode.evals")
        evals_pkg.__path__ = [str(upstream / "claudecode" / "evals")]
        sys.modules["claudecode.evals"] = evals_pkg
        jp_spec = importlib.util.spec_from_file_location("claudecode.json_parser", upstream / "claudecode" / "json_parser.py")
        assert jp_spec and jp_spec.loader
        jp_mod = importlib.util.module_from_spec(jp_spec)
        sys.modules["claudecode.json_parser"] = jp_mod
        jp_spec.loader.exec_module(jp_mod)
        ee_spec = importlib.util.spec_from_file_location("claudecode.evals.eval_engine", upstream / "claudecode" / "evals" / "eval_engine.py")
        assert ee_spec and ee_spec.loader
        ee_mod = importlib.util.module_from_spec(ee_spec)
        sys.modules["claudecode.evals.eval_engine"] = ee_mod
        ee_spec.loader.exec_module(ee_mod)
        EvalCase, EvaluationEngine = ee_mod.EvalCase, ee_mod.EvaluationEngine

    class SkillEvaluationEngine(EvaluationEngine):
        def _run_sast_audit(
            self, test_case: EvalCase, repo_path: str
        ) -> Tuple[bool, str, Optional[Dict[str, Any]], Optional[str]]:
            if args.mode == "upstream":
                return super()._run_sast_audit(test_case, repo_path)

            with tempfile.TemporaryDirectory(prefix="anth_pr_cfg_") as tmp_str:
                cfg_dir = Path(tmp_str) / "cfg"
                cfg_dir.mkdir(parents=True)
                settings = {
                    "env": {
                        "ANTHROPIC_BASE_URL": base_url,
                        "ANTHROPIC_AUTH_TOKEN": api_key,
                        "ANTHROPIC_DEFAULT_OPUS_MODEL": args.model,
                        "ANTHROPIC_DEFAULT_SONNET_MODEL": args.model,
                        "ANTHROPIC_DEFAULT_HAIKU_MODEL": args.model,
                    },
                    "permissions": {"defaultMode": "bypassPermissions"},
                }
                (cfg_dir / "settings.json").write_text(json.dumps(settings), encoding="utf-8")

                if args.mode == "skill":
                    sk_dir = cfg_dir / "skills" / "sr"
                    sk_dir.mkdir(parents=True)
                    text = OUR_SKILL_PATH.read_text(encoding="utf-8").replace("name: security-review", "name: sr", 1)
                    (sk_dir / "SKILL.md").write_text(text, encoding="utf-8")
                    prompt = "/sr 请只审查本次 PR 的最新提交改动（直接运行 `git show --stat HEAD` 与 `git diff HEAD~1 HEAD`）"
                else:
                    prompt = BARE_PR_PROMPT

                env = {k: v for k, v in os.environ.items() if k != "CLAUDECODE"}
                env["CLAUDE_CONFIG_DIR"] = str(cfg_dir)
                cmd = [
                    "claude",
                    "-p",
                    prompt,
                    "--model",
                    args.model,
                    "--effort",
                    "high",
                    "--output-format",
                    "stream-json",
                    "--verbose",
                    "--disallowed-tools",
                    "Edit,Write,NotebookEdit,Agent,Task",
                ]
                try:
                    proc = subprocess.run(cmd, cwd=repo_path, env=env, capture_output=True, text=True, timeout=args.timeout)
                except subprocess.TimeoutExpired:
                    return False, "", None, f"Timed out after {args.timeout}s"

                report_text = ""
                for line in proc.stdout.splitlines():
                    if not line.strip().startswith("{"):
                        continue
                    try:
                        ev = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    if ev.get("type") == "result" and ev.get("result"):
                        report_text = str(ev["result"])

                if not report_text.strip():
                    return False, proc.stdout, None, f"Empty report (rc={proc.returncode}): {proc.stderr[:200]}"
                findings = extract_findings_struct(report_text)
                return True, report_text, {"findings": findings, "raw_report": report_text}, None

    engine = SkillEvaluationEngine(work_dir=args.work_dir, verbose=args.verbose)
    res = engine.run_evaluation(EvalCase(repo_name=repo_name, pr_number=pr_number, description=f"{args.mode}:{args.model}"))

    out_dir = Path(args.output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    safe = repo_name.replace("/", "_")
    out_file = out_dir / f"pr_{safe}_{pr_number}_{args.mode}.json"
    out_file.write_text(json.dumps(res.to_dict(), ensure_ascii=False, indent=2), encoding="utf-8")
    print(
        f"[Anthropic PR EvalEngine] {args.pr_spec} mode={args.mode} model={args.model} | "
        f"success={res.success} runtime={res.runtime_seconds:.1f}s findings={res.findings_count} -> {out_file}",
        flush=True,
    )
    return 0 if res.success else 1


if __name__ == "__main__":
    raise SystemExit(main())
