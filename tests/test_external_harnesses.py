"""Offline contract tests for external open-source harness adapters."""

from __future__ import annotations

import json
import py_compile
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
HARNESS_DIR = ROOT / "evals" / "harnesses"


def test_harness_scripts_compile_and_shell_syntax():
    for py_file in [
        HARNESS_DIR / "run_anthropic_trigger_eval.py",
        HARNESS_DIR / "run_skilltrustbench.py",
        HARNESS_DIR / "run_anthropic_pr_eval.py",
    ]:
        assert py_file.is_file(), f"Missing {py_file}"
        py_compile.compile(str(py_file), doraise=True)

    sh_file = HARNESS_DIR / "setup_external_harnesses.sh"
    assert sh_file.is_file()
    res = subprocess.run(["bash", "-n", str(sh_file)], capture_output=True, text=True)
    assert res.returncode == 0, res.stderr


def test_trigger_eval_sets_valid():
    data = json.loads((HARNESS_DIR / "trigger_eval_sets.json").read_text(encoding="utf-8"))
    expected = {"skill-mcp-audit", "security-review", "whitebox-deep-audit", "blackbox-deep-audit"}
    assert expected.issubset(set(data.keys()))
    for sk in expected:
        items = data[sk]
        assert len(items) >= 4
        assert any(i["should_trigger"] is True for i in items)
        assert any(i["should_trigger"] is False for i in items)


def test_bench_300_and_regression_40_manifests():
    b300 = json.loads((ROOT / "evals" / "bench_v2" / "bench_300_manifest.json").read_text(encoding="utf-8"))
    r40 = json.loads((ROOT / "evals" / "bench_v2" / "regression_40_manifest.json").read_text(encoding="utf-8"))
    assert len(b300) == 300
    assert len(r40) == 40
    assert len({x["id"] for x in b300}) == 300
    assert sum(1 for x in b300 if x["expected_vulnerable"]) == 240
    assert sum(1 for x in b300 if not x["expected_vulnerable"]) == 60
    for tr, exp_n in [("skills", 50), ("mcp", 50), ("whitebox", 140), ("blackbox", 60)]:
        assert sum(1 for x in b300 if x["track"] == tr) == exp_n
        assert sum(1 for x in r40 if x["track"] == tr) == 10
