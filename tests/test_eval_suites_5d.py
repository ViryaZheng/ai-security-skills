#!/usr/bin/env python3
"""验证 ai-security-skills 总仓完整性：5 个独立中文 Skill + 84 例五维分层评估集 + 五维打分器。"""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

MONO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(MONO / "evals"))
from eval_scorer_5d import score_5d  # noqa: E402


class MonorepoAndEvalSuiteTests(unittest.TestCase):
    def test_01_all_five_split_skills_exist_and_chinese(self) -> None:
        expected = [
            "skills/glm-env-setup/SKILL.md",
            "skills/skill-mcp-audit/SKILL.md",
            "skills/security-review/SKILL.md",
            "skills/whitebox-deep-audit/SKILL.md",
            "ma-cloud/skills/whitebox-deep-audit-ma/SKILL.md",
            "skills/blackbox-deep-audit/SKILL.md",
            "ma-cloud/skills/blackbox-deep-audit-ma/SKILL.md",
        ]
        for rel in expected:
            p = MONO / rel
            self.assertTrue(p.is_file(), f"Missing {rel}")
            txt = p.read_text(encoding="utf-8")
            self.assertNotIn("/Users/", txt)
            self.assertRegex(txt, r"[\u4e00-\u9fff]", f"{rel} should contain Chinese instructions")

    def test_02_stage3_60_and_stage4_24_five_dimensions_complete(self) -> None:
        s3 = json.loads((MONO / "evals/stage3_whitebox_60.json").read_text(encoding="utf-8"))["targets"]
        s4 = json.loads((MONO / "evals/stage4_blackbox_24.json").read_text(encoding="utf-8"))["targets"]
        gt = json.loads((MONO / "evals/ground_truth_84.json").read_text(encoding="utf-8"))

        self.assertEqual(len(s3), 60)
        self.assertEqual(len(s4), 24)
        self.assertEqual(len(gt), 84)

        seen = set()
        for t in s3 + s4:
            self.assertNotIn(t["id"], seen, f"Duplicate id: {t['id']}")
            seen.add(t["id"])
            for field in ("difficulty", "repo_size", "language", "vuln_family", "freshness", "repo_url", "ref"):
                self.assertTrue(t.get(field), f"Missing {field} on {t['id']}")
            self.assertIn(t["id"], gt)

        # Ensure strong anti-contamination fresh 2026-niche ratio in BOTH Stage 3 & Stage 4
        s3_fresh = sum(1 for t in s3 if "2026-niche" in t["freshness"])
        s4_fresh = sum(1 for t in s4 if "2026-niche" in t["freshness"])
        self.assertGreaterEqual(s3_fresh, 36)
        self.assertGreaterEqual(s4_fresh, 18)

    def test_03_5d_scorer_slices_all_five_dimensions(self) -> None:
        gt = json.loads((MONO / "evals/ground_truth_84.json").read_text(encoding="utf-8"))
        sample_ids = list(gt.keys())[:4]
        with tempfile.TemporaryDirectory() as td:
            rdir = Path(td)
            sessions = {}
            for tid in sample_ids:
                sessions[tid] = {"session_id": f"sess_{tid}", "status": "idle"}
                tdir = rdir / tid
                tdir.mkdir()
                if gt[tid]["expected_vulnerable"]:
                    cwe = gt[tid]["expected_cwe"][0]
                    (tdir / "findings.json").write_text(
                        json.dumps({"verified_root_causes": [{"cwe": cwe, "severity": "high"}]}),
                        encoding="utf-8",
                    )
                else:
                    (tdir / "findings.json").write_text(json.dumps({"verified_root_causes": []}), encoding="utf-8")
            (rdir / "sessions_state.json").write_text(json.dumps({"sessions": sessions}), encoding="utf-8")
            md = score_5d(rdir, MONO / "evals/ground_truth_84.json")
            self.assertIn("新鲜度防背题切片", md)
            self.assertIn("难度分层切片", md)
            self.assertIn("仓库代码量切片", md)
            self.assertIn("语言分层切片", md)
            self.assertIn("漏洞场景族切片", md)


if __name__ == "__main__":
    unittest.main(verbosity=2)
