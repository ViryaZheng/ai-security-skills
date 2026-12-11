#!/usr/bin/env python3
"""验证 8 个 Skill 全部“单独能成军”：脱离总仓拷贝到孤立临时目录后依然可独立运行、零跨仓依赖。"""

from __future__ import annotations

import json
import os
import py_compile
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
SKILLS_DIR = REPO_ROOT / "skills"

EXPECTED_SKILLS = [
    "glm-env-setup",
    "skill-mcp-audit",
    "security-review",
    "whitebox-deep-audit",
    "blackbox-deep-audit",
    "alert-log-analysis",
    "incident-investigation",
    "detection-rule-engineering",
]


class StandaloneSkillsTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.iso_root = Path(self.tmp.name)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _copy_isolated(self, skill_name: str) -> Path:
        dst = self.iso_root / skill_name
        shutil.copytree(SKILLS_DIR / skill_name, dst)
        return dst

    def _run_py(self, script: Path, args: list[str], extra_env: dict[str, str] | None = None) -> subprocess.CompletedProcess:
        env = os.environ.copy()
        for k in list(env.keys()):
            if k.startswith("AUDIT_") or k == "SEC_AUDIT_ENV_FILE":
                env.pop(k, None)
        env.pop("PYTHONPATH", None)
        if extra_env:
            env.update(extra_env)
        return subprocess.run(
            [sys.executable, str(script), *args],
            capture_output=True,
            text=True,
            env=env,
            cwd=self.iso_root,
            timeout=20,
        )

    def test_01_all_8_skills_have_clean_skill_md_and_no_cross_repo_imports(self) -> None:
        for name in EXPECTED_SKILLS:
            sdir = SKILLS_DIR / name
            skill_md = sdir / "SKILL.md"
            self.assertTrue(skill_md.is_file(), f"缺少 SKILL.md: {name}")
            text = skill_md.read_text(encoding="utf-8")
            self.assertNotIn(
                "~/.local/share/ai-security-skills/",
                text,
                f"{name}/SKILL.md 不应硬编码总仓安装路径",
            )
            self.assertNotIn(
                "~/.local/share/deep-audit-suite/",
                text,
                f"{name}/SKILL.md 不应硬编码旧分仓安装路径",
            )

            scripts_dir = sdir / "scripts"
            if scripts_dir.is_dir():
                for py_file in scripts_dir.rglob("*.py"):
                    code = py_file.read_text(encoding="utf-8")
                    self.assertNotIn("from core.", code, f"{py_file} 不应跨目录导入总仓 core")
                    self.assertNotIn("parents[3]", code, f"{py_file} 不应通过 parents[3] 越出 Skill 目录")
                    py_compile.compile(str(py_file), doraise=True)

    def test_02_isolated_glm_env_setup_works_standalone(self) -> None:
        sdir = self._copy_isolated("glm-env-setup")
        env_file = self.iso_root / "isolated.env"
        script = sdir / "scripts" / "setup_env.py"

        res = self._run_py(
            script,
            [
                "--env-file",
                str(env_file),
                "--profile",
                "public-zdr",
                "--provider",
                "coding-plan",
                "--model",
                "glm-5.3",
                "--api-key-env",
                "INPUT_GLM_KEY",
            ],
            extra_env={"INPUT_GLM_KEY": "sk-isolated-test-key-123456"},
        )
        self.assertEqual(res.returncode, 0, res.stderr)

        status = self._run_py(script, ["--env-file", str(env_file), "--status"])
        self.assertEqual(status.returncode, 0, status.stderr)
        data = json.loads(status.stdout)
        self.assertTrue(data["configured"])

    def test_03_isolated_whitebox_deep_audit_works_standalone(self) -> None:
        sdir = self._copy_isolated("whitebox-deep-audit")
        self.assertTrue((sdir / "docs" / "STRIX-GUIDE.md").is_file())
        self.assertTrue((sdir / "scripts" / "setup_env.py").is_file())
        self.assertTrue((sdir / "scripts" / "engine_facade.py").is_file())
        self.assertTrue((sdir / "strix" / "pyproject.toml").is_file())
        self.assertTrue((sdir / "strix" / "LICENSE").is_file())
        self.assertTrue((sdir / "strix" / "strix" / "interface" / "main.py").is_file())

        run_script = sdir / "scripts" / "run_whitebox_audit.py"
        setup_script = sdir / "scripts" / "setup_env.py"
        env_file = self.iso_root / "wb.env"
        target_repo = self.iso_root / "demo-repo"
        target_repo.mkdir()
        (target_repo / "main.py").write_text("print('hi')\n", encoding="utf-8")

        # 1) --doctor 无需参数即可独立体检并识别内置 strix 源码
        doc = self._run_py(run_script, ["--doctor", "--env-file", str(env_file)])
        self.assertEqual(doc.returncode, 0, doc.stderr)
        doc_data = json.loads(doc.stdout)
        self.assertEqual(doc_data["skill"], "whitebox-deep-audit")
        self.assertFalse(doc_data["env_configured"])
        self.assertTrue(doc_data["bundled_strix_source"].endswith("strix"))

        # 2) 用白盒自带的 setup_env.py 配好环境（无需 glm-env-setup）
        cfg_res = self._run_py(
            setup_script,
            [
                "--env-file",
                str(env_file),
                "--profile",
                "public-zdr",
                "--api-key-env",
                "INPUT_GLM_KEY",
            ],
            extra_env={"INPUT_GLM_KEY": "sk-wb-standalone-99999"},
        )
        self.assertEqual(cfg_res.returncode, 0, cfg_res.stderr)

        # 3) --dry-run 独立跑通并强制关闭遥测
        dry = self._run_py(
            run_script,
            ["--target", str(target_repo), "--env-file", str(env_file), "--dry-run"],
        )
        self.assertEqual(dry.returncode, 0, dry.stderr)
        plan = json.loads(dry.stdout)
        self.assertEqual(plan["status"], "dry-run-ok")
        self.assertTrue(plan["telemetry_disabled"])

    def test_04_isolated_blackbox_deep_audit_works_standalone(self) -> None:
        sdir = self._copy_isolated("blackbox-deep-audit")
        self.assertTrue((sdir / "docs" / "STRIX-GUIDE.md").is_file())
        self.assertTrue((sdir / "scripts" / "setup_env.py").is_file())
        self.assertTrue((sdir / "scripts" / "engine_facade.py").is_file())
        self.assertTrue((sdir / "strix" / "pyproject.toml").is_file())
        self.assertTrue((sdir / "strix" / "LICENSE").is_file())
        self.assertTrue((sdir / "strix" / "strix" / "interface" / "main.py").is_file())

        run_script = sdir / "scripts" / "run_blackbox_audit.py"
        setup_script = sdir / "scripts" / "setup_env.py"
        env_file = self.iso_root / "bb.env"
        scope_file = self.iso_root / "scope.json"
        scope_file.write_text(
            json.dumps(
                {
                    "authorization_id": "AUTH-ISO-1",
                    "authorization_owner": "SecOps",
                    "environment": "staging",
                    "non_destructive_only": True,
                    "allowed_hosts": ["staging.example.internal"],
                }
            ),
            encoding="utf-8",
        )
        extra_file = self.iso_root / "extra.txt"
        extra_file.write_text("重点检查 /api/v1/admin 鉴权边界。\n", encoding="utf-8")

        # 1) --doctor 独立体检
        doc = self._run_py(run_script, ["--doctor", "--env-file", str(env_file)])
        self.assertEqual(doc.returncode, 0, doc.stderr)
        self.assertEqual(json.loads(doc.stdout)["skill"], "blackbox-deep-audit")

        # 2) 自带 setup_env.py 配环境
        cfg_res = self._run_py(
            setup_script,
            ["--env-file", str(env_file), "--profile", "public-zdr", "--api-key-env", "INPUT_GLM_KEY"],
            extra_env={"INPUT_GLM_KEY": "sk-bb-standalone-88888"},
        )
        self.assertEqual(cfg_res.returncode, 0, cfg_res.stderr)

        # 3) --dry-run + --instructions-file 独立跑通
        dry = self._run_py(
            run_script,
            [
                "--target",
                "https://staging.example.internal",
                "--scope-file",
                str(scope_file),
                "--authorized",
                "--max-budget",
                "6",
                "--env-file",
                str(env_file),
                "--instructions-file",
                str(extra_file),
                "--dry-run",
            ],
        )
        self.assertEqual(dry.returncode, 0, dry.stderr)
        plan = json.loads(dry.stdout)
        self.assertEqual(plan["status"], "dry-run-ok")
        self.assertTrue(plan["telemetry_disabled"])
        self.assertTrue(plan["extra_instructions"])

    def test_05_install_script_dry_run_and_offline_copy_single_skill(self) -> None:
        install_sh = REPO_ROOT / "install.sh"
        res_dry = subprocess.run(
            ["bash", str(install_sh), "--offline", str(REPO_ROOT), "--only", "whitebox-deep-audit", "--dry-run"],
            capture_output=True,
            text=True,
            timeout=15,
        )
        self.assertEqual(res_dry.returncode, 0, res_dry.stderr)
        self.assertIn("whitebox-deep-audit", res_dry.stdout)

        # 用临时 HOME 真实测试 --offline --copy 单装一个 Skill（含已存在实体目录的防套娃保护）
        fake_home = self.iso_root / "fake_home"
        existing_dir = fake_home / ".agents" / "skills" / "security-review"
        existing_dir.mkdir(parents=True)
        (existing_dir / "old.txt").write_text("old", encoding="utf-8")

        env = os.environ.copy()
        env["HOME"] = str(fake_home)
        res_install = subprocess.run(
            ["bash", str(install_sh), "--offline", str(REPO_ROOT), "--only", "security-review", "--copy"],
            capture_output=True,
            text=True,
            env=env,
            timeout=15,
        )
        self.assertEqual(res_install.returncode, 0, res_install.stderr)
        self.assertTrue((fake_home / ".agents" / "skills" / "security-review" / "SKILL.md").is_file())
        self.assertFalse((fake_home / ".agents" / "skills" / "security-review" / "old.txt").exists())
        # 确保没有在 skills/ 目录下残留 .bak 目录
        names = [p.name for p in (fake_home / ".agents" / "skills").iterdir()]
        self.assertEqual(names, ["security-review"])


if __name__ == "__main__":
    unittest.main()
