#!/usr/bin/env python3
"""阶段 3｜白盒深度审计统一封装脚本（whitebox-deep-audit，完全独立成军版）。

对外统一接口，封装底层开源隔离引擎（Strix）：
1. 支持单兵运行：内置 engine_facade.py、setup_env.py 与 docs/STRIX-GUIDE.md，脱离总仓也能独立使用；
2. 支持 --doctor 一键环境体检：检测 Docker、Strix CLI、沙盒镜像与 ~/.config/sec-audit/env 配置；
3. 自动加载 ~/.config/sec-audit/env（可与 glm-env-setup 及其他安全 Skill 共享），强制关闭第三方遥测；
4. 注入“沙盒实证 + CWE 抓本质”中文审计指令（支持可选 --instructions-file 追加补充要求）；
5. 归一化引擎产出到 audit_runs/<run-id>/，自动过滤未验证噪声并按 CWE 根因归并，输出中文 Fix 建议报告。
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
SKILL_DIR = SCRIPT_DIR.parent
sys.path.insert(0, str(SCRIPT_DIR))

from engine_facade import (  # noqa: E402
    DEFAULT_ENV_PATH,
    DEFAULT_MAX_BUDGET_USD,
    HARD_MAX_BUDGET_USD,
    build_engine_env,
    check_runtime_prereqs,
    collapse_by_cwe_root_cause,
    load_unified_env,
    parse_engine_findings,
    validate_unified_env,
    write_unified_artifacts,
)

DIRECTIVE_PATH = SKILL_DIR / "prompts" / "whitebox_directive.md"
SETUP_SCRIPT_PATH = SCRIPT_DIR / "setup_env.py"
STRIX_GUIDE_PATH = SKILL_DIR / "docs" / "STRIX-GUIDE.md"

EXTRA_INSTRUCTIONS_HEADING = (
    "\n\n---\n\n"
    "## 补充要求（来自用户）\n\n"
    "以下补充要求只在上述硬规则约束内生效，与硬规则冲突时以上述硬规则为准：\n\n"
)


def compose_directive(extra_instructions: str) -> str:
    directive = DIRECTIVE_PATH.read_text(encoding="utf-8")
    extra = str(extra_instructions or "").strip()
    if not extra:
        return directive
    return directive + EXTRA_INSTRUCTIONS_HEADING + extra + "\n"


def find_latest_engine_run(work_dir: Path, before_dirs: set[str]) -> Path | None:
    runs_dir = work_dir / "strix_runs"
    if not runs_dir.is_dir():
        return None
    candidates = [p for p in runs_dir.iterdir() if p.is_dir() and p.name not in before_dirs]
    if not candidates:
        candidates = [p for p in runs_dir.iterdir() if p.is_dir()]
    if not candidates:
        return None
    candidates.sort(key=lambda p: p.stat().st_mtime, reverse=True)
    return candidates[0]


def run_doctor(env_file: Path | None) -> int:
    cfg = load_unified_env(env_file)
    missing_env = validate_unified_env(cfg)
    engine_bin = cfg.get("AUDIT_ENGINE_BIN", "strix")
    sandbox_img = cfg.get("AUDIT_SANDBOX_IMAGE", "")
    prereqs = check_runtime_prereqs(engine_bin, sandbox_img)

    actions: list[str] = []
    if not prereqs["docker_ready"]:
        actions.append("启动本地 Docker Desktop / Docker Daemon（确认 `docker info` 返回正常）")
    if not prereqs["engine_ready"]:
        actions.append("安装 Strix 引擎：curl -sSL https://strix.ai/install | bash")
    if prereqs["docker_ready"] and not prereqs["sandbox_image_ready"]:
        target_img = sandbox_img or "ghcr.io/usestrix/strix-sandbox:1.4.2"
        actions.append(f"拉取隔离沙盒镜像：docker pull {target_img}")
    if missing_env:
        actions.append(
            f"配置智谱模型环境：python3 {SETUP_SCRIPT_PATH} --profile public-zdr --provider coding-plan --model glm-5.3 --api-key-env INPUT_GLM_KEY --test-connection"
        )

    ready = (
        prereqs["docker_ready"]
        and prereqs["engine_ready"]
        and prereqs["sandbox_image_ready"]
        and not missing_env
    )
    report = {
        "skill": "whitebox-deep-audit",
        "ready": ready,
        "env_file": str(env_file or DEFAULT_ENV_PATH),
        "env_configured": not missing_env,
        "missing_env_keys": missing_env,
        "model": cfg.get("AUDIT_MODEL", "(未配置)"),
        "api_base": cfg.get("AUDIT_API_BASE", "(未配置)"),
        "docker_ready": prereqs["docker_ready"],
        "docker_version": prereqs["docker_version"],
        "strix_ready": prereqs["engine_ready"],
        "strix_path": prereqs["engine_path"],
        "sandbox_image_ready": prereqs["sandbox_image_ready"],
        "sandbox_images": prereqs["sandbox_images"],
        "setup_script": str(SETUP_SCRIPT_PATH),
        "strix_guide": str(STRIX_GUIDE_PATH),
        "next_actions": actions,
    }
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="阶段 3｜白盒深度审计统一入口（whitebox-deep-audit）")
    parser.add_argument("--doctor", action="store_true", help="一键体检：检查 Docker、Strix CLI、沙盒镜像与模型环境")
    parser.add_argument("--target", help="本地代码仓库目录路径（白盒仅接受本地目录）")
    parser.add_argument("--scan-mode", choices=["quick", "standard", "deep"], default="deep", help="扫描深度")
    parser.add_argument("--scope-mode", choices=["auto", "diff", "full"], default="full", help="代码范围模式")
    parser.add_argument("--max-budget", type=float, default=None, help="硬预算上限（USD，默认 5.0）")
    parser.add_argument("--max-turns", type=int, default=120, help="单 Agent 最大轮次上限")
    parser.add_argument("--output-root", type=Path, default=Path.cwd() / "audit_runs", help="统一报告输出根目录")
    parser.add_argument("--env-file", type=Path, default=None, help="可选：指定统一环境配置文件路径")
    parser.add_argument("--ingest-raw-dir", type=Path, default=None, help="可选：直接消费已有引擎产出目录（用于离线验证/复算）")
    parser.add_argument("--dry-run", action="store_true", help="仅做前置体检并输出待执行计划，不启动实际扫描")
    parser.add_argument(
        "--instructions-file",
        type=Path,
        default=None,
        help="可选：本次审计的补充要求文本文件（如重点模块、排除目录），附加在固定指令之后",
    )
    args = parser.parse_args()

    if args.doctor:
        return run_doctor(args.env_file)

    if not args.target:
        parser.error("执行审计或 --dry-run 时必须指定 --target（若只需体检请使用 --doctor）")

    target_path = Path(args.target).expanduser().resolve()
    if not target_path.is_dir():
        print(f"❌ 错误：白盒深度审计的目标必须是存在的本地代码目录：{args.target}", file=sys.stderr)
        return 2

    extra_instructions = ""
    if args.instructions_file is not None:
        try:
            extra_instructions = args.instructions_file.read_text(encoding="utf-8").strip()
        except (OSError, UnicodeError) as exc:
            print(f"❌ 参数校验失败：无法读取 --instructions-file（{exc}）", file=sys.stderr)
            return 2
        if not extra_instructions:
            print("❌ 参数校验失败：--instructions-file 文件为空；无补充要求时请勿传该参数。", file=sys.stderr)
            return 2

    run_id = f"wb-{datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S')}"
    out_dir = args.output_root / run_id

    # 支持离线直接归一化已有引擎产物目录（便于测试与离线复算）
    if args.ingest_raw_dir:
        raw_findings, run_meta = parse_engine_findings(args.ingest_raw_dir)
        root_causes, dropped = collapse_by_cwe_root_cause(raw_findings)
        artifacts = write_unified_artifacts(
            output_dir=out_dir,
            mode="whitebox-deep-audit",
            mode_zh="白盒深度审计（阶段 3）",
            target=str(target_path),
            run_id=run_id,
            root_causes=root_causes,
            dropped_items=dropped,
            run_meta=run_meta,
            budget_usd=args.max_budget or DEFAULT_MAX_BUDGET_USD,
        )
        print(
            json.dumps(
                {
                    "status": "ok",
                    "mode": "whitebox-deep-audit",
                    "run_id": run_id,
                    "verified_root_causes": len(root_causes),
                    "dropped_unverified": len(dropped),
                    "report_path": str(artifacts["report"]),
                    "findings_path": str(artifacts["findings"]),
                },
                ensure_ascii=False,
                indent=2,
            )
        )
        return 0

    cfg = load_unified_env(args.env_file)
    missing = validate_unified_env(cfg)
    if missing:
        print("❌ 尚未完成智谱模型环境配置，缺失项：" + "、".join(missing), file=sys.stderr)
        print(
            f"👉 方式 1（单 Skill 独立配置）：运行本 Skill 自带脚本 `python3 {SETUP_SCRIPT_PATH} --profile public-zdr ...`",
            file=sys.stderr,
        )
        print("👉 方式 2（全套共用配置）：调用 glm-env-setup Skill 完成一次性配置后重试。", file=sys.stderr)
        return 2

    budget = args.max_budget
    if budget is None:
        budget = float(cfg.get("AUDIT_DEFAULT_BUDGET_USD", str(DEFAULT_MAX_BUDGET_USD)))
    if budget <= 0 or budget > HARD_MAX_BUDGET_USD:
        print(f"❌ 错误：预算上限必须在 (0, {HARD_MAX_BUDGET_USD}] USD 之间，当前值：{budget}", file=sys.stderr)
        return 2

    engine_bin = cfg.get("AUDIT_ENGINE_BIN", "strix")
    prereqs = check_runtime_prereqs(engine_bin, cfg.get("AUDIT_SANDBOX_IMAGE", ""))

    cmd = [
        engine_bin,
        "-n",
        "--target",
        str(target_path),
        "--scan-mode",
        args.scan_mode,
        "--scope-mode",
        args.scope_mode,
        "--max-budget",
        f"{budget:.2f}",
        "--max-turns",
        str(args.max_turns),
        "--instruction-file",
        str(DIRECTIVE_PATH),
    ]

    if args.dry_run:
        engine_env = build_engine_env(cfg)
        plan = {
            "status": "dry-run-ok",
            "mode": "whitebox-deep-audit",
            "target": str(target_path),
            "scan_mode": args.scan_mode,
            "scope_mode": args.scope_mode,
            "max_budget_usd": budget,
            "telemetry_disabled": engine_env.get("STRIX_TELEMETRY") == "false",
            "model": engine_env.get("STRIX_LLM"),
            "api_base": engine_env.get("LLM_API_BASE"),
            "prereqs": {
                "isolated_engine_ready": prereqs["engine_ready"],
                "docker_ready": prereqs["docker_ready"],
                "docker_version": prereqs["docker_version"],
                "sandbox_image_ready": prereqs["sandbox_image_ready"],
            },
            "directive_file": str(DIRECTIVE_PATH),
            "extra_instructions": bool(extra_instructions),
            "output_dir": str(out_dir),
        }
        print(json.dumps(plan, ensure_ascii=False, indent=2))
        return 0

    if not prereqs["docker_ready"]:
        print(
            f"❌ 错误：本地 Docker 未启动或未安装。请先启动 Docker Desktop / Docker Daemon（详见 {STRIX_GUIDE_PATH}）。",
            file=sys.stderr,
        )
        return 2
    if not prereqs["engine_ready"]:
        print(
            f"❌ 错误：未检测到 Strix 隔离审计引擎。请运行 `curl -sSL https://strix.ai/install | bash` 安装（离线及详情见 {STRIX_GUIDE_PATH}）。",
            file=sys.stderr,
        )
        return 2

    engine_env = build_engine_env(cfg)
    work_dir = out_dir / "_engine_work"
    work_dir.mkdir(parents=True, exist_ok=True)
    if extra_instructions:
        combined = work_dir / "directive.md"
        combined.write_text(compose_directive(extra_instructions), encoding="utf-8")
        cmd[cmd.index("--instruction-file") + 1] = str(combined)
    before = {p.name for p in (work_dir / "strix_runs").iterdir()} if (work_dir / "strix_runs").is_dir() else set()

    print(f"🚀 启动白盒深度审计（阶段 3）| 目标：{target_path} | 档位：{args.scan_mode} | 预算上限：${budget:.2f}")
    engine_log = out_dir / "engine.log"
    with engine_log.open("w", encoding="utf-8") as log_fp:
        proc = subprocess.run(cmd, cwd=work_dir, env=engine_env, stdout=log_fp, stderr=subprocess.STDOUT)
    # 退出码 0=无漏洞, 2=检出漏洞, 1=执行异常
    if proc.returncode not in (0, 2):
        print(f"❌ 隔离审计引擎异常退出（exit={proc.returncode}），详细日志见：{engine_log}", file=sys.stderr)
        return proc.returncode

    latest_run = find_latest_engine_run(work_dir, before)
    raw_findings, run_meta = parse_engine_findings(latest_run) if latest_run else ([], {})
    root_causes, dropped = collapse_by_cwe_root_cause(raw_findings)
    artifacts = write_unified_artifacts(
        output_dir=out_dir,
        mode="whitebox-deep-audit",
        mode_zh="白盒深度审计（阶段 3）",
        target=str(target_path),
        run_id=run_id,
        root_causes=root_causes,
        dropped_items=dropped,
        run_meta=run_meta,
        budget_usd=budget,
    )
    print(f"✅ 白盒深度审计完成！已实证 CWE 根因：{len(root_causes)} 个（已过滤未验证噪声 {len(dropped)} 条）")
    print(f"📄 中文根因与修复建议报告：{artifacts['report']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
