#!/usr/bin/env python3
"""阶段 4｜授权黑盒深度审计统一封装脚本（blackbox-deep-audit，完全独立成军版）。

核心硬护栏：
1. 支持单兵运行：内置 engine_facade.py、setup_env.py 与 docs/STRIX-GUIDE.md，脱离总仓也能独立使用；
2. 支持 --doctor 一键环境体检：检测 Docker、Strix CLI、沙盒镜像与 ~/.config/sec-audit/env 配置；
3. 强制校验 --authorized 人工授权确认标记 + --scope-file 白名单文件；
4. 校验目标 Host 必须精确命中白名单 allowed_hosts，未授权目标直接拒绝（exit 2）；
5. 强制要求 --max-budget 在安全区间 (0, 100] USD 内；
6. 自动加载统一环境、强制关闭第三方遥测、注入非破坏性中文验证指令（支持可选 --instructions-file）；
7. 归一化产出到 audit_runs/<run-id>/，自动过滤未验证噪声并按 CWE 根因归并，输出中文 Fix 报告。
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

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

DIRECTIVE_PATH = SKILL_DIR / "prompts" / "blackbox_directive.md"
SETUP_SCRIPT_PATH = SCRIPT_DIR / "setup_env.py"
STRIX_GUIDE_PATH = SKILL_DIR / "docs" / "STRIX-GUIDE.md"
BUNDLED_STRIX_DIR = SKILL_DIR / "strix"


def resolve_bundled_engine(engine_bin: str) -> tuple[list[str] | None, str, dict[str, str]]:
    """优先使用本 Skill 内置 strix/，其次回退系统 PATH 中的 strix。"""
    import os
    import shutil

    extra_env: dict[str, str] = {}
    if engine_bin and engine_bin != "strix":
        found = shutil.which(engine_bin) or (engine_bin if Path(engine_bin).is_file() else None)
        if found:
            return [found], found, extra_env

    local_candidates = [
        BUNDLED_STRIX_DIR / ".venv" / "bin" / "strix",
        BUNDLED_STRIX_DIR / ".venv" / "Scripts" / "strix.exe",
        BUNDLED_STRIX_DIR / "bin" / "strix",
        BUNDLED_STRIX_DIR / "bin" / "strix.exe",
    ]
    for cand in local_candidates:
        if cand.is_file():
            return [str(cand)], str(cand), extra_env

    sys_bin = shutil.which(engine_bin or "strix")
    if sys_bin:
        return [sys_bin], sys_bin, extra_env

    if (BUNDLED_STRIX_DIR / "strix" / "interface" / "main.py").is_file():
        probe = subprocess.run(
            [sys.executable, "-c", "import litellm, openai, docker, rich"],
            capture_output=True,
            text=True,
            timeout=8,
        )
        if probe.returncode == 0:
            prev_pp = os.environ.get("PYTHONPATH", "")
            extra_env["PYTHONPATH"] = f"{BUNDLED_STRIX_DIR}{os.pathsep}{prev_pp}" if prev_pp else str(BUNDLED_STRIX_DIR)
            return [sys.executable, "-m", "strix.interface.main"], f"bundled-source:{BUNDLED_STRIX_DIR}", extra_env

    return None, "", extra_env

EXTRA_INSTRUCTIONS_HEADING = (
    "\n\n---\n\n"
    "## 6. 本次审计的补充要求（来自用户）\n\n"
    "下面这些补充要求只在上面五条硬规则的约束内生效：不能扩大授权范围，不能放宽非破坏性约束；"
    "与上面五条冲突时，以上面五条为准。\n\n"
)


def compose_directive(extra_instructions: str) -> str:
    directive = DIRECTIVE_PATH.read_text(encoding="utf-8")
    extra = str(extra_instructions or "").strip()
    if not extra:
        return directive
    return directive + EXTRA_INSTRUCTIONS_HEADING + extra + "\n"


def extract_target_host(target: str) -> str:
    parsed = urlparse(target if "://" in target else f"https://{target}")
    return (parsed.hostname or "").strip().lower()


def validate_authorization(target: str, scope_file: Path, authorized_flag: bool) -> tuple[bool, str, dict]:
    if not authorized_flag:
        return False, "缺少 --authorized 显式授权确认参数，已拒绝执行黑盒扫描。", {}
    if not scope_file.is_file():
        return False, f"授权白名单文件不存在：{scope_file}", {}

    try:
        scope = json.loads(scope_file.read_text(encoding="utf-8"))
    except Exception as exc:
        return False, f"授权白名单文件 JSON 解析失败：{exc}", {}

    if not isinstance(scope, dict):
        return False, "授权白名单文件格式错误（根节点必须为 JSON 对象）。", {}

    allowed_hosts = [str(h).strip().lower() for h in scope.get("allowed_hosts") or [] if str(h).strip()]
    if not allowed_hosts:
        return False, "授权白名单 allowed_hosts 为空，已拒绝执行。", {}

    host = extract_target_host(target)
    if not host:
        return False, f"无法解析目标主机名：{target}", {}

    if host not in allowed_hosts:
        return (
            False,
            f"目标主机 '{host}' 不在授权白名单 allowed_hosts ({', '.join(allowed_hosts)}) 中，已硬拦截！",
            scope,
        )

    if scope.get("non_destructive_only") is False:
        return False, "本最佳实践封装仅允许非破坏性验证（non_destructive_only 不可设为 false）。", scope

    return True, f"授权校验通过（工单：{scope.get('authorization_id', '未填')}，主机：{host}）", scope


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
    engine_cmd, engine_resolved, _ = resolve_bundled_engine(engine_bin)
    bundled_src_ready = (BUNDLED_STRIX_DIR / "pyproject.toml").is_file()
    strix_ready = bool(engine_cmd)

    actions: list[str] = []
    if not prereqs["docker_ready"]:
        actions.append("启动本地 Docker Desktop / Docker Daemon（确认 `docker info` 返回正常）")
    if not strix_ready:
        if bundled_src_ready:
            actions.append(
                f"直接从本 Skill 内置源码本地安装 Strix（无需访问 GitHub）：pip install \"{BUNDLED_STRIX_DIR}\"（内网可加 -i <企业PyPI源>）"
            )
        else:
            actions.append("安装 Strix 引擎：curl -sSL https://strix.ai/install | bash")
    if prereqs["docker_ready"] and not prereqs["sandbox_image_ready"]:
        target_img = sandbox_img or "ghcr.io/usestrix/strix-sandbox:1.4.2"
        actions.append(f"准备隔离沙盒镜像：docker pull {target_img}（纯内网用 docker load -i 导入，或用 {BUNDLED_STRIX_DIR}/containers/ 构建）")
    if missing_env:
        actions.append(
            f"配置智谱模型环境：python3 {SETUP_SCRIPT_PATH} --profile public-zdr --provider coding-plan --model glm-5.3 --api-key-env INPUT_GLM_KEY --test-connection"
        )

    ready = (
        prereqs["docker_ready"]
        and strix_ready
        and prereqs["sandbox_image_ready"]
        and not missing_env
    )
    report = {
        "skill": "blackbox-deep-audit",
        "ready": ready,
        "env_file": str(env_file or DEFAULT_ENV_PATH),
        "env_configured": not missing_env,
        "missing_env_keys": missing_env,
        "model": cfg.get("AUDIT_MODEL", "(未配置)"),
        "api_base": cfg.get("AUDIT_API_BASE", "(未配置)"),
        "docker_ready": prereqs["docker_ready"],
        "docker_version": prereqs["docker_version"],
        "strix_ready": strix_ready,
        "strix_path": engine_resolved,
        "bundled_strix_source": str(BUNDLED_STRIX_DIR) if bundled_src_ready else "",
        "sandbox_image_ready": prereqs["sandbox_image_ready"],
        "sandbox_images": prereqs["sandbox_images"],
        "scope_template": str(SKILL_DIR / "templates" / "authorized_scope.example.json"),
        "setup_script": str(SETUP_SCRIPT_PATH),
        "strix_guide": str(STRIX_GUIDE_PATH),
        "next_actions": actions,
    }
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="阶段 4｜授权黑盒深度审计统一入口（blackbox-deep-audit）")
    parser.add_argument("--doctor", action="store_true", help="一键体检：检查 Docker、Strix CLI、沙盒镜像与模型环境")
    parser.add_argument("--target", help="已授权的测试/预发环境 URL 或主机地址")
    parser.add_argument("--scope-file", type=Path, help="授权白名单 JSON 文件路径（必填）")
    parser.add_argument("--authorized", action="store_true", help="显式确认目标已获授权且允许非破坏性验证（必填）")
    parser.add_argument("--scan-mode", choices=["quick", "standard", "deep"], default="standard", help="扫描深度")
    parser.add_argument("--max-budget", type=float, default=DEFAULT_MAX_BUDGET_USD, help="硬预算上限（USD，必填正数）")
    parser.add_argument("--max-turns", type=int, default=120, help="单 Agent 最大轮次上限")
    parser.add_argument("--output-root", type=Path, default=Path.cwd() / "audit_runs", help="统一报告输出根目录")
    parser.add_argument("--env-file", type=Path, default=None, help="可选：指定统一环境配置文件路径")
    parser.add_argument("--ingest-raw-dir", type=Path, default=None, help="可选：直接消费已有引擎产出目录（用于离线验证/复算）")
    parser.add_argument("--dry-run", action="store_true", help="仅做授权与环境体检并输出执行计划，不发起真实网络请求")
    parser.add_argument(
        "--instructions-file",
        type=Path,
        default=None,
        help="可选：本次审计的补充要求（文本文件），例如重点关注方向、不要碰的接口、专用测试账号",
    )
    args = parser.parse_args()

    if args.doctor:
        return run_doctor(args.env_file)

    if not args.target or args.scope_file is None:
        parser.error("执行黑盒审计或 --dry-run 时必须同时指定 --target 和 --scope-file（若只需体检请使用 --doctor）")

    # 第 1 道硬闸门：无论是否 dry-run，都必须先过授权白名单与预算校验！
    auth_ok, auth_msg, scope_meta = validate_authorization(args.target, args.scope_file, args.authorized)
    if not auth_ok:
        print(f"🛑 授权护栏拦截：{auth_msg}", file=sys.stderr)
        return 2

    if args.max_budget is None or args.max_budget <= 0 or args.max_budget > HARD_MAX_BUDGET_USD:
        print(f"🛑 预算护栏拦截：--max-budget 必须在 (0, {HARD_MAX_BUDGET_USD}] USD 之间，当前值：{args.max_budget}", file=sys.stderr)
        return 2

    extra_instructions = ""
    if args.instructions_file is not None:
        try:
            extra_instructions = args.instructions_file.read_text(encoding="utf-8").strip()
        except (OSError, UnicodeError) as exc:
            print(f"🛑 参数校验失败：读不了 --instructions-file 指定的文件（{exc}）", file=sys.stderr)
            return 2
        if not extra_instructions:
            print("🛑 参数校验失败：--instructions-file 指定的文件是空的；没有补充要求就不要带这个参数", file=sys.stderr)
            return 2

    run_id = f"bb-{datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S')}"
    out_dir = args.output_root / run_id

    if args.ingest_raw_dir:
        raw_findings, run_meta = parse_engine_findings(args.ingest_raw_dir)
        root_causes, dropped = collapse_by_cwe_root_cause(raw_findings)
        artifacts = write_unified_artifacts(
            output_dir=out_dir,
            mode="blackbox-deep-audit",
            mode_zh="授权黑盒深度审计（阶段 4）",
            target=args.target,
            run_id=run_id,
            root_causes=root_causes,
            dropped_items=dropped,
            run_meta=run_meta,
            budget_usd=args.max_budget,
        )
        print(
            json.dumps(
                {
                    "status": "ok",
                    "mode": "blackbox-deep-audit",
                    "authorization": auth_msg,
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

    engine_bin = cfg.get("AUDIT_ENGINE_BIN", "strix")
    prereqs = check_runtime_prereqs(engine_bin, cfg.get("AUDIT_SANDBOX_IMAGE", ""))
    engine_cmd, engine_resolved, engine_extra_env = resolve_bundled_engine(engine_bin)
    engine_env = build_engine_env(cfg)
    engine_env.update(engine_extra_env)

    cmd = [
        *(engine_cmd or [engine_bin]),
        "-n",
        "--target",
        args.target,
        "--scan-mode",
        args.scan_mode,
        "--max-budget",
        f"{args.max_budget:.2f}",
        "--max-turns",
        str(args.max_turns),
        "--instruction-file",
        str(DIRECTIVE_PATH),
    ]

    if args.dry_run:
        plan = {
            "status": "dry-run-ok",
            "mode": "blackbox-deep-audit",
            "authorization": auth_msg,
            "authorization_id": scope_meta.get("authorization_id", ""),
            "target": args.target,
            "scan_mode": args.scan_mode,
            "max_budget_usd": args.max_budget,
            "telemetry_disabled": engine_env.get("STRIX_TELEMETRY") == "false",
            "model": engine_env.get("STRIX_LLM"),
            "api_base": engine_env.get("LLM_API_BASE"),
            "prereqs": {
                "isolated_engine_ready": bool(engine_cmd),
                "engine_resolved": engine_resolved,
                "bundled_strix_source": str(BUNDLED_STRIX_DIR) if (BUNDLED_STRIX_DIR / "pyproject.toml").is_file() else "",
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
    if not engine_cmd:
        print(
            f"❌ 错误：未检测到可执行 Strix 环境。本 Skill 已自带 Strix 源码，请直接本地安装：pip install \"{BUNDLED_STRIX_DIR}\"（内网可加 -i <私有PyPI源>，详见 {STRIX_GUIDE_PATH}）。",
            file=sys.stderr,
        )
        return 2

    work_dir = out_dir / "_engine_work"
    work_dir.mkdir(parents=True, exist_ok=True)
    if extra_instructions:
        combined = work_dir / "directive.md"
        combined.write_text(compose_directive(extra_instructions), encoding="utf-8")
        cmd[cmd.index("--instruction-file") + 1] = str(combined)
    before = {p.name for p in (work_dir / "strix_runs").iterdir()} if (work_dir / "strix_runs").is_dir() else set()

    print(f"🚀 启动授权黑盒深度审计（阶段 4）| {auth_msg} | 预算上限：${args.max_budget:.2f}")
    engine_log = out_dir / "engine.log"
    with engine_log.open("w", encoding="utf-8") as log_fp:
        proc = subprocess.run(cmd, cwd=work_dir, env=engine_env, stdout=log_fp, stderr=subprocess.STDOUT)
    if proc.returncode not in (0, 2):
        print(f"❌ 隔离审计引擎异常退出（exit={proc.returncode}），详细日志见：{engine_log}", file=sys.stderr)
        return proc.returncode

    latest_run = find_latest_engine_run(work_dir, before)
    raw_findings, run_meta = parse_engine_findings(latest_run) if latest_run else ([], {})
    root_causes, dropped = collapse_by_cwe_root_cause(raw_findings)
    artifacts = write_unified_artifacts(
        output_dir=out_dir,
        mode="blackbox-deep-audit",
        mode_zh="授权黑盒深度审计（阶段 4）",
        target=args.target,
        run_id=run_id,
        root_causes=root_causes,
        dropped_items=dropped,
        run_meta=run_meta,
        budget_usd=args.max_budget,
    )
    print(f"✅ 授权黑盒深度审计完成！已实证 CWE 根因：{len(root_causes)} 个（已过滤未验证噪声 {len(dropped)} 条）")
    print(f"📄 中文根因与修复建议报告：{artifacts['report']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
