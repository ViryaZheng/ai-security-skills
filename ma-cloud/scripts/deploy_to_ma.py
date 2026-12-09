#!/usr/bin/env python3
"""打包并上传 4 个中文安全 Skill 到 BigModel Managed Agents，并创建/更新云端安全审计 Agent。"""

from __future__ import annotations

import json
import mimetypes
import os
import sys
import urllib.error
import urllib.request
import uuid
import zipfile
from pathlib import Path

MA_ENV_PATH = Path.home() / ".config" / "sec-audit" / "ma_env"
MA_SUITE = Path(__file__).resolve().parents[1]
DIST_DIR = MA_SUITE / "dist"

SKILL_SOURCES = [
    ("skill-mcp-audit", "阶段 0｜外部扩展准入审查", Path.home() / ".agents/skills/skill-mcp-audit/SKILL.md"),
    ("security-review", "阶段 1/2｜上线前代码安全审查", Path.home() / ".agents/skills/security-review/SKILL.md"),
    ("whitebox-deep-audit-ma", "阶段 3｜MA 云原生白盒深度审计", MA_SUITE / "skills/whitebox-deep-audit-ma/SKILL.md"),
    ("blackbox-deep-audit-ma", "阶段 4｜MA 云原生授权黑盒审计", MA_SUITE / "skills/blackbox-deep-audit-ma/SKILL.md"),
]


def load_ma_env() -> dict[str, str]:
    cfg: dict[str, str] = {"MA_BASE_URL": "https://agent-api.bigmodel.cn/api/agent/managed"}
    if MA_ENV_PATH.is_file():
        for line in MA_ENV_PATH.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            cfg[k.strip()] = v.strip().strip('"').strip("'")
    if os.environ.get("ZHIPUAI_API_KEY"):
        cfg["ZHIPUAI_API_KEY"] = os.environ["ZHIPUAI_API_KEY"]
    if os.environ.get("MA_BASE_URL"):
        cfg["MA_BASE_URL"] = os.environ["MA_BASE_URL"]
    return cfg


def ma_headers(api_key: str, extra: dict[str, str] | None = None) -> dict[str, str]:
    h = {
        "Authorization": f"Bearer {api_key}",
        "zai-version": "2026-05-26",
        "zai-beta": "managed-agents-2026-09-22",
        "Accept": "application/json",
    }
    if extra:
        h.update(extra)
    return h


def api_json(base: str, api_key: str, method: str, path: str, payload: dict | None = None) -> tuple[int, dict]:
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    extra = {"Content-Type": "application/json"} if data is not None else None
    req = urllib.request.Request(base + path, data=data, headers=ma_headers(api_key, extra), method=method)
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        try:
            return exc.code, json.loads(raw)
        except Exception:
            return exc.code, {"raw": raw}


def build_multipart(fields: dict[str, str], files: list[tuple[str, str, bytes]]) -> tuple[bytes, str]:
    boundary = f"----SecAuditBoundary{uuid.uuid4().hex}"
    chunks: list[bytes] = []
    for k, v in fields.items():
        chunks.append(f"--{boundary}\r\n".encode())
        chunks.append(f'Content-Disposition: form-data; name="{k}"\r\n\r\n'.encode())
        chunks.append(v.encode("utf-8") + b"\r\n")
    for field_name, filename, content in files:
        ctype = mimetypes.guess_type(filename)[0] or "application/octet-stream"
        chunks.append(f"--{boundary}\r\n".encode())
        chunks.append(f'Content-Disposition: form-data; name="{field_name}"; filename="{filename}"\r\n'.encode())
        chunks.append(f"Content-Type: {ctype}\r\n\r\n".encode())
        chunks.append(content + b"\r\n")
    chunks.append(f"--{boundary}--\r\n".encode())
    return b"".join(chunks), f"multipart/form-data; boundary={boundary}"


def package_skills() -> list[tuple[str, str, Path]]:
    DIST_DIR.mkdir(parents=True, exist_ok=True)
    packaged: list[tuple[str, str, Path]] = []
    for name, title, md_path in SKILL_SOURCES:
        assert md_path.is_file(), f"Missing SKILL.md: {md_path}"
        zip_path = DIST_DIR / f"{name}.zip"
        with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as zf:
            # 按 MA 标准目录打包：<name>/SKILL.md
            zf.write(md_path, arcname=f"{name}/SKILL.md")
        packaged.append((name, title, zip_path))
        print(f"📦 Packed {zip_path.name} ({zip_path.stat().st_size} bytes)")
    return packaged


def upload_skill(base: str, api_key: str, name: str, title: str, md_path: Path, zip_path: Path) -> dict:
    # 尝试 MA 标准 multipart 上传格式（files[] 传目录文件，若不接受则回退 zip）
    md_bytes = md_path.read_bytes()
    attempts = [
        ({"display_name": title}, [(f"{name}/SKILL.md", "SKILL.md", md_bytes)]),
        ({"display_title": title}, [(f"{name}/SKILL.md", f"{name}/SKILL.md", md_bytes)]),
        ({"display_title": title}, [("SKILL.md", "SKILL.md", md_bytes)]),
    ]
    last_resp = {}
    for fields, files in attempts:
        body, content_type = build_multipart(fields, files)
        req = urllib.request.Request(
            base + "/v1/skills",
            data=body,
            headers=ma_headers(api_key, {"Content-Type": content_type}),
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            raw = exc.read().decode("utf-8", errors="replace")
            last_resp = {"http": exc.code, "body": raw}
    raise RuntimeError(f"Upload failed for {name}: {last_resp}")


def main() -> int:
    cfg = load_ma_env()
    api_key = cfg.get("ZHIPUAI_API_KEY", "")
    base = cfg["MA_BASE_URL"]
    if not api_key:
        print("❌ 缺少 ZHIPUAI_API_KEY", file=sys.stderr)
        return 2

    packaged = package_skills()

    # 查询已有自定义 Skills，避免重复创建
    code, existing = api_json(base, api_key, "GET", "/v1/skills")
    assert code == 200, f"GET /v1/skills failed: {code} {existing}"
    existing_by_name = {
        s.get("display_name"): s
        for s in existing.get("data", [])
        if s.get("source", {}).get("type") != "zai"
    }

    uploaded_skills: list[dict] = []
    for (name, title, md_path), (_, _, zip_path) in zip(SKILL_SOURCES, packaged):
        if title in existing_by_name:
            s = existing_by_name[title]
            print(f"♻️  Skill already exists on MA: {title} -> {s['id']}")
            uploaded_skills.append({"name": name, "title": title, "id": s["id"], "version": s.get("latest_version_id")})
            continue
        res = upload_skill(base, api_key, name, title, md_path, zip_path)
        print(f"✅ Uploaded Skill to MA: {title} -> {res.get('id')} (version={res.get('latest_version_id')})")
        uploaded_skills.append(
            {"name": name, "title": title, "id": res["id"], "version": res.get("latest_version_id")}
        )

    # 1) 确认/创建云端安全审计 Environment
    _, envs = api_json(base, api_key, "GET", "/v1/environments")
    env_id = None
    for e in envs.get("data", []):
        if e.get("name") == "sec-audit-cloud-env":
            env_id = e["id"]
            print(f"♻️  Environment already exists: {env_id}")
            break
    if not env_id:
        c, eres = api_json(
            base,
            api_key,
            "POST",
            "/v1/environments",
            {
                "name": "sec-audit-cloud-env",
                "description": "Cloud Linux sandbox for continuous Chinese security audit Skills (Stage 0-4)",
                "config": {
                    "type": "cloud",
                    "packages": {"type": "packages", "go": [], "apt": [], "gem": [], "npm": [], "pip": [], "cargo": []},
                    "networking": {"type": "unrestricted"},
                },
            },
        )
        assert c in (200, 201), f"Create env failed: {c} {eres}"
        env_id = eres["id"]
        print(f"✅ Created MA Environment: {env_id}")

    # 2) 确认/创建云端安全审计 Agent（绑定全部 4 个中文安全 Skills + agent_toolset_20260601）
    _, agents = api_json(base, api_key, "GET", "/v1/agents")
    agent_id = None
    for a in agents.get("data", []):
        if a.get("name") == "glm-sec-audit-cloud-agent":
            agent_id = a["id"]
            print(f"♻️  Agent already exists: {agent_id}")
            break

    skills_binding = [
        {"type": "custom", "skill_id": s["id"], "version": s["version"]} if s.get("version") else {"type": "custom", "skill_id": s["id"]}
        for s in uploaded_skills
    ]

    if not agent_id:
        agent_payload = {
            "name": "glm-sec-audit-cloud-agent",
            "description": "全生命周期中文安全审计云端 Agent（集成阶段 0 skill-mcp-audit、阶段 1/2 security-review、阶段 3 whitebox-deep-audit-ma、阶段 4 blackbox-deep-audit-ma）",
            "model": {"id": "glm-5.3", "effort": {"type": "high"}, "speed": "standard"},
            "system": (
                "你是智谱全生命周期云端安全审计专家，运行在隔离 Linux 沙箱中。"
                "你已加载 4 个中文安全技能：skill-mcp-audit（外部扩展准入）、security-review（代码增量审查）、"
                "whitebox-deep-audit-ma（白盒深度审计）、blackbox-deep-audit-ma（授权黑盒审计）。"
                "请严格遵守所调用技能的铁律：必须经过沙盒实证验证（零猜测噪声）、抓 CWE 漏洞本质（按共享控制点归并）、"
                "严禁把未审完写成安全通过、全字段使用简洁中文输出，并按要求落盘 report.md 与 findings.json 并在回复末尾输出严格标记块。"
            ),
            "tools": [
                {
                    "type": "agent_toolset_20260601",
                    "default_config": {"enabled": True, "permission_policy": {"type": "always_allow"}},
                    "configs": [],
                }
            ],
            "skills": skills_binding,
        }
        c, ares = api_json(base, api_key, "POST", "/v1/agents", agent_payload)
        assert c in (200, 201), f"Create agent failed: {c} {ares}"
        agent_id = ares["id"]
        print(f"✅ Created MA Agent: {agent_id}")

    registry = {
        "base_url": base,
        "environment_id": env_id,
        "agent_id": agent_id,
        "skills": uploaded_skills,
    }
    reg_path = MA_SUITE / "ma_registry.json"
    reg_path.write_text(json.dumps(registry, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"📄 Saved MA registry to {reg_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
