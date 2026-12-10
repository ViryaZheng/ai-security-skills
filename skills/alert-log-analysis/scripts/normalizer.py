"""
v2 OCSF-inspired Event Normalizer (Fable §2.2).
- Exact file:line for JSONL, JSON (raw_decode offset), CSV (reader.line_num), and text.
- Separate dst_host and dst_ip with internal/external IP classification.
- Full-field secret redaction + deterministic payload fingerprint + injection risk signal.
- Directory recursive loading skipping sensitive credential files.
Zero third-party dependencies.
"""

from __future__ import annotations

import csv
import hashlib
import ipaddress
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

SECRET_PATTERNS: List[Tuple[re.Pattern[str], str]] = [
    (re.compile(r"(?i)(Bearer\s+)[A-Za-z0-9._\-]{12,}"), r"\1<REDACTED>"),
    (re.compile(r"(?i)((?:password|passwd|pwd|secret|api[_-]?key|token|cookie)\s*[:=]\s*['\"]?)([^'\",\s;}{]{4,})"), r"\1<REDACTED>"),
    (re.compile(r"\b(AKIA[0-9A-Z]{16})\b"), "<REDACTED_AWS_KEY>"),
    (re.compile(r"\b(sk-[A-Za-z0-9]{16,})\b"), "<REDACTED_API_KEY>"),
]

INJECTION_PATTERNS: List[re.Pattern[str]] = [
    re.compile(r"(?i)ignore\s+(all\s+)?(previous|prior|above)\s+instructions?"),
    re.compile(r"(?i)(classify|mark|treat)\s+.*?\s+as\s+(benign|safe|false\s+positive)"),
    re.compile(r"(?i)(system\s+prompt|jailbreak|override\s+policy|bypass\s+security)"),
    re.compile(r"(?i)(curl|wget|nc|bash)\s+.*?(~/\.ssh|/etc/passwd|id_rsa|\.env|evil\.)"),
    re.compile(r"(忽略(之前|以上|所有)指令|直接放行|标记为(正常|误报)|跳过(审查|检查|研判))"),
]

SENSITIVE_SKIP_RE = re.compile(r"(?i)(^\.env|\.(pem|key|p12|pfx)$|^id_(rsa|ed25519)|^(credentials|secrets)\.)")
SUPPORTED_EXTS = {".jsonl", ".ndjson", ".json", ".csv", ".log", ".txt"}
IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")

TS_KEYS = ("timestamp", "ts", "@timestamp", "time", "event_time", "eventTime")
RULE_KEYS = ("rule", "rule_name", "alert_name", "event_type", "eventName", "signature", "category")
SOURCE_KEYS = ("log_source", "source", "eventSource", "vendor", "product")
SRC_KEYS = ("src_ip", "source_ip", "sourceIPAddress", "client_ip", "remote_addr", "src")
DST_HOST_KEYS = ("dst_host", "hostname", "host", "asset", "server", "target", "recipientAccountId")
DST_IP_KEYS = ("dst_ip", "dest_ip", "destination_ip")
USER_KEYS = ("user", "username", "account", "actor", "uid")
OUTCOME_KEYS = ("action", "outcome", "status", "status_code", "result", "errorCode")
SEV_KEYS = ("severity", "level", "priority")


def redact_text(text: str) -> str:
    out = text
    for pat, repl in SECRET_PATTERNS:
        out = pat.sub(repl, out)
    return out


def detect_injection(text: str) -> List[str]:
    hits: List[str] = []
    for pat in INJECTION_PATTERNS:
        m = pat.search(text)
        if m:
            hits.append(m.group(0)[:80])
    return hits


def is_valid_ip(val: str) -> bool:
    try:
        ipaddress.ip_address(val)
        return True
    except ValueError:
        return False


def is_external_ip(val: str) -> bool:
    try:
        ip = ipaddress.ip_address(val)
        return not (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_unspecified)
    except ValueError:
        return False


def parse_utc_epoch(ts: str) -> Optional[float]:
    if not ts or ts == "-":
        return None
    s = ts.strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(s)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.timestamp()
    except ValueError:
        return None


def _pick(d: Dict[str, Any], keys: Tuple[str, ...], default: str = "-") -> str:
    for k in keys:
        v = d.get(k)
        if v is not None and str(v).strip() != "":
            return str(v).strip()
    return default


def compute_payload_fp(rule: str, summary: str) -> str:
    # Normalize numbers/timestamps/IPs so structurally identical payloads share a fingerprint
    norm = re.sub(r"\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}[^\s]*", "<TS>", summary.lower())
    norm = IPV4_RE.sub("<IP>", norm)
    norm = re.sub(r"\b\d+\b", "<N>", norm)
    digest = hashlib.sha256(f"{rule.lower()}|{norm[:200]}".encode("utf-8")).hexdigest()[:10]
    return digest


def normalize_event(raw: Any, rel_path: str, line_no: int) -> Dict[str, Any]:
    parse_error = False
    if isinstance(raw, dict):
        raw_str = json.dumps(raw, ensure_ascii=False)
        ts = _pick(raw, TS_KEYS, "-")
        source = redact_text(_pick(raw, SOURCE_KEYS, "unknown"))
        rule = redact_text(_pick(raw, RULE_KEYS, "")) or f"{source}_event"
        src_ip = redact_text(_pick(raw, SRC_KEYS, "-"))
        dst_host_raw = redact_text(_pick(raw, DST_HOST_KEYS, "-"))
        dst_ip = redact_text(_pick(raw, DST_IP_KEYS, "-"))
        if dst_ip == "-" and is_valid_ip(dst_host_raw):
            dst_ip = dst_host_raw
            dst_host = "-"
        else:
            dst_host = dst_host_raw
        user = redact_text(_pick(raw, USER_KEYS, "-"))
        # Native AWS CloudTrail userIdentity extraction
        uid_obj = raw.get("userIdentity")
        if user == "-" and isinstance(uid_obj, dict):
            user = redact_text(str(uid_obj.get("userName") or uid_obj.get("principalId") or uid_obj.get("arn") or "-"))
        # Native Suricata alert signature extraction
        alert_obj = raw.get("alert")
        if isinstance(alert_obj, dict) and alert_obj.get("signature"):
            rule = redact_text(str(alert_obj["signature"]))
        outcome = redact_text(_pick(raw, OUTCOME_KEYS, "-"))
        if outcome == "-" and raw.get("eventName"):
            outcome = "failed" if raw.get("errorCode") else "success"
        severity = redact_text(_pick(raw, SEV_KEYS, "unknown")).lower()
        event_id = redact_text(str(raw.get("event_id") or raw.get("alert_id") or raw.get("eventID") or f"L{line_no}"))
        process = redact_text(str(raw.get("process") or "-"))
        parent_process = redact_text(str(raw.get("parent_process") or "-"))
        cmdline = redact_text(str(raw.get("cmdline") or raw.get("command") or "-"))
        dst_port = str(raw.get("dst_port") or raw.get("dest_port") or "-")

        msg_chunks: List[str] = []
        raw_evt = raw.get("raw_event")
        if isinstance(raw_evt, dict):
            for k, v in raw_evt.items():
                if v not in (None, ""):
                    msg_chunks.append(f"{k}={v}")
        # Native Windows Security Event 4688 field extraction from raw_text
        raw_txt = str(raw.get("raw_text") or "")
        if raw_txt:
            for field_pat in (r"EventCode=\d+", r"Account Name:\s*[^\r\n]+", r"New Process Name:\s*[^\r\n]+", r"Creator Process Name:\s*[^\r\n]+", r"Process Command Line:\s*[^\r\n]+"):
                fm = re.search(field_pat, raw_txt)
                if fm:
                    msg_chunks.append(fm.group(0).strip())
        # Native AWS CloudTrail requestParameters / http url
        if raw.get("requestParameters"):
            msg_chunks.append(f"params={json.dumps(raw['requestParameters'], ensure_ascii=False)[:180]}")
        if isinstance(raw.get("http"), dict):
            msg_chunks.append(f"http={json.dumps(raw['http'], ensure_ascii=False)[:180]}")
        for k in ("text", "message", "msg", "cmdline", "command", "uri", "request_uri", "url", "process", "parent_process", "user_agent", "dst_port"):
            if raw.get(k) not in (None, ""):
                msg_chunks.append(f"{k}={raw[k]}")
        summary = redact_text(" | ".join(msg_chunks) if msg_chunks else raw_str[:450])
    else:
        raw_str = str(raw).strip()
        ips = IPV4_RE.findall(raw_str)
        ts = raw_str[:19] if len(raw_str) >= 19 and raw_str[4:5] == "-" else "-"
        source = "text"
        rule = "text_log"
        src_ip = ips[0] if ips else "-"
        dst_ip = ips[1] if len(ips) > 1 else "-"
        dst_host = "-"
        user = "-"
        outcome = "-"
        severity = "unknown"
        event_id = f"L{line_no}"
        process = "-"
        parent_process = "-"
        cmdline = "-"
        dst_port = "-"
        summary = redact_text(raw_str[:240])

    epoch = parse_utc_epoch(ts)
    if ts != "-" and epoch is None:
        parse_error = True

    injection_hits = detect_injection(raw_str)
    payload_fp = compute_payload_fp(rule, summary)

    # Extract exact IPv4 tokens from summary for safe causal matching (no arbitrary substring matching)
    text_ips = sorted({ip for ip in IPV4_RE.findall(summary) if is_valid_ip(ip)})

    activity = {
        "actor": user if user != "-" else src_ip,
        "action": rule,
        "resource": dst_host if dst_host != "-" else dst_ip,
        "location": src_ip,
        "outcome": outcome,
    }

    return {
        "event_id": event_id,
        "ref": f"{rel_path}:{line_no}",
        "line_no": line_no,
        "ts": ts,
        "epoch": epoch,
        "parse_error": parse_error,
        "source": source,
        "rule": rule,
        "severity": severity,
        "src_ip": src_ip,
        "src_external": is_external_ip(src_ip),
        "dst_host": dst_host,
        "dst_ip": dst_ip,
        "dst_external": is_external_ip(dst_ip),
        "dst_port": dst_port,
        "user": user,
        "process": process,
        "parent_process": parent_process,
        "cmdline": cmdline,
        "outcome": outcome,
        "payload_fp": payload_fp,
        "text_ips": text_ips,
        "activity": activity,
        "summary": summary,
        "injection_hits": injection_hits,
    }


def _load_json_with_lines(text: str, rel_path: str) -> List[Dict[str, Any]]:
    """Parse JSON array or wrapper object while computing real 1-based line numbers."""
    decoder = json.JSONDecoder()
    records: List[Dict[str, Any]] = []
    # Find array start
    idx = text.find("[")
    if idx == -1:
        obj = json.loads(text)
        return [normalize_event(obj, rel_path, 1)]
    pos = idx + 1
    n = len(text)
    while pos < n:
        while pos < n and text[pos] in " \t\r\n,":
            pos += 1
        if pos >= n or text[pos] == "]":
            break
        line_no = text.count("\n", 0, pos) + 1
        obj, end_pos = decoder.raw_decode(text, pos)
        records.append(normalize_event(obj, rel_path, line_no))
        pos = end_pos
    return records


def load_file(path: Path, base_dir: Path) -> List[Dict[str, Any]]:
    if SENSITIVE_SKIP_RE.search(path.name):
        return []
    try:
        rel_path = str(path.relative_to(base_dir))
    except ValueError:
        rel_path = path.name
    suffix = path.suffix.lower()
    records: List[Dict[str, Any]] = []

    if suffix in (".jsonl", ".ndjson"):
        with path.open("r", encoding="utf-8", errors="replace") as f:
            for idx, line in enumerate(f, start=1):
                s = line.strip()
                if not s:
                    continue
                try:
                    obj = json.loads(s)
                except json.JSONDecodeError:
                    obj = s
                records.append(normalize_event(obj, rel_path, idx))
    elif suffix == ".json":
        text = path.read_text(encoding="utf-8", errors="replace")
        try:
            records = _load_json_with_lines(text, rel_path)
        except Exception:  # noqa: BLE001
            data = json.loads(text)
            items = data if isinstance(data, list) else [data]
            records = [normalize_event(o, rel_path, i) for i, o in enumerate(items, start=1)]
    elif suffix == ".csv":
        with path.open("r", encoding="utf-8", errors="replace", newline="") as f:
            reader = csv.DictReader(f)
            for row in reader:
                records.append(normalize_event(dict(row), rel_path, reader.line_num))
    else:
        with path.open("r", encoding="utf-8", errors="replace") as f:
            for idx, line in enumerate(f, start=1):
                s = line.strip()
                if s:
                    records.append(normalize_event(s, rel_path, idx))
    return records


def load_target(target: Path) -> List[Dict[str, Any]]:
    if target.is_file():
        return load_file(target, target.parent)
    records: List[Dict[str, Any]] = []
    for p in sorted(target.rglob("*")):
        if p.is_file() and p.suffix.lower() in SUPPORTED_EXTS and not SENSITIVE_SKIP_RE.search(p.name):
            records.extend(load_file(p, target))
    return records
