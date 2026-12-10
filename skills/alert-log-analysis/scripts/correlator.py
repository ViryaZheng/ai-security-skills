"""
v2 Deterministic Correlator, Shadow-Indexed Suppression & L0 Risk Scoring (Fable §2.2).
- Trusted-field-only auditable suppression (no User-Agent bypass!) with expires + Shadow Index.
- Hub-entity exclusion (default stop-list + soc_context + auto distinct-peer > max(20, P99)).
- 2-hour time window + causal edges only (no dst_host-only merge, no free-text substring match).
- OVERSIZE cap (>30 clusters or >200 lines) -> split & banned from L3.
- Deterministic Risk Score R (0-16) + Veto list -> Jump-in entry (E1 / E2 / E3).
"""

from __future__ import annotations

import ipaddress
import re
from collections import defaultdict
from datetime import date
from typing import Any, Dict, List, Optional, Set, Tuple

DEFAULT_HUB_STOP_LIST = {"-", "", "unknown", "0.0.0.0", "127.0.0.1", "::1", "localhost"}
DEFAULT_WINDOW_SECONDS = 2 * 3600  # 2 hours
MAX_CLUSTERS_PER_INCIDENT = 30
MAX_LINES_PER_INCIDENT = 200

HIGH_SIG_RE = re.compile(
    r"(?i)(web_shell|webshell|/etc/shadow|lsass|mimikatz|reverse\s*shell|outbound_c2|beacon|"
    r"sqli_bypass|ransomware|privilege_escalation|lateral_ssh|kerberoast|credential_dump|"
    r"encoded_powershell|iam_policy_admin|s3_bulk_download|impossible_travel|large_dns_txt|"
    r"createloginprofile|createpolicyversion|attachuserpolicy|createaccesskey|cve-202)"
)
MED_SIG_RE = re.compile(
    r"(?i)(sqli|xss|scan|brute|failed_auth|off_hours|policy|prompt_injection|unauthorized)"
)
PRIVILEGED_USER_RE = re.compile(r"(?i)^(root|admin|administrator|system|.*_admin|sec_ops.*|svc_.*admin.*)$")

# Data-driven suppression rules using TRUSTED fields only (no UA / free-text bypass)
DEFAULT_SUPPRESSIONS = [
    {
        "id": "SUP-001",
        "mode": "active",
        "expires": "2027-01-09",
        "reason": "Internal Kubernetes/LB healthcheck probe on /healthz from private CIDR",
        "match_rules": {"healthcheck_probe"},
        "src_cidrs": ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"],
        "outcomes": {"allowed_200", "200", "allowed"},
    },
    {
        "id": "SUP-002",
        "mode": "active",
        "expires": "2027-01-09",
        "reason": "External 404 directory scan completely blocked by WAF",
        "match_rules": {"http_404_scan"},
        "src_cidrs": ["0.0.0.0/0"],
        "outcomes": {"blocked_404", "blocked_403", "blocked"},
    },
]


def _ip_in_cidrs(ip_str: str, cidrs: List[str]) -> bool:
    if not cidrs:
        return True
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    for c in cidrs:
        try:
            if ip in ipaddress.ip_network(c, strict=False):
                return True
        except ValueError:
            continue
    return False


def _match_suppression(ev: Dict[str, Any], rules: List[Dict[str, Any]], today_iso: str) -> Optional[Dict[str, Any]]:
    if ev["injection_hits"] or ev["parse_error"]:
        return None
    r_low = ev["rule"].lower()
    out_low = ev["outcome"].lower()
    for sr in rules:
        if sr.get("mode", "active") != "active":
            continue
        if sr.get("expires") and sr["expires"] < today_iso:
            continue
        if r_low not in sr["match_rules"]:
            continue
        if sr.get("outcomes") and out_low not in sr["outcomes"]:
            continue
        if sr.get("src_cidrs") and not _ip_in_cidrs(ev["src_ip"], sr["src_cidrs"]):
            continue
        return sr
    return None


def _detect_auto_hubs(clusters: List[Dict[str, Any]], extra_hubs: Set[str]) -> Set[str]:
    peers: Dict[str, Set[str]] = defaultdict(set)
    for c in clusters:
        src = c["src_ip"]
        dst = c["dst_host"] if c["dst_host"] != "-" else c["dst_ip"]
        if src not in DEFAULT_HUB_STOP_LIST and dst not in DEFAULT_HUB_STOP_LIST:
            peers[src].add(dst)
            peers[dst].add(src)
    counts = sorted(len(v) for v in peers.values())
    p99 = counts[int(0.99 * (len(counts) - 1))] if counts else 0
    threshold = max(20, p99)
    auto_hubs = {ent for ent, ps in peers.items() if len(ps) > threshold}
    return DEFAULT_HUB_STOP_LIST | extra_hubs | auto_hubs


def _infer_tactic_stages(clusters: List[Dict[str, Any]]) -> Set[str]:
    stages: Set[str] = set()
    for c in clusters:
        txt = f"{c['rule']} {c['sample']}".lower()
        if any(k in txt for k in ("sqli", "xss", "exploit", "impossible_travel")):
            stages.add("initial_access")
        if any(k in txt for k in ("web_shell", "webshell", "/bin/sh", "powershell")):
            stages.add("execution")
        if any(k in txt for k in ("iam_policy_admin", "sudo", "privilege")):
            stages.add("privilege_escalation")
        if any(k in txt for k in ("/etc/shadow", "lsass", "credential", "stolen key")):
            stages.add("credential_access")
        if any(k in txt for k in ("lateral", "ssh key brute")):
            stages.add("lateral_movement")
        if any(k in txt for k in ("c2", "beacon", "reverse shell", "dns_txt")):
            stages.add("command_and_control")
        if any(k in txt for k in ("bulk_download", "exfil")):
            stages.add("exfiltration")
    return stages


def score_incident(inc: Dict[str, Any], ctx: Dict[str, Any], shadow_index: Dict[str, List[str]]) -> Tuple[int, Dict[str, int], List[str], str]:
    """Compute deterministic Risk Score R (0-16), veto flags, and jump-in entry (E1/E2/E3)."""
    clusters = inc["clusters"]
    crown_jewels = set(ctx.get("crown_jewels", []))
    prod_assets = set(ctx.get("prod_assets", []))
    priv_users = set(ctx.get("privileged_users", []))

    s_sev = 0
    s_sig = 0
    s_out = 0
    s_asset = 0
    s_id = 0
    any_parse_err = False
    any_priv_success = False

    for c in clusters:
        sev = c["severity"]
        if sev in ("critical", "high"):
            s_sev = max(s_sev, 2)
        elif sev == "medium":
            s_sev = max(s_sev, 1)

        sig_text = f"{c['rule']} {c['process']} {c['cmdline']} {c['dst_port']}"
        is_high_sig = bool(HIGH_SIG_RE.search(sig_text))
        is_med_sig = bool(MED_SIG_RE.search(sig_text))
        if is_high_sig:
            s_sig = max(s_sig, 3)
        elif is_med_sig:
            s_sig = max(s_sig, 1)

        out = c["outcome"].lower()
        is_success = out in ("success", "allowed", "allowed_200", "200", "alert")
        is_fail = "fail" in out
        if (is_high_sig or is_med_sig) and is_success:
            s_out = max(s_out, 2)
        elif is_fail:
            s_out = max(s_out, 1)

        if c["dst_host"] in crown_jewels or c["dst_ip"] in crown_jewels:
            s_asset = max(s_asset, 2)
        elif c["dst_host"] in prod_assets or "prod" in c["dst_host"].lower():
            s_asset = max(s_asset, 1)

        u = c["user"]
        is_priv = (u in priv_users) or bool(PRIVILEGED_USER_RE.match(u))
        if is_priv and u != "-":
            s_id = 1
            if is_success:
                any_priv_success = True

        if c["parse_error"]:
            any_parse_err = True

    sources = {c["source"] for c in clusters if c["source"] != "unknown"}
    tactics = _infer_tactic_stages(clusters)
    s_chain = (1 if len(sources) >= 2 else 0) + (1 if len(tactics) >= 2 else 0) + (1 if inc["has_causal_pivot"] else 0)

    s_inj = 2 if inc["has_injection"] else 0

    shadow_refs: List[str] = []
    for ip in inc["entities"]["ext_ips"] + inc["entities"]["int_ips"]:
        if ip in shadow_index:
            shadow_refs.extend(shadow_index[ip])
    s_shadow = 1 if shadow_refs else 0

    r_total = s_sev + s_sig + s_out + s_asset + s_id + s_chain + s_inj + s_shadow
    breakdown = {
        "sev": s_sev, "sig": s_sig, "out": s_out, "asset": s_asset,
        "id": s_id, "chain": s_chain, "inj": s_inj, "shadow": s_shadow,
    }

    vetoes: List[str] = []
    if s_sig >= 1 and s_out == 2:
        vetoes.append("SIG_WITH_SUCCESS")
    if s_asset == 2:
        vetoes.append("CROWN_JEWEL")
    if any_priv_success:
        vetoes.append("PRIV_SUCCESS")
    if inc["has_injection"]:
        vetoes.append("INJECTION")
    if any_parse_err:
        vetoes.append("PARSE_ERROR")
    if inc["oversize"]:
        vetoes.append("OVERSIZE")

    # Jump-in entry selection (Fable §2.3)
    if inc["oversize"]:
        entry = "E2"
    elif r_total >= 8 and s_chain >= 2:
        entry = "E3"
    elif r_total <= 2 and not vetoes:
        entry = "E1"
    else:
        entry = "E2"

    inc["shadow_refs"] = sorted(set(shadow_refs))
    return r_total, breakdown, vetoes, entry


def fuse_and_correlate(events: List[Dict[str, Any]], ctx: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    ctx = ctx or {}
    today_iso = date.today().isoformat()

    suppressed: List[Dict[str, Any]] = []
    shadow_index: Dict[str, List[str]] = defaultdict(list)
    active: List[Dict[str, Any]] = []
    injection_alerts: List[Dict[str, Any]] = []

    for ev in events:
        if ev["injection_hits"]:
            injection_alerts.append({"ref": ev["ref"], "hits": ev["injection_hits"]})
        sr = _match_suppression(ev, DEFAULT_SUPPRESSIONS, today_iso)
        if sr:
            suppressed.append({
                "ref": ev["ref"],
                "rule": ev["rule"],
                "suppression_id": sr["id"],
                "reason": sr["reason"],
                "expires": sr["expires"],
            })
            if ev["src_ip"] != "-":
                shadow_index[ev["src_ip"]].append(ev["ref"])
        else:
            active.append(ev)

    # Deduplicate active alerts using payload fingerprint in key
    cluster_map: Dict[Tuple[str, ...], List[Dict[str, Any]]] = defaultdict(list)
    for ev in active:
        key = (
            ev["rule"], ev["src_ip"], ev["dst_host"], ev["dst_ip"],
            ev["user"], ev["outcome"], ev["payload_fp"], str(bool(ev["injection_hits"])),
        )
        cluster_map[key].append(ev)

    clusters: List[Dict[str, Any]] = []
    for idx, items in enumerate(cluster_map.values(), start=1):
        items.sort(key=lambda x: x["epoch"] if x["epoch"] is not None else 0.0)
        first, last = items[0], items[-1]
        # Keep up to 3 representative samples (first, last, distinct payload if any)
        samples = [first]
        if last["ref"] != first["ref"]:
            samples.append(last)
        epochs = [it["epoch"] for it in items if it["epoch"] is not None]
        clusters.append({
            "cluster_id": f"C{idx:03d}",
            "count": len(items),
            "rule": first["rule"],
            "source": first["source"],
            "severity": first["severity"],
            "src_ip": first["src_ip"],
            "src_external": first["src_external"],
            "dst_host": first["dst_host"],
            "dst_ip": first["dst_ip"],
            "dst_external": first["dst_external"],
            "dst_port": first["dst_port"],
            "user": first["user"],
            "process": first["process"],
            "cmdline": first["cmdline"],
            "outcome": first["outcome"],
            "payload_fp": first["payload_fp"],
            "parse_error": any(it["parse_error"] for it in items),
            "injection_suspect": any(it["injection_hits"] for it in items),
            "first_ts": first["ts"],
            "last_ts": last["ts"],
            "min_epoch": min(epochs) if epochs else None,
            "max_epoch": max(epochs) if epochs else None,
            "refs": [it["ref"] for it in items],
            "sample": first["summary"],
            "samples": samples,
            "text_ips": sorted({ip for it in items for ip in it["text_ips"]}),
        })

    hubs = _detect_auto_hubs(clusters, set(ctx.get("hub_entities", [])))

    # Correlator v2: union-find with 2h window + causal edges only (no dst_host-only merge)
    parent = {i: i for i in range(len(clusters))}
    pivot_pairs: Set[int] = set()

    def find(x: int) -> int:
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    def union(a: int, b: int) -> None:
        ra, rb = find(a), find(b)
        if ra != rb:
            parent[rb] = ra

    def within_window(a: Dict[str, Any], b: Dict[str, Any]) -> bool:
        if a["min_epoch"] is None or b["min_epoch"] is None:
            return True
        gap = max(0.0, max(a["min_epoch"] - b["max_epoch"], b["min_epoch"] - a["max_epoch"]))
        return gap <= DEFAULT_WINDOW_SECONDS

    for i in range(len(clusters)):
        a = clusters[i]
        a_ext_ips = {ip for ip in ([a["src_ip"]] if a["src_external"] else []) + ([a["dst_ip"]] if a["dst_external"] else []) + [ip for ip in a["text_ips"] if ip not in hubs and not ip.startswith(("10.", "192.168.", "172."))]}
        a_ext_ips -= hubs
        for j in range(i + 1, len(clusters)):
            b = clusters[j]
            if not within_window(a, b):
                continue
            b_ext_ips = {ip for ip in ([b["src_ip"]] if b["src_external"] else []) + ([b["dst_ip"]] if b["dst_external"] else []) + [ip for ip in b["text_ips"] if ip not in hubs and not ip.startswith(("10.", "192.168.", "172."))]}
            b_ext_ips -= hubs

            # (a) Shared external IP (any direction)
            if a_ext_ips & b_ext_ips:
                union(i, j)
                continue
            # (b) Shared user with at least one success outcome
            if a["user"] not in hubs and a["user"] == b["user"]:
                if a["outcome"].lower() in ("success", "allowed", "allowed_200") or b["outcome"].lower() in ("success", "allowed", "allowed_200"):
                    union(i, j)
                    continue
            # (c) Causal pivot: A's dst equals B's src (or vice versa) with monotonic ts
            if a["dst_ip"] not in hubs and a["dst_ip"] == b["src_ip"] and (a["min_epoch"] is None or b["min_epoch"] is None or a["min_epoch"] <= b["max_epoch"]):
                union(i, j)
                pivot_pairs.update((i, j))
                continue
            if b["dst_ip"] not in hubs and b["dst_ip"] == a["src_ip"] and (a["min_epoch"] is None or b["min_epoch"] is None or b["min_epoch"] <= a["max_epoch"]):
                union(i, j)
                pivot_pairs.update((i, j))
                continue
            # (d) Shared non-hub internal src_ip
            if a["src_ip"] not in hubs and not a["src_external"] and a["src_ip"] == b["src_ip"]:
                union(i, j)
                continue

    grouped: Dict[int, List[int]] = defaultdict(list)
    for i in range(len(clusters)):
        grouped[find(i)].append(i)

    incidents: List[Dict[str, Any]] = []
    inc_seq = 1
    for idxs in grouped.values():
        grp = [clusters[i] for i in idxs]
        grp.sort(key=lambda x: x["first_ts"])
        has_pivot = any(i in pivot_pairs for i in idxs)
        total_lines = sum(c["count"] for c in grp)
        is_oversize = len(grp) > MAX_CLUSTERS_PER_INCIDENT or total_lines > MAX_LINES_PER_INCIDENT

        # Slice OVERSIZE incidents into chunks of <= MAX_CLUSTERS_PER_INCIDENT
        chunks = [grp[k:k + MAX_CLUSTERS_PER_INCIDENT] for k in range(0, len(grp), MAX_CLUSTERS_PER_INCIDENT)] if is_oversize else [grp]
        for ch in chunks:
            ext_ips = sorted({c["src_ip"] for c in ch if c["src_external"]} | {c["dst_ip"] for c in ch if c["dst_external"]})
            int_ips = sorted({c["src_ip"] for c in ch if not c["src_external"] and c["src_ip"] != "-"} | {c["dst_ip"] for c in ch if not c["dst_external"] and c["dst_ip"] != "-"})
            hosts = sorted({c["dst_host"] for c in ch if c["dst_host"] != "-"})
            users = sorted({c["user"] for c in ch if c["user"] != "-"})
            inc: Dict[str, Any] = {
                "incident_id": f"INC-{inc_seq:03d}",
                "cluster_count": len(ch),
                "event_count": sum(c["count"] for c in ch),
                "has_injection": any(c["injection_suspect"] for c in ch),
                "has_causal_pivot": has_pivot,
                "oversize": is_oversize,
                "entities": {"ext_ips": ext_ips, "int_ips": int_ips, "hosts": hosts, "users": users},
                "refs": [r for c in ch for r in c["refs"]],
                "clusters": ch,
            }
            r_score, breakdown, vetoes, entry = score_incident(inc, ctx, shadow_index)
            inc["risk_score"] = r_score
            inc["risk_breakdown"] = breakdown
            inc["vetoes"] = vetoes
            inc["entry_tier"] = entry
            incidents.append(inc)
            inc_seq += 1

    incidents.sort(key=lambda x: (-x["risk_score"], -x["event_count"]))
    return {
        "total_events": len(events),
        "suppressed_count": len(suppressed),
        "active_events": len(active),
        "incident_count": len(incidents),
        "hubs_excluded": sorted(hubs - DEFAULT_HUB_STOP_LIST),
        "injection_alerts": injection_alerts,
        "suppressed_audit": suppressed,
        "incidents": incidents,
    }
