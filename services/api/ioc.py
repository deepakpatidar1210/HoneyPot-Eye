"""Source-aware IOC extraction & exports (STIX 2.1, YARA, Firewall Blocklists)."""

from __future__ import annotations

import ipaddress
import re
import uuid
from collections import Counter
from typing import Any

from db import Repository, utc_now_iso

URL_RE = re.compile(r"https?://[^\s'\"<>]+", re.I)
DOMAIN_RE = re.compile(r"\b(?:[a-z0-9-]+\.)+(?:com|net|org|ru|cn|io|top|xyz|info|biz|cc|su)\b", re.I)
BENIGN = {"example.com", "example.org", "example.net", "ubuntu.com"}


def extract_iocs(repo: Repository, source: str | None = "live_sensor") -> dict[str, Any]:
    events = repo.query_events(limit=2000, source=source, ascending=True)
    artifacts = repo.get_artifacts(source=source, limit=100)
    ips: Counter[str] = Counter()
    domains: Counter[str] = Counter()
    urls: Counter[str] = Counter()
    creds: Counter[str] = Counter()
    cmds: Counter[str] = Counter()

    for ev in events:
        ips[ev["src_ip"]] += 1
        p = ev.get("payload") or ""
        for u in URL_RE.findall(p):
            urls[u] += 1
        for d in DOMAIN_RE.findall(p):
            if d.lower() not in BENIGN:
                domains[d.lower()] += 1
        if ev.get("username") or ev.get("password"):
            creds[f"{ev.get('username','')}:{ev.get('password','')}"] += 1
        if ev.get("action") in ("command", "exploit_probe", "lateral_movement") and p.strip():
            cmds[p.strip()[:100]] += 1

    return {
        "source": source or "all",
        "generated_at": utc_now_iso(),
        "ips": [{"value": k, "count": v} for k, v in ips.most_common(100)],
        "domains": [{"value": k, "count": v} for k, v in domains.most_common(50)],
        "urls": [{"value": k, "count": v} for k, v in urls.most_common(50)],
        "file_hashes": artifacts,
        "credentials": [{"value": k, "count": v} for k, v in creds.most_common(40)],
        "commands": [{"value": k, "count": v} for k, v in cmds.most_common(30)],
    }


def export_stix(repo: Repository, source: str | None = "live_sensor") -> dict[str, Any]:
    iocs = extract_iocs(repo, source=source)
    now = utc_now_iso()
    identity_id = f"identity--{uuid.uuid5(uuid.NAMESPACE_DNS, 'sentinelnet-v2.local')}"
    objs: list[dict[str, Any]] = [
        {"type": "identity", "spec_version": "2.1", "id": identity_id, "created": now, "modified": now, "name": "SentinelNet v2 SOC", "identity_class": "system"}
    ]
    for item in iocs["ips"][:50]:
        objs.append({
            "type": "indicator", "spec_version": "2.1", "id": f"indicator--{uuid.uuid4()}",
            "created": now, "modified": now, "name": f"Attacker IP {item['value']}",
            "pattern": f"[ipv4-addr:value = '{item['value']}']", "pattern_type": "stix",
            "valid_from": now, "labels": ["malicious-activity", f"source-{iocs['source']}"],
            "created_by_ref": identity_id,
        })
    for dom in iocs["domains"][:30]:
        objs.append({
            "type": "indicator", "spec_version": "2.1", "id": f"indicator--{uuid.uuid4()}",
            "created": now, "modified": now, "name": f"Domain {dom['value']}",
            "pattern": f"[domain-name:value = '{dom['value']}']", "pattern_type": "stix",
            "valid_from": now, "labels": ["suspicious-activity"], "created_by_ref": identity_id,
        })
    return {"type": "bundle", "id": f"bundle--{uuid.uuid4()}", "spec_version": "2.1", "objects": objs}


def export_yara(repo: Repository, source: str | None = "live_sensor") -> str:
    iocs = extract_iocs(repo, source=source)
    lines = [
        "/*",
        f" * SentinelNet v2 Defensive YARA Rules (source={iocs['source']})",
        f" * Generated: {iocs['generated_at']}",
        " */",
        "",
    ]
    for idx, art in enumerate(iocs["file_hashes"][:20], 1):
        safe = re.sub(r"[^A-Za-z0-9_]", "_", art["filename"])[:24] or f"sample_{idx}"
        lines.extend([
            f"rule SNv2_{safe}_{idx} {{",
            "    meta:",
            f'        sha256 = "{art["sha256"]}"',
            f'        source = "{art["source"]}"',
            "    strings:",
            f'        $s1 = "{safe}" nocase',
            "    condition:",
            "        $s1",
            "}",
            "",
        ])
    if iocs["commands"]:
        lines.append("rule SNv2_HighFreq_Commands {")
        lines.append("    strings:")
        for i, c in enumerate(iocs["commands"][:6], 1):
            esc = c["value"].replace("\\", "\\\\").replace('"', '\\"')[:60]
            lines.append(f'        $c{i} = "{esc}" nocase')
        lines.extend(["    condition:", "        any of them", "}", ""])
    return "\n".join(lines)


def export_blocklist(repo: Repository, source: str | None = "live_sensor", fmt: str = "txt") -> str:
    iocs = extract_iocs(repo, source=source)
    ips = []
    for item in iocs["ips"]:
        try:
            if not ipaddress.ip_address(item["value"]).is_loopback:
                ips.append(item)
        except ValueError:
            pass
    if fmt == "csv":
        return "ip,count,source,action\n" + "\n".join(f"{i['value']},{i['count']},{iocs['source']},DROP" for i in ips) + "\n"
    if fmt == "iptables":
        return "\n".join([f"# SentinelNet v2 blocklist (source={iocs['source']})"] + [f"iptables -A INPUT -s {i['value']} -j DROP" for i in ips]) + "\n"
    return "\n".join([f"# SentinelNet v2 blocklist (source={iocs['source']})"] + [i["value"] for i in ips]) + "\n"
