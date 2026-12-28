"""Dynamic Sigma-style YAML detection rule engine."""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}
KILL_CHAIN_ORDER = [
    "Reconnaissance",
    "Initial Access",
    "Execution",
    "Persistence",
    "Credential Access",
    "Discovery",
    "Lateral Movement",
    "Collection",
    "Command and Control",
    "Exfiltration",
    "Impact",
]

TOOL_SIGNATURES: list[tuple[str, re.Pattern[str]]] = [
    ("Nikto", re.compile(r"\bnikto\b", re.I)),
    ("SQLmap", re.compile(r"\bsqlmap\b|union\s+all\s+select|' or '1'='1", re.I)),
    ("Nmap NSE", re.compile(r"\bnmap\b", re.I)),
    ("Metasploit", re.compile(r"metasploit|ms17-010|meterpreter", re.I)),
    ("Hydra/Medusa", re.compile(r"\bhydra\b|\bmedusa\b", re.I)),
    ("Cryptominer Bot", re.compile(r"xmrig|kinsing|stratum\+tcp|minerd|SLAVEOF", re.I)),
]


@dataclass
class DetectionRule:
    id: str
    title: str
    mitre_id: str
    tactic: str
    severity: str
    kill_chain: str
    match_actions: list[str]
    pattern: str | None
    compiled: re.Pattern[str] | None
    source_file: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "title": self.title,
            "mitre_id": self.mitre_id,
            "tactic": self.tactic,
            "severity": self.severity,
            "kill_chain": self.kill_chain,
            "match_actions": self.match_actions,
            "pattern": self.pattern or "",
            "source_file": self.source_file,
        }


class YAMLRuleEngine:
    """Loads Sigma-style YAML rules from rules/*.yml and evaluates incoming events."""

    def __init__(self, rules_dir: Path) -> None:
        self.rules_dir = rules_dir
        self.rules: list[DetectionRule] = []
        self.reload()

    def reload(self) -> int:
        loaded: list[DetectionRule] = []
        if self.rules_dir.exists():
            for path in sorted(self.rules_dir.glob("*.yml")):
                raw = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
                for item in raw.get("rules", []):
                    pat = item.get("pattern")
                    loaded.append(
                        DetectionRule(
                            id=str(item["id"]),
                            title=str(item["title"]),
                            mitre_id=str(item["mitre_id"]),
                            tactic=str(item.get("tactic", "Other")),
                            severity=str(item.get("severity", "low")).lower(),
                            kill_chain=str(item.get("kill_chain", "Reconnaissance")),
                            match_actions=[str(a) for a in item.get("match_actions", [])],
                            pattern=pat,
                            compiled=re.compile(pat, re.I) if pat else None,
                            source_file=path.name,
                        )
                    )
        self.rules = loaded
        return len(self.rules)

    def evaluate(
        self, action: str, payload: str, metadata: dict[str, Any] | None = None
    ) -> tuple[list[str], str, str, list[str], str]:
        """Return (mitre_ids, severity, kill_chain_stage, matched_rule_ids, tool_signature)."""
        meta = metadata or {}
        searchable = f"{payload or ''} {meta.get('user_agent', '')} {meta.get('scanner', '')}"

        mitre_ids: set[str] = set()
        rule_ids: list[str] = []
        highest_sev = "low"
        best_stage_idx = 0

        for rule in self.rules:
            hit = False
            if action in rule.match_actions:
                hit = True
            if rule.compiled and rule.compiled.search(searchable):
                hit = True
            if hit:
                mitre_ids.add(rule.mitre_id)
                rule_ids.append(rule.id)
                if SEVERITY_RANK.get(rule.severity, 1) > SEVERITY_RANK.get(highest_sev, 1):
                    highest_sev = rule.severity
                if rule.kill_chain in KILL_CHAIN_ORDER:
                    best_stage_idx = max(best_stage_idx, KILL_CHAIN_ORDER.index(rule.kill_chain))

        if meta.get("cryptominer_indicator"):
            mitre_ids.add("T1496")
            highest_sev = "critical"
            best_stage_idx = KILL_CHAIN_ORDER.index("Impact")
        if meta.get("share_enum"):
            mitre_ids.add("T1135")
        if meta.get("web_shell_path"):
            mitre_ids.add("T1505")
            highest_sev = "critical"

        if not mitre_ids:
            mitre_ids.add("T1595")

        tool = ""
        for name, pat in TOOL_SIGNATURES:
            if pat.search(searchable):
                tool = name
                break

        return sorted(mitre_ids), highest_sev, KILL_CHAIN_ORDER[best_stage_idx], rule_ids, tool

    def list_rules(self) -> list[dict[str, Any]]:
        return [r.to_dict() for r in self.rules]

    def technique_meta(self) -> dict[str, dict[str, str]]:
        out: dict[str, dict[str, str]] = {}
        for r in self.rules:
            out[r.mitre_id] = {"name": r.title, "tactic": r.tactic, "severity": r.severity}
        return out
