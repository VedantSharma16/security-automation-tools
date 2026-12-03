"""MITRE ATT&CK coverage summary derived from rule tags.

Sigma tags are a flat list (``attack.execution``, ``attack.t1059.001``, ...)
with no explicit pairing between tactics and techniques, so tactic placement
comes from a bundled technique -> tactic table (``data/attack_techniques.json``,
a subset of Enterprise ATT&CK). Techniques missing from the table fall back
to the rule's own tactic tags, or ``unmapped`` if it has none.
"""

from __future__ import annotations

import json
from collections import defaultdict
from functools import lru_cache
from pathlib import Path

from sigmahunt.rule import SigmaRule

# Enterprise ATT&CK tactics in kill-chain order.
TACTIC_ORDER = [
    "reconnaissance", "resource_development", "initial_access", "execution", "persistence",
    "privilege_escalation", "defense_evasion", "credential_access", "discovery", "lateral_movement",
    "collection", "command_and_control", "exfiltration", "impact",
]

_TECHNIQUES_PATH = Path(__file__).parent / "data" / "attack_techniques.json"


@lru_cache(maxsize=1)
def technique_table() -> dict[str, dict]:
    return json.loads(_TECHNIQUES_PATH.read_text(encoding="utf-8"))


def technique_tactics(technique: str, rule: SigmaRule) -> list[str]:
    entry = technique_table().get(technique)
    if entry:
        return entry["tactics"]
    return rule.attack_tactics or ["unmapped"]


def attack_coverage(rules: list[SigmaRule]) -> dict:
    """Group techniques (and the rules that detect them) by tactic."""
    table = technique_table()
    tactics: dict[str, dict[str, set[str]]] = defaultdict(lambda: defaultdict(set))
    untagged = []
    for rule in rules:
        if not rule.attack_techniques:
            untagged.append(rule.id)
            continue
        for tech in rule.attack_techniques:
            for tactic in technique_tactics(tech, rule):
                tactics[tactic][tech].add(rule.id)

    ordered = [t for t in TACTIC_ORDER if t in tactics] + sorted(t for t in tactics if t not in TACTIC_ORDER)
    covered = sorted({t for r in rules for t in r.attack_techniques})
    return {
        "rules": len(rules),
        "techniques_covered": len(covered),
        "tactics_covered": [t for t in ordered if t != "unmapped"],
        "tactics_missing": [t for t in TACTIC_ORDER if t not in tactics],
        "matrix": {
            tactic: {
                tech: {"name": table.get(tech, {}).get("name", "(unknown technique)"), "rules": sorted(ids)}
                for tech, ids in sorted(tactics[tactic].items())
            }
            for tactic in ordered
        },
        "rules_without_attack_tags": sorted(untagged),
    }
