"""MITRE ATT&CK coverage analysis from rule tags."""

from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import dataclass, field

from .attack_map import lookup
from .engine import Alert
from .rules import RuleSet

_TECH_RE = re.compile(r"^attack\.(t\d{4}(?:\.\d{3})?)$")

# Tactic tag slugs in kill-chain order, as used in Sigma rule tags.
TACTICS = [
    "reconnaissance",
    "resource_development",
    "initial_access",
    "execution",
    "persistence",
    "privilege_escalation",
    "defense_evasion",
    "credential_access",
    "discovery",
    "lateral_movement",
    "collection",
    "command_and_control",
    "exfiltration",
    "impact",
]


def techniques(tags: list[str]) -> list[str]:
    return [m.group(1).upper() for t in tags if (m := _TECH_RE.match(t))]


def tactics(tags: list[str]) -> list[str]:
    slugs = {t.removeprefix("attack.").replace("-", "_") for t in tags if t.startswith("attack.")}
    return [t for t in TACTICS if t in slugs]


@dataclass
class Coverage:
    by_tactic: dict[str, dict[str, list[str]]] = field(default_factory=dict)  # tactic -> technique -> rule titles
    untagged: list[str] = field(default_factory=list)
    fired: dict[str, int] = field(default_factory=dict)  # technique -> alert count
    names: dict[str, str] = field(default_factory=dict)  # technique -> ATT&CK name (when known)

    @property
    def technique_count(self) -> int:
        return len({t for techs in self.by_tactic.values() for t in techs})

    @property
    def gaps(self) -> list[str]:
        return [t for t in TACTICS if t not in self.by_tactic]

    def to_dict(self) -> dict:
        return {
            "tactics_covered": len(self.by_tactic),
            "techniques_covered": self.technique_count,
            "by_tactic": self.by_tactic,
            "tactic_gaps": self.gaps,
            "untagged_rules": self.untagged,
            "alerts_by_technique": self.fired,
            "technique_names": self.names,
        }


def place_technique(tech: str, rule_tactics: list[str]) -> list[str]:
    """Pick the tactic column(s) a technique belongs in for a given rule.

    Known techniques go under the tactics ATT&CK assigns them, narrowed to
    the ones the rule itself is tagged with when they overlap (so T1078
    tagged ``initial_access`` is not also listed under persistence).
    Unknown techniques fall back to the rule's own tactic tags.
    """
    known = lookup(tech)
    if known is None:
        return rule_tactics or ["unmapped_tactic"]
    overlap = [t for t in known[1] if t in rule_tactics]
    return overlap or list(known[1])


def build_coverage(ruleset: RuleSet, alerts: list[Alert] | None = None) -> Coverage:
    cov: dict[str, dict[str, list[str]]] = defaultdict(lambda: defaultdict(list))
    names: dict[str, str] = {}
    untagged = []
    for rule in [*ruleset.rules, *ruleset.correlations]:
        techs, tacs = techniques(rule.tags), tactics(rule.tags)
        if not techs and not tacs:
            untagged.append(rule.title)
            continue
        if not techs:
            for tac in tacs:
                cov[tac]["(tactic only)"].append(rule.title)
        for tech in techs:
            if (known := lookup(tech)) is not None:
                names[tech] = known[0]
            for tac in place_technique(tech, tacs):
                cov[tac][tech].append(rule.title)
    fired: dict[str, int] = defaultdict(int)
    for a in alerts or []:
        for tech in techniques(a.tags):
            fired[tech] += 1
    ordered = {t: dict(sorted(cov[t].items())) for t in [*TACTICS, "unmapped_tactic"] if t in cov}
    return Coverage(ordered, untagged, dict(sorted(fired.items())), dict(sorted(names.items())))
