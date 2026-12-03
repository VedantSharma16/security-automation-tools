"""Run compiled Sigma rules over a stream of events and emit alerts."""

from __future__ import annotations

import json
from collections import Counter
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Iterable, Iterator

import yaml

from sigmahunt.rule import LEVEL_RANK, FieldLookup, SigmaRule, default_lookup

# Sysmon / Windows event IDs -> Sigma logsource. Used only when an event does
# not carry an explicit ``logsource`` object.
_SYSMON_CATEGORIES = {
    1: "process_creation",
    3: "network_connection",
    7: "image_load",
    10: "process_access",
    11: "file_event",
    12: "registry_event",
    13: "registry_set",
    22: "dns_query",
}
_SECURITY_SERVICES = {"security": "security", "system": "system"}


def infer_logsource(event: dict) -> dict[str, str] | None:
    """Best-effort Sigma logsource for an event, or ``None`` if unknown.

    Precedence: an explicit ``logsource`` object on the event; then Windows
    ``Channel`` + ``EventID`` (Sysmon categories, Security/System services);
    otherwise unknown. Unknown events are evaluated against every rule.
    """
    explicit = event.get("logsource")
    if isinstance(explicit, dict):
        return {str(k): str(v).lower() for k, v in explicit.items()}

    channel = str(event.get("Channel", "")).lower()
    try:
        event_id = int(event.get("EventID"))
    except (TypeError, ValueError):
        event_id = None

    if "sysmon" in channel and event_id in _SYSMON_CATEGORIES:
        return {"product": "windows", "category": _SYSMON_CATEGORIES[event_id]}
    if channel in _SECURITY_SERVICES:
        return {"product": "windows", "service": _SECURITY_SERVICES[channel]}
    return None


def logsource_matches(rule_ls: dict[str, str], event_ls: dict[str, str] | None) -> bool:
    """A rule applies when every logsource key both sides define agrees."""
    if event_ls is None:
        return True
    return all(event_ls[k] == v for k, v in rule_ls.items() if k in ("product", "category", "service") and k in event_ls)


def load_field_mapping(path: str | Path) -> dict[str, str]:
    """Load a ``{SigmaField: event.field.path}`` mapping (e.g. Sysmon names -> ECS)."""
    data = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
    mapping = data.get("field_mappings", data) if isinstance(data, dict) else data
    if not isinstance(mapping, dict):
        raise ValueError(f"{path}: field mapping must be a mapping of Sigma field -> event field")
    return {str(k): str(v) for k, v in mapping.items()}


def mapped_lookup(mapping: dict[str, str]) -> FieldLookup:
    """Build a lookup that tries the mapped field first, then the original Sigma name."""
    def lookup(event: dict, name: str) -> Any:
        if name in mapping:
            value = default_lookup(event, mapping[name])
            if value is not None:
                return value
        return default_lookup(event, name)
    return lookup


@dataclass
class Alert:
    rule_id: str
    rule_title: str
    level: str
    tags: list[str]
    attack_techniques: list[str]
    event_index: int
    event: dict

    def to_dict(self) -> dict:
        return asdict(self)


def read_events(path: str | Path) -> Iterator[dict]:
    """Yield events from a JSON Lines file, or a JSON array file. Blank lines are skipped."""
    text = Path(path).read_text(encoding="utf-8")
    stripped = text.lstrip()
    if stripped.startswith("["):
        data = json.loads(stripped)
        for i, item in enumerate(data):
            if not isinstance(item, dict):
                raise ValueError(f"{path}: element {i} is not a JSON object")
            yield item
        return
    for lineno, line in enumerate(text.splitlines(), start=1):
        if not line.strip():
            continue
        try:
            item = json.loads(line)
        except json.JSONDecodeError as exc:
            raise ValueError(f"{path}:{lineno}: invalid JSON ({exc.msg})") from exc
        if not isinstance(item, dict):
            raise ValueError(f"{path}:{lineno}: line is not a JSON object")
        yield item


class DetectionEngine:
    def __init__(self, rules: list[SigmaRule], min_level: str = "informational"):
        self.min_rank = LEVEL_RANK[min_level]
        self.rules = [r for r in rules if LEVEL_RANK[r.level] >= self.min_rank]

    def match_event(self, event: dict, index: int = 0) -> list[Alert]:
        event_ls = infer_logsource(event)
        alerts = []
        for rule in self.rules:
            if logsource_matches(rule.logsource, event_ls) and rule.matches(event):
                alerts.append(Alert(rule.id, rule.title, rule.level, rule.tags, rule.attack_techniques, index, event))
        return alerts

    def scan(self, events: Iterable[dict]) -> list[Alert]:
        alerts: list[Alert] = []
        for i, event in enumerate(events):
            alerts.extend(self.match_event(event, i))
        return alerts


def summarize(alerts: list[Alert], events_scanned: int) -> dict:
    by_level = Counter(a.level for a in alerts)
    by_rule = Counter((a.rule_id, a.rule_title, a.level) for a in alerts)
    techniques = sorted({t for a in alerts for t in a.attack_techniques})
    highest = max((a.level for a in alerts), key=LEVEL_RANK.__getitem__, default=None)
    return {
        "events_scanned": events_scanned,
        "alert_count": len(alerts),
        "highest_level": highest,
        "by_level": {lvl: by_level[lvl] for lvl in reversed(list(LEVEL_RANK)) if by_level[lvl]},
        "by_rule": [
            {"rule_id": rid, "title": title, "level": lvl, "hits": n}
            for (rid, title, lvl), n in sorted(by_rule.items(), key=lambda kv: (-LEVEL_RANK[kv[0][2]], -kv[1]))
        ],
        "attack_techniques": techniques,
    }
