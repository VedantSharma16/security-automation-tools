"""Run a RuleSet over an event stream and produce alerts."""

from __future__ import annotations

import json
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable, Iterator

from .matcher import MISSING, get_field, stringify
from .rules import LEVEL_RANK, CorrelationRule, Rule, RuleSet

DEFAULT_TIME_FIELDS = ("timestamp", "@timestamp", "UtcTime", "TimeCreated", "time")


@dataclass
class Alert:
    rule_id: str
    title: str
    level: str
    tags: list[str]
    kind: str  # "detection" or "correlation"
    timestamp: str | None
    events: list[dict] = field(default_factory=list)
    group: dict[str, str] = field(default_factory=dict)
    detail: str = ""

    def to_dict(self) -> dict:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "level": self.level,
            "tags": self.tags,
            "kind": self.kind,
            "timestamp": self.timestamp,
            "group": self.group,
            "detail": self.detail,
            "event_count": len(self.events),
            "events": self.events,
        }


def read_jsonl(path: str | Path) -> Iterator[dict]:
    """Yield events from a JSON Lines file, skipping blanks; raise on bad lines."""
    with open(path, encoding="utf-8") as fh:
        for lineno, line in enumerate(fh, 1):
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValueError(f"{path}:{lineno}: invalid JSON: {exc.msg}") from None
            if not isinstance(obj, dict):
                raise ValueError(f"{path}:{lineno}: each line must be a JSON object")
            yield obj


def parse_time(value: object) -> datetime | None:
    if isinstance(value, (int, float)):
        return datetime.fromtimestamp(float(value), tz=timezone.utc)
    if not isinstance(value, str) or not value:
        return None
    text = value.strip().replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def event_time(event: dict, time_fields: Iterable[str] = DEFAULT_TIME_FIELDS) -> datetime | None:
    for f in time_fields:
        dt = parse_time(get_field(event, f))
        if dt is not None:
            return dt
    return None


class Engine:
    def __init__(self, ruleset: RuleSet, time_fields: Iterable[str] = DEFAULT_TIME_FIELDS):
        self.ruleset = ruleset
        self.time_fields = tuple(time_fields)

    def _ts(self, event: dict) -> str | None:
        dt = event_time(event, self.time_fields)
        return dt.isoformat() if dt else None

    def scan(self, events: Iterable[dict], min_level: str = "informational") -> list[Alert]:
        floor = LEVEL_RANK[min_level]
        events = list(events)
        alerts: list[Alert] = []
        # rule id -> list of matching events (needed by correlations even for low-level rules)
        hits: dict[str, list[dict]] = defaultdict(list)

        for ev in events:
            for rule in self.ruleset.rules:
                if rule.matches(ev):
                    hits[rule.id].append(ev)
                    if LEVEL_RANK[rule.level] >= floor:
                        alerts.append(self._detection_alert(rule, ev))

        for corr in self.ruleset.correlations:
            if LEVEL_RANK[corr.level] < floor:
                continue
            alerts.extend(self.correlate(corr, hits))

        alerts.sort(key=lambda a: (a.timestamp or "", -LEVEL_RANK[a.level]))
        return alerts

    def _detection_alert(self, rule: Rule, ev: dict) -> Alert:
        shown = {f: get_field(ev, f) for f in rule.fields}
        detail = ", ".join(f"{k}={stringify(v)}" for k, v in shown.items() if v is not MISSING and v is not None)
        return Alert(rule.id, rule.title, rule.level, rule.tags, "detection", self._ts(ev), [ev], detail=detail)

    # -- correlation --------------------------------------------------------

    def correlate(self, corr: CorrelationRule, hits: dict[str, list[dict]]) -> list[Alert]:
        """Sliding-window correlation per group-by key.

        Windows are non-overlapping once they fire: after an alert, the
        window restarts at the next event so one burst produces one alert.
        Events without a parseable timestamp are ignored for correlation.
        """
        tagged: list[tuple[datetime, str, dict]] = []
        seen: set[int] = set()
        for ref in corr.rules:
            rule = self.ruleset.resolve(ref)
            assert rule is not None  # validated at load time
            for ev in hits.get(rule.id, []):
                # An event matched by two referenced rules counts once for
                # event/value counting; temporal needs it under both rules.
                if corr.type != "temporal":
                    if id(ev) in seen:
                        continue
                    seen.add(id(ev))
                dt = event_time(ev, self.time_fields)
                if dt is not None:
                    tagged.append((dt, rule.id, ev))
        tagged.sort(key=lambda t: t[0])

        groups: dict[tuple[str, ...], list[tuple[datetime, str, dict]]] = defaultdict(list)
        for item in tagged:
            groups[corr.group_key(item[2])].append(item)

        alerts = []
        for key, items in groups.items():
            alerts.extend(self._window(corr, key, items))
        return alerts

    def _window(self, corr: CorrelationRule, key: tuple[str, ...], items: list) -> list[Alert]:
        alerts = []
        start = 0
        rule_counts: Counter[str] = Counter()
        values: Counter[str] = Counter()
        for end, (t_end, rid, ev) in enumerate(items):
            rule_counts[rid] += 1
            if corr.value_field:
                values[stringify(get_field(ev, corr.value_field))] += 1
            while items[start][0] < t_end - corr.timespan:
                _, old_rid, old_ev = items[start]
                rule_counts[old_rid] -= 1
                if corr.value_field:
                    v = stringify(get_field(old_ev, corr.value_field))
                    values[v] -= 1
                    if values[v] == 0:
                        del values[v]
                start += 1

            if corr.type == "event_count":
                measure = end - start + 1
            elif corr.type == "value_count":
                measure = len(values)
            else:  # temporal: number of distinct referenced rules seen
                measure = sum(1 for r in corr.rules if rule_counts[self.ruleset.resolve(r).id] > 0)

            if corr.satisfied(measure):
                window = [e for _, _, e in items[start : end + 1]]
                alerts.append(
                    Alert(
                        corr.id,
                        corr.title,
                        corr.level,
                        corr.tags,
                        "correlation",
                        t_end.isoformat(),
                        window,
                        group=dict(zip(corr.group_by, key)),
                        detail=self._describe(corr, measure, items[start][0], t_end),
                    )
                )
                start = end + 1
                rule_counts.clear()
                values.clear()
        return alerts

    @staticmethod
    def _describe(corr: CorrelationRule, measure: int, t0: datetime, t1: datetime) -> str:
        span = int((t1 - t0).total_seconds())
        if corr.type == "event_count":
            return f"{measure} matching events in {span}s (threshold {corr.operator} {corr.threshold})"
        if corr.type == "value_count":
            return f"{measure} distinct {corr.value_field} values in {span}s (threshold {corr.operator} {corr.threshold})"
        return f"all {len(corr.rules)} correlated rules fired within {span}s"
