"""Loading and validating Sigma detection rules and correlation rules."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import timedelta
from pathlib import Path
from typing import Any, Iterable

import yaml

from .condition import Node, Or, parse_condition
from .errors import RuleError
from .matcher import Selection, get_field, stringify

LEVELS = ["informational", "low", "medium", "high", "critical"]
LEVEL_RANK = {name: i for i, name in enumerate(LEVELS)}

CORRELATION_TYPES = {"event_count", "value_count", "temporal"}
_TIMESPAN_RE = re.compile(r"^(\d+)([smhd])$")
_TIMESPAN_UNITS = {"s": "seconds", "m": "minutes", "h": "hours", "d": "days"}


def parse_timespan(text: str) -> timedelta:
    m = _TIMESPAN_RE.match(str(text).strip())
    if not m:
        raise RuleError(f"invalid timespan {text!r} (expected e.g. 30s, 5m, 1h, 1d)")
    return timedelta(**{_TIMESPAN_UNITS[m.group(2)]: int(m.group(1))})


def _common(doc: dict, source: str) -> dict:
    title = doc.get("title")
    if not title:
        raise RuleError(f"{source}: rule has no 'title'")
    level = str(doc.get("level", "medium")).lower()
    if level not in LEVEL_RANK:
        raise RuleError(f"{source}: unknown level '{level}' (expected one of {LEVELS})")
    tags = doc.get("tags") or []
    if not isinstance(tags, list):
        raise RuleError(f"{source}: 'tags' must be a list")
    return {
        "id": str(doc.get("id") or title),
        "name": doc.get("name"),
        "title": title,
        "level": level,
        "tags": [str(t).lower() for t in tags],
        "description": doc.get("description", ""),
        "source": source,
    }


@dataclass
class Rule:
    """A single-event Sigma detection rule."""

    id: str
    title: str
    level: str
    tags: list[str]
    logsource: dict[str, str]
    selections: dict[str, Selection]
    condition: Node
    name: str | None = None
    description: str = ""
    falsepositives: list[str] = field(default_factory=list)
    fields: list[str] = field(default_factory=list)
    tests: dict[str, list[dict]] = field(default_factory=dict)
    source: str = "<memory>"

    @classmethod
    def from_dict(cls, doc: dict, source: str = "<memory>") -> "Rule":
        meta = _common(doc, source)
        detection = doc.get("detection")
        if not isinstance(detection, dict) or "condition" not in detection:
            raise RuleError(f"{source}: rule needs a 'detection' block with a 'condition'")
        items = {k: v for k, v in detection.items() if k not in {"condition", "timeframe"}}
        if not items:
            raise RuleError(f"{source}: 'detection' defines no selections")
        try:
            selections = {name: Selection.parse(name, body) for name, body in items.items()}
            raw_cond = detection["condition"]
            conds = raw_cond if isinstance(raw_cond, list) else [raw_cond]
            names = list(selections)
            nodes = [parse_condition(str(c), names) for c in conds]
        except RuleError as exc:
            raise RuleError(f"{source}: {exc}") from None
        logsource = {str(k).lower(): str(v).lower() for k, v in (doc.get("logsource") or {}).items()}
        tests = doc.get("tests") or {}
        if not isinstance(tests, dict) or not set(tests) <= {"match", "no_match"}:
            raise RuleError(f"{source}: 'tests' must be a map with 'match' and/or 'no_match' lists")
        return cls(
            logsource=logsource,
            selections=selections,
            condition=nodes[0] if len(nodes) == 1 else Or(tuple(nodes)),
            falsepositives=list(doc.get("falsepositives") or []),
            fields=list(doc.get("fields") or []),
            tests={k: list(v or []) for k, v in tests.items()},
            **meta,
        )

    def applies_to(self, event: dict) -> bool:
        """Logsource gate: every logsource key both sides define must agree."""
        ev_src = event.get("logsource")
        if not isinstance(ev_src, dict):
            return True
        for key, want in self.logsource.items():
            have = ev_src.get(key)
            if have is not None and str(have).lower() != want:
                return False
        return True

    def matches(self, event: dict) -> bool:
        if not self.applies_to(event):
            return False
        cache: dict[str, bool] = {}

        def lookup(name: str) -> bool:
            if name not in cache:
                cache[name] = self.selections[name].matches(event)
            return cache[name]

        return self.condition.evaluate(lookup)

    @property
    def references(self) -> set[str]:
        return {self.id, self.title} | ({self.name} if self.name else set())


@dataclass
class CorrelationRule:
    """A Sigma v2 correlation rule aggregating matches of other rules."""

    id: str
    title: str
    level: str
    tags: list[str]
    type: str
    rules: list[str]
    group_by: list[str]
    timespan: timedelta
    threshold: int
    operator: str
    value_field: str | None = None
    name: str | None = None
    description: str = ""
    source: str = "<memory>"

    @classmethod
    def from_dict(cls, doc: dict, source: str = "<memory>") -> "CorrelationRule":
        meta = _common(doc, source)
        corr = doc["correlation"]
        if not isinstance(corr, dict):
            raise RuleError(f"{source}: 'correlation' must be a map")
        ctype = corr.get("type")
        if ctype not in CORRELATION_TYPES:
            raise RuleError(f"{source}: correlation type must be one of {sorted(CORRELATION_TYPES)}")
        rules = corr.get("rules") or []
        if isinstance(rules, str):
            rules = [rules]
        if not rules:
            raise RuleError(f"{source}: correlation must reference at least one rule")
        if ctype == "temporal" and len(rules) < 2:
            raise RuleError(f"{source}: temporal correlation needs at least two rules")
        group_by = corr.get("group-by") or []
        if isinstance(group_by, str):
            group_by = [group_by]
        if "timespan" not in corr:
            raise RuleError(f"{source}: correlation needs a 'timespan'")
        timespan = parse_timespan(corr["timespan"])

        cond = corr.get("condition") or {}
        value_field = None
        if ctype == "temporal":
            operator, threshold = "gte", len(rules)
        else:
            if not isinstance(cond, dict):
                raise RuleError(f"{source}: correlation 'condition' must be a map")
            value_field = cond.get("field")
            ops = [k for k in cond if k != "field"]
            if len(ops) != 1 or ops[0] not in {"gt", "gte"}:
                raise RuleError(f"{source}: condition needs exactly one of 'gt' / 'gte'")
            operator = ops[0]
            try:
                threshold = int(cond[operator])
            except (TypeError, ValueError):
                raise RuleError(f"{source}: condition threshold must be an integer") from None
            if ctype == "value_count" and not value_field:
                raise RuleError(f"{source}: value_count needs 'condition.field'")
        return cls(
            type=ctype,
            rules=[str(r) for r in rules],
            group_by=[str(g) for g in group_by],
            timespan=timespan,
            threshold=threshold,
            operator=operator,
            value_field=value_field,
            **meta,
        )

    def satisfied(self, count: int) -> bool:
        return count > self.threshold if self.operator == "gt" else count >= self.threshold

    def group_key(self, event: dict) -> tuple[str, ...]:
        out = []
        for g in self.group_by:
            v = get_field(event, g)
            out.append(stringify(v) if isinstance(v, (str, int, float, bool)) else "")
        return tuple(out)


@dataclass
class RuleSet:
    rules: list[Rule] = field(default_factory=list)
    correlations: list[CorrelationRule] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    def resolve(self, ref: str) -> Rule | None:
        for r in self.rules:
            if ref in r.references:
                return r
        return None

    def validate_references(self) -> None:
        for corr in self.correlations:
            for ref in corr.rules:
                if self.resolve(ref) is None:
                    self.errors.append(f"{corr.source}: correlation references unknown rule '{ref}'")
        self.correlations = [c for c in self.correlations if all(self.resolve(r) for r in c.rules)]


def parse_documents(docs: Iterable[Any], source: str, ruleset: RuleSet) -> None:
    for i, doc in enumerate(docs):
        if doc is None:
            continue
        where = source if i == 0 else f"{source}#{i}"
        try:
            if not isinstance(doc, dict):
                raise RuleError(f"{where}: YAML document is not a map")
            if "correlation" in doc:
                ruleset.correlations.append(CorrelationRule.from_dict(doc, where))
            else:
                ruleset.rules.append(Rule.from_dict(doc, where))
        except RuleError as exc:
            ruleset.errors.append(str(exc))


def load_rules(paths: Iterable[str | Path]) -> RuleSet:
    """Load every ``*.yml`` / ``*.yaml`` under the given files/directories.

    Malformed rules are collected in ``RuleSet.errors`` rather than aborting
    the load, so one broken rule never blinds the whole ruleset.
    """
    ruleset = RuleSet()
    files: list[Path] = []
    for p in map(Path, paths):
        if p.is_dir():
            files.extend(sorted(x for x in p.rglob("*") if x.suffix in {".yml", ".yaml"}))
        elif p.exists():
            files.append(p)
        else:
            ruleset.errors.append(f"{p}: no such file or directory")
    for f in files:
        try:
            docs = list(yaml.safe_load_all(f.read_text(encoding="utf-8")))
        except yaml.YAMLError as exc:
            ruleset.errors.append(f"{f}: invalid YAML: {exc}")
            continue
        parse_documents(docs, str(f), ruleset)
    ruleset.validate_references()
    return ruleset
