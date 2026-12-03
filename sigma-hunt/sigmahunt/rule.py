"""Load, validate, and compile Sigma rules into fast event predicates."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterable

import yaml

from sigmahunt.condition import Node, SigmaConditionError, evaluate, parse_condition, referenced_identifiers
from sigmahunt.modifiers import SigmaModifierError, compile_field, string_predicate

LEVELS = ("informational", "low", "medium", "high", "critical")
LEVEL_RANK = {lvl: i for i, lvl in enumerate(LEVELS)}

FieldLookup = Callable[[dict, str], Any]
EventPredicate = Callable[[dict], bool]


class SigmaRuleError(ValueError):
    """Raised when a rule file is structurally invalid. Carries the source path."""

    def __init__(self, message: str, source: str | None = None):
        self.source = source
        super().__init__(f"{source}: {message}" if source else message)


def default_lookup(event: dict, name: str) -> Any:
    """Resolve ``name`` exactly, falling back to a dotted path into nested dicts."""
    if name in event:
        return event[name]
    current: Any = event
    for part in name.split("."):
        if not isinstance(current, dict) or part not in current:
            return None
        current = current[part]
    return current


def _iter_strings(value: Any) -> Iterable[str]:
    if isinstance(value, dict):
        for v in value.values():
            yield from _iter_strings(v)
    elif isinstance(value, list):
        for v in value:
            yield from _iter_strings(v)
    elif value is not None:
        yield str(value)


def _compile_keywords(values: list[Any]) -> EventPredicate:
    """Keyword searches (a bare list of strings) match anywhere in any field value."""
    preds = [string_predicate(str(v), "contains", cased=False) for v in values]

    def pred(event: dict) -> bool:
        strings = list(_iter_strings(event))
        return any(p(s) for p in preds for s in strings)

    return pred


def _compile_map(mapping: dict, lookup: FieldLookup) -> EventPredicate:
    preds = [compile_field(str(spec), values, lookup) for spec, values in mapping.items()]
    return lambda event: all(p(event) for p in preds)


def compile_search(definition: Any, lookup: FieldLookup = default_lookup) -> EventPredicate:
    """Compile one search identifier's definition.

    * ``dict``            -> every field must match (AND)
    * ``list`` of dicts   -> any map must match (OR)
    * ``list`` of scalars -> keyword search (OR) across all event values
    """
    if isinstance(definition, dict):
        if not definition:
            raise SigmaModifierError("empty search map")
        return _compile_map(definition, lookup)
    if isinstance(definition, list) and definition:
        if all(isinstance(d, dict) for d in definition):
            preds = [_compile_map(d, lookup) for d in definition]
            return lambda event: any(p(event) for p in preds)
        if not any(isinstance(d, (dict, list)) for d in definition):
            return _compile_keywords(definition)
    raise SigmaModifierError(f"unsupported search definition: {definition!r}")


@dataclass
class SigmaRule:
    """A parsed, validated, compiled Sigma rule."""

    id: str
    title: str
    level: str
    status: str
    description: str
    logsource: dict[str, str]
    tags: list[str]
    falsepositives: list[str]
    references: list[str]
    source: str
    raw: dict = field(repr=False)
    _searches: dict[str, EventPredicate] = field(repr=False, default_factory=dict)
    _conditions: list[Node] = field(repr=False, default_factory=list)

    def matches(self, event: dict) -> bool:
        return any(evaluate(c, self._searches, event) for c in self._conditions)

    @property
    def attack_techniques(self) -> list[str]:
        return [t.split(".", 1)[1].upper() for t in self.tags if _is_technique_tag(t)]

    @property
    def attack_tactics(self) -> list[str]:
        return [t.split(".", 1)[1] for t in self.tags if _is_tactic_tag(t)]


def _is_technique_tag(tag: str) -> bool:
    parts = tag.lower().split(".")
    return len(parts) >= 2 and parts[0] == "attack" and parts[1].startswith("t") and parts[1][1:].isdigit()


_TACTICS = {
    "reconnaissance", "resource_development", "initial_access", "execution", "persistence",
    "privilege_escalation", "defense_evasion", "credential_access", "discovery", "lateral_movement",
    "collection", "command_and_control", "exfiltration", "impact",
}


def _is_tactic_tag(tag: str) -> bool:
    parts = tag.lower().split(".", 1)
    return len(parts) == 2 and parts[0] == "attack" and parts[1] in _TACTICS


def _require(doc: dict, key: str, source: str) -> Any:
    if key not in doc or doc[key] in (None, ""):
        raise SigmaRuleError(f"missing required field '{key}'", source)
    return doc[key]


def parse_rule(doc: dict, source: str = "<string>", lookup: FieldLookup = default_lookup) -> SigmaRule:
    """Validate a loaded YAML document and compile it into a :class:`SigmaRule`."""
    if not isinstance(doc, dict):
        raise SigmaRuleError("rule document is not a mapping", source)
    title = _require(doc, "title", source)
    logsource = _require(doc, "logsource", source)
    detection = _require(doc, "detection", source)
    if not isinstance(logsource, dict):
        raise SigmaRuleError("'logsource' must be a mapping", source)
    if not isinstance(detection, dict):
        raise SigmaRuleError("'detection' must be a mapping", source)

    level = str(doc.get("level", "medium")).lower()
    if level not in LEVEL_RANK:
        raise SigmaRuleError(f"invalid level '{level}' (expected one of {', '.join(LEVELS)})", source)

    detection = dict(detection)
    condition = detection.pop("condition", None)
    detection.pop("timeframe", None)
    if condition is None:
        raise SigmaRuleError("detection has no 'condition'", source)
    if not detection:
        raise SigmaRuleError("detection defines no search identifiers", source)

    try:
        searches = {name: compile_search(defn, lookup) for name, defn in detection.items()}
        conditions = [parse_condition(str(c)) for c in (condition if isinstance(condition, list) else [condition])]
        used: set[str] = set()
        for c in conditions:
            used |= referenced_identifiers(c, list(searches))
    except (SigmaModifierError, SigmaConditionError) as exc:
        raise SigmaRuleError(str(exc), source) from exc

    tags = [str(t).lower() for t in doc.get("tags", []) or []]
    return SigmaRule(
        id=str(doc.get("id", "")) or Path(source).stem,
        title=str(title),
        level=level,
        status=str(doc.get("status", "experimental")),
        description=str(doc.get("description", "")).strip(),
        logsource={str(k): str(v).lower() for k, v in logsource.items()},
        tags=tags,
        falsepositives=[str(f) for f in doc.get("falsepositives", []) or []],
        references=[str(r) for r in doc.get("references", []) or []],
        source=source,
        raw=doc,
        _searches=searches,
        _conditions=conditions,
    )


def load_rule_file(path: str | Path, lookup: FieldLookup = default_lookup) -> list[SigmaRule]:
    """Load every rule document in a YAML file (multi-document files are supported)."""
    path = Path(path)
    try:
        docs = [d for d in yaml.safe_load_all(path.read_text(encoding="utf-8")) if d is not None]
    except yaml.YAMLError as exc:
        raise SigmaRuleError(f"YAML parse error: {exc}", str(path)) from exc
    if any(isinstance(d, dict) and d.get("action") for d in docs):
        raise SigmaRuleError("Sigma rule collections ('action: global') are not supported", str(path))
    return [parse_rule(d, str(path), lookup) for d in docs]


def load_rules(paths: Iterable[str | Path], lookup: FieldLookup = default_lookup) -> list[SigmaRule]:
    """Load rules from files and/or directories (``*.yml`` / ``*.yaml``, recursive)."""
    rules: list[SigmaRule] = []
    for p in paths:
        p = Path(p)
        files = sorted([*p.rglob("*.yml"), *p.rglob("*.yaml")]) if p.is_dir() else [p]
        for f in files:
            rules.extend(load_rule_file(f, lookup))
    ids = [r.id for r in rules]
    dupes = sorted({i for i in ids if ids.count(i) > 1})
    if dupes:
        raise SigmaRuleError(f"duplicate rule id(s): {', '.join(dupes)}")
    return rules
