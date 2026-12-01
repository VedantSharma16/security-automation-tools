"""Field-level matching for Sigma detection items.

Implements the subset of Sigma value semantics that real-world rules rely on:

* plain values are case-insensitive globs (``*`` / ``?``, ``\\`` escapes)
* lists of values are OR'd; the ``all`` modifier turns them into AND
* modifiers: ``contains``, ``startswith``, ``endswith``, ``re`` (with ``i``,
  ``m``, ``s`` flags), ``cidr``, ``gt``/``gte``/``lt``/``lte``, ``exists``,
  ``cased``, ``all``
* ``null`` matches a missing or empty field
* keyword (field-less) lists do a case-insensitive substring search across
  every string value in the event
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from functools import lru_cache
from typing import Any, Callable, Iterable

from .errors import RuleError

_TRANSFORMS = {"contains", "startswith", "endswith"}
_NUMERIC = {"gt", "gte", "lt", "lte"}
_RE_FLAGS = {"i": re.IGNORECASE, "m": re.MULTILINE, "s": re.DOTALL}
KNOWN_MODIFIERS = _TRANSFORMS | _NUMERIC | {"re", "cidr", "exists", "cased", "all"} | set(_RE_FLAGS)

_MISSING = object()
MISSING = _MISSING  # public sentinel for "field not present"


def glob_to_regex(value: str) -> str:
    """Translate a Sigma wildcard string into an anchored regex body."""
    out: list[str] = []
    i = 0
    while i < len(value):
        ch = value[i]
        if ch == "\\" and i + 1 < len(value) and value[i + 1] in "*?\\":
            out.append(re.escape(value[i + 1]))
            i += 2
            continue
        if ch == "*":
            out.append(".*")
        elif ch == "?":
            out.append(".")
        else:
            out.append(re.escape(ch))
        i += 1
    return "".join(out)


@lru_cache(maxsize=4096)
def _compile(pattern: str, flags: int) -> re.Pattern[str]:
    return re.compile(pattern, flags)


def stringify(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value)


def get_field(event: dict, name: str) -> Any:
    """Look up ``name`` exactly, then as a dotted path into nested dicts."""
    if name in event:
        return event[name]
    cur: Any = event
    for part in name.split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return _MISSING
    return cur


def _iter_values(value: Any) -> Iterable[Any]:
    if isinstance(value, (list, tuple)):
        yield from value
    else:
        yield value


def _iter_strings(obj: Any) -> Iterable[str]:
    if isinstance(obj, dict):
        for v in obj.values():
            yield from _iter_strings(v)
    elif isinstance(obj, (list, tuple)):
        for v in obj:
            yield from _iter_strings(v)
    elif obj is not None:
        yield stringify(obj)


Predicate = Callable[[Any], bool]


def _value_predicate(expected: Any, modifiers: list[str]) -> Predicate:
    """Build a predicate testing a single event value against one rule value."""
    mods = set(modifiers)

    if "exists" in mods:
        want = bool(expected)
        return lambda actual: (actual is not _MISSING and actual is not None) == want

    if expected is None:
        return lambda actual: actual is _MISSING or actual is None or actual == ""

    numeric = mods & _NUMERIC
    if numeric:
        op = numeric.pop()
        try:
            limit = float(expected)
        except (TypeError, ValueError) as exc:
            raise RuleError(f"modifier '{op}' needs a numeric value, got {expected!r}") from exc
        cmp = {
            "gt": lambda a: a > limit,
            "gte": lambda a: a >= limit,
            "lt": lambda a: a < limit,
            "lte": lambda a: a <= limit,
        }[op]

        def numeric_pred(actual: Any) -> bool:
            try:
                return cmp(float(actual))
            except (TypeError, ValueError):
                return False

        return numeric_pred

    if "cidr" in mods:
        try:
            net = ipaddress.ip_network(str(expected), strict=False)
        except ValueError as exc:
            raise RuleError(f"invalid CIDR {expected!r}") from exc

        def cidr_pred(actual: Any) -> bool:
            try:
                return ipaddress.ip_address(str(actual)) in net
            except ValueError:
                return False

        return cidr_pred

    if "re" in mods:
        flags = 0
        for flag, bit in _RE_FLAGS.items():
            if flag in mods:
                flags |= bit
        try:
            rx = _compile(str(expected), flags)
        except re.error as exc:
            raise RuleError(f"invalid regex {expected!r}: {exc}") from exc
        return lambda actual: actual is not _MISSING and actual is not None and rx.search(stringify(actual)) is not None

    text = stringify(expected)
    if isinstance(expected, str):
        body = glob_to_regex(text)
    else:
        body = re.escape(text)
    if "contains" in mods:
        body = f".*{body}.*"
    elif "startswith" in mods:
        body = f"{body}.*"
    elif "endswith" in mods:
        body = f".*{body}"
    flags = re.DOTALL if "cased" in mods else re.DOTALL | re.IGNORECASE
    rx = _compile(f"^(?:{body})$", flags)
    return lambda actual: actual is not _MISSING and actual is not None and rx.match(stringify(actual)) is not None


@dataclass
class FieldMatcher:
    """One ``Field|mod1|mod2: value(s)`` entry from a selection map."""

    field_name: str
    modifiers: list[str]
    predicates: list[Predicate] = field(repr=False)
    match_all: bool = False

    @classmethod
    def parse(cls, key: str, value: Any) -> "FieldMatcher":
        name, *mods = key.split("|")
        unknown = [m for m in mods if m not in KNOWN_MODIFIERS]
        if unknown:
            raise RuleError(f"unsupported modifier(s) {unknown} on field '{name}'")
        if sum(m in _TRANSFORMS for m in mods) > 1:
            raise RuleError(f"conflicting modifiers {mods} on field '{name}'")
        values = value if isinstance(value, list) else [value]
        if not values:
            raise RuleError(f"field '{name}' has an empty value list")
        preds = [_value_predicate(v, mods) for v in values]
        return cls(name, mods, preds, match_all="all" in mods)

    def matches(self, event: dict) -> bool:
        actual = get_field(event, self.field_name)
        candidates = list(_iter_values(actual)) if actual is not _MISSING else [_MISSING]
        if not candidates:
            candidates = [None]

        def hit(pred: Predicate) -> bool:
            return any(pred(c) for c in candidates)

        if self.match_all:
            return all(hit(p) for p in self.predicates)
        return any(hit(p) for p in self.predicates)


@dataclass
class Selection:
    """A named detection item: map (AND of fields), list of maps (OR), or keywords."""

    name: str
    groups: list[list[FieldMatcher]] = field(default_factory=list)
    keywords: list[Predicate] = field(default_factory=list, repr=False)

    @classmethod
    def parse(cls, name: str, body: Any) -> "Selection":
        if isinstance(body, dict):
            return cls(name, groups=[[FieldMatcher.parse(k, v) for k, v in body.items()]])
        if isinstance(body, list) and body and all(isinstance(b, dict) for b in body):
            return cls(name, groups=[[FieldMatcher.parse(k, v) for k, v in b.items()] for b in body])
        if isinstance(body, list) and body and all(not isinstance(b, (dict, list)) for b in body):
            return cls(name, keywords=[_value_predicate(k, ["contains"]) for k in body])
        if isinstance(body, (str, int)):
            return cls(name, keywords=[_value_predicate(body, ["contains"])])
        raise RuleError(f"detection item '{name}' must be a map, list of maps, or keyword list")

    def matches(self, event: dict) -> bool:
        if self.keywords:
            strings = list(_iter_strings(event))
            return any(pred(s) for pred in self.keywords for s in strings)
        return any(all(fm.matches(event) for fm in group) for group in self.groups)
