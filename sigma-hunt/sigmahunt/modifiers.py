"""Compile a single Sigma detection field (``Field|mod1|mod2: values``) into a predicate.

Sigma value semantics implemented here:

* Plain string values are matched **case-insensitively** against the whole
  field value, with ``*`` (any run of characters) and ``?`` (one character)
  wildcards. ``\\*``, ``\\?`` and ``\\\\`` escape them.
* A list of values is OR'ed, unless the ``all`` modifier is present.
* ``null`` matches a missing field or a field whose value is null.
* If the event field holds a list, the item matches when any element matches.

Supported modifiers
-------------------
Transformations (applied to the rule value, in order):
    ``wide`` / ``utf16le``, ``utf16be``, ``base64``, ``base64offset``, ``windash``
Match types (at most one):
    ``contains``, ``startswith``, ``endswith``, ``re``, ``cidr``, ``exists``,
    ``gt``, ``gte``, ``lt``, ``lte``
Flags:
    ``all`` (AND the values), ``cased`` (case-sensitive), ``i`` / ``m`` / ``s``
    (regex flags, only with ``re``)
"""

from __future__ import annotations

import base64
import ipaddress
import re
from typing import Any, Callable, Iterable

Predicate = Callable[[Any], bool]

TRANSFORM_MODIFIERS = {"wide", "utf16le", "utf16be", "base64", "base64offset", "windash"}
MATCH_MODIFIERS = {"contains", "startswith", "endswith", "re", "cidr", "exists", "gt", "gte", "lt", "lte"}
FLAG_MODIFIERS = {"all", "cased", "i", "m", "s"}
KNOWN_MODIFIERS = TRANSFORM_MODIFIERS | MATCH_MODIFIERS | FLAG_MODIFIERS

# Dash-like characters that Windows command-line parsers accept for flags.
_WINDASH_CHARS = ("-", "/", "–", "—", "―")


class SigmaModifierError(ValueError):
    """Raised for unknown, conflicting, or misapplied modifiers."""


# --------------------------------------------------------------------------- #
# Value transformations
# --------------------------------------------------------------------------- #

def _base64offset_variants(raw: bytes) -> list[str]:
    """Return the three base64 fragments that ``raw`` produces at any byte offset.

    When attacker-controlled data is base64-encoded inside a larger blob, the
    encoded form of a substring depends on its alignment modulo 3. Encoding the
    value with 0, 1 and 2 bytes of padding and stripping the unstable edge
    characters yields fragments that will appear verbatim regardless of
    alignment (same algorithm as the reference pySigma implementation).
    """
    start_offsets = (0, 2, 3)
    end_offsets = (None, -3, -2)
    variants = []
    for i in range(3):
        encoded = base64.b64encode(b" " * i + raw)
        variants.append(encoded[start_offsets[i]: end_offsets[(len(raw) + i) % 3]].decode())
    return variants


def _windash_variants(value: str) -> list[str]:
    """Expand every flag-like dash/slash at a word boundary into all windash forms."""
    pattern = re.compile(r"(^|\s)[-/–—―]")
    positions = [m.end() - 1 for m in pattern.finditer(value)]
    if not positions:
        return [value]
    variants = [value]
    for pos in positions:
        variants = [v[:pos] + ch + v[pos + 1:] for v in variants for ch in _WINDASH_CHARS]
    return sorted(set(variants))


def apply_transforms(value: str, transforms: list[str]) -> list[str]:
    """Apply transformation modifiers to a rule value, returning all variants (OR'ed)."""
    variants: list[Any] = [value]
    encoding: str | None = None
    for mod in transforms:
        if mod in ("wide", "utf16le"):
            encoding = "utf-16-le"
        elif mod == "utf16be":
            encoding = "utf-16-be"
        elif mod == "windash":
            variants = [w for v in variants for w in _windash_variants(v)]
        elif mod == "base64":
            variants = [base64.b64encode(v.encode(encoding or "utf-8")).decode() for v in variants]
            encoding = None
        elif mod == "base64offset":
            variants = [w for v in variants for w in _base64offset_variants(v.encode(encoding or "utf-8"))]
            encoding = None
    if encoding is not None:
        raise SigmaModifierError("'wide'/'utf16' modifiers must be followed by 'base64' or 'base64offset'")
    return variants


# --------------------------------------------------------------------------- #
# Sigma wildcard strings -> regex
# --------------------------------------------------------------------------- #

def sigma_wildcard_to_regex(value: str) -> str:
    """Translate a Sigma string (``*``/``?`` wildcards, ``\\`` escapes) into a regex body."""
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


def _escape_wildcards(value: str) -> str:
    """Escape Sigma wildcards in a value that must be matched literally (e.g. base64 output)."""
    return value.replace("\\", "\\\\").replace("*", "\\*").replace("?", "\\?")


# --------------------------------------------------------------------------- #
# Field compilation
# --------------------------------------------------------------------------- #

def _to_str(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value)


def _iter_field_values(value: Any) -> Iterable[Any]:
    if isinstance(value, list):
        return value
    return (value,)


def string_predicate(pattern: str, match_type: str | None, cased: bool) -> Predicate:
    body = sigma_wildcard_to_regex(pattern)
    if match_type == "contains":
        body = f".*{body}.*"
    elif match_type == "startswith":
        body = f"{body}.*"
    elif match_type == "endswith":
        body = f".*{body}"
    regex = re.compile(body, re.DOTALL | (0 if cased else re.IGNORECASE))
    return lambda field_value: field_value is not None and regex.fullmatch(_to_str(field_value)) is not None


def _regex_predicate(pattern: str, flags: set[str]) -> Predicate:
    re_flags = 0
    if "i" in flags:
        re_flags |= re.IGNORECASE
    if "m" in flags:
        re_flags |= re.MULTILINE
    if "s" in flags:
        re_flags |= re.DOTALL
    try:
        regex = re.compile(pattern, re_flags)
    except re.error as exc:
        raise SigmaModifierError(f"invalid regular expression {pattern!r}: {exc}") from exc
    return lambda field_value: field_value is not None and regex.search(_to_str(field_value)) is not None


def _cidr_predicate(pattern: str) -> Predicate:
    try:
        network = ipaddress.ip_network(pattern, strict=False)
    except ValueError as exc:
        raise SigmaModifierError(f"invalid CIDR {pattern!r}") from exc

    def pred(field_value: Any) -> bool:
        if field_value is None:
            return False
        try:
            return ipaddress.ip_address(_to_str(field_value)) in network
        except ValueError:
            return False

    return pred


def _numeric_predicate(threshold: Any, op: str) -> Predicate:
    try:
        limit = float(threshold)
    except (TypeError, ValueError) as exc:
        raise SigmaModifierError(f"'{op}' needs a numeric value, got {threshold!r}") from exc
    compare = {
        "gt": lambda x: x > limit,
        "gte": lambda x: x >= limit,
        "lt": lambda x: x < limit,
        "lte": lambda x: x <= limit,
    }[op]

    def pred(field_value: Any) -> bool:
        if field_value is None or isinstance(field_value, bool):
            return False
        try:
            return compare(float(field_value))
        except (TypeError, ValueError):
            return False

    return pred


def _value_predicate(value: Any, transforms: list[str], match_type: str | None, flags: set[str]) -> Predicate:
    """Build the predicate for one rule value (which may expand to several variants)."""
    if value is None:
        return lambda field_value: field_value is None

    if match_type in ("gt", "gte", "lt", "lte"):
        return _numeric_predicate(value, match_type)

    if isinstance(value, (int, float)) and not isinstance(value, bool) and not transforms and match_type is None:
        # Numbers match numerically equal values whether the event stores them as int or str.
        def num_eq(field_value: Any) -> bool:
            try:
                return field_value is not None and not isinstance(field_value, bool) and float(field_value) == float(value)
            except (TypeError, ValueError):
                return False
        return num_eq

    text = _to_str(value)
    if match_type == "re":
        return _regex_predicate(text, flags)
    if match_type == "cidr":
        return _cidr_predicate(text)

    variants = apply_transforms(text, transforms)
    if any(t in ("base64", "base64offset") for t in transforms):
        # Encoded output is literal; wildcards in the source value are not supported after encoding.
        variants = [_escape_wildcards(v) for v in variants]
    cased = "cased" in flags or any(t in ("base64", "base64offset") for t in transforms)
    preds = [string_predicate(v, match_type, cased) for v in variants]
    if len(preds) == 1:
        return preds[0]
    return lambda field_value: any(p(field_value) for p in preds)


def parse_field_spec(spec: str) -> tuple[str, list[str]]:
    """Split ``Field|mod1|mod2`` into ``("Field", ["mod1", "mod2"])`` and validate modifiers."""
    name, *mods = spec.split("|")
    unknown = [m for m in mods if m not in KNOWN_MODIFIERS]
    if unknown:
        raise SigmaModifierError(f"unknown modifier(s) {unknown} on field '{name}'")
    match_types = [m for m in mods if m in MATCH_MODIFIERS]
    if len(match_types) > 1:
        raise SigmaModifierError(f"conflicting match modifiers {match_types} on field '{name}'")
    if any(m in ("i", "m", "s") for m in mods) and "re" not in mods:
        raise SigmaModifierError(f"regex flags on field '{name}' require the 're' modifier")
    return name, mods


def compile_field(spec: str, values: Any, lookup: Callable[[dict, str], Any]) -> Callable[[dict], bool]:
    """Compile ``spec: values`` into ``predicate(event) -> bool``.

    ``lookup(event, field_name)`` resolves a field (``None`` when absent); it is
    injected so the engine can apply field mappings.
    """
    name, mods = parse_field_spec(spec)
    transforms = [m for m in mods if m in TRANSFORM_MODIFIERS]
    match_type = next((m for m in mods if m in MATCH_MODIFIERS), None)
    flags = {m for m in mods if m in FLAG_MODIFIERS}

    if match_type == "exists":
        expected = values if isinstance(values, bool) else _to_str(values).lower() == "true"

        def exists_pred(event: dict) -> bool:
            return (lookup(event, name) is not None) is expected
        return exists_pred

    value_list = values if isinstance(values, list) else [values]
    if not value_list:
        raise SigmaModifierError(f"field '{name}' has an empty value list")
    preds = [_value_predicate(v, transforms, match_type, flags) for v in value_list]
    combine = all if "all" in flags else any

    def field_pred(event: dict) -> bool:
        field_value = lookup(event, name)
        candidates = list(_iter_field_values(field_value))
        return combine(any(p(fv) for fv in candidates) for p in preds)

    return field_pred
