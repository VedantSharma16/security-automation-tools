"""Tokenizer, recursive-descent parser, and evaluator for Sigma ``condition`` expressions.

Grammar (lowest to highest precedence)::

    expr     := and_expr ("or" and_expr)*
    and_expr := not_expr ("and" not_expr)*
    not_expr := "not" not_expr | atom
    atom     := "(" expr ")"
              | ("1" | "all") "of" (IDENT_PATTERN | "them")
              | IDENT

Identifier patterns in ``1 of`` / ``all of`` may use ``*`` wildcards
(``1 of selection_*``). ``them`` refers to every search identifier except
those starting with an underscore (Sigma convention for helper searches).

Legacy aggregation pipes (``... | count() by X > 5``) are rejected with a
clear error rather than silently ignored.
"""

from __future__ import annotations

import fnmatch
import re
from dataclasses import dataclass
from typing import Callable, Mapping, Union

_TOKEN_RE = re.compile(r"\s*(\(|\)|[A-Za-z0-9_*\-.]+|\S)")
_KEYWORDS = {"and", "or", "not", "of", "them", "all"}


class SigmaConditionError(ValueError):
    """Raised when a condition cannot be tokenized, parsed, or resolved."""


# --------------------------------------------------------------------------- #
# AST
# --------------------------------------------------------------------------- #

@dataclass(frozen=True)
class Ident:
    name: str


@dataclass(frozen=True)
class Not:
    operand: "Node"


@dataclass(frozen=True)
class And:
    operands: tuple["Node", ...]


@dataclass(frozen=True)
class Or:
    operands: tuple["Node", ...]


@dataclass(frozen=True)
class OfQuantifier:
    quantifier: str  # "1" or "all"
    pattern: str     # identifier glob, or "them"


Node = Union[Ident, Not, And, Or, OfQuantifier]


# --------------------------------------------------------------------------- #
# Tokenizer / parser
# --------------------------------------------------------------------------- #

def tokenize(condition: str) -> list[str]:
    if "|" in condition:
        raise SigmaConditionError(
            "aggregation pipes ('| count() ...') are deprecated in Sigma and not supported; "
            "use a Sigma correlation rule instead"
        )
    tokens = _TOKEN_RE.findall(condition)
    stray = [t for t in tokens if not re.fullmatch(r"\(|\)|[A-Za-z0-9_*\-.]+", t)]
    if stray:
        raise SigmaConditionError(f"unexpected character(s) {stray} in condition {condition!r}")
    return tokens


class _Parser:
    def __init__(self, tokens: list[str], source: str):
        self.tokens = tokens
        self.pos = 0
        self.source = source

    def _peek(self) -> str | None:
        return self.tokens[self.pos] if self.pos < len(self.tokens) else None

    def _next(self) -> str:
        tok = self._peek()
        if tok is None:
            raise SigmaConditionError(f"unexpected end of condition {self.source!r}")
        self.pos += 1
        return tok

    def _expect(self, expected: str) -> None:
        tok = self._next()
        if tok.lower() != expected:
            raise SigmaConditionError(f"expected '{expected}' but got '{tok}' in {self.source!r}")

    def parse(self) -> Node:
        node = self._or()
        if self._peek() is not None:
            raise SigmaConditionError(f"unexpected token '{self._peek()}' in {self.source!r}")
        return node

    def _or(self) -> Node:
        operands = [self._and()]
        while (tok := self._peek()) is not None and tok.lower() == "or":
            self._next()
            operands.append(self._and())
        return operands[0] if len(operands) == 1 else Or(tuple(operands))

    def _and(self) -> Node:
        operands = [self._not()]
        while (tok := self._peek()) is not None and tok.lower() == "and":
            self._next()
            operands.append(self._not())
        return operands[0] if len(operands) == 1 else And(tuple(operands))

    def _not(self) -> Node:
        tok = self._peek()
        if tok is not None and tok.lower() == "not":
            self._next()
            return Not(self._not())
        return self._atom()

    def _atom(self) -> Node:
        tok = self._next()
        low = tok.lower()
        if tok == "(":
            node = self._or()
            self._expect(")")
            return node
        if low in ("1", "all") and (nxt := self._peek()) is not None and nxt.lower() == "of":
            self._next()
            target = self._next()
            if target in ("(", ")") or (target.lower() in _KEYWORDS and target.lower() != "them"):
                raise SigmaConditionError(f"'{tok} of' must be followed by an identifier pattern or 'them'")
            return OfQuantifier(low, "them" if target.lower() == "them" else target)
        if tok == ")" or low in _KEYWORDS:
            raise SigmaConditionError(f"unexpected token '{tok}' in {self.source!r}")
        return Ident(tok)


def parse_condition(condition: str) -> Node:
    tokens = tokenize(condition)
    if not tokens:
        raise SigmaConditionError("empty condition")
    return _Parser(tokens, condition).parse()


# --------------------------------------------------------------------------- #
# Resolution + evaluation
# --------------------------------------------------------------------------- #

def _expand(pattern: str, identifiers: list[str]) -> list[str]:
    if pattern == "them":
        return [i for i in identifiers if not i.startswith("_")]
    return [i for i in identifiers if fnmatch.fnmatchcase(i, pattern)]


def referenced_identifiers(node: Node, identifiers: list[str]) -> set[str]:
    """Return every search identifier the condition can touch; raise on unknown names."""
    if isinstance(node, Ident):
        if node.name not in identifiers:
            raise SigmaConditionError(f"condition references undefined search identifier '{node.name}'")
        return {node.name}
    if isinstance(node, Not):
        return referenced_identifiers(node.operand, identifiers)
    if isinstance(node, (And, Or)):
        return set().union(*(referenced_identifiers(o, identifiers) for o in node.operands))
    matched = _expand(node.pattern, identifiers)
    if not matched:
        raise SigmaConditionError(f"'{node.quantifier} of {node.pattern}' matches no search identifiers")
    return set(matched)


def evaluate(node: Node, searches: Mapping[str, Callable[[dict], bool]], event: dict) -> bool:
    """Evaluate a parsed condition against an event, short-circuiting where possible."""
    if isinstance(node, Ident):
        return searches[node.name](event)
    if isinstance(node, Not):
        return not evaluate(node.operand, searches, event)
    if isinstance(node, And):
        return all(evaluate(o, searches, event) for o in node.operands)
    if isinstance(node, Or):
        return any(evaluate(o, searches, event) for o in node.operands)
    names = _expand(node.pattern, list(searches))
    results = (searches[n](event) for n in names)
    return any(results) if node.quantifier == "1" else all(results)
