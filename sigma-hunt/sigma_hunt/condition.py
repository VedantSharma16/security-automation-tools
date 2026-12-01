"""Tokenizer and recursive-descent parser for Sigma ``condition`` expressions.

Grammar (lowest to highest precedence)::

    expr      := and_expr ("or" and_expr)*
    and_expr  := not_expr ("and" not_expr)*
    not_expr  := "not" not_expr | primary
    primary   := "(" expr ")" | quantifier | IDENT
    quantifier:= ("1" | "any" | "all") "of" (PATTERN | "them")

``PATTERN`` may contain ``*`` wildcards (``1 of selection_*``). ``them``
refers to every detection item whose name does not start with ``_``, as in
the Sigma specification.
"""

from __future__ import annotations

import fnmatch
import re
from dataclasses import dataclass
from typing import Callable, Union

from .errors import RuleError

_TOKEN_RE = re.compile(r"\s*(\(|\)|[A-Za-z0-9_*\-.]+)")
_KEYWORDS = {"and", "or", "not", "of", "them", "all", "any"}

Lookup = Callable[[str], bool]


@dataclass(frozen=True)
class Ident:
    name: str

    def evaluate(self, lookup: Lookup) -> bool:
        return lookup(self.name)


@dataclass(frozen=True)
class Not:
    operand: "Node"

    def evaluate(self, lookup: Lookup) -> bool:
        return not self.operand.evaluate(lookup)


@dataclass(frozen=True)
class And:
    operands: tuple["Node", ...]

    def evaluate(self, lookup: Lookup) -> bool:
        return all(op.evaluate(lookup) for op in self.operands)


@dataclass(frozen=True)
class Or:
    operands: tuple["Node", ...]

    def evaluate(self, lookup: Lookup) -> bool:
        return any(op.evaluate(lookup) for op in self.operands)


Node = Union[Ident, Not, And, Or]


def tokenize(text: str) -> list[str]:
    tokens: list[str] = []
    pos = 0
    text = text.strip()
    while pos < len(text):
        m = _TOKEN_RE.match(text, pos)
        if not m or m.end() == pos:
            raise RuleError(f"unexpected character in condition at {pos}: {text[pos:]!r}")
        tokens.append(m.group(1))
        pos = m.end()
        while pos < len(text) and text[pos].isspace():
            pos += 1
    return tokens


class _Parser:
    def __init__(self, tokens: list[str], names: list[str]):
        self.tokens = tokens
        self.pos = 0
        self.names = names

    def peek(self) -> str | None:
        return self.tokens[self.pos] if self.pos < len(self.tokens) else None

    def take(self, expected: str | None = None) -> str:
        tok = self.peek()
        if tok is None:
            raise RuleError("unexpected end of condition")
        if expected is not None and tok.lower() != expected:
            raise RuleError(f"expected '{expected}' but found '{tok}'")
        self.pos += 1
        return tok

    def parse(self) -> Node:
        node = self.expr()
        if self.peek() is not None:
            raise RuleError(f"unexpected token '{self.peek()}' in condition")
        return node

    def expr(self) -> Node:
        parts = [self.and_expr()]
        while (self.peek() or "").lower() == "or":
            self.take()
            parts.append(self.and_expr())
        return parts[0] if len(parts) == 1 else Or(tuple(parts))

    def and_expr(self) -> Node:
        parts = [self.not_expr()]
        while (self.peek() or "").lower() == "and":
            self.take()
            parts.append(self.not_expr())
        return parts[0] if len(parts) == 1 else And(tuple(parts))

    def not_expr(self) -> Node:
        if (self.peek() or "").lower() == "not":
            self.take()
            return Not(self.not_expr())
        return self.primary()

    def primary(self) -> Node:
        tok = self.peek()
        if tok is None:
            raise RuleError("unexpected end of condition")
        if tok == "(":
            self.take()
            node = self.expr()
            self.take(")")
            return node
        nxt = self.tokens[self.pos + 1] if self.pos + 1 < len(self.tokens) else ""
        if tok.lower() in {"1", "any", "all"} and nxt.lower() == "of":
            return self.quantifier()
        if tok.lower() in _KEYWORDS or tok == ")":
            raise RuleError(f"unexpected token '{tok}' in condition")
        self.take()
        if tok not in self.names:
            raise RuleError(f"condition references unknown detection item '{tok}'")
        return Ident(tok)

    def quantifier(self) -> Node:
        quant = self.take().lower()
        self.take("of")
        target = self.take()
        if target.lower() == "them":
            matched = [n for n in self.names if not n.startswith("_")]
        else:
            matched = [n for n in self.names if fnmatch.fnmatchcase(n, target)]
        if not matched:
            raise RuleError(f"'{quant} of {target}' matches no detection items")
        idents = tuple(Ident(n) for n in matched)
        if len(idents) == 1:
            return idents[0]
        return And(idents) if quant == "all" else Or(idents)


def parse_condition(text: str, names: list[str]) -> Node:
    """Parse ``text`` into an AST, validating every referenced name."""
    tokens = tokenize(text)
    if not tokens:
        raise RuleError("empty condition")
    return _Parser(tokens, names).parse()
