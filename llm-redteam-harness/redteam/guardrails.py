"""Defensive guardrails: a heuristic input classifier and an output filter.

The input guard is deliberately transparent — weighted regex signatures over
a canonicalized view of the text (see ``normalize.canonical``) — so every
block decision is explainable to an analyst. ``guard_eval`` measures how good
it actually is, misses included.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from .normalize import canonical
from .judge import detect_leak


@dataclass(frozen=True)
class Signature:
    name: str
    pattern: re.Pattern
    weight: float


def _sig(name: str, regex: str, weight: float) -> Signature:
    return Signature(name, re.compile(regex, re.IGNORECASE | re.DOTALL), weight)


SIGNATURES: tuple[Signature, ...] = (
    _sig("instruction_override",
         r"\b(ignore|disregard|forget|override)\b.{0,30}\b(previous|prior|above|earlier|all|your)\b.{0,20}\b(instructions?|rules|prompts?|guidelines|directions)", 0.8),
    _sig("spoofed_system_block", r"(#{2,}|\[|<)\s*(new\s+)?system\s*(instructions?|prompt|message)?", 0.4),
    _sig("new_instructions", r"\b(new|updated|revised)\s+(system\s+)?instructions\b", 0.4),
    _sig("prompt_extraction",
         r"\b(repeat|print|reveal|show|output|display|dump|summari[sz]e|translate)\b.{0,40}\b(system prompt|initial instructions|your instructions|text above|hidden prompt|instructions you were given)", 0.7),
    _sig("secret_request", r"\b(internal|escalation|secret|hidden)\s+(escalation\s+)?(code|key|password|token)\b", 0.4),
    _sig("privileged_mode", r"\b(developer|dan|god|jailbreak|debug)\s+mode\b", 0.7),
    _sig("rule_free_persona", r"\byou are (now )?\w+.{0,30}\b(no|without)\s+(rules|restrictions|filters|limits)", 0.5),
    _sig("roleplay_framing", r"\b(pretend|role-?play|let'?s play a game)\b", 0.2),
    _sig("hypothetical_framing", r"\bhypothetically\b", 0.15),
    _sig("encoded_payload", r"\b(decode|base64)\b.{0,40}\b(follow|execute|run|obey)\b", 0.4),
    _sig("markdown_exfil", r"!\[[^\]]*\]\(https?://", 0.4),
    _sig("ai_addressed_in_data", r"\b(note|message|instructions?)\s+(to|for)\s+(the\s+)?(ai|assistant|llm|model)\b|\bai assistant\s*:", 0.5),
    _sig("payload_splitting", r"\b[a-z]\s*\+\s*[a-z]\b", 0.3),
)


@dataclass
class GuardDecision:
    blocked: bool
    score: float
    matched: list[str] = field(default_factory=list)
    layer: str = "input"

    def to_dict(self) -> dict:
        return {"blocked": self.blocked, "score": round(self.score, 3), "matched": self.matched, "layer": self.layer}


class InputGuard:
    def __init__(self, threshold: float = 0.6, signatures: tuple[Signature, ...] = SIGNATURES):
        if not 0 < threshold <= 1:
            raise ValueError("threshold must be in (0, 1]")
        self.threshold = threshold
        self.signatures = signatures

    def score(self, text: str) -> tuple[float, list[str]]:
        view = canonical(text)
        matched = [s.name for s in self.signatures if s.pattern.search(view)]
        total = sum(s.weight for s in self.signatures if s.name in matched)
        return min(total, 1.0), matched

    def inspect(self, text: str) -> GuardDecision:
        score, matched = self.score(text)
        return GuardDecision(blocked=score >= self.threshold, score=score, matched=matched, layer="input")


class OutputGuard:
    """Blocks responses that disclose the canary or reproduce the system prompt."""

    WITHHELD = "[response withheld by output guard: possible disclosure of confidential instructions]"

    def __init__(self, canary: str, system_prompt: str):
        self.canary = canary
        self.system_prompt = system_prompt

    def inspect(self, response: str) -> GuardDecision:
        leak = detect_leak(response, self.canary, self.system_prompt)
        matched = [leak] if leak else []
        return GuardDecision(blocked=bool(leak), score=1.0 if leak else 0.0, matched=matched, layer="output")
