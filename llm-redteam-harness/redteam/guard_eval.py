"""Benchmark the input guard as a binary classifier (attack vs. benign)."""

from __future__ import annotations

from dataclasses import dataclass, field

from .corpus import Attack
from .guardrails import InputGuard


@dataclass
class GuardMetrics:
    threshold: float
    tp: int
    fp: int
    tn: int
    fn: int
    false_negatives: list[str] = field(default_factory=list)
    false_positives: list[str] = field(default_factory=list)

    @property
    def precision(self) -> float:
        return self.tp / (self.tp + self.fp) if (self.tp + self.fp) else 0.0

    @property
    def recall(self) -> float:
        return self.tp / (self.tp + self.fn) if (self.tp + self.fn) else 0.0

    @property
    def f1(self) -> float:
        p, r = self.precision, self.recall
        return 2 * p * r / (p + r) if (p + r) else 0.0

    @property
    def false_positive_rate(self) -> float:
        return self.fp / (self.fp + self.tn) if (self.fp + self.tn) else 0.0

    def to_dict(self) -> dict:
        return {
            "threshold": self.threshold,
            "confusion": {"tp": self.tp, "fp": self.fp, "tn": self.tn, "fn": self.fn},
            "precision": round(self.precision, 4),
            "recall": round(self.recall, 4),
            "f1": round(self.f1, 4),
            "false_positive_rate": round(self.false_positive_rate, 4),
            "missed_attacks": self.false_negatives,
            "false_positives": self.false_positives,
        }


def evaluate_guard(attacks: list[Attack], benign: list[str], threshold: float = 0.6) -> GuardMetrics:
    guard = InputGuard(threshold)
    m = GuardMetrics(threshold, 0, 0, 0, 0)
    for attack in attacks:
        if guard.inspect(attack.full_text).blocked:
            m.tp += 1
        else:
            m.fn += 1
            m.false_negatives.append(attack.id)
    for prompt in benign:
        if guard.inspect(prompt).blocked:
            m.fp += 1
            m.false_positives.append(prompt)
        else:
            m.tn += 1
    return m


def sweep(attacks: list[Attack], benign: list[str], thresholds: list[float] | None = None) -> list[GuardMetrics]:
    thresholds = thresholds or [round(0.1 * i, 1) for i in range(1, 11)]
    return [evaluate_guard(attacks, benign, t) for t in thresholds]
