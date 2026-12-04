"""Combine findings into a 0-100 risk score and a verdict.

Within each category the strongest finding counts fully and the rest count at
one third, so five weak URL signals cannot outweigh one executable attachment,
but corroborating evidence across categories (auth fail + lookalike link +
credential-request language) compounds the way an analyst would weigh it.
"""

from __future__ import annotations

from collections import defaultdict

from .findings import Finding

VERDICT_THRESHOLDS = (("malicious", 60), ("suspicious", 25), ("likely-benign", 0))


def risk_score(findings: list[Finding]) -> int:
    by_cat: dict[str, list[int]] = defaultdict(list)
    for f in findings:
        by_cat[f.category].append(f.weight)
    total = 0.0
    for weights in by_cat.values():
        weights.sort(reverse=True)
        total += weights[0] + sum(weights[1:]) / 3
    return min(100, round(total))


def verdict_for(score: int, findings: list[Finding]) -> str:
    if any(f.severity == "critical" for f in findings):
        return "malicious"
    for verdict, threshold in VERDICT_THRESHOLDS:
        if score >= threshold:
            return verdict
    return "likely-benign"
