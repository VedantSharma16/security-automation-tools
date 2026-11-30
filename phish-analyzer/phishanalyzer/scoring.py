"""Aggregate findings into a 0-100 phishing score and a verdict."""

from __future__ import annotations

from collections import Counter

from .models import SEVERITY_WEIGHT, Finding, Severity

VERDICTS = (  # (minimum score, verdict) - first match wins
    (70, "MALICIOUS"),
    (40, "LIKELY_PHISHING"),
    (15, "SUSPICIOUS"),
    (0, "NO_STRONG_INDICATORS"),
)


def score(findings: list[Finding]) -> int:
    """Sum severity weights with diminishing returns per rule category.

    Repeated hits in one category (e.g. ten bad links) should raise
    confidence, but not linearly: each further finding in the same category
    counts half as much as the one before it.
    """
    by_cat: dict[str, list[int]] = {}
    for f in findings:
        by_cat.setdefault(f.category, []).append(SEVERITY_WEIGHT[f.severity])
    total = 0.0
    for weights in by_cat.values():
        for i, w in enumerate(sorted(weights, reverse=True)):
            total += w / (2 ** i)
    # Corroboration bonus: independent categories agreeing is much stronger evidence.
    strong_cats = {f.category for f in findings if f.severity >= Severity.MEDIUM}
    if len(strong_cats) >= 2:
        total += 5 * (len(strong_cats) - 1)
    return min(100, round(total))


def verdict(score_value: int, findings: list[Finding]) -> str:
    if any(f.severity == Severity.CRITICAL for f in findings) and score_value < 70:
        return "MALICIOUS" if score_value >= 35 else "LIKELY_PHISHING"
    for threshold, name in VERDICTS:
        if score_value >= threshold:
            return name
    return "NO_STRONG_INDICATORS"  # pragma: no cover


def severity_breakdown(findings: list[Finding]) -> dict[str, int]:
    c = Counter(f.severity.name for f in findings)
    return {s.name: c.get(s.name, 0) for s in sorted(Severity, reverse=True)}


def mitre_techniques(findings: list[Finding]) -> list[str]:
    return sorted({t for f in findings for t in f.mitre})
