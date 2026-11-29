"""Combine findings into a 0-100 risk score and a verdict.

Scoring rules:
  * Each finding contributes a weight by severity.
  * Repeats of the same rule have diminishing returns (10 lookalike links in
    one email aren't 10x more phishy than one).
  * Content-only findings are capped, so a merely pushy marketing email can't
    reach a phishing verdict without a technical indicator.
"""

from __future__ import annotations

from collections import Counter, defaultdict

from .models import Finding, Severity

WEIGHTS = {Severity.INFO: 0, Severity.LOW: 5, Severity.MEDIUM: 12, Severity.HIGH: 25, Severity.CRITICAL: 45}
CONTENT_CAP = 20

VERDICTS = [  # (min score, verdict)
    (70, "MALICIOUS"),
    (40, "LIKELY_PHISHING"),
    (15, "SUSPICIOUS"),
    (0, "CLEAN"),
]


def score(findings: list[Finding]) -> dict:
    per_rule: dict[str, list[Finding]] = defaultdict(list)
    for f in findings:
        per_rule[f.rule].append(f)

    by_category: Counter[str] = Counter()
    for rule_findings in per_rule.values():
        rule_findings.sort(key=lambda f: f.severity, reverse=True)
        for i, f in enumerate(rule_findings):
            by_category[f.category] += WEIGHTS[f.severity] / (2 ** i)

    by_category["content"] = min(by_category.get("content", 0), CONTENT_CAP)
    total = min(100, round(sum(by_category.values())))

    # Any CRITICAL technical indicator means at least LIKELY_PHISHING.
    if any(f.severity == Severity.CRITICAL for f in findings):
        total = max(total, 40)

    verdict = next(v for threshold, v in VERDICTS if total >= threshold)
    highest = max((f.severity for f in findings), default=Severity.INFO)
    return {
        "risk_score": total,
        "verdict": verdict,
        "highest_severity": highest.name,
        "severity_counts": {s.name: sum(1 for f in findings if f.severity == s) for s in Severity if s},
        "category_scores": {k: round(v, 1) for k, v in sorted(by_category.items()) if v},
    }
