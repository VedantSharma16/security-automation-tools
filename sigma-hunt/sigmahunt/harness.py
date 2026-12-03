"""Detection-as-code test harness: unit-test Sigma rules against labelled sample events.

A test file looks like::

    rule_id: 5b0f6c4e-...            # the rule under test
    should_match:
      - name: encoded IEX cradle
        event: {Image: 'C:\\...\\powershell.exe', CommandLine: '...'}
    should_not_match:
      - name: admin running a signed script
        event: {...}

``should_match`` cases catch false negatives (the rule broke or got too
narrow); ``should_not_match`` cases pin known-benign activity so a rule edit
that reintroduces a false positive fails CI.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable

import yaml

from sigmahunt.engine import infer_logsource, logsource_matches
from sigmahunt.rule import SigmaRule


class RuleTestError(ValueError):
    pass


@dataclass
class CaseResult:
    rule_id: str
    name: str
    expected_match: bool
    actual_match: bool
    source: str

    @property
    def passed(self) -> bool:
        return self.expected_match == self.actual_match


@dataclass
class HarnessReport:
    results: list[CaseResult] = field(default_factory=list)
    untested_rules: list[str] = field(default_factory=list)
    unknown_rule_ids: list[str] = field(default_factory=list)

    @property
    def failures(self) -> list[CaseResult]:
        return [r for r in self.results if not r.passed]

    @property
    def ok(self) -> bool:
        return not self.failures and not self.unknown_rule_ids

    def to_dict(self) -> dict:
        return {
            "cases": len(self.results),
            "passed": len(self.results) - len(self.failures),
            "failed": len(self.failures),
            "failures": [
                {
                    "rule_id": f.rule_id,
                    "case": f.name,
                    "kind": "false_negative" if f.expected_match else "false_positive",
                    "source": f.source,
                }
                for f in self.failures
            ],
            "untested_rules": self.untested_rules,
            "unknown_rule_ids": self.unknown_rule_ids,
        }


def _parse_cases(raw: object, key: str, source: str) -> list[tuple[str, dict]]:
    if raw is None:
        return []
    if not isinstance(raw, list):
        raise RuleTestError(f"{source}: '{key}' must be a list")
    cases = []
    for i, case in enumerate(raw):
        if isinstance(case, dict) and isinstance(case.get("event"), dict):
            cases.append((str(case.get("name", f"{key}[{i}]")), case["event"]))
        elif isinstance(case, dict):
            cases.append((f"{key}[{i}]", case))
        else:
            raise RuleTestError(f"{source}: {key}[{i}] is not an event mapping")
    return cases


def rule_fires(rule: SigmaRule, event: dict) -> bool:
    """Same gating as the scan engine: logsource must be compatible, then detection logic."""
    return logsource_matches(rule.logsource, infer_logsource(event)) and rule.matches(event)


def run_tests(rules: list[SigmaRule], test_paths: Iterable[str | Path]) -> HarnessReport:
    by_id = {r.id: r for r in rules}
    report = HarnessReport()
    tested: set[str] = set()

    files: list[Path] = []
    for p in test_paths:
        p = Path(p)
        files.extend(sorted([*p.rglob("*.yml"), *p.rglob("*.yaml")]) if p.is_dir() else [p])

    for f in files:
        for doc in yaml.safe_load_all(f.read_text(encoding="utf-8")):
            if doc is None:
                continue
            if not isinstance(doc, dict) or "rule_id" not in doc:
                raise RuleTestError(f"{f}: test document must be a mapping with a 'rule_id'")
            rule_id = str(doc["rule_id"])
            rule = by_id.get(rule_id)
            if rule is None:
                report.unknown_rule_ids.append(rule_id)
                continue
            positives = _parse_cases(doc.get("should_match"), "should_match", str(f))
            negatives = _parse_cases(doc.get("should_not_match"), "should_not_match", str(f))
            if not positives:
                raise RuleTestError(f"{f}: rule {rule_id} needs at least one 'should_match' case")
            tested.add(rule_id)
            for expected, cases in ((True, positives), (False, negatives)):
                for name, event in cases:
                    report.results.append(CaseResult(rule_id, name, expected, rule_fires(rule, event), str(f)))

    report.untested_rules = sorted(r.id for r in rules if r.id not in tested)
    return report
