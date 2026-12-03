"""Command-line entry point for sigma-hunt.

    sigmahunt scan     --rules rules/ --events samples/events.jsonl [--min-level high] [--json]
    sigmahunt test     --rules rules/ --tests rule_tests/ [--require-tests]
    sigmahunt validate --rules rules/
    sigmahunt coverage --rules rules/ [--json]

Exit codes:
    0  success / nothing at or above --fail-on
    1  alerts at or above --fail-on (scan), or failing rule tests (test)
    2  invalid rules, events, or arguments
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from sigmahunt import __version__
from sigmahunt.coverage import attack_coverage
from sigmahunt.engine import DetectionEngine, load_field_mapping, mapped_lookup, read_events, summarize
from sigmahunt.harness import RuleTestError, run_tests
from sigmahunt.rule import LEVEL_RANK, LEVELS, SigmaRuleError, default_lookup, load_rules

_LEVEL_TAGS = {"critical": "CRIT", "high": "HIGH", "medium": "MED ", "low": "LOW ", "informational": "INFO"}


def _load(args: argparse.Namespace):
    lookup = mapped_lookup(load_field_mapping(args.field_map)) if getattr(args, "field_map", None) else default_lookup
    return load_rules(args.rules, lookup)


def _event_summary(event: dict) -> str:
    """One-line, analyst-friendly description of the event that fired."""
    get = lambda k: default_lookup(event, k)  # noqa: E731
    host = get("Computer") or get("host") or get("host.name")
    if get("TargetImage"):
        text = f"{get('SourceImage')} -> {get('TargetImage')} (access {get('GrantedAccess')})"
    elif get("DestinationIp") or get("destination.ip"):
        text = f"{get('Image') or get('process.executable')} -> {get('DestinationIp') or get('destination.ip')}:{get('DestinationPort') or get('destination.port')}"
    else:
        text = str(get("CommandLine") or get("process.command_line") or get("ImagePath") or get("Image") or json.dumps(event))
    if len(text) > 110:
        text = text[:107] + "..."
    return f"{host}: {text}" if host else text


def cmd_scan(args: argparse.Namespace) -> int:
    rules = _load(args)
    events = list(read_events(args.events))
    engine = DetectionEngine(rules, min_level=args.min_level)
    alerts = engine.scan(events)
    summary = summarize(alerts, len(events))

    if args.json:
        payload = {"summary": summary, "alerts": [a.to_dict() for a in alerts]}
        text = json.dumps(payload, indent=2)
        print(text)
    else:
        print(f"sigma-hunt: {len(engine.rules)} rules x {len(events)} events -> {len(alerts)} alert(s)\n")
        for a in sorted(alerts, key=lambda a: (-LEVEL_RANK[a.level], a.event_index)):
            techs = ",".join(a.attack_techniques) or "-"
            print(f"[{_LEVEL_TAGS[a.level]}] event #{a.event_index:<3} {a.rule_title}  ({techs})")
            print(f"        {_event_summary(a.event)}")
        if summary["by_rule"]:
            print("\nBy rule:")
            for r in summary["by_rule"]:
                print(f"  {r['hits']:>3}  {r['level']:<13} {r['title']}")
        if summary["attack_techniques"]:
            print(f"\nATT&CK techniques observed: {', '.join(summary['attack_techniques'])}")

    if args.out:
        Path(args.out).write_text(json.dumps({"summary": summary, "alerts": [a.to_dict() for a in alerts]}, indent=2))

    if args.fail_on and any(LEVEL_RANK[a.level] >= LEVEL_RANK[args.fail_on] for a in alerts):
        return 1
    return 0


def cmd_test(args: argparse.Namespace) -> int:
    rules = _load(args)
    report = run_tests(rules, args.tests)
    if args.json:
        print(json.dumps(report.to_dict(), indent=2))
    else:
        for r in report.results:
            status = "PASS" if r.passed else "FAIL"
            kind = "match" if r.expected_match else "no-match"
            print(f"  {status}  {r.rule_id[:8]}  [{kind:<8}] {r.name}")
        d = report.to_dict()
        print(f"\n{d['passed']}/{d['cases']} cases passed across {len(rules) - len(report.untested_rules)} rule(s).")
        for f in report.failures:
            what = "FALSE NEGATIVE (rule did not fire)" if f.expected_match else "FALSE POSITIVE (rule fired)"
            print(f"  ✗ {f.rule_id}: '{f.name}' -> {what}")
        if report.unknown_rule_ids:
            print(f"  ✗ tests reference unknown rule id(s): {', '.join(report.unknown_rule_ids)}")
        if report.untested_rules:
            print(f"  ! rules with no tests: {', '.join(report.untested_rules)}")
    if not report.ok:
        return 1
    if args.require_tests and report.untested_rules:
        return 1
    return 0


def cmd_validate(args: argparse.Namespace) -> int:
    rules = _load(args)
    for r in rules:
        print(f"  OK  {r.id}  {r.level:<13} {r.title}")
    print(f"\n{len(rules)} rule(s) valid.")
    return 0


def cmd_coverage(args: argparse.Namespace) -> int:
    cov = attack_coverage(_load(args))
    if args.json:
        print(json.dumps(cov, indent=2))
        return 0
    print(f"ATT&CK coverage: {cov['techniques_covered']} technique(s) across "
          f"{len(cov['tactics_covered'])}/14 tactics from {cov['rules']} rule(s)\n")
    for tactic, techniques in cov["matrix"].items():
        print(f"{tactic}")
        for tech, info in techniques.items():
            print(f"    {tech:<10} {info['name']:<58} {len(info['rules'])} rule(s)")
    if cov["tactics_missing"]:
        print(f"\nNo coverage: {', '.join(cov['tactics_missing'])}")
    if cov["rules_without_attack_tags"]:
        print(f"Rules without ATT&CK tags: {', '.join(cov['rules_without_attack_tags'])}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="sigmahunt", description="Run and test Sigma detection rules against JSON event logs.")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    def common(p: argparse.ArgumentParser) -> None:
        p.add_argument("--rules", "-r", nargs="+", required=True, help="Rule files and/or directories.")
        p.add_argument("--field-map", help="YAML mapping of Sigma field names to event field paths (e.g. mappings/ecs.yml).")

    scan = sub.add_parser("scan", help="Evaluate rules against events (JSONL or JSON array).")
    common(scan)
    scan.add_argument("--events", "-e", required=True)
    scan.add_argument("--min-level", choices=LEVELS, default="informational", help="Only load rules at or above this level.")
    scan.add_argument("--fail-on", choices=LEVELS, help="Exit 1 if any alert is at or above this level.")
    scan.add_argument("--json", action="store_true", help="Print the full JSON report.")
    scan.add_argument("--out", "-o", help="Also write the JSON report to this path.")
    scan.set_defaults(func=cmd_scan)

    test = sub.add_parser("test", help="Run detection-as-code unit tests for rules.")
    common(test)
    test.add_argument("--tests", "-t", nargs="+", required=True, help="Rule test files and/or directories.")
    test.add_argument("--require-tests", action="store_true", help="Fail if any rule has no test cases.")
    test.add_argument("--json", action="store_true")
    test.set_defaults(func=cmd_test)

    validate = sub.add_parser("validate", help="Parse and compile rules, reporting any errors.")
    common(validate)
    validate.set_defaults(func=cmd_validate)

    cov = sub.add_parser("coverage", help="Summarize MITRE ATT&CK coverage from rule tags.")
    common(cov)
    cov.add_argument("--json", action="store_true")
    cov.set_defaults(func=cmd_coverage)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except (SigmaRuleError, RuleTestError, ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
