"""Command-line interface: ``sigma-hunt {scan,validate,test,coverage}``."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .coverage import build_coverage
from .engine import DEFAULT_TIME_FIELDS, Engine, read_jsonl
from .report import render_coverage_markdown, render_coverage_text, render_markdown, render_text
from .rules import LEVEL_RANK, LEVELS, RuleSet, load_rules
from .testing import run_rule_tests

EXIT_OK, EXIT_ALERTS, EXIT_ERROR = 0, 1, 2


def _load(paths: list[str], strict: bool) -> RuleSet | None:
    ruleset = load_rules(paths)
    for err in ruleset.errors:
        print(f"rule error: {err}", file=sys.stderr)
    if strict and ruleset.errors:
        return None
    return ruleset


def cmd_scan(args: argparse.Namespace) -> int:
    ruleset = _load(args.rules, args.strict)
    if ruleset is None:
        return EXIT_ERROR
    events: list[dict] = []
    try:
        for path in args.events:
            events.extend(read_jsonl(path))
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_ERROR

    engine = Engine(ruleset, time_fields=args.time_field or DEFAULT_TIME_FIELDS)
    alerts = engine.scan(events, min_level=args.min_level)
    cov = build_coverage(ruleset, alerts) if args.coverage else None

    if args.format == "json":
        payload = {"events_scanned": len(events), "alerts": [a.to_dict() for a in alerts]}
        if cov:
            payload["coverage"] = cov.to_dict()
        output = json.dumps(payload, indent=2, default=str)
    elif args.format == "markdown":
        output = render_markdown(alerts, len(events), cov)
    else:
        output = render_text(alerts, len(events))
        if cov:
            output += "\n\n" + render_coverage_text(cov)

    if args.output:
        Path(args.output).write_text(output + "\n", encoding="utf-8")
        print(f"wrote {len(alerts)} alerts to {args.output}")
    else:
        print(output)

    if args.fail_on and any(LEVEL_RANK[a.level] >= LEVEL_RANK[args.fail_on] for a in alerts):
        return EXIT_ALERTS
    return EXIT_OK


def cmd_validate(args: argparse.Namespace) -> int:
    ruleset = _load(args.rules, strict=False)
    assert ruleset is not None
    print(f"{len(ruleset.rules)} detection rules, {len(ruleset.correlations)} correlation rules, {len(ruleset.errors)} errors")
    return EXIT_ERROR if ruleset.errors else EXIT_OK


def cmd_test(args: argparse.Namespace) -> int:
    ruleset = _load(args.rules, strict=True)
    if ruleset is None:
        return EXIT_ERROR
    results, untested = run_rule_tests(ruleset)
    failed = 0
    for r in results:
        status = "PASS" if r.ok else "FAIL"
        print(f"{status}  {r.title}  ({r.passed} cases passed)")
        for f in r.failures:
            print(f"      - {f}")
        failed += not r.ok
    for title in untested:
        print(f"SKIP  {title}  (no tests block)")
    print(f"\n{len(results) - failed}/{len(results)} rules passed, {len(untested)} without tests")
    if failed or (args.require_tests and untested):
        return EXIT_ALERTS
    return EXIT_OK


def cmd_coverage(args: argparse.Namespace) -> int:
    ruleset = _load(args.rules, strict=False)
    assert ruleset is not None
    cov = build_coverage(ruleset)
    if args.format == "json":
        print(json.dumps(cov.to_dict(), indent=2))
    elif args.format == "markdown":
        print(render_coverage_markdown(cov))
    else:
        print(render_coverage_text(cov))
    return EXIT_OK


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="sigma-hunt", description="Run Sigma detection rules over JSONL logs.")
    sub = p.add_subparsers(dest="command", required=True)

    s = sub.add_parser("scan", help="match rules against JSONL events")
    s.add_argument("-r", "--rules", nargs="+", required=True, help="rule files or directories")
    s.add_argument("-e", "--events", nargs="+", required=True, help="JSON Lines event files")
    s.add_argument("-f", "--format", choices=["text", "json", "markdown"], default="text")
    s.add_argument("-o", "--output", help="write the report to a file instead of stdout")
    s.add_argument("--min-level", choices=LEVELS, default="informational", help="hide alerts below this level")
    s.add_argument("--fail-on", choices=LEVELS, help="exit 1 if any alert is at/above this level")
    s.add_argument("--time-field", action="append", help="event timestamp field (repeatable)")
    s.add_argument("--coverage", action="store_true", help="append an ATT&CK coverage section")
    s.add_argument("--strict", action="store_true", help="abort if any rule fails to load")
    s.set_defaults(func=cmd_scan)

    v = sub.add_parser("validate", help="syntax-check rules")
    v.add_argument("rules", nargs="+")
    v.set_defaults(func=cmd_validate)

    t = sub.add_parser("test", help="run the tests embedded in each rule")
    t.add_argument("rules", nargs="+")
    t.add_argument("--require-tests", action="store_true", help="fail if any rule lacks a tests block")
    t.set_defaults(func=cmd_test)

    c = sub.add_parser("coverage", help="ATT&CK coverage matrix for a ruleset")
    c.add_argument("rules", nargs="+")
    c.add_argument("-f", "--format", choices=["text", "json", "markdown"], default="text")
    c.set_defaults(func=cmd_coverage)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
