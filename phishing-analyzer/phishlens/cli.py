"""phishlens command-line interface."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __version__
from .analyzer import analyze
from .narrative import DEFAULT_MODEL, get_narrator
from .parser import parse_file
from .report import iocs_to_csv, to_json, to_markdown

VERDICT_RANK = {"CLEAN": 0, "SUSPICIOUS": 1, "LIKELY_PHISHING": 2, "MALICIOUS": 3}


def _collect(paths: list[str]) -> list[Path]:
    files: list[Path] = []
    for p in map(Path, paths):
        if p.is_dir():
            files.extend(sorted(p.glob("*.eml")))
        elif p.is_file():
            files.append(p)
        else:
            raise FileNotFoundError(p)
    return files


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="phishlens", description="Static phishing email analyzer for SOC triage.")
    ap.add_argument("--version", action="version", version=f"phishlens {__version__}")
    sub = ap.add_subparsers(dest="command", required=True)

    a = sub.add_parser("analyze", help="Analyze one or more .eml files (or directories of them).")
    a.add_argument("paths", nargs="+")
    a.add_argument("--format", choices=["markdown", "json"], default="markdown")
    a.add_argument("--out", help="Write the report to this file instead of stdout.")
    a.add_argument("--iocs-csv", help="Also write all extracted IOCs to this CSV (for blocklists / SIEM).")
    a.add_argument("--brands", help="Custom brands.json (brand -> legitimate domains).")
    a.add_argument("--llm", action="store_true", help="Use Claude to write the analyst narrative.")
    a.add_argument("--model", default=DEFAULT_MODEL)
    a.add_argument("--fail-on", choices=list(VERDICT_RANK), default=None,
                   help="Exit with status 2 if any message reaches this verdict (for pipelines).")
    return ap


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        files = _collect(args.paths)
    except FileNotFoundError as e:
        print(f"error: no such file or directory: {e}", file=sys.stderr)
        return 1
    if not files:
        print("error: no .eml files found", file=sys.stderr)
        return 1

    narrator = get_narrator(args.llm, args.model)
    reports = []
    for f in files:
        report = analyze(parse_file(f), brands_path=args.brands, source=str(f))
        report["narrative"] = narrator.narrate(report)
        reports.append(report)

    if args.format == "json":
        output = to_json(reports[0] if len(reports) == 1 else reports)
    else:
        output = "\n---\n\n".join(to_markdown(r) for r in reports)

    if args.out:
        Path(args.out).write_text(output, encoding="utf-8")
    else:
        sys.stdout.write(output)
    if args.iocs_csv:
        Path(args.iocs_csv).write_text(iocs_to_csv(reports), encoding="utf-8")

    if len(reports) > 1:
        print("\nSummary:", file=sys.stderr)
        for r in reports:
            print(f"  {r['summary']['verdict']:<16} {r['summary']['risk_score']:>3}  {r['source']}", file=sys.stderr)

    if args.fail_on:
        worst = max(VERDICT_RANK[r["summary"]["verdict"]] for r in reports)
        if worst >= VERDICT_RANK[args.fail_on]:
            return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
