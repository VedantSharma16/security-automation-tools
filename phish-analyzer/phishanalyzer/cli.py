"""Command-line entry point: phish-analyzer scan <file.eml> [...]"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .domains import DEFAULT_PROTECTED_DOMAINS
from .intent import DEFAULT_MODEL, get_classifier
from .parser import parse_file
from .report import build_report, to_json, to_markdown

EXIT_FOR_VERDICT = {"NO_STRONG_INDICATORS": 0, "SUSPICIOUS": 0, "LIKELY_PHISHING": 2, "MALICIOUS": 3}


def _protected(extra: list[str] | None) -> tuple[str, ...]:
    return DEFAULT_PROTECTED_DOMAINS + tuple(d.lower() for d in (extra or []))


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="phish-analyzer", description="Triage suspicious emails (.eml).")
    sub = ap.add_subparsers(dest="cmd", required=True)
    scan = sub.add_parser("scan", help="Analyze one or more .eml files.")
    scan.add_argument("files", nargs="+", type=Path)
    scan.add_argument("--format", choices=("markdown", "json"), default="markdown")
    scan.add_argument("--out", type=Path, help="Write the report here instead of stdout.")
    scan.add_argument("--protect", action="append", metavar="DOMAIN",
                      help="Extra domain to protect from lookalikes (e.g. your company domain). Repeatable.")
    scan.add_argument("--llm", action="store_true", help="Use Claude for intent classification.")
    scan.add_argument("--model", default=DEFAULT_MODEL)
    scan.add_argument("--no-intent", action="store_true", help="Skip intent classification entirely.")
    scan.add_argument("--fail-on", choices=("never", "likely", "malicious"), default="never",
                      help="Exit non-zero when a verdict reaches this level (for pipelines).")
    args = ap.parse_args(argv)

    classifier = None if args.no_intent else get_classifier(args.llm, model=args.model)
    protected = _protected(args.protect)

    rendered, worst = [], 0
    reports = []
    for path in args.files:
        if not path.is_file():
            print(f"error: {path} not found", file=sys.stderr)
            return 1
        rep = build_report(parse_file(path), classifier, protected)
        rep["file"] = str(path)
        reports.append(rep)
        worst = max(worst, EXIT_FOR_VERDICT[rep["verdict"]])

    if args.format == "json":
        import json
        rendered = to_json(reports[0]) if len(reports) == 1 else json.dumps(reports, indent=2, ensure_ascii=False)
    else:
        rendered = "\n---\n\n".join(f"<!-- {r['file']} -->\n" + to_markdown(r) for r in reports)

    if args.out:
        args.out.write_text(rendered, encoding="utf-8")
    else:
        sys.stdout.write(rendered if rendered.endswith("\n") else rendered + "\n")

    threshold = {"never": 99, "likely": 2, "malicious": 3}[args.fail_on]
    return worst if worst >= threshold else 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
