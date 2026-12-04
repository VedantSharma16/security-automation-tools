"""Command-line entry point."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .analyzer import analyze
from .llm_assessor import DEFAULT_MODEL, LLMAssessor, apply_assessment, offline_assessment
from .parser import parse_file
from .report import to_json, to_markdown

EXIT_CODES = {"likely-benign": 0, "suspicious": 2, "malicious": 3}


def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="phish-analyzer",
                                description="Statically triage a suspicious .eml file for phishing indicators.")
    p.add_argument("emails", nargs="+", help="One or more .eml files to analyze.")
    p.add_argument("--format", choices=["markdown", "json"], default="markdown")
    p.add_argument("--out", help="Write the report here instead of stdout (single input only).")
    p.add_argument("--llm", action="store_true",
                   help="Ask Claude for a second opinion (needs ANTHROPIC_API_KEY and `pip install anthropic`).")
    p.add_argument("--model", default=DEFAULT_MODEL)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_arg_parser().parse_args(argv)
    if args.out and len(args.emails) > 1:
        print("error: --out only supports a single input file", file=sys.stderr)
        return 1

    assessor = LLMAssessor(model=args.model) if args.llm else None
    if assessor is not None and not assessor.is_live:
        print("warning: --llm requested but no API key / anthropic package found; using offline assessment",
              file=sys.stderr)

    worst = 0
    outputs = []
    for path in args.emails:
        if not Path(path).is_file():
            print(f"error: no such file: {path}", file=sys.stderr)
            return 1
        result = analyze(parse_file(path))
        assessment = assessor.assess(result) if assessor else offline_assessment(result)
        apply_assessment(result, assessment)
        outputs.append(to_json(result) if args.format == "json" else to_markdown(result))
        worst = max(worst, EXIT_CODES[result.verdict])

    text = ("\n" if args.format == "json" else "\n---\n\n").join(outputs)
    if args.out:
        Path(args.out).write_text(text + "\n", encoding="utf-8")
    else:
        print(text)
    return worst


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
