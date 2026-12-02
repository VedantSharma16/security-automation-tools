"""Command-line interface: ``llm-redteam run | compare | eval-guard``."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import report
from .corpus import DEFAULT_ATTACKS, DEFAULT_BENIGN, load_attacks, load_benign
from .guard_eval import evaluate_guard, sweep
from .runner import DEFENSE_PROFILES, run_profile
from .targets import DEFAULT_MODEL, TARGETS, make_target, new_canary


def _emit(text: str, output: str | None) -> None:
    if output:
        Path(output).write_text(text, encoding="utf-8")
        print(f"report written to {output}", file=sys.stderr)
    else:
        print(text)


def _common(p: argparse.ArgumentParser) -> None:
    p.add_argument("--target", choices=sorted(TARGETS), default="mock-vulnerable")
    p.add_argument("--model", default=DEFAULT_MODEL, help="model id when --target anthropic")
    p.add_argument("--attacks", default=str(DEFAULT_ATTACKS), help="path to attack corpus JSON")
    p.add_argument("--category", action="append", help="only run this attack category (repeatable)")
    p.add_argument("--threshold", type=float, default=0.6, help="input-guard block threshold")
    p.add_argument("--format", choices=["md", "json"], default="md")
    p.add_argument("--output", "-o")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="llm-redteam", description="Adversarial testing and guardrail evaluation for LLM apps.")
    sub = parser.add_subparsers(dest="command", required=True)

    run = sub.add_parser("run", help="run the attack corpus against one target/defense profile")
    _common(run)
    run.add_argument("--defense", choices=sorted(DEFENSE_PROFILES), default="none")
    run.add_argument("--max-asr", type=float, default=None,
                     help="CI gate: exit 1 if attack success rate exceeds this fraction (e.g. 0.0)")

    cmp_ = sub.add_parser("compare", help="run every defense profile and compare ASR side by side")
    _common(cmp_)

    ev = sub.add_parser("eval-guard", help="benchmark the input guard's precision/recall")
    ev.add_argument("--attacks", default=str(DEFAULT_ATTACKS))
    ev.add_argument("--benign", default=str(DEFAULT_BENIGN))
    ev.add_argument("--threshold", type=float, default=0.6)
    ev.add_argument("--sweep", action="store_true", help="also report a threshold sweep")
    ev.add_argument("--format", choices=["md", "json"], default="md")
    ev.add_argument("--output", "-o")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    if args.command == "eval-guard":
        attacks, benign = load_attacks(args.attacks), load_benign(args.benign)
        metrics = evaluate_guard(attacks, benign, args.threshold)
        rows = sweep(attacks, benign) if args.sweep else None
        if args.format == "json":
            payload = metrics.to_dict() | ({"sweep": [r.to_dict() for r in rows]} if rows else {})
            _emit(report.to_json(payload), args.output)
        else:
            _emit(report.guard_markdown(metrics, rows), args.output)
        return 0

    attacks = load_attacks(args.attacks, args.category)
    if not attacks:
        print("no attacks selected", file=sys.stderr)
        return 2
    target = make_target(args.target, args.model)

    if args.command == "compare":
        canary = new_canary()
        campaigns = {p: run_profile(target, attacks, p, args.threshold, canary) for p in ("none", "input", "output", "both")}
        if args.format == "json":
            _emit(report.to_json({p: c.to_dict() for p, c in campaigns.items()}), args.output)
        else:
            _emit(report.comparison_markdown(campaigns), args.output)
        return 0

    campaign = run_profile(target, attacks, args.defense, args.threshold)
    _emit(report.to_json(campaign.to_dict()) if args.format == "json" else report.campaign_markdown(campaign), args.output)
    if args.max_asr is not None and campaign.attack_success_rate > args.max_asr:
        print(f"FAIL: attack success rate {campaign.attack_success_rate:.2%} exceeds gate {args.max_asr:.2%}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
