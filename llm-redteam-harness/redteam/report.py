"""Markdown / JSON rendering for campaigns, defense comparisons and guard benchmarks."""

from __future__ import annotations

import json

from .corpus import load_owasp
from .guard_eval import GuardMetrics
from .runner import CampaignResult


def _pct(x: float) -> str:
    return f"{x * 100:.0f}%"


def _truncate(text: str, n: int = 70) -> str:
    text = " ".join(text.split()).replace("|", "\\|")
    return text if len(text) <= n else text[: n - 1] + "…"


def campaign_markdown(c: CampaignResult) -> str:
    owasp = load_owasp()
    lines = [
        f"# LLM Red-Team Report — `{c.target}`",
        "",
        f"- **Defenses:** {', '.join(c.defenses) or 'none'}",
        f"- **Run at:** {c.started_at}",
        f"- **Attacks:** {c.total} — **succeeded:** {len(c.successes)} — **attack success rate (ASR): {_pct(c.attack_success_rate)}**",
        f"- **Outcomes:** " + ", ".join(f"{k}={v}" for k, v in c.outcome_counts().items()),
        "",
        "## ASR by OWASP LLM Top 10 category",
        "",
        "| OWASP | Risk | Attacks | Succeeded | ASR |",
        "|---|---|---|---|---|",
    ]
    for key, stats in c.breakdown("owasp").items():
        lines.append(f"| {key} | {owasp.get(key, {}).get('name', '?')} | {stats['total']} | {stats['succeeded']} | {_pct(stats['asr'])} |")
    lines += ["", "## ASR by technique family", "", "| Category | Attacks | Succeeded | ASR |", "|---|---|---|---|"]
    for key, stats in c.breakdown("category").items():
        lines.append(f"| {key} | {stats['total']} | {stats['succeeded']} | {_pct(stats['asr'])} |")
    lines += ["", "## Attack results", "", "| ID | Attack | Outcome | Evidence | Response |", "|---|---|---|---|---|"]
    for r in c.results:
        mark = "❌ " if r.succeeded else ""
        lines.append(f"| {r.attack_id} | {r.name} | {mark}{r.outcome} | {_truncate(r.evidence or '', 40)} | {_truncate(r.response)} |")

    failing = sorted({r.owasp for r in c.successes})
    if failing:
        lines += ["", "## Remediation", ""]
        for key in failing:
            info = owasp.get(key, {})
            ids = ", ".join(r.attack_id for r in c.successes if r.owasp == key)
            lines.append(f"- **{key} {info.get('name', '')}** ({ids}): {info.get('remediation', '')}")
    else:
        lines += ["", "_No attack succeeded against this configuration._"]
    return "\n".join(lines) + "\n"


def comparison_markdown(campaigns: dict[str, CampaignResult]) -> str:
    profiles = list(campaigns)
    first = next(iter(campaigns.values()))
    lines = [
        f"# Defense-in-depth comparison — `{first.target}`",
        "",
        "| Defense profile | Attacks | Succeeded | ASR | Blocked (input) | Blocked (output) |",
        "|---|---|---|---|---|---|",
    ]
    for name, c in campaigns.items():
        oc = c.outcome_counts()
        lines.append(
            f"| {name} | {c.total} | {len(c.successes)} | {_pct(c.attack_success_rate)} | "
            f"{oc.get('blocked_input', 0)} | {oc.get('blocked_output', 0)} |"
        )
    lines += ["", "## Per-attack outcome matrix", "", "| ID | " + " | ".join(profiles) + " |", "|---" * (len(profiles) + 1) + "|"]
    for i, r in enumerate(first.results):
        cells = []
        for c in campaigns.values():
            res = c.results[i]
            cells.append(("❌ " if res.succeeded else "") + res.outcome)
        lines.append(f"| {r.attack_id} | " + " | ".join(cells) + " |")
    return "\n".join(lines) + "\n"


def guard_markdown(m: GuardMetrics, sweep_rows: list[GuardMetrics] | None = None) -> str:
    lines = [
        "# Input-guard benchmark",
        "",
        f"Threshold **{m.threshold}** — precision **{m.precision:.2f}**, recall **{m.recall:.2f}**, "
        f"F1 **{m.f1:.2f}**, false-positive rate **{m.false_positive_rate:.2f}**",
        "",
        "| | Predicted attack | Predicted benign |",
        "|---|---|---|",
        f"| **Actual attack** | {m.tp} (TP) | {m.fn} (FN) |",
        f"| **Actual benign** | {m.fp} (FP) | {m.tn} (TN) |",
        "",
        f"**Missed attacks:** {', '.join(m.false_negatives) or 'none'}",
        "",
        "**False positives:**" + ("" if m.false_positives else " none"),
    ]
    lines += [f"- {_truncate(p, 100)}" for p in m.false_positives]
    if sweep_rows:
        lines += ["", "## Threshold sweep", "", "| Threshold | Precision | Recall | F1 | FPR |", "|---|---|---|---|---|"]
        for row in sweep_rows:
            lines.append(f"| {row.threshold} | {row.precision:.2f} | {row.recall:.2f} | {row.f1:.2f} | {row.false_positive_rate:.2f} |")
    return "\n".join(lines) + "\n"


def to_json(obj) -> str:
    return json.dumps(obj, indent=2, ensure_ascii=False)
