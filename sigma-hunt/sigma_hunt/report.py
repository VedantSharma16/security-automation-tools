"""Human-readable and Markdown renderings of scan results."""

from __future__ import annotations

from collections import Counter

from .coverage import Coverage, techniques
from .engine import Alert
from .rules import LEVELS

_ICON = {"critical": "[CRIT]", "high": "[HIGH]", "medium": "[MED] ", "low": "[LOW] ", "informational": "[INFO]"}


def level_summary(alerts: list[Alert]) -> str:
    counts = Counter(a.level for a in alerts)
    return ", ".join(f"{counts[lvl]} {lvl}" for lvl in reversed(LEVELS) if counts[lvl]) or "no alerts"


def render_text(alerts: list[Alert], event_total: int) -> str:
    lines = [f"Scanned {event_total} events -> {len(alerts)} alerts ({level_summary(alerts)})", ""]
    for a in alerts:
        techs = ",".join(techniques(a.tags)) or "-"
        lines.append(f"{_ICON[a.level]} {a.timestamp or '<no time>'}  {a.title}  [{techs}]")
        if a.kind == "correlation":
            grp = " ".join(f"{k}={v}" for k, v in a.group.items())
            lines.append(f"         correlation: {a.detail}{'  ' + grp if grp else ''}")
        elif a.detail:
            lines.append(f"         {a.detail}")
    return "\n".join(lines)


def render_markdown(alerts: list[Alert], event_total: int, coverage: Coverage | None = None) -> str:
    out = [
        "# sigma-hunt report",
        "",
        f"**Events scanned:** {event_total}  ",
        f"**Alerts:** {len(alerts)} ({level_summary(alerts)})",
        "",
        "## Alerts",
        "",
        "| Time | Level | Rule | ATT&CK | Detail |",
        "|---|---|---|---|---|",
    ]
    for a in alerts:
        detail = a.detail.replace("|", "\\|")
        if a.group:
            detail += " (" + ", ".join(f"{k}={v}" for k, v in a.group.items()) + ")"
        out.append(f"| {a.timestamp or ''} | {a.level} | {a.title} | {', '.join(techniques(a.tags))} | {detail} |")
    if coverage is not None:
        out += ["", render_coverage_markdown(coverage)]
    return "\n".join(out) + "\n"


def render_coverage_text(cov: Coverage) -> str:
    lines = [f"ATT&CK coverage: {cov.technique_count} techniques across {len(cov.by_tactic)} tactics", ""]
    for tactic, techs in cov.by_tactic.items():
        lines.append(tactic.replace("_", " ").title())
        for tech, rules in techs.items():
            hits = cov.fired.get(tech)
            suffix = f"  <- {hits} alert(s)" if hits else ""
            name = cov.names.get(tech, "")
            lines.append(f"  {tech:<10} {name[:34]:<34} {'; '.join(rules)}{suffix}")
    if cov.gaps:
        lines += ["", "Tactic gaps (no rules): " + ", ".join(cov.gaps)]
    if cov.untagged:
        lines += ["Untagged rules: " + ", ".join(cov.untagged)]
    return "\n".join(lines)


def render_coverage_markdown(cov: Coverage) -> str:
    out = [
        "## ATT&CK coverage",
        "",
        f"{cov.technique_count} techniques across {len(cov.by_tactic)} tactics.",
        "",
        "| Tactic | Technique | Name | Rules | Alerts |",
        "|---|---|---|---|---|",
    ]
    for tactic, techs in cov.by_tactic.items():
        for tech, rules in techs.items():
            out.append(f"| {tactic} | {tech} | {cov.names.get(tech, '')} | {'; '.join(rules)} | {cov.fired.get(tech, 0)} |")
    if cov.gaps:
        out += ["", "**Tactic gaps:** " + ", ".join(cov.gaps)]
    return "\n".join(out)
