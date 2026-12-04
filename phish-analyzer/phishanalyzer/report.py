"""Render an analysis result as JSON or a Markdown incident ticket."""

from __future__ import annotations

import json

from .analyzer import AnalysisResult

_BADGE = {"malicious": "🔴 MALICIOUS", "suspicious": "🟠 SUSPICIOUS", "likely-benign": "🟢 LIKELY BENIGN"}


def to_json(result: AnalysisResult) -> str:
    return json.dumps(result.to_dict(), indent=2)


def to_markdown(result: AnalysisResult) -> str:
    d = result.to_dict()
    e = d["email"]
    auth = ", ".join(f"{k.upper()}={v}" for k, v in e["authentication"].items()) or "unavailable"
    lines = [
        f"# Phishing Triage Report — {_BADGE[d['verdict']]}",
        "",
        f"**Risk score:** {d['risk_score']}/100  ",
        f"**Subject:** {e['subject']}  ",
        f"**From:** {e['from_display_name']} <{e['from']}>  ",
        f"**Reply-To:** {e['reply_to'] or '—'}  ",
        f"**Return-Path:** {e['return_path'] or '—'}  ",
        f"**Authentication:** {auth}  ",
        f"**Relay hops:** {e['hops']}",
        "",
        "## Findings",
        "",
    ]
    if d["findings"]:
        lines += ["| Severity | Category | Finding | Detail | ATT&CK |", "|---|---|---|---|---|"]
        for f in d["findings"]:
            detail = f["detail"].replace("|", "\\|")
            lines.append(f"| {f['severity']} | {f['category']} | {f['title']} | {detail} | {f['mitre'] or ''} |")
    else:
        lines.append("_No indicators found._")

    lines += ["", "## Indicators of Compromise (defanged)", ""]
    any_ioc = False
    for key, label in (("urls", "URLs"), ("domains", "Domains"), ("sender_addresses", "Sender addresses"),
                       ("attachment_sha256", "Attachment SHA-256")):
        values = d["iocs"].get(key) or []
        if values:
            any_ioc = True
            lines.append(f"**{label}:**")
            lines += [f"- `{v}`" for v in values]
            lines.append("")
    if not any_ioc:
        lines += ["_None extracted._", ""]

    lines += ["## Analyst Assessment", "", d["narrative"] or "_Not generated._", ""]
    if d["llm_assessment"] and d["llm_assessment"].get("recommended_actions"):
        lines += ["## Recommended Actions", ""]
        lines += [f"{i}. {a}" for i, a in enumerate(d["llm_assessment"]["recommended_actions"], 1)]
        lines.append("")
    if d["mitre_techniques"]:
        lines += ["## MITRE ATT&CK", "", ", ".join(d["mitre_techniques"]), ""]
    return "\n".join(lines)
