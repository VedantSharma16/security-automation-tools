"""Render analysis reports as JSON, Markdown, or a flat IOC CSV."""

from __future__ import annotations

import csv
import io
import json

VERDICT_BADGE = {
    "CLEAN": "CLEAN",
    "SUSPICIOUS": "SUSPICIOUS",
    "LIKELY_PHISHING": "LIKELY PHISHING",
    "MALICIOUS": "MALICIOUS",
}


def to_json(report: dict | list[dict]) -> str:
    return json.dumps(report, indent=2, ensure_ascii=False)


def _md_escape(text: str) -> str:
    return str(text).replace("|", "\\|").replace("\n", " ")


def to_markdown(report: dict) -> str:
    s = report["summary"]
    m = report["message"]
    out = [
        f"# Phishing Analysis: {VERDICT_BADGE[s['verdict']]} ({s['risk_score']}/100)",
        "",
        f"- **Subject:** {_md_escape(m['subject'])}",
        f"- **From:** {_md_escape(m['from'])}",
    ]
    if m["reply_to"]:
        out.append(f"- **Reply-To:** {m['reply_to']}")
    auth = ", ".join(f"{k}={v}" for k, v in m["authentication"].items()) or "not present"
    out += [
        f"- **Authentication:** {auth}",
        f"- **Links / attachments:** {m['link_count']} / {m['attachment_count']}",
        f"- **Highest severity:** {s['highest_severity']}",
        "",
    ]
    if report.get("narrative"):
        out += ["## Analyst Narrative", "", report["narrative"], ""]

    out += ["## Findings", ""]
    if report["findings"]:
        out += ["| Severity | Category | Finding | Evidence |", "|---|---|---|---|"]
        for f in report["findings"]:
            out.append(f"| {f['severity']} | {f['category']} | {_md_escape(f['title'])} | `{_md_escape(f['evidence'])}` |")
    else:
        out.append("No indicators detected.")
    out.append("")

    if report["mitre_attack"]:
        out += ["## MITRE ATT&CK", ""]
        out += [f"- **{t['id']}** {t['name']}" for t in report["mitre_attack"]]
        out.append("")

    iocs = report["iocs"]
    if iocs["urls_defanged"] or iocs["attachments"]:
        out += ["## Observables (defanged)", ""]
        out += [f"- URL: `{u}`" for u in iocs["urls_defanged"]]
        out += [f"- File: `{a['filename']}` sha256 `{a['sha256']}`" for a in iocs["attachments"]]
        out.append("")

    out += ["## Recommended Actions", ""]
    out += [f"{i}. {a}" for i, a in enumerate(report["recommended_actions"], 1)]
    return "\n".join(out) + "\n"


def iocs_to_csv(reports: list[dict]) -> str:
    """Flatten IOCs from one or more reports into type,value,context rows for SIEM/blocklist import."""
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["type", "value", "verdict", "source"])
    for r in reports:
        v, src, iocs = r["summary"]["verdict"], r.get("source") or "", r["iocs"]
        if iocs["sender"]:
            w.writerow(["email", iocs["sender"], v, src])
        if iocs["reply_to"] and iocs["reply_to"] != iocs["sender"]:
            w.writerow(["email", iocs["reply_to"], v, src])
        for d in iocs["domains"]:
            w.writerow(["domain", d, v, src])
        for ip in iocs.get("ips", []):
            w.writerow(["ip", ip, v, src])
        for u in iocs["urls"]:
            w.writerow(["url", u, v, src])
        for a in iocs["attachments"]:
            w.writerow(["sha256", a["sha256"], v, src])
    return buf.getvalue()
