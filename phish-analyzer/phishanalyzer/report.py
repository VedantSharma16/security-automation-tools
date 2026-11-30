"""Build the triage report and render it as JSON or Markdown."""

from __future__ import annotations

import json

from .detectors import url_host, parse_auth_results, run_detectors
from .domains import DEFAULT_PROTECTED_DOMAINS, registrable_domain
from .intent import IntentAssessment, IntentClassifier, defang, defang_host
from .models import ParsedEmail
from .scoring import mitre_techniques, score, severity_breakdown, verdict

MALICIOUS_INTENTS = {"credential_phishing", "bec_payment_fraud", "malware_delivery", "scam_or_extortion"}

ACTIONS = {
    "MALICIOUS": [
        "Quarantine the message and purge copies from all mailboxes (search by Message-ID / sender).",
        "Block the sender domain, URLs and attachment hashes listed under IOCs at the gateway/proxy/EDR.",
        "Identify recipients who clicked or opened attachments; reset credentials and revoke sessions.",
    ],
    "LIKELY_PHISHING": [
        "Quarantine pending analyst review; detonate URLs/attachments in a sandbox.",
        "Check proxy/EDR logs for clicks on the listed URLs.",
    ],
    "SUSPICIOUS": ["Analyst review recommended; consider adding an external-sender warning banner."],
    "NO_STRONG_INDICATORS": ["No action required beyond normal user reporting."],
}


def extract_iocs(pe: ParsedEmail) -> dict:
    hosts = sorted({h for h in (url_host(l.url) for l in pe.links) if h})
    return {
        "sender": pe.from_addr,
        "reply_to": pe.reply_to or None,
        "urls": sorted({defang(l.url) for l in pe.links}),
        "domains": [defang_host(h) for h in hosts],
        "attachment_sha256": [{"filename": a.filename, "sha256": a.sha256} for a in pe.attachments],
    }


def build_report(pe: ParsedEmail, classifier: IntentClassifier | None = None,
                 protected: tuple[str, ...] = DEFAULT_PROTECTED_DOMAINS) -> dict:
    # Recipients' own domains are the most likely targets of cousin-domain BEC.
    recipient_domains = {registrable_domain(a.rsplit("@", 1)[1]) for a in pe.to if "@" in a}
    protected = tuple(protected) + tuple(sorted(recipient_domains - set(protected)))
    findings = run_detectors(pe, protected)
    s = score(findings)
    v = verdict(s, findings)
    intent: IntentAssessment | None = classifier.classify(pe) if classifier else None

    notes = []
    if intent:
        if intent.manipulation_attempt:
            notes.append("Intent classifier reports the email attempted to manipulate an AI reviewer.")
        if v == "NO_STRONG_INDICATORS" and intent.intent in MALICIOUS_INTENTS and intent.confidence >= 0.7:
            notes.append("Deterministic rules found little, but intent analysis suggests "
                         f"{intent.intent} - escalate for human review.")
    return {
        "subject": pe.subject,
        "from": {"display": pe.from_display, "address": pe.from_addr},
        "reply_to": pe.reply_to,
        "date": pe.date,
        "authentication": parse_auth_results(pe.auth_results),
        "received_hops": len(pe.received),
        "score": s,
        "verdict": v,
        "severity_breakdown": severity_breakdown(findings),
        "mitre_attack": mitre_techniques(findings),
        "findings": [f.to_dict() for f in findings],
        "intent": intent.to_dict() if intent else None,
        "notes": notes,
        "iocs": extract_iocs(pe),
        "recommended_actions": ACTIONS[v],
    }


def to_json(report: dict) -> str:
    return json.dumps(report, indent=2, ensure_ascii=False)


def to_markdown(report: dict) -> str:
    r = report
    out = [
        f"# Phishing Triage Report — {r['verdict']} (score {r['score']}/100)",
        "",
        f"- **Subject:** {r['subject']}",
        f"- **From:** {r['from']['display']} <{r['from']['address']}>",
    ]
    if r["reply_to"]:
        out.append(f"- **Reply-To:** {r['reply_to']}")
    auth = ", ".join(f"{k}={v}" for k, v in r["authentication"].items()) or "none present"
    out += [f"- **Authentication:** {auth}", f"- **Received hops:** {r['received_hops']}"]
    if r["mitre_attack"]:
        out.append(f"- **MITRE ATT&CK:** {', '.join(r['mitre_attack'])}")
    if r["intent"]:
        i = r["intent"]
        flag = " ⚠ manipulation attempt detected" if i["manipulation_attempt"] else ""
        out.append(f"- **Intent ({i['source']}):** {i['intent']} ({i['confidence']:.0%}){flag} — {i['rationale']}")
    for n in r["notes"]:
        out.append(f"- **Note:** {n}")

    out += ["", "## Findings", ""]
    if r["findings"]:
        out += ["| Severity | Rule | Finding | Evidence |", "|---|---|---|---|"]
        for f in r["findings"]:
            ev = defang(f["evidence"]).replace("|", "\\|")
            out.append(f"| {f['severity']} | {f['rule_id']} | {f['title']} | {ev} |")
    else:
        out.append("No findings.")

    iocs = r["iocs"]
    out += ["", "## IOCs (defanged)", ""]
    out.append(f"- Sender: `{iocs['sender']}`")
    for u in iocs["urls"]:
        out.append(f"- URL: `{u}`")
    for a in iocs["attachment_sha256"]:
        out.append(f"- Attachment: `{a['filename']}` sha256 `{a['sha256']}`")
    out += ["", "## Recommended actions", ""] + [f"1. {a}" for a in r["recommended_actions"]]
    return "\n".join(out) + "\n"
