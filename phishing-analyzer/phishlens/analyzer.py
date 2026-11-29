"""Pipeline orchestration: ParsedEmail -> findings -> score -> report dict."""

from __future__ import annotations

from datetime import datetime, timezone

from . import __version__
from .attachment_rules import analyze_attachments
from .content_rules import analyze_content
from .domains import load_brands, registrable_domain
from .header_rules import analyze_headers, parse_auth_results
from .models import Finding, ParsedEmail
from .scoring import score
from .url_rules import analyze_links, defang, host_of, is_ip

MITRE_NAMES = {
    "T1566": "Phishing",
    "T1566.001": "Phishing: Spearphishing Attachment",
    "T1566.002": "Phishing: Spearphishing Link",
    "T1656": "Impersonation",
    "T1036": "Masquerading",
    "T1036.002": "Masquerading: Right-to-Left Override",
    "T1036.007": "Masquerading: Double File Extension",
    "T1036.008": "Masquerading: Masquerade File Type",
    "T1027.006": "Obfuscated Files or Information: HTML Smuggling",
    "T1027.013": "Obfuscated Files or Information: Encrypted/Encoded File",
    "T1056.003": "Input Capture: Web Portal Capture",
    "T1059.005": "Command and Scripting Interpreter: Visual Basic",
    "T1204.002": "User Execution: Malicious File",
    "T1553.005": "Subvert Trust Controls: Mark-of-the-Web Bypass",
    "T1583.001": "Acquire Infrastructure: Domains",
    "T1657": "Financial Theft",
}

ACTIONS = {
    "url": "Block the listed URLs/domains at the web proxy and DNS resolver; search proxy logs for any user who clicked.",
    "attachment": "Block attachment SHA-256 hashes in EDR/mail gateway; detonate in a sandbox and hunt for the hashes on endpoints.",
    "header": "Purge the message from all mailboxes (search by sender + subject) and add the sender domain to the block list.",
    "content_payment_lure": "Verify any payment or bank-detail change out-of-band with a known contact before acting (possible BEC).",
    "credential": "If any recipient entered credentials: reset the password, revoke sessions/tokens, and review sign-in logs and mailbox rules.",
}


def extract_iocs(email: ParsedEmail) -> dict:
    urls = sorted({l.url for l in email.links})
    hosts = {h for u in urls if (h := host_of(u))}
    ips = sorted(h for h in hosts if is_ip(h))
    domains = sorted({registrable_domain(h) for h in hosts if h not in ips})
    return {
        "sender": email.from_address or None,
        "reply_to": email.reply_to,
        "return_path": email.return_path,
        "urls": urls,
        "urls_defanged": [defang(u) for u in urls],
        "domains": domains,
        "ips": ips,
        "attachments": [
            {"filename": a.filename, "sha256": a.sha256, "size": a.size, "content_type": a.content_type}
            for a in email.attachments
        ],
    }


def recommended_actions(findings: list[Finding], verdict: str) -> list[str]:
    if verdict == "CLEAN":
        return ["No action required. Release to user if quarantined."]
    cats = {f.category for f in findings}
    rules = {f.rule for f in findings}
    actions = []
    if verdict in ("LIKELY_PHISHING", "MALICIOUS"):
        actions.append(ACTIONS["header"])
    if "url" in cats:
        actions.append(ACTIONS["url"])
    if "attachment" in cats:
        actions.append(ACTIONS["attachment"])
    if "content_payment_lure" in rules:
        actions.append(ACTIONS["content_payment_lure"])
    if rules & {"content_credential_lure", "url_lookalike_domain", "html_form_post", "attachment_html_credential_form"}:
        actions.append(ACTIONS["credential"])
    if verdict == "SUSPICIOUS":
        actions.append("Hold for analyst review; confirm with the purported sender via a known channel.")
    return actions


def analyze(email: ParsedEmail, brands_path: str | None = None, source: str | None = None) -> dict:
    brands = load_brands(brands_path)
    findings = (
        analyze_headers(email, brands)
        + analyze_links(email.links, brands)
        + analyze_attachments(email.attachments)
        + analyze_content(email)
    )
    findings.sort(key=lambda f: f.severity, reverse=True)
    summary = score(findings)
    techniques = sorted({t for f in findings for t in f.mitre})
    return {
        "tool": f"phishlens {__version__}",
        "analyzed_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "source": source,
        "message": {
            "subject": email.subject,
            "from": f"{email.from_display} <{email.from_address}>".strip(),
            "reply_to": email.reply_to,
            "date": email.date,
            "message_id": email.message_id,
            "authentication": parse_auth_results(email.authentication_results),
            "received_hops": len(email.received),
            "link_count": len(email.links),
            "attachment_count": len(email.attachments),
        },
        "summary": summary,
        "findings": [f.to_dict() for f in findings],
        "mitre_attack": [{"id": t, "name": MITRE_NAMES.get(t, "")} for t in techniques],
        "iocs": extract_iocs(email),
        "recommended_actions": recommended_actions(findings, summary["verdict"]),
    }
