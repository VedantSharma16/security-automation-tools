"""Body-language heuristics: social-engineering pressure and credential lures.

These are deliberately low-weight. Wording alone is a weak signal; it adds
context to technical indicators rather than driving a verdict on its own.
"""

from __future__ import annotations

import re

from .models import Finding, ParsedEmail, Severity

PATTERNS: dict[str, tuple[Severity, str, list[str]]] = {
    "urgency": (Severity.LOW, "Urgency / pressure language", [
        r"\burgent(ly)?\b", r"\bimmediate(ly)?\b", r"within \d+ hours", r"\bfinal (notice|warning)\b",
        r"\bact now\b", r"\bexpires? (today|soon)\b", r"\bas soon as possible\b",
    ]),
    "account_threat": (Severity.MEDIUM, "Threat of account suspension or loss", [
        r"\b(suspend|suspended|suspension|locked|disabled|terminated|deactivat\w+)\b.{0,40}\baccount\b",
        r"\baccount\b.{0,40}\b(suspend\w*|locked|disabled|terminated|deactivat\w+)\b",
        r"\bunusual (sign-?in|activity)\b",
    ]),
    "credential_lure": (Severity.MEDIUM, "Request to verify credentials or account details", [
        r"\b(verify|confirm|validate|update) (your )?(account|identity|password|credentials|details|information)\b",
        r"\b(log ?in|sign ?in) (here|now|below)\b", r"\breset your password\b",
    ]),
    "payment_lure": (Severity.MEDIUM, "Payment / invoice / bank-detail change request (BEC pattern)", [
        r"\b(wire|bank) transfer\b", r"\bnew (bank|banking|account) details\b", r"\boverdue invoice\b",
        r"\bgift cards?\b", r"\bupdated? (payment|remittance) (details|information)\b",
    ]),
    "mfa_lure": (Severity.MEDIUM, "MFA / QR-code lure", [
        r"\bscan (the|this) qr\b", r"\bmulti-?factor\b.{0,40}\b(expire|re-?enrol|update)\w*",
        r"\b(approve|accept) the (push|sign-?in) (request|notification)\b",
    ]),
}


def analyze_content(email: ParsedEmail) -> list[Finding]:
    text = f"{email.subject}\n{email.text_body}".lower()
    text = re.sub(r"\s+", " ", text)
    findings: list[Finding] = []
    for rule, (sev, title, regexes) in PATTERNS.items():
        hits = []
        for rx in regexes:
            m = re.search(rx, text)
            if m:
                hits.append(m.group(0))
        if hits:
            mitre = ["T1566", "T1657"] if rule == "payment_lure" else ["T1566"]
            findings.append(Finding(f"content_{rule}", "content", sev, title,
                                    "matched: " + "; ".join(repr(h) for h in hits[:3]), mitre))
    return findings
