"""Sender-authentication and header-consistency checks.

Reads the receiving MTA's ``Authentication-Results`` header (RFC 8601) rather
than re-doing SPF/DKIM/DMARC lookups, so analysis is offline and reproducible
— exactly what an analyst does first when a user reports a suspicious email.
"""

from __future__ import annotations

import re

from .findings import Finding
from .parser import ParsedEmail, domain_of

_AUTH_RE = re.compile(r"\b(spf|dkim|dmarc)\s*=\s*([a-z]+)", re.IGNORECASE)

FREEMAIL_DOMAINS = {
    "gmail.com", "outlook.com", "hotmail.com", "yahoo.com", "aol.com",
    "proton.me", "protonmail.com", "icloud.com", "gmx.com", "mail.com",
}


def parse_auth_results(values: list[str]) -> dict[str, str]:
    """Return {'spf': 'pass', 'dkim': 'fail', ...}. First verdict per method wins
    (the top-most header is the one added by the closest trusted MTA)."""
    results: dict[str, str] = {}
    for value in values:
        for method, verdict in _AUTH_RE.findall(value):
            results.setdefault(method.lower(), verdict.lower())
    return results


def org_domain(domain: str | None) -> str | None:
    """Very small approximation of the organizational domain (last two labels,
    or three for common two-level public suffixes like co.uk)."""
    if not domain:
        return None
    labels = domain.lower().strip(".").split(".")
    if len(labels) >= 3 and labels[-2] in {"co", "com", "org", "net", "ac", "gov"} and len(labels[-1]) == 2:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def analyze_headers(email: ParsedEmail) -> list[Finding]:
    findings: list[Finding] = []
    auth = parse_auth_results(email.authentication_results)
    from_domain = domain_of(email.from_address)

    if not email.authentication_results:
        findings.append(Finding(
            "auth", "low", "No Authentication-Results header",
            "SPF/DKIM/DMARC verdicts are unavailable; sender cannot be verified from headers alone.",
        ))
    else:
        for method in ("spf", "dkim", "dmarc"):
            verdict = auth.get(method)
            if verdict in ("fail", "permerror"):
                sev = "high" if method == "dmarc" else "medium"
                findings.append(Finding(
                    "auth", sev, f"{method.upper()} {verdict}",
                    f"The receiving server recorded {method}={verdict} for this message.",
                    "T1566",
                ))
            elif verdict in ("softfail", "neutral", "none", "temperror"):
                findings.append(Finding(
                    "auth", "low", f"{method.upper()} {verdict}",
                    f"{method}={verdict}: the sender domain does not strongly assert this source.",
                ))
            elif verdict is None:
                findings.append(Finding(
                    "auth", "low", f"{method.upper()} result missing",
                    f"No {method} verdict present in Authentication-Results.",
                ))

    rp_domain = domain_of(email.return_path)
    if from_domain and rp_domain and org_domain(from_domain) != org_domain(rp_domain):
        findings.append(Finding(
            "sender", "medium", "Return-Path / From domain mismatch",
            f"Envelope sender domain '{rp_domain}' does not align with From domain '{from_domain}'.",
            "T1566",
        ))

    rt_domain = domain_of(email.reply_to)
    if from_domain and rt_domain and org_domain(from_domain) != org_domain(rt_domain):
        sev = "high" if rt_domain in FREEMAIL_DOMAINS else "medium"
        findings.append(Finding(
            "sender", sev, "Reply-To redirects to a different domain",
            f"Replies go to '{email.reply_to}' instead of the From domain '{from_domain}' "
            "— a classic BEC / credential-reply pattern.",
            "T1566",
        ))

    display = email.from_display_name or ""
    embedded = re.search(r"[\w.+-]+@([\w-]+\.[\w.-]+)", display)
    if embedded and from_domain and org_domain(embedded.group(1).lower()) != org_domain(from_domain):
        findings.append(Finding(
            "sender", "high", "Display name spoofs a different address",
            f"Display name contains '{embedded.group(0)}' but the real sender is '{email.from_address}'.",
            "T1656",
        ))

    return findings
