"""Header analysis: sender authentication and identity-spoofing indicators."""

from __future__ import annotations

import re

from .domains import FREEMAIL, is_legit_brand_domain, registrable_domain
from .models import Finding, ParsedEmail, Severity

AUTH_RE = re.compile(r"\b(spf|dkim|dmarc)\s*=\s*([a-z]+)", re.I)
FAIL_RESULTS = {"fail", "softfail", "permerror"}
NEUTRAL_RESULTS = {"none", "neutral", "temperror"}


def _domain(addr: str | None) -> str | None:
    if not addr or "@" not in addr:
        return None
    return registrable_domain(addr.rsplit("@", 1)[1])


def parse_auth_results(values: list[str]) -> dict[str, str]:
    """Return {'spf': 'pass', 'dkim': 'fail', ...} from Authentication-Results headers.

    Only the first (top-most, i.e. added by our own receiving MTA) result per
    mechanism is trusted; later headers could have been forged by the sender.
    """
    results: dict[str, str] = {}
    for value in values:
        for mech, res in AUTH_RE.findall(value):
            results.setdefault(mech.lower(), res.lower())
    return results


def analyze_headers(email: ParsedEmail, brands: dict[str, tuple[str, ...]]) -> list[Finding]:
    findings: list[Finding] = []
    from_dom = _domain(email.from_address)
    auth = parse_auth_results(email.authentication_results)

    # --- SPF / DKIM / DMARC ---------------------------------------------------
    if auth.get("dmarc") in FAIL_RESULTS:
        findings.append(Finding(
            "auth_dmarc_fail", "header", Severity.HIGH,
            "DMARC authentication failed",
            f"dmarc={auth['dmarc']} for From domain {from_dom}",
            ["T1566", "T1656"],
        ))
    for mech in ("spf", "dkim"):
        res = auth.get(mech)
        if res in FAIL_RESULTS:
            findings.append(Finding(
                f"auth_{mech}_fail", "header", Severity.MEDIUM,
                f"{mech.upper()} check failed", f"{mech}={res}", ["T1566"],
            ))
    if not auth:
        findings.append(Finding(
            "auth_missing", "header", Severity.LOW,
            "No Authentication-Results header",
            "Sender authentication could not be verified from headers",
        ))
    elif all(auth.get(m) in NEUTRAL_RESULTS | {None} for m in ("spf", "dkim", "dmarc")):
        findings.append(Finding(
            "auth_unverified", "header", Severity.LOW,
            "Sender not authenticated by SPF, DKIM or DMARC",
            ", ".join(f"{k}={v}" for k, v in auth.items()),
        ))

    # --- Identity mismatches --------------------------------------------------
    reply_dom = _domain(email.reply_to)
    if reply_dom and from_dom and reply_dom != from_dom:
        sev = Severity.HIGH if reply_dom in FREEMAIL else Severity.MEDIUM
        findings.append(Finding(
            "reply_to_mismatch", "header", sev,
            "Reply-To domain differs from From domain",
            f"From: {email.from_address} / Reply-To: {email.reply_to}",
            ["T1566", "T1656"],
        ))

    rp_dom = _domain(email.return_path)
    if rp_dom and from_dom and rp_dom != from_dom and auth.get("dmarc") != "pass":
        findings.append(Finding(
            "return_path_mismatch", "header", Severity.LOW,
            "Envelope sender (Return-Path) differs from From domain",
            f"From: {email.from_address} / Return-Path: {email.return_path}",
        ))

    # --- Display-name impersonation -----------------------------------------
    display = email.from_display.lower()
    squashed = re.sub(r"[\s\-_.]", "", display)
    for brand in brands:
        hit = (brand in squashed) if len(brand) >= 5 else bool(re.search(rf"\b{brand}\b", display))
        if hit:
            if from_dom and not is_legit_brand_domain(from_dom, brands):
                findings.append(Finding(
                    "display_name_impersonation", "header", Severity.HIGH,
                    f"Display name claims to be '{brand}' but sender domain is not",
                    f'"{email.from_display}" <{email.from_address}>',
                    ["T1656", "T1036"],
                ))
            break

    if email.message_id and from_dom:
        m = re.search(r"@([^>\s]+)>?", email.message_id)
        if m and registrable_domain(m.group(1)) not in (from_dom, rp_dom) and from_dom in FREEMAIL:
            findings.append(Finding(
                "message_id_mismatch", "header", Severity.LOW,
                "Message-ID host inconsistent with freemail sender",
                f"Message-ID: {email.message_id}",
            ))
    return findings
