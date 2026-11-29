"""URL analysis: lookalike domains, deceptive anchors, and obfuscation tricks."""

from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlsplit

from .domains import (
    SUSPICIOUS_TLDS,
    URL_SHORTENERS,
    lookalike_brand,
    registrable_domain,
    tld,
)
from .models import Finding, Link, Severity

CRED_PATH_RE = re.compile(r"(?i)(login|signin|sign-in|verify|account|secure|update|password|webscr|auth|wp-admin|unlock)")
DOMAINISH_RE = re.compile(r"(?i)\b((?:[a-z0-9-]+\.)+[a-z]{2,})\b")


def host_of(url: str) -> str | None:
    try:
        parts = urlsplit(url if "://" in url else "http://" + url)
        return (parts.hostname or "").lower() or None
    except ValueError:
        return None


def is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return bool(re.fullmatch(r"\d{8,10}|0x[0-9a-f]{8}", host))  # decimal/hex-encoded IPv4


def analyze_link(link: Link, brands: dict[str, tuple[str, ...]]) -> list[Finding]:
    url = link.url
    host = host_of(url)
    if not host:
        return []
    findings: list[Finding] = []
    T = ["T1566.002"]

    def add(rule, sev, title, mitre=T):
        findings.append(Finding(rule, "url", sev, title, defang(url), list(mitre)))

    if link.display_text == "<form action>":
        add("html_form_post", Severity.HIGH, f"Embedded HTML form submits to {host}")

    if "@" in (urlsplit(url).netloc or ""):
        add("url_userinfo_trick", Severity.HIGH, "URL uses user@host syntax to disguise real destination")

    if is_ip(host):
        add("url_ip_host", Severity.HIGH, "Link points directly to an IP address")
    else:
        hit = lookalike_brand(host, brands)
        if hit:
            brand, reason = hit
            add("url_lookalike_domain", Severity.CRITICAL, f"Lookalike domain: {reason}", T + ["T1583.001"])
        if host.startswith("xn--") or ".xn--" in host:
            add("url_punycode", Severity.MEDIUM, "Internationalised (punycode) domain")
        if registrable_domain(host) in URL_SHORTENERS:
            add("url_shortener", Severity.MEDIUM, "URL shortener hides the final destination")
        if tld(host) in SUSPICIOUS_TLDS:
            add("url_suspicious_tld", Severity.LOW, f"High-abuse TLD .{tld(host)}")
        if host.count(".") >= 4:
            add("url_deep_subdomain", Severity.LOW, "Excessive subdomain nesting")

    if url.lower().startswith("http://") and CRED_PATH_RE.search(url):
        add("url_cleartext_credential_page", Severity.MEDIUM, "Credential-themed page served over plain HTTP")

    # Anchor text shows one domain, href goes to another: the classic phishing tell.
    if link.display_text and link.display_text != "<form action>":
        m = DOMAINISH_RE.search(link.display_text)
        if m:
            shown = registrable_domain(m.group(1).lower())
            if shown != registrable_domain(host) and "." in shown and not shown.endswith((".png", ".jpg")):
                findings.append(Finding(
                    "url_display_mismatch", "url", Severity.HIGH,
                    f"Link text shows '{shown}' but points to '{host}'",
                    f"text={link.display_text!r} href={defang(url)}", T,
                ))
    return findings


def analyze_links(links: list[Link], brands: dict[str, tuple[str, ...]]) -> list[Finding]:
    findings: list[Finding] = []
    for link in links:
        findings.extend(analyze_link(link, brands))
    return findings


def defang(url: str) -> str:
    """Make an IOC non-clickable for safe sharing in tickets and chat (hxxp://evil[.]com/path)."""
    out = re.sub(r"^http", "hxxp", url, flags=re.I)
    host = host_of(url)
    if host:
        idx = out.lower().find(host)
        if idx != -1:
            out = out[:idx] + host.replace(".", "[.]") + out[idx + len(host):]
    return out
