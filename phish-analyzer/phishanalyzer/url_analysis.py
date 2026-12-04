"""Static URL heuristics: no URL is ever requested.

Checks cover the tricks that show up in real credential-phishing kits:
anchor-text/href mismatch, raw IP hosts, punycode / homoglyph lookalikes,
typosquats of commonly impersonated brands, shorteners, abused TLDs,
userinfo (``@``) obfuscation and brand names buried in subdomains.
"""

from __future__ import annotations

import ipaddress
import json
import re
from functools import lru_cache
from pathlib import Path
from urllib.parse import urlsplit

from .findings import Finding
from .header_analysis import org_domain
from .parser import Link, ParsedEmail, domain_of

DATA_PATH = Path(__file__).resolve().parent.parent / "data" / "brands.json"

# Visually confusable ASCII substitutions used in typosquats.
_HOMOGLYPHS = str.maketrans({"0": "o", "1": "l", "3": "e", "5": "s", "4": "a", "7": "t", "8": "b"})
_MULTI_HOMOGLYPHS = (("rn", "m"), ("vv", "w"), ("cl", "d"))


@lru_cache(maxsize=1)
def load_reference_data(path: str = str(DATA_PATH)) -> dict:
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    if len(a) < len(b):
        a, b = b, a
    previous = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        current = [i]
        for j, cb in enumerate(b, 1):
            current.append(min(previous[j] + 1, current[j - 1] + 1, previous[j - 1] + (ca != cb)))
        previous = current
    return previous[-1]


def normalize_confusables(label: str) -> str:
    label = label.lower().translate(_HOMOGLYPHS)
    for src, dst in _MULTI_HOMOGLYPHS:
        label = label.replace(src, dst)
    return label


def _host(url: str) -> str | None:
    try:
        parts = urlsplit(url if "://" in url else f"http://{url}")
        return (parts.hostname or "").lower() or None
    except ValueError:
        return None


def _looks_like_url(text: str) -> bool:
    return bool(re.match(r"^(https?://)?([\w-]+\.)+[a-z]{2,}(/\S*)?$", text.strip(), re.IGNORECASE))


def brand_lookalike(host: str, brands: dict[str, list[str]]) -> str | None:
    """Return the impersonated brand if ``host``'s registrable label is a
    near-miss of a known brand domain (and not the brand itself)."""
    reg = org_domain(host) or host
    legit = {d for domains in brands.values() for d in domains}
    if reg in legit:
        return None
    label = reg.split(".")[0]
    normalized = normalize_confusables(label)
    for brand, domains in brands.items():
        for domain in domains:
            brand_label = domain.split(".")[0]
            if len(brand_label) < 4:
                continue
            if normalized == brand_label and label != brand_label:
                return brand  # homoglyph substitution, e.g. paypa1 / rnicrosoft
            if len(brand_label) >= 6 and levenshtein(label, brand_label) == 1:
                return brand  # single-character typo, e.g. paypall, amazom
            if len(brand_label) >= 6 and brand_label in normalized and label != brand_label:
                return brand  # brand embedded in label, e.g. paypal-secure-login, micros0ft-support
    return None


def analyze_link(link: Link, ref: dict) -> list[Finding]:
    findings: list[Finding] = []
    url = link.url
    host = _host(url)
    if not host:
        return findings
    brands = ref["brands"]
    reg = org_domain(host) or host

    if link.display_text and _looks_like_url(link.display_text):
        shown = _host(link.display_text)
        if shown and org_domain(shown) != reg:
            findings.append(Finding(
                "url", "high", "Link text disguises real destination",
                f"Anchor shows '{link.display_text}' but points to '{host}'.", "T1566.002",
            ))

    if link.display_text == "<form action>":
        findings.append(Finding(
            "url", "high", "HTML form posts data off-message",
            f"Embedded form submits to '{host}' — credential harvesting directly from the email body.",
            "T1566.002",
        ))

    try:
        ipaddress.ip_address(host)
        findings.append(Finding("url", "high", "URL uses a raw IP address",
                                f"'{url}' points to an IP literal instead of a domain.", "T1566.002"))
    except ValueError:
        pass

    if "xn--" in host:
        findings.append(Finding("url", "high", "Punycode (IDN) hostname",
                                f"'{host}' is internationalized and may render as a homograph of a trusted domain.",
                                "T1566.002"))

    brand = brand_lookalike(host, brands)
    if brand:
        findings.append(Finding("url", "high", f"Lookalike of '{brand}' domain",
                                f"'{host}' imitates a legitimate {brand} domain.", "T1566.002"))
    else:
        labels = host.split(".")[:-2]
        for brand_name, domains in brands.items():
            if any(lbl == d.split(".")[0] for lbl in labels for d in domains) and reg not in domains:
                findings.append(Finding("url", "medium", f"Brand name '{brand_name}' in subdomain",
                                        f"'{host}' places a brand name in a subdomain of unrelated '{reg}'.",
                                        "T1566.002"))
                break

    if reg in ref["url_shorteners"] or host in ref["url_shorteners"]:
        findings.append(Finding("url", "medium", "URL shortener hides destination",
                                f"'{url}' uses shortener '{host}'.", "T1566.002"))

    tld = host.rsplit(".", 1)[-1]
    if tld in ref["suspicious_tlds"]:
        findings.append(Finding("url", "low", f"Frequently abused TLD .{tld}",
                                f"'{host}' is registered under .{tld}.", None))

    if "@" in (urlsplit(url).netloc or ""):
        findings.append(Finding("url", "high", "Userinfo '@' obfuscation in URL",
                                f"'{url}' uses user@host syntax to hide the real host '{host}'.", "T1566.002"))

    if url.lower().startswith("http://"):
        findings.append(Finding("url", "low", "Unencrypted HTTP link", f"'{url}' is not HTTPS.", None))

    return findings


def analyze_sender_domains(email: ParsedEmail, ref: dict | None = None) -> list[Finding]:
    """Flag From / Reply-To / Return-Path domains that imitate a known brand."""
    ref = ref or load_reference_data()
    findings: list[Finding] = []
    seen: set[str] = set()
    for role, addr in (("From", email.from_address), ("Reply-To", email.reply_to),
                       ("Return-Path", email.return_path)):
        domain = domain_of(addr)
        if not domain or domain in seen:
            continue
        seen.add(domain)
        brand = brand_lookalike(domain, ref["brands"])
        if brand:
            findings.append(Finding(
                "sender", "high", f"{role} domain imitates '{brand}'",
                f"Sender domain '{domain}' is a lookalike of a legitimate {brand} domain.", "T1656",
            ))
    return findings


def analyze_urls(email: ParsedEmail, ref: dict | None = None) -> list[Finding]:
    ref = ref or load_reference_data()
    findings: list[Finding] = []
    seen: set[tuple[str, str]] = set()
    for link in email.links:
        for f in analyze_link(link, ref):
            key = (f.title, f.detail)
            if key not in seen:
                seen.add(key)
                findings.append(f)
    return findings
