"""Domain helpers: registrable-domain approximation, lookalike detection.

A full Public Suffix List is deliberately not bundled; a small set of common
multi-label suffixes covers the vast majority of real-world mail.
"""

from __future__ import annotations

import unicodedata

MULTI_LABEL_SUFFIXES = {
    "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au", "edu.au",
    "gov.au", "co.nz", "co.in", "co.jp", "com.br", "com.cn", "com.mx", "co.za",
}

# Brands most frequently impersonated in credential-phishing campaigns.
DEFAULT_PROTECTED_DOMAINS = (
    "microsoft.com", "office.com", "outlook.com", "live.com", "google.com",
    "gmail.com", "apple.com", "icloud.com", "amazon.com", "paypal.com",
    "docusign.net", "docusign.com", "dropbox.com", "linkedin.com", "netflix.com",
    "adobe.com", "dhl.com", "fedex.com", "ups.com", "wellsfargo.com",
    "chase.com", "bankofamerica.com", "okta.com", "salesforce.com", "github.com",
)

# Legitimate domains owned by protected brands that would otherwise trip the
# brand-embedding / typosquat heuristics.
KNOWN_GOOD_DOMAINS = frozenset({
    "microsoftonline.com", "office365.com", "office.net", "sharepoint.com", "onmicrosoft.com",
    "microsoft365.com", "outlook.office365.com", "googleusercontent.com", "googlemail.com",
    "google.co.uk", "amazonaws.com", "amazon.co.uk", "githubusercontent.com", "github.io",
    "paypal-community.com", "paypalobjects.com", "appleid.apple.com", "linkedin-ei.com",
    "docusign.eu", "dropboxusercontent.com", "adobesign.com", "salesforce-sites.com", "okta-emea.com",
})

# Visually confusable sequences / characters mapped to their ASCII lookalike.
HOMOGLYPHS = {
    "rn": "m", "vv": "w", "cl": "d", "0": "o", "1": "l", "3": "e", "5": "s", "@": "a",
    # Cyrillic and Greek letters that render identically to Latin ones
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x", "у": "y", "і": "i",
    "ј": "j", "ѕ": "s", "ԁ": "d", "ο": "o", "α": "a", "ν": "v", "ι": "i", "κ": "k",
}


def registrable_domain(host: str) -> str:
    """Approximate eTLD+1: 'login.mail.example.co.uk' -> 'example.co.uk'."""
    host = host.lower().strip(".").split(":")[0]
    labels = host.split(".")
    if len(labels) <= 2:
        return host
    if ".".join(labels[-2:]) in MULTI_LABEL_SUFFIXES:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def decode_idna(host: str) -> str:
    """Decode punycode labels (xn--) to Unicode; return input unchanged on failure."""
    try:
        return host.encode("ascii").decode("idna")
    except (UnicodeError, UnicodeEncodeError):
        return host


def skeleton(domain: str) -> str:
    """Normalize a domain to a 'visual skeleton' so confusables compare equal."""
    d = unicodedata.normalize("NFKC", decode_idna(domain.lower()))
    for src, dst in sorted(HOMOGLYPHS.items(), key=lambda kv: -len(kv[0])):
        d = d.replace(src, dst)
    return d.replace("-", "")


def levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    if len(a) < len(b):
        a, b = b, a
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def _label(domain: str) -> str:
    return domain.split(".")[0]


def find_lookalike(domain: str, protected: tuple[str, ...] = DEFAULT_PROTECTED_DOMAINS) -> tuple[str, str] | None:
    """Return (impersonated_domain, technique) if ``domain`` imitates a protected one.

    Techniques detected: homoglyph/IDN substitution, small edit distance
    (typosquat), and brand-name embedding (e.g. 'microsoft-login.com').
    """
    reg = registrable_domain(domain)
    if not reg or reg in protected or reg in KNOWN_GOOD_DOMAINS:
        return None
    reg_skel = skeleton(reg)
    reg_label = _label(reg)
    tokens = set(_label(decode_idna(reg)).split("-"))
    for target in protected:
        t_label = _label(target)
        t_skel = _label(skeleton(target))
        if reg_skel == skeleton(target) or (_label(reg_skel) == t_skel and reg_label != t_label):
            return target, "homoglyph"
        if len(t_label) >= 5 and levenshtein(reg_label, t_label) <= (1 if len(t_label) < 8 else 2):
            return target, "typosquat"
        # 'microsoft-support', 'micros0ft-login', 'dhl-parcel-notice'
        skel_tokens = {skeleton(t) for t in tokens}
        if len(tokens) > 1 and (t_label in tokens or t_skel in skel_tokens):
            return target, "brand-embedding"
        if len(t_label) >= 6 and t_skel in _label(reg_skel) and reg_label != t_label:
            return target, "brand-embedding"
    return None
