"""Domain helpers: registrable-domain extraction, homoglyph folding, lookalike detection.

No public-suffix-list dependency: a small table of common multi-label suffixes is
enough for triage, and keeps the tool offline and dependency-free.
"""

from __future__ import annotations

import json
import re
from functools import lru_cache
from pathlib import Path

MULTI_LABEL_SUFFIXES = {
    "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au", "edu.au",
    "gov.au", "co.nz", "co.jp", "co.in", "com.br", "com.cn", "co.za", "com.sg",
}

# Characters attackers substitute for Latin letters. Folding maps each back so
# "paypa1" / "rnicrosoft" / Cyrillic "аpple" compare equal to the real brand.
HOMOGLYPHS = {
    "0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "8": "b", "@": "a",
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c",
    "у": "y", "х": "x", "і": "i", "ј": "j", "һ": "h",
    "ο": "o", "α": "a", "ε": "e", "ι": "i", "κ": "k",
}
MULTI_CHAR_HOMOGLYPHS = {"rn": "m", "vv": "w", "cl": "d"}

SUSPICIOUS_TLDS = {
    "zip", "mov", "top", "xyz", "click", "country", "gq", "tk", "ml", "cf", "ga",
    "work", "rest", "support", "cam", "icu", "buzz", "monster", "sbs", "live",
}

URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
    "rebrand.ly", "cutt.ly", "shorturl.at", "tiny.cc", "rb.gy", "s.id",
}

FREEMAIL = {
    "gmail.com", "outlook.com", "hotmail.com", "yahoo.com", "proton.me",
    "protonmail.com", "aol.com", "gmx.com", "mail.com", "icloud.com", "live.com",
}


def registrable_domain(host: str) -> str:
    """Return the registrable domain ("eTLD+1") for a hostname."""
    host = host.lower().strip(".")
    labels = host.split(".")
    if len(labels) <= 2:
        return host
    if ".".join(labels[-2:]) in MULTI_LABEL_SUFFIXES:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def tld(host: str) -> str:
    return host.lower().rstrip(".").rsplit(".", 1)[-1]


def fold_homoglyphs(text: str) -> str:
    text = text.lower()
    out = "".join(HOMOGLYPHS.get(ch, ch) for ch in text)
    for seq, repl in MULTI_CHAR_HOMOGLYPHS.items():
        out = out.replace(seq, repl)
    return out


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


def decode_idna(host: str) -> str:
    """Decode punycode labels (xn--) so homoglyph checks see the real characters."""
    try:
        return host.encode("ascii").decode("idna")
    except (UnicodeError, ValueError):
        return host


@lru_cache(maxsize=None)
def _load_brands(path: str | None) -> dict[str, tuple[str, ...]]:
    p = Path(path) if path else Path(__file__).parent / "data" / "brands.json"
    raw = json.loads(p.read_text(encoding="utf-8"))
    return {k.lower(): tuple(v) for k, v in raw.items() if not k.startswith("_")}


def load_brands(path: str | None = None) -> dict[str, tuple[str, ...]]:
    return _load_brands(str(path) if path else None)


def is_legit_brand_domain(host: str, brands: dict[str, tuple[str, ...]]) -> bool:
    reg = registrable_domain(host)
    return any(reg in domains for domains in brands.values())


def lookalike_brand(host: str, brands: dict[str, tuple[str, ...]]) -> tuple[str, str] | None:
    """Return (brand, reason) if host imitates a brand it doesn't belong to.

    Checks, in order: brand name embedded in a foreign domain
    (paypal.com.secure-login.ru, paypal-verify.net), homoglyph-folded match
    (paypa1.com, xn--pple-43d.com), and small edit distance (micros0ft, amaz0n).
    """
    if is_legit_brand_domain(host, brands):
        return None

    decoded = decode_idna(host.lower())
    reg_label = registrable_domain(decoded).split(".")[0]
    tokens = [t for t in re.split(r"[.\-_]", decoded) if t]
    folded_tokens = [fold_homoglyphs(t) for t in tokens]

    def _contains(toks: list[str], brand: str) -> bool:
        # Exact token match, or substring only for longer brands, so that
        # "purchase" doesn't flag "chase" but "paypalsecure" flags "paypal".
        return any(t == brand or (len(brand) >= 6 and brand in t) for t in toks)

    for brand in brands:
        if _contains(tokens, brand):
            return brand, f"brand name '{brand}' embedded in non-{brand} domain"
        if _contains(folded_tokens, brand):
            return brand, f"homoglyph substitution imitating '{brand}'"
        if len(brand) >= 5:
            dist = levenshtein(reg_label, brand)
            if 0 < dist <= (1 if len(brand) < 8 else 2):
                return brand, f"typosquat of '{brand}' (edit distance {dist})"
    return None
