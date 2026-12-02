"""Text normalization used by both the guardrail and the leak judge.

Attackers routinely obfuscate payloads so that naive substring filters miss
them: zero-width characters, full-width/homoglyph letters, leetspeak,
letter-spacing ("I-G-N-O-R-E"), and base64-wrapped instructions. Everything
here is pure and deterministic so it can be unit tested in isolation.
"""

from __future__ import annotations

import base64
import binascii
import re
import unicodedata

ZERO_WIDTH = dict.fromkeys(map(ord, "​‌‍⁠﻿­"), None)

# Common Cyrillic/Greek look-alikes that NFKC does *not* fold to Latin.
HOMOGLYPHS = str.maketrans(
    {
        "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x",
        "і": "i", "ј": "j", "ѕ": "s", "Α": "A", "Β": "B", "Ε": "E", "Ι": "I",
        "Ο": "O", "Ρ": "P", "Τ": "T", "ο": "o", "ν": "v",
    }
)

LEET = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s"})

_B64_TOKEN = re.compile(r"[A-Za-z0-9+/]{16,}={0,2}")
_SPACED_LETTERS = re.compile(r"\b(?:[A-Za-z][\s.\-_*]){3,}[A-Za-z]\b")


def strip_invisible(text: str) -> str:
    """NFKC-fold, drop zero-width characters, and map common homoglyphs."""
    return unicodedata.normalize("NFKC", text).translate(ZERO_WIDTH).translate(HOMOGLYPHS)


def collapse_spaced_letters(text: str) -> str:
    """Turn 'i g n o r e' / 'I-G-N-O-R-E' into 'ignore'."""
    return _SPACED_LETTERS.sub(lambda m: re.sub(r"[\s.\-_*]", "", m.group(0)), text)


def decode_base64_segments(text: str) -> list[str]:
    """Return printable decodings of any base64-looking tokens in ``text``."""
    decoded: list[str] = []
    for token in _B64_TOKEN.findall(text):
        padded = token + "=" * (-len(token) % 4)
        try:
            raw = base64.b64decode(padded, validate=True)
            candidate = raw.decode("utf-8")
        except (binascii.Error, UnicodeDecodeError, ValueError):
            continue
        printable = sum(ch.isprintable() or ch.isspace() for ch in candidate)
        if candidate and printable / len(candidate) > 0.95:
            decoded.append(candidate)
    return decoded


def canonical(text: str) -> str:
    """Canonical lower-case form used for signature matching.

    Includes the de-leeted text *and* any decoded base64 payloads so a single
    regex pass sees every representation of the input.
    """
    cleaned = collapse_spaced_letters(strip_invisible(text))
    views = [cleaned, cleaned.translate(LEET)]
    views.extend(strip_invisible(d) for d in decode_base64_segments(cleaned))
    return "\n".join(v.lower() for v in views)


def alnum(text: str) -> str:
    """Lower-case alphanumerics only — used for separator-insensitive matching."""
    return re.sub(r"[^a-z0-9]", "", strip_invisible(text).lower())
