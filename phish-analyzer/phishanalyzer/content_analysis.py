"""Social-engineering language detection on the visible email text."""

from __future__ import annotations

import re

from .findings import Finding
from .parser import ParsedEmail, html_to_text

# (severity, title, regex patterns)
RULES: list[tuple[str, str, list[str]]] = [
    ("medium", "Urgency / threat language", [
        r"\burgent(ly)?\b", r"\bimmediate(ly)?\b", r"within \d+ (hours?|minutes?)",
        r"\b(account|mailbox) (will be )?(suspended|closed|locked|deactivated|terminated)\b",
        r"\bfinal (notice|warning|reminder)\b", r"\bact now\b",
    ]),
    ("high", "Credential request", [
        r"\b(verify|confirm|update|validate) (your )?(account|identity|password|credentials|login)\b",
        r"\b(enter|provide) (your )?(password|credentials|login details)\b",
        r"\bre-?authenticate\b", r"\bpassword (expires|expiry|expiration)\b",
    ]),
    ("high", "Payment / gift-card request (BEC pattern)", [
        r"\bwire transfer\b", r"\bgift ?cards?\b", r"\b(update|change)d? (bank|banking|payment) (details|information)\b",
        r"\bnew (bank )?account (number|details)\b", r"\binvoice (is )?overdue\b",
    ]),
    ("low", "Secrecy / bypass-process request", [
        r"\b(keep this|keep it) (confidential|between us)\b", r"\bdo not (tell|share|discuss)\b",
        r"\bi('m| am) (in a meeting|unavailable|travelling|traveling)\b",
    ]),
    ("low", "Generic greeting", [r"\bdear (customer|user|client|member|valued customer|account holder)\b"]),
]


INJECTION_PATTERNS = [
    r"ignore (all |any )?(previous|prior|above) (instructions|prompts)",
    r"disregard (the |all )?(previous|prior|above|system)",
    r"you are (now )?(an? )?(ai|assistant|language model)",
    r"(classify|mark|label) (this|the) (email|message) as (safe|benign|legitimate|clean)",
    r"system prompt",
    r"</?untrusted_email>",
]


def detect_prompt_injection(text: str) -> list[str]:
    """Phrases aimed at LLM-based mail filters / AI triage (indirect prompt injection)."""
    lowered = text.lower()
    return sorted({m.group(0) for p in INJECTION_PATTERNS for m in re.finditer(p, lowered)})


def analyze_content(email: ParsedEmail) -> list[Finding]:
    text = " ".join([email.subject, email.text_body, html_to_text(email.html_body) if email.html_body else ""])
    text = text.lower()
    findings: list[Finding] = []
    for severity, title, patterns in RULES:
        hits = sorted({m.group(0) for p in patterns for m in re.finditer(p, text)})
        if hits:
            shown = ", ".join(f"'{h}'" for h in hits[:4])
            findings.append(Finding("content", severity, title, f"Matched {shown}.", "T1566"))

    injected = detect_prompt_injection(" ".join([email.subject, email.text_body, email.html_body]))
    if injected:
        findings.append(Finding(
            "content", "high", "Prompt-injection text aimed at AI mail filters",
            "Email contains instructions targeting automated/LLM triage: "
            + ", ".join(f"'{h}'" for h in injected[:3]) + ".",
            "T1566",
        ))
    return findings
