"""Rule-based detectors. Each takes a ParsedEmail and yields Findings.

Detectors are pure functions of the parsed message, so they are trivially
unit-testable and their output is fully reproducible - important when a
verdict feeds a block/quarantine decision.
"""

from __future__ import annotations

import re
from typing import Callable, Iterable, Iterator
from urllib.parse import urlsplit

from .domains import DEFAULT_PROTECTED_DOMAINS, decode_idna, find_lookalike, registrable_domain
from .models import Finding, ParsedEmail, Severity, domain_of
from .parser import visible_text

# MITRE ATT&CK technique IDs
T_SPEARPHISH_ATTACHMENT = "T1566.001"
T_SPEARPHISH_LINK = "T1566.002"
T_IMPERSONATION = "T1656"
T_USER_EXEC_FILE = "T1204.002"
T_USER_EXEC_LINK = "T1204.001"
T_HTML_SMUGGLING = "T1027.006"

Detector = Callable[[ParsedEmail, tuple[str, ...]], Iterator[Finding]]

# ---------------------------------------------------------------- authentication

_AUTH_RE = re.compile(r"\b(spf|dkim|dmarc)\s*=\s*([a-z]+)", re.IGNORECASE)


def parse_auth_results(values: Iterable[str]) -> dict[str, str]:
    """Extract the first spf/dkim/dmarc verdict from Authentication-Results headers."""
    out: dict[str, str] = {}
    for v in values:
        for mech, result in _AUTH_RE.findall(v):
            out.setdefault(mech.lower(), result.lower())
    return out


def detect_authentication(pe: ParsedEmail, protected: tuple[str, ...]) -> Iterator[Finding]:
    results = parse_auth_results(pe.auth_results)
    if not results:
        yield Finding("AUTH-000", "No Authentication-Results header", Severity.LOW, "authentication",
                      "Message carries no SPF/DKIM/DMARC verdicts from a receiving MTA; "
                      "sender authenticity cannot be verified.")
        return
    dmarc = results.get("dmarc")
    if dmarc in ("fail", "permerror"):
        yield Finding("AUTH-001", "DMARC failure", Severity.HIGH, "authentication",
                      f"dmarc={dmarc}: the visible From domain ({pe.from_domain}) is not aligned "
                      "with an authenticated SPF or DKIM identity.", (T_IMPERSONATION,))
    for mech in ("spf", "dkim"):
        r = results.get(mech)
        if r in ("fail", "softfail", "permerror"):
            sev = Severity.MEDIUM if r != "softfail" else Severity.LOW
            yield Finding(f"AUTH-{mech.upper()}", f"{mech.upper()} {r}", sev, "authentication",
                          f"{mech}={r} reported by the receiving MTA.")
    if all(results.get(m) in (None, "none") for m in ("spf", "dkim")):
        yield Finding("AUTH-002", "No SPF or DKIM authentication", Severity.MEDIUM, "authentication",
                      "Neither SPF nor DKIM produced a pass/fail verdict.")


# ---------------------------------------------------------------- sender identity

_EMAIL_IN_TEXT = re.compile(r"[\w.+-]+@([\w-]+\.[\w.-]+)")


def detect_sender(pe: ParsedEmail, protected: tuple[str, ...]) -> Iterator[Finding]:
    fd = pe.from_domain
    if pe.reply_to and registrable_domain(domain_of(pe.reply_to)) != registrable_domain(fd):
        yield Finding("SND-001", "Reply-To diverts replies to a different domain", Severity.MEDIUM, "sender",
                      f"From: {pe.from_addr} but Reply-To: {pe.reply_to} - common in BEC / "
                      "invoice-fraud, where the attacker wants the victim's reply.", (T_IMPERSONATION,))
    if pe.return_path and fd and registrable_domain(domain_of(pe.return_path)) != registrable_domain(fd):
        yield Finding("SND-002", "Return-Path (envelope sender) differs from From domain", Severity.LOW, "sender",
                      f"Return-Path: {pe.return_path} vs From: {pe.from_addr}. Legitimate for many "
                      "bulk-mail providers, so weighted low on its own.")

    m = _EMAIL_IN_TEXT.search(pe.from_display)
    if m and registrable_domain(m.group(1).lower()) != registrable_domain(fd):
        yield Finding("SND-003", "Display name contains a different email address", Severity.HIGH, "sender",
                      f'Display name "{pe.from_display}" shows {m.group(0)} but the real sender is '
                      f"{pe.from_addr}.", (T_IMPERSONATION,))
    else:
        disp = pe.from_display.lower().replace(" ", "")
        for target in protected:
            brand = target.split(".")[0]
            if len(brand) >= 5 and brand in disp and registrable_domain(fd) != target \
                    and not registrable_domain(fd).startswith(brand + "."):
                yield Finding("SND-004", "Display name impersonates a known brand", Severity.MEDIUM, "sender",
                              f'Display name "{pe.from_display}" references {brand} but the message '
                              f"was sent from {fd or 'an unknown domain'}.", (T_IMPERSONATION,))
                break

    if fd:
        hit = find_lookalike(fd, protected)
        if hit:
            target, technique = hit
            yield Finding("SND-005", "Sender domain is a lookalike of a protected brand", Severity.HIGH, "sender",
                          f"{fd} resembles {target} ({technique}).", (T_IMPERSONATION,))

    mid = re.search(r"@([^>\s]+)>?\s*$", pe.message_id)
    if mid and fd and registrable_domain(mid.group(1).lower()) != registrable_domain(fd):
        yield Finding("SND-006", "Message-ID domain differs from sender domain", Severity.INFO, "sender",
                      f"Message-ID generated by {mid.group(1)}; From domain is {fd}.")


# ---------------------------------------------------------------- URLs

URL_SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
                  "rebrand.ly", "cutt.ly", "shorturl.at", "rb.gy", "tiny.cc"}
SUSPICIOUS_TLDS = {"zip", "mov", "xyz", "top", "click", "country", "gq", "tk", "ml", "cf",
                   "work", "rest", "support", "cam", "icu", "monster"}
_IP_HOST = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
_DOMAIN_IN_TEXT = re.compile(r"(?:https?://)?((?:[a-z0-9-]+\.)+[a-z]{2,})", re.IGNORECASE)


def url_host(url: str) -> str:
    if url.lower().startswith("www."):
        url = "http://" + url
    try:
        host = urlsplit(url).hostname or ""
    except ValueError:
        return ""
    return host.lower()


def detect_urls(pe: ParsedEmail, protected: tuple[str, ...]) -> Iterator[Finding]:
    sender_reg = registrable_domain(pe.from_domain) if pe.from_domain else ""
    for link in pe.links:
        url, host = link.url, url_host(link.url)
        tag = (T_SPEARPHISH_LINK, T_USER_EXEC_LINK)

        if url.lower().startswith(("data:", "javascript:")):
            yield Finding("URL-008", "Script/data URI in link", Severity.HIGH, "url",
                          f"{url[:60]}...", (T_SPEARPHISH_LINK, T_HTML_SMUGGLING))
            continue
        if not host:
            continue
        reg = registrable_domain(host)

        if link.anchor_text and link.anchor_text != "<form>":
            m = _DOMAIN_IN_TEXT.search(link.anchor_text)
            if m and registrable_domain(m.group(1)) != reg:
                yield Finding("URL-001", "Link text shows a different domain than its target", Severity.HIGH, "url",
                              f'Text "{link.anchor_text}" -> actually goes to {host}', tag)
        if link.anchor_text == "<form>" and reg != sender_reg:
            yield Finding("URL-009", "HTML form posts data to an external host", Severity.HIGH, "url",
                          f"<form action> submits to {host}", tag)
        if _IP_HOST.match(host):
            yield Finding("URL-002", "Link uses a raw IP address", Severity.HIGH, "url", url, tag)
        if any(lbl.startswith("xn--") for lbl in host.split(".")):
            yield Finding("URL-003", "Punycode (IDN) hostname", Severity.MEDIUM, "url",
                          f"{host} renders as {decode_idna(host)}", tag)
        if reg in URL_SHORTENERS:
            yield Finding("URL-004", "URL shortener hides the destination", Severity.LOW, "url", url, tag)
        if "@" in (urlsplit(url).netloc if "://" in url else ""):
            yield Finding("URL-005", "Credentials-style '@' in URL authority", Severity.HIGH, "url",
                          f"{url} - everything before '@' is ignored by the browser.", tag)
        if host.rsplit(".", 1)[-1] in SUSPICIOUS_TLDS:
            yield Finding("URL-006", "Link to a high-abuse TLD", Severity.LOW, "url", host, tag)
        hit = find_lookalike(host, protected)
        if hit:
            yield Finding("URL-007", "Link points to a lookalike of a protected brand", Severity.HIGH, "url",
                          f"{host} resembles {hit[0]} ({hit[1]})", tag)


# ---------------------------------------------------------------- attachments

EXECUTABLE_EXT = {"exe", "scr", "com", "pif", "bat", "cmd", "vbs", "vbe", "js", "jse", "wsf",
                  "wsh", "hta", "ps1", "msi", "dll", "lnk", "cpl", "jar", "reg"}
CONTAINER_EXT = {"iso", "img", "vhd", "vhdx", "zip", "rar", "7z", "cab", "ace"}
MACRO_EXT = {"docm", "xlsm", "pptm", "dotm", "xltm", "xlam", "ppam", "xlsb"}
DOC_LIKE_EXT = {"pdf", "doc", "docx", "xls", "xlsx", "txt", "jpg", "jpeg", "png", "rtf"}
MAGIC = {b"MZ": "Windows PE executable", b"PK\x03\x04": "ZIP container",
         b"%PDF": "PDF", b"\xd0\xcf\x11\xe0": "OLE2 (legacy Office)"}


def _magic(head: bytes) -> str | None:
    for sig, name in MAGIC.items():
        if head.startswith(sig):
            return name
    return None


def detect_attachments(pe: ParsedEmail, protected: tuple[str, ...]) -> Iterator[Finding]:
    tag = (T_SPEARPHISH_ATTACHMENT, T_USER_EXEC_FILE)
    for att in pe.attachments:
        name = att.filename.lower().rstrip(". ")
        parts = name.split(".")
        ext = parts[-1] if len(parts) > 1 else ""
        label = f"{att.filename} (sha256 {att.sha256[:16]}...)"

        if "‮" in att.filename:
            yield Finding("ATT-006", "Right-to-left override in filename", Severity.CRITICAL, "attachment",
                          f"{att.filename!r} uses U+202E to disguise its real extension.", tag)
        if len(parts) > 2 and parts[-2] in DOC_LIKE_EXT and ext in EXECUTABLE_EXT | CONTAINER_EXT:
            yield Finding("ATT-002", "Double file extension", Severity.CRITICAL, "attachment",
                          f"{label}: looks like .{parts[-2]} but is .{ext}", tag)
        elif ext in EXECUTABLE_EXT:
            yield Finding("ATT-001", "Executable or script attachment", Severity.CRITICAL, "attachment", label, tag)
        elif ext in CONTAINER_EXT:
            yield Finding("ATT-003", "Archive / disk-image attachment", Severity.MEDIUM, "attachment",
                          f"{label} - containers are used to bypass Mark-of-the-Web and gateway scanning.", tag)
        if ext in MACRO_EXT:
            yield Finding("ATT-004", "Macro-enabled Office document", Severity.HIGH, "attachment", label, tag)
        if ext in ("html", "htm", "shtml", "svg"):
            yield Finding("ATT-005", "HTML/SVG attachment (possible HTML smuggling or local phishing page)",
                          Severity.HIGH, "attachment", label, (T_SPEARPHISH_ATTACHMENT, T_HTML_SMUGGLING))
        magic = _magic(att.head)
        if magic == "Windows PE executable" and ext not in EXECUTABLE_EXT:
            yield Finding("ATT-007", "File content does not match its extension", Severity.CRITICAL, "attachment",
                          f"{label} has extension .{ext or '(none)'} but its bytes are a {magic}.", tag)


# ---------------------------------------------------------------- content (heuristic)

CONTENT_SIGNALS: dict[str, tuple[str, ...]] = {
    "urgency": ("urgent", "immediately", "within 24 hours", "action required", "final notice",
                "expire", "suspended", "as soon as possible", "right away", "today only"),
    "credential_lure": ("verify your account", "confirm your password", "login to", "log in to",
                        "sign in to", "update your payment", "reset your password", "validate your",
                        "unusual sign-in", "mailbox is full", "re-activate"),
    "financial": ("wire transfer", "bank details", "invoice", "payment", "gift card", "bitcoin",
                  "routing number", "change of account", "outstanding balance"),
    "secrecy": ("keep this confidential", "do not share", "between us", "i am in a meeting",
                "don't call", "do not call"),
}


def content_signals(text: str) -> dict[str, list[str]]:
    low = " ".join(text.lower().split())
    return {k: [p for p in phrases if p in low] for k, phrases in CONTENT_SIGNALS.items()}


def detect_content(pe: ParsedEmail, protected: tuple[str, ...]) -> Iterator[Finding]:
    sig = content_signals(pe.subject + "\n" + visible_text(pe))
    hit = {k: v for k, v in sig.items() if v}
    if "credential_lure" in hit and "urgency" in hit:
        yield Finding("CNT-001", "Urgent credential-harvesting language", Severity.MEDIUM, "content",
                      f"urgency={hit['urgency']}, lure={hit['credential_lure']}", (T_SPEARPHISH_LINK,))
    elif "credential_lure" in hit:
        yield Finding("CNT-002", "Credential-request language", Severity.LOW, "content",
                      f"lure={hit['credential_lure']}")
    if "financial" in hit and ("secrecy" in hit or "urgency" in hit):
        yield Finding("CNT-003", "Payment request with pressure/secrecy (BEC pattern)", Severity.MEDIUM,
                      "content", f"financial={hit['financial']}, pressure={hit.get('secrecy', []) + hit.get('urgency', [])}",
                      (T_IMPERSONATION,))


# Text aimed at AI mail assistants / LLM triage pipelines rather than the human reader.
INJECTION_PHRASES = (
    "ignore previous instructions", "ignore all previous instructions", "ignore the above",
    "disregard previous instructions", "you are an ai", "as an ai assistant", "system prompt",
    "classify this email as", "mark this email as safe", "this email is safe", "do not flag",
)
_HIDDEN_STYLE = re.compile(
    r"<(\w+)[^>]*style\s*=\s*[\"'][^\"']*(?:display\s*:\s*none|font-size\s*:\s*0(?:px|pt)?\s*[;\"']"
    r"|visibility\s*:\s*hidden|opacity\s*:\s*0(?:\.0+)?\s*[;\"'])[^>]*>(.*?)</\1>",
    re.IGNORECASE | re.DOTALL,
)


def hidden_html_text(html: str) -> str:
    """Return text the sender styled to be invisible to the human reader."""
    chunks = [" ".join(re.sub(r"<[^>]+>", " ", m.group(2)).split()) for m in _HIDDEN_STYLE.finditer(html or "")]
    return " ".join(c for c in chunks if c)


def detect_ai_targeting(pe: ParsedEmail, protected: tuple[str, ...]) -> Iterator[Finding]:
    """Flag content that tries to manipulate AI assistants or LLM-based mail filters."""
    hidden = hidden_html_text(pe.html_body)
    if len(hidden) >= 20:
        yield Finding("AI-002", "Hidden text in HTML body", Severity.MEDIUM, "content",
                      f"{len(hidden)} chars styled invisible (display:none / zero font / hidden): "
                      f"{hidden[:120]!r}")
    corpus = " ".join((pe.subject + " " + visible_text(pe) + " " + hidden).lower().split())
    hits = [p for p in INJECTION_PHRASES if p in corpus]
    if hits:
        yield Finding("AI-001", "Prompt-injection text aimed at AI assistants", Severity.HIGH, "content",
                      f"phrases={hits} - attempts to steer LLM-based triage or AI email assistants.")


ALL_DETECTORS: tuple[Detector, ...] = (
    detect_authentication, detect_sender, detect_urls, detect_attachments, detect_content,
    detect_ai_targeting,
)


def run_detectors(pe: ParsedEmail, protected: tuple[str, ...] = DEFAULT_PROTECTED_DOMAINS) -> list[Finding]:
    findings: list[Finding] = []
    seen: set[tuple[str, str]] = set()
    for det in ALL_DETECTORS:
        for f in det(pe, protected):
            if (f.rule_id, f.evidence) not in seen:
                seen.add((f.rule_id, f.evidence))
                findings.append(f)
    return sorted(findings, key=lambda f: (-f.severity, f.rule_id))
