"""Turn a raw RFC 5322 message (.eml) into a ParsedEmail.

Only the Python standard library is used. Bodies are decoded with the
message's declared charsets (falling back to UTF-8 with replacement), HTML
anchors are extracted with ``html.parser`` so both the href *and* the visible
anchor text are kept - the mismatch between the two is one of the strongest
phishing signals there is.
"""

from __future__ import annotations

import hashlib
import re
from email import policy
from email.message import EmailMessage
from email.parser import BytesParser
from email.utils import getaddresses, parseaddr
from html.parser import HTMLParser
from pathlib import Path

from .models import Attachment, Link, ParsedEmail

URL_RE = re.compile(r"""\b(?:https?://|www\.)[^\s<>"'()\[\]]+""", re.IGNORECASE)
_TRAILING_PUNCT = ".,;:!?"


class _AnchorExtractor(HTMLParser):
    """Collect (href, visible text) pairs plus the page's plain text."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.anchors: list[tuple[str, str]] = []
        self.forms: list[str] = []
        self._href: str | None = None
        self._buf: list[str] = []
        self.text_parts: list[str] = []
        self._skip = 0  # inside <script>/<style>

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag in ("script", "style"):
            self._skip += 1
        elif tag == "a" and attrs.get("href"):
            self._href = attrs["href"].strip()
            self._buf = []
        elif tag == "form" and attrs.get("action"):
            self.forms.append(attrs["action"].strip())

    def handle_endtag(self, tag):
        if tag in ("script", "style") and self._skip:
            self._skip -= 1
        elif tag == "a" and self._href is not None:
            self.anchors.append((self._href, " ".join("".join(self._buf).split())))
            self._href = None

    def handle_data(self, data):
        if self._skip:
            return
        if self._href is not None:
            self._buf.append(data)
        self.text_parts.append(data)


def html_to_text(html: str) -> str:
    p = _AnchorExtractor()
    p.feed(html)
    return " ".join(" ".join(p.text_parts).split())


def _clean_url(url: str) -> str:
    return url.rstrip(_TRAILING_PUNCT)


def extract_links(text_body: str, html_body: str) -> list[Link]:
    links: list[Link] = []
    seen: set[tuple[str, str]] = set()

    if html_body:
        p = _AnchorExtractor()
        p.feed(html_body)
        for href, text in p.anchors:
            if href.lower().startswith(("mailto:", "#", "tel:")):
                continue
            key = (href, text)
            if key not in seen:
                seen.add(key)
                links.append(Link(url=href, anchor_text=text, source="html"))
        for action in p.forms:
            key = (action, "<form>")
            if key not in seen:
                seen.add(key)
                links.append(Link(url=action, anchor_text="<form>", source="html"))

    known = {l.url for l in links}
    for m in URL_RE.finditer(text_body or ""):
        url = _clean_url(m.group(0))
        if url not in known:
            known.add(url)
            links.append(Link(url=url, source="text"))
    return links


def _decode_part(part: EmailMessage) -> str:
    try:
        return part.get_content()
    except (LookupError, UnicodeDecodeError, AssertionError):
        payload = part.get_payload(decode=True) or b""
        return payload.decode("utf-8", errors="replace")


def parse_message(msg: EmailMessage) -> ParsedEmail:
    display, addr = parseaddr(str(msg.get("From", "")))
    _, reply_to = parseaddr(str(msg.get("Reply-To", "")))
    _, return_path = parseaddr(str(msg.get("Return-Path", "")))

    pe = ParsedEmail(
        subject=str(msg.get("Subject", "")),
        from_display=display.strip(),
        from_addr=addr.strip().lower(),
        reply_to=reply_to.strip().lower(),
        return_path=return_path.strip().lower(),
        message_id=str(msg.get("Message-ID", "")).strip(),
        date=str(msg.get("Date", "")),
        to=[a for _, a in getaddresses([str(v) for v in msg.get_all("To", [])]) if a],
        auth_results=[str(v) for v in msg.get_all("Authentication-Results", [])],
        received=[" ".join(str(v).split()) for v in msg.get_all("Received", [])],
    )

    text_parts: list[str] = []
    html_parts: list[str] = []
    for part in msg.walk():
        if part.is_multipart():
            continue
        filename = part.get_filename()
        disposition = part.get_content_disposition()
        ctype = part.get_content_type()
        if filename or disposition == "attachment":
            data = part.get_payload(decode=True) or b""
            pe.attachments.append(
                Attachment(
                    filename=filename or "(unnamed)",
                    content_type=ctype,
                    size=len(data),
                    sha256=hashlib.sha256(data).hexdigest(),
                    head=data[:16],
                )
            )
        elif ctype == "text/plain":
            text_parts.append(_decode_part(part))
        elif ctype == "text/html":
            html_parts.append(_decode_part(part))

    pe.text_body = "\n".join(text_parts)
    pe.html_body = "\n".join(html_parts)
    pe.links = extract_links(pe.text_body, pe.html_body)
    return pe


def parse_bytes(raw: bytes) -> ParsedEmail:
    msg = BytesParser(policy=policy.default).parsebytes(raw)
    return parse_message(msg)  # type: ignore[arg-type]


def parse_file(path: str | Path) -> ParsedEmail:
    return parse_bytes(Path(path).read_bytes())


def visible_text(pe: ParsedEmail) -> str:
    """Best plain-text rendering of the body, for content analysis."""
    if pe.text_body.strip():
        return pe.text_body
    return html_to_text(pe.html_body)
