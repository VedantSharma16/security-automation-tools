"""Parse an RFC 5322 email (.eml) into a structured, analysis-friendly object.

Only the Python standard library is used. Nothing in the email is executed or
fetched: URLs are extracted as strings and attachments are hashed in memory.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from email import policy
from email.message import EmailMessage
from email.parser import BytesParser
from email.utils import getaddresses, parseaddr
from html.parser import HTMLParser
from pathlib import Path

URL_RE = re.compile(r"""\bhttps?://[^\s<>"'\)\]]+""", re.IGNORECASE)


@dataclass
class Link:
    url: str
    display_text: str | None = None  # anchor text when the link came from HTML


@dataclass
class Attachment:
    filename: str
    content_type: str
    size: int
    sha256: str
    magic: bytes = b""


@dataclass
class ParsedEmail:
    subject: str
    from_address: str
    from_display_name: str
    reply_to: str | None
    return_path: str | None
    to: list[str]
    message_id: str | None
    date: str | None
    received: list[str]
    authentication_results: list[str]
    text_body: str
    html_body: str
    links: list[Link] = field(default_factory=list)
    attachments: list[Attachment] = field(default_factory=list)
    headers: dict[str, str] = field(default_factory=dict)


class _AnchorExtractor(HTMLParser):
    """Collect (href, visible text) pairs plus the visible text of an HTML body."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.anchors: list[Link] = []
        self.text_parts: list[str] = []
        self._href: str | None = None
        self._buf: list[str] = []
        self._skip = 0

    def handle_starttag(self, tag, attrs):
        if tag in ("script", "style"):
            self._skip += 1
        if tag == "a":
            href = dict(attrs).get("href")
            if href:
                self._href = href.strip()
                self._buf = []
        if tag == "form":
            action = dict(attrs).get("action")
            if action and action.lower().startswith("http"):
                self.anchors.append(Link(url=action.strip(), display_text="<form action>"))

    def handle_endtag(self, tag):
        if tag in ("script", "style") and self._skip:
            self._skip -= 1
        if tag == "a" and self._href is not None:
            text = " ".join("".join(self._buf).split())
            self.anchors.append(Link(url=self._href, display_text=text or None))
            self._href = None

    def handle_data(self, data):
        if self._skip:
            return
        self.text_parts.append(data)
        if self._href is not None:
            self._buf.append(data)


def html_to_text(html: str) -> str:
    extractor = _AnchorExtractor()
    extractor.feed(html)
    return " ".join(" ".join(extractor.text_parts).split())


def _domain_of(address: str | None) -> str | None:
    if not address:
        return None
    _, addr = parseaddr(address)
    if "@" not in addr:
        return None
    return addr.rsplit("@", 1)[1].strip(" >").lower() or None


def domain_of(address: str | None) -> str | None:
    """Public helper: lower-cased domain part of an email address, or None."""
    return _domain_of(address)


def _decode_part(part: EmailMessage) -> str:
    try:
        content = part.get_content()
    except (LookupError, UnicodeDecodeError):
        payload = part.get_payload(decode=True) or b""
        content = payload.decode("utf-8", errors="replace")
    return content if isinstance(content, str) else content.decode("utf-8", errors="replace")


def parse_bytes(raw: bytes) -> ParsedEmail:
    msg: EmailMessage = BytesParser(policy=policy.default).parsebytes(raw)  # type: ignore[assignment]

    text_parts: list[str] = []
    html_parts: list[str] = []
    attachments: list[Attachment] = []

    for part in msg.walk():
        if part.is_multipart():
            continue
        disposition = part.get_content_disposition()
        filename = part.get_filename()
        ctype = part.get_content_type()
        if disposition == "attachment" or filename:
            payload = part.get_payload(decode=True) or b""
            attachments.append(
                Attachment(
                    filename=filename or "(unnamed)",
                    content_type=ctype,
                    size=len(payload),
                    sha256=hashlib.sha256(payload).hexdigest(),
                    magic=payload[:8],
                )
            )
        elif ctype == "text/plain":
            text_parts.append(_decode_part(part))
        elif ctype == "text/html":
            html_parts.append(_decode_part(part))

    text_body = "\n".join(text_parts)
    html_body = "\n".join(html_parts)

    links: list[Link] = []
    seen: set[tuple[str, str | None]] = set()
    if html_body:
        extractor = _AnchorExtractor()
        extractor.feed(html_body)
        for link in extractor.anchors:
            key = (link.url, link.display_text)
            if key not in seen:
                seen.add(key)
                links.append(link)
    html_urls = {link.url for link in links}
    for url in URL_RE.findall(text_body):
        url = url.rstrip(".,;:!?")
        if url not in html_urls and (url, None) not in seen:
            seen.add((url, None))
            links.append(Link(url=url))

    from_name, from_addr = parseaddr(str(msg.get("From", "")))
    return ParsedEmail(
        subject=str(msg.get("Subject", "")),
        from_address=from_addr.lower(),
        from_display_name=from_name,
        reply_to=parseaddr(str(msg["Reply-To"]))[1].lower() if msg.get("Reply-To") else None,
        return_path=parseaddr(str(msg["Return-Path"]))[1].lower() if msg.get("Return-Path") else None,
        to=[addr.lower() for _, addr in getaddresses([str(v) for v in msg.get_all("To", [])])],
        message_id=str(msg["Message-ID"]) if msg.get("Message-ID") else None,
        date=str(msg["Date"]) if msg.get("Date") else None,
        received=[str(v) for v in msg.get_all("Received", [])],
        authentication_results=[str(v) for v in msg.get_all("Authentication-Results", [])],
        text_body=text_body,
        html_body=html_body,
        links=links,
        attachments=attachments,
        headers={k: str(v) for k, v in msg.items()},
    )


def parse_file(path: str | Path) -> ParsedEmail:
    return parse_bytes(Path(path).read_bytes())
