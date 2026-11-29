"""Parse a raw RFC 5322 message (.eml) into a ParsedEmail.

Uses only the standard library `email` package with the modern policy, so
encoded headers (RFC 2047) and transfer encodings are decoded for us.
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

URL_RE = re.compile(r"""(?i)\b((?:https?://|www\.)[^\s<>"'()\[\]{}]+)""")
TRAILING_PUNCT = ".,;:!?)'\""


class _AnchorExtractor(HTMLParser):
    """Collect <a href> targets with their visible text, plus form actions."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.links: list[Link] = []
        self._href: str | None = None
        self._text: list[str] = []
        self.text_chunks: list[str] = []
        self.form_actions: list[str] = []

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "a" and a.get("href"):
            self._href = a["href"].strip()
            self._text = []
        elif tag == "form" and a.get("action"):
            self.form_actions.append(a["action"].strip())

    def handle_endtag(self, tag):
        if tag == "a" and self._href is not None:
            text = " ".join("".join(self._text).split()) or None
            self.links.append(Link(url=self._href, display_text=text, source="html"))
            self._href = None

    def handle_data(self, data):
        if self._href is not None:
            self._text.append(data)
        self.text_chunks.append(data)


def _clean_url(url: str) -> str:
    url = url.rstrip(TRAILING_PUNCT)
    if url.lower().startswith("www."):
        url = "http://" + url
    return url


def extract_links(text_body: str, html_body: str) -> tuple[list[Link], list[str], str]:
    """Return (links, form_actions, visible_html_text)."""
    links: list[Link] = []
    form_actions: list[str] = []
    visible = ""
    if html_body:
        ex = _AnchorExtractor()
        ex.feed(html_body)
        links.extend(l for l in ex.links if l.url.lower().startswith(("http", "www.")))
        form_actions = ex.form_actions
        visible = " ".join("".join(ex.text_chunks).split())
    seen = {l.url for l in links}
    for m in URL_RE.finditer(text_body):
        url = _clean_url(m.group(1))
        if url not in seen:
            links.append(Link(url=url, source="text"))
            seen.add(url)
    return links, form_actions, visible


def _addr(value: str | None) -> str | None:
    if not value:
        return None
    addrs = getaddresses([str(value)])
    return addrs[0][1].strip("<>").lower() if addrs and addrs[0][1] else None


def parse_bytes(raw: bytes) -> ParsedEmail:
    msg: EmailMessage = BytesParser(policy=policy.default).parsebytes(raw)

    text_parts: list[str] = []
    html_parts: list[str] = []
    attachments: list[Attachment] = []

    for part in msg.walk():
        if part.is_multipart():
            continue
        ctype = part.get_content_type()
        filename = part.get_filename()
        disposition = part.get_content_disposition()
        if filename or disposition == "attachment":
            payload = part.get_payload(decode=True) or b""
            attachments.append(
                Attachment(
                    filename=filename or "(unnamed)",
                    content_type=ctype,
                    size=len(payload),
                    sha256=hashlib.sha256(payload).hexdigest(),
                    payload=payload,
                )
            )
        elif ctype == "text/plain":
            text_parts.append(part.get_content())
        elif ctype == "text/html":
            html_parts.append(part.get_content())

    text_body = "\n".join(text_parts)
    html_body = "\n".join(html_parts)
    links, form_actions, visible = extract_links(text_body, html_body)
    for action in form_actions:
        links.append(Link(url=action, display_text="<form action>", source="html"))
    if not text_body and visible:
        text_body = visible

    display, address = parseaddr(str(msg.get("From", "")))
    return ParsedEmail(
        subject=str(msg.get("Subject", "")),
        from_display=display,
        from_address=address.lower(),
        reply_to=_addr(msg.get("Reply-To")),
        return_path=_addr(msg.get("Return-Path")),
        message_id=str(msg.get("Message-ID")) if msg.get("Message-ID") else None,
        date=str(msg.get("Date")) if msg.get("Date") else None,
        authentication_results=[str(v) for v in msg.get_all("Authentication-Results", [])],
        received=[str(v) for v in msg.get_all("Received", [])],
        text_body=text_body,
        html_body=html_body,
        links=links,
        attachments=attachments,
        headers={k: str(v) for k, v in msg.items()},
    )


def parse_file(path: str | Path) -> ParsedEmail:
    return parse_bytes(Path(path).read_bytes())
