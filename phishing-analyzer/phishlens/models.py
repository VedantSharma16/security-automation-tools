"""Shared data structures passed between analysis stages."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import IntEnum


class Severity(IntEnum):
    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4


@dataclass
class Finding:
    """A single piece of analyst-reviewable evidence produced by a rule."""

    rule: str
    category: str  # header | url | attachment | content
    severity: Severity
    title: str
    evidence: str
    mitre: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        d = asdict(self)
        d["severity"] = self.severity.name
        return d


@dataclass
class Attachment:
    filename: str
    content_type: str
    size: int
    sha256: str
    payload: bytes = field(repr=False, default=b"")


@dataclass
class Link:
    url: str
    display_text: str | None = None  # anchor text, when extracted from HTML
    source: str = "text"  # text | html


@dataclass
class ParsedEmail:
    subject: str
    from_display: str
    from_address: str
    reply_to: str | None
    return_path: str | None
    message_id: str | None
    date: str | None
    authentication_results: list[str]
    received: list[str]
    text_body: str
    html_body: str
    links: list[Link]
    attachments: list[Attachment]
    headers: dict[str, str]
