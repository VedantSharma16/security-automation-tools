"""Shared data structures used across every analysis stage."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import IntEnum


class Severity(IntEnum):
    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    def __str__(self) -> str:  # pragma: no cover - trivial
        return self.name


# Points each severity contributes to the 0-100 phishing score.
SEVERITY_WEIGHT = {
    Severity.INFO: 0,
    Severity.LOW: 5,
    Severity.MEDIUM: 12,
    Severity.HIGH: 22,
    Severity.CRITICAL: 35,
}


@dataclass(frozen=True)
class Finding:
    """One piece of evidence produced by a detector."""

    rule_id: str
    title: str
    severity: Severity
    category: str  # "authentication" | "sender" | "url" | "attachment" | "content"
    evidence: str
    mitre: tuple[str, ...] = ()

    def to_dict(self) -> dict:
        d = asdict(self)
        d["severity"] = self.severity.name
        d["mitre"] = list(self.mitre)
        return d


@dataclass
class Link:
    url: str
    anchor_text: str = ""  # visible text for HTML anchors, empty for plain-text URLs
    source: str = "text"  # "text" | "html"


@dataclass
class Attachment:
    filename: str
    content_type: str
    size: int
    sha256: str
    head: bytes = b""  # first bytes, for magic-number checks


@dataclass
class ParsedEmail:
    subject: str = ""
    from_display: str = ""
    from_addr: str = ""
    reply_to: str = ""
    return_path: str = ""
    message_id: str = ""
    date: str = ""
    to: list[str] = field(default_factory=list)
    auth_results: list[str] = field(default_factory=list)  # raw Authentication-Results values
    received: list[str] = field(default_factory=list)  # raw Received headers, newest first
    text_body: str = ""
    html_body: str = ""
    links: list[Link] = field(default_factory=list)
    attachments: list[Attachment] = field(default_factory=list)

    @property
    def from_domain(self) -> str:
        return domain_of(self.from_addr)


def domain_of(address: str) -> str:
    """Return the lower-cased domain part of an email address ('' if none)."""
    if "@" not in address:
        return ""
    return address.rsplit("@", 1)[1].strip().strip(">").lower()
