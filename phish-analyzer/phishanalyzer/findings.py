"""Shared Finding type used by every analyzer."""

from __future__ import annotations

from dataclasses import asdict, dataclass

SEVERITY_WEIGHTS = {"info": 0, "low": 5, "medium": 15, "high": 30, "critical": 50}


@dataclass(frozen=True)
class Finding:
    category: str  # auth | sender | url | attachment | content
    severity: str  # info | low | medium | high | critical
    title: str
    detail: str
    mitre: str | None = None

    @property
    def weight(self) -> int:
        return SEVERITY_WEIGHTS[self.severity]

    def to_dict(self) -> dict:
        return asdict(self)
