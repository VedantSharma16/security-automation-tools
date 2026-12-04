"""Orchestrates all analyzers and builds the final report dictionary."""

from __future__ import annotations

from dataclasses import dataclass, field

from .attachment_analysis import analyze_attachments
from .content_analysis import analyze_content
from .findings import SEVERITY_WEIGHTS, Finding
from .header_analysis import analyze_headers, parse_auth_results
from .parser import ParsedEmail, domain_of
from .scoring import risk_score, verdict_for
from .url_analysis import _host, analyze_sender_domains, analyze_urls

_SEV_ORDER = {s: i for i, s in enumerate(sorted(SEVERITY_WEIGHTS, key=SEVERITY_WEIGHTS.get, reverse=True))}


def defang(value: str) -> str:
    return value.replace("http", "hxxp").replace(".", "[.]").replace("@", "[@]")


@dataclass
class AnalysisResult:
    email: ParsedEmail
    findings: list[Finding]
    score: int
    verdict: str
    narrative: str = ""
    llm_assessment: dict | None = None
    iocs: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        e = self.email
        return {
            "verdict": self.verdict,
            "risk_score": self.score,
            "email": {
                "subject": e.subject,
                "from": e.from_address,
                "from_display_name": e.from_display_name,
                "reply_to": e.reply_to,
                "return_path": e.return_path,
                "to": e.to,
                "date": e.date,
                "message_id": e.message_id,
                "authentication": parse_auth_results(e.authentication_results),
                "hops": len(e.received),
            },
            "findings": [f.to_dict() for f in self.findings],
            "mitre_techniques": sorted({f.mitre for f in self.findings if f.mitre}),
            "iocs": self.iocs,
            "llm_assessment": self.llm_assessment,
            "narrative": self.narrative,
        }


def extract_iocs(email: ParsedEmail) -> dict:
    urls = sorted({link.url for link in email.links if link.url.lower().startswith(("http://", "https://"))})
    domains = sorted({h for h in (_host(u) for u in urls) if h})
    senders = sorted({a for a in (email.from_address, email.reply_to, email.return_path) if a})
    return {
        "urls": [defang(u) for u in urls],
        "domains": [defang(d) for d in domains],
        "sender_addresses": [defang(s) for s in senders],
        "sender_domains": sorted({defang(d) for d in (domain_of(s) for s in senders) if d}),
        "attachment_sha256": sorted({a.sha256 for a in email.attachments}),
    }


def analyze(email: ParsedEmail) -> AnalysisResult:
    findings = (
        analyze_headers(email)
        + analyze_sender_domains(email)
        + analyze_urls(email)
        + analyze_attachments(email)
        + analyze_content(email)
    )
    findings.sort(key=lambda f: (_SEV_ORDER[f.severity], f.category, f.title))
    score = risk_score(findings)
    return AnalysisResult(
        email=email,
        findings=findings,
        score=score,
        verdict=verdict_for(score, findings),
        iocs=extract_iocs(email),
    )
