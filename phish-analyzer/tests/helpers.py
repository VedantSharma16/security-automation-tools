from pathlib import Path

from phishanalyzer.parser import ParsedEmail, parse_bytes

FIXTURES = Path(__file__).resolve().parent / "fixtures"


def make_email(
    *,
    from_="Alice <alice@example.com>",
    subject="Hello",
    body="Just checking in.",
    html=None,
    headers="",
    auth="mx.example.org; spf=pass; dkim=pass; dmarc=pass",
) -> ParsedEmail:
    lines = [f"From: {from_}", "To: bob@example.org", f"Subject: {subject}"]
    if auth:
        lines.append(f"Authentication-Results: {auth}")
    if headers:
        lines.extend(headers.strip().splitlines())
    if html is None:
        lines += ["Content-Type: text/plain; charset=utf-8", "", body]
    else:
        lines += [
            'Content-Type: multipart/alternative; boundary="X"', "", "--X",
            "Content-Type: text/plain; charset=utf-8", "", body, "--X",
            "Content-Type: text/html; charset=utf-8", "", html, "--X--",
        ]
    return parse_bytes("\r\n".join(lines).encode())
