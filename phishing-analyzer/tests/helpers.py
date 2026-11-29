from __future__ import annotations

from email.message import EmailMessage

from phishlens.parser import parse_bytes


def make_email(
    body: str = "Hello",
    html: str | None = None,
    from_: str = '"Alice" <alice@example.org>',
    subject: str = "Hi",
    auth: str | None = "mx.example; spf=pass; dkim=pass; dmarc=pass",
    reply_to: str | None = None,
    return_path: str | None = None,
    attachments: list[tuple[str, bytes, str]] | None = None,
):
    m = EmailMessage()
    if auth:
        m["Authentication-Results"] = auth
    m["From"] = from_
    m["To"] = "bob@corp.example"
    m["Subject"] = subject
    if reply_to:
        m["Reply-To"] = reply_to
    if return_path:
        m["Return-Path"] = return_path
    m.set_content(body)
    if html:
        m.add_alternative(html, subtype="html")
    for name, data, ctype in attachments or []:
        maintype, subtype = ctype.split("/")
        m.add_attachment(data, maintype=maintype, subtype=subtype, filename=name)
    return parse_bytes(bytes(m))


def rules(findings) -> set[str]:
    return {f.rule for f in findings}
