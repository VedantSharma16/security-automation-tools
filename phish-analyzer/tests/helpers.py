from email.message import EmailMessage

from phishanalyzer.parser import parse_bytes


def make_email(*, sender='"Alice" <alice@example.org>', subject="Hello", text="Hi there.",
               html=None, headers=None, attachments=()):
    m = EmailMessage()
    m["From"] = sender
    m["To"] = "bob@example.net"
    m["Subject"] = subject
    for k, v in (headers or {}).items():
        m[k] = v
    m.set_content(text)
    if html:
        m.add_alternative(html, subtype="html")
    for filename, data in attachments:
        m.add_attachment(data, maintype="application", subtype="octet-stream", filename=filename)
    return parse_bytes(bytes(m))


def rule_ids(findings):
    return {f.rule_id for f in findings}
