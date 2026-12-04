from helpers import FIXTURES, make_email

from phishanalyzer.parser import domain_of, html_to_text, parse_file


def test_parses_headers_and_addresses():
    e = parse_file(FIXTURES / "credential_phish.eml")
    assert e.from_address == "no-reply@micros0ft-support.com"
    assert e.from_display_name == "Microsoft 365 Security <security@microsoft.com>"
    assert e.reply_to == "helpdesk.recovery@gmail.com"
    assert e.return_path == "bounce@mailer-xyz.top"
    assert e.to == ["alice@example.org"]
    assert len(e.received) == 1


def test_extracts_html_anchor_text_and_form_actions():
    e = parse_file(FIXTURES / "credential_phish.eml")
    by_url = {link.url: link.display_text for link in e.links}
    assert by_url["http://198.51.100.23/owa/login.php"] == "https://outlook.office.com/owa"
    assert by_url["https://paypa1.com/collect"] == "<form action>"
    assert "https://login.microsoftonline.com.secure-auth.xyz/owa" in by_url


def test_plain_text_urls_strip_trailing_punctuation():
    e = make_email(body="See https://example.com/page. Thanks!")
    assert [link.url for link in e.links] == ["https://example.com/page"]


def test_attachments_are_hashed_not_executed():
    e = parse_file(FIXTURES / "malware_attachment.eml")
    names = [a.filename for a in e.attachments]
    assert names == ["Remittance_Advice.pdf.exe", "statement.pdf", "docs.iso"]
    assert all(len(a.sha256) == 64 for a in e.attachments)
    assert e.attachments[0].magic.startswith(b"MZ")


def test_html_to_text_skips_script_and_style():
    assert html_to_text("<style>x{}</style><p>Hi <b>there</b></p><script>evil()</script>") == "Hi there"


def test_domain_of():
    assert domain_of("Bob <BOB@Example.COM>") == "example.com"
    assert domain_of("not-an-address") is None
    assert domain_of(None) is None
