from pathlib import Path

from phishlens.parser import extract_links, parse_file

FIX = Path(__file__).parent / "fixtures"


def test_parse_credential_phish_headers():
    e = parse_file(FIX / "credential_phish.eml")
    assert e.from_display == "PayPal Security"
    assert e.from_address == "service@paypa1-support.com"
    assert e.reply_to == "paypal.resolution.team@gmail.com"
    assert e.return_path == "bounce@mailer-xyz.top"
    assert e.authentication_results and "dmarc=fail" in e.authentication_results[0]


def test_html_anchor_text_and_form_action_extracted():
    e = parse_file(FIX / "credential_phish.eml")
    by_url = {l.url: l for l in e.links}
    assert by_url["http://paypa1-support.com/webscr/login"].display_text == "https://www.paypal.com/signin"
    assert by_url["http://198.51.100.23/collect.php"].display_text == "<form action>"
    # Same URL in text and HTML parts is deduplicated.
    assert sum(1 for l in e.links if l.url == "http://paypa1-support.com/webscr/login") == 1


def test_attachments_decoded_and_hashed():
    e = parse_file(FIX / "malware_attachment.eml")
    names = {a.filename for a in e.attachments}
    assert names == {"INV-88213.pdf.exe", "remittance.html", "details.zip"}
    exe = next(a for a in e.attachments if a.filename.endswith(".exe"))
    assert exe.payload.startswith(b"MZ") and len(exe.sha256) == 64


def test_plain_text_url_trailing_punctuation_stripped():
    links, _, _ = extract_links("Go to www.example.org/path. Or (https://x.example/a).", "")
    assert [l.url for l in links] == ["http://www.example.org/path", "https://x.example/a"]
