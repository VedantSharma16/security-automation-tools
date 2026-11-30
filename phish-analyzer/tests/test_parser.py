from phishanalyzer.parser import extract_links, html_to_text
from tests.helpers import make_email


def test_headers_parsed_and_lowercased():
    pe = make_email(sender='"Alice A" <Alice@Example.ORG>',
                    headers={"Reply-To": "x@other.com", "Authentication-Results": "mx; spf=pass"})
    assert pe.from_display == "Alice A"
    assert pe.from_addr == "alice@example.org"
    assert pe.from_domain == "example.org"
    assert pe.reply_to == "x@other.com"
    assert pe.auth_results == ["mx; spf=pass"]
    assert pe.to == ["bob@example.net"]


def test_html_anchor_text_preserved():
    links = extract_links("", '<a href="http://evil.test/x">  https://bank.com  </a>')
    assert links[0].url == "http://evil.test/x"
    assert links[0].anchor_text == "https://bank.com"
    assert links[0].source == "html"


def test_plain_text_urls_strip_trailing_punctuation_and_dedupe():
    links = extract_links("Go to https://a.example/x. Or https://a.example/x, now", "")
    assert [l.url for l in links] == ["https://a.example/x"]


def test_mailto_ignored_and_form_actions_captured():
    links = extract_links("", '<a href="mailto:a@b.c">mail</a><form action="https://collect.test/p"></form>')
    assert [(l.url, l.anchor_text) for l in links] == [("https://collect.test/p", "<form>")]


def test_attachments_hashed_and_head_kept():
    pe = make_email(attachments=[("a.bin", b"MZhello")])
    att = pe.attachments[0]
    assert att.filename == "a.bin"
    assert att.size == 7
    assert att.head.startswith(b"MZ")
    assert len(att.sha256) == 64


def test_html_to_text_skips_script():
    assert html_to_text("<p>Hi</p><script>var x=1</script><b>there</b>") == "Hi there"
