import pytest

from phishlens.domains import load_brands
from phishlens.models import Link
from phishlens.url_rules import analyze_link, defang

BRANDS = load_brands()


def r(url, text=None):
    return {f.rule for f in analyze_link(Link(url, text, "html" if text else "text"), BRANDS)}


def test_benign_https_link():
    assert r("https://github.com/notifications", "github.com/notifications") == set()


@pytest.mark.parametrize("url,rule", [
    ("http://203.0.113.9/login", "url_ip_host"),
    ("http://3232235777/x", "url_ip_host"),  # decimal-encoded IPv4
    ("https://www.paypal.com@evil.example/x", "url_userinfo_trick"),
    ("https://bit.ly/abc", "url_shortener"),
    ("https://paypal-secure.example/x", "url_lookalike_domain"),
    ("https://xn--pple-43d.com/", "url_punycode"),
    ("https://invoice.zip/", "url_suspicious_tld"),
    ("http://unrelated.example/account/verify", "url_cleartext_credential_page"),
    ("https://a.b.c.d.example.org/", "url_deep_subdomain"),
])
def test_url_indicators(url, rule):
    assert rule in r(url)


def test_display_text_mismatch():
    assert "url_display_mismatch" in r("https://evil.example/x", "https://www.chase.com/login")


def test_display_text_same_registrable_domain_ok():
    assert "url_display_mismatch" not in r("https://click.github.com/x", "github.com")


def test_display_text_without_domain_ok():
    assert "url_display_mismatch" not in r("https://evil.example/x", "Click here")


def test_defang():
    assert defang("http://evil.example.com/a.php") == "hxxp://evil[.]example[.]com/a.php"
    assert defang("https://1.2.3.4/") == "hxxps://1[.]2[.]3[.]4/"
