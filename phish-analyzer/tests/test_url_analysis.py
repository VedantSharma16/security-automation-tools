import pytest
from helpers import make_email

from phishanalyzer.parser import Link
from phishanalyzer.url_analysis import (
    analyze_link,
    analyze_sender_domains,
    brand_lookalike,
    levenshtein,
    load_reference_data,
    normalize_confusables,
)

REF = load_reference_data()
BRANDS = REF["brands"]


def titles(link):
    return {f.title for f in analyze_link(link, REF)}


def test_levenshtein():
    assert levenshtein("paypal", "paypall") == 1
    assert levenshtein("kitten", "sitting") == 3
    assert levenshtein("", "abc") == 3


def test_normalize_confusables():
    assert normalize_confusables("rnicr0soft") == "microsoft"
    assert normalize_confusables("paypa1") == "paypal"


@pytest.mark.parametrize("host,brand", [
    ("paypa1.com", "paypal"),
    ("rnicrosoft.com", "microsoft"),
    ("paypall.com", "paypal"),
    ("paypal-secure-login.net", "paypal"),
    ("login.micros0ft-support.com", "microsoft"),
    ("amaz0n.co.uk", "amazon"),
])
def test_lookalikes_detected(host, brand):
    assert brand_lookalike(host, BRANDS) == brand


@pytest.mark.parametrize("host", [
    "paypal.com", "www.paypal.com", "login.microsoftonline.com", "github.com",
    "delivery.com", "purchase.com", "apply.com",
])
def test_legit_and_unrelated_domains_not_flagged(host):
    assert brand_lookalike(host, BRANDS) is None


def test_anchor_mismatch():
    assert "Link text disguises real destination" in titles(
        Link("https://evil.test/login", "https://www.paypal.com/signin"))


def test_anchor_matching_same_org_is_fine():
    assert titles(Link("https://www.github.com/x", "github.com/x")) == set()


def test_ip_literal_and_http():
    t = titles(Link("http://203.0.113.9/a"))
    assert {"URL uses a raw IP address", "Unencrypted HTTP link"} <= t


def test_punycode():
    assert "Punycode (IDN) hostname" in titles(Link("https://xn--pypal-4ve.com/"))


def test_shortener_and_suspicious_tld():
    assert "URL shortener hides destination" in titles(Link("https://bit.ly/abc"))
    assert "Frequently abused TLD .zip" in titles(Link("https://invoice.zip/"))


def test_userinfo_obfuscation():
    assert "Userinfo '@' obfuscation in URL" in titles(Link("https://www.paypal.com@evil.test/login"))


def test_brand_in_subdomain():
    assert "Brand name 'paypal' in subdomain" in titles(Link("https://paypal.account-verify.net/"))


def test_sender_domain_lookalike():
    e = make_email(from_="PayPal <service@paypa1.com>")
    f = analyze_sender_domains(e, REF)
    assert [x.title for x in f] == ["From domain imitates 'paypal'"]
