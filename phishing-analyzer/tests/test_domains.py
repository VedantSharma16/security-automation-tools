import pytest

from phishlens.domains import (
    fold_homoglyphs, levenshtein, load_brands, lookalike_brand, registrable_domain,
)

BRANDS = load_brands()


@pytest.mark.parametrize("host,expected", [
    ("www.paypal.com", "paypal.com"),
    ("a.b.amazon.co.uk", "amazon.co.uk"),
    ("example.org", "example.org"),
    ("login.microsoftonline.com.", "microsoftonline.com"),
])
def test_registrable_domain(host, expected):
    assert registrable_domain(host) == expected


def test_levenshtein():
    assert levenshtein("kitten", "sitting") == 3
    assert levenshtein("same", "same") == 0


def test_fold_homoglyphs_latin_and_cyrillic():
    assert fold_homoglyphs("paypa1") == "paypal"
    assert fold_homoglyphs("rnicrosoft") == "microsoft"
    assert fold_homoglyphs("аpple") == "apple"  # Cyrillic a


@pytest.mark.parametrize("host", [
    "paypal.com", "www.paypal.com", "login.microsoftonline.com", "github.com",
    "purchase-orders.com", "pineapple.com", "example.org",
])
def test_legitimate_or_unrelated_hosts_not_flagged(host):
    assert lookalike_brand(host, BRANDS) is None


@pytest.mark.parametrize("host,brand", [
    ("paypa1.com", "paypal"),
    ("paypal-verify.net", "paypal"),
    ("paypal.com.secure-acct.ru", "paypal"),
    ("rnicrosoft.com", "microsoft"),
    ("micros0ft-support.com", "microsoft"),
    ("xn--pple-43d.com", "apple"),     # punycode for Cyrillic-a "apple"
    ("docusing.net", "docusign"),      # transposition typosquat
    ("netfllx.com", "netflix"),
])
def test_lookalikes_flagged(host, brand):
    hit = lookalike_brand(host, BRANDS)
    assert hit is not None and hit[0] == brand


def test_custom_brands_file(tmp_path):
    p = tmp_path / "brands.json"
    p.write_text('{"contoso": ["contoso.com"]}')
    brands = load_brands(str(p))
    assert lookalike_brand("c0ntoso.com", brands)[0] == "contoso"
    assert lookalike_brand("contoso.com", brands) is None
