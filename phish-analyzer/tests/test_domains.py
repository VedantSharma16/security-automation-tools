import pytest

from phishanalyzer.domains import find_lookalike, levenshtein, registrable_domain, skeleton


@pytest.mark.parametrize("host,expected", [
    ("a.b.example.com", "example.com"),
    ("login.mail.example.co.uk", "example.co.uk"),
    ("example.com", "example.com"),
    ("EXAMPLE.com.", "example.com"),
])
def test_registrable_domain(host, expected):
    assert registrable_domain(host) == expected


def test_levenshtein():
    assert levenshtein("kitten", "sitting") == 3
    assert levenshtein("same", "same") == 0


def test_skeleton_collapses_confusables():
    assert skeleton("rnicrosoft.com") == skeleton("microsoft.com")
    assert skeleton("pаypal.com") == skeleton("paypal.com")  # Cyrillic 'а'


@pytest.mark.parametrize("domain,target,technique", [
    ("paypa1.com", "paypal.com", "homoglyph"),
    ("rnicrosoft.com", "microsoft.com", "homoglyph"),
    ("xn--pypal-4ve.com", "paypal.com", "homoglyph"),
    ("linkedln.com", "linkedin.com", "typosquat"),
    ("micros0ft-support.com", "microsoft.com", "brand-embedding"),
    ("dhl-parcel-notice.click", "dhl.com", "brand-embedding"),
])
def test_lookalikes_detected(domain, target, technique):
    assert find_lookalike(domain) == (target, technique)


@pytest.mark.parametrize("domain", [
    "microsoft.com", "mail.google.com", "login.microsoftonline.com", "docs.github.io",
    "amazonaws.com", "groups.io", "upstream.io", "example.org", "modern.com",
])
def test_legitimate_domains_not_flagged(domain):
    assert find_lookalike(domain) is None


def test_custom_protected_domain():
    assert find_lookalike("examp1e-corp.com", ("example-corp.com",)) == ("example-corp.com", "homoglyph")
