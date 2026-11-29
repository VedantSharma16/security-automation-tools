from phishlens.domains import load_brands
from phishlens.header_rules import analyze_headers, parse_auth_results
from tests.helpers import make_email, rules

BRANDS = load_brands()


def test_parse_auth_results_trusts_first_header_only():
    vals = ["mx.corp; spf=fail; dkim=none; dmarc=fail", "forged; spf=pass; dkim=pass; dmarc=pass"]
    assert parse_auth_results(vals) == {"spf": "fail", "dkim": "none", "dmarc": "fail"}


def test_clean_authenticated_sender_has_no_findings():
    assert analyze_headers(make_email(), BRANDS) == []


def test_dmarc_and_spf_fail():
    e = make_email(auth="mx; spf=softfail; dkim=fail; dmarc=fail")
    assert {"auth_dmarc_fail", "auth_spf_fail", "auth_dkim_fail"} <= rules(analyze_headers(e, BRANDS))


def test_missing_auth_header():
    assert "auth_missing" in rules(analyze_headers(make_email(auth=None), BRANDS))


def test_reply_to_freemail_is_high():
    e = make_email(reply_to="ceo.private@gmail.com")
    f = next(f for f in analyze_headers(e, BRANDS) if f.rule == "reply_to_mismatch")
    assert f.severity.name == "HIGH"


def test_display_name_impersonation():
    e = make_email(from_='"Microsoft 365 Team" <alerts@m365-notify.example>')
    assert "display_name_impersonation" in rules(analyze_headers(e, BRANDS))


def test_display_name_with_real_brand_domain_ok():
    e = make_email(from_='"Microsoft" <account-security-noreply@accountprotection.microsoft.com>')
    assert "display_name_impersonation" not in rules(analyze_headers(e, BRANDS))


def test_return_path_mismatch_ignored_when_dmarc_passes():
    # ESPs (SendGrid, Mailchimp) legitimately use their own bounce domain.
    e = make_email(return_path="<bounces@sendgrid.net>")
    assert "return_path_mismatch" not in rules(analyze_headers(e, BRANDS))
