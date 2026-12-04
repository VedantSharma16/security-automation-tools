from helpers import make_email

from phishanalyzer.header_analysis import analyze_headers, org_domain, parse_auth_results


def titles(findings):
    return {f.title for f in findings}


def test_parse_auth_results_first_verdict_wins():
    res = parse_auth_results(["mx; spf=fail; dkim=pass; dmarc=fail", "older; spf=pass"])
    assert res == {"spf": "fail", "dkim": "pass", "dmarc": "fail"}


def test_org_domain_handles_two_level_suffixes():
    assert org_domain("mail.corp.example.co.uk") == "example.co.uk"
    assert org_domain("a.b.example.com") == "example.com"


def test_clean_headers_produce_no_findings():
    assert analyze_headers(make_email()) == []


def test_dmarc_fail_is_high_spf_fail_is_medium():
    f = {x.title: x.severity for x in analyze_headers(make_email(auth="mx; spf=fail; dkim=pass; dmarc=fail"))}
    assert f["DMARC fail"] == "high"
    assert f["SPF fail"] == "medium"


def test_missing_auth_header_flagged():
    assert "No Authentication-Results header" in titles(analyze_headers(make_email(auth=None)))


def test_freemail_reply_to_is_high():
    e = make_email(headers="Reply-To: ceo.private@gmail.com")
    f = [x for x in analyze_headers(e) if x.title.startswith("Reply-To")]
    assert f and f[0].severity == "high"


def test_reply_to_same_org_subdomain_not_flagged():
    e = make_email(headers="Reply-To: support@help.example.com")
    assert analyze_headers(e) == []


def test_return_path_mismatch():
    e = make_email(headers="Return-Path: <x@bulk-sender.net>")
    assert "Return-Path / From domain mismatch" in titles(analyze_headers(e))


def test_display_name_spoof():
    e = make_email(from_='"ceo@example.org" <attacker@evil.test>')
    assert "Display name spoofs a different address" in titles(analyze_headers(e))
