from phishlens.content_rules import analyze_content
from phishlens.models import Finding, Severity
from phishlens.scoring import score
from tests.helpers import make_email


def F(sev, cat="url", rule=None):
    return Finding(rule or f"r_{sev.name}_{cat}", cat, sev, "t", "e")


def test_content_lures_detected():
    e = make_email(subject="Final notice", body="Your account will be suspended. Verify your account now.")
    rules = {f.rule for f in analyze_content(e)}
    assert {"content_urgency", "content_account_threat", "content_credential_lure"} <= rules


def test_bec_payment_lure():
    e = make_email(body="Please process the wire transfer to our new bank details today.")
    assert "content_payment_lure" in {f.rule for f in analyze_content(e)}


def test_neutral_text_no_content_findings():
    assert analyze_content(make_email(body="Lunch on Thursday?")) == []


def test_no_findings_is_clean():
    s = score([])
    assert s["verdict"] == "CLEAN" and s["risk_score"] == 0


def test_content_only_capped_below_phishing():
    findings = [F(Severity.MEDIUM, "content", f"c{i}") for i in range(6)]
    s = score(findings)
    assert s["risk_score"] <= 20 and s["verdict"] in ("CLEAN", "SUSPICIOUS")


def test_repeated_rule_diminishing_returns():
    one = score([F(Severity.HIGH, rule="same")])["risk_score"]
    many = score([F(Severity.HIGH, rule="same") for _ in range(10)])["risk_score"]
    assert one < many <= one * 2  # geometric series: bounded at 2x, not 10x


def test_single_critical_floors_at_likely_phishing():
    assert score([F(Severity.CRITICAL)])["verdict"] == "LIKELY_PHISHING"


def test_score_capped_at_100():
    s = score([F(Severity.CRITICAL, rule=f"x{i}") for i in range(10)])
    assert s["risk_score"] == 100 and s["verdict"] == "MALICIOUS"
