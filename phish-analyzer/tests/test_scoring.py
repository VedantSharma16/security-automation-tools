from phishanalyzer.models import Finding, Severity
from phishanalyzer.scoring import mitre_techniques, score, severity_breakdown, verdict


def F(sev, cat="url", rid="X", mitre=()):
    return Finding(rid, "t", sev, cat, "e", mitre)


def test_empty():
    assert score([]) == 0
    assert verdict(0, []) == "NO_STRONG_INDICATORS"


def test_diminishing_returns_within_category():
    one = score([F(Severity.HIGH)])
    three = score([F(Severity.HIGH)] * 3)
    assert one == 22
    assert one < three < 3 * one


def test_corroboration_bonus_across_categories():
    same = score([F(Severity.MEDIUM, "url"), F(Severity.MEDIUM, "url")])
    cross = score([F(Severity.MEDIUM, "url"), F(Severity.MEDIUM, "sender")])
    assert cross > same


def test_score_capped():
    assert score([F(Severity.CRITICAL, c) for c in "abcdef"]) == 100


def test_critical_finding_floors_verdict():
    findings = [F(Severity.CRITICAL, "attachment")]
    assert verdict(score(findings), findings) in ("LIKELY_PHISHING", "MALICIOUS")


def test_verdict_thresholds():
    assert verdict(15, []) == "SUSPICIOUS"
    assert verdict(40, []) == "LIKELY_PHISHING"
    assert verdict(70, []) == "MALICIOUS"


def test_breakdown_and_mitre():
    fs = [F(Severity.HIGH, mitre=("T1566.002",)), F(Severity.LOW, mitre=("T1656", "T1566.002"))]
    assert severity_breakdown(fs)["HIGH"] == 1 and severity_breakdown(fs)["CRITICAL"] == 0
    assert mitre_techniques(fs) == ["T1566.002", "T1656"]
