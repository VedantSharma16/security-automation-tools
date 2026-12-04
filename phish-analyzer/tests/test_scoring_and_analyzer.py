from helpers import FIXTURES

from phishanalyzer.analyzer import analyze, defang
from phishanalyzer.findings import Finding
from phishanalyzer.parser import parse_file
from phishanalyzer.scoring import risk_score, verdict_for


def F(cat, sev):
    return Finding(cat, sev, f"{cat}-{sev}", "d")


def test_diminishing_returns_within_category():
    # one high (30) + two more highs at 1/3 each = 50
    assert risk_score([F("url", "high")] * 3) == 50
    # same weight spread across categories compounds fully
    assert risk_score([F("url", "high"), F("auth", "high"), F("content", "high")]) == 90


def test_score_capped_at_100():
    assert risk_score([F(c, "critical") for c in ("a", "b", "c")]) == 100


def test_verdict_thresholds_and_critical_override():
    assert verdict_for(0, []) == "likely-benign"
    assert verdict_for(30, []) == "suspicious"
    assert verdict_for(70, []) == "malicious"
    assert verdict_for(5, [F("attachment", "critical")]) == "malicious"


def test_end_to_end_verdicts():
    assert analyze(parse_file(FIXTURES / "credential_phish.eml")).verdict == "malicious"
    assert analyze(parse_file(FIXTURES / "malware_attachment.eml")).verdict == "malicious"
    benign = analyze(parse_file(FIXTURES / "benign.eml"))
    assert benign.verdict == "likely-benign"
    assert benign.findings == []


def test_findings_sorted_by_severity():
    r = analyze(parse_file(FIXTURES / "credential_phish.eml"))
    order = ["critical", "high", "medium", "low", "info"]
    ranks = [order.index(f.severity) for f in r.findings]
    assert ranks == sorted(ranks)


def test_iocs_are_defanged_and_deduplicated():
    r = analyze(parse_file(FIXTURES / "malware_attachment.eml"))
    assert len(r.iocs["attachment_sha256"]) == 2  # two attachments share content
    phish = analyze(parse_file(FIXTURES / "credential_phish.eml"))
    assert "hxxps://paypa1[.]com/collect" in phish.iocs["urls"]
    assert all("." not in d.replace("[.]", "") for d in phish.iocs["domains"])


def test_defang():
    assert defang("https://a.b/c") == "hxxps://a[.]b/c"
    assert defang("x@y.z") == "x[@]y[.]z"


def test_mitre_mapping_present():
    d = analyze(parse_file(FIXTURES / "malware_attachment.eml")).to_dict()
    assert "T1566.001" in d["mitre_techniques"]
