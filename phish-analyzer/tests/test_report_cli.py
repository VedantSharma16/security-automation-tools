import json
import subprocess
import sys
from pathlib import Path

import pytest

from phishanalyzer.cli import main
from phishanalyzer.intent import IntentAssessment
from phishanalyzer.parser import parse_file
from phishanalyzer.report import build_report, to_markdown

ROOT = Path(__file__).resolve().parents[1]
SAMPLES = ROOT / "samples"


@pytest.mark.parametrize("name,verdict", [
    ("credential_phish.eml", "MALICIOUS"),
    ("malware_attachment.eml", "MALICIOUS"),
    ("bec_invoice.eml", "LIKELY_PHISHING"),
    ("benign_newsletter.eml", "NO_STRONG_INDICATORS"),
])
def test_sample_verdicts(name, verdict):
    assert build_report(parse_file(SAMPLES / name))["verdict"] == verdict


def test_recipient_domain_auto_protected_against_cousin_domain():
    rep = build_report(parse_file(SAMPLES / "bec_invoice.eml"))
    ev = [f["evidence"] for f in rep["findings"] if f["rule_id"] == "SND-005"]
    assert ev and "example-corp.com" in ev[0]


def test_iocs_defanged_and_hashes_present():
    rep = build_report(parse_file(SAMPLES / "malware_attachment.eml"))
    assert {a["filename"] for a in rep["iocs"]["attachment_sha256"]} == {"Shipping_Label.pdf.exe", "invoice_4471.xlsm"}
    rep = build_report(parse_file(SAMPLES / "credential_phish.eml"))
    assert all(u.startswith("hxxp") for u in rep["iocs"]["urls"])
    assert "T1566.002" in rep["mitre_attack"]


def test_disagreement_note_when_rules_quiet_but_intent_malicious():
    class Stub:
        def classify(self, pe):
            return IntentAssessment("credential_phishing", 0.9, "r", "stub", manipulation_attempt=True)
    rep = build_report(parse_file(SAMPLES / "benign_newsletter.eml"), Stub())
    assert len(rep["notes"]) == 2


def test_markdown_render():
    md = to_markdown(build_report(parse_file(SAMPLES / "credential_phish.eml")))
    assert md.startswith("# Phishing Triage Report — MALICIOUS")
    assert "https://" not in md  # every URL in the report is defanged


def test_cli_json_and_fail_on(tmp_path, capsys):
    out = tmp_path / "r.json"
    code = main(["scan", str(SAMPLES / "malware_attachment.eml"), "--format", "json",
                 "--out", str(out), "--fail-on", "likely"])
    assert code == 3
    assert json.loads(out.read_text())["verdict"] == "MALICIOUS"
    assert main(["scan", str(SAMPLES / "benign_newsletter.eml"), "--fail-on", "likely"]) == 0


def test_cli_multiple_files_and_protect(capsys):
    assert main(["scan", *map(str, sorted(SAMPLES.glob("*.eml"))), "--format", "json",
                 "--protect", "example.org", "--no-intent"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert len(data) == 4 and all(r["intent"] is None for r in data)


def test_cli_missing_file():
    assert main(["scan", "/nonexistent.eml"]) == 1


def test_module_entrypoint_subprocess():
    r = subprocess.run([sys.executable, "-m", "phishanalyzer", "scan", str(SAMPLES / "bec_invoice.eml")],
                       capture_output=True, text=True, cwd=ROOT)
    assert r.returncode == 0 and "LIKELY_PHISHING" in r.stdout
