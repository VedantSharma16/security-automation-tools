import json
from pathlib import Path

from sigma_hunt.cli import main
from sigma_hunt.coverage import build_coverage, place_technique, tactics, techniques
from sigma_hunt.rules import load_rules

ROOT = Path(__file__).resolve().parent.parent
RULES = str(ROOT / "rules")
EVENTS = str(ROOT / "data" / "sample_events.jsonl")


def test_tag_parsing():
    tags = ["attack.execution", "attack.t1059.001", "attack.command-and-control", "cve.2021-44228"]
    assert techniques(tags) == ["T1059.001"]
    assert tactics(tags) == ["execution", "command_and_control"]


def test_place_technique_uses_attack_map():
    assert place_technique("T1078", ["initial_access"]) == ["initial_access"]
    assert place_technique("T1105", ["command_and_control", "defense_evasion"]) == ["command_and_control"]
    assert place_technique("T1053.005", []) == ["execution", "persistence", "privilege_escalation"]
    assert place_technique("T9999", ["impact"]) == ["impact"]
    assert place_technique("T9999", []) == ["unmapped_tactic"]


def test_coverage_of_bundled_rules():
    cov = build_coverage(load_rules([RULES]))
    assert "T1003.001" in cov.by_tactic["credential_access"]
    assert "T1105" not in cov.by_tactic.get("defense_evasion", {})
    assert "lateral_movement" in cov.gaps
    assert cov.names["T1490"] == "Inhibit System Recovery"


def test_scan_json_and_fail_on(capsys):
    code = main(["scan", "-r", RULES, "-e", EVENTS, "-f", "json", "--min-level", "high", "--fail-on", "critical", "--coverage"])
    out = json.loads(capsys.readouterr().out)
    assert code == 1
    assert out["events_scanned"] == 29
    assert all(a["level"] in {"high", "critical"} for a in out["alerts"])
    assert out["coverage"]["techniques_covered"] >= 10


def test_scan_exit_zero_when_below_fail_threshold(tmp_path, capsys):
    benign = tmp_path / "benign.jsonl"
    benign.write_text(json.dumps({"Image": "C:\\Windows\\notepad.exe", "CommandLine": "notepad"}) + "\n")
    assert main(["scan", "-r", RULES, "-e", str(benign), "--fail-on", "low"]) == 0
    assert "0 alerts" in capsys.readouterr().out


def test_scan_markdown_to_file(tmp_path, capsys):
    out = tmp_path / "report.md"
    assert main(["scan", "-r", RULES, "-e", EVENTS, "-f", "markdown", "-o", str(out), "--coverage"]) == 0
    text = out.read_text()
    assert text.startswith("# sigma-hunt report")
    assert "## ATT&CK coverage" in text


def test_scan_bad_events_file(tmp_path, capsys):
    bad = tmp_path / "bad.jsonl"
    bad.write_text("not json\n")
    assert main(["scan", "-r", RULES, "-e", str(bad)]) == 2
    assert "invalid JSON" in capsys.readouterr().err


def test_strict_mode_aborts_on_rule_errors(tmp_path, capsys):
    (tmp_path / "bad.yml").write_text("title: Bad\ndetection: {sel: {a: 1}, condition: nope}\n")
    assert main(["scan", "-r", str(tmp_path), "-e", EVENTS, "--strict"]) == 2
    assert main(["validate", str(tmp_path)]) == 2


def test_validate_and_test_commands(capsys):
    assert main(["validate", RULES]) == 0
    assert main(["test", RULES, "--require-tests"]) == 0
    out = capsys.readouterr().out
    assert "0 errors" in out and "8/8 rules passed" in out


def test_test_command_reports_failures(tmp_path, capsys):
    (tmp_path / "r.yml").write_text(
        "title: Weak rule\ndetection: {sel: {Image|endswith: 'evil.exe'}, condition: sel}\n"
        "tests:\n  match: [{Image: 'C:/good.exe'}]\n  no_match: [{Image: 'C:/evil.exe'}]\n"
        "---\ntitle: Untested\ndetection: {sel: {a: 1}, condition: sel}\n"
    )
    assert main(["test", str(tmp_path)]) == 1
    out = capsys.readouterr().out
    assert "did not fire" in out and "fired unexpectedly" in out and "SKIP  Untested" in out


def test_coverage_command_formats(capsys):
    assert main(["coverage", RULES, "-f", "json"]) == 0
    assert "techniques_covered" in json.loads(capsys.readouterr().out)
    assert main(["coverage", RULES, "-f", "markdown"]) == 0
    assert "| Tactic |" in capsys.readouterr().out
