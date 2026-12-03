from pathlib import Path

import pytest

from sigmahunt.coverage import attack_coverage
from sigmahunt.harness import RuleTestError, run_tests
from sigmahunt.rule import load_rules, parse_rule

ROOT = Path(__file__).resolve().parent.parent


def simple_rule(rid="r1", tags=("attack.execution", "attack.t1059.001")):
    return parse_rule(
        {
            "title": "t",
            "id": rid,
            "tags": list(tags),
            "logsource": {"product": "windows"},
            "detection": {"sel": {"CommandLine|contains": "evil"}, "condition": "sel"},
        }
    )


def write(tmp_path, text, name="t.yml"):
    p = tmp_path / name
    p.write_text(text)
    return p


class TestHarness:
    def test_bundled_rule_pack_passes_its_own_tests(self):
        rules = load_rules([ROOT / "rules"])
        report = run_tests(rules, [ROOT / "rule_tests"])
        assert report.ok, report.to_dict()["failures"]
        assert report.untested_rules == []
        assert len(report.results) >= 2 * len(rules)

    def test_detects_false_negative_and_false_positive(self, tmp_path):
        f = write(tmp_path, """
rule_id: r1
should_match:
  - name: misses
    event: {CommandLine: benign}
should_not_match:
  - name: fires
    event: {CommandLine: very evil}
""")
        report = run_tests([simple_rule()], [f])
        kinds = {x["case"]: x["kind"] for x in report.to_dict()["failures"]}
        assert kinds == {"misses": "false_negative", "fires": "false_positive"}
        assert not report.ok

    def test_bare_event_cases_and_untested_rules(self, tmp_path):
        f = write(tmp_path, "rule_id: r1\nshould_match:\n  - {CommandLine: evil}\n")
        report = run_tests([simple_rule("r1"), simple_rule("r2")], [f])
        assert report.ok
        assert report.untested_rules == ["r2"]

    def test_unknown_rule_id_fails(self, tmp_path):
        f = write(tmp_path, "rule_id: ghost\nshould_match:\n  - {CommandLine: evil}\n")
        report = run_tests([simple_rule()], [f])
        assert report.unknown_rule_ids == ["ghost"] and not report.ok

    @pytest.mark.parametrize("text", ["- just a list\n", "rule_id: r1\n", "rule_id: r1\nshould_match: nope\n", "rule_id: r1\nshould_match: [3]\n"])
    def test_malformed_test_files(self, tmp_path, text):
        with pytest.raises(RuleTestError):
            run_tests([simple_rule()], [write(tmp_path, text)])


class TestCoverage:
    def test_uses_technique_table_for_tactic_placement(self):
        # Tagged tactic 'execution' only, but T1053.005 also belongs to persistence/privesc.
        cov = attack_coverage([simple_rule(tags=["attack.execution", "attack.t1053.005"])])
        assert set(cov["matrix"]) == {"execution", "persistence", "privilege_escalation"}
        assert cov["matrix"]["persistence"]["T1053.005"]["name"].startswith("Scheduled Task")

    def test_unknown_technique_falls_back_to_rule_tactics(self):
        cov = attack_coverage([simple_rule(tags=["attack.impact", "attack.t9999"])])
        assert cov["matrix"]["impact"]["T9999"]["rules"] == ["r1"]

    def test_unknown_technique_without_tactic_is_unmapped(self):
        cov = attack_coverage([simple_rule(tags=["attack.t9999"])])
        assert "unmapped" in cov["matrix"] and "unmapped" not in cov["tactics_covered"]

    def test_untagged_rules_reported(self):
        cov = attack_coverage([simple_rule(tags=[])])
        assert cov["rules_without_attack_tags"] == ["r1"]
        assert len(cov["tactics_missing"]) == 14

    def test_bundled_pack_coverage(self):
        cov = attack_coverage(load_rules([ROOT / "rules"]))
        assert cov["techniques_covered"] >= 15
        assert "credential_access" in cov["tactics_covered"]
