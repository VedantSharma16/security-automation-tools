import json

import pytest
import yaml

from sigmahunt.engine import (
    DetectionEngine,
    infer_logsource,
    load_field_mapping,
    logsource_matches,
    mapped_lookup,
    read_events,
    summarize,
)
from sigmahunt.rule import load_rules, parse_rule


def make_rule(level="high", logsource=None, rid="r"):
    return parse_rule(
        {
            "title": f"rule {rid}",
            "id": rid,
            "level": level,
            "tags": ["attack.execution", "attack.t1059.001"],
            "logsource": logsource or {"product": "windows", "category": "process_creation"},
            "detection": {"sel": {"Image|endswith": "\\powershell.exe"}, "condition": "sel"},
        }
    )


SYSMON = "Microsoft-Windows-Sysmon/Operational"


class TestLogsource:
    def test_infer_from_sysmon_event_id(self):
        assert infer_logsource({"Channel": SYSMON, "EventID": "10"}) == {"product": "windows", "category": "process_access"}

    def test_infer_windows_service_channel(self):
        assert infer_logsource({"Channel": "Security", "EventID": 4624})["service"] == "security"

    def test_explicit_logsource_wins(self):
        assert infer_logsource({"logsource": {"product": "Linux"}, "Channel": SYSMON, "EventID": 1}) == {"product": "linux"}

    def test_unknown_event_applies_to_all_rules(self):
        assert infer_logsource({"foo": 1}) is None
        assert logsource_matches({"product": "windows"}, None)

    def test_conflicting_keys_block(self):
        assert not logsource_matches({"product": "windows", "category": "process_creation"}, {"product": "windows", "category": "process_access"})
        assert logsource_matches({"product": "windows", "category": "process_creation"}, {"product": "windows"})


class TestEngine:
    def test_scan_respects_logsource_gate(self):
        engine = DetectionEngine([make_rule()])
        hit = {"Channel": SYSMON, "EventID": 1, "Image": "C:\\powershell.exe"}
        wrong_source = {"Channel": SYSMON, "EventID": 3, "Image": "C:\\powershell.exe"}
        alerts = engine.scan([hit, wrong_source])
        assert [a.event_index for a in alerts] == [0]
        assert alerts[0].attack_techniques == ["T1059.001"]

    def test_min_level_filters_rules(self):
        engine = DetectionEngine([make_rule("low", rid="a"), make_rule("critical", rid="b")], min_level="high")
        assert [r.id for r in engine.rules] == ["b"]

    def test_summarize(self):
        engine = DetectionEngine([make_rule("medium", rid="a"), make_rule("critical", rid="b")])
        s = summarize(engine.scan([{"Image": "x\\powershell.exe"}] * 2), 2)
        assert s["alert_count"] == 4
        assert s["highest_level"] == "critical"
        assert list(s["by_level"]) == ["critical", "medium"]
        assert s["by_rule"][0]["rule_id"] == "b"

    def test_summarize_empty(self):
        assert summarize([], 5)["highest_level"] is None


class TestFieldMapping:
    def test_ecs_mapping_lets_sysmon_rules_run_on_ecs_events(self, tmp_path):
        mapping = tmp_path / "ecs.yml"
        mapping.write_text(yaml.safe_dump({"field_mappings": {"Image": "process.executable"}}))
        lookup = mapped_lookup(load_field_mapping(mapping))
        rules_dir = tmp_path / "rules"
        rules_dir.mkdir()
        (rules_dir / "r.yml").write_text(
            "title: t\nid: r\nlogsource: {product: windows}\n"
            "detection: {sel: {Image|endswith: '\\\\powershell.exe'}, condition: sel}\n"
        )
        rules = load_rules([rules_dir], lookup)
        ecs_event = {"process": {"executable": "C:\\Windows\\powershell.exe"}}
        assert DetectionEngine(rules).scan([ecs_event])
        # falls back to the original Sigma field name when the mapped path is absent
        assert DetectionEngine(rules).scan([{"Image": "C:\\powershell.exe"}])

    def test_bad_mapping_file(self, tmp_path):
        f = tmp_path / "m.yml"
        f.write_text("- a\n- b\n")
        with pytest.raises(ValueError):
            load_field_mapping(f)


class TestReadEvents:
    def test_jsonl_skips_blank_lines(self, tmp_path):
        f = tmp_path / "e.jsonl"
        f.write_text('{"a": 1}\n\n{"a": 2}\n')
        assert [e["a"] for e in read_events(f)] == [1, 2]

    def test_json_array(self, tmp_path):
        f = tmp_path / "e.json"
        f.write_text(json.dumps([{"a": 1}, {"a": 2}]))
        assert len(list(read_events(f))) == 2

    def test_bad_line_reports_line_number(self, tmp_path):
        f = tmp_path / "e.jsonl"
        f.write_text('{"a": 1}\nnot json\n')
        with pytest.raises(ValueError, match=":2:"):
            list(read_events(f))

    def test_non_object_rejected(self, tmp_path):
        f = tmp_path / "e.jsonl"
        f.write_text("[1, 2]\n")
        with pytest.raises(ValueError):
            list(read_events(f))
