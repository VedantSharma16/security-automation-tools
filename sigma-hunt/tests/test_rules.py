from datetime import timedelta
from pathlib import Path

import pytest

from sigma_hunt.errors import RuleError
from sigma_hunt.rules import CorrelationRule, Rule, load_rules, parse_timespan

ROOT = Path(__file__).resolve().parent.parent


def base_rule(**overrides):
    doc = {
        "title": "Test rule",
        "id": "r1",
        "level": "high",
        "tags": ["attack.execution", "attack.t1059"],
        "logsource": {"product": "windows", "category": "process_creation"},
        "detection": {"sel": {"Image|endswith": "\\evil.exe"}, "condition": "sel"},
    }
    doc.update(overrides)
    return doc


def test_rule_matches_and_respects_logsource():
    rule = Rule.from_dict(base_rule())
    assert rule.matches({"Image": "C:\\evil.exe"})
    assert rule.matches({"Image": "C:\\evil.exe", "logsource": {"product": "windows"}})
    assert not rule.matches({"Image": "C:\\evil.exe", "logsource": {"product": "linux"}})


def test_condition_list_is_or():
    rule = Rule.from_dict(
        base_rule(detection={"a": {"x": "1"}, "b": {"y": "2"}, "condition": ["a", "b"]})
    )
    assert rule.matches({"y": "2"})


@pytest.mark.parametrize(
    "overrides,msg",
    [
        ({"title": None}, "title"),
        ({"level": "urgent"}, "level"),
        ({"detection": {"sel": {"a": 1}}}, "condition"),
        ({"detection": {"condition": "sel"}}, "no selections"),
        ({"detection": {"sel": {"a": 1}, "condition": "other"}}, "unknown detection item"),
        ({"tests": ["not", "a", "map"]}, "tests"),
    ],
)
def test_invalid_rules(overrides, msg):
    with pytest.raises(RuleError, match=msg):
        Rule.from_dict(base_rule(**overrides))


def test_parse_timespan():
    assert parse_timespan("90s") == timedelta(seconds=90)
    assert parse_timespan("5m") == timedelta(minutes=5)
    assert parse_timespan("1d") == timedelta(days=1)
    with pytest.raises(RuleError):
        parse_timespan("5 minutes")


def corr_doc(**c):
    corr = {"type": "event_count", "rules": ["r1"], "group-by": ["ip"], "timespan": "1m", "condition": {"gte": 3}}
    corr.update(c)
    return {"title": "Corr", "level": "high", "correlation": corr}


def test_correlation_parsing_and_validation():
    c = CorrelationRule.from_dict(corr_doc())
    assert c.threshold == 3 and c.satisfied(3) and not c.satisfied(2)
    assert CorrelationRule.from_dict(corr_doc(condition={"gt": 3})).satisfied(4)
    with pytest.raises(RuleError, match="type"):
        CorrelationRule.from_dict(corr_doc(type="bogus"))
    with pytest.raises(RuleError, match="value_count"):
        CorrelationRule.from_dict(corr_doc(type="value_count"))
    with pytest.raises(RuleError, match="two rules"):
        CorrelationRule.from_dict(corr_doc(type="temporal"))
    with pytest.raises(RuleError, match="gt"):
        CorrelationRule.from_dict(corr_doc(condition={"lt": 3}))


def test_load_rules_collects_errors_without_aborting(tmp_path):
    (tmp_path / "good.yml").write_text(
        "title: Good\nname: good\ndetection:\n  sel:\n    a: 1\n  condition: sel\n"
    )
    (tmp_path / "bad.yml").write_text("title: Bad\ndetection:\n  sel: {a: 1}\n  condition: nope\n")
    (tmp_path / "broken.yaml").write_text("title: [unclosed\n")
    (tmp_path / "corr.yml").write_text(
        "title: C1\ncorrelation: {type: event_count, rules: [good], timespan: 1m, condition: {gte: 2}}\n"
        "---\n"
        "title: C2\ncorrelation: {type: event_count, rules: [missing], timespan: 1m, condition: {gte: 2}}\n"
    )
    rs = load_rules([tmp_path, tmp_path / "does-not-exist"])
    assert [r.title for r in rs.rules] == ["Good"]
    assert [c.title for c in rs.correlations] == ["C1"]
    joined = "\n".join(rs.errors)
    assert "unknown detection item" in joined
    assert "invalid YAML" in joined
    assert "unknown rule 'missing'" in joined
    assert "no such file" in joined


def test_bundled_ruleset_loads_cleanly():
    rs = load_rules([ROOT / "rules"])
    assert rs.errors == []
    assert len(rs.rules) >= 8 and len(rs.correlations) == 3
