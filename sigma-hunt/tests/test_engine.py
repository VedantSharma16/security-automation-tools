from pathlib import Path

import pytest

from sigma_hunt.engine import Engine, event_time, parse_time, read_jsonl
from sigma_hunt.rules import CorrelationRule, Rule, RuleSet, load_rules

ROOT = Path(__file__).resolve().parent.parent


def fail_rule(level="informational"):
    return Rule.from_dict(
        {
            "title": "Failed login",
            "name": "fail",
            "level": level,
            "detection": {"sel": {"outcome": "failure"}, "condition": "sel"},
        }
    )


def ok_rule():
    return Rule.from_dict(
        {"title": "Login ok", "name": "ok", "level": "informational",
         "detection": {"sel": {"outcome": "success"}, "condition": "sel"}}
    )


def ev(t, ip="1.2.3.4", outcome="failure", user="root"):
    return {"timestamp": f"2026-01-01T00:{t // 60:02d}:{t % 60:02d}Z", "ip": ip, "outcome": outcome, "user": user}


def corr(**c):
    body = {"type": "event_count", "rules": ["fail"], "group-by": ["ip"], "timespan": "1m", "condition": {"gte": 3}}
    body.update(c)
    return CorrelationRule.from_dict({"title": "Corr", "level": "high", "correlation": body})


def test_parse_time_variants():
    assert parse_time("2026-01-01T00:00:00Z").tzinfo is not None
    assert parse_time("2026-01-01 00:00:00").tzinfo is not None
    assert parse_time(0).year == 1970
    assert parse_time("garbage") is None
    assert event_time({"@timestamp": "2026-01-01T00:00:00Z"}) is not None


def test_min_level_hides_low_alerts_but_keeps_them_for_correlation():
    rs = RuleSet(rules=[fail_rule()], correlations=[corr()])
    alerts = Engine(rs).scan([ev(0), ev(10), ev(20)], min_level="medium")
    assert [a.kind for a in alerts] == ["correlation"]
    assert alerts[0].group == {"ip": "1.2.3.4"}
    assert len(alerts[0].events) == 3


def test_event_count_respects_window_and_groups():
    rs = RuleSet(rules=[fail_rule()], correlations=[corr()])
    # 3 events from ip A but spread over > 1 minute; 3 events from ip B inside 1 minute
    events = [ev(0), ev(50), ev(130), ev(0, ip="B"), ev(5, ip="B"), ev(9, ip="B")]
    alerts = [a for a in Engine(rs).scan(events) if a.kind == "correlation"]
    assert [a.group["ip"] for a in alerts] == ["B"]


def test_event_count_fires_once_per_burst():
    rs = RuleSet(rules=[fail_rule()], correlations=[corr()])
    events = [ev(i) for i in range(0, 10)]  # 10 events in 10s, threshold 3
    alerts = [a for a in Engine(rs).scan(events) if a.kind == "correlation"]
    assert len(alerts) == 3  # windows of 3, 3, 3 (the 10th event alone does not fire)


def test_value_count_counts_distinct_values():
    rs = RuleSet(rules=[fail_rule()], correlations=[corr(type="value_count", condition={"field": "user", "gte": 3})])
    same_user = [ev(i, user="root") for i in range(5)]
    assert not [a for a in Engine(rs).scan(same_user) if a.kind == "correlation"]
    spray = [ev(i, user=u) for i, u in enumerate(["a", "b", "a", "c"])]
    alerts = [a for a in Engine(rs).scan(spray) if a.kind == "correlation"]
    assert len(alerts) == 1 and "3 distinct user" in alerts[0].detail


def test_temporal_requires_all_rules_within_timespan():
    rs = RuleSet(rules=[fail_rule(), ok_rule()],
                 correlations=[corr(type="temporal", rules=["fail", "ok"], condition=None, timespan="2m")])
    hit = [ev(0), ev(60, outcome="success")]
    miss = [ev(0, ip="X"), ev(300, ip="X", outcome="success")]
    only_ok = [ev(0, ip="Y", outcome="success")]
    alerts = [a for a in Engine(rs).scan(hit + miss + only_ok) if a.kind == "correlation"]
    assert [a.group["ip"] for a in alerts] == ["1.2.3.4"]


def test_events_without_timestamp_still_alert_but_skip_correlation():
    rs = RuleSet(rules=[fail_rule("high")], correlations=[corr(condition={"gte": 1})])
    alerts = Engine(rs).scan([{"outcome": "failure"}])
    assert [a.kind for a in alerts] == ["detection"]
    assert alerts[0].timestamp is None


def test_read_jsonl_errors(tmp_path):
    p = tmp_path / "e.jsonl"
    p.write_text('{"a": 1}\n\n[1, 2]\n')
    with pytest.raises(ValueError, match="JSON object"):
        list(read_jsonl(p))
    p.write_text('{"a": 1}\n{oops\n')
    with pytest.raises(ValueError, match=":2:"):
        list(read_jsonl(p))


def test_sample_attack_scenario_end_to_end():
    rs = load_rules([ROOT / "rules"])
    events = list(read_jsonl(ROOT / "data" / "sample_events.jsonl"))
    alerts = Engine(rs).scan(events, min_level="low")
    titles = [a.title for a in alerts]

    assert titles.count("SSH Brute Force From Single Source") == 2
    assert titles.count("SSH Password Spray") == 1
    assert titles.count("SSH Login Success After Failures") == 1
    assert titles.count("Shadow Copy Deletion") == 2
    assert titles.count("Suspicious LSASS Process Access") == 1  # Defender access filtered
    assert titles.count("Encoded PowerShell Command Line") == 1  # SCCM filtered
    assert titles.count("Domain and Account Discovery Commands") == 3  # bare `whoami` ignored
    # internal employee's single failure never produces a correlation
    assert all(a.group.get("src_ip") != "10.0.4.22" for a in alerts)
    # the sudo auth failure is excluded by the sshd logsource / program check
    assert not any("sudo" in str(a.events) for a in alerts)


def test_event_matched_by_two_rules_counts_once():
    also_fail = Rule.from_dict(
        {"title": "Root failure", "name": "rootfail", "level": "informational",
         "detection": {"sel": {"outcome": "failure", "user": "root"}, "condition": "sel"}}
    )
    rs = RuleSet(rules=[fail_rule(), also_fail], correlations=[corr(rules=["fail", "rootfail"])])
    alerts = [a for a in Engine(rs).scan([ev(0), ev(5)]) if a.kind == "correlation"]
    assert alerts == []  # 2 distinct events, not 4
