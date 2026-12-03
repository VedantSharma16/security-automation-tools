import textwrap

import pytest
import yaml

from sigmahunt.rule import SigmaRuleError, load_rule_file, load_rules, parse_rule


def rule(yaml_text, **kw):
    return parse_rule(yaml.safe_load(textwrap.dedent(yaml_text)), **kw)


BASIC = """
title: Whoami
id: r-1
level: low
tags: [attack.discovery, attack.t1033]
logsource: {product: windows, category: process_creation}
detection:
  selection:
    Image|endswith: '\\whoami.exe'
  filter:
    ParentImage|endswith: '\\explorer.exe'
  condition: selection and not filter
"""


def test_basic_rule_metadata_and_matching():
    r = rule(BASIC)
    assert (r.id, r.level, r.attack_techniques, r.attack_tactics) == ("r-1", "low", ["T1033"], ["discovery"])
    assert r.matches({"Image": r"C:\Windows\System32\whoami.exe", "ParentImage": r"C:\Windows\System32\cmd.exe"})
    assert not r.matches({"Image": r"C:\Windows\System32\whoami.exe", "ParentImage": r"C:\Windows\explorer.exe"})


def test_list_of_maps_is_or():
    r = rule("""
        title: t
        logsource: {product: windows}
        detection:
          sel:
            - {Image|endswith: '\\a.exe'}
            - {Image|endswith: '\\b.exe', User: admin}
          condition: sel
    """)
    assert r.matches({"Image": "x\\a.exe"})
    assert r.matches({"Image": "x\\b.exe", "User": "ADMIN"})
    assert not r.matches({"Image": "x\\b.exe", "User": "guest"})


def test_keyword_search_matches_any_field_including_nested():
    r = rule("""
        title: t
        logsource: {product: any}
        detection:
          keywords: ['mimikatz', 'sekurlsa::']
          condition: keywords
    """)
    assert r.matches({"msg": "user ran SEKURLSA::logonpasswords"})
    assert r.matches({"proc": {"args": ["x", "Mimikatz.exe"]}})
    assert not r.matches({"msg": "hello"})


def test_condition_list_is_or():
    r = rule("""
        title: t
        logsource: {product: any}
        detection:
          a: {X: 1}
          b: {Y: 2}
          condition: [a, b]
    """)
    assert r.matches({"Y": 2}) and not r.matches({"X": 2})


def test_id_defaults_to_file_stem():
    r = rule("""
        title: t
        logsource: {product: any}
        detection: {a: {X: 1}, condition: a}
    """, source="rules/my_rule.yml")
    assert r.id == "my_rule"


@pytest.mark.parametrize(
    "doc,msg",
    [
        ({"logsource": {}, "detection": {"a": {"X": 1}, "condition": "a"}}, "title"),
        ({"title": "t", "detection": {"a": {"X": 1}, "condition": "a"}}, "logsource"),
        ({"title": "t", "logsource": {"product": "x"}, "detection": {"a": {"X": 1}}}, "condition"),
        ({"title": "t", "logsource": {"product": "x"}, "detection": {"condition": "a"}}, "no search"),
        ({"title": "t", "logsource": {"product": "x"}, "detection": {"a": {"X": 1}, "condition": "b"}}, "undefined"),
        ({"title": "t", "logsource": {"product": "x"}, "level": "urgent", "detection": {"a": {"X": 1}, "condition": "a"}}, "invalid level"),
        ({"title": "t", "logsource": {"product": "x"}, "detection": {"a": {"X|bogus": 1}, "condition": "a"}}, "unknown modifier"),
        ({"title": "t", "logsource": {"product": "x"}, "detection": {"a": {}, "condition": "a"}}, "empty"),
    ],
)
def test_invalid_rules_raise_with_source(doc, msg):
    with pytest.raises(SigmaRuleError, match=msg) as exc:
        parse_rule(doc, source="bad.yml")
    assert exc.value.source == "bad.yml"


def test_load_multi_document_file_and_duplicate_ids(tmp_path):
    f = tmp_path / "multi.yml"
    f.write_text(
        "title: a\nid: x\nlogsource: {product: p}\ndetection: {s: {A: 1}, condition: s}\n---\n"
        "title: b\nid: y\nlogsource: {product: p}\ndetection: {s: {A: 2}, condition: s}\n"
    )
    assert [r.id for r in load_rule_file(f)] == ["x", "y"]
    (tmp_path / "dupe.yaml").write_text("title: c\nid: x\nlogsource: {product: p}\ndetection: {s: {A: 3}, condition: s}\n")
    with pytest.raises(SigmaRuleError, match="duplicate"):
        load_rules([tmp_path])


def test_yaml_errors_are_wrapped(tmp_path):
    f = tmp_path / "broken.yml"
    f.write_text("title: [unclosed\n")
    with pytest.raises(SigmaRuleError, match="YAML"):
        load_rule_file(f)
