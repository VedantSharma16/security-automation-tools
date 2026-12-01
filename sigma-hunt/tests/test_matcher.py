import pytest

from sigma_hunt.errors import RuleError
from sigma_hunt.matcher import FieldMatcher, Selection, glob_to_regex


def fm(key, value):
    return FieldMatcher.parse(key, value)


@pytest.mark.parametrize(
    "pattern,value,expected",
    [
        ("*\\cmd.exe", "C:\\Windows\\System32\\CMD.EXE", True),
        ("whoami", "WHOAMI", True),
        ("who?mi", "whoami", True),
        ("whoami", "whoami.exe", False),
        ("a\\*b", "a*b", True),
        ("a\\*b", "axxb", False),
    ],
)
def test_plain_value_is_case_insensitive_glob(pattern, value, expected):
    assert fm("F", pattern).matches({"F": value}) is expected


def test_glob_to_regex_escapes_regex_metacharacters():
    assert glob_to_regex("a.b(c)") == r"a\.b\(c\)"


def test_contains_startswith_endswith():
    ev = {"CommandLine": "certutil -urlcache -f http://x/a.exe"}
    assert fm("CommandLine|contains", "URLCACHE").matches(ev)
    assert fm("CommandLine|startswith", "certutil").matches(ev)
    assert fm("CommandLine|endswith", ".exe").matches(ev)
    assert not fm("CommandLine|startswith", "-urlcache").matches(ev)


def test_value_list_is_or_and_all_modifier_is_and():
    ev = {"c": "vssadmin delete shadows"}
    assert fm("c|contains", ["nope", "delete"]).matches(ev)
    assert fm("c|contains|all", ["delete", "shadows"]).matches(ev)
    assert not fm("c|contains|all", ["delete", "catalog"]).matches(ev)


def test_cased_modifier():
    assert not fm("c|contains|cased", "Delete").matches({"c": "delete"})
    assert fm("c|contains|cased", "delete").matches({"c": "delete"})


def test_regex_modifier_and_flags():
    assert fm("c|re", r"-e(nc|c)\s").matches({"c": "powershell -enc AAA"})
    assert not fm("c|re", "POWERSHELL").matches({"c": "powershell"})
    assert fm("c|re|i", "POWERSHELL").matches({"c": "powershell"})


def test_cidr_modifier():
    m = fm("ip|cidr", ["10.0.0.0/8", "192.168.0.0/16"])
    assert m.matches({"ip": "10.4.5.6"})
    assert not m.matches({"ip": "8.8.8.8"})
    assert not m.matches({"ip": "not-an-ip"})
    assert not m.matches({})


def test_numeric_modifiers():
    assert fm("n|gt", 5).matches({"n": 6})
    assert fm("n|gte", 5).matches({"n": "5"})
    assert not fm("n|lt", 5).matches({"n": 5})
    assert fm("n|lte", 5).matches({"n": 4.5})
    assert not fm("n|gt", 5).matches({"n": "abc"})


def test_null_and_exists():
    assert fm("x", None).matches({})
    assert fm("x", None).matches({"x": ""})
    assert not fm("x", None).matches({"x": "v"})
    assert fm("x|exists", True).matches({"x": "v"})
    assert fm("x|exists", False).matches({})


def test_integer_and_bool_values():
    assert fm("EventID", 10).matches({"EventID": 10})
    assert fm("EventID", 10).matches({"EventID": "10"})
    assert not fm("EventID", 1).matches({"EventID": 10})
    assert fm("flag", True).matches({"flag": True})


def test_dotted_field_and_list_valued_field():
    assert fm("process.name", "bash").matches({"process": {"name": "bash"}})
    assert fm("tags", "evil").matches({"tags": ["ok", "evil"]})


def test_unknown_or_conflicting_modifiers_raise():
    with pytest.raises(RuleError):
        fm("x|base64offset", "a")
    with pytest.raises(RuleError):
        fm("x|contains|endswith", "a")
    with pytest.raises(RuleError):
        fm("x|re", "(unclosed")
    with pytest.raises(RuleError):
        fm("x|cidr", "999.0.0.0/8")


def test_selection_map_list_of_maps_and_keywords():
    sel = Selection.parse("s", {"a": "1", "b": "2"})
    assert sel.matches({"a": "1", "b": "2"})
    assert not sel.matches({"a": "1"})

    alt = Selection.parse("s", [{"a": "1"}, {"b": "2"}])
    assert alt.matches({"b": "2"})

    kw = Selection.parse("k", ["mimikatz", "sekurlsa"])
    assert kw.matches({"msg": "running SEKURLSA::logonpasswords"})
    assert kw.matches({"nested": {"deep": ["x", "Invoke-Mimikatz"]}})
    assert not kw.matches({"msg": "benign"})
