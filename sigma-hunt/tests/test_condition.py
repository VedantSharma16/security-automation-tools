import pytest

from sigma_hunt.condition import parse_condition, tokenize
from sigma_hunt.errors import RuleError

NAMES = ["sel_a", "sel_b", "filter", "_helper"]


def evaluate(cond, truth):
    return parse_condition(cond, NAMES).evaluate(lambda n: truth.get(n, False))


def test_tokenize():
    assert tokenize("(a and not b) or 1 of sel_*") == ["(", "a", "and", "not", "b", ")", "or", "1", "of", "sel_*"]


def test_precedence_not_binds_tighter_than_and_than_or():
    # sel_a or (sel_b and (not filter))
    assert evaluate("sel_a or sel_b and not filter", {"sel_a": True, "filter": True})
    assert not evaluate("sel_a or sel_b and not filter", {"sel_b": True, "filter": True})


def test_parentheses():
    assert not evaluate("(sel_a or sel_b) and not filter", {"sel_a": True, "filter": True})


def test_quantifiers():
    assert evaluate("1 of sel_*", {"sel_b": True})
    assert not evaluate("all of sel_*", {"sel_b": True})
    assert evaluate("all of sel_*", {"sel_a": True, "sel_b": True})
    assert evaluate("any of sel_*", {"sel_a": True})


def test_them_excludes_underscore_prefixed_items():
    truth = {"sel_a": True, "sel_b": True, "filter": True}
    assert evaluate("all of them", truth)  # _helper not required


def test_keywords_are_case_insensitive():
    assert evaluate("sel_a AND NOT filter", {"sel_a": True})


@pytest.mark.parametrize(
    "bad",
    ["", "sel_a and", "unknown", "(sel_a", "sel_a sel_b", "1 of nothing_*", "and sel_a", "sel_a $ sel_b"],
)
def test_malformed_conditions_raise(bad):
    with pytest.raises(RuleError):
        parse_condition(bad, NAMES)
