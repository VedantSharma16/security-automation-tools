import pytest

from sigmahunt.condition import (
    And,
    Ident,
    Not,
    OfQuantifier,
    Or,
    SigmaConditionError,
    evaluate,
    parse_condition,
    referenced_identifiers,
)


def const(value):
    return lambda event: value


class TestParser:
    def test_precedence_not_and_or(self):
        node = parse_condition("a or not b and c")
        assert node == Or((Ident("a"), And((Not(Ident("b")), Ident("c")))))

    def test_parentheses_override_precedence(self):
        node = parse_condition("(a or b) and c")
        assert node == And((Or((Ident("a"), Ident("b"))), Ident("c")))

    def test_keywords_are_case_insensitive(self):
        assert parse_condition("a AND NOT b") == And((Ident("a"), Not(Ident("b"))))

    def test_of_quantifiers(self):
        assert parse_condition("1 of selection_*") == OfQuantifier("1", "selection_*")
        assert parse_condition("all of them") == OfQuantifier("all", "them")

    @pytest.mark.parametrize("bad", ["", "a and", "(a or b", "a b", "and a", "1 of", "1 of and", "a )"])
    def test_malformed_conditions_raise(self, bad):
        with pytest.raises(SigmaConditionError):
            parse_condition(bad)

    def test_aggregation_pipe_rejected_with_explanation(self):
        with pytest.raises(SigmaConditionError, match="correlation"):
            parse_condition("selection | count() by host > 5")


class TestEvaluation:
    searches = {"sel_a": const(True), "sel_b": const(False), "filter": const(True), "_helper": const(False)}

    @pytest.mark.parametrize(
        "cond,expected",
        [
            ("sel_a and sel_b", False),
            ("sel_a or sel_b", True),
            ("sel_a and not filter", False),
            ("1 of sel_*", True),
            ("all of sel_*", False),
            ("all of sel_a", True),
            ("1 of them", True),
            ("not (sel_b or _helper)", True),
        ],
    )
    def test_truth_table(self, cond, expected):
        assert evaluate(parse_condition(cond), self.searches, {}) is expected

    def test_them_excludes_underscore_identifiers(self):
        names = referenced_identifiers(parse_condition("all of them"), list(self.searches))
        assert "_helper" not in names

    def test_unknown_identifier_detected(self):
        with pytest.raises(SigmaConditionError, match="undefined"):
            referenced_identifiers(parse_condition("sel_a and nope"), list(self.searches))

    def test_pattern_matching_nothing_detected(self):
        with pytest.raises(SigmaConditionError, match="matches no"):
            referenced_identifiers(parse_condition("1 of zzz*"), list(self.searches))

    def test_short_circuit(self):
        calls = []

        def boom(event):
            calls.append(1)
            return True

        evaluate(parse_condition("sel_b and boom"), {"sel_b": const(False), "boom": boom}, {})
        assert calls == []
