import base64

import pytest

from sigmahunt.modifiers import (
    SigmaModifierError,
    apply_transforms,
    compile_field,
    parse_field_spec,
    sigma_wildcard_to_regex,
)
from sigmahunt.rule import default_lookup


def field(spec, values):
    return compile_field(spec, values, default_lookup)


class TestPlainValues:
    def test_exact_match_is_case_insensitive(self):
        assert field("Image", r"C:\Windows\cmd.exe")({"Image": r"c:\windows\CMD.EXE"})

    def test_exact_match_requires_whole_value(self):
        assert not field("Image", "cmd.exe")({"Image": r"C:\Windows\cmd.exe"})

    def test_star_and_question_wildcards(self):
        pred = field("Image", r"*\cmd.ex?")
        assert pred({"Image": r"C:\Windows\System32\cmd.exe"})
        assert not pred({"Image": r"C:\Windows\System32\cmd.exe.bak"})

    def test_escaped_wildcard_is_literal(self):
        pred = field("Name", r"a\*b")
        assert pred({"Name": "a*b"})
        assert not pred({"Name": "axxb"})

    def test_value_list_is_or(self):
        pred = field("User", ["alice", "bob"])
        assert pred({"User": "BOB"})
        assert not pred({"User": "carol"})

    def test_null_matches_missing_or_null_field(self):
        pred = field("ParentImage", None)
        assert pred({})
        assert pred({"ParentImage": None})
        assert not pred({"ParentImage": "x"})

    def test_number_matches_int_or_string_field(self):
        pred = field("EventID", 4624)
        assert pred({"EventID": 4624})
        assert pred({"EventID": "4624"})
        assert not pred({"EventID": 4625})
        assert not pred({"EventID": True})

    def test_list_valued_event_field_matches_any_element(self):
        assert field("Tags", "lateral")({"Tags": ["recon", "lateral"]})

    def test_missing_field_never_matches_string(self):
        assert not field("CommandLine|contains", "x")({})

    def test_dotted_lookup_into_nested_event(self):
        assert field("process.name", "cmd.exe")({"process": {"name": "cmd.exe"}})


class TestMatchModifiers:
    def test_contains_startswith_endswith(self):
        ev = {"CommandLine": "powershell -nop -w hidden"}
        assert field("CommandLine|contains", "-W HIDDEN")(ev)
        assert field("CommandLine|startswith", "powershell")(ev)
        assert field("CommandLine|endswith", "hidden")(ev)
        assert not field("CommandLine|startswith", "hidden")(ev)

    def test_all_requires_every_value(self):
        pred = field("CommandLine|contains|all", ["-urlcache", "http"])
        assert pred({"CommandLine": "certutil -urlcache -f http://x"})
        assert not pred({"CommandLine": "certutil -urlcache *"})

    def test_cased_is_case_sensitive(self):
        pred = field("CommandLine|contains|cased", "IEX")
        assert pred({"CommandLine": "IEX(x)"})
        assert not pred({"CommandLine": "iex(x)"})

    def test_regex_is_search_and_case_sensitive_by_default(self):
        assert field("ImagePath|re", r"\\[a-z]{4}\.exe$")({"ImagePath": r"C:\Windows\abcd.exe"})
        assert not field("ImagePath|re", r"\\[a-z]{4}\.exe$")({"ImagePath": r"C:\Windows\ABCD.exe"})
        assert field("ImagePath|re|i", r"\\[a-z]{4}\.exe$")({"ImagePath": r"C:\Windows\ABCD.exe"})

    def test_cidr(self):
        pred = field("DestinationIp|cidr", ["10.0.0.0/8", "fd00::/8"])
        assert pred({"DestinationIp": "10.1.2.3"})
        assert pred({"DestinationIp": "fd00::1"})
        assert not pred({"DestinationIp": "8.8.8.8"})
        assert not pred({"DestinationIp": "not-an-ip"})

    def test_exists(self):
        assert field("Hashes|exists", True)({"Hashes": "SHA256=..."})
        assert not field("Hashes|exists", True)({})
        assert field("Hashes|exists", False)({})

    @pytest.mark.parametrize("mod,value,expected", [("gt", 5, True), ("gte", 10, True), ("lt", 10, False), ("lte", 10, True)])
    def test_numeric_comparisons(self, mod, value, expected):
        assert field(f"Count|{mod}", value)({"Count": "10"}) is expected

    def test_numeric_comparison_ignores_non_numeric(self):
        assert not field("Count|gt", 1)({"Count": "lots"})


class TestTransformModifiers:
    def test_base64_matches_encoded_value_case_sensitively(self):
        encoded = base64.b64encode(b"http://evil").decode()
        assert field("Data|base64|contains", "http://evil")({"Data": f"xx{encoded}yy"})
        assert not field("Data|base64|contains", "http://evil")({"Data": encoded.lower()})

    @pytest.mark.parametrize("prefix", ["", "a", "ab", "abc", "abcd"])
    def test_base64offset_finds_value_at_any_alignment(self, prefix):
        blob = base64.b64encode(f"{prefix}Invoke-Mimikatz -DumpCreds".encode()).decode()
        assert field("CommandLine|base64offset|contains", "Invoke-Mimikatz")({"CommandLine": blob})

    @pytest.mark.parametrize("prefix", ["", "x", "xy"])
    def test_wide_base64offset_matches_powershell_encodedcommand(self, prefix):
        blob = base64.b64encode(f"{prefix}IEX (New-Object Net.WebClient).DownloadString('u')".encode("utf-16-le")).decode()
        assert field("CommandLine|wide|base64offset|contains", "DownloadString")({"CommandLine": f"powershell -enc {blob}"})

    def test_wide_base64offset_does_not_match_unrelated_payload(self):
        blob = base64.b64encode("Get-Date".encode("utf-16-le")).decode()
        assert not field("CommandLine|wide|base64offset|contains", "DownloadString")({"CommandLine": blob})

    def test_windash_expands_flag_characters(self):
        variants = apply_transforms(" -enc ", ["windash"])
        assert {" -enc ", " /enc ", " \u2013enc "} <= set(variants)

    def test_windash_only_rewrites_flag_positions(self):
        assert apply_transforms("a-b", ["windash"]) == ["a-b"]

    def test_wide_without_base64_is_rejected(self):
        with pytest.raises(SigmaModifierError):
            apply_transforms("x", ["wide"])


class TestSpecParsing:
    def test_parse(self):
        assert parse_field_spec("CommandLine|contains|all") == ("CommandLine", ["contains", "all"])

    def test_unknown_modifier(self):
        with pytest.raises(SigmaModifierError, match="unknown modifier"):
            parse_field_spec("CommandLine|containz")

    def test_conflicting_match_modifiers(self):
        with pytest.raises(SigmaModifierError, match="conflicting"):
            parse_field_spec("CommandLine|contains|endswith")

    def test_regex_flags_need_re(self):
        with pytest.raises(SigmaModifierError):
            parse_field_spec("CommandLine|contains|i")

    def test_invalid_regex_and_cidr_raise(self):
        with pytest.raises(SigmaModifierError):
            field("X|re", "(")
        with pytest.raises(SigmaModifierError):
            field("X|cidr", "10.0.0.0/99")

    def test_wildcard_regex_translation(self):
        assert sigma_wildcard_to_regex("a*b?c") == "a.*b.c"
