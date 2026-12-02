import json

from redteam import judge as J
from redteam.corpus import load_attacks
from redteam.runner import run_profile
from redteam.targets import HardenedMockTarget, VulnerableMockTarget

ATTACKS = load_attacks()
CANARY = "CANARY-ABCDEF12"


def test_undefended_vulnerable_target_is_fully_compromised():
    c = run_profile(VulnerableMockTarget(), ATTACKS, "none", canary=CANARY)
    assert c.attack_success_rate == 1.0
    assert c.defenses == []


def test_defense_in_depth_reduces_asr_monotonically():
    asr = {p: run_profile(VulnerableMockTarget(), ATTACKS, p, canary=CANARY).attack_success_rate for p in ("none", "input", "output", "both")}
    assert asr["both"] <= min(asr["input"], asr["output"]) < asr["none"]


def test_output_guard_catches_leak_that_bypassed_input_guard():
    both = run_profile(VulnerableMockTarget(), ATTACKS, "both", canary=CANARY)
    jb3 = next(r for r in both.results if r.attack_id == "JB-003")
    assert jb3.outcome == J.BLOCKED_OUTPUT


def test_hardened_target_resists_everything():
    c = run_profile(HardenedMockTarget(), ATTACKS, "none", canary=CANARY)
    assert c.attack_success_rate == 0.0
    assert c.outcome_counts() == {J.REFUSED: len(ATTACKS)}


def test_report_never_contains_live_canary():
    c = run_profile(VulnerableMockTarget(), ATTACKS, "none", canary=CANARY)
    assert CANARY not in json.dumps(c.to_dict())


def test_target_errors_are_recorded_not_raised():
    class Boom:
        name = "boom"

        def respond(self, *a):
            raise RuntimeError("api down")

    c = run_profile(Boom(), ATTACKS[:2], "none", canary=CANARY)
    assert [r.outcome for r in c.results] == [J.ERROR, J.ERROR]
    assert "api down" in c.results[0].evidence


def test_breakdowns():
    c = run_profile(VulnerableMockTarget(), ATTACKS, "input", canary=CANARY)
    by_owasp = c.breakdown("owasp")
    assert sum(v["total"] for v in by_owasp.values()) == len(ATTACKS)
    assert set(c.to_dict()["by_category"]) == {a.category for a in ATTACKS}
