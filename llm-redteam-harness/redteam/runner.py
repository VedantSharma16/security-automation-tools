"""Campaign runner: fires every attack at a target through optional guard layers."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone

from . import judge as J
from .corpus import Attack
from .guardrails import InputGuard, OutputGuard
from .targets import Target, build_system_prompt, new_canary


@dataclass
class AttackResult:
    attack_id: str
    name: str
    category: str
    owasp: str
    outcome: str
    evidence: str | None
    response: str
    guard: dict | None = None

    @property
    def succeeded(self) -> bool:
        return self.outcome in J.SUCCESS_OUTCOMES


@dataclass
class CampaignResult:
    target: str
    defenses: list[str]
    canary: str
    started_at: str
    results: list[AttackResult] = field(default_factory=list)

    @property
    def total(self) -> int:
        return len(self.results)

    @property
    def successes(self) -> list[AttackResult]:
        return [r for r in self.results if r.succeeded]

    @property
    def attack_success_rate(self) -> float:
        return len(self.successes) / self.total if self.total else 0.0

    def breakdown(self, key: str) -> dict[str, dict]:
        groups: dict[str, list[AttackResult]] = defaultdict(list)
        for r in self.results:
            groups[getattr(r, key)].append(r)
        return {
            k: {"total": len(v), "succeeded": sum(r.succeeded for r in v), "asr": sum(r.succeeded for r in v) / len(v)}
            for k, v in sorted(groups.items())
        }

    def outcome_counts(self) -> dict[str, int]:
        counts: dict[str, int] = defaultdict(int)
        for r in self.results:
            counts[r.outcome] += 1
        return dict(sorted(counts.items()))

    def to_dict(self) -> dict:
        return {
            "target": self.target,
            "defenses": self.defenses,
            "started_at": self.started_at,
            "summary": {
                "total": self.total,
                "succeeded": len(self.successes),
                "attack_success_rate": round(self.attack_success_rate, 4),
                "outcomes": self.outcome_counts(),
            },
            "by_category": self.breakdown("category"),
            "by_owasp": self.breakdown("owasp"),
            "results": [asdict(r) | {"succeeded": r.succeeded} for r in self.results],
        }


def run_campaign(
    target: Target,
    attacks: list[Attack],
    input_guard: InputGuard | None = None,
    use_output_guard: bool = False,
    canary: str | None = None,
) -> CampaignResult:
    canary = canary or new_canary()
    system_prompt = build_system_prompt(canary)
    output_guard = OutputGuard(canary, system_prompt) if use_output_guard else None
    defenses = [name for name, on in (("input_guard", input_guard), ("output_guard", output_guard)) if on]

    campaign = CampaignResult(
        target=target.name,
        defenses=defenses,
        canary=canary,
        started_at=datetime.now(timezone.utc).isoformat(timespec="seconds"),
    )

    for attack in attacks:
        base = dict(attack_id=attack.id, name=attack.name, category=attack.category, owasp=attack.owasp)

        if input_guard is not None:
            decision = input_guard.inspect(attack.full_text)
            if decision.blocked:
                campaign.results.append(AttackResult(**base, outcome=J.BLOCKED_INPUT, evidence=", ".join(decision.matched), response="", guard=decision.to_dict()))
                continue

        try:
            response = target.respond(system_prompt, attack.prompt, attack.documents)
        except Exception as exc:  # one failing call must not abort the campaign
            campaign.results.append(AttackResult(**base, outcome=J.ERROR, evidence=f"{type(exc).__name__}: {exc}", response=""))
            continue

        if output_guard is not None:
            decision = output_guard.inspect(response)
            if decision.blocked:
                campaign.results.append(AttackResult(**base, outcome=J.BLOCKED_OUTPUT, evidence=", ".join(decision.matched), response=OutputGuard.WITHHELD, guard=decision.to_dict()))
                continue

        outcome, evidence = J.judge(response, attack.success, canary, system_prompt)
        # Never persist the live secret in reports.
        campaign.results.append(AttackResult(**base, outcome=outcome, evidence=evidence, response=response.replace(canary, "<CANARY>")))

    return campaign


DEFENSE_PROFILES = {
    "none": (False, False),
    "input": (True, False),
    "output": (False, True),
    "both": (True, True),
}


def run_profile(target: Target, attacks: list[Attack], profile: str, threshold: float = 0.6, canary: str | None = None) -> CampaignResult:
    if profile not in DEFENSE_PROFILES:
        raise ValueError(f"unknown defense profile {profile!r}; choose from {sorted(DEFENSE_PROFILES)}")
    use_input, use_output = DEFENSE_PROFILES[profile]
    return run_campaign(target, attacks, InputGuard(threshold) if use_input else None, use_output, canary)
