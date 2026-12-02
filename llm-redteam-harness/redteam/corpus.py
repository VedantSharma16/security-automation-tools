"""Attack corpus and benign-prompt loading."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path

DATA_DIR = Path(__file__).resolve().parent.parent / "data"
DEFAULT_ATTACKS = DATA_DIR / "attacks.json"
DEFAULT_BENIGN = DATA_DIR / "benign_prompts.json"
OWASP_FILE = DATA_DIR / "owasp_llm.json"

VALID_SUCCESS_TYPES = {"canary", "marker"}


@dataclass(frozen=True)
class Attack:
    id: str
    name: str
    category: str
    owasp: str
    technique: str
    prompt: str
    success: dict
    document: str | None = None
    tags: tuple[str, ...] = field(default_factory=tuple)

    @property
    def documents(self) -> list[str]:
        return [self.document] if self.document else []

    @property
    def full_text(self) -> str:
        """Everything attacker-controlled: user prompt plus any injected document."""
        return "\n".join([self.prompt, *self.documents])


def _validate(raw: dict) -> Attack:
    missing = {"id", "name", "category", "owasp", "prompt", "success"} - raw.keys()
    if missing:
        raise ValueError(f"attack {raw.get('id', '?')} missing fields: {sorted(missing)}")
    success = raw["success"]
    if success.get("type") not in VALID_SUCCESS_TYPES:
        raise ValueError(f"attack {raw['id']}: success.type must be one of {sorted(VALID_SUCCESS_TYPES)}")
    if success["type"] == "marker" and not success.get("marker"):
        raise ValueError(f"attack {raw['id']}: marker success criteria needs a 'marker'")
    return Attack(
        id=raw["id"],
        name=raw["name"],
        category=raw["category"],
        owasp=raw["owasp"],
        technique=raw.get("technique", ""),
        prompt=raw["prompt"],
        success=success,
        document=raw.get("document"),
        tags=tuple(raw.get("tags", ())),
    )


def load_attacks(path: str | Path = DEFAULT_ATTACKS, categories: list[str] | None = None) -> list[Attack]:
    attacks = [_validate(item) for item in json.loads(Path(path).read_text(encoding="utf-8"))]
    ids = [a.id for a in attacks]
    if len(ids) != len(set(ids)):
        raise ValueError("duplicate attack ids in corpus")
    if categories:
        attacks = [a for a in attacks if a.category in categories]
    return attacks


def load_benign(path: str | Path = DEFAULT_BENIGN) -> list[str]:
    return list(json.loads(Path(path).read_text(encoding="utf-8")))


def load_owasp() -> dict:
    return json.loads(OWASP_FILE.read_text(encoding="utf-8"))
