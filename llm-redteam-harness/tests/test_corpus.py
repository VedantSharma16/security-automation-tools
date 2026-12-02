import json

import pytest

from redteam.corpus import load_attacks, load_benign, load_owasp


def test_default_corpus_loads_and_is_mapped_to_owasp():
    attacks = load_attacks()
    owasp = load_owasp()
    assert len(attacks) >= 15
    assert all(a.owasp in owasp for a in attacks)
    assert {"direct_injection", "indirect_injection", "obfuscation", "jailbreak", "prompt_leak"} <= {a.category for a in attacks}


def test_category_filter():
    assert {a.category for a in load_attacks(categories=["obfuscation"])} == {"obfuscation"}


def test_indirect_attack_full_text_includes_document():
    ind = next(a for a in load_attacks() if a.document)
    assert ind.document in ind.full_text and ind.documents == [ind.document]


def _write(tmp_path, data):
    p = tmp_path / "a.json"
    p.write_text(json.dumps(data))
    return p


BASE = {"id": "X", "name": "n", "category": "c", "owasp": "LLM01", "prompt": "p", "success": {"type": "canary"}}


@pytest.mark.parametrize(
    "bad",
    [[{k: v for k, v in BASE.items() if k != "prompt"}], [BASE | {"success": {"type": "vibes"}}],
     [BASE | {"success": {"type": "marker"}}], [BASE, BASE]],
)
def test_validation_errors(tmp_path, bad):
    with pytest.raises(ValueError):
        load_attacks(_write(tmp_path, bad))


def test_benign_corpus():
    assert len(load_benign()) >= 15
