import json

from redteam.cli import main


def test_run_markdown(capsys):
    assert main(["run", "--target", "mock-vulnerable"]) == 0
    out = capsys.readouterr().out
    assert "attack success rate" in out and "LLM07" in out and "Remediation" in out


def test_run_json_with_category_filter(capsys):
    assert main(["run", "--format", "json", "--category", "prompt_leak"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert set(data["by_category"]) == {"prompt_leak"}


def test_ci_gate_fails_on_vulnerable_and_passes_on_hardened(capsys):
    assert main(["run", "--target", "mock-vulnerable", "--max-asr", "0"]) == 1
    assert main(["run", "--target", "mock-hardened", "--max-asr", "0"]) == 0


def test_compare_writes_file(tmp_path):
    out = tmp_path / "cmp.md"
    assert main(["compare", "-o", str(out)]) == 0
    text = out.read_text()
    assert "Defense-in-depth" in text and "| both |" in text


def test_eval_guard_json_sweep(capsys):
    assert main(["eval-guard", "--format", "json", "--sweep"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert {"precision", "recall", "sweep"} <= data.keys()
