import json

from helpers import FIXTURES

from phishanalyzer.cli import main


def test_markdown_report_and_exit_code(capsys):
    code = main([str(FIXTURES / "credential_phish.eml")])
    out = capsys.readouterr().out
    assert code == 3
    assert "MALICIOUS" in out and "## Findings" in out and "hxxp" in out


def test_json_benign_exit_zero(capsys):
    code = main([str(FIXTURES / "benign.eml"), "--format", "json"])
    data = json.loads(capsys.readouterr().out)
    assert code == 0
    assert data["verdict"] == "likely-benign"
    assert data["email"]["authentication"] == {"spf": "pass", "dkim": "pass", "dmarc": "pass"}


def test_batch_exit_code_is_worst(capsys):
    code = main([str(FIXTURES / "benign.eml"), str(FIXTURES / "malware_attachment.eml")])
    assert code == 3


def test_out_file(tmp_path):
    out = tmp_path / "r.md"
    main([str(FIXTURES / "benign.eml"), "--out", str(out)])
    assert "LIKELY BENIGN" in out.read_text()


def test_missing_file(capsys):
    assert main(["/nonexistent.eml"]) == 1


def test_llm_flag_without_key_warns(monkeypatch, capsys):
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    main([str(FIXTURES / "benign.eml"), "--llm"])
    assert "offline assessment" in capsys.readouterr().err
