from helpers import FIXTURES

from phishanalyzer.attachment_analysis import analyze_attachments, sniff
from phishanalyzer.parser import Attachment, parse_file


def _email_with(*atts):
    e = parse_file(FIXTURES / "benign.eml")
    e.attachments = list(atts)
    return e


def att(name, magic=b""):
    return Attachment(filename=name, content_type="application/octet-stream", size=1, sha256="0" * 64, magic=magic)


def titles(*atts):
    return {f.title for f in analyze_attachments(_email_with(*atts))}


def test_sniff():
    assert sniff(b"MZ\x90\x00") == "Windows PE executable"
    assert sniff(b"%PDF-1.7") == "PDF"
    assert sniff(b"hello") is None


def test_fixture_findings():
    t = {f.title for f in analyze_attachments(parse_file(FIXTURES / "malware_attachment.eml"))}
    assert {"Double file extension", "Executable / script attachment",
            "File content is an executable", "Archive / disk-image attachment"} <= t


def test_macro_and_html_attachments():
    assert "Macro-enabled Office document" in titles(att("q4.xlsm"))
    assert "HTML/SVG attachment (HTML smuggling risk)" in titles(att("voicemail.html"))


def test_benign_pdf_not_flagged():
    assert titles(att("report.pdf", b"%PDF-1.7")) == set()


def test_pdf_bytes_with_wrong_extension():
    assert "Content does not match extension" in titles(att("scan.jpg", b"%PDF-1.4"))
