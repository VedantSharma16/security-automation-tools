import io
import zipfile

from phishlens.attachment_rules import analyze_attachment, sniff
from phishlens.models import Attachment

MZ = b"MZ" + b"\x00" * 30


def att(name, payload=b"data", ctype="application/octet-stream"):
    return Attachment(name, ctype, len(payload), "0" * 64, payload)


def r(a):
    return {f.rule for f in analyze_attachment(a)}


def _zip(files: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for n, d in files.items():
            zf.writestr(n, d)
    return buf.getvalue()


def test_benign_pdf():
    assert r(att("report.pdf", b"%PDF-1.7 plain")) == set()


def test_sniff_magic():
    assert sniff(MZ) == "pe_executable"
    assert sniff(b"%PDF-1.4") == "pdf"
    assert sniff(b"hello") is None


def test_double_extension():
    assert "attachment_double_extension" in r(att("invoice.pdf.exe", MZ))


def test_rtlo_filename():
    # Renders as "invoice_fdp.exe" reversed -> looks like "...exe.pdf"
    assert "attachment_rtlo" in r(att("invoice_‮fdp.exe", MZ))


def test_pe_disguised_as_document():
    assert "attachment_type_mismatch" in r(att("statement.pdf", MZ))


def test_plain_executable():
    assert "attachment_executable" in r(att("setup.js", b"WScript.Shell"))


def test_iso_container():
    assert "attachment_container" in r(att("shipment.iso"))


def test_macro_document_by_extension_and_content():
    assert "attachment_macro_office" in r(att("q3.xlsm", _zip({"xl/vbaProject.bin": b"x"})))
    assert "attachment_vba_macro" in r(att("q3.xlsm", _zip({"xl/vbaProject.bin": b"x"})))


def test_html_smuggling():
    a = att("doc.html", b"<script>var b=new Blob([atob('AAA')]);</script>", "text/html")
    assert "attachment_html_smuggling" in r(a)


def test_html_credential_form():
    a = att("secure_message.htm", b"<form><input type='password' name='p'></form>", "text/html")
    assert "attachment_html_credential_form" in r(a)


def test_pdf_with_javascript():
    assert "attachment_pdf_active_content" in r(att("form.pdf", b"%PDF-1.7 /OpenAction /JavaScript"))


def test_zip_containing_script():
    assert "attachment_archive_executable" in r(att("docs.zip", _zip({"readme.txt": b"x", "run.vbs": b"x"})))


def test_benign_zip():
    assert r(att("photos.zip", _zip({"a.jpg": b"x"}))) == set()


def test_encrypted_zip_flag_detected():
    data = bytearray(_zip({"a.txt": b"x"}))
    # Set the "encrypted" general-purpose flag bit in local and central headers.
    data[6] |= 0x1
    cd = data.find(b"PK\x01\x02")
    data[cd + 8] |= 0x1
    assert "attachment_encrypted_archive" in r(att("secure.zip", bytes(data)))
