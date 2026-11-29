"""Attachment analysis: static, content-aware checks. Nothing is ever executed."""

from __future__ import annotations

import io
import re
import zipfile

from .models import Attachment, Finding, Severity

EXECUTABLE_EXT = {
    "exe", "scr", "com", "pif", "bat", "cmd", "vbs", "vbe", "js", "jse", "wsf", "wsh",
    "hta", "ps1", "msi", "dll", "cpl", "jar", "lnk", "reg", "msc",
}
CONTAINER_EXT = {"iso", "img", "vhd", "vhdx"}  # Mark-of-the-Web bypass containers
ARCHIVE_EXT = {"zip", "rar", "7z", "gz", "tar", "cab", "ace"}
MACRO_EXT = {"docm", "xlsm", "pptm", "dotm", "xltm", "xlam", "ppam"}
OLE_EXT = {"doc", "xls", "ppt"}
DECOY_EXT = {"pdf", "doc", "docx", "xls", "xlsx", "jpg", "png", "txt", "rtf"}

MAGIC = {
    b"MZ": "pe_executable",
    b"PK\x03\x04": "zip",
    b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1": "ole2",
    b"%PDF": "pdf",
    b"Rar!": "rar",
    b"7z\xbc\xaf": "7z",
}

HTML_SMUGGLING_RE = re.compile(
    rb"(?i)(atob\s*\(|new\s+Blob\s*\(|msSaveOrOpenBlob|URL\.createObjectURL|\.download\s*=|data:application/octet-stream;base64)"
)
HTML_CRED_RE = re.compile(rb"(?i)<input[^>]+type\s*=\s*[\"']?password")
PDF_ACTIVE_RE = re.compile(rb"/(JavaScript|JS|OpenAction|Launch|EmbeddedFile)\b")
RTLO = "‮"


def sniff(payload: bytes) -> str | None:
    for magic, kind in MAGIC.items():
        if payload.startswith(magic):
            return kind
    return None


def _ext_chain(name: str) -> list[str]:
    parts = name.lower().split(".")
    return parts[1:] if len(parts) > 1 else []


def _zip_members(payload: bytes) -> tuple[list[str], bool] | None:
    try:
        with zipfile.ZipFile(io.BytesIO(payload)) as zf:
            infos = zf.infolist()
            encrypted = any(i.flag_bits & 0x1 for i in infos)
            return [i.filename for i in infos], encrypted
    except (zipfile.BadZipFile, ValueError, OSError):
        return None


def analyze_attachment(att: Attachment) -> list[Finding]:
    findings: list[Finding] = []
    T = ["T1566.001"]
    name = att.filename
    exts = _ext_chain(name.replace(RTLO, ""))
    ext = exts[-1] if exts else ""
    kind = sniff(att.payload)

    def add(rule, sev, title, evidence=None, mitre=T):
        findings.append(Finding(rule, "attachment", sev, title,
                                evidence or f"{name} (sha256 {att.sha256[:16]}...)", list(mitre)))

    if RTLO in name:
        add("attachment_rtlo", Severity.CRITICAL, "Filename uses right-to-left override to disguise extension",
            mitre=T + ["T1036.002"])
    if len(exts) >= 2 and exts[-2] in DECOY_EXT and ext in EXECUTABLE_EXT | CONTAINER_EXT:
        add("attachment_double_extension", Severity.CRITICAL,
            f"Double extension disguises .{ext} as .{exts[-2]}", mitre=T + ["T1036.007"])
    elif ext in EXECUTABLE_EXT:
        add("attachment_executable", Severity.HIGH, f"Executable/script attachment (.{ext})", mitre=T + ["T1204.002"])
    if ext in CONTAINER_EXT:
        add("attachment_container", Severity.HIGH, f"Disk-image container (.{ext}) can bypass Mark-of-the-Web",
            mitre=T + ["T1553.005"])

    if kind == "pe_executable" and ext not in {"exe", "dll", "scr", "com", "cpl"}:
        add("attachment_type_mismatch", Severity.CRITICAL,
            f"File content is a Windows executable but named .{ext or '(none)'}", mitre=T + ["T1036.008"])

    if ext in MACRO_EXT:
        add("attachment_macro_office", Severity.HIGH, f"Macro-enabled Office document (.{ext})", mitre=T + ["T1204.002"])
    if (kind == "ole2" and b"VBA" in att.payload) or (kind == "zip" and b"vbaProject.bin" in att.payload):
        add("attachment_vba_macro", Severity.HIGH, "Document contains an embedded VBA macro project",
            mitre=T + ["T1204.002", "T1059.005"])

    if ext in {"html", "htm", "shtml", "svg"} or att.content_type == "text/html":
        if HTML_SMUGGLING_RE.search(att.payload):
            add("attachment_html_smuggling", Severity.CRITICAL,
                "HTML attachment builds a file client-side (HTML smuggling)", mitre=T + ["T1027.006"])
        if HTML_CRED_RE.search(att.payload):
            add("attachment_html_credential_form", Severity.HIGH,
                "HTML attachment contains a local password-capture form", mitre=T + ["T1056.003"])
        if not findings:
            add("attachment_html", Severity.MEDIUM, "HTML/SVG attachment (common phishing delivery vector)")

    if kind == "pdf" and PDF_ACTIVE_RE.search(att.payload):
        add("attachment_pdf_active_content", Severity.MEDIUM, "PDF contains JavaScript / auto-action / embedded file")

    if kind == "zip" or ext in ARCHIVE_EXT:
        members = _zip_members(att.payload) if kind == "zip" else None
        if members is not None:
            names, encrypted = members
            if encrypted:
                add("attachment_encrypted_archive", Severity.HIGH,
                    "Password-protected archive evades gateway scanning", mitre=T + ["T1027.013"])
            risky = [n for n in names if _ext_chain(n) and _ext_chain(n)[-1] in EXECUTABLE_EXT | CONTAINER_EXT]
            if risky:
                add("attachment_archive_executable", Severity.CRITICAL,
                    "Archive contains executable/script content",
                    f"{name} -> {', '.join(risky[:5])}", mitre=T + ["T1204.002"])
    return findings


def analyze_attachments(attachments: list[Attachment]) -> list[Finding]:
    out: list[Finding] = []
    for att in attachments:
        out.extend(analyze_attachment(att))
    return out
