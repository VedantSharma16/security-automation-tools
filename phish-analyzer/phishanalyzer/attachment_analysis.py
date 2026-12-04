"""Attachment triage by name, declared type and magic bytes (never executed)."""

from __future__ import annotations

from .findings import Finding
from .parser import ParsedEmail

EXECUTABLE_EXT = {
    "exe", "scr", "com", "pif", "bat", "cmd", "ps1", "vbs", "vbe", "js", "jse",
    "wsf", "wsh", "hta", "msi", "jar", "lnk", "dll", "cpl", "reg",
}
MACRO_EXT = {"docm", "xlsm", "pptm", "dotm", "xlam", "xlsb"}
CONTAINER_EXT = {"iso", "img", "vhd", "vhdx", "zip", "rar", "7z", "cab", "ace"}
HTML_EXT = {"html", "htm", "shtml", "svg"}
DOC_LURE_EXT = {"pdf", "doc", "docx", "xls", "xlsx", "txt", "jpg", "png"}

MAGIC = {
    b"MZ": "Windows PE executable",
    b"PK\x03\x04": "ZIP/OOXML container",
    b"%PDF": "PDF",
    b"\xd0\xcf\x11\xe0": "OLE2 (legacy Office)",
    b"Rar!": "RAR archive",
    b"7z\xbc\xaf": "7-Zip archive",
}


def sniff(magic: bytes) -> str | None:
    for sig, name in MAGIC.items():
        if magic.startswith(sig):
            return name
    return None


def analyze_attachments(email: ParsedEmail) -> list[Finding]:
    findings: list[Finding] = []
    for att in email.attachments:
        name = att.filename.lower().strip()
        parts = name.split(".")
        ext = parts[-1] if len(parts) > 1 else ""
        prev_ext = parts[-2] if len(parts) > 2 else ""
        tag = f"'{att.filename}' (sha256 {att.sha256[:16]}…)"

        if prev_ext in DOC_LURE_EXT and ext in EXECUTABLE_EXT | HTML_EXT | CONTAINER_EXT:
            findings.append(Finding("attachment", "critical", "Double file extension",
                                    f"{tag} masquerades as .{prev_ext} but is .{ext}.", "T1036.007"))
        if ext in EXECUTABLE_EXT:
            findings.append(Finding("attachment", "critical", "Executable / script attachment",
                                    f"{tag} is directly executable on Windows.", "T1566.001"))
        elif ext in MACRO_EXT:
            findings.append(Finding("attachment", "high", "Macro-enabled Office document",
                                    f"{tag} can carry VBA macros.", "T1566.001"))
        elif ext in CONTAINER_EXT:
            sev = "high" if ext in {"iso", "img", "vhd", "vhdx"} else "medium"
            findings.append(Finding("attachment", sev, "Archive / disk-image attachment",
                                    f"{tag} is a container commonly used to bypass Mark-of-the-Web and mail filters.",
                                    "T1553.005" if sev == "high" else "T1566.001"))
        elif ext in HTML_EXT:
            findings.append(Finding("attachment", "high", "HTML/SVG attachment (HTML smuggling risk)",
                                    f"{tag} opens locally in a browser — used for credential pages and HTML smuggling.",
                                    "T1027.006"))

        detected = sniff(att.magic)
        if detected == "Windows PE executable" and ext not in EXECUTABLE_EXT:
            findings.append(Finding("attachment", "critical", "File content is an executable",
                                    f"{tag} has a PE (MZ) header despite its .{ext or '?'} name.", "T1036.008"))
        elif detected == "PDF" and ext not in ("pdf", ""):
            findings.append(Finding("attachment", "medium", "Content does not match extension",
                                    f"{tag} contains PDF data but is named .{ext}.", "T1036.008"))
    return findings
