"""A small, curated ATT&CK (Enterprise) technique -> (name, tactics) table.

Covers commonly detected techniques so the coverage report can place each
technique under its real tactic(s) instead of the cross-product of a rule's
tactic and technique tags. Sub-techniques fall back to their parent's
tactics. Unknown techniques fall back to the rule's own tactic tags.
"""

from __future__ import annotations

TECHNIQUES: dict[str, tuple[str, tuple[str, ...]]] = {
    "T1003": ("OS Credential Dumping", ("credential_access",)),
    "T1003.001": ("LSASS Memory", ("credential_access",)),
    "T1021": ("Remote Services", ("lateral_movement",)),
    "T1027": ("Obfuscated Files or Information", ("defense_evasion",)),
    "T1033": ("System Owner/User Discovery", ("discovery",)),
    "T1047": ("Windows Management Instrumentation", ("execution",)),
    "T1053": ("Scheduled Task/Job", ("execution", "persistence", "privilege_escalation")),
    "T1053.005": ("Scheduled Task", ("execution", "persistence", "privilege_escalation")),
    "T1055": ("Process Injection", ("defense_evasion", "privilege_escalation")),
    "T1059": ("Command and Scripting Interpreter", ("execution",)),
    "T1059.001": ("PowerShell", ("execution",)),
    "T1059.003": ("Windows Command Shell", ("execution",)),
    "T1059.004": ("Unix Shell", ("execution",)),
    "T1069": ("Permission Groups Discovery", ("discovery",)),
    "T1070": ("Indicator Removal", ("defense_evasion",)),
    "T1070.001": ("Clear Windows Event Logs", ("defense_evasion",)),
    "T1078": ("Valid Accounts", ("defense_evasion", "persistence", "privilege_escalation", "initial_access")),
    "T1087": ("Account Discovery", ("discovery",)),
    "T1087.002": ("Domain Account", ("discovery",)),
    "T1105": ("Ingress Tool Transfer", ("command_and_control",)),
    "T1110": ("Brute Force", ("credential_access",)),
    "T1110.001": ("Password Guessing", ("credential_access",)),
    "T1110.003": ("Password Spraying", ("credential_access",)),
    "T1136": ("Create Account", ("persistence",)),
    "T1140": ("Deobfuscate/Decode Files or Information", ("defense_evasion",)),
    "T1190": ("Exploit Public-Facing Application", ("initial_access",)),
    "T1218": ("System Binary Proxy Execution", ("defense_evasion",)),
    "T1482": ("Domain Trust Discovery", ("discovery",)),
    "T1486": ("Data Encrypted for Impact", ("impact",)),
    "T1490": ("Inhibit System Recovery", ("impact",)),
    "T1543.003": ("Windows Service", ("persistence", "privilege_escalation")),
    "T1547.001": ("Registry Run Keys / Startup Folder", ("persistence", "privilege_escalation")),
    "T1548.003": ("Sudo and Sudo Caching", ("privilege_escalation", "defense_evasion")),
    "T1566": ("Phishing", ("initial_access",)),
    "T1569.002": ("Service Execution", ("execution",)),
}


def lookup(technique: str) -> tuple[str, tuple[str, ...]] | None:
    tid = technique.upper()
    if tid in TECHNIQUES:
        return TECHNIQUES[tid]
    parent = tid.split(".")[0]
    if parent in TECHNIQUES:
        return (TECHNIQUES[parent][0] + " (sub-technique)", TECHNIQUES[parent][1])
    return None
