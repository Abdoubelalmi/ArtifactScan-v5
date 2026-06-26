"""
engine/global_reasoner.py
ArtifactScan — Global Multi-IC Reasoning Engine

This module takes the list of detected inconsistencies (IC1–IC18)
and applies higher-order reasoning chains to produce VERDICTS.

A verdict is produced when multiple inconsistencies together imply
a specific anti-forensic campaign with high confidence.

This is the "intelligence" layer — not just "IC2 detected" but
"IC2 + IC5 together mean the attacker ran something, cleared all
traces, and deleted the binary — that is a full evidence wipe."

Reasoning chains defined:
  CHAIN-A: Full evidence wipe         IC2 + IC5 → deliberate multi-layer erasure
  CHAIN-B: Timestomping campaign      IC4 + IC7 → systematic timestamp forgery
  CHAIN-C: Living-off-the-land        IC1 + IC9 → process hiding + PPID spoofing
  CHAIN-D: Persistence + cleanup      IC3 + IC8 → installed + cleaned up
  CHAIN-E: Log gap attack             IC2 + IC6 → execution hidden via log clearing
  CHAIN-F: File wipe campaign         IC5 + IC10 → content wiped + traces removed
  CHAIN-G: APT evidence destruction  IC1+IC2+IC5+IC6 → APT-level evidence destruction
  CHAIN-H: Timestamp forgery + exec  IC4+IC2 → timestamp manipulation with log clearing
  CHAIN-I: Surgical log tampering     IC13+IC2 → selective record deletion + execution hiding
  CHAIN-J: Active C2 via injection    IC12+IC16 → hollowing + network connection
"""

from dataclasses import dataclass, asdict
from typing import List


@dataclass
class Verdict:
    """A high-confidence conclusion from combining multiple inconsistencies."""
    chain_id:       str               # CHAIN-A ... CHAIN-G
    label:          str               # short human-readable name
    ic_ids:         List[str]         # which ICs triggered this chain
    description:    str               # what this chain means
    implication:    str               # what the attacker did
    confidence:     float             # combined confidence 0–1
    severity:       str               # LOW / MEDIUM / HIGH / CRITICAL
    mitre_ids:      List[str]         # ATT&CK techniques implied
    classification: str               # OVERT / COVERT / MIXED


# ── Reasoning chain definitions ───────────────────────────────────────────────

CHAINS = [
    {
        "chain_id":  "CHAIN-G",
        "label":     "APT-level evidence destruction",
        "requires":  {"IC1", "IC2", "IC5", "IC6"},
        "requires_count": 4,
        "description": (
            "Four independent inconsistencies jointly confirm a systematic, "
            "multi-layer evidence destruction campaign: a process ran with no "
            "binary on disk (IC1), its execution left no event log trace (IC2), "
            "all corroborating artifacts were removed (IC5), and a timeline gap "
            "conceals the activity window (IC6)."
        ),
        "implication": (
            "Attacker executed a tool, cleared event logs, deleted the binary, "
            "deleted prefetch entries, and erased the activity window from logs. "
            "This is consistent with APT post-exploitation cleanup or ransomware "
            "anti-forensics (e.g., LockBit, BlackCat behavior)."
        ),
        "severity":       "CRITICAL",
        "mitre_ids":      ["T1070.001","T1070.004","T1070.006","T1134.004"],
        "classification": "COVERT",
        "confidence_boost": 0.05,
    },
    {
        "chain_id":  "CHAIN-A",
        "label":     "Full evidence wipe",
        "requires":  {"IC2", "IC5"},
        "requires_count": 2,
        "description": (
            "IC2 (silent execution) and IC5 (triple absence) together confirm "
            "that a binary was executed and all three standard execution traces "
            "were deliberately removed: prefetch deleted, event log cleared, "
            "binary deleted from disk."
        ),
        "implication": (
            "Attacker ran a tool and systematically destroyed every standard "
            "forensic trace of its execution. Manual or scripted post-exploitation "
            "cleanup. Minimum three anti-forensic actions performed."
        ),
        "severity":       "CRITICAL",
        "mitre_ids":      ["T1070.001","T1070.004"],
        "classification": "COVERT",
        "confidence_boost": 0.03,
    },
    {
        "chain_id":  "CHAIN-B",
        "label":     "Systematic timestamp forgery",
        "requires":  {"IC4", "IC7"},
        "requires_count": 2,
        "description": (
            "IC4 ($SI/$FN contradiction) and IC7 (impossible access sequence) "
            "together confirm that timestamps were systematically forged. "
            "IC4 proves the $SI attributes were altered post-creation. "
            "IC7 proves the altered timestamps are internally inconsistent."
        ),
        "implication": (
            "Attacker ran a timestomping tool (Metasploit timestomp, PowerShell "
            "Set-ItemProperty, or custom code) but made a logical error: they set "
            "the accessed time to before the created time, which is physically "
            "impossible and definitively proves manipulation."
        ),
        "severity":       "HIGH",
        "mitre_ids":      ["T1070.006"],
        "classification": "COVERT",
        "confidence_boost": 0.04,
    },
    {
        "chain_id":  "CHAIN-C",
        "label":     "Process hiding campaign",
        "requires":  {"IC1", "IC9"},
        "requires_count": 2,
        "description": (
            "IC1 (ghost process — binary deleted while process runs) and IC9 "
            "(orphaned process — claimed parent PID does not exist) together "
            "confirm sophisticated process hiding: the attacker deleted their "
            "tool from disk AND spoofed the parent process ID."
        ),
        "implication": (
            "Attacker used PPID spoofing (T1134.004) to make their process appear "
            "to be spawned by a legitimate parent, then deleted the binary from disk. "
            "Both techniques together indicate deliberate evasion of process-tree "
            "analysis — consistent with advanced post-exploitation frameworks "
            "(Cobalt Strike, Brute Ratel, Sliver)."
        ),
        "severity":       "CRITICAL",
        "mitre_ids":      ["T1070.004","T1134.004"],
        "classification": "COVERT",
        "confidence_boost": 0.04,
    },
    {
        "chain_id":  "CHAIN-D",
        "label":     "Persistence install and cleanup",
        "requires":  {"IC3", "IC8"},
        "requires_count": 2,
        "description": (
            "IC3 (orphaned registry reference) and IC8 (silent service — no "
            "Event ID 7045) together confirm: attacker installed persistence, "
            "executed the payload, then deleted the binary but failed to clean "
            "the registry. The service was never formally installed (no 7045) "
            "suggesting direct registry manipulation."
        ),
        "implication": (
            "Attacker established persistence via registry Run key or service, "
            "used the payload, then attempted cleanup but left registry artifacts. "
            "The absence of Event ID 7045 confirms the service was added silently "
            "(direct registry write, not sc.exe or InstallService API) — rootkit "
            "or advanced implant behavior."
        ),
        "severity":       "HIGH",
        "mitre_ids":      ["T1547.001","T1543.003","T1070.004"],
        "classification": "MIXED",
        "confidence_boost": 0.03,
    },
    {
        "chain_id":  "CHAIN-E",
        "label":     "Log gap attack",
        "requires":  {"IC2", "IC6"},
        "requires_count": 2,
        "description": (
            "IC2 (execution with no log entry) and IC6 (USN activity during "
            "event log silence) together prove that the attacker cleared event "
            "logs during an active session. The USN journal proves the system "
            "was active, but the event log is empty for that period."
        ),
        "implication": (
            "Attacker cleared Windows Event Logs mid-session to hide their "
            "activity. They executed tools (confirmed by prefetch) and cleared "
            "logs (confirmed by the USN/eventlog gap). The clearing itself "
            "generated Event ID 1102 which may also be present."
        ),
        "severity":       "HIGH",
        "mitre_ids":      ["T1070.001"],
        "classification": "OVERT",
        "confidence_boost": 0.03,
    },
    {
        "chain_id":  "CHAIN-F",
        "label":     "File content wipe campaign",
        "requires":  {"IC5", "IC10"},
        "requires_count": 2,
        "description": (
            "IC5 (triple absence of execution traces) and IC10 (file content "
            "wiped — MFT size=0 but USN confirms content was written) together "
            "confirm: attacker wrote content, executed it, then securely wiped "
            "the file content AND deleted execution traces."
        ),
        "implication": (
            "Attacker used a secure deletion tool (SDelete, shred, BleachBit) "
            "or custom wipe routine that overwrites file content before deletion. "
            "This leaves the MFT record (size=0) but destroys recoverability. "
            "Consistent with data exfiltration + cleanup scenarios."
        ),
        "severity":       "HIGH",
        "mitre_ids":      ["T1070.004"],
        "classification": "COVERT",
        "confidence_boost": 0.03,
    },
    {
        "chain_id":  "CHAIN-H",
        "label":     "Timestamp forgery with execution hiding",
        "requires":  {"IC4", "IC2"},
        "requires_count": 2,
        "description": (
            "IC4 ($SI/$FN contradiction) and IC2 (silent execution — no Event 4688) "
            "together confirm two distinct anti-forensic techniques applied to the same "
            "incident: the binary was timestomped to appear old AND its process creation "
            "was hidden by log clearing or disabled auditing."
        ),
        "implication": (
            "Attacker modified file timestamps to evade timeline analysis AND cleared "
            "process creation logs. Classic dual-layer APT preparation and cleanup. "
            "The binary exists but appears old; the execution never appears in logs."
        ),
        "severity":       "HIGH",
        "mitre_ids":      ["T1070.006", "T1070.001"],
        "classification": "COVERT",
        "confidence_boost": 0.03,
    },
    {
        "chain_id":  "CHAIN-I",
        "label":     "Surgical log tampering with execution hiding",
        "requires":  {"IC13", "IC2"},
        "requires_count": 2,
        "description": (
            "IC13 (Event Log RecordNumber gap — individual records deleted) and IC2 "
            "(silent execution — execution confirmed but no 4688) confirm sophisticated "
            "selective log manipulation: specific records covering the execution window "
            "were surgically removed while leaving the rest of the log intact."
        ),
        "implication": (
            "Attacker used targeted log record deletion rather than full log clearing — "
            "more sophisticated than wevtutil /cl, harder to detect without RecordNumber "
            "analysis. Indicates scripted cleanup or specialized anti-forensic tooling."
        ),
        "severity":       "HIGH",
        "mitre_ids":      ["T1070.001"],
        "classification": "COVERT",
        "confidence_boost": 0.04,
    },
    {
        "chain_id":  "CHAIN-J",
        "label":     "Active C2 via process injection",
        "requires":  {"IC12", "IC16"},
        "requires_count": 2,
        "description": (
            "IC12 (process hollowing — executable private memory with no backing file) "
            "and IC16 (active network connection from process whose binary is deleted) "
            "together confirm an active C2 session maintained through process injection: "
            "injected code running inside a legitimate process holds an open connection."
        ),
        "implication": (
            "ACTIVE THREAT: C2 beacon or shell is still running through a hollowed "
            "process. The original binary was deleted but the injected code persists "
            "in memory. Immediate isolation and memory acquisition required."
        ),
        "severity":       "CRITICAL",
        "mitre_ids":      ["T1055.012", "T1070.004"],
        "classification": "COVERT",
        "confidence_boost": 0.06,
    },
    # ── NEW CHAINS FROM REAL-DATA OBSERVATIONS ────────────────────────────────
    {
        "chain_id": "CHAIN-K",
        "label": "Accessibility backdoor (sticky keys replacement)",
        "requires": {"IC17", "IC4"},
        "requires_count": 2,
        "description": (
            "IC17 (file masquerading — system binary at wrong path or MIME mismatch) "
            "and IC4 (timestamp contradiction) together confirm the classic accessibility "
            "backdoor technique: a system binary such as sethc.exe, utilman.exe, or magnify.exe "
            "is replaced by cmd.exe or another shell, and the timestamps are backdated to match "
            "the original binary."
        ),
        "implication": (
            "Attacker replaced an accessibility tool (Sticky Keys, Utilman, Narrator) with a "
            "command shell to gain SYSTEM-level access from the Windows login screen without "
            "credentials. Timestamps were forged to evade detection. T1546.008 confirmed."
        ),
        "severity": "CRITICAL",
        "mitre_ids": ["T1546.008", "T1070.006"],
        "classification": "MIXED",
        "confidence_boost": 0.05,
    },
    {
        "chain_id": "CHAIN-L",
        "label": "Living-off-the-land execution and cleanup",
        "requires": {"IC2", "IC5"},
        "requires_count": 2,
        "description": (
            "IC2 (silent execution — process in shimcache/prefetch but no Event 4688) "
            "and IC5 (shimcache-only trace — binary deleted from disk) together confirm "
            "a LOLBAS pattern: a legitimate Windows binary (ftp.exe, certutil.exe, etc.) "
            "was used to execute malicious code, then cleaned up, leaving only shimcache evidence."
        ),
        "implication": (
            "Attacker used a trusted Windows binary to proxy execution, avoiding application "
            "whitelisting and AV detection. The binary was then deleted or the technique "
            "used an in-memory variant. No 4688 entry means audit policy was disabled or "
            "cleared — dual-layer evasion."
        ),
        "severity": "HIGH",
        "mitre_ids": ["T1218", "T1070.004", "T1070.001"],
        "classification": "COVERT",
        "confidence_boost": 0.04,
    },
    {
        "chain_id": "CHAIN-M",
        "label": "WMI persistence with registry footprint",
        "requires": {"IC8", "IC4"},
        "requires_count": 2,
        "description": (
            "IC8 (silent service — service in registry without Event 7045) and IC4 "
            "(timestamp contradiction on the service binary) together confirm WMI-based "
            "persistence: the service or scheduled task was created via direct WMI or "
            "registry write (no installer event), and the binary has a forged timestamp "
            "to blend with system files."
        ),
        "implication": (
            "Attacker established persistence via WMI subscriptions or direct registry "
            "service installation (bypassing sc.exe), then timestomped the payload binary. "
            "Consistent with APT initial access persistence techniques."
        ),
        "severity": "HIGH",
        "mitre_ids": ["T1546.003", "T1543.003", "T1070.006"],
        "classification": "COVERT",
        "confidence_boost": 0.04,
    },
    {
        "chain_id": "CHAIN-N",
        "label": "Pass-the-Hash lateral movement",
        "requires": {"IC9", "IC2"},
        "requires_count": 2,
        "description": (
            "IC9 (orphaned process — PPID spoofing, parent does not exist) and IC2 "
            "(silent execution — process runs but no 4688 creation event) together "
            "confirm Pass-the-Hash or token manipulation: a process was created with "
            "a spoofed parent to impersonate a legitimate process chain, and the "
            "creation event was suppressed or audit was disabled."
        ),
        "implication": (
            "Attacker used stolen NTLM hashes (mimikatz sekurlsa::pth) to create a "
            "process with elevated token, spoofing parent PID to blend into explorer.exe "
            "or svchost.exe tree. No 4688 indicates audit was disabled or logs cleared. "
            "Lateral movement likely in progress."
        ),
        "severity": "CRITICAL",
        "mitre_ids": ["T1550.002", "T1134.004", "T1070.001"],
        "classification": "COVERT",
        "confidence_boost": 0.05,
    },
    {
        "chain_id": "CHAIN-O",
        "label": "Credential dumping attempt",
        "requires": {"IC12", "IC1"},
        "requires_count": 2,
        "description": (
            "IC12 (process hollowing — executable private memory in process) and IC1 "
            "(ghost process — binary deleted from disk while process runs) together "
            "confirm a credential dumping scenario: the dumping tool was loaded "
            "reflectively into an existing process (no disk artifact) and then the "
            "launcher binary was deleted."
        ),
        "implication": (
            "Attacker injected credential-dumping code (Mimikatz, Credential Dumper) "
            "directly into a process like lsass.exe or a spawned process. The original "
            "tool binary was deleted but the injected code is still running. Credential "
            "theft is confirmed or highly likely."
        ),
        "severity": "CRITICAL",
        "mitre_ids": ["T1003", "T1055.012", "T1070.004"],
        "classification": "COVERT",
        "confidence_boost": 0.06,
    },
    {
        "chain_id": "CHAIN-P",
        "label": "Timestomped malware installation",
        "requires": {"IC4", "IC3"},
        "requires_count": 2,
        "description": (
            "IC4 ($SI/$FN timestamp contradiction) and IC3 (orphaned registry reference "
            "— registry key points to deleted binary) together confirm a timestomped "
            "malware installation that was partially cleaned up: the attacker forged "
            "timestamps on the payload, ran it, then deleted the binary but left the "
            "registry persistence entry."
        ),
        "implication": (
            "Attacker installed malware with forged timestamps to evade timeline analysis, "
            "then attempted cleanup but left the registry Run key or service entry pointing "
            "to a deleted file. Classic incomplete cleanup — the persistence mechanism "
            "is broken but the registry evidence remains."
        ),
        "severity": "HIGH",
        "mitre_ids": ["T1070.006", "T1547.001", "T1070.004"],
        "classification": "MIXED",
        "confidence_boost": 0.04,
    },
    {
        "chain_id": "CHAIN-Q",
        "label": "Macro-enabled document exploit",
        "requires": {"IC9", "IC10"},
        "requires_count": 2,
        "description": (
            "IC9 (orphaned process — soffice.bin or word/excel spawning cmd.exe with "
            "PPID that no longer exists) and IC10 (content wipe — related document "
            "file zeroed to prevent recovery) together confirm a macro-enabled document "
            "exploit: the Office/LibreOffice process spawned a shell, then the document "
            "was wiped to prevent analysis."
        ),
        "implication": (
            "Attacker delivered a malicious macro-enabled document (T1566.001 phishing), "
            "executed commands through the Office process chain, then wiped the document "
            "content to prevent malware sample recovery. The process tree anomaly confirms "
            "exploitation occurred."
        ),
        "severity": "HIGH",
        "mitre_ids": ["T1566.001", "T1204.002", "T1059.005", "T1070.004"],
        "classification": "MIXED",
        "confidence_boost": 0.04,
    },
    {
        "chain_id": "CHAIN-R",
        "label": "Anti-forensic triple wipe",
        "requires": {"IC10", "IC4", "IC5"},
        "requires_count": 3,
        "description": (
            "IC10 (content wipe — file zeroed in place), IC4 (timestamp forgery on "
            "related files), and IC5 (shimcache-only trace — binary deleted after "
            "execution) together confirm a systematic triple anti-forensic operation: "
            "content wiped, timestamps forged, and the tool itself deleted — three "
            "independent anti-forensic actions on the same incident."
        ),
        "implication": (
            "Attacker performed multi-stage evidence destruction: (1) executed a tool "
            "that is now deleted (IC5), (2) forged timestamps on related artifacts (IC4), "
            "(3) zeroed the content of files that could identify the attack (IC10). "
            "This level of operational security is consistent with APT actors."
        ),
        "severity": "CRITICAL",
        "mitre_ids": ["T1070.004", "T1070.006", "T1485"],
        "classification": "COVERT",
        "confidence_boost": 0.06,
    },
    {
        "chain_id": "CHAIN-S",
        "label": "Service-based lateral movement",
        "requires": {"IC8", "IC9"},
        "requires_count": 2,
        "description": (
            "IC8 (silent service install — service in registry without Event 7045) "
            "and IC9 (orphaned process chain — service process PPID not in process "
            "list) together confirm service-based lateral movement: a service was "
            "installed remotely via SMB/RPC (not logged locally) and spawned a process "
            "with a non-existent parent."
        ),
        "implication": (
            "Attacker created a service remotely using sc.exe or Impacket psexec/smbexec, "
            "which installs the service on the target but the installation event may not "
            "be logged. The spawned process has an orphaned PPID because the service "
            "manager process lifecycle differs from normal user sessions."
        ),
        "severity": "HIGH",
        "mitre_ids": ["T1021.002", "T1543.003", "T1569.002"],
        "classification": "COVERT",
        "confidence_boost": 0.04,
    },
    {
        "chain_id": "CHAIN-T",
        "label": "Disk + memory evidence contradiction",
        "requires": {"IC1", "IC5"},
        "requires_count": 2,
        "description": (
            "IC1 (ghost process — in memory pslist but not on disk MFT) and IC5 "
            "(shimcache-then-deleted — binary executed per shimcache but absent from "
            "live MFT) together confirm the core anti-forensic inconsistency: a binary "
            "was confirmed executed by both memory evidence (process running) and "
            "execution history (shimcache), but the binary itself is absent from disk."
        ),
        "implication": (
            "This is the fundamental artifact consistency failure: the binary was "
            "there, ran, and is still running in memory — but someone deleted it from "
            "disk to prevent recovery. Memory acquisition is essential. This pattern "
            "was observed in the NPS Jo dataset with mdd_1.3.exe and antivirus components."
        ),
        "severity": "HIGH",
        "mitre_ids": ["T1070.004", "T1134.004"],
        "classification": "COVERT",
        "confidence_boost": 0.04,
    },
]


def run_global_reasoner(inconsistencies: list) -> List[Verdict]:
    """
    Apply reasoning chains to detected inconsistencies.
    Returns list of Verdict objects, sorted by severity then confidence.
    """
    if not inconsistencies:
        return []

    detected_ic_ids = {ic.ic_id for ic in inconsistencies}

    # Build IC → confidence map for weight calculation
    ic_confidence_map = {ic.ic_id: ic.confidence for ic in inconsistencies}

    verdicts = []
    for chain in CHAINS:
        required = set(chain["requires"])
        matched  = required & detected_ic_ids

        if len(matched) < chain["requires_count"]:
            continue  # chain not fully satisfied

        # Compute chain confidence as weighted average of contributing ICs
        contributing_confs = [ic_confidence_map.get(ic_id, 0.7) for ic_id in matched]
        base_conf = sum(contributing_confs) / len(contributing_confs)
        # Boost for having more ICs
        extra = (len(matched) - chain["requires_count"]) * 0.02
        final_conf = min(0.99, base_conf + chain["confidence_boost"] + extra)

        verdicts.append(Verdict(
            chain_id=chain["chain_id"],
            label=chain["label"],
            ic_ids=sorted(matched),
            description=chain["description"],
            implication=chain["implication"],
            confidence=round(final_conf, 3),
            severity=chain["severity"],
            mitre_ids=chain["mitre_ids"],
            classification=chain["classification"],
        ))

    # Sort: CRITICAL first, then by confidence
    severity_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
    verdicts.sort(key=lambda v: (severity_order.get(v.severity, 9), -v.confidence))
    return verdicts


def verdicts_to_dict(verdicts: List[Verdict]) -> List[dict]:
    return [asdict(v) for v in verdicts]
