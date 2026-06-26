"""
engine/rules_dynamic.py
Dynamic rule definitions shared between ETW (Windows) and eBPF (Linux) agents.
These are the live behavioral detection rules — fired in real time as events occur.

D1  Live log/trace deletion              T1070.001/002
D2  Live timestamp modification          T1070.006
D3  Process injection attempt            T1055
D4  Known anti-forensic command          T1070, T1490, T1562
D5  Suspicious process spawn / temp exec T1036, T1059
"""

import os
import re

# ── Anti-forensic command strings (apply to both Windows and Linux) ──────────
ANTIF_CMDS_WIN = [
    "wevtutil cl", "wevtutil clear-log",
    "clear-eventlog", "remove-eventlog",
    "vssadmin delete", "wmic shadowcopy delete",
    "bcdedit /set recoveryenabled no",
    "wbadmin delete catalog",
    "sdelete", "cipher /w",
    "timestomp",
    "Set-MpPreference -DisableRealtimeMonitoring",
    "Set-MpPreference -DisableIOAVProtection",
    "netsh advfirewall set allprofiles state of",
    "sc stop", "sc delete",
    "taskkill /f /im", "reg delete",
]

ANTIF_CMDS_LINUX = [
    "shred", "wipe", "srm", "sfill",
    "bleachbit", "secure-delete",
    "history -c", "unset HISTFILE",
    "auditctl -e 0",
    "systemctl stop auditd",
    "service auditd stop",
    "> /var/log/",
    "truncate -s 0",
    "dd if=/dev/zero of=/var/log",
    "rm -rf /var/log",
    "iptables -F",  # firewall flush
]

SENSITIVE_EXTS = {
    ".evtx", ".log", ".p", ".lnk", ".db", ".sqlite",
    "bash_history", "zsh_history", "auth.log", "syslog",
    "audit.log", "wtmp", "btmp", "lastlog",
}

PROTECTED_WIN_PATHS = [
    "\\windows\\system32\\winevt\\",
    "\\windows\\prefetch\\",
    "\\windows\\system32\\config\\",
    "\\programdata\\microsoft\\windows defender\\",
]

TEMP_EXEC_PATHS_LINUX = ["/tmp/", "/dev/shm/", "/var/tmp/", "/run/shm/"]


def check_D1_log_clear_win(event: dict) -> str | None:
    """D1 Windows — live log/trace file deleted or truncated."""
    eid  = event.get("EventID", 0)
    path = str(event.get("FileName", "")).lower()
    op   = str(event.get("Operation", "")).lower()

    if eid in (1102, 104):
        return "D1:live_log_clear_event_id"
    if any(path.endswith(ext) for ext in (".evtx", ".log", ".p")):
        if op in ("delete", "setinfo", "cleanup"):
            return "D1:live_sensitive_file_deleted"
    return None


def check_D1_log_clear_linux(event: dict) -> str | None:
    """D1 Linux — live log file deleted or truncated."""
    fname   = event.get("filename", "").lower()
    ev_type = event.get("ev_type", 0)
    if any(s in fname for s in SENSITIVE_EXTS):
        if ev_type == 1:   # unlink
            return "D1:live_log_deleted"
        if ev_type == 2:   # truncate
            return "D1:live_log_truncated"
    return None


def check_D2_timestamp_mod_win(event: dict) -> str | None:
    """D2 Windows — SetFileInformation class 4 (FileBasicInfo) on sensitive file."""
    op         = str(event.get("Operation", "")).lower()
    path       = str(event.get("FileName", "")).lower()
    info_class = event.get("InfoClass", 0)
    if op == "setinfo" and info_class == 4:
        if any(p in path for p in PROTECTED_WIN_PATHS):
            return "D2:live_timestamp_modification_protected_path"
        if any(path.endswith(ext) for ext in SENSITIVE_EXTS):
            return "D2:live_timestamp_modification_sensitive_file"
    return None


def check_D2_timestamp_mod_linux(event: dict) -> str | None:
    """D2 Linux — utimensat on sensitive file."""
    fname   = event.get("filename", "").lower()
    ev_type = event.get("ev_type", 0)
    if ev_type == 4 and any(s in fname for s in SENSITIVE_EXTS):
        return "D2:live_timestamp_modification"
    return None


def check_D3_process_injection_win(event: dict) -> str | None:
    """D3 Windows — cross-process memory write (VirtualAllocEx + WriteProcessMemory)."""
    op  = str(event.get("Operation", "")).lower()
    pid = event.get("TargetPID")
    src = event.get("SourcePID")
    if op in ("virtualallocex", "writeprocessmemory") and pid and src and pid != src:
        return "D3:live_process_injection_attempt"
    return None


def check_D4_antif_command_win(event: dict) -> str | None:
    """D4 Windows — known anti-forensic command executed."""
    cmdline = str(event.get("CommandLine", "")).lower()
    image   = str(event.get("ImageFileName", "")).lower()
    for cmd in ANTIF_CMDS_WIN:
        if cmd.lower() in cmdline:
            return "D4:live_antif_command"
    if "vssadmin" in image or "vssadmin" in cmdline:
        return "D4:live_vssadmin_execution"
    return None


def check_D4_antif_command_linux(event: dict) -> str | None:
    """D4 Linux — known anti-forensic command executed via execve."""
    fname   = event.get("filename", "").lower()
    comm    = event.get("comm", "").lower()
    ev_type = event.get("ev_type", 0)
    if ev_type == 5:
        for cmd in ANTIF_CMDS_LINUX:
            if cmd.lower() in fname or cmd.lower() in comm:
                return "D4:live_antif_command"
        if any(b in fname for b in ["shred", "wipe", "srm", "bleachbit"]):
            return "D4:live_secure_delete_tool"
        if "auditctl" in fname or "auditctl" in comm:
            return "D4:live_auditd_manipulation"
    return None


def check_D3_sdelete_rename_linux(event: dict) -> str | None:
    """D3 Linux — SDelete-style rename to ZZZZZ pattern."""
    newname = event.get("arg2", "").lower()
    ev_type = event.get("ev_type", 0)
    if ev_type == 3 and re.search(r"z{5,}", os.path.basename(newname)):
        return "D3:live_sdelete_rename"
    return None


def check_D5_suspicious_spawn_win(event: dict) -> str | None:
    """D5 Windows — known-bad parent→child process chain."""
    from engine.rules_static import BAD_CHAINS
    parent = os.path.basename(str(event.get("ParentImageFileName",""))).lower()
    child  = os.path.basename(str(event.get("ImageFileName",""))).lower()
    if (parent, child) in BAD_CHAINS:
        return f"D5:live_suspicious_spawn:{parent}->{child}"
    return None


def check_D5_exec_from_temp_linux(event: dict) -> str | None:
    """D5 Linux — executable launched from /tmp or /dev/shm."""
    fname   = event.get("filename", "").lower()
    ev_type = event.get("ev_type", 0)
    if ev_type == 5 and any(fname.startswith(p) for p in TEMP_EXEC_PATHS_LINUX):
        return "D5:live_exec_from_temp"
    return None


# Grouped for easy import in agents
WIN_CHECKS   = [check_D1_log_clear_win, check_D2_timestamp_mod_win,
                check_D3_process_injection_win, check_D4_antif_command_win,
                check_D5_suspicious_spawn_win]

LINUX_CHECKS = [check_D1_log_clear_linux, check_D2_timestamp_mod_linux,
                check_D3_sdelete_rename_linux, check_D4_antif_command_linux,
                check_D5_exec_from_temp_linux]
