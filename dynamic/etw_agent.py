"""
dynamic/etw_agent.py
ArtifactScan — Windows Live Dynamic Detection Agent

Uses Event Tracing for Windows (ETW) to detect anti-forensic activity
in real time on a live Windows 10/11 system.

Requirements:
  - Run as Administrator
  - Windows 10 1803+ / Windows Server 2019+
  - pip install pyetw==0.1.3  (Windows only)

Usage:
  python main.py --mode live-win --output live_report.json

ETW Providers used:
  Microsoft-Windows-Kernel-File     — file operations (delete, rename, setinfo)
  Microsoft-Windows-Kernel-Process  — process creation with full path + parent
  Microsoft-Windows-Security-Auditing — event ID 1102/104 (log cleared)
"""

import sys
import os
import json
import threading
import datetime
import queue
from colorama import Fore, Style

# ── Dependency guard ─────────────────────────────────────────────────────────
if sys.platform != "win32":
    raise ImportError("ETW agent is Windows-only. Use ebpf_agent.py on Linux.")

try:
    import etw
except ImportError:
    raise ImportError(
        "pyetw not installed. Run: pip install pyetw==0.1.3\n"
        "Note: requires Windows and Administrator privileges."
    )

# ── Constants ─────────────────────────────────────────────────────────────────

# ETW Provider GUIDs
PROVIDER_KERNEL_FILE    = "{EDD08927-9CC4-4E65-B970-C2560FB5C289}"
PROVIDER_KERNEL_PROCESS = "{22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716}"
PROVIDER_SECURITY       = "{54849625-5478-4994-A5BA-3E3B0328C30D}"

# File extensions considered sensitive (attacker targets)
SENSITIVE_EXTS = {
    ".evtx", ".log", ".pf", ".lnk", ".db", ".sqlite",
    ".bash_history", ".zsh_history"
}

# Paths that should never be modified by normal user processes
PROTECTED_PATHS = [
    "\\windows\\system32\\winevt\\",
    "\\windows\\prefetch\\",
    "\\windows\\system32\\config\\",
]

# Commands that are always anti-forensic when detected
ANTIF_COMMANDS = [
    "wevtutil cl", "wevtutil clear-log",
    "clear-eventlog", "remove-eventlog",
    "vssadmin delete", "wmic shadowcopy delete",
    "bcdedit /set recoveryenabled no",
    "wbadmin delete catalog",
    "sdelete", "cipher /w",
    "timestomp", "sfill", "shred",
    "Set-MpPreference -DisableRealtimeMonitoring",
]

# ── Event queue (thread-safe) ─────────────────────────────────────────────────
_event_queue = queue.Queue()
_running = threading.Event()


# ── Dynamic rule checks ───────────────────────────────────────────────────────

def _check_D1_log_clear(event_data: dict) -> str | None:
    """
    D1 — Real-time log/trace clearing.
    Fires when event ID 1102/104 is generated OR when an .evtx/.pf file
    is deleted or truncated to zero by a non-system process.
    Confidence: 0.95
    """
    eid = event_data.get("EventID", 0)
    if eid in (1102, 104):
        return "D1:live_log_clear_event"

    path = str(event_data.get("FileName", "")).lower()
    op   = str(event_data.get("Operation", "")).lower()
    if any(path.endswith(ext) for ext in (".evtx", ".log", ".pf")):
        if op in ("delete", "setinfo", "cleanup"):
            return "D1:live_sensitive_file_deleted"

    return None


def _check_D2_timestamp_mod(event_data: dict) -> str | None:
    """
    D2 — Real-time timestamp modification.
    SetFileInformation with FileBasicInformation class modifies timestamps.
    Flagged when applied to log, prefetch, or registry files by a user process.
    Confidence: 0.90
    """
    op   = str(event_data.get("Operation", "")).lower()
    path = str(event_data.get("FileName", "")).lower()
    info_class = event_data.get("InfoClass", 0)

    # InfoClass 4 = FileBasicInformation (contains timestamps)
    if op == "setinfo" and info_class == 4:
        if any(p in path for p in PROTECTED_PATHS):
            return "D2:live_timestamp_modification_protected_path"
        if any(path.endswith(ext) for ext in SENSITIVE_EXTS):
            return "D2:live_timestamp_modification_sensitive_file"

    return None


def _check_D3_process_injection(event_data: dict) -> str | None:
    """
    D3 — Real-time process injection detection.
    Detects the classic VirtualAllocEx + WriteProcessMemory sequence
    where one process allocates and writes into another process's memory.
    ETW Kernel-Process provider surfaces cross-process memory events.
    Confidence: 0.85
    """
    op  = str(event_data.get("Operation", "")).lower()
    pid = event_data.get("TargetPID")
    src = event_data.get("SourcePID")

    if op in ("virtualallocex", "writeprocessmemory") and pid and src and pid != src:
        return "D3:live_process_injection_attempt"

    return None


def _check_D4_antif_command(event_data: dict) -> str | None:
    """
    D4 — Real-time anti-forensic command execution.
    Process creation events include the full command line.
    Matches against known anti-forensic command patterns.
    Confidence: 0.92
    """
    cmdline = str(event_data.get("CommandLine", "")).lower()
    image   = str(event_data.get("ImageFileName", "")).lower()

    for cmd in ANTIF_COMMANDS:
        if cmd.lower() in cmdline:
            return f"D4:live_antif_command:{cmd}"

    # vssadmin.exe execution always flagged regardless of args
    if "vssadmin" in image or "vssadmin" in cmdline:
        return "D4:live_vssadmin_execution"

    return None


def _check_D5_suspicious_process(event_data: dict) -> str | None:
    """
    D5 — Real-time suspicious process spawn.
    Detects known-bad parent→child chains as they happen.
    More reliable than post-mortem because we see it before log clearing.
    Confidence: 0.85
    """
    from engine.rules_static import BAD_CHAINS
    parent = str(event_data.get("ParentImageFileName", "")).lower()
    child  = str(event_data.get("ImageFileName", "")).lower()

    parent_base = os.path.basename(parent)
    child_base  = os.path.basename(child)

    if (parent_base, child_base) in BAD_CHAINS:
        return f"D5:live_suspicious_spawn:{parent_base}->{child_base}"

    return None


# ── ETW callback ──────────────────────────────────────────────────────────────

ALL_CHECKS = [
    _check_D1_log_clear,
    _check_D2_timestamp_mod,
    _check_D3_process_injection,
    _check_D4_antif_command,
    _check_D5_suspicious_process,
]


def _on_event(event):
    """Called by ETW for every captured event. Must be fast."""
    try:
        data = {
            "timestamp":       datetime.datetime.utcnow().isoformat(),
            "EventID":         getattr(event, "EventID", 0),
            "FileName":        getattr(event, "FileName", ""),
            "Operation":       getattr(event, "Operation", ""),
            "InfoClass":       getattr(event, "InfoClass", 0),
            "CommandLine":     getattr(event, "CommandLine", ""),
            "ImageFileName":   getattr(event, "ImageFileName", ""),
            "ParentImageFileName": getattr(event, "ParentImageFileName", ""),
            "TargetPID":       getattr(event, "TargetPID", None),
            "SourcePID":       getattr(event, "SourcePID", None),
        }
        for check in ALL_CHECKS:
            tag = check(data)
            if tag:
                data["rule_tag"] = tag
                _event_queue.put(data)
                break  # one tag per event — avoid queue flooding
    except Exception:
        pass


# ── Public API ────────────────────────────────────────────────────────────────

def start_etw_session(output_path: str, threshold: float = 0.5):
    """
    Start ETW monitoring session. Blocks until KeyboardInterrupt.
    Writes flagged events to output_path as JSONL (one JSON per line).

    Args:
        output_path: path to write live detections
        threshold:   minimum confidence to print alert (0.0-1.0)
    """
    print(f"{Fore.CYAN}[*] Starting Windows ETW live monitoring session...{Style.RESET_ALL}")
    print(f"{Fore.YELLOW}[!] Press Ctrl+C to stop and generate report{Style.RESET_ALL}")
    print()

    events_log = []

    # Writer thread — drains the queue and writes to file
    def _writer():
        with open(output_path, "w") as f:
            while _running.is_set() or not _event_queue.empty():
                try:
                    ev = _event_queue.get(timeout=0.5)
                    tag = ev.get("rule_tag", "")
                    ts  = ev.get("timestamp", "")
                    fname = ev.get("FileName", ev.get("ImageFileName", ""))

                    color = Fore.RED if "D1" in tag or "D4" in tag else Fore.YELLOW
                    print(f"{color}[ALERT] {ts} | {tag} | {fname}{Style.RESET_ALL}")

                    f.write(json.dumps(ev) + "\n")
                    f.flush()
                    events_log.append(ev)
                except queue.Empty:
                    continue

    writer_thread = threading.Thread(target=_writer, daemon=True)
    _running.set()
    writer_thread.start()

    # Start ETW trace
    try:
        providers = [
            etw.Provider(name="Microsoft-Windows-Kernel-File",
                         callback=_on_event),
            etw.Provider(name="Microsoft-Windows-Kernel-Process",
                         callback=_on_event),
            etw.Provider(name="Microsoft-Windows-Security-Auditing",
                         callback=_on_event),
        ]
        trace = etw.ETW(providers=providers)
        trace.start()

        while True:
            import time
            time.sleep(0.1)

    except KeyboardInterrupt:
        print(f"\n{Fore.CYAN}[*] Stopping ETW session...{Style.RESET_ALL}")
    finally:
        try:
            trace.stop()
        except Exception:
            pass
        _running.clear()
        writer_thread.join(timeout=3)

    print(f"{Fore.GREEN}[+] Captured {len(events_log)} anti-forensic events{Style.RESET_ALL}")
    print(f"{Fore.GREEN}[+] Live report saved → {output_path}{Style.RESET_ALL}")
    return events_log
