"""
output/alerter.py
ArtifactScan — Real-Time Alert Formatter for Dynamic Mode

Used by etw_agent.py (Windows) and ebpf_agent.py (Linux) to format
live detections as colored terminal alerts with severity classification.

Alert levels:
  CRITICAL  — direct anti-forensic action confirmed (log clear, VSS delete)
  HIGH      — strong indicator (process injection, AF command executed)
  MEDIUM    — suspicious activity (exec from temp, timestamp modification)
  LOW       — informational (process spawn in monitored chain)
"""

import json
import os
from datetime import datetime
from colorama import Fore, Style


# Rule tag → severity and description
TAG_SEVERITY = {
    # CRITICAL — direct, unambiguous anti-forensic action
    "D1:live_log_clear_event_id":              ("CRITICAL", "Windows audit log cleared (Event ID 1102/104)"),
    "D1:live_log_deleted":                     ("CRITICAL", "System log file deleted"),
    "D1:live_log_truncated":                   ("CRITICAL", "System log file truncated to zero"),
    "D1:live_sensitive_file_deleted":          ("CRITICAL", "Sensitive forensic artifact deleted"),
    "D4:live_antif_command":                   ("CRITICAL", "Known anti-forensic command executed"),
    "D4:live_vssadmin_execution":              ("CRITICAL", "VSS/shadow copy deletion attempted"),
    "D4:live_auditd_manipulation":             ("CRITICAL", "auditd service or rules manipulated"),
    "D4:live_secure_delete_tool":              ("CRITICAL", "Secure deletion tool executed"),
    # HIGH — strong indicator
    "D3:live_process_injection_attempt":       ("HIGH",     "Cross-process memory write (process injection)"),
    "D2:live_timestamp_modification_protected_path": ("HIGH", "Timestamp modified on protected system file"),
    "D3:live_sdelete_rename":                  ("HIGH",     "SDelete-style file rename pattern"),
    # MEDIUM — suspicious
    "D2:live_timestamp_modification_sensitive_file": ("MEDIUM", "Timestamp modified on forensic artifact"),
    "D2:live_timestamp_modification":          ("MEDIUM",   "Timestamp modification on log/history file"),
    "D5:live_suspicious_spawn":                ("MEDIUM",   "Suspicious parent→child process chain"),
    "D5:live_exec_from_temp":                  ("MEDIUM",   "Executable launched from /tmp or /dev/shm"),
}

SEVERITY_COLOR = {
    "CRITICAL": Fore.RED,
    "HIGH":     Fore.YELLOW,
    "MEDIUM":   Fore.CYAN,
    "LOW":      Fore.WHITE,
}

SEVERITY_ICON = {
    "CRITICAL": "██",
    "HIGH":     "▲▲",
    "MEDIUM":   "▲ ",
    "LOW":      "-- ",
}


class LiveAlerter:
    """
    Formats and outputs real-time dynamic detection alerts.
    Writes to terminal (colored) and optionally to a JSONL log file.
    """

    def __init__(self, output_path: str = "live_alerts.jsonl",
                 min_severity: str = "MEDIUM"):
        self.output_path = output_path
        self.min_severity = min_severity
        self._severity_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
        self._counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
        self._total = 0
        self._file = None
        try:
            self._file = open(output_path, "w", encoding="utf-8")
        except Exception as e:
            print(f"{Fore.YELLOW}[!] Could not open alert log {output_path}: {e}{Style.RESET_ALL}")

        # Print header
        print(f"\n{Fore.CYAN}{'═'*65}{Style.RESET_ALL}")
        print(f"{Fore.WHITE}  ArtifactScan — Live Dynamic Detection{Style.RESET_ALL}")
        print(f"  Platform: {'Windows (ETW)' if os.name == 'nt' else 'Linux (eBPF)'}")
        print(f"  Alert log: {output_path}")
        print(f"  Min severity: {min_severity}")
        print(f"{Fore.CYAN}{'─'*65}{Style.RESET_ALL}")
        print(f"  {'Time':<12} {'Sev':<10} {'Tag':<38} {'Subject'}")
        print(f"  {'─'*12} {'─'*10} {'─'*38} {'─'*16}")

    def alert(self, event: dict, rule_tag: str) -> None:
        """Format and output a single real-time detection."""
        severity, description = TAG_SEVERITY.get(rule_tag, ("LOW", rule_tag))

        # Check minimum severity filter
        if self._severity_order.get(severity, 9) > self._severity_order.get(self.min_severity, 2):
            return

        self._counts[severity] = self._counts.get(severity, 0) + 1
        self._total += 1

        ts = datetime.utcnow().strftime("%H:%M:%S.%f")[:12]
        subject = str(event.get("filename") or event.get("FileName") or
                     event.get("ImageFileName") or "")[:20]
        pid = event.get("pid") or event.get("SourcePID") or ""
        col = SEVERITY_COLOR.get(severity, Fore.WHITE)
        icon = SEVERITY_ICON.get(severity, "  ")

        # Terminal output
        print(f"  {col}{ts} {icon} {severity:<8} {rule_tag:<38} {subject}{Style.RESET_ALL}")
        if severity == "CRITICAL":
            print(f"  {col}  └─ {description}{Style.RESET_ALL}")
            if pid:
                print(f"  {col}  └─ PID: {pid}{Style.RESET_ALL}")

        # JSONL log
        if self._file:
            record = {
                "timestamp": datetime.utcnow().isoformat(),
                "severity":  severity,
                "rule_tag":  rule_tag,
                "description": description,
                "subject":   subject,
                "pid":       pid,
                "raw_event": {k: str(v) for k, v in event.items()
                             if not k.startswith("_")},
            }
            try:
                self._file.write(json.dumps(record) + "\n")
                self._file.flush()
            except Exception:
                pass

    def summary(self) -> None:
        """Print final session summary."""
        print(f"\n{Fore.CYAN}{'─'*65}{Style.RESET_ALL}")
        print(f"  {Fore.WHITE}Session summary{Style.RESET_ALL}")
        print(f"  Total alerts : {self._total}")
        for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW"]:
            count = self._counts.get(sev, 0)
            if count > 0:
                col = SEVERITY_COLOR[sev]
                bar = "█" * min(count, 30)
                print(f"  {col}{sev:<10}{Style.RESET_ALL} {count:>4}  {col}{bar}{Style.RESET_ALL}")
        print(f"  Alert log saved → {self.output_path}")
        print(f"{Fore.CYAN}{'═'*65}{Style.RESET_ALL}\n")
        if self._file:
            try:
                self._file.close()
            except Exception:
                pass

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.summary()


def format_alert(event: dict, rule_tag: str) -> dict:
    """
    Format a single detection event as an alert dict.
    Standalone version of LiveAlerter.alert() without terminal output.
    Used for batch/report mode.
    """
    from datetime import datetime
    severity, description = TAG_SEVERITY.get(rule_tag, ("LOW", rule_tag))
    return {
        "timestamp":   datetime.utcnow().isoformat(),
        "severity":    severity,
        "rule_tag":    rule_tag,
        "description": description,
        "subject":     str(event.get("filename") or event.get("FileName") or ""),
        "pid":         event.get("pid") or event.get("SourcePID") or "",
        "raw_event":   {k: str(v) for k, v in event.items() if not k.startswith("_")},
    }
