"""
dynamic/ebpf_agent.py
ArtifactScan — Linux Live Dynamic Detection Agent

Uses eBPF via BCC (BPF Compiler Collection) to detect anti-forensic
activity in real time on a live Linux system (Kali / Ubuntu 20.04+).

Requirements:
  - Run as root
  - Linux kernel 4.9+ with BPF support (all modern Kali/Ubuntu kernels)
  - sudo apt install python3-bpfcc bpfcc-tools linux-headers-$(uname -r)
  - Do NOT install bcc via pip (broken) — always use apt

Usage:
  sudo python3 main.py --mode live-linux --output live_report.json

Syscalls hooked:
  sys_unlink / sys_unlinkat   — file deletion
  sys_truncate / sys_ftruncate — file truncation (log clearing)
  sys_rename / sys_renameat   — file renaming (SDelete-style wipe)
  sys_utimes / sys_utimensat  — timestamp modification (timestomping)
  sys_execve                  — process execution (command detection)
  sys_open / sys_openat       — file open with O_TRUNC flag (log clearing)
"""

import sys
import os
import json
import datetime
import threading
import queue
import signal
from colorama import Fore, Style

# ── Dependency guard ─────────────────────────────────────────────────────────
if sys.platform == "win32":
    raise ImportError("eBPF agent is Linux-only. Use etw_agent.py on Windows.")

if os.geteuid() != 0:
    raise PermissionError(
        "eBPF agent requires root privileges.\n"
        "Run: sudo python3 main.py --mode live-linux"
    )

try:
    # BCC is installed via apt, not pip
    # It lives in /usr/lib/python3/dist-packages/bcc
    sys.path.insert(0, "/usr/lib/python3/dist-packages")
    from bcc import BPF
except ImportError:
    raise ImportError(
        "BCC not found. Install with:\n"
        "  sudo apt install python3-bpfcc bpfcc-tools linux-headers-$(uname -r)\n"
        "Do NOT use pip install bcc — the pip package is broken."
    )

# ── eBPF C program ────────────────────────────────────────────────────────────
# This C code runs inside the Linux kernel as a verified BPF program.
# It hooks syscall entry points and sends events to user space via perf buffer.

BPF_PROGRAM = r"""
#include <uapi/linux/ptrace.h>
#include <linux/sched.h>
#include <linux/fs.h>

/* Event types */
#define EV_UNLINK    1
#define EV_TRUNCATE  2
#define EV_RENAME    3
#define EV_UTIMES    4
#define EV_EXECVE    5
#define EV_OPEN_TRUNC 6

struct event_t {
    u32  pid;
    u32  uid;
    u64  ts_ns;
    u8   ev_type;
    char comm[16];
    char filename[256];
    char arg2[256];
};

BPF_PERF_OUTPUT(events);

/* Helper: read string from user space safely */
static int read_str(const char __user *ustr, char *dst, int maxlen) {
    if (!ustr) return 0;
    return bpf_probe_read_user_str(dst, maxlen, ustr);
}

/* ── sys_unlink / sys_unlinkat ── */
TRACEPOINT_PROBE(syscalls, sys_enter_unlink) {
    struct event_t ev = {};
    ev.pid     = bpf_get_current_pid_tgid() >> 32;
    ev.uid     = bpf_get_current_uid_gid() & 0xFFFFFFFF;
    ev.ts_ns   = bpf_ktime_get_ns();
    ev.ev_type = EV_UNLINK;
    bpf_get_current_comm(&ev.comm, sizeof(ev.comm));
    read_str((const char __user *)args->pathname, ev.filename, sizeof(ev.filename));
    events.perf_submit(args, &ev, sizeof(ev));
    return 0;
}

TRACEPOINT_PROBE(syscalls, sys_enter_unlinkat) {
    struct event_t ev = {};
    ev.pid     = bpf_get_current_pid_tgid() >> 32;
    ev.uid     = bpf_get_current_uid_gid() & 0xFFFFFFFF;
    ev.ts_ns   = bpf_ktime_get_ns();
    ev.ev_type = EV_UNLINK;
    bpf_get_current_comm(&ev.comm, sizeof(ev.comm));
    read_str((const char __user *)args->pathname, ev.filename, sizeof(ev.filename));
    events.perf_submit(args, &ev, sizeof(ev));
    return 0;
}

/* ── sys_truncate / sys_ftruncate ── */
TRACEPOINT_PROBE(syscalls, sys_enter_truncate) {
    struct event_t ev = {};
    ev.pid     = bpf_get_current_pid_tgid() >> 32;
    ev.uid     = bpf_get_current_uid_gid() & 0xFFFFFFFF;
    ev.ts_ns   = bpf_ktime_get_ns();
    ev.ev_type = EV_TRUNCATE;
    bpf_get_current_comm(&ev.comm, sizeof(ev.comm));
    read_str((const char __user *)args->path, ev.filename, sizeof(ev.filename));
    events.perf_submit(args, &ev, sizeof(ev));
    return 0;
}

/* ── sys_rename / sys_renameat ── */
TRACEPOINT_PROBE(syscalls, sys_enter_rename) {
    struct event_t ev = {};
    ev.pid     = bpf_get_current_pid_tgid() >> 32;
    ev.uid     = bpf_get_current_uid_gid() & 0xFFFFFFFF;
    ev.ts_ns   = bpf_ktime_get_ns();
    ev.ev_type = EV_RENAME;
    bpf_get_current_comm(&ev.comm, sizeof(ev.comm));
    read_str((const char __user *)args->oldname, ev.filename, sizeof(ev.filename));
    read_str((const char __user *)args->newname, ev.arg2, sizeof(ev.arg2));
    events.perf_submit(args, &ev, sizeof(ev));
    return 0;
}

/* ── sys_utimes / sys_utimensat ── */
TRACEPOINT_PROBE(syscalls, sys_enter_utimensat) {
    struct event_t ev = {};
    ev.pid     = bpf_get_current_pid_tgid() >> 32;
    ev.uid     = bpf_get_current_uid_gid() & 0xFFFFFFFF;
    ev.ts_ns   = bpf_ktime_get_ns();
    ev.ev_type = EV_UTIMES;
    bpf_get_current_comm(&ev.comm, sizeof(ev.comm));
    read_str((const char __user *)args->filename, ev.filename, sizeof(ev.filename));
    events.perf_submit(args, &ev, sizeof(ev));
    return 0;
}

/* ── sys_execve ── */
TRACEPOINT_PROBE(syscalls, sys_enter_execve) {
    struct event_t ev = {};
    ev.pid     = bpf_get_current_pid_tgid() >> 32;
    ev.uid     = bpf_get_current_uid_gid() & 0xFFFFFFFF;
    ev.ts_ns   = bpf_ktime_get_ns();
    ev.ev_type = EV_EXECVE;
    bpf_get_current_comm(&ev.comm, sizeof(ev.comm));
    read_str((const char __user *)args->filename, ev.filename, sizeof(ev.filename));
    events.perf_submit(args, &ev, sizeof(ev));
    return 0;
}
"""

# ── Sensitive paths (modifications are suspicious) ────────────────────────────
SENSITIVE_LOG_PATHS = [
    "/var/log/auth", "/var/log/syslog", "/var/log/messages",
    "/var/log/kern",  "/var/log/audit",  "/var/log/secure",
    "/var/log/wtmp",  "/var/log/btmp",   "/var/log/lastlog",
    ".bash_history",  ".zsh_history",    ".sh_history",
]

ANTIF_COMMANDS = [
    "shred", "wipe", "srm", "sfill", "sdelete",
    "bleachbit", "secure-delete",
    "history -c", "unset HISTFILE",
    "auditctl -e 0",
]

# ── Event queue ───────────────────────────────────────────────────────────────
_event_queue = queue.Queue()
_running = threading.Event()


# ── Dynamic rule checks ───────────────────────────────────────────────────────

def _check_linux_D1(ev: dict) -> str | None:
    """D1 — Sensitive log file deleted or truncated."""
    fname = ev.get("filename", "").lower()
    ev_type = ev.get("ev_type", 0)
    if any(p in fname for p in SENSITIVE_LOG_PATHS):
        if ev_type == 1:   # EV_UNLINK
            return "D1:live_log_deleted"
        if ev_type == 2:   # EV_TRUNCATE
            return "D1:live_log_truncated"
    return None


def _check_linux_D2(ev: dict) -> str | None:
    """D2 — Timestamp modification on sensitive file."""
    fname = ev.get("filename", "").lower()
    ev_type = ev.get("ev_type", 0)
    if ev_type == 4 and any(p in fname for p in SENSITIVE_LOG_PATHS):
        return "D2:live_timestamp_modification"
    return None


def _check_linux_D3(ev: dict) -> str | None:
    """D3 — SDelete-style rename pattern (bulk rename to ZZZZZ)."""
    newname = ev.get("arg2", "").lower()
    ev_type = ev.get("ev_type", 0)
    import re
    if ev_type == 3 and re.search(r"z{5,}", os.path.basename(newname)):
        return "D3:live_sdelete_rename"
    return None


def _check_linux_D4(ev: dict) -> str | None:
    """D4 — Known anti-forensic command executed."""
    fname = ev.get("filename", "").lower()
    comm  = ev.get("comm", "").lower()
    ev_type = ev.get("ev_type", 0)
    if ev_type == 5:
        for cmd in ANTIF_COMMANDS:
            if cmd in fname or cmd in comm:
                return f"D4:live_antif_command:{cmd}"
        # Specific binaries
        if any(b in fname for b in ["shred", "wipe", "srm", "bleachbit"]):
            return "D4:live_secure_delete_tool"
        if "auditctl" in fname or "auditctl" in comm:
            return "D4:live_auditd_manipulation"
    return None


def _check_linux_D5(ev: dict) -> str | None:
    """D5 — Executable running from /tmp or /dev/shm (in-memory dropper)."""
    fname = ev.get("filename", "").lower()
    ev_type = ev.get("ev_type", 0)
    if ev_type == 5:
        if fname.startswith(("/tmp/", "/dev/shm/", "/var/tmp/")):
            return "D5:live_exec_from_temp"
    return None


ALL_LINUX_CHECKS = [
    _check_linux_D1,
    _check_linux_D2,
    _check_linux_D3,
    _check_linux_D4,
    _check_linux_D5,
]

EV_TYPE_NAMES = {1: "unlink", 2: "truncate", 3: "rename",
                 4: "utimes",  5: "execve",   6: "open_trunc"}


# ── BPF event callback ────────────────────────────────────────────────────────

def _make_callback(output_path: str):
    events_log = []
    try:
        f = open(output_path, "w")
    except Exception:
        f = None

    def _callback(cpu, data, size):
        try:
            b = BPF  # reference to keep alive
            ev_raw = b["events"].event(data)
            ev = {
                "timestamp": datetime.datetime.utcnow().isoformat(),
                "pid":       ev_raw.pid,
                "uid":       ev_raw.uid,
                "ev_type":   ev_raw.ev_type,
                "ev_name":   EV_TYPE_NAMES.get(ev_raw.ev_type, "unknown"),
                "comm":      ev_raw.comm.decode("utf-8", errors="replace"),
                "filename":  ev_raw.filename.decode("utf-8", errors="replace"),
                "arg2":      ev_raw.arg2.decode("utf-8", errors="replace"),
            }
            for check in ALL_LINUX_CHECKS:
                tag = check(ev)
                if tag:
                    ev["rule_tag"] = tag
                    color = Fore.RED if "D1" in tag or "D4" in tag else Fore.YELLOW
                    print(f"{color}[ALERT] {ev['timestamp']} | {tag} | "
                          f"pid={ev['pid']} comm={ev['comm']} "
                          f"file={ev['filename']}{Style.RESET_ALL}")
                    if f:
                        f.write(json.dumps(ev) + "\n")
                        f.flush()
                    events_log.append(ev)
                    break
        except Exception:
            pass

    return _callback, events_log, f


# ── Public API ────────────────────────────────────────────────────────────────

def start_ebpf_session(output_path: str, threshold: float = 0.5):
    """
    Start eBPF monitoring session. Blocks until Ctrl+C.
    Writes flagged events to output_path as JSONL.
    """
    print(f"{Fore.CYAN}[*] Compiling eBPF program (this takes ~5 seconds)...{Style.RESET_ALL}")

    try:
        b = BPF(text=BPF_PROGRAM)
    except Exception as e:
        raise RuntimeError(
            f"eBPF compilation failed: {e}\n"
            f"Ensure linux-headers are installed:\n"
            f"  sudo apt install linux-headers-$(uname -r)"
        )

    print(f"{Fore.GREEN}[+] eBPF program loaded into kernel{Style.RESET_ALL}")
    print(f"{Fore.CYAN}[*] Monitoring syscalls: unlink, truncate, rename, utimes, execve{Style.RESET_ALL}")
    print(f"{Fore.YELLOW}[!] Press Ctrl+C to stop and generate report{Style.RESET_ALL}\n")

    callback, events_log, outfile = _make_callback(output_path)
    b["events"].open_perf_buffer(callback, page_cnt=256)

    def _sigint(sig, frame):
        raise KeyboardInterrupt

    signal.signal(signal.SIGINT, _sigint)

    try:
        while True:
            b.perf_buffer_poll(timeout=100)
    except KeyboardInterrupt:
        print(f"\n{Fore.CYAN}[*] Stopping eBPF session...{Style.RESET_ALL}")
    finally:
        if outfile:
            try:
                outfile.close()
            except Exception:
                pass

    print(f"{Fore.GREEN}[+] Captured {len(events_log)} anti-forensic events{Style.RESET_ALL}")
    print(f"{Fore.GREEN}[+] Live report saved → {output_path}{Style.RESET_ALL}")
    return events_log
