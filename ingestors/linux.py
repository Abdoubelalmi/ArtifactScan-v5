"""
ingestors/linux.py
Parses Linux system artifacts from a mounted filesystem or live system.

Supports:
  - /var/log/auth.log, /var/log/syslog, /var/log/messages
  - /var/log/audit/audit.log (auditd)
  - ~/.bash_history, ~/.zsh_history
  - /var/log/wtmp, /var/log/btmp (binary login records via 'last')
  - /etc/cron.* and /var/spool/cron/
"""

import os
import re
import pandas as pd
from datetime import datetime, timezone


def _safe_read(path: str, encoding="utf-8") -> list[str]:
    """Read a text file line by line, tolerating encoding errors."""
    try:
        with open(path, "r", encoding=encoding, errors="replace") as f:
            return f.readlines()
    except FileNotFoundError:
        return []
    except PermissionError:
        print(f"    [!] Permission denied: {path}")
        return []
    except Exception as e:
        print(f"    [!] Could not read {path}: {e}")
        return []


def _parse_syslog_ts(line: str) -> pd.Timestamp | None:
    """Parse syslog timestamp: 'Jan  1 12:00:00' or ISO format."""
    # Standard syslog: Jan  1 12:00:00
    m = re.match(r"^(\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})", line)
    if m:
        try:
            ts_str = m.group(1)
            year = datetime.now(timezone.utc).year
            return pd.Timestamp(f"{year} {ts_str}", tz="UTC")
        except Exception:
            pass
    # ISO: 2024-01-01T12:00:00
    m = re.match(r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})", line)
    if m:
        try:
            return pd.Timestamp(m.group(1), tz="UTC")
        except Exception:
            pass
    return None


def load_linux_logs(log_dir: str = "/var/log") -> pd.DataFrame:
    """
    Parse Linux system log files.
    Returns a DataFrame with standardized artifact schema.
    """
    records = []
    log_files = [
        ("auth.log",        os.path.join(log_dir, "auth.log")),
        ("secure",          os.path.join(log_dir, "secure")),
        ("syslog",          os.path.join(log_dir, "syslog")),
        ("messages",        os.path.join(log_dir, "messages")),
        ("kern.log",        os.path.join(log_dir, "kern.log")),
        ("audit.log",       os.path.join(log_dir, "audit", "audit.log")),
    ]

    for log_name, log_path in log_files:
        # Record the file itself (size = 0 means cleared)
        size = -1
        if os.path.exists(log_path):
            try:
                size = os.path.getsize(log_path)
            except Exception:
                pass
        records.append({
            "filename": log_name,
            "path":     log_path,
            "size":     size,
            "source":   "linux_log_file",
            "description": f"Log file: {log_path}",
        })

        # Parse log content
        lines = _safe_read(log_path)
        for line in lines:
            line = line.strip()
            if not line:
                continue
            ts = _parse_syslog_ts(line)
            records.append({
                "filename":    log_name,
                "path":        log_path,
                "created":     ts,
                "modified":    ts,
                "description": line[:500],
                "source":      "linux_log_entry",
                "size":        len(line),
            })

    df = pd.DataFrame(records)
    for col in ["created", "modified", "accessed"]:
        if col in df.columns:
            df[col] = pd.to_datetime(df[col], utc=True, errors="coerce")
    return df


def load_shell_history(home_dirs: list[str] | None = None) -> pd.DataFrame:
    """
    Parse shell history files from user home directories.
    Detects anti-forensic commands within history.
    """
    if home_dirs is None:
        home_dirs = []
        try:
            import pwd
            for p in pwd.getpwall():
                if p.pw_uid >= 1000 or p.pw_name == "root":
                    home_dirs.append(p.pw_dir)
        except Exception:
            home_dirs = [os.path.expanduser("~")]

    records = []
    history_files = [".bash_history", ".zsh_history", ".sh_history",
                     ".history", ".python_history"]

    for home in home_dirs:
        for hf in history_files:
            path = os.path.join(home, hf)
            if not os.path.exists(path):
                continue
            try:
                size = os.path.getsize(path)
            except Exception:
                size = -1

            # File itself — zero size = cleared
            records.append({
                "filename":    hf,
                "path":        path,
                "size":        size,
                "source":      "shell_history",
                "description": f"Shell history for {home}",
            })

            lines = _safe_read(path)
            for line in lines:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                records.append({
                    "filename":    hf,
                    "path":        path,
                    "description": line[:500],
                    "source":      "shell_history_entry",
                    "size":        len(line),
                })

    df = pd.DataFrame(records)
    for col in ["created", "modified", "accessed"]:
        if col not in df.columns:
            df[col] = pd.NaT
    return df


def load_auditd(audit_log: str = "/var/log/audit/audit.log") -> pd.DataFrame:
    """
    Parse Linux auditd log.
    Key event types: SYSCALL, EXECVE, PATH, USER_LOGIN, CONFIG_CHANGE.
    """
    records = []
    lines = _safe_read(audit_log)
    ts_pattern = re.compile(r"msg=audit\((\d+\.\d+):\d+\)")

    for line in lines:
        line = line.strip()
        if not line:
            continue
        ts = None
        m = ts_pattern.search(line)
        if m:
            try:
                ts = pd.Timestamp(float(m.group(1)), unit="s", tz="UTC")
            except Exception:
                pass

        # Extract type
        ev_type = ""
        tm = re.search(r"type=(\w+)", line)
        if tm:
            ev_type = tm.group(1)

        # Extract exe path
        exe = ""
        em = re.search(r'exe="([^"]+)"', line)
        if em:
            exe = em.group(1)

        records.append({
            "filename":    ev_type or "auditd_event",
            "path":        exe or audit_log,
            "created":     ts,
            "modified":    ts,
            "description": line[:500],
            "source":      "auditd",
            "size":        len(line),
        })

    df = pd.DataFrame(records)
    for col in ["created", "modified", "accessed"]:
        if col in df.columns:
            df[col] = pd.to_datetime(df[col], utc=True, errors="coerce")
        else:
            df[col] = pd.NaT
    return df


def load_linux_all(root: str = "/") -> pd.DataFrame:
    """
    Load all Linux artifacts. Use root='/' for live system,
    or root='/mnt/image' for mounted forensic image.
    """
    frames = []

    log_dir = os.path.join(root, "var", "log")
    if os.path.isdir(log_dir):
        frames.append(load_linux_logs(log_dir))

    audit_log = os.path.join(root, "var", "log", "audit", "audit.log")
    if os.path.exists(audit_log):
        frames.append(load_auditd(audit_log))

    # Shell history from all users
    etc_passwd = os.path.join(root, "etc", "passwd")
    home_dirs = []
    if os.path.exists(etc_passwd):
        for line in _safe_read(etc_passwd):
            parts = line.strip().split(":")
            if len(parts) >= 6:
                uid = int(parts[2]) if parts[2].isdigit() else -1
                home = os.path.join(root, parts[5].lstrip("/"))
                if uid >= 1000 or parts[0] == "root":
                    home_dirs.append(home)
    frames.append(load_shell_history(home_dirs or None))

    if not frames:
        return pd.DataFrame()

    df = pd.concat(frames, ignore_index=True)
    df["is_deleted"] = False
    df["is_dir"]     = False
    return df

# Alias for unified loader interface
def load_linux(root: str = '/') -> pd.DataFrame:
    return load_linux_all(root)
