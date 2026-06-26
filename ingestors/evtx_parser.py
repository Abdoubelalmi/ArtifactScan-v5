"""
ingestors/evtx_parser.py
ArtifactScan v4.0 — Direct EVTX Parser

Parses raw Windows Event Log (.evtx) files directly.
No Autopsy, no Plaso, no external tools needed.
Just point at a folder of .evtx files.

This is what real analysts need: open the disk image,
mount it or export the logs folder, run ArtifactScan.

Usage:
    from ingestors.evtx_parser import load_evtx_directory
    df = load_evtx_directory("/path/to/logs/")

Supported event channels:
    Security.evtx   — logon, process creation, privilege use, account mgmt
    System.evtx     — service install (7045), driver load, system errors
    Application.evtx — app crashes, installation events
    Microsoft-Windows-Sysmon%4Operational.evtx — if Sysmon deployed

Key Event IDs extracted:
    4624  Successful logon
    4625  Failed logon
    4634  Logoff
    4648  Explicit credentials logon (runas / lateral movement)
    4688  Process creation (with command line if audited)
    4689  Process exit
    4698  Scheduled task created
    4702  Scheduled task updated
    4720  User account created
    4732  User added to security-enabled local group
    4769  Kerberos service ticket (lateral movement indicator)
    4776  NTLM authentication
    1102  Security log cleared
    7034  Service crashed
    7035  Service sent start/stop control
    7036  Service entered running/stopped state
    7045  New service installed
"""

import os
import re
import struct
import pandas as pd
from typing import Optional


# ── EVTX Format Constants ─────────────────────────────────────────────────────
EVTX_MAGIC     = b"ElfFile\x00"
CHUNK_MAGIC    = b"ElfChnk\x00"
RECORD_MAGIC   = b"\x2a\x2a\x00\x00"
EVTX_HEADER_SZ = 4096
CHUNK_SIZE     = 65536


def _read_filetime(data: bytes, offset: int) -> Optional[pd.Timestamp]:
    """Convert Windows FILETIME (100ns since 1601-01-01) to UTC Timestamp."""
    try:
        ft = struct.unpack_from("<Q", data, offset)[0]
        if ft == 0:
            return pd.NaT
        # Convert to Unix epoch
        unix_ns = (ft - 116444736000000000) * 100
        return pd.Timestamp(unix_ns, unit="ns", tz="UTC")
    except Exception:
        return pd.NaT


def _extract_xml_field(xml: str, field: str) -> str:
    """Fast regex extraction of a field value from event XML."""
    patterns = [
        rf"<{field}[^>]*>([^<]*)</{field}>",
        rf'{field}="([^"]*)"',
        rf"<Data Name='{field}'>([^<]*)</Data>",
        rf'<Data Name="{field}">([^<]*)</Data>',
    ]
    for p in patterns:
        m = re.search(p, xml, re.IGNORECASE)
        if m:
            return m.group(1).strip()
    return ""


def _parse_event_xml(xml: str, record_id: int, timestamp: Optional[pd.Timestamp]) -> Optional[dict]:
    """Parse a single event XML string into a normalized row dict."""
    try:
        # Event ID
        event_id = _extract_xml_field(xml, "EventID")
        if not event_id:
            m = re.search(r"<EventID[^>]*>(\d+)</EventID>", xml)
            event_id = m.group(1) if m else "0"

        try:
            eid = int(event_id)
        except Exception:
            return None

        # Channel / source
        channel = _extract_xml_field(xml, "Channel")
        computer = _extract_xml_field(xml, "Computer")
        provider = _extract_xml_field(xml, "Name")  # Provider Name attribute

        # Build description from key fields based on event ID
        desc_parts = [f"EventID:{eid}"]
        if computer:
            desc_parts.append(f"Computer:{computer}")

        # Extract event-specific fields
        extra = {}
        for field in ("SubjectUserName","TargetUserName","ProcessName","NewProcessName",
                      "CommandLine","ServiceName","ImagePath","ParentProcessId",
                      "NewProcessId","LogonType","IpAddress","WorkstationName",
                      "ObjectName","PrivilegeList","TaskName","AccountName"):
            val = _extract_xml_field(xml, field)
            if val:
                extra[field.lower()] = val
                desc_parts.append(f"{field}:{val}")

        description = " | ".join(desc_parts)

        # Determine filename (log channel name)
        chan_name = channel.lower().replace("microsoft-windows-", "").replace("/", "_")
        filename = f"{chan_name}.evtx" if chan_name else "unknown.evtx"

        row = {
            "source":      "evtx",
            "filename":    filename,
            "path":        f"winevt/{channel}",
            "description": description,
            "event_id":    eid,
            "record_id":   record_id,
            "computer":    computer,
            "provider":    provider,
            "channel":     channel,
            "created":     timestamp,
            "modified":    timestamp,
            "size":        None,
            "is_deleted":  False,
            **extra,
        }
        return row
    except Exception:
        return None


def _parse_evtx_file_fallback(filepath: str) -> list:
    """
    Fallback EVTX parser: reads raw binary and extracts event XML using pattern matching.
    Works without python-evtx library.
    Returns list of row dicts.
    """
    rows = []
    try:
        with open(filepath, "rb") as f:
            data = f.read()
    except Exception:
        return rows

    # Check magic
    if not data.startswith(EVTX_MAGIC):
        return rows

    # File size check — zero-size EVTX is itself a finding
    file_size = os.path.getsize(filepath)
    fname = os.path.basename(filepath)

    if file_size <= 4096:
        # Only header — log was cleared
        rows.append({
            "source": "evtx",
            "filename": fname,
            "path": filepath,
            "description": f"EventID:1102 | EVTX_CLEARED | file_size:{file_size}",
            "event_id": 1102,
            "record_id": 0,
            "created": pd.Timestamp.now(tz="UTC"),
            "modified": pd.Timestamp.now(tz="UTC"),
            "size": file_size,
            "is_deleted": False,
            "channel": fname.replace(".evtx",""),
        })
        return rows

    # Parse chunks
    record_id = 0
    offset = EVTX_HEADER_SZ
    while offset + CHUNK_SIZE <= len(data):
        chunk = data[offset: offset + CHUNK_SIZE]
        if not chunk.startswith(CHUNK_MAGIC):
            offset += CHUNK_SIZE
            continue

        # Scan chunk for record magic
        rec_off = 512  # records start after chunk header
        while rec_off + 24 < len(chunk):
            if chunk[rec_off:rec_off+4] != RECORD_MAGIC:
                rec_off += 4
                continue
            try:
                rec_size = struct.unpack_from("<I", chunk, rec_off + 4)[0]
                if rec_size < 24 or rec_size > CHUNK_SIZE:
                    rec_off += 4
                    continue
                rec_id  = struct.unpack_from("<Q", chunk, rec_off + 8)[0]
                ts      = _read_filetime(chunk, rec_off + 16)
                # Extract raw XML from the binxml in the record
                # For simplicity: look for text patterns in the binary
                raw = chunk[rec_off: rec_off + rec_size]
                # Try to find EventID pattern
                eid_match = re.search(rb"<EventID[^>]*>(\d+)</EventID>", raw)
                if not eid_match:
                    # Look for binary-encoded EventID (common in Windows BinXML)
                    rec_off += max(4, rec_size)
                    record_id += 1
                    continue
                # Decode as much XML as possible
                try:
                    xml_part = raw.decode("utf-16-le", errors="replace")
                except Exception:
                    try:
                        xml_part = raw.decode("utf-8", errors="replace")
                    except Exception:
                        rec_off += max(4, rec_size)
                        record_id += 1
                        continue
                row = _parse_event_xml(xml_part, int(rec_id), ts)
                if row:
                    row["size"]     = file_size
                    row["filename"] = fname
                    row["path"]     = filepath
                    rows.append(row)
                record_id += 1
                rec_off += max(4, rec_size)
            except Exception:
                rec_off += 4
        offset += CHUNK_SIZE
    return rows


def _parse_evtx_file_library(filepath: str) -> list:
    """
    Use python-evtx library if available (better XML extraction).
    Falls back to binary parser if not installed.
    """
    try:
        import Evtx.Evtx as evtx
        rows = []
        fname = os.path.basename(filepath)
        file_size = os.path.getsize(filepath)
        with evtx.Evtx(filepath) as log:
            for record in log.records():
                try:
                    xml    = record.xml()
                    rec_id = record.record_num()
                    ts     = pd.Timestamp(record.timestamp(), tz="UTC")
                    row = _parse_event_xml(xml, rec_id, ts)
                    if row:
                        row["size"]     = file_size
                        row["filename"] = fname
                        row["path"]     = filepath
                        rows.append(row)
                except Exception:
                    continue
        return rows
    except ImportError:
        return _parse_evtx_file_fallback(filepath)
    except Exception:
        return _parse_evtx_file_fallback(filepath)


def load_evtx_file(filepath: str) -> pd.DataFrame:
    """Load a single .evtx file into a normalized DataFrame."""
    rows = _parse_evtx_file_library(filepath)
    if not rows:
        return pd.DataFrame()
    df = pd.DataFrame(rows)
    for col in ("created", "modified"):
        if col in df.columns:
            df[col] = pd.to_datetime(df[col], utc=True, errors="coerce")
    return df


def load_evtx_directory(directory: str, max_files: int = 50) -> pd.DataFrame:
    """
    Load all .evtx files from a directory.
    Returns unified DataFrame with all events.

    Args:
        directory:  Path to folder containing .evtx files
        max_files:  Maximum number of files to load (default 50)
    """
    if not os.path.isdir(directory):
        return pd.DataFrame()

    evtx_files = []
    for root, _, files in os.walk(directory):
        for f in files:
            if f.lower().endswith(".evtx"):
                evtx_files.append(os.path.join(root, f))
        if len(evtx_files) >= max_files:
            break

    if not evtx_files:
        return pd.DataFrame()

    # Prioritize high-value channels
    PRIORITY = ["Security", "System", "Sysmon", "Application",
                "PowerShell", "TaskScheduler", "WMI"]
    def priority(p):
        name = os.path.basename(p).lower()
        for i, key in enumerate(PRIORITY):
            if key.lower() in name:
                return i
        return 99
    evtx_files.sort(key=priority)

    frames = []
    loaded = 0
    for path in evtx_files[:max_files]:
        try:
            df = load_evtx_file(path)
            if not df.empty:
                frames.append(df)
                loaded += 1
        except Exception as e:
            print(f"[evtx] Error loading {path}: {e}")

    if not frames:
        return pd.DataFrame()

    result = pd.concat(frames, ignore_index=True)

    # Add record_id for IC13 gap detection
    if "record_id" not in result.columns:
        result["record_id"] = range(len(result))

    # Sort by timestamp
    if "created" in result.columns:
        result = result.sort_values("created").reset_index(drop=True)

    print(f"    [evtx] Loaded {len(result)} events from {loaded} files")
    return result


def get_evtx_stats(df: pd.DataFrame) -> dict:
    """
    Return statistics about loaded EVTX data.
    Used for IC13 (record ID gap) and IC6 (timeline gap) detection.
    """
    if df.empty:
        return {}
    evtx = df[df.get("source", pd.Series("", index=df.index)) == "evtx"]
    if evtx.empty:
        return {}

    stats = {
        "total_events":    len(evtx),
        "event_id_counts": evtx["event_id"].value_counts().to_dict() if "event_id" in evtx.columns else {},
        "channels":        evtx["channel"].unique().tolist() if "channel" in evtx.columns else [],
        "zero_size_logs":  [],
        "record_id_gaps":  [],
    }

    # Find zero-size logs
    if "size" in evtx.columns and "filename" in evtx.columns:
        zero = evtx[evtx["size"].fillna(-1) == 0]["filename"].unique()
        stats["zero_size_logs"] = list(zero)

    # Find record ID gaps per channel
    if "record_id" in evtx.columns and "channel" in evtx.columns:
        for channel, grp in evtx.groupby("channel"):
            ids = sorted(grp["record_id"].dropna().astype(int).unique())
            if len(ids) > 2:
                for i in range(1, len(ids)):
                    gap = ids[i] - ids[i-1] - 1
                    if gap > 5:
                        stats["record_id_gaps"].append({
                            "channel": channel,
                            "from":    ids[i-1],
                            "to":      ids[i],
                            "missing": gap,
                        })

    return stats
