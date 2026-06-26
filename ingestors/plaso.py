"""
ingestors/plaso.py
Parses Plaso / log2timeline super-timeline CSV exports.

Plaso supports two CSV output formats:
  1. L2T CSV  (psort -o l2tcsv): date, time, timezone, MACB, source, sourcetype,
                                   type, user, host, short, desc, version,
                                   filename, inode, notes, format, extra
  2. Dynamic  (psort -o dynamic): datetime, timestamp_desc, source, source_long,
                                   message, parser, display_name, tag, ...

Both are handled. The parser auto-detects format from column names.

Generate with:
  log2timeline.py plaso.dump disk.E01
  psort.py -o l2tcsv plaso.dump > timeline.csv       # L2T format
  psort.py -o dynamic plaso.dump > timeline.csv       # Dynamic format
"""

import os
import re
import pandas as pd

# ── Column maps ───────────────────────────────────────────────────────────────

# L2T CSV format
_L2T_MAP = {
    "filename":    "path",
    "short":       "filename",
    "desc":        "description",
    "inode":       "inode",
    "user":        "user",
    "host":        "host",
    "sourcetype":  "plaso_sourcetype",
    "format":      "plaso_format",
    "MACB":        "_macb",
    "source":      "_plaso_source",
    "type":        "_event_type",
}

# Dynamic format
_DYN_MAP = {
    "display_name": "path",
    "message":      "description",
    "source_long":  "plaso_sourcetype",
    "parser":       "plaso_format",
    "tag":          "_tag",
    "source":       "_plaso_source",
    "timestamp_desc": "_event_type",
}

# Source type → ArtifactScan source tag
_SOURCE_TAG = {
    "mft":           "plaso_mft",
    "ntfs":          "plaso_mft",
    "file:file":     "plaso_mft",
    "evt":           "plaso_evtlog",
    "evtx":          "plaso_evtlog",
    "winevt":        "plaso_evtlog",
    "prefetch":      "plaso_prefetch",
    "shimcache":     "plaso_shimcache",
    "amcache":       "plaso_amcache",
    "registry":      "plaso_registry",
    "usnjrnl":       "plaso_usn",
    "usn":           "plaso_usn",
    "lnk":           "plaso_lnk",
    "recycle":       "plaso_recycle",
    "syslog":        "plaso_syslog",
    "bash":          "plaso_bash_history",
    "selinux":       "plaso_selinux",
}

# MACB flag → timestamp column name
_MACB_MAP = {
    "M": "si_modified",
    "A": "si_accessed",
    "C": "si_changed",
    "B": "si_created",
}


def _detect_format(df: pd.DataFrame) -> str:
    """Return 'l2t' or 'dynamic' based on column names."""
    cols = set(df.columns)
    if {"date", "time", "MACB"}.issubset(cols):
        return "l2t"
    if "timestamp_desc" in cols or "display_name" in cols:
        return "dynamic"
    # Fallback: check for 'datetime' column
    if "datetime" in cols:
        return "dynamic"
    return "l2t"


def _parse_timestamp_l2t(df: pd.DataFrame) -> pd.Series:
    """Parse L2T combined date+time column to UTC datetime."""
    if "date" in df.columns and "time" in df.columns:
        combined = df["date"].astype(str).str.strip() + " " + df["time"].astype(str).str.strip()
        return pd.to_datetime(combined, utc=True, errors="coerce")
    if "datetime" in df.columns:
        return pd.to_datetime(df["datetime"], utc=True, errors="coerce")
    return pd.Series(pd.NaT, index=df.index)


def _parse_timestamp_dynamic(df: pd.DataFrame) -> pd.Series:
    """Parse dynamic format datetime column."""
    for col in ("datetime", "timestamp", "date_time"):
        if col in df.columns:
            return pd.to_datetime(df[col], utc=True, errors="coerce")
    return pd.Series(pd.NaT, index=df.index)


def _macb_timestamps(df: pd.DataFrame, ts_series: pd.Series) -> pd.DataFrame:
    """Expand MACB flags into individual timestamp columns (vectorized)."""
    if "_macb" not in df.columns:
        return df
    macb = df["_macb"].fillna("....").astype(str).str.upper()
    for flag, col in _MACB_MAP.items():
        if col not in df.columns:
            df[col] = pd.NaT
        has_flag = macb.str.contains(flag, regex=False)
        df.loc[has_flag & df[col].isna(), col] = ts_series[has_flag & df[col].isna()]
    return df


def _infer_source_tag(df: pd.DataFrame) -> pd.Series:
    """Map plaso sourcetype/format to ArtifactScan source tag (vectorized)."""
    src_col = df.get("plaso_sourcetype", pd.Series("", index=df.index)).fillna("").str.lower()
    fmt_col = df.get("plaso_format",     pd.Series("", index=df.index)).fillna("").str.lower()
    combined = (src_col + " " + fmt_col).str.strip()

    result = pd.Series("plaso", index=df.index)
    for keyword, tag in _SOURCE_TAG.items():
        mask = combined.str.contains(keyword, regex=False, na=False)
        result = result.where(~mask, tag)
    return result


def _extract_event_id(description: pd.Series) -> pd.Series:
    """Extract Windows Event ID from description text."""
    pattern = r"(?:Event ID|EventID|EvtxLog|Evt)[:\s]+(\d{3,5})"
    extracted = description.fillna("").astype(str).str.extract(pattern, expand=False)
    return pd.to_numeric(extracted, errors="coerce")


def load_plaso(path: str) -> pd.DataFrame:
    """
    Load a Plaso/log2timeline CSV export.

    Accepts either a single CSV file or a directory containing CSV files.
    Returns a unified DataFrame with the ArtifactScan canonical schema.
    """
    if os.path.isdir(path):
        parts = []
        for fname in sorted(os.listdir(path)):
            if fname.lower().endswith(".csv"):
                try:
                    parts.append(_load_single(os.path.join(path, fname)))
                except Exception:
                    pass
        if not parts:
            return pd.DataFrame()
        return pd.concat(parts, ignore_index=True)
    else:
        return _load_single(path)


def _load_single(csv_path: str) -> pd.DataFrame:
    """Load and normalize a single Plaso CSV file."""
    try:
        df = pd.read_csv(csv_path, low_memory=False, on_bad_lines="skip")
    except Exception:
        return pd.DataFrame()

    if df.empty:
        return pd.DataFrame()

    fmt = _detect_format(df)

    # ── Rename columns based on format ───────────────────────────────────────
    col_map = _L2T_MAP if fmt == "l2t" else _DYN_MAP
    df = df.rename(columns={k: v for k, v in col_map.items() if k in df.columns})

    # ── Parse primary timestamp ───────────────────────────────────────────────
    ts = _parse_timestamp_l2t(df) if fmt == "l2t" else _parse_timestamp_dynamic(df)
    df["created"]     = ts
    df["modified"]    = ts
    df["si_modified"] = ts

    # ── MACB timestamp expansion ──────────────────────────────────────────────
    if fmt == "l2t":
        df = _macb_timestamps(df, ts)

    # ── Event ID extraction ───────────────────────────────────────────────────
    if "description" in df.columns and "event_id" not in df.columns:
        df["event_id"] = _extract_event_id(df["description"])

    # ── Source tag ────────────────────────────────────────────────────────────
    df["source"] = _infer_source_tag(df)

    # ── filename / path ───────────────────────────────────────────────────────
    if "filename" not in df.columns and "path" in df.columns:
        df["filename"] = (
            df["path"].fillna("").astype(str)
            .str.replace("\\\\", "/", regex=False)
            .str.split("/").str[-1]
        )
    if "path" not in df.columns and "filename" in df.columns:
        df["path"] = df["filename"]

    # ── Standard flags ────────────────────────────────────────────────────────
    df["is_deleted"] = False
    df["is_dir"]     = False

    # ── Drop internal helper columns ──────────────────────────────────────────
    drop_cols = [c for c in df.columns if c.startswith("_")]
    df = df.drop(columns=drop_cols, errors="ignore")

    return df
