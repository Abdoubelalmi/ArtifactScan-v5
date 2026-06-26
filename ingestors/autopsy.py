"""
ingestors/autopsy.py
Parses Autopsy CSV exports (File → Export to CSV in Autopsy).
Normalizes to the unified artifact schema.
"""

import os

import pandas as pd

# Autopsy 4.x exports different column names depending on version and export type
# This map handles all known variants
COLUMN_MAP = {
    # Standard file system result columns
    "Name":              "filename",
    "File Name":         "filename",
    "Parent Path":       "path",
    "Parent File Path":  "path",
    "Created Time":      "created",
    "Date Created":      "created",
    "Modified Time":     "modified",
    "Date Modified":     "modified",
    "Accessed Time":     "accessed",
    "Date Accessed":     "accessed",
    "Changed Time":      "si_changed",
    "Date Changed":      "si_changed",
    "Size":              "size",
    "File Size":         "size",
    "Deleted":           "is_deleted",
    "Known":             "_known",
    "MIME Type":         "_mime",
    "MD5":               "_md5",
    "SHA-256":           "_sha256",
    "Type":              "_type",
    "Dir Type":          "_dir_type",
    "Meta Addr":         "inode",
    "Flags":             "_flags",
    # FTK Imager CSV export variant
    "File Name/Path":    "path",
    "Date/Time - Created":  "created",
    "Date/Time - Modified": "modified",
    "Date/Time - Accessed": "accessed",
    # log2timeline/Plaso L2T CSV variant (when used as autopsy input)
    "timestamp":         "created",
    "filename":          "filename",
    "sourcetype":        "_type",

    # ── MFTECmd ($MFT output) ─────────────────────────────────────────────
    # $STANDARD_INFORMATION timestamps (user-modifiable, timestomp target)
    "SI_Created0x10":      "si_created",
    "SI_Modified0x10":     "si_modified",
    "SI_Accessed0x10":     "si_accessed",
    "SI_Changed0x10":      "si_changed",
    "SI Created (UTC)":    "si_created",
    "SI Modified (UTC)":   "si_modified",
    "SI Accessed (UTC)":   "si_accessed",
    "SI Changed (UTC)":    "si_changed",
    # $FILE_NAME timestamps (kernel-protected — cannot be changed via API)
    "FN_Created0x30":      "fn_created",
    "FN_Modified0x30":     "fn_modified",
    "FN_Accessed0x30":     "fn_accessed",
    "FN_Changed0x30":      "fn_changed",
    "FN Created (UTC)":    "fn_created",
    "FN Modified (UTC)":   "fn_modified",
    "FN Accessed (UTC)":   "fn_accessed",
    "FN Changed (UTC)":    "fn_changed",
    # MFTECmd pre-computed anti-forensic indicators
    "uSecZeros":           "usec_zeros",   # True = nanoseconds=0 = timestomp tool signature
    "SILessFN":            "si_less_fn",   # True = SI < FN = file was timestomped
    "Timestomped":         "si_less_fn",   # alternate column name
    "HasAds":              "has_ads",      # Alternate Data Streams present
    "IsAds":               "_is_ads",
    # MFTECmd identity columns
    "FileName":            "filename",
    "ParentPathFull":      "path",
    "FileSize":            "size",
    "EntryNumber":         "inode",
    "InUse":               "_inuse",
    "IsDeleted":           "is_deleted",
    "IsDirectory":         "_is_dir",
    "SHA1":                "_sha1",
    "Extension":           "_extension",
    "ReferenceCount":      "_refcount",
    # ── PECmd (Prefetch output) ───────────────────────────────────────────
    "ExecutableName":      "filename",     # The executable that was prefetched
    "SourceFilename":      "pf_source",    # The .pf file path
    "SourceCreated":       "pf_created",
    "SourceModified":      "modified",
    "SourceAccessed":      "accessed",
    "LastRun":             "last_run",
    "RunCount":            "run_count",
    "PreviousRun0":        "prev_run_0",
    "PreviousRun1":        "prev_run_1",
    "PreviousRun2":        "prev_run_2",
    "PreviousRun3":        "prev_run_3",
    "Hash":                "pf_hash",
    # ── AppCompatCacheParser (Shimcache output) ───────────────────────────
    "Path":                "path",         # Full path of executable
    "LastModified":        "modified",
    "Executed":            "executed",     # True/False/blank
    "CacheIndex":          "cache_index",
    "ControlSet":          "_controlset",
    # ── AmcacheParser output ──────────────────────────────────────────────
    "FullPath":            "path",
    "Name":                "filename",
    "FileEntryDate":       "created",
    "SHA-1":               "_sha1",
    "SizeInBytes":         "size",
    "CompileTime":         "compile_time",
    "BinFileVersion":      "_bin_version",
    "FileKeyLastWriteTimestamp": "modified",
    "ProgramName":         "description",
    "Publisher":           "_publisher",
    # ── EvtxECmd output ───────────────────────────────────────────────────
    "TimeCreated":         "created",
    "EventId":             "event_id",
    "RecordNumber":        "record_id",    # Critical for IC13 (log record gap)
    "Channel":             "channel",
    "Provider":            "provider",
    "Level":               "_level",
    "Computer":            "_computer",
    "UserName":            "_username",
    "MapDescription":      "description", # Human-readable event meaning!
    "ExecutableInfo":      "exe_info",    # Process that generated event
    "HiddenRecord":        "_hidden",
    # ── LECmd (LNK files) ────────────────────────────────────────────────
    "TargetCreated":       "si_created",
    "TargetModified":      "si_modified",
    "TargetAccessed":      "si_accessed",
    "TargetFileSize":      "size",
    "LocalPath":           "path",
    "NetworkShareName":    "_share",
    "WorkingDirectory":    "_working_dir",
    "Arguments":           "_arguments",
    "RunAsAdmin":          "_run_as_admin",
    # ── JLECmd (Jump Lists) ───────────────────────────────────────────────
    "TargetIDAbsolutePath":"path",
    "LastModified":        "modified",
    "AccessCount":         "run_count",
    # ── RBCmd (Recycle Bin) ───────────────────────────────────────────────
    "FileSize":            "size",
    "FileName":            "filename",
    "DeletedOn":           "modified",
    "SourceName":          "_source_name",
}


def _detect_ez_source(df: pd.DataFrame, filepath: str) -> str:
    """Detect which EZ Tool produced this CSV by examining filename and columns."""
    fname = os.path.basename(filepath).lower()
    cols  = set(df.columns)

    if "SI_Modified0x10" in cols or "FN_Modified0x30" in cols or "SI Modified (UTC)" in cols:
        return "mftecmd"
    if "SI_Created0x10" in cols or "FN_Created0x30" in cols:
        return "mftecmd"
    if "SILessFN" in cols or "uSecZeros" in cols:
        return "mftecmd"
    if "ExecutableName" in cols and "RunCount" in cols:
        return "prefetch"   # PECmd
    if "ControlSet" in cols and "CacheIndex" in cols:
        return "shimcache"  # AppCompatCacheParser
    if "FileEntryDate" in cols or ("FullPath" in cols and "SHA-1" in cols):
        return "amcache"    # AmcacheParser
    if "TimeCreated" in cols and "EventId" in cols:
        return "evtx"       # EvtxECmd
    if "RecordNumber" in cols and "Channel" in cols:
        return "evtx"
    if "TargetCreated" in cols and "LocalPath" in cols:
        return "lnk"        # LECmd
    if "mftecmd" in fname or "_mft_" in fname:
        return "mftecmd"
    if "pecmd" in fname or "prefetch" in fname:
        return "prefetch"
    if "appcompat" in fname or "shimcache" in fname:
        return "shimcache"
    if "amcache" in fname:
        return "amcache"
    if "evtxecmd" in fname or "evtx" in fname:
        return "evtx"
    return "autopsy"


def load_autopsy(csv_path: str) -> pd.DataFrame:
    """
    Load any EZ Tools or Autopsy CSV export and normalize to unified schema.
    Accepts a single CSV file OR a directory containing multiple CSV files.
    Auto-detects the source tool from column headers and filename.
    """
    import glob as _glob
    # Handle directory — load all CSV files inside it
    if os.path.isdir(csv_path):
        csv_files = sorted(_glob.glob(os.path.join(csv_path, "*.csv")))
        csv_files += sorted(_glob.glob(os.path.join(csv_path, "*.CSV")))
        if not csv_files:
            print(f"[autopsy] No CSV files found in: {csv_path}")
            return pd.DataFrame()
        frames = [load_autopsy(fp) for fp in csv_files]
        frames = [f for f in frames if not f.empty]
        return pd.concat(frames, ignore_index=True) if frames else pd.DataFrame()
    try:
        df = pd.read_csv(csv_path, low_memory=False)
    except Exception as e:
        print(f"[autopsy] Failed to read {csv_path}: {e}")
        return pd.DataFrame()

    if df.empty:
        return df

    # Detect source tool
    source = _detect_ez_source(df, csv_path)

    # Rename columns using the unified map
    rename = {k: v for k, v in COLUMN_MAP.items() if k in df.columns}
    df = df.rename(columns=rename)

    # ── Parse ALL timestamp columns ────────────────────────────────────────
    ts_cols = ["created", "modified", "accessed", "si_changed",
               "si_created", "si_modified", "si_accessed",
               "fn_created", "fn_modified", "fn_accessed", "fn_changed",
               "last_run", "prev_run_0", "prev_run_1", "prev_run_2",
               "prev_run_3", "pf_created", "compile_time"]
    for col in ts_cols:
        if col in df.columns:
            df[col] = pd.to_datetime(df[col], utc=True, errors="coerce")

    # ── Boolean columns ────────────────────────────────────────────────────
    for col in ("is_deleted", "has_ads", "usec_zeros", "si_less_fn",
                "_is_dir", "_inuse", "_hidden", "_run_as_admin", "executed"):
        if col in df.columns:
            df[col] = df[col].astype(str).str.strip().str.lower().isin(
                ["true", "yes", "y", "1"]
            )
        else:
            df[col] = False

    # ── Numeric columns ────────────────────────────────────────────────────
    for col in ("size", "run_count", "record_id", "event_id",
                "cache_index", "_refcount"):
        if col in df.columns:
            df[col] = pd.to_numeric(df[col], errors="coerce")

    # ── Source-specific fixes ──────────────────────────────────────────────
    if source == "mftecmd":
        # MFTECmd: build full path from ParentPathFull + FileName
        if "path" in df.columns and "filename" in df.columns:
            df["path"] = (
                df["path"].fillna("").str.rstrip("/\\") + "/" +
                df["filename"].fillna("")
            ).str.lower().str.replace("\\", "/", regex=False)
        # Use si_less_fn to directly populate si_modified/fn_modified if needed
        # MFTECmd pre-computed: if si_less_fn=True AND si_modified is present,
        # IC4 will fire. Nothing extra needed.

    elif source in ("prefetch", "pecmd"):
        # PECmd: ExecutableName → filename, add .exe suffix check
        # Also: create an artificial "modified" from LastRun for IC2 detection
        if "last_run" in df.columns and "modified" not in df.columns:
            df["modified"] = df["last_run"]
        if "filename" in df.columns:
            # Strip hash from prefetch filename for IC comparison
            import re as _re
            df["filename"] = (df["filename"].fillna("")
                              .str.lower()
                              .apply(lambda x: _re.sub(r"-[A-F0-9]{8}$", "", x.replace(".pf", ""))))

    elif source == "shimcache":
        # AppCompatCacheParser: Path → extract filename
        if "path" in df.columns and "filename" not in df.columns:
            df["filename"] = df["path"].fillna("").apply(
                lambda p: p.replace("\\", "/").split("/")[-1].lower()
            )

    elif source == "amcache":
        # AmcacheParser: FullPath → split to path+filename
        if "path" in df.columns and "filename" not in df.columns:
            df["filename"] = df["path"].fillna("").apply(
                lambda p: p.replace("\\", "/").split("/")[-1].lower()
            )

    elif source == "evtx":
        # EvtxECmd: TimeCreated → created, EventId for IC detection
        # RecordNumber critical for IC13 (log gap detection)
        pass

    elif source == "lnk":
        # LECmd: LNK target path shows recently accessed files
        pass

    else:
        # Standard Autopsy CSV
        if "path" in df.columns and "filename" in df.columns:
            df["path"] = (
                df["path"].fillna("").str.rstrip("/\\") + "/" +
                df["filename"].fillna("")
            ).str.lower().str.replace("\\", "/", regex=False)

    # ── Fill missing required columns ──────────────────────────────────────
    if "is_deleted" not in df.columns:
        df["is_deleted"] = False
    if "filename" not in df.columns:
        df["filename"] = ""
    if "path" not in df.columns:
        df["path"] = df["filename"].fillna("").str.lower()

    # ── Map generic timestamps to SI if not already set ────────────────────
    for si_col, gen_col in [("si_created", "created"), ("si_modified", "modified"),
                             ("si_accessed", "accessed")]:
        if si_col not in df.columns or df[si_col].isna().all():
            if gen_col in df.columns:
                df[si_col] = df[gen_col]
            else:
                df[si_col] = pd.NaT

    # Fill FN columns if missing
    for fn_col in ("fn_created", "fn_modified", "fn_accessed", "fn_changed"):
        if fn_col not in df.columns:
            df[fn_col] = pd.NaT

    df["source"] = source
    return df
