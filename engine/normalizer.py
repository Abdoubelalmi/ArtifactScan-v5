"""
engine/normalizer.py
Merges all ingestor DataFrames into a single unified artifact DataFrame.
Ensures all required columns exist with correct types.
Handles field name variants from different tool versions robustly.
"""

import pandas as pd

REQUIRED_COLUMNS = {
    # Core file system fields
    "filename":    "",
    "path":        "",
    "size":        0,
    "created":     pd.NaT,
    "modified":    pd.NaT,
    "accessed":    pd.NaT,
    # NTFS $STANDARD_INFORMATION timestamps (user-writable)
    "si_created":  pd.NaT,
    "si_modified": pd.NaT,
    "si_accessed": pd.NaT,
    "si_changed":  pd.NaT,
    # NTFS $FILE_NAME timestamps (kernel-protected)
    "fn_created":  pd.NaT,
    "fn_modified": pd.NaT,
    "fn_accessed": pd.NaT,
    "fn_changed":  pd.NaT,
    # MFTECmd-specific flags (pre-computed by EZ Tools)
    "si_less_fn":   False,
    "usec_zeros":   False,
    # Deletion and type flags
    "is_deleted":  False,
    "is_dir":      False,
    "extension":   "",
    "inode":       None,
    "source":      "unknown",
    # Event log / live agent fields
    "event_id":    None,
    "record_id":   None,
    "mime_type":    "",
    "description": "",
    "record_number": None,
    "channel":     "",
    # Process / memory fields (Volatility)
    "pid":         None,
    "ppid":        None,
    "process_name": "",
    "command":     "",
    "protection":  "",
    "run_count":   None,
    # Pipeline output columns
    "rule_flags":     None,
    "anomaly_score":  0.0,
    "classification": "",
}

TIMESTAMP_COLS = [
    "created", "modified", "accessed",
    "si_created", "si_modified", "si_accessed", "si_changed",
    "fn_created", "fn_modified", "fn_accessed", "fn_changed",
]

# Field alias map: canonical_name -> [alias list in priority order]
# Handles different tool versions, EZ Tools updates, Volatility 2 vs 3, etc.
FIELD_ALIASES = {
    "si_modified":   ["LastModified0x10","Modified0x10","SI_LastModified","SI_Modified","SIModified",
                      "LastModified","TimeStamp","timestamp","Timestamp","si_modified"],
    "si_created":    ["Created0x10","Created_SI","SICreated","SI_Created","si_created"],
    "si_accessed":   ["LastAccess0x10","Accessed0x10","SI_LastAccessed","SIAccessed","si_accessed"],
    "fn_modified":   ["LastModified0x30","Modified0x30","FNModified","FN_LastModified","fn_modified","FnModified"],
    "fn_created":    ["Created0x30","Created_FN","FNCreated","FN_Created","fn_created","FnCreated"],
    "si_less_fn":    ["SI<FN","SILessFN","SI_LessThan_FN","si_less_fn"],
    "usec_zeros":    ["uSecZeros","UsecZeros","MicrosecondsZero","usec_zeros"],
    "filename":      ["FileName","Name","ProcessName","ImageFileName","ExecutableName","filename"],
    "path":          ["ParentPath","FilePath","FullPath","Path","ImagePath","path"],
    "is_deleted":    ["Deleted","is_deleted"],
    "is_dir":        ["IsDirectory","IsDir","is_dir"],
    "extension":     ["Extension","FileExt","ext","extension"],
    "size":          ["FileSize","Size","file_size","FileLength","size"],
    "event_id":      ["EventId","EventID","event_id","EID"],
    "record_id":     ["RecordNumber","EventRecordId","record_id","RecordId"],
    "mime_type":     ["MimeType","mime_type","ContentType","FileType","content_type"],
    "record_number": ["RecordNumber","EventRecordID","RecordNum","record_id","RecordId","record_number"],
    "channel":       ["Channel","LogName","ChannelName","channel"],
    "description":   ["Description","CommandLine","EventData","Message","ExecutableInfo","MapDescription","exe_info","Disasm","Hexdump","description"],
    "pid":           ["PID","Pid","ProcessId","pid"],
    "ppid":          ["PPID","Ppid","ParentPid","ParentProcessId","ppid"],
}


def normalize(frames):
    """
    Takes a list of DataFrames (or a single DataFrame) from ingestors
    and returns a single clean unified DataFrame ready for the detection engine.

    Handles field name variants from different tool versions:
    - MFTECmd: LastModified0x10 OR Modified0x10 across versions
    - AppCompatCacheParser v1/v2: exec_time OR ExecutionFlag
    - AmcacheParser: multiple CSV format versions
    - Volatility 2 vs 3: different column casing (PID vs Pid)
    """
    if isinstance(frames, pd.DataFrame):
        if frames.empty:
            return pd.DataFrame(columns=list(REQUIRED_COLUMNS.keys()))
        df = frames.copy()
    elif frames is None or (isinstance(frames, list) and len(frames) == 0):
        return pd.DataFrame(columns=list(REQUIRED_COLUMNS.keys()))
    else:
        valid = [f for f in frames if isinstance(f, pd.DataFrame) and not f.empty]
        if not valid:
            return pd.DataFrame(columns=list(REQUIRED_COLUMNS.keys()))
        df = pd.concat(valid, ignore_index=True)

    # ── Source-specific column remapping (runs before generic alias resolution) ──
    # This ensures that per-source columns win over generic ones for their rows
    if "source" in df.columns:
        src = df["source"].fillna("").astype(str).str.lower()

        # pslist / pstree: ImageFileName → filename (per-row, not column rename)
        pslist_mask = src.str.contains(r"pslist|pstree|volatility", regex=True, na=False)
        if pslist_mask.any() and "ImageFileName" in df.columns:
            if "filename" not in df.columns:
                df["filename"] = ""
            empty_fn = df["filename"].isna() | (df["filename"].astype(str).str.strip() == "")
            fill = pslist_mask & empty_fn & df["ImageFileName"].notna()
            if fill.any():
                df.loc[fill, "filename"] = df.loc[fill, "ImageFileName"].astype(str)

        # netscan: Owner → filename, ForeignAddr:ForeignPort → path
        net_mask = src.str.contains(r"netscan|volatility_netscan", regex=True, na=False)
        if net_mask.any() and "Owner" in df.columns:
            if "filename" not in df.columns:
                df["filename"] = ""
            empty_fn = df["filename"].isna() | (df["filename"].astype(str).str.strip() == "")
            fill = net_mask & empty_fn & df["Owner"].notna()
            if fill.any():
                df.loc[fill, "filename"] = df.loc[fill, "Owner"].astype(str)
            # path = ForeignAddr:ForeignPort for network context
            if "ForeignAddr" in df.columns and "ForeignPort" in df.columns:
                if "path" not in df.columns:
                    df["path"] = ""
                empty_p = df["path"].isna() | (df["path"].astype(str).str.strip() == "")
                fill2 = net_mask & empty_p & df["ForeignAddr"].notna()
                if fill2.any():
                    df.loc[fill2, "path"] = (
                        df.loc[fill2, "ForeignAddr"].astype(str) + ":" +
                        df.loc[fill2, "ForeignPort"].astype(str)
                    )

        # malfind: Process → filename, Protection → protection
        malf_mask = src.str.contains(r"malfind|volatility_malfind", regex=True, na=False)
        if malf_mask.any() and "Process" in df.columns:
            if "filename" not in df.columns:
                df["filename"] = ""
            empty_fn = df["filename"].isna() | (df["filename"].astype(str).str.strip() == "")
            fill = malf_mask & empty_fn & df["Process"].notna()
            if fill.any():
                df.loc[fill, "filename"] = df.loc[fill, "Process"].astype(str)
            if "Protection" in df.columns and "protection" not in df.columns:
                df["protection"] = df["Protection"]

        # ldrmodules: MappedPath → path, Process → filename
        ldr_mask = src.str.contains(r"ldrmodules", regex=True, na=False)
        if ldr_mask.any():
            if "MappedPath" in df.columns:
                if "path" not in df.columns: df["path"] = ""
                empty_p = df["path"].isna() | (df["path"].astype(str).str.strip() == "")
                fill = ldr_mask & empty_p & df["MappedPath"].notna()
                if fill.any():
                    df.loc[fill, "path"] = df.loc[fill, "MappedPath"].astype(str)
            if "Process" in df.columns:
                if "filename" not in df.columns: df["filename"] = ""
                empty_fn = df["filename"].isna() | (df["filename"].astype(str).str.strip() == "")
                fill = ldr_mask & empty_fn & df["Process"].notna()
                if fill.any():
                    df.loc[fill, "filename"] = df.loc[fill, "Process"].astype(str)

        # registry (regedit/recmd): KeyPath → path, ValueName → filename, ValueData → description
        reg_mask = src.str.contains(r"registry|hive|regedit|regcmd|recmd|reg", regex=True, na=False)
        if reg_mask.any():
            if "KeyPath" in df.columns:
                if "path" not in df.columns: df["path"] = ""
                empty_p = df["path"].isna() | (df["path"].astype(str).str.strip() == "")
                fill = reg_mask & empty_p & df["KeyPath"].notna()
                if fill.any():
                    df.loc[fill, "path"] = df.loc[fill, "KeyPath"].astype(str)
            if "ValueName" in df.columns:
                if "filename" not in df.columns: df["filename"] = ""
                empty_fn = df["filename"].isna() | (df["filename"].astype(str).str.strip() == "")
                fill = reg_mask & empty_fn & df["ValueName"].notna()
                if fill.any():
                    df.loc[fill, "filename"] = df.loc[fill, "ValueName"].astype(str)
            if "ValueData" in df.columns:
                if "description" not in df.columns: df["description"] = ""
                empty_d = df["description"].isna() | (df["description"].astype(str).str.strip() == "")
                fill = reg_mask & empty_d & df["ValueData"].notna()
                if fill.any():
                    df.loc[fill, "description"] = df.loc[fill, "ValueData"].astype(str)
            # Also use LastWriteTimestamp as modified for reg rows
            if "LastWriteTimestamp" in df.columns:
                if "modified" not in df.columns: df["modified"] = pd.NaT
                reg_ts = pd.to_datetime(df.loc[reg_mask, "LastWriteTimestamp"], utc=True, errors="coerce")
                df.loc[reg_mask, "si_modified"] = reg_ts.astype(object)

        # usn journal: TimeStamp → si_modified (must run before generic alias resolution)
        usn_mask = src.str.contains(r"mftecmd|usn", regex=True, na=False)
        if usn_mask.any() and "TimeStamp" in df.columns:
            if "si_modified" not in df.columns:
                df["si_modified"] = pd.NaT
            empty_sm = df["si_modified"].isna()
            usn_ts = pd.to_datetime(df.loc[usn_mask & empty_sm, "TimeStamp"], utc=True, errors="coerce")
            fill = usn_mask & empty_sm & usn_ts.notna()
            if fill.any():
                df.loc[fill, "si_modified"] = usn_ts[fill].values

        # shimcache: Path → path, Executed → description
        shim_mask = src.str.contains(r"shimcache|appcompat", regex=True, na=False)
        if shim_mask.any() and "Path" in df.columns:
            if "path" not in df.columns: df["path"] = ""
            empty_p = df["path"].isna() | (df["path"].astype(str).str.strip() == "")
            fill = shim_mask & empty_p & df["Path"].notna()
            if fill.any():
                df.loc[fill, "path"] = df.loc[fill, "Path"].astype(str)
            # Extract filename from shimcache Path
            import os as _os
            if "filename" not in df.columns: df["filename"] = ""
            empty_fn = df["filename"].isna() | (df["filename"].astype(str).str.strip() == "")
            fill2 = shim_mask & empty_fn & df["Path"].notna()
            if fill2.any():
                df.loc[fill2, "filename"] = df.loc[fill2, "Path"].apply(
                    lambda x: _os.path.basename(str(x)).lower() if pd.notna(x) else "")

    # Resolve field aliases: map alternate column names to canonical names
    # If canonical column already exists but has empty values, fill from aliases
    for canonical, aliases in FIELD_ALIASES.items():
        if canonical in df.columns:
            # Fill empty values in canonical column from aliases (handles concat of mixed sources)
            for alias in aliases:
                if alias in df.columns and alias != canonical:
                    mask = df[canonical].isna() | (df[canonical].astype(str).str.strip().isin(["", "nan", "NaT", "nat"]))
                    # Only fill rows where the alias actually has a non-null value
                    alias_has_val = df[alias].notna() & (df[alias].astype(str).str.strip() != "")
                    fill_mask = mask & alias_has_val
                    if fill_mask.any():
                        fill_vals = df.loc[fill_mask, alias]
                        # Type-safe assignment: match dtype of canonical column
                        if pd.api.types.is_numeric_dtype(df[canonical].dtype):
                            fill_vals = pd.to_numeric(fill_vals, errors="coerce")
                        else:
                            fill_vals = fill_vals.astype(str).where(~fill_vals.isna(), other="")
                        df.loc[fill_mask, canonical] = fill_vals
            continue
        for alias in aliases:
            if alias in df.columns:
                df[canonical] = df[alias]
                break

    # For EVTX rows: map TimeCreated to modified so IC6 can find event timestamps
    if "TimeCreated" in df.columns:
        tc = pd.to_datetime(df["TimeCreated"], utc=True, errors="coerce")
        src_col = df.get("source", pd.Series("", index=df.index)).fillna("")
        evtx_mask = src_col.str.contains("evtx|evtxecmd|event|plaso", case=False, na=False)
        if "modified" not in df.columns:
            df["modified"] = pd.NaT
        mod_empty = df["modified"].isna()
        fill_tc = evtx_mask & mod_empty & tc.notna()
        if fill_tc.any():
            tc_vals = tc[fill_tc]
            # Ensure tz-aware assignment into existing modified column
            if "modified" in df.columns and hasattr(df["modified"].dtype, "tz") and df["modified"].dtype.tz is None:
                tc_vals = tc_vals.dt.tz_localize(None)
            df.loc[fill_tc, "modified"] = tc_vals.values

    # InUse -> is_deleted inversion (MFTECmd uses InUse=True for live files)
    if "InUse" in df.columns and "is_deleted" not in df.columns:
        df["is_deleted"] = ~df["InUse"].astype(str).str.strip().str.upper().isin(
            {"TRUE", "1", "YES", "Y", "T"}
        )

    # Add missing columns with defaults
    for col, default in REQUIRED_COLUMNS.items():
        if col not in df.columns:
            df[col] = default

    # Normalize boolean columns: handle TRUE/FALSE/1/0/yes/no strings
    for bool_col in ("si_less_fn", "usec_zeros", "is_deleted", "is_dir"):
        if bool_col in df.columns:
            col = df[bool_col]
            if col.dtype != bool:
                df[bool_col] = (
                    col.astype(str).str.strip().str.upper()
                    .isin({"TRUE", "1", "YES", "Y", "T"})
                )

    # Ensure all timestamp columns are UTC datetime
    for col in TIMESTAMP_COLS:
        if col in df.columns:
            df[col] = pd.to_datetime(df[col], utc=True, errors="coerce")

    # Fill missing created/modified/accessed from si_* if available
    for base, si in [("created","si_created"),("modified","si_modified"),("accessed","si_accessed")]:
        mask = df[base].isna() & df[si].notna()
        df.loc[mask, base] = df.loc[mask, si]

    # Initialize rule_flags as empty list per row
    df["rule_flags"] = [[] for _ in range(len(df))]

    # Clean up string columns
    df["filename"]       = df["filename"].fillna("").astype(str)
    df["path"]           = df["path"].fillna("").astype(str)
    df["source"]         = df["source"].fillna("unknown").astype(str)
    df["is_deleted"]     = df["is_deleted"].fillna(False).astype(bool)
    df["is_dir"]         = df["is_dir"].fillna(False).astype(bool)
    df["anomaly_score"]  = 0.0
    df["classification"] = ""

    # Ensure numeric columns are proper dtype
    for num_col in ("size","pid","ppid","run_count","anomaly_score"):
        if num_col in df.columns:
            df[num_col] = pd.to_numeric(df[num_col], errors="coerce").fillna(0)

    # Drop fully empty rows
    df = df.dropna(subset=["filename","path"], how="all")
    df = df.reset_index(drop=True)

    return df
