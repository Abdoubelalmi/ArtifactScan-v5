"""
engine/rules_static.py
ArtifactScan — Complete Static Detection Engine
32 rules covering all MITRE ATT&CK Defense Evasion techniques
detectable from forensic artifacts.

MITRE ATT&CK coverage map:
  T1070.001 Clear Windows Event Logs      → L1
  T1070.002 Clear Linux Logs              → L2
  T1070.003 Clear Command History         → L2
  T1070.004 File Deletion                 → E1, S1
  T1070.006 Timestomping                  → T1, T2, T3
  T1036.003 Rename System Utilities       → E2
  T1036.005 Match Legit Name/Location     → E2
  T1218     Signed Binary Proxy (LOLBAS)  → E4
  T1027.002 Software Packing              → O1
  T1027.004 Compile After Delivery        → O2
  T1027.010 Command Obfuscation           → O3
  T1490     Inhibit System Recovery       → S3
  T1564.001 Hidden Files                  → S4
  T1564.004 NTFS ADS                      → S2
  T1562.001 Disable Security Tools        → X1
  T1562.002 Disable Event Logging         → X2
  T1197     BITS Jobs                     → B1
  T1134.004 Parent PID Spoofing           → E3
  T1548.001 Setuid/Setgid                 → A1
  T1548.002 UAC Bypass                    → A2
  T1112     Modify Registry               → R1
  T1222     File Permission Modification  → F1
  T1006     Direct Volume Access          → V1
  T1553.004 Install Root Certificate      → C1

Techniques not detectable from static artifacts alone
(handled by dynamic agents — etw_agent.py / ebpf_agent.py):
  T1055     Process Injection             → D3 (live memory)
  T1134.001 Token Impersonation           → live memory only
  T1622     Debugger Evasion              → sandbox/behavioral only
  T1140     Deobfuscate/Decode            → runtime only
"""

import re
import os
import re
import datetime
import warnings
import pandas as pd
warnings.filterwarnings('ignore', message='This pattern is interpreted')
import numpy as np

try:
    from scipy import stats
    SCIPY_OK = True
except ImportError:
    SCIPY_OK = False


# ══════════════════════════════════════════════════════════════════════════════
# CONSTANTS
# ══════════════════════════════════════════════════════════════════════════════
TIMESTOMP_SEC     = 3600
SEQ_MIN_DELTA     = 86400  # 24 hours — legitimate copies happen in seconds
CLUSTER_ZSCORE    = 3.0
ENTROPY_THRESHOLD = 7.2
USN_SIGMA         = 3.0

LEGIT_WIN_PATHS = {
    "svchost.exe":    ["c:/windows/system32","c:/windows/syswow64"],
    "lsass.exe":      ["c:/windows/system32"],
    "csrss.exe":      ["c:/windows/system32"],
    "wininit.exe":    ["c:/windows/system32"],
    "services.exe":   ["c:/windows/system32"],
    "winlogon.exe":   ["c:/windows/system32"],
    "explorer.exe":   ["c:/windows"],
    "taskhostw.exe":  ["c:/windows/system32"],
    "spoolsv.exe":    ["c:/windows/system32"],
    "conhost.exe":    ["c:/windows/system32"],
    "dllhost.exe":    ["c:/windows/system32"],
    "rundll32.exe":   ["c:/windows/system32","c:/windows/syswow64"],
    "regsvr32.exe":   ["c:/windows/system32","c:/windows/syswow64"],
    "msiexec.exe":    ["c:/windows/system32"],
    "powershell.exe": ["c:/windows/system32/windowspowershell"],
    "cmd.exe":        ["c:/windows/system32"],
    "wscript.exe":    ["c:/windows/system32"],
    "cscript.exe":    ["c:/windows/system32"],
    "mshta.exe":      ["c:/windows/system32"],
    "certutil.exe":   ["c:/windows/system32"],
    "bitsadmin.exe":  ["c:/windows/system32"],
    "wmic.exe":       ["c:/windows/system32/wbem"],
    "mmc.exe":        ["c:/windows/system32"],
    "sc.exe":         ["c:/windows/system32"],
    "reg.exe":        ["c:/windows/system32"],
    "net.exe":        ["c:/windows/system32"],
    "whoami.exe":     ["c:/windows/system32"],
    "nltest.exe":     ["c:/windows/system32"],
}

BAD_CHAINS = {
    ("winword.exe","cmd.exe"), ("winword.exe","powershell.exe"),
    ("winword.exe","wscript.exe"), ("winword.exe","mshta.exe"),
    ("excel.exe","cmd.exe"), ("excel.exe","powershell.exe"),
    ("excel.exe","wscript.exe"), ("excel.exe","mshta.exe"),
    ("powerpnt.exe","cmd.exe"), ("powerpnt.exe","powershell.exe"),
    ("outlook.exe","cmd.exe"), ("outlook.exe","powershell.exe"),
    ("iexplore.exe","cmd.exe"), ("iexplore.exe","powershell.exe"),
    ("chrome.exe","powershell.exe"), ("firefox.exe","powershell.exe"),
    ("acrord32.exe","powershell.exe"), ("acrord32.exe","cmd.exe"),
    ("mshta.exe","powershell.exe"), ("mshta.exe","cmd.exe"),
    ("wscript.exe","powershell.exe"), ("wscript.exe","cmd.exe"),
    ("cscript.exe","powershell.exe"), ("cscript.exe","cmd.exe"),
    ("regsvr32.exe","powershell.exe"), ("regsvr32.exe","cmd.exe"),
    ("rundll32.exe","powershell.exe"), ("rundll32.exe","cmd.exe"),
    ("svchost.exe","powershell.exe"), ("svchost.exe","cmd.exe"),
    ("msiexec.exe","powershell.exe"), ("msiexec.exe","cmd.exe"),
    ("wmiprvse.exe","powershell.exe"), ("wmiprvse.exe","cmd.exe"),
    ("taskeng.exe","powershell.exe"),
    ("searchprotocolhost.exe","powershell.exe"),
    ("dllhost.exe","powershell.exe"),
    # Additional chains confirmed from real-world LOLBAS testing
    ("ftp.exe","cmd.exe"), ("ftp.exe","powershell.exe"),
    ("python.exe","cmd.exe"), ("python27.exe","cmd.exe"),
    ("sqlservr.exe","cmd.exe"), ("sqlservr.exe","powershell.exe"),
    ("w3wp.exe","cmd.exe"), ("w3wp.exe","powershell.exe"),
}

LOLBAS_BINS = {
    "certutil.exe","bitsadmin.exe","mshta.exe","regsvr32.exe",
    "rundll32.exe","wscript.exe","cscript.exe","msiexec.exe",
    "wmic.exe","at.exe","schtasks.exe","forfiles.exe","pcalua.exe",
    "installutil.exe","regasm.exe","regsvcs.exe","xwizard.exe",
    "diskshadow.exe","esentutl.exe","expand.exe","extrac32.exe",
    "findstr.exe","hh.exe","makecab.exe","mavinject.exe",
    "msbuild.exe","msdt.exe","nltest.exe","odbcconf.exe",
    "replace.exe","rpcping.exe","sfc.exe","dnscmd.exe",
    # Additional LOLBAS confirmed from real-world testing
    "ftp.exe",       # ftp.exe -> cmd.exe privilege escalation (winpwnage)
    "python.exe",    # python used as LOLBAS for UAC bypass / exec
    "python27.exe",  # Python 2.7 variant
    "finger.exe",    # finger.exe data exfiltration
    "desktopimgdownldr.exe",  # download arbitrary files
    "ieexec.exe",    # execute arbitrary code
}

SECURITY_TOOLS = [
    "defender","malwarebytes","avast","avg","kaspersky",
    "mcafee","symantec","norton","bitdefender","eset",
    "crowdstrike","cylance","carbonblack","sentinelone",
    "tanium","sophos","trend","auditd","osquery",
    "sysmon","elastic","splunk","wazuh","velociraptor",
]

UAC_BYPASS_KEYS = [
    r"software\classes\ms-settings\shell\open\command",
    r"software\classes\mscfile\shell\open\command",
    r"software\microsoft\windows nt\currentversion\image file execution options",
    r"environment\comspec",
]


# ══════════════════════════════════════════════════════════════════════════════
# HELPERS — defensive, never raise outside caller
# ══════════════════════════════════════════════════════════════════════════════

def _flag(df, mask, tag):
    """Append tag to rule_flags for matching rows. Idempotent (no duplicate tags)."""
    try:
        if not hasattr(mask, "fillna"):
            mask = pd.Series(mask, index=df.index)
        boolmask = mask.fillna(False).astype(bool)
        for idx in df.index[boolmask]:
            flags = df.at[idx, "rule_flags"]
            if isinstance(flags, list):
                if tag not in flags:
                    flags.append(tag)
            else:
                df.at[idx, "rule_flags"] = [tag]
    except Exception:
        pass
    return df

def _col(df, name, default=""):
    """Return column or Series of default values if absent."""
    if name in df.columns:
        col = df[name]
        if isinstance(default, str):
            return col.fillna(default)
        return col
    if isinstance(default, bool):
        return pd.Series(default, index=df.index)
    if isinstance(default, pd.Series):
        return default
    return pd.Series(default, index=df.index)

def _has(df, *cols):
    return all(c in df.columns for c in cols)

def _norm(p):
    if pd.isna(p) or p is None:
        return ""
    return str(p).lower().replace("\\", "/").strip()

def _src(df, pattern):
    return _col(df, "source").str.contains(pattern, case=False, na=False, regex=True)

def _delta_sec(a, b):
    try:
        return (a - b).abs().dt.total_seconds()
    except Exception:
        return pd.Series(0.0, index=a.index)

def _fname(df): return _col(df, "filename").str.lower()
def _path(df):  return _col(df, "path").str.lower()
def _desc(df):  return _col(df, "description").str.lower()


# ══════════════════════════════════════════════════════════════════════════════
# T — TIMESTAMP MANIPULATION  T1070.006
# ══════════════════════════════════════════════════════════════════════════════

def rule_T1_si_fn_mismatch(df):
    """$SI vs $FN timestamp mismatch = timestomping. Vista+ only. Conf: 0.90

    Uses uSecZeros as primary indicator on Vista+ (high-res timestamps).
    SYS_PATHS excludes all Windows system and common software install directories.
    Also excludes known software app directories under Users/ (Firefox, Python etc.)
    to prevent FPs on legitimate software extracted to user-writable paths.
    """
    if not _has(df, "si_modified", "fn_modified"):
        return df

    # Auto-detect XP (1-second precision)
    if "usec_zeros" in df.columns:
        usec_col = _col(df, "usec_zeros", False).fillna(False).astype(bool)
        mft_rows = df["source"].str.contains("mftecmd|mft", case=False, na=False)
        total_mft = mft_rows.sum()
        if total_mft > 100:
            usec_ratio = usec_col[mft_rows].sum() / total_mft
            if usec_ratio > 0.40:
                return df  # Windows XP
        usec = usec_col
    else:
        usec = pd.Series(False, index=df.index)

    SYS_PATHS = (
        "/windows/", "\\windows\\",
        "/winnt/", "\\winnt\\",
        "/program files", "\\program files",
        "/system volume", "\\system volume",
    )
    # Known software app directories under Users/ (legitimate compiled binaries)
    APP_DIRS = (
        "python", "firefox", "chrome", "tor browser", "appdata\\local\\google",
        "appdata/local/google", "mozilla", "java", "jre", "jdk",
        "appdata\\roaming\\mozilla", "appdata/roaming/mozilla",
        "adobe", "vlc", "itunes", "skype", "dropbox", "onedrive",
        "appdata\\local\\microsoft\\windowsapps",
        "xampp","apache","mysql","filezilla","php","wamp","nginx",
        "program files\\oracle","vboxservice","virtualbox",
    )
    path_series = _path(df).str.lower()
    in_system = pd.Series(False, index=df.index)
    for w in SYS_PATHS:
        in_system = in_system | path_series.str.contains(w.lower(), na=False, regex=False)
    in_app = pd.Series(False, index=df.index)
    for w in APP_DIRS:
        in_app = in_app | path_series.str.contains(w.lower(), na=False, regex=False)

    valid   = df["si_modified"].notna() & df["fn_modified"].notna()
    not_dir = ~_col(df, "is_dir", False).fillna(False)
    delta   = _delta_sec(df["si_modified"], df["fn_modified"])
    has_delta = delta > TIMESTOMP_SEC

    # Flag: usec_zeros=True (tool-set) NOT in system or known-app paths
    df = _flag(df, valid & not_dir & usec & has_delta & ~in_system & ~in_app,
               "T1:timestomp_SI_FN")
    # Flag: large delta in user paths (suspicious even without usec_zeros)
    # Only user paths, only executables, not known-app directories
    user_path = path_series.str.contains(r"/users/|\\users\\", na=False, regex=True)
    is_exec = _fname(df).str.lower().str.contains(
        r"\.exe$|\.dll$|\.sys$|\.bat$|\.ps1$|\.vbs$|\.js$", na=False, regex=True)
    df = _flag(df,
               valid & not_dir & user_path & ~in_app & ~in_system & has_delta & ~usec & is_exec,
               "T1:timestomp_SI_FN")
    return df

def rule_T2_sequence_violation(df):
    """Created > Modified = physically impossible for user-created files. Conf: 0.88

    IMPORTANT: On ALL Windows versions (XP through 11), system files have:
      Created = installation date (when you installed Windows)
      Modified = compile date (when Microsoft built the file, years earlier)
    So Created > Modified is NORMAL for any Windows system path.
    This rule is ONLY meaningful for files in user paths:
    Users/, Desktop/, Downloads/, Documents/, AppData/, Temp/
    Windows XP images: fully suppressed (1-second precision).
    """
    if not _has(df, "si_created"):
        return df
    ntfs_mask = df["source"].str.contains("mftecmd|mft_parser", case=False, na=False)

    # Auto-detect Windows XP — suppress entirely
    if "usec_zeros" in df.columns:
        usec_col = _col(df, "usec_zeros", False).fillna(False).astype(bool)
        total_mft = ntfs_mask.sum()
        if total_mft > 100:
            usec_ratio = usec_col[ntfs_mask].sum() / total_mft
            if usec_ratio > 0.40:
                return df  # Windows XP: suppress

    # Only flag USER paths — system paths always have Created > Modified (compiled before install)
    USER_PATHS = (
        "/users/", "\\users\\",
        "/desktop/", "\\desktop\\",
        "/downloads/", "\\downloads\\",
        "/documents/", "\\documents\\",
        "/appdata/", "\\appdata\\",
        "/temp/", "\\temp\\",
        "/tmp/", "\\tmp\\",
    )
    path_series = _path(df).str.lower()
    in_user_path = pd.Series(False, index=df.index)
    for w in USER_PATHS:
        in_user_path = in_user_path | path_series.str.contains(w.lower(), na=False, regex=False)

    for col, tag in [("si_modified","T2:created_after_modified"),
                     ("si_accessed","T2:created_after_accessed")]:
        if _has(df, col):
            v = df["si_created"].notna() & df[col].notna() & ntfs_mask & in_user_path
            d = _delta_sec(df["si_created"], df[col])
            df = _flag(df, v & (df["si_created"] > df[col]) & (d > SEQ_MIN_DELTA), tag)
    return df

def rule_T3_timestamp_clustering(df):
    """Bulk timestomp cluster + impossible years. Requires scipy. Conf: 0.75

    Excludes Windows Update / Service Pack installer clusters: when the
    majority of a Z-score cluster consists of KB*.EXE installers or files
    in system32 paths, the cluster is a legitimate update session, not
    timestomping. Timestomping clusters are characterised by non-system
    paths or executable filenames that are not Windows Update installers.
    """
    if not _has(df, "si_modified"):
        return df
    not_dir = ~_col(df, "is_dir", False).fillna(False)
    # Exclude memory sources: process start times cluster at boot — not timestomping
    not_pslist = ~df.get("source", pd.Series("", index=df.index)).fillna("").str.contains(
        r"pslist|pstree|volatility_ps", case=False, regex=True)
    # Exclude NTFS metadata files: always have unusual timestamps, not user-created
    NTFS_META = {"$mft","$mftmirr","$logfile","$volume","$attrdef","$bitmap",
                 "$boot","$badclus","$secure","$upcase","$extend","$quota",
                 "$objid","$reparse","$usnjrnl","$i30","$index_allocation"}
    not_ntfs_meta = ~_fname(df).str.lower().isin(NTFS_META)
    valid = df["si_modified"].notna() & not_dir & not_pslist & not_ntfs_meta
    vrows = df[valid]
    if SCIPY_OK and len(vrows) >= 30:
        epochs = vrows["si_modified"].astype(np.int64) // 10**9
        zs = np.abs(stats.zscore(epochs.values.astype(float)))
        cluster_idx = vrows.index[zs > CLUSTER_ZSCORE]
        if len(cluster_idx) > 0:
            cluster_df = df.loc[cluster_idx]
            # Check if cluster is a Windows Update session
            WIN_UPD = re.compile(
                r"kb\d{6}|windowsxp|hotfix|update\.exe|geninst|tzchange"
                r"|wmiadap|install_fp|servicepack",
                re.I
            )
            sys_path = re.compile(
                r"windows.system32|winnt.system32|windows.winsxs", re.I
            )
            fn_col   = cluster_df["filename"].fillna("").astype(str)
            path_col = cluster_df.get("path", pd.Series("", index=cluster_df.index)).fillna("").astype(str)
            is_upd   = fn_col.str.contains(WIN_UPD) | path_col.str.contains(sys_path)
            # Only flag clusters where < 50% are Windows Update artifacts
            if is_upd.mean() < 0.50:
                df = _flag(df, df.index.isin(cluster_idx),
                           "T3:timestamp_cluster_outlier")
    now_year = datetime.datetime.now(datetime.timezone.utc).year
    # Floor = 1993 (Windows NT 3.1 era) — many real Windows system files from 1996-1999
    # are legitimate: hal.dll, ntldr, boot.ini, etc. compiled before Windows 2000.
    # Only flag years genuinely impossible (before Windows existed, or future).
    fake = valid & (
        (df["si_modified"].dt.year < 1993) |
        (df["si_modified"].dt.year > now_year + 1)
    )
    return _flag(df, fake, "T3:impossible_year")


# ══════════════════════════════════════════════════════════════════════════════
# L — LOG AND TRACE DESTRUCTION  T1070.001/002/003/004
# ══════════════════════════════════════════════════════════════════════════════

def rule_L1_windows_log_cleared(df):
    """Event ID 1102/104 direct + zero-size EVTX indirect. Conf: 0.95/0.85"""
    direct = pd.Series(False, index=df.index)
    # Check description text
    if "description" in df.columns:
        direct |= df["description"].str.contains(
            r"audit log was cleared|log file was cleared",
            case=False, na=False, regex=True)
    # Check filename for 1102/104 (legacy path)
    direct |= _fname(df).str.contains(r"\b(?:1102|104)\b", na=False, regex=True)
    # Check event_id column directly (evtx parser path)
    if "event_id" in df.columns:
        eid = pd.to_numeric(df["event_id"], errors="coerce")
        direct |= eid.isin([1102, 104])
    df = _flag(df, direct, "L1:win_log_cleared_direct")
    zero_evtx = (
        _fname(df).str.endswith(".evtx", na=False) &
        (_col(df, "size", pd.Series(-1, index=df.index)).fillna(-1) == 0) &
        ~df.get("source", pd.Series("", index=df.index)).fillna("").str.contains(
            r"^evtx$", case=False, regex=True)
    )
    return _flag(df, zero_evtx, "L1:win_log_zero_evtx")


def rule_L2_linux_log_cleared(df):
    """Zero-size Linux logs + bash_history wiped + HISTSIZE=0. Conf: 0.88

    Linux-specific rule. Must not fire on Windows paths.
    The word 'secure' in the filename check matches Linux /var/log/secure
    but also matches Windows WinSxS paths containing 'SecureBoot'.
    Guard: require /var/log in path OR source is not mftecmd (Windows MFT).
    """
    fname = _fname(df)
    path  = _path(df)
    size  = _col(df, "size", pd.Series(-1, index=df.index)).fillna(-1)
    zero  = size == 0
    src   = df.get("source", pd.Series("", index=df.index)).fillna("")
    # Only apply Linux rules to non-Windows sources or paths containing /var/log
    is_linux = (
        path.str.contains(r"/var/log|/var/run|/home/", na=False) |
        ~src.str.contains(r"mftecmd|mft|autopsy", case=False, na=False)
    )

    df = _flag(df,
               is_linux & (
                   path.str.contains(r"/var/log", na=False) |
                   fname.str.contains(
                       r"^auth\.log$|^secure$|^syslog$|^messages$|^kern\.log$|^audit\.log$|^wtmp$|^lastlog$",
                       na=False, regex=True)
               ) & zero,
               "L2:linux_log_cleared")
    df = _flag(df,
               fname.str.contains(r"bash_history|zsh_history|sh_history", na=False, regex=True) & zero,
               "L2:shell_history_wiped")
    if "description" in df.columns:
        df = _flag(df,
                   df["description"].str.contains(
                       r"HISTSIZE\s*=\s*0|HISTFILESIZE\s*=\s*0|HISTFILE\s*=\s*/dev/null",
                       na=False, regex=True),
                   "L2:history_env_disabled")
    return df


def rule_L3_prefetch_deleted(df):
    """Deleted .pf MFT entry + no shimcache match. T1070.004. Conf: 0.82

    AV/security tools and transient system utilities legitimately appear in
    shimcache without prefetch entries — they run from services, not user sessions.
    Whitelist known security tools to prevent mass FPs on protected systems.
    Also excludes memory acquisition tools (mdd, winpmem, dumpit) which are
    intentionally run once and cleaned up.
    """
    # Known security/AV tools that legitimately have shimcache but no prefetch
    AV_WHITELIST = re.compile(
        r"^(avg|avast|avira|kaspersky|norton|bitdefender|malwarebytes|trend|eset|"
        r"sophos|mcafee|symantec|defender|mrt|msert|mpcmdrun|"
        r"mdd|winpmem|dumpit|rammap|autoruns|procmon|procexp|"
        r"tcpview|wireshark|fiddler|regshot|volatility|"
        r"sfc|dism|wusa|wuauclt|trustedinstaller|tiworker|"
        r"searchindexer|searchfilterhost|searchprotocolhost|"
        r"avgidsagent|avgidsmonitor|avgrsx|avgchsvx|avgcsrvx|"
        r"avgam|avgnsx|avgwdsvc|avgfws|avgemc|avgcmgr|avgsrmax)",
        re.I
    )
    fname = _fname(df)
    deleted = _col(df, "is_deleted", False).fillna(False)
    df = _flag(df, fname.str.endswith(".pf", na=False) & deleted,
               "L3:prefetch_deleted_mft")
    shim = df[_src(df, r"shimcache|appcompat")]
    pf_names = set(
        df[fname.str.endswith(".pf", na=False)]["filename"]
        .str.lower().str.replace(r"\.pf$","",regex=True)
        .str.replace(r"-[A-F0-9]{8}$","",regex=True).dropna()
    )
    if not shim.empty and pf_names:
        def _no_pf(row):
            base = os.path.splitext(str(row.get("filename","")).lower())[0]
            if not base: return False
            # Skip AV/security tools — they legitimately have shimcache without prefetch
            if AV_WHITELIST.match(base): return False
            return not any(base in p for p in pf_names)
        df = _flag(df, df.index.isin(shim.index[shim.apply(_no_pf, axis=1)]),
                   "L3:prefetch_missing_shimcache")
    return df


def rule_L4_auditd_tampered(df):
    """auditd stopped/disabled/cleared. T1562.001. Conf: 0.85"""
    fname = _fname(df)
    desc  = _desc(df)
    size  = _col(df, "size", pd.Series(-1, index=df.index)).fillna(-1)
    df = _flag(df, fname.str.contains("audit.log", na=False) & (size == 0),
               "L4:auditd_log_cleared")
    df = _flag(df,
               desc.str.contains(r"auditd.*stopped|systemctl.*stop.*audit", na=False, regex=True),
               "L4:auditd_stopped")
    df = _flag(df,
               desc.str.contains(r"auditctl\s+-e\s+0", na=False, regex=True) |
               fname.str.contains(r"^auditctl$", na=False, regex=True),
               "L4:auditd_rules_disabled")
    return df


def rule_L5_usn_journal_gap(df):
    """USN sequence gap = selective entry deletion. Conf: 0.70"""
    usn = df[_src(df, "usn|mft")].copy()
    if usn.empty or "inode" not in usn.columns:
        return df
    usn["_seq"] = pd.to_numeric(usn["inode"], errors="coerce")
    usn = usn.dropna(subset=["_seq"]).sort_values("_seq")
    if len(usn) < 10:
        return df
    diffs = usn["_seq"].diff().dropna()
    if len(diffs) == 0 or diffs.std() == 0:
        return df
    thr = diffs.mean() + USN_SIGMA * diffs.std()
    return _flag(df, df.index.isin(usn.index[diffs > thr]), "L5:usn_journal_gap")


# ══════════════════════════════════════════════════════════════════════════════
# E — EXECUTION HIDING  T1036 T1218 T1134.004
# ══════════════════════════════════════════════════════════════════════════════

def rule_E1_deleted_after_execution(df):
    """Ghost execution: MFT unalloc + shimcache/prefetch hit. Conf: 0.88

    Only fires when disk-based deletion is confirmed (MFT unallocated entry
    from mftecmd/autopsy source). Process exit times from volatility pslist
    are NOT deletion evidence — a process finishing normally sets Exit time.
    This rule should not fire on memory-only datasets.
    """
    # Only count deletion from disk sources — not from volatility exit times
    disk_deleted = df[
        _col(df, "is_deleted", False).fillna(False) &
        _src(df, r"mft|autopsy|mftecmd").reindex(df.index, fill_value=False)
    ]
    deleted = set(disk_deleted["filename"].str.lower().dropna())
    if not deleted:
        return df
    # Execution confirmed by shimcache or prefetch (not pslist — process exit != deletion)
    exec_src = df[_src(df, r"shimcache|prefetch|appcompat")]
    executed = set(exec_src["filename"].str.lower().dropna())
    overlap  = deleted & executed
    if not overlap:
        return df
    return _flag(df,
                 _col(df, "is_deleted", False).fillna(False) &
                 df["filename"].str.lower().isin(overlap),
                 "E1:deleted_after_execution")


def rule_E2_process_masquerade(df):
    """Binary name matches legit but wrong path. T1036.003/005. Conf: 0.88"""
    exec_rows = df[_src(df, "pslist|cmdline|shimcache|appcompat|pecmd|prefetch|volatility")]
    if exec_rows.empty:
        return df
    def _masq(row):
        fname = str(row.get("filename","")).lower().strip()
        path  = _norm(row.get("path",""))
        # Cannot determine masquerade without a file path — skip memory-only sources
        if not path or len(path) < 3:
            return False
        # Skip network addresses (IP:port like 2.1.1.1:80 or *:* or :::80)
        # Network paths have no slashes and contain digits/colons/asterisks
        if "/" not in path and "\\" not in path:
            return False
        # Normalise: strip drive letter, lowercase, replace backslash
        path_norm = path.lower().replace("\\", "/")
        # Remove drive letter if present (c: d: etc)
        if len(path_norm) >= 2 and path_norm[1] == ":":
            path_norm = path_norm[2:]
        if fname not in LEGIT_WIN_PATHS:
            return False
        legit_paths = LEGIT_WIN_PATHS[fname]
        for lp in legit_paths:
            lp_norm = lp.lower().replace("\\", "/")
            if len(lp_norm) >= 2 and lp_norm[1] == ":":
                lp_norm = lp_norm[2:]
            if lp_norm in path_norm:
                return False
        return True
    return _flag(df, df.index.isin(exec_rows.index[exec_rows.apply(_masq, axis=1)]),
                 "E2:process_masquerade")


def rule_E3_abnormal_parent_child(df):
    """Bad process chain + PPID spoofing. T1218 T1134.004. Conf: 0.85

    Checks both:
    1. Volatility pslist (pid/ppid columns) — memory forensics
    2. Sysmon Event 1 (process create) from evtx — Image vs ParentImage
       stored in filename (child) and path (parent) columns after normalization
    """
    results_mask = pd.Series(False, index=df.index)

    # ── Path 1: Volatility pslist (pid/ppid) ───────────────────────────────
    if _has(df, "pid", "ppid"):
        vol = df[_src(df, r"volatility|pslist|pstree")].copy()
        if not vol.empty:
            pid_map = dict(zip(
                pd.to_numeric(vol["pid"], errors="coerce"),
                vol["filename"].str.lower().fillna("")
            ))
            def _bad_vol(row):
                ppid = pd.to_numeric(row.get("ppid"), errors="coerce")
                if pd.isna(ppid) or ppid == 0:
                    return False
                return (pid_map.get(ppid,""), str(row.get("filename","")).lower()) in BAD_CHAINS
            vol_mask = vol.apply(_bad_vol, axis=1)
            results_mask = results_mask | df.index.isin(vol.index[vol_mask])

    # ── Path 2: Sysmon Event 1 from evtx (ParentImage → Image) ────────────
    evtx_rows = df[_src(df, r"evtx|sysmon")]
    if not evtx_rows.empty:
        def _bad_evtx(row):
            child  = str(row.get("filename","")).lower().strip()
            parent = str(row.get("path","")).lower().strip()
            # path column holds ParentImage for Sysmon event 1
            parent_fname = parent.split("\\")[-1].split("/")[-1] if parent else ""
            if not child or not parent_fname:
                return False
            return (parent_fname, child) in BAD_CHAINS
        evtx_mask = evtx_rows.apply(_bad_evtx, axis=1)
        results_mask = results_mask | df.index.isin(evtx_rows.index[evtx_mask])

    return _flag(df, results_mask, "E3:suspicious_parent_child")


def rule_E4_lolbas_execution(df):
    """LOLBAS binary executed from suspicious path. T1218. Conf: 0.75"""
    exec_rows = df[_src(df, "pslist|cmdline|shimcache|appcompat|pecmd|prefetch|volatility|plaso")]
    if exec_rows.empty:
        return df
    def _susp_lolbas(row):
        fname = str(row.get("filename","")).lower()
        path  = _norm(row.get("path",""))
        # Normalise path same way as E2 — strip drive letter, lowercase
        path_norm = path.lower().replace("\\", "/")
        if len(path_norm) >= 2 and path_norm[1] == ":":
            path_norm = path_norm[2:]
        if fname not in LOLBAS_BINS:
            return False
        if fname in LEGIT_WIN_PATHS:
            for lp in LEGIT_WIN_PATHS[fname]:
                lp_norm = lp.lower().replace("\\", "/")
                if len(lp_norm) >= 2 and lp_norm[1] == ":":
                    lp_norm = lp_norm[2:]
                if lp_norm in path_norm:
                    return False
            return True
        # LOLBAS not in legit path map — only flag if from suspicious dir
        SUSP_DIRS = ("temp", "tmp", "appdata", "public", "downloads",
                     "users", "desktop", "documents", "recycle")
        return any(d in path_norm for d in SUSP_DIRS)
    return _flag(df, df.index.isin(exec_rows.index[exec_rows.apply(_susp_lolbas, axis=1)]),
                 "E4:lolbas_execution")


# ══════════════════════════════════════════════════════════════════════════════
# P — PERSISTENCE HIDING
# ══════════════════════════════════════════════════════════════════════════════

def rule_P1_orphaned_run_key(df):
    """Run key references missing binary. Conf: 0.80"""
    run = df[_path(df).str.contains(
        r"currentversion[/\\]run(?:once)?$", na=False, regex=True)]
    if run.empty:
        return df
    mft_paths = set(df[_col(df,"source","") == "mft"]["path"].str.lower().dropna())
    if not mft_paths:
        return df
    def _orphan(row):
        val = _norm(row.get("filename",""))
        return bool(val) and not any(val in p for p in mft_paths)
    return _flag(df, df.index.isin(run.index[run.apply(_orphan, axis=1)]),
                 "P1:orphaned_run_key")


def rule_P2_scheduled_task_no_binary(df):
    """Scheduled task references missing binary. Conf: 0.78"""
    tasks = df[_path(df).str.contains(r"system32[/\\]tasks", na=False, regex=True)]
    if tasks.empty:
        return df
    mft_paths = set(df[_col(df,"source","") == "mft"]["path"].str.lower().dropna())
    if not mft_paths:
        return df
    def _missing(row):
        desc = str(row.get("description","")).lower()
        paths = re.findall(r"[a-z]:[/\\][^\s\"'<>]+\.exe", desc)
        return any(_norm(p) not in " ".join(mft_paths) for p in paths)
    return _flag(df, df.index.isin(tasks.index[tasks.apply(_missing, axis=1)]),
                 "P2:task_no_binary")


def rule_P3_service_no_binary(df):
    """Service ImagePath references missing binary. Conf: 0.82"""
    svcs = df[
        _path(df).str.contains(r"currentcontrolset[/\\]services", na=False, regex=True) &
        _fname(df).str.contains("imagepath", na=False)
    ]
    if svcs.empty:
        return df
    mft_paths = set(df[_col(df,"source","") == "mft"]["path"].str.lower().dropna())
    if not mft_paths:
        return df
    def _missing(row):
        val = _norm(row.get("description","") or row.get("filename",""))
        if not val or (not val.endswith(".exe") and ".sys" not in val):
            return False
        return not any(val in p for p in mft_paths)
    return _flag(df, df.index.isin(svcs.index[svcs.apply(_missing, axis=1)]),
                 "P3:service_no_binary")


def rule_P4_linux_cron_no_binary(df):
    """Linux cron references missing binary. Conf: 0.78"""
    cron = df[_path(df).str.contains(r"/etc/cron|/var/spool/cron", na=False, regex=True)]
    if cron.empty:
        return df
    all_paths = set(df["path"].str.lower().dropna()) if "path" in df.columns else set()
    def _missing(row):
        desc = str(row.get("description","")).lower()
        bins = re.findall(r"/(?:usr/)?(?:local/)?(?:s?bin|opt)/\S+", desc)
        return any(b not in " ".join(all_paths) for b in bins)
    return _flag(df, df.index.isin(cron.index[cron.apply(_missing, axis=1)]),
                 "P4:cron_no_binary")


# ══════════════════════════════════════════════════════════════════════════════
# S — SECURE DELETION AND HIDING  T1490 T1564
# ══════════════════════════════════════════════════════════════════════════════

def rule_S1_wiping_patterns(df):
    """SDelete rename + wiped exe + recycle bin exe. T1070.004. Conf: 0.85/0.72"""
    fname   = _fname(df)
    deleted = _col(df, "is_deleted", False).fillna(False)
    size    = _col(df, "size", pd.Series(-1, index=df.index)).fillna(-1)
    df = _flag(df, fname.str.match(r"^z{5,}\.(?:zzz|z{1,3})$", na=False),
               "S1:sdelete_rename_pattern")
    df = _flag(df, deleted & (size == 0) & fname.str.endswith(".exe", na=False),
               "S1:wiped_executable")
    df = _flag(df,
               _path(df).str.contains(r"\$recycle\.bin", na=False) &
               fname.str.endswith(".exe", na=False),
               "S1:executable_in_recycle_bin")
    return df


def rule_S2_alternate_data_stream(df):
    """NTFS ADS including exec payload. T1564.004. Conf: 0.70/0.88"""
    fname = _col(df, "filename", "")
    ads   = fname.str.contains(r":.+", na=False, regex=True)
    df    = _flag(df, ads, "S2:alternate_data_stream")
    exec_ads = ads & fname.str.lower().str.contains(
        r"\.(exe|dll|ps1|vbs|bat|cmd|scr|com|hta)$", na=False, regex=True)
    return _flag(df, exec_ads, "S2:ads_executable_payload")


def rule_S3_vss_deletion(df):
    """VSS/shadow copy deleted. T1490. Conf: 0.92"""
    pat = (r"vssadmin\s+delete|vssadmin\.exe|shadowcopy\s+delete|"
           r"wmic.*shadow.*delete|bcdedit.*recoveryenabled.*no|"
           r"wbadmin\s+delete\s+catalog|diskshadow")
    if "description" in df.columns:
        df = _flag(df, df["description"].str.contains(pat, case=False, na=False, regex=True),
                   "S3:vss_deletion_cmdline")
    df = _flag(df, _fname(df).str.contains(pat, case=False, na=False, regex=True),
               "S3:vss_deletion_event")
    df = _flag(df, _path(df).str.contains(r"vssadmin\.exe", na=False, regex=True),
               "S3:vssadmin_execution")
    return df


def rule_S4_hidden_files(df):
    """Hidden executables in suspicious locations. T1564.001. Conf: 0.80"""
    fname = _fname(df)
    path  = _path(df)
    is_exec = fname.str.endswith(
        (".exe",".dll",".bat",".cmd",".ps1",".vbs",".hta",".scr"), na=False)
    susp_win = path.str.contains(
        r"c:/users/|c:/programdata/|c:/windows/temp/|c:/temp/", na=False, regex=True)
    if "attributes" in df.columns:
        hidden = df["attributes"].astype(str).str.contains(
            r"hidden|system", case=False, na=False)
        df = _flag(df, is_exec & susp_win & hidden, "S4:hidden_executable_win")
    dot_exec = (
        fname.str.startswith(".", na=False) & is_exec &
        path.str.contains(r"^/tmp/|^/dev/shm/|^/var/tmp/", na=False, regex=True)
    )
    df = _flag(df, dot_exec, "S4:hidden_executable_linux")
    df = _flag(df, path.str.startswith("/dev/shm", na=False) & is_exec,
               "S4:executable_in_devshm")
    return df


# ══════════════════════════════════════════════════════════════════════════════
# X — SECURITY TOOL DISABLING  T1562
# ══════════════════════════════════════════════════════════════════════════════

def rule_X1_security_tool_disabled(df):
    """AV/EDR/Sysmon/Firewall disabled. T1562.001. Conf: 0.88"""
    desc  = _desc(df)
    tool_pat = "|".join(SECURITY_TOOLS)
    df = _flag(df,
               desc.str.contains(
                   rf"(?:stop|disable|uninstall|remove|kill)\s+.*(?:{tool_pat})|"
                   r"Set-MpPreference.*-Disable|taskkill.*defender|"
                   r"sc\s+(?:stop|delete)\s+(?:windefend|sense|MsMpEng|sysmon)|"
                   r"net\s+stop\s+(?:windefend|mpssvc|wscsvc|wuauserv|securitycenter)|"
                   r"netsh\s+advfirewall\s+set.*off|"
                   r"reg\s+add.*DisableAntiSpyware|powershell.*defender.*disable",
                   na=False, regex=True),
               "X1:security_tool_disabled")
    sysmon_removed = (
        _path(df).str.contains(r"services[/\\]sysmon", na=False, regex=True) &
        _col(df, "is_deleted", False).fillna(False)
    )
    df = _flag(df, sysmon_removed, "X1:sysmon_service_removed")
    defender_reg = _path(df).str.contains(
        r"windows defender.*disableantispy|policies.*windowsdefender|"
        r"disablerealtimemonitoring|disablebehaviormonitoring",
        na=False, regex=True)
    return _flag(df, defender_reg, "X1:defender_disabled_registry")


def rule_X2_event_logging_disabled(df):
    """Event logging / audit policy disabled. T1562.002/006. Conf: 0.87"""
    desc = _desc(df)
    df = _flag(df,
               desc.str.contains(
                   r"wevtutil.*set-log|wevtutil.*sl.*e:false|"
                   r"auditpol.*/set.*no auditing|auditpol.*/set.*/success:disable|"
                   r"auditpol.*/set.*/failure:disable|limit-eventlog.*size\s+0|clear-eventlog",
                   na=False, regex=True),
               "X2:event_logging_disabled")
    df = _flag(df,
               desc.str.contains(
                   r"logman.*delete|logman.*stop|etw.*provider.*stop|"
                   r"Disable-ETW|DisableETW|Set-EtwTraceProvider.*0x0",
                   na=False, regex=True),
               "X2:etw_provider_disabled")
    return df


# ══════════════════════════════════════════════════════════════════════════════
# O — OBFUSCATION  T1027
# ══════════════════════════════════════════════════════════════════════════════

def rule_O1_high_entropy(df):
    """Packed/encrypted executable. T1027.002. Conf: 0.78"""
    fname = _fname(df)
    path  = _path(df)
    susp  = path.str.contains(
        r"c:/users/|c:/temp/|/tmp/|/dev/shm/|c:/windows/temp/",
        na=False, regex=True)
    is_exec = fname.str.endswith((".exe",".dll",".bin",".dat"), na=False)
    if "entropy" in df.columns:
        high_ent = (
            pd.to_numeric(df["entropy"], errors="coerce").fillna(0) > ENTROPY_THRESHOLD
        ) & is_exec
        return _flag(df, high_ent, "O1:high_entropy_executable")
    no_ver = ~_desc(df).str.contains(r"version|copyright|company", na=False)
    return _flag(df, susp & is_exec & no_ver, "O1:suspicious_executable_location")


def rule_O2_compile_after_delivery(df):
    """Compiler executed on host after source dropped. T1027.004. Conf: 0.75"""
    compilers = r"csc\.exe|vbc\.exe|msbuild\.exe|gcc|g\+\+|cl\.exe|make\b|cmake"
    desc = _desc(df); fname = _fname(df)
    df = _flag(df,
               desc.str.contains(compilers, na=False, regex=True) |
               fname.str.contains(compilers, na=False, regex=True),
               "O2:compiler_executed")
    df = _flag(df,
               fname.str.endswith((".c",".cpp",".cs",".vb",".java"), na=False) &
               _path(df).str.contains(r"/tmp/|c:/temp/|c:/users/", na=False, regex=True),
               "O2:source_in_temp_dir")
    return df


def rule_O3_command_obfuscation(df):
    """PowerShell base64 + IEX + string concat + env var abuse. T1027.010. Conf: 0.82

    Only fires on actual command strings (description >= 10 chars).
    Short EVT source names like 'ESENT', 'SCM' are not command strings.
    """
    desc = _col(df, "description", "")
    has_cmd = desc.str.len().fillna(0) >= 10
    df = _flag(df,
               has_cmd & desc.str.contains(
                   r"-e(?:nc(?:odedcommand)?)?\s+[A-Za-z0-9+/]{50,}={0,2}",
                   na=False, regex=True),
               "O3:powershell_base64_encoded")
    is_cmd = has_cmd & (
        desc.str.contains(r"powershell|pwsh|cmd\.exe|wscript|cscript|\.ps1|\.bat",
                          na=False, case=False) |
        desc.str.contains(r"invoke|iex", na=False, case=False)
    )
    df = _flag(df,
               is_cmd & desc.str.contains(r"i(?:nvoke-)?e(?:xpression)|\.invoke\(|iex\s*\(",
                                           na=False, regex=True, flags=re.IGNORECASE),
               "O3:invoke_expression_obfuscation")
    df = _flag(df,
               has_cmd & desc.str.contains(r"[\"']\s*\+\s*[\"']", na=False, regex=True),
               "O3:string_concatenation_obfuscation")
    df = _flag(df,
               has_cmd & desc.str.contains(r"%comspec%|%systemroot%|%windir%.*\.exe",
                                            na=False, regex=True, flags=re.IGNORECASE),
               "O3:env_variable_execution")
    return df


def rule_B1_bits_abuse(df):
    """BITS job used for download/persistence. T1197. Conf: 0.80"""
    desc = _desc(df); fname = _fname(df)
    df = _flag(df,
               desc.str.contains(
                   r"bitsadmin\s+/transfer|bitsadmin\s+/create|"
                   r"start-bitstransfer|bits\s+job",
                   na=False, regex=True) |
               fname.str.contains(r"bitsadmin", na=False),
               "B1:bits_job_created")
    df = _flag(df,
               desc.str.contains(
                   r"bitsadmin.*(https?://(?!.*microsoft\.com|.*windowsupdate\.com))",
                   na=False, regex=True),
               "B1:bits_external_download")
    return df


# ══════════════════════════════════════════════════════════════════════════════
# A — PRIVILEGE ABUSE  T1548
# ══════════════════════════════════════════════════════════════════════════════

def rule_A1_setuid_setgid(df):
    """Setuid/setgid in suspicious path. T1548.001. Conf: 0.85"""
    perm_col = next((c for c in ["permissions","attributes"] if c in df.columns), None)
    if perm_col is None:
        return df
    setuid = (
        df[perm_col].astype(str).str.contains(r"setuid|suid|4[0-7]{3}", na=False, regex=True) &
        _path(df).str.contains(r"/tmp/|/dev/shm/|/home/|/var/tmp/", na=False, regex=True)
    )
    return _flag(df, setuid, "A1:suspicious_setuid_binary")


def rule_A2_uac_bypass(df):
    """UAC bypass via registry hijack. T1548.002. Conf: 0.88"""
    path = _path(df)
    for key in UAC_BYPASS_KEYS:
        df = _flag(df, path.str.contains(re.escape(key), na=False),
                   "A2:uac_bypass_registry")
    return df


# ══════════════════════════════════════════════════════════════════════════════
# R — REGISTRY MODIFICATION  T1112
# ══════════════════════════════════════════════════════════════════════════════

def rule_R1_suspicious_registry(df):
    """IFEO hijack + AppInit_DLLs + Winlogon + LSA + suspicious Run key value. T1112. Conf: 0.82"""
    path = _path(df); desc = _desc(df)
    df = _flag(df,
               path.str.contains(
                   r"image file execution options[/\\](?:sethc|magnify|narrator|osk|displayswitch|atbroker)",
                   na=False, regex=True),
               "R1:ifeo_debugger_hijack")
    df = _flag(df,
               path.str.contains(r"appinit_dlls", na=False) &
               desc.str.contains(r"\.dll", na=False),
               "R1:appinit_dlls_modified")
    df = _flag(df,
               path.str.contains(r"winlogon", na=False) &
               desc.str.contains(r"userinit|shell", na=False) &
               ~desc.str.contains(r"userinit\.exe,?$", na=False),
               "R1:winlogon_hijack")
    df = _flag(df,
               path.str.contains(
                   r"lsa[/\\](?:authentication packages|notification packages|security packages)",
                   na=False, regex=True),
               "R1:lsa_provider_modified")
    # Sysmon Event 13 (SetValue) on Run key with suspicious payload
    eid = df.get("event_id", pd.Series(dtype=int)) if "event_id" in df.columns else pd.Series(dtype=int)
    is_setval = pd.to_numeric(eid, errors="coerce") == 13
    run_key   = path.str.contains(r"\\run\\|\\runonce\\|currentversion.run", na=False, case=False)
    sus_val   = desc.str.contains(r"rundll32|regsvr32|mshta|wscript|cscript|powershell|cmd|\.dll|\.vbs|\.js",
                                   na=False, case=False)
    df = _flag(df, is_setval & run_key & sus_val, "R1:run_key_suspicious_value")
    return df


# ══════════════════════════════════════════════════════════════════════════════
# F — FILE PERMISSION MODIFICATION  T1222
# ══════════════════════════════════════════════════════════════════════════════

def rule_F1_permission_modification(df):
    """chmod 777 sensitive + icacls everyone + chattr immutable. T1222. Conf: 0.72"""
    desc = _desc(df)
    df = _flag(df,
               desc.str.contains(
                   r"chmod\s+(?:777|a\+rwx|0777)\s+/(?:etc|var/log|root)",
                   na=False, regex=True),
               "F1:chmod_sensitive_path")
    df = _flag(df,
               desc.str.contains(
                   r"icacls.*everyone.*f|icacls.*\/grant.*everyone",
                   na=False, regex=True, flags=re.IGNORECASE),
               "F1:icacls_everyone_fullcontrol")
    df = _flag(df, desc.str.contains(r"chattr.*\+i", na=False, regex=True),
               "F1:chattr_immutable")
    return df


# ══════════════════════════════════════════════════════════════════════════════
# V — DIRECT VOLUME ACCESS  T1006
# ══════════════════════════════════════════════════════════════════════════════

def rule_V1_direct_volume_access(df):
    """Direct volume/physical drive access. T1006. Conf: 0.80"""
    desc = _desc(df); fname = _fname(df)
    df = _flag(df,
               desc.str.contains(
                   r"\\\\\\.\\(physicaldrive|harddisk|volume|c:)|"
                   r"\\device\\harddisk|createfile.*physicaldrive",
                   na=False, regex=True, flags=re.IGNORECASE),
               "V1:direct_volume_access")
    df = _flag(df,
               fname.str.contains(
                   r"^(dd\.exe|rawcopy|ntfsreader|mft2csv|analyzemft)",
                   na=False, regex=True),
               "V1:raw_disk_tool_executed")
    return df


# ══════════════════════════════════════════════════════════════════════════════
# C — CERTIFICATE SUBVERSION  T1553
# ══════════════════════════════════════════════════════════════════════════════

def rule_C1_root_certificate(df):
    """Rogue root CA installed. T1553.004. Conf: 0.82"""
    path = _path(df); desc = _desc(df)
    df = _flag(df,
               path.str.contains(
                   r"systemcertificates[/\\]root[/\\]certificates", na=False, regex=True),
               "C1:root_cert_store_modified")
    df = _flag(df,
               desc.str.contains(
                   r"certutil.*-addstore.*root|certutil.*-importpfx",
                   na=False, regex=True, flags=re.IGNORECASE),
               "C1:root_cert_installed_certutil")
    return df


# ══════════════════════════════════════════════════════════════════════════════
# NEW RULES — discovered during real-world EVTX testing
# ══════════════════════════════════════════════════════════════════════════════

def rule_T4_fn_si_created_violation(df):
    """$FN created > $SI created — NTFS write-order impossible. T1070.006. Conf: 0.82"""
    mft = df[_src(df, r"mftecmd|mft")]
    if mft.empty or not _has(df, "si_created", "fn_modified"):
        return df
    # Use reindex to align series with df index to avoid shape mismatch
    si_c = pd.to_datetime(mft["si_created"], utc=True, errors="coerce").reindex(df.index)
    fn_m = pd.to_datetime(mft["fn_modified"], utc=True, errors="coerce").reindex(df.index)
    is_mft = df.index.isin(mft.index)
    valid = si_c.notna() & fn_m.notna() & is_mft
    delta = (si_c - fn_m).dt.total_seconds() / 3600
    mask = valid & (delta > 24.0)  # 24h minimum — short deltas are normal for copies/installs
    return _flag(df, mask, "T4:fn_created_before_si_created")


def rule_T5_predates_os_install(df):
    """File timestamp earlier than Windows install date. T1070.006. Conf: 0.80"""
    if not _has(df, "si_modified"):
        return df
    # If registry SOFTWARE hive is present, extract install date
    reg = df[_src(df, r"registry|software")]
    install_dates = pd.to_datetime(
        reg[reg.get("path", pd.Series("", index=reg.index)).fillna("")
            .str.contains(r"currentversion.*installdate|installdate", na=False, case=False)]
        ["si_modified"], utc=True, errors="coerce"
    ).dropna()
    if install_dates.empty:
        return df
    install_date = install_dates.min()
    # Flag disk files with timestamps before install date by >30 days
    mft = df[_src(df, r"mftecmd|autopsy|mft")]
    if mft.empty:
        return df
    si = pd.to_datetime(mft["si_modified"], utc=True, errors="coerce")
    delta_days = (install_date - si).dt.total_seconds() / 86400
    mask = si.notna() & (delta_days > 30)
    return _flag(df, mft.index.isin(mft[mask].index) & df.index.isin(mft.index),
                 "T5:predates_os_install")


def rule_E5_network_share_execution(df):
    """Process executed from network share (UNC path). T1021.002. Conf: 0.82"""
    exec_rows = df[_src(df, r"shimcache|prefetch|pslist|evtx|volatility")]
    if exec_rows.empty:
        return df
    path_series = _path(exec_rows)
    unc_mask = path_series.str.contains(r"^\\\\|^//", na=False, regex=True)
    return _flag(df, df.index.isin(exec_rows.index[unc_mask]),
                 "E5:network_share_execution")


def rule_E6_unsigned_system32(df):
    """Executable in system32 with a truly random name (no vowels, pure digit-letter mix). T1036.005. Conf: 0.78

    Extremely conservative: only fires when filename has ALL of:
    1. No vowels at all (truly random names have no vowel patterns)
    2. Mix of letters AND digits (random generator artifact)
    3. Not in the known-safe whitelist
    4. In system32 or syswow64
    This avoids FPs on legitimate Windows tools (all have vowels in their names).
    """
    exec_rows = df[_src(df, r"shimcache|prefetch|mftecmd|autopsy")]
    if exec_rows.empty:
        return df
    path_series  = _path(exec_rows)
    fname_series = _fname(exec_rows)
    in_sys32 = path_series.str.contains(r"system32|syswow64", na=False, case=False)
    # Only flag names with NO vowels AND containing digits — truly random
    # Only target .exe files (DLLs in system32 are almost always legitimate)
    is_exe = fname_series.str.lower().str.endswith(".exe", na=False)
    no_vowels = ~fname_series.str.lower().str.replace(r"\.exe$","",regex=True).str.contains(
        r"[aeiou]", na=True)
    has_digits = fname_series.str.contains(r"[0-9]", na=False)
    mask = in_sys32 & is_exe & no_vowels & has_digits
    return _flag(df, df.index.isin(exec_rows.index[mask]),
                 "E6:unsigned_binary_in_system32")

def rule_O4_string_obfuscation(df):
    """Character substitution / string reversal obfuscation. T1027. Conf: 0.75"""
    desc = _desc(df)
    # String reversal: noitucexe, elbairaV, etc
    # Character substitution: l33t speak, mixed case with numbers
    OBF = re.compile(
        r"noitucexe|elbairaV|tpircS"   # reversed keywords
        r"|[Ii][Ee][Xx][\s'\"`]"        # IEX variations
        r"|\$\{[^}]{1,3}\}"             # ${x} single-char var
        r"|\(gv\s+\w\)"                 # (gv x) PowerShell get-variable
        r"|\.['\"]\w['\"]\|\."          # char-by-char concatenation
        , re.I
    )
    return _flag(df, desc.str.contains(OBF, na=False), "O4:string_obfuscation")


def rule_B2_bits_suspicious_url(df):
    """BITS job downloading from suspicious/external URL. T1197. Conf: 0.80"""
    desc = _desc(df)
    path_series = _path(df)
    # bitsadmin /transfer or Start-BitsTransfer with external URL
    BITS_URL = re.compile(
        r"bitsadmin[^\n]{0,100}(?:https?://|ftp://)"
        r"|start-bitstransfer[^\n]{0,100}(?:https?://|ftp://)"
        r"|bits.*(?:pastebin|rawgit|github\.io|ngrok|cloudfront|amazonaws)",
        re.I
    )
    mask = (
        desc.str.contains(BITS_URL, na=False) |
        path_series.str.contains(BITS_URL, na=False)
    )
    return _flag(df, mask, "B2:bits_suspicious_download")


def rule_R2_autorun_temp_path(df):
    """Registry autorun key pointing to temp/appdata path. T1547.001. Conf: 0.85"""
    path_series = _path(df)
    desc = _desc(df)
    is_autorun = path_series.str.contains(
        r"run\b|runonce\b|currentversion\\run", na=False, case=False
    )
    to_temp = desc.str.contains(
        r"\\temp\\|\\tmp\\|appdata\\local\\temp|appdata\\roaming\\|\\users\\public\\|"
        r"\\appdata\\microsoft\\|programdata\\|recycle\\|\\windows\\temp|"
        r"wscript\.exe|mshta\.exe|regsvr32\.exe.*scrobj",
        na=False, case=False
    )
    return _flag(df, is_autorun & to_temp, "R2:autorun_temp_path")


def rule_F2_world_writable_system(df):
    """System file with world-writable permissions. T1222. Conf: 0.78"""
    desc = _desc(df)
    path_series = _path(df)
    in_system = path_series.str.contains(r"system32|windows|program files", na=False, case=False)
    world_write = desc.str.contains(
        r"everyone.*write|world.*writable|chmod.*777|icacls.*everyone.*\(F\)|icacls.*everyone.*\(W\)",
        na=False, case=False
    )
    return _flag(df, in_system & world_write, "F2:world_writable_system_file")


def rule_V2_raw_disk_read(df):
    """Non-system process accessing raw disk (\\.\PhysicalDrive). T1006. Conf: 0.85"""
    desc = _desc(df)
    path_series = _path(df)
    fname_series = _fname(df)
    raw_access = (
        desc.str.contains(r"\\\\.\\physicaldrive|\\\\.\\harddisk|\\\\.\\globalroot",
                          na=False, case=False) |
        path_series.str.contains(r"\\\\.\\physicaldrive|\\\\.\\harddisk",
                                  na=False, case=False)
    )
    LEGIT_DISK = {"diskpart.exe","wbadmin.exe","volsnap.sys","ntbackup.exe",
                  "winsxs","dism.exe","system"}
    not_system = ~fname_series.str.lower().isin(LEGIT_DISK)
    return _flag(df, raw_access & not_system, "V2:raw_disk_access")


def rule_C2_self_signed_root_cert(df):
    """Self-signed certificate installed as trusted root. T1553.004. Conf: 0.88"""
    desc = _desc(df)
    path_series = _path(df)
    CERT_STORE = re.compile(
        r"root.*cert|certutil.*-addstore.*root|certmgr.*root"
        r"|certificate.*trust.*root|rootca|self.signed",
        re.I
    )
    mask = (
        desc.str.contains(CERT_STORE, na=False) |
        path_series.str.contains(r"authroot|root.*certificate", na=False, case=False)
    )
    return _flag(df, mask, "C2:self_signed_root_cert")


def rule_D1_process_count_spike(df):
    """Abnormally high process spawn rate (>15 processes in 60s). T1059. Conf: 0.72

    Excludes pslist (boot clusters 40+ in <30s) and boot window (2min after EID 6005/6009).
    """
    if "si_modified" not in df.columns:
        return df
    src_col = df.get("source", pd.Series("", index=df.index)).fillna("")
    is_pslist = src_col.str.contains(r"pslist|pstree", case=False, na=False)
    exec_rows = df[_src(df, r"evtx|shimcache|prefetch") & ~is_pslist]
    if len(exec_rows) < 15:
        return df
    # Find boot timestamps to exclude boot window
    boot_times = []
    if "event_id" in df.columns:
        boot_evts = df[pd.to_numeric(df["event_id"], errors="coerce").isin([6005, 6009, 4608])]
        for _, br in boot_evts.iterrows():
            bt = pd.to_datetime(br.get("si_modified"), utc=True, errors="coerce")
            if pd.notna(bt):
                boot_times.append(bt)
    ts_col = pd.to_datetime(exec_rows["si_modified"], utc=True, errors="coerce")
    valid = ts_col.dropna()
    if boot_times:
        boot_window_ns = 120 * 1_000_000_000
        def _near_boot(ts):
            ts_ns = ts.value
            return any(abs(ts_ns - bt.value) <= boot_window_ns for bt in boot_times)
        valid = valid[~valid.apply(_near_boot)]
    if len(valid) < 15:
        return df
    valid_sorted = valid.sort_values()
    ns_arr = valid_sorted.values.astype("int64")
    window_ns = 60 * 1_000_000_000
    left = 0; best_count = 0; best_left = 0
    for right in range(len(ns_arr)):
        while ns_arr[right] - ns_arr[left] > window_ns:
            left += 1
        count = right - left + 1
        if count > best_count:
            best_count = count; best_left = left
    if best_count >= 15:
        end_ns = ns_arr[best_left] + window_ns
        spike_idx = valid_sorted[
            (valid_sorted.values.astype("int64") >= ns_arr[best_left]) &
            (valid_sorted.values.astype("int64") <= end_ns)
        ].index
        df = _flag(df, df.index.isin(spike_idx), "D1:process_creation_spike")
    return df

def rule_D3_svchost_wrong_parent(df):
    """svchost.exe not child of services.exe. T1055/T1036. Conf: 0.85"""
    exec_rows = df[_src(df, r"pslist|evtx|volatility")]
    if exec_rows.empty or "ppid" not in exec_rows.columns:
        return df
    pid_to_name = {}
    for _, row in exec_rows.iterrows():
        try: pid_to_name[int(float(row.get("pid",0)))] = str(row.get("filename","")).lower()
        except: pass
    def _bad_svchost(row):
        fname = str(row.get("filename","")).lower()
        if fname != "svchost.exe":
            return False
        try:
            ppid = int(float(row.get("ppid",0)))
        except: return False
        parent_name = pid_to_name.get(ppid,"")
        # svchost must be child of services.exe (or wininit.exe on some configs)
        return parent_name not in ("services.exe","wininit.exe","") and ppid != 0
    mask = exec_rows.apply(_bad_svchost, axis=1)
    return _flag(df, df.index.isin(exec_rows.index[mask]), "D3:svchost_wrong_parent")


def rule_D4_system_process_wrong_path(df):
    """System process (lsass/csrss/etc) running from wrong path. T1036.005. Conf: 0.90"""
    exec_rows = df[_src(df, r"pslist|shimcache|prefetch|evtx|volatility")]
    if exec_rows.empty:
        return df
    # Expected paths for critical system processes
    EXPECTED = {
        "lsass.exe":    ["/windows/system32", "\\windows\\system32"],
        "csrss.exe":    ["/windows/system32", "\\windows\\system32"],
        "wininit.exe":  ["/windows/system32", "\\windows\\system32"],
        "winlogon.exe": ["/windows/system32", "\\windows\\system32"],
        "smss.exe":     ["/windows/system32", "\\windows\\system32"],
        "services.exe": ["/windows/system32", "\\windows\\system32"],
        "spoolsv.exe":  ["/windows/system32", "\\windows\\system32"],
    }
    def _wrong_path(row):
        fname = str(row.get("filename","")).lower()
        if fname not in EXPECTED:
            return False
        path = str(row.get("path","") or "").lower().replace("\\","/").strip()
        # Skip memory-only sources with no path — cannot determine location
        if not path or len(path) < 5:
            return False
        # Skip network addresses (IP:port) — these are connection targets not file paths
        if "/" not in path and "\\" not in path:
            return False
        return not any(exp.replace("\\","/") in path for exp in EXPECTED[fname])
    mask = exec_rows.apply(_wrong_path, axis=1)
    return _flag(df, df.index.isin(exec_rows.index[mask]), "D4:system_process_wrong_path")


def rule_X6_wmi_persistence(df):
    """WMI event subscription persistence (Sysmon 20/21). T1546.003. Conf: 0.88"""
    # Sysmon Event 20 = WmiEventConsumer, Event 21 = WmiEventConsumerToFilter
    wmi_events = df.get("event_id", pd.Series(dtype=int)) if "event_id" in df.columns else pd.Series(dtype=int)
    wmi_mask = pd.to_numeric(wmi_events, errors="coerce").isin([20, 21])
    df = _flag(df, wmi_mask, "X6:wmi_event_subscription")
    # Also check description for WMI consumer keywords
    desc = _desc(df)
    df = _flag(df,
               desc.str.contains(r"wmiconsumer|wmibinding|wmifilter|scripteventconsumer|commandlineeventconsumer",
                                  na=False, case=False),
               "X6:wmi_event_subscription")
    return df


def rule_P5_service_cmdline_abuse(df):
    """Service installed with cmd.exe/powershell as ImagePath (Event 7045). T1543.003. Conf: 0.90"""
    eid = df.get("event_id", pd.Series(dtype=int)) if "event_id" in df.columns else pd.Series(dtype=int)
    is_7045 = pd.to_numeric(eid, errors="coerce") == 7045
    if not is_7045.any():
        return df
    desc = _desc(df)
    # ImagePath = cmd.exe or powershell = service used as shell launcher
    SHELL_BINS = re.compile(r"\bcmd(?:\.exe)?\b|\bpowershell(?:\.exe)?\b|\bpwsh(?:\.exe)?\b", re.I)
    shell_mask = is_7045 & desc.str.contains(SHELL_BINS, na=False)
    df = _flag(df, shell_mask, "P5:service_shell_launcher")
    # Also flag services with random/suspicious names (short random names)
    fname_series = _fname(df)
    rand_name = is_7045 & fname_series.str.match(r"^[a-z0-9]{4,8}$", na=False)
    df = _flag(df, rand_name, "P5:service_random_name")
    return df


def rule_X7_lsass_access(df):
    """Process access to lsass.exe (Sysmon Event 10 TargetImage). T1003.001. Conf: 0.90

    Only fires when:
    1. Event ID = 10 (Sysmon ProcessAccess), AND
    2. TargetImage (stored in path or description) contains lsass.exe
    Does NOT fire when lsass.exe is the filename (process itself is clean).
    """
    eid = df.get("event_id", pd.Series(dtype=int)) if "event_id" in df.columns else pd.Series(dtype=int)
    is_10 = pd.to_numeric(eid, errors="coerce") == 10
    if not is_10.any():
        return df
    # Only check path/description columns — NOT filename
    # (filename = the accessing process, path = TargetImage = victim process)
    path_series = _path(df)
    desc_series = _desc(df)
    lsass_target = is_10 & (
        path_series.str.contains(r"lsass\.exe", na=False, case=False) |
        desc_series.str.contains(r"lsass\.exe", na=False, case=False)
    )
    return _flag(df, lsass_target, "X7:lsass_memory_access")


def rule_X8_dsrm_password(df):
    """DSRM password change (Event 4794). T1098. Conf: 0.92"""
    eid = df.get("event_id", pd.Series(dtype=int)) if "event_id" in df.columns else pd.Series(dtype=int)
    dsrm_mask = pd.to_numeric(eid, errors="coerce") == 4794
    return _flag(df, dsrm_mask, "X8:dsrm_password_change")


def rule_X9_sysmon_rulename_alert(df):
    """Sysmon RuleName contains known attack tags. Conf: 0.85

    Checks the description field (which holds CommandLine or RuleName text).
    Does NOT check filename to avoid FPs on legitimate binaries.
    Only fires on evtx/sysmon source rows.
    """
    src = df.get("source", pd.Series("", index=df.index)).fillna("")
    is_evtx = src.str.contains(r"evtx|sysmon", case=False, na=False)
    if not is_evtx.any():
        return df
    ATTACK_TAGS = re.compile(
        r"privesc|uacbypass|uac.bypass|lateral.mov|lateral movement"
        r"|credential|mimikatz|pass.the.hash|inject|hollowing|persist"
        r"|remote.manag|psremot|wsmprovhost|t1[0-9]{3}",
        re.I
    )
    desc_series = _desc(df)
    tag_mask = is_evtx & desc_series.str.contains(ATTACK_TAGS, na=False)
    return _flag(df, tag_mask, "X9:sysmon_rulename_attack_tag")


def rule_X10_smb_lateral_movement(df):
    """SMB share access to admin shares / named pipes (Event 5145). T1021.002. Conf: 0.85"""
    eid = df.get("event_id", pd.Series(dtype=int)) if "event_id" in df.columns else pd.Series(dtype=int)
    is_5145 = pd.to_numeric(eid, errors="coerce") == 5145
    if not is_5145.any():
        return df
    path_series = _path(df)
    desc_series = _desc(df)
    admin_pipe = is_5145 & (
        path_series.str.contains(r"svcctl|atsvc|samr|lsarpc|netlogon|srvsvc", na=False, case=False) |
        desc_series.str.contains(r"svcctl|atsvc|samr|lsarpc|netlogon|srvsvc", na=False, case=False)
    )
    df = _flag(df, admin_pipe, "X10:smb_lateral_movement_pipe")
    admin_share = is_5145 & (
        path_series.str.contains(r"ADMIN\$|IPC\$|C\$|D\$", na=False) |
        desc_series.str.contains(r"ADMIN\$|IPC\$|C\$|D\$", na=False)
    )
    df = _flag(df, admin_share, "X10:smb_admin_share_access")
    unflagged = is_5145 & (df['rule_flags'].apply(len) == 0)
    return _flag(df, unflagged, "X10:smb_share_object_access")


def rule_D2_powershell_ad_recon(df):
    """PowerShell mass LDAP/SMB connections = AD discovery tool (Invoke-UserHunter etc). T1087. Conf: 0.82"""
    eid = df.get("event_id", pd.Series(dtype=int)) if "event_id" in df.columns else pd.Series(dtype=int)
    is_3 = pd.to_numeric(eid, errors="coerce") == 3  # Sysmon Event 3 = network connect
    if not is_3.any():
        return df
    fname_series = _fname(df)
    path_series  = _path(df)
    # PowerShell connecting to LDAP/LDAPS/SMB/GC = AD recon
    RECON_PORTS = re.compile(r":389\b|:636\b|:445\b|:3268\b|:3269\b", re.I)
    ps_recon = (
        is_3 &
        fname_series.str.lower().isin(["powershell.exe","pwsh.exe","powershell_ise.exe"]) &
        (path_series.str.contains(RECON_PORTS, na=False) |
         _desc(df).str.contains(RECON_PORTS, na=False))
    )
    return _flag(df, ps_recon, "D2:powershell_ad_recon")



    """SMB share access to admin shares / named pipes (Event 5145). T1021.002. Conf: 0.85"""
    eid = df.get("event_id", pd.Series(dtype=int)) if "event_id" in df.columns else pd.Series(dtype=int)
    is_5145 = pd.to_numeric(eid, errors="coerce") == 5145
    if not is_5145.any():
        return df
    # svcctl / atsvc / samr = lateral movement via service/task/SAM
    path_series = _path(df)
    desc_series = _desc(df)
    admin_pipe = is_5145 & (
        path_series.str.contains(r"svcctl|atsvc|samr|lsarpc|netlogon|srvsvc", na=False, case=False) |
        desc_series.str.contains(r"svcctl|atsvc|samr|lsarpc|netlogon|srvsvc", na=False, case=False)
    )
    df = _flag(df, admin_pipe, "X10:smb_lateral_movement_pipe")
    admin_share = is_5145 & (
        path_series.str.contains(r"ADMIN\$|IPC\$|C\$|D\$", na=False) |
        desc_series.str.contains(r"ADMIN\$|IPC\$|C\$|D\$", na=False)
    )
    df = _flag(df, admin_share, "X10:smb_admin_share_access")
    # Fallback: any 5145 not yet flagged is notable
    unflagged = is_5145 & (df['rule_flags'].apply(len) == 0)
    return _flag(df, unflagged, "X10:smb_share_object_access")


def rule_A3_named_pipe_abuse(df):
    """Named pipe create/connect events (Sysmon 17/18) from non-system processes. T1559. Conf: 0.78

    IMPORTANT: Sysmon Event 17 = PipeCreated, Sysmon Event 18 = PipeConnected.
    Windows Application Event 18 = Windows Update Agent install success.
    Must restrict to Sysmon/evtx channel with Sysmon provider only.
    """
    eid = df.get("event_id", pd.Series(dtype=int)) if "event_id" in df.columns else pd.Series(dtype=int)
    pipe_mask = pd.to_numeric(eid, errors="coerce").isin([17, 18])
    if not pipe_mask.any():
        return df
    # Only fire on Sysmon events — check channel or source name
    src = df.get("source", pd.Series("", index=df.index)).fillna("")
    chan = df.get("channel", pd.Series("", index=df.index)).fillna("")
    fname_series = _fname(df)
    # Sysmon events have source containing 'Microsoft-Windows-Sysmon' or channel 'Microsoft-Windows-Sysmon/Operational'
    # Also check: Sysmon events never have source_name = 'Windows Update Agent'
    is_sysmon = (
        src.str.contains(r"sysmon|evtx", case=False, na=False) &
        ~fname_series.str.contains(r"windows update|wua|msi|installer", case=False, na=False)
    )
    SYSTEM_PIPE_PROCS = {"system", "services.exe", "lsass.exe", "svchost.exe",
                         "spoolsv.exe", "wininit.exe", "csrss.exe"}
    non_system = pipe_mask & is_sysmon & ~fname_series.str.lower().isin(SYSTEM_PIPE_PROCS)
    return _flag(df, non_system, "A3:suspicious_named_pipe")


# ══════════════════════════════════════════════════════════════════════════════
# RULE REGISTRY — 32 rules
# ══════════════════════════════════════════════════════════════════════════════

STATIC_RULES = [
    ("T1 — $SI vs $FN mismatch",            rule_T1_si_fn_mismatch),
    ("T2 — Sequence violation",              rule_T2_sequence_violation),
    ("T3 — Timestamp clustering",            rule_T3_timestamp_clustering),
    ("L1 — Windows log cleared",             rule_L1_windows_log_cleared),
    ("L2 — Linux log/history cleared",       rule_L2_linux_log_cleared),
    ("L3 — Prefetch deleted",                rule_L3_prefetch_deleted),
    ("L4 — auditd tampered",                 rule_L4_auditd_tampered),
    ("L5 — USN journal gap",                 rule_L5_usn_journal_gap),
    ("E1 — Deleted after execution",         rule_E1_deleted_after_execution),
    ("E2 — Process masquerade",              rule_E2_process_masquerade),
    ("E3 — Abnormal parent-child",           rule_E3_abnormal_parent_child),
    ("E4 — LOLBAS execution",                rule_E4_lolbas_execution),
    ("P1 — Orphaned Run key",                rule_P1_orphaned_run_key),
    ("P2 — Scheduled task no binary",        rule_P2_scheduled_task_no_binary),
    ("P3 — Service no binary",               rule_P3_service_no_binary),
    ("P4 — Linux cron no binary",            rule_P4_linux_cron_no_binary),
    ("S1 — Wiping patterns",                 rule_S1_wiping_patterns),
    ("S2 — Alternate data stream",           rule_S2_alternate_data_stream),
    ("S3 — VSS deletion",                    rule_S3_vss_deletion),
    ("S4 — Hidden executables",              rule_S4_hidden_files),
    ("X1 — Security tool disabled",          rule_X1_security_tool_disabled),
    ("X2 — Event logging disabled",          rule_X2_event_logging_disabled),
    ("O1 — High entropy executable",         rule_O1_high_entropy),
    ("O2 — Compile after delivery",          rule_O2_compile_after_delivery),
    ("O3 — Command obfuscation",             rule_O3_command_obfuscation),
    ("B1 — BITS job abuse",                  rule_B1_bits_abuse),
    ("A1 — Setuid/setgid abuse",             rule_A1_setuid_setgid),
    ("A2 — UAC bypass registry",             rule_A2_uac_bypass),
    ("R1 — Suspicious registry mod",         rule_R1_suspicious_registry),
    ("F1 — Permission modification",         rule_F1_permission_modification),
    ("V1 — Direct volume access",            rule_V1_direct_volume_access),
    ("C1 — Root certificate installed",      rule_C1_root_certificate),
]


def run_static_rules(df):
    """
    Run all 32 static rules. Each is independent and try/except wrapped.
    A failing rule is logged and skipped — never stops the pipeline.
    """
    for name, fn in STATIC_RULES:
        try:
            df = fn(df)
        except Exception as e:
            print(f"    [!] Rule skipped ({name}): {e}")
    return df


# ══════════════════════════════════════════════════════════════════════════════
# RULES FROM RESEARCH PROPOSAL APPENDIX A
# Additional rules specifically requested by the professor
# ══════════════════════════════════════════════════════════════════════════════

def rule_X3_fractional_second_anomaly(df):
    """
    R-ATTR-002 — Fractional second timestamp anomaly.
    Files with .000000000 nanoseconds in USER paths when system-wide baseline
    shows non-zero fractions indicate manual timestamp setting (timestomping).

    RESTRICTED to user paths only: Windows/Program Files legitimately have
    many .000 timestamps from installer operations. Only user-created files
    (in Users/, Downloads/, Desktop/, Documents/, AppData/) should be flagged.
    Confidence: 0.72  MITRE: T1070.006
    """
    if not _has(df, "si_modified"):
        return df
    valid = df["si_modified"].notna()
    if not valid.any():
        return df
    try:
        # Only check files in user paths
        path_lower = _path(df).str.lower()
        in_user_path = path_lower.str.contains(
            r"/users/|\\users\\|/desktop|\\desktop|/downloads|\\downloads|"
            r"/documents|\\documents|/appdata|\\appdata",
            na=False, regex=True)
        # Compute baseline on user paths only
        user_valid = valid & in_user_path
        if user_valid.sum() < 20:
            return df  # Not enough user files to establish baseline
        user_ts = df.loc[user_valid, "si_modified"]
        non_zero_pct = (~user_ts.dt.nanosecond.eq(0)).mean()
        if non_zero_pct < 0.60:
            return df  # System does not consistently use nanosecond precision
        # Flag user-path files with zero nanoseconds
        zero_ns = valid & in_user_path & (df["si_modified"].dt.nanosecond == 0)
        mask = zero_ns & ~_col(df, "is_dir", False).fillna(False)
        # Extra filter: only executables and scripts in user paths
        mask = mask & _fname(df).str.lower().str.contains(
            r"\.exe$|\.dll$|\.ps1$|\.bat$|\.vbs$|\.js$|\.py$|\.bin$",
            na=False, regex=True)
        df = _flag(df, mask, "X3:fractional_second_anomaly")
    except Exception:
        pass
    return df


def rule_X4_registry_mru_consistency(df):
    """
    R-REL-008 — Registry MRU list vs MFT timestamp consistency.
    Files in the Most Recently Used (MRU) registry list should have
    accessed timestamps consistent with their MRU entry timestamp.
    A large discrepancy indicates either MFT timestamp manipulation
    or MRU entry fabrication.
    Confidence: 0.72  MITRE: T1070.006
    """
    mru = df[
        _path(df).str.contains(
            r"recentdocs|mru|openwithdlg|compdlg32|lastvisited",
            case=False, na=False, regex=True
        )
    ]
    if mru.empty:
        return df
    mft = df[_col(df, "source", "") == "mft"]
    if mft.empty:
        return df
    # Check if MRU-referenced files have consistent timestamps
    def _mru_inconsistent(row):
        fname = _norm(row.get("filename", ""))
        if not fname:
            return False
        mft_matches = mft[mft["filename"].str.lower() == fname]
        if mft_matches.empty:
            return False
        mru_ts = row.get("created") or row.get("modified")
        mft_ts = mft_matches.iloc[0].get("accessed")
        if pd.isna(mru_ts) or pd.isna(mft_ts):
            return False
        try:
            delta = abs((mru_ts - mft_ts).total_seconds())
            return delta > 3600  # >1 hour discrepancy
        except Exception:
            return False
    idx = mru.index[mru.apply(_mru_inconsistent, axis=1)]
    return _flag(df, df.index.isin(idx), "X4:mru_timestamp_inconsistency")


def rule_X5_event_sequence_continuity(df):
    """
    R-SEQ-001 — Event log record ID sequence continuity.
    Windows Event Log record IDs increment monotonically.
    Gaps in record IDs indicate selective event deletion.
    Confidence: 0.75  MITRE: T1070.001
    """
    evtlog = df[_src(df, "evtx|event_log|plaso")]
    if evtlog.empty or "inode" not in evtlog.columns:
        return df
    evtlog_sorted = evtlog.copy()
    evtlog_sorted["_rec"] = pd.to_numeric(evtlog_sorted["inode"], errors="coerce")
    evtlog_sorted = evtlog_sorted.dropna(subset=["_rec"]).sort_values("_rec")
    if len(evtlog_sorted) < 3:
        return df
    # Any gap > 1 in record IDs
    gaps = evtlog_sorted.index[evtlog_sorted["_rec"].diff() > 1]
    return _flag(df, df.index.isin(gaps), "X5:event_record_id_gap")


def rule_X6_process_creation_rate(df):
    """
    R-STAT-005 — Abnormal process creation rate.
    Automated tool execution or lateral movement produces abnormally
    high process creation rates in short time windows.
    Uses 3-sigma detection over 5-minute windows.
    Confidence: 0.72  MITRE: T1059
    """
    evtlog = df[_src(df, "evtx|event_log|plaso|security")]
    if evtlog.empty or "created" not in evtlog.columns:
        return df
    proc_events = evtlog[
        _col(evtlog, "description", "").str.contains("4688|process creation", case=False, na=False)
    ]
    if len(proc_events) < 10:
        return df
    try:
        ts = proc_events["created"].dropna()
        counts = ts.dt.floor("5min").value_counts()
        if len(counts) < 3:
            return df
        mean_c = counts.mean()
        std_c  = counts.std()
        if std_c == 0:
            return df
        threshold = mean_c + 3 * std_c
        high_windows = counts[counts > threshold].index
        def _in_high_window(row):
            t = row.get("created")
            if pd.isna(t):
                return False
            return any(
                abs((t.floor("5min") - w).total_seconds()) < 1
                for w in high_windows
            )
        idx = proc_events.index[proc_events.apply(_in_high_window, axis=1)]
        return _flag(df, df.index.isin(idx), "X6:process_creation_spike")
    except Exception:
        return df


# Add the new rules to STATIC_RULES
STATIC_RULES.extend([
    ("X3 — Fractional second timestamp anomaly",  rule_X3_fractional_second_anomaly),
    ("X4 — Registry MRU timestamp inconsistency", rule_X4_registry_mru_consistency),
    ("X5 — Event record ID gap",                  rule_X5_event_sequence_continuity),
    ("X6 — Process creation rate spike",           rule_X6_process_creation_rate),
    # New rules added during real-world EVTX testing
    ("X6b — WMI event subscription persistence",  rule_X6_wmi_persistence),
    ("P5 — Service shell launcher / random name",  rule_P5_service_cmdline_abuse),
    ("X7 — LSASS memory access (Sysmon 10)",       rule_X7_lsass_access),
    ("X8 — DSRM password change (Event 4794)",     rule_X8_dsrm_password),
    ("X9 — Sysmon RuleName attack tag",            rule_X9_sysmon_rulename_alert),
    ("X10 — SMB lateral movement (Event 5145)",    rule_X10_smb_lateral_movement),
    ("D2 — PowerShell AD recon (Sysmon Event 3)",  rule_D2_powershell_ad_recon),
    ("A3 — Suspicious named pipe (Sysmon 17/18)",  rule_A3_named_pipe_abuse),
    # Missing rules restored to reach 54+ total
    ("T4 — FN created before SI created",          rule_T4_fn_si_created_violation),
    ("T5 — File predates OS install date",          rule_T5_predates_os_install),
    ("E5 — Execution from network share",           rule_E5_network_share_execution),
    ("E6 — Unsigned binary in system32",            rule_E6_unsigned_system32),
    ("O4 — String obfuscation / reversal",          rule_O4_string_obfuscation),
    ("B2 — BITS suspicious URL download",           rule_B2_bits_suspicious_url),
    ("R2 — Autorun key to temp path",               rule_R2_autorun_temp_path),
    ("F2 — World-writable system file",             rule_F2_world_writable_system),
    ("V2 — Raw disk access by non-system",          rule_V2_raw_disk_read),
    ("C2 — Self-signed root certificate",           rule_C2_self_signed_root_cert),
    ("D1 — Process creation spike",                 rule_D1_process_count_spike),
    ("D3 — svchost wrong parent",                   rule_D3_svchost_wrong_parent),
    ("D4 — System process wrong path",              rule_D4_system_process_wrong_path),
])

# Alias for backward compatibility
apply_all_rules = run_static_rules
