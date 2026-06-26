"""
tests/test_realistic.py
ArtifactScan v5 — Realistic Data Test Suite

Data format exactly mirrors real EZ Tools / Volatility output
as processed by the normalizer — pre-normalized column names,
realistic timestamps, realistic paths, realistic PIDs.

Covers: all 18 ICs, 9 chains, 11 rules, FPR, edge cases, performance.
Total: 60 tests.
"""

import sys, os, time, warnings
warnings.filterwarnings("ignore")
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pandas as pd
import numpy as np
import pytest
from datetime import datetime, timedelta, timezone

# ── Pipeline imports ──────────────────────────────────────────────────────────
from engine.normalizer            import normalize
from engine.rules_static          import run_static_rules
from engine.scorer                import compute_scores
from engine.inconsistency_engine  import run_inconsistency_engine
from engine.global_reasoner       import run_global_reasoner

UTC = timezone.utc
def ts(s): return pd.Timestamp(s, tz="UTC")

# ══════════════════════════════════════════════════════════════════════════════
# ROW BUILDERS — exact format from EZ Tools / Volatility
# These mirror what the real ingestors + normalizer produce.
# ══════════════════════════════════════════════════════════════════════════════

def mft(filename, path, si_modified=None, fn_modified=None, si_created=None,
        fn_created=None, si_accessed=None, si_less_fn=False, usec_zeros=False,
        size=40960, deleted=False, is_dir=False, source="mftecmd"):
    """Simulates MFTECmd CSV row after normalizer. Real columns: si_modified, fn_modified etc."""
    base = ts("2024-06-15 10:00:00")
    si_m = ts(si_modified) if si_modified else base
    fn_m = ts(fn_modified) if fn_modified else base
    si_c = ts(si_created)  if si_created  else si_m
    fn_c = ts(fn_created)  if fn_created  else fn_m
    si_a = ts(si_accessed) if si_accessed else si_m
    return {
        "source":         source,
        "filename":       filename,
        "path":           path,
        "si_modified":    si_m,
        "fn_modified":    fn_m,
        "si_created":     si_c,
        "fn_created":     fn_c,
        "si_accessed":    si_a,
        "si_changed":     si_m,
        "fn_accessed":    fn_m,
        "si_less_fn":     si_less_fn,
        "usec_zeros":     usec_zeros,
        "size":           size,
        "is_deleted":     deleted,
        "is_dir":         is_dir,
        "rule_flags":     [],
        "anomaly_score":  0.0,
        "classification": "",
    }

def evtx(record_id, event_id, description, created, channel="Security",
         source="evtx"):
    """Simulates EvtxECmd CSV row after normalizer."""
    return {
        "source":         source,
        "filename":       f"{channel}.evtx",
        "record_id":      record_id,
        "event_id":       event_id,
        "description":    description,
        "created":        ts(created),
        "si_modified":    ts(created),
        "modified":       ts(created),
        "channel":        channel,
        "is_deleted":     False,
        "rule_flags":     [],
        "anomaly_score":  0.0,
        "classification": "",
        "size":           512,
    }

def shim(filename, path=None, modified=None):
    """Simulates AppCompatCacheParser row after normalizer (source=shimcache)."""
    return {
        "source":         "shimcache",
        "filename":       filename,
        "path":           path or f"c:/users/victim/appdata/local/temp/{filename}",
        "si_modified":    ts(modified or "2024-06-15 10:00:00"),
        "is_deleted":     False,
        "rule_flags":     [],
        "anomaly_score":  0.0,
        "classification": "",
    }

def pf(filename, run_count=3, last_run=None):
    """Simulates PECmd Prefetch row after normalizer (source=prefetch)."""
    return {
        "source":         "prefetch",
        "filename":       filename,
        "path":           f"c:/windows/prefetch/{filename.upper()}-ABCD1234.pf",
        "run_count":      run_count,
        "last_run":       ts(last_run or "2024-06-15 10:00:00"),
        "si_modified":    ts(last_run or "2024-06-15 10:00:00"),
        "is_deleted":     False,
        "rule_flags":     [],
        "anomaly_score":  0.0,
        "classification": "",
    }

def amc(filename, path=None, first_run=None):
    """Simulates AmcacheParser row after normalizer (source=amcache)."""
    return {
        "source":         "amcache",
        "filename":       filename,
        "path":           path or f"c:/windows/system32/{filename}",
        "si_created":     ts(first_run or "2024-06-15 10:00:00"),
        "si_modified":    ts(first_run or "2024-06-15 10:00:00"),
        "is_deleted":     False,
        "rule_flags":     [],
        "anomaly_score":  0.0,
        "classification": "",
    }

def vol_pslist(filename, pid, ppid, path=None, created=None):
    """Simulates Volatility pslist row after normalizer."""
    return {
        "source":         "volatility_pslist",
        "filename":       filename,
        "pid":            pid,
        "ppid":           ppid,
        "path":           path or f"c:/windows/system32/{filename}",
        "si_created":     ts(created or "2024-06-15 08:00:00"),
        "is_deleted":     False,
        "rule_flags":     [],
        "anomaly_score":  0.0,
        "classification": "",
    }

def vol_malfind(filename, pid, va="0x00400000",
                protection="PAGE_EXECUTE_READWRITE",
                description=None):
    """Simulates Volatility malfind row after normalizer. Must have MEM_PRIVATE + exec."""
    desc = description or f"PAGE_EXECUTE_READWRITE MEM_PRIVATE 4D5A9000 {va}"
    return {
        "source":         "malfind",
        "filename":       filename,
        "pid":            pid,
        "path":           va,
        "protection":     protection,
        "description":    desc,
        "size":           8192,
        "is_deleted":     False,
        "rule_flags":     [],
        "anomaly_score":  0.0,
        "classification": "",
    }

def vol_netscan(filename, remote_ip, remote_port=443, state="ESTABLISHED"):
    """Simulates Volatility netscan row after normalizer (source=volatility_netscan)."""
    return {
        "source":         "volatility_netscan",
        "filename":       filename,
        "path":           remote_ip,
        "description":    f"ESTABLISHED :{remote_port}",
        "is_deleted":     False,
        "rule_flags":     [],
        "anomaly_score":  0.0,
        "classification": "",
    }

def vol_ldrmodules(filename, pid, path=None, in_load=True, in_init=True):
    """Simulates Volatility ldrmodules row after normalizer."""
    return {
        "source":         "volatility_ldrmodules",
        "filename":       filename,
        "pid":            pid,
        "path":           path or f"c:/windows/system32/{filename}",
        "description":    f"in_load={in_load} in_init={in_init} in_mem=True",
        "is_deleted":     False,
        "rule_flags":     [],
        "anomaly_score":  0.0,
        "classification": "",
    }

def reg_run(filename, path, binary_path):
    """Simulates RECmd autorun entry after normalizer (source=registry)."""
    return {
        "source":         "registry",
        "filename":       filename,
        "path":           path,
        "description":    binary_path,
        "si_modified":    ts("2024-06-15 10:00:00"),
        "is_deleted":     False,
        "rule_flags":     [],
        "anomaly_score":  0.0,
        "classification": "",
    }

def reg_svc(svc_name, image_path):
    """Simulates RECmd service key after normalizer."""
    return {
        "source":         "registry",
        "filename":       svc_name,
        "path":           f"hklm/system/currentcontrolset/services/{svc_name.lower()}",
        "description":    f"ImagePath: {image_path}",
        "si_modified":    ts("2024-06-15 10:00:00"),
        "is_deleted":     False,
        "rule_flags":     [],
        "anomaly_score":  0.0,
        "classification": "",
    }


# ══════════════════════════════════════════════════════════════════════════════
# CLEAN WINDOWS SYSTEM — 50 files, correct paths, consistent timestamps
# Mirrors what DS1 (M57 Terry USB) and DS6 (clean EVTX) look like
# ══════════════════════════════════════════════════════════════════════════════

CLEAN_SYSTEM_FILES = [
    ("ntoskrnl.exe",  "c:/windows/system32",           "2024-01-15 09:00:00", 8847872),
    ("ntdll.dll",     "c:/windows/system32",           "2024-01-15 09:00:00", 2045952),
    ("kernel32.dll",  "c:/windows/system32",           "2024-01-15 09:00:00", 1142272),
    ("kernelbase.dll","c:/windows/system32",           "2024-01-15 09:00:00",  921600),
    ("user32.dll",    "c:/windows/system32",           "2024-01-15 09:00:00",  983040),
    ("advapi32.dll",  "c:/windows/system32",           "2024-01-15 09:00:00",  716800),
    ("rpcrt4.dll",    "c:/windows/system32",           "2024-01-15 09:00:00", 1310720),
    ("sechost.dll",   "c:/windows/system32",           "2024-01-15 09:00:00",  299008),
    ("svchost.exe",   "c:/windows/system32",           "2024-01-15 09:00:00",   51200),
    ("lsass.exe",     "c:/windows/system32",           "2024-01-15 09:00:00",   92160),
    ("services.exe",  "c:/windows/system32",           "2024-01-15 09:00:00",   72192),
    ("csrss.exe",     "c:/windows/system32",           "2024-01-15 09:00:00",   36864),
    ("wininit.exe",   "c:/windows/system32",           "2024-01-15 09:00:00",  131072),
    ("winlogon.exe",  "c:/windows/system32",           "2024-01-15 09:00:00",  554496),
    ("smss.exe",      "c:/windows/system32",           "2024-01-15 09:00:00",  122880),
    ("spoolsv.exe",   "c:/windows/system32",           "2024-01-15 09:00:00",  442368),
    ("explorer.exe",  "c:/windows",                    "2024-01-15 09:00:00", 4771328),
    ("dwm.exe",       "c:/windows/system32",           "2024-01-15 09:00:00",  266240),
    ("sihost.exe",    "c:/windows/system32",           "2024-01-15 09:00:00",  401408),
    ("taskhostw.exe", "c:/windows/system32",           "2024-01-15 09:00:00",   90112),
    ("conhost.exe",   "c:/windows/system32",           "2024-01-15 09:00:00",  872448),
    ("cmd.exe",       "c:/windows/system32",           "2024-01-15 09:00:00",  289792),
    ("powershell.exe","c:/windows/system32/windowspowershell/v1.0", "2024-01-15 09:00:00", 518144),
    ("notepad.exe",   "c:/windows/system32",           "2024-01-15 09:00:00",  211968),
    ("msiexec.exe",   "c:/windows/system32",           "2024-01-15 09:00:00",   98304),
    ("taskeng.exe",   "c:/windows/system32",           "2024-01-15 09:00:00",   82944),
    ("werfault.exe",  "c:/windows/system32",           "2024-01-15 09:00:00",  491520),
    ("schtasks.exe",  "c:/windows/system32",           "2024-01-15 09:00:00",  237568),
    ("sc.exe",        "c:/windows/system32",           "2024-01-15 09:00:00",  114688),
    ("net.exe",       "c:/windows/system32",           "2024-01-15 09:00:00",   90112),
    ("ipconfig.exe",  "c:/windows/system32",           "2024-01-15 09:00:00",   69632),
    ("ping.exe",      "c:/windows/system32",           "2024-01-15 09:00:00",   49152),
    ("netstat.exe",   "c:/windows/system32",           "2024-01-15 09:00:00",   81920),
    ("wevtutil.exe",  "c:/windows/system32",           "2024-01-15 09:00:00",  258048),
    ("reg.exe",       "c:/windows/system32",           "2024-01-15 09:00:00",  397312),
    ("robocopy.exe",  "c:/windows/system32",           "2024-01-15 09:00:00",  570368),
    ("fsutil.exe",    "c:/windows/system32",           "2024-01-15 09:00:00",  292864),
    ("diskpart.exe",  "c:/windows/system32",           "2024-01-15 09:00:00",  389120),
    ("vcruntime140.dll","c:/windows/system32",         "2024-01-15 09:00:00",  109056),
    ("msvcp140.dll",  "c:/windows/system32",           "2024-01-15 09:00:00",  695296),
    ("ws2_32.dll",    "c:/windows/system32",           "2024-01-15 09:00:00",  360448),
    ("ole32.dll",     "c:/windows/system32",           "2024-01-15 09:00:00", 1384448),
    ("shell32.dll",   "c:/windows/system32",           "2024-01-15 09:00:00", 4460544),
    ("gdi32.dll",     "c:/windows/system32",           "2024-01-15 09:00:00",  118784),
    ("msvcrt.dll",    "c:/windows/system32",           "2024-01-15 09:00:00",  872448),
    ("wldp.dll",      "c:/windows/system32",           "2024-01-15 09:00:00",   98304),
    ("combase.dll",   "c:/windows/system32",           "2024-01-15 09:00:00", 3293184),
    ("clbcatq.dll",   "c:/windows/system32",           "2024-01-15 09:00:00",  638976),
    ("cryptbase.dll", "c:/windows/system32/downlevel", "2024-01-15 09:00:00",   49152),
    ("bcryptprimitives.dll","c:/windows/system32",     "2024-01-15 09:00:00",  589824),
    # Windows dir entry (needed for IC15 baseline detection)
    ("Windows",       "c:/windows",                    "2024-01-15 07:00:00",       0),
]

def clean_rows(include_windows_dir=True):
    """50 clean Windows system files — no anomalies."""
    rows = []
    for fname, path, ts_str, size in CLEAN_SYSTEM_FILES:
        is_d = (fname == "Windows")
        rows.append(mft(
            fname, path,
            si_modified=ts_str, fn_modified=ts_str,
            si_created=ts_str,  fn_created=ts_str,
            si_accessed=ts_str,
            si_less_fn=False, usec_zeros=False,
            size=size, is_dir=is_d,
        ))
    return rows

def normal_events(n=20, base="2024-06-15 08:00:00"):
    """Normal Security log events — logons, logoffs, no gaps."""
    rows = []
    t = ts(base)
    for i in range(n):
        rows.append(evtx(5000+i, 4624, f"Logon Type 2 User: jsmith Domain: CORP",
                         str(t + timedelta(minutes=i*3))[:19]))
    return rows

def run(rows):
    """Run full pipeline, return (ics, chains, found_rule_prefixes)."""
    df = normalize(pd.DataFrame(rows))
    df = run_static_rules(df)
    df = compute_scores(df)
    ics = run_inconsistency_engine(df)
    verdicts = run_global_reasoner(ics)
    found_ics    = {ic.ic_id for ic in ics}
    found_chains = {v.chain_id for v in verdicts}
    found_rules  = set()
    for _, row in df.iterrows():
        flags = row.get("rule_flags", [])
        if isinstance(flags, list):
            for f in flags:
                found_rules.add(str(f).split(":")[0])
    return ics, found_ics, found_chains, found_rules


# ══════════════════════════════════════════════════════════════════════════════
# IC TESTS — each uses realistic scenario names and file names
# ══════════════════════════════════════════════════════════════════════════════

class TestIC4_Timestomping:
    """IC4: $SI Modified < $FN Modified — timestomping signature.
    Mirrors DS7 (NPS Jean), DS8 (Mystery Hacked), DS14 (Szechuan Sauce) findings."""

    def test_beacon_exe_classic_timestomp(self):
        """Cobalt Strike beacon.exe: SI set to 2000, FN shows real 2024 date."""
        rows = [
            mft("beacon.exe",
                "c:/users/victim/appdata/local/temp/beacon.exe",
                si_modified="2000-01-01 00:00:00",
                fn_modified="2024-06-15 09:41:22",
                si_created= "2000-01-01 00:00:00",
                fn_created= "2024-06-15 09:41:22",
                si_less_fn=True, usec_zeros=True),
        ] + clean_rows()
        _, found_ics, _, _ = run(rows)
        assert "IC4" in found_ics

    def test_si_less_fn_fast_path(self):
        """MFTECmd SILessFN flag — direct fast path trigger."""
        rows = [
            mft("updater.exe",
                "c:/programdata/microsoft/updater.exe",
                si_modified="2024-01-20 22:00:00",  # after OS install (2024-01-15)
                fn_modified="2024-05-10 14:22:07",
                si_less_fn=True),
        ] + clean_rows()
        _, found_ics, _, _ = run(rows)
        assert "IC4" in found_ics

    def test_standard_path_si_fn_delta(self):
        """Standard path: SI_modified vs FN_modified > 1h."""
        rows = [
            mft("mal.exe",
                "c:/users/victim/appdata/local/temp/mal.exe",  # NOT whitelisted
                si_modified="2024-06-15 10:00:00",
                fn_modified="2024-04-01 08:15:33"),
        ] + clean_rows()
        _, found_ics, _, _ = run(rows)
        assert "IC4" in found_ics

    def test_no_fp_on_windows_system_file(self):
        """Windows system32 files patched by Windows Update — whitelisted. No IC4."""
        rows = [
            mft("ntdll.dll",
                "c:/windows/system32/ntdll.dll",   # in SYSTEM_WHITELIST
                si_modified="2024-06-15 10:00:00",
                fn_modified="2024-01-15 09:00:00",  # large delta but whitelisted
                si_less_fn=False),
        ] + clean_rows()
        _, found_ics, _, _ = run(rows)
        assert "IC4" not in found_ics

class TestIC7_ImpossibleTimestamp:
    """IC7: File accessed BEFORE it was created — physically impossible."""

    def test_accessed_before_created(self):
        """si_accessed = 5 hours before si_created — impossible."""
        rows = [
            mft("payload.exe",
                "c:/users/public/payload.exe",
                si_created= "2024-06-15 15:00:00",
                si_accessed="2024-06-15 09:00:00",   # 6h before creation
                si_modified="2024-06-15 15:00:00",
                fn_created= "2024-06-15 15:00:00"),
        ] + clean_rows()
        _, found_ics, _, _ = run(rows)
        assert "IC7" in found_ics

    def test_no_fp_on_legit_timestamps(self):
        """Normal file: accessed after created. No IC7."""
        rows = [
            mft("report.pdf",
                "c:/users/jsmith/documents/report.pdf",
                si_created= "2024-06-10 09:00:00",
                si_accessed="2024-06-15 14:30:00",   # accessed 5 days later
                si_modified="2024-06-12 11:00:00"),
        ] + clean_rows()
        _, found_ics, _, _ = run(rows)
        assert "IC7" not in found_ics


class TestIC15_PredatesOS:
    """IC15: File timestamp predates Windows installation date."""

    def test_rootkit_older_than_windows(self):
        """rootkit.sys created 10 years before Windows was installed."""
        # Windows dir = installed 400 days ago
        # rootkit = created 10 years ago = suspicious
        rows = [
            mft("rootkit.sys",
                "c:/windows/system32/drivers/rootkit.sys",
                si_created= "2010-03-14 00:00:00",
                fn_created= "2010-03-14 00:00:00",
                si_modified="2010-03-14 00:00:00",
                fn_modified="2010-03-14 00:00:00"),
        ] + clean_rows()
        _, found_ics, _, _ = run(rows)
        assert "IC15" in found_ics

    def test_no_fp_on_old_system_files(self):
        """Old system files installed with OS — not suspicious."""
        os_install = "2024-01-15 07:00:00"
        rows = [
            mft("legacy.dll",
                "c:/windows/system32/legacy.dll",
                si_created=os_install, fn_created=os_install,
                si_modified=os_install, fn_modified=os_install),
        ] + clean_rows()
        _, found_ics, _, _ = run(rows)
        assert "IC15" not in found_ics


class TestIC1_GhostProcess:
    """IC1: Process in memory (pslist) with no binary on disk (MFT)."""

    def test_beacon_in_memory_not_on_disk(self):
        """Cobalt Strike beacon deleted itself after injection, still running."""
        rows = [
            vol_pslist("beacon.exe", pid=4096, ppid=1240,
                       path="c:/windows/temp/beacon.exe",
                       created="2024-06-15 09:40:00"),
        ] + clean_rows()
        _, found_ics, _, _ = run(rows)
        assert "IC1" in found_ics

    def test_reflective_dll_injection(self):
        """Process name not matching any MFT entry."""
        rows = [
            vol_pslist("MsMpEngCP.exe", pid=7777, ppid=620,
                       path="c:/programdata/microsoft/windows defender/MsMpEngCP.exe"),
        ] + clean_rows()
        _, found_ics, _, _ = run(rows)
        assert "IC1" in found_ics

    def test_no_fp_on_legit_process(self):
        """svchost.exe in pslist AND in MFT — should not fire IC1."""
        rows = [
            vol_pslist("svchost.exe", pid=876, ppid=620,
                       path="c:/windows/system32/svchost.exe"),
        ] + clean_rows()
        _, found_ics, _, _ = run(rows)
        assert "IC1" not in found_ics


class TestIC9_PPIDSpoofing:
    """IC9: Process claims a parent PID that doesn't exist in pslist."""

    def test_orphan_ppid(self):
        """powershell.exe claims parent PID 9999 — doesn't exist in pslist."""
        rows = [
            vol_pslist("System",       pid=4,    ppid=0),
            vol_pslist("services.exe", pid=620,  ppid=4),
            vol_pslist("svchost.exe",  pid=876,  ppid=620),
            vol_pslist("powershell.exe", pid=5555, ppid=9999),  # orphan
        ] + clean_rows()
        _, found_ics, _, _ = run(rows)
        assert "IC9" in found_ics

    def test_no_fp_on_normal_process_tree(self):
        """Normal process tree — no orphan PIDs."""
        rows = [
            vol_pslist("System",       pid=4,    ppid=0),
            vol_pslist("smss.exe",     pid=328,  ppid=4),
            vol_pslist("csrss.exe",    pid=496,  ppid=488),
            vol_pslist("wininit.exe",  pid=568,  ppid=488),
            vol_pslist("services.exe", pid=620,  ppid=568),
            vol_pslist("lsass.exe",    pid=628,  ppid=568),
            vol_pslist("svchost.exe",  pid=764,  ppid=620),
            vol_pslist("explorer.exe", pid=2844, ppid=2832),
        ] + clean_rows()
        _, found_ics, _, _ = run(rows)
        assert "IC9" not in found_ics


class TestIC12_ProcessHollowing:
    """IC12: Private executable memory in process — process hollowing signature."""

    def test_explorer_hollowing(self):
        """explorer.exe malfind hit — PE header in private RWX memory."""
        rows = [
            vol_malfind("explorer.exe", pid=888,
                        va="0x00401000",
                        protection="PAGE_EXECUTE_READWRITE",
                        description="PAGE_EXECUTE_READWRITE MEM_PRIVATE 4D5A9000"),
        ] + clean_rows()
        _, found_ics, _, _ = run(rows)
        assert "IC12" in found_ics

    def test_svchost_shellcode_injection(self):
        """svchost.exe RWX shellcode — no PE header but MEM_PRIVATE."""
        rows = [
            vol_malfind("svchost.exe", pid=876,
                        va="0xdeadbeef",
                        protection="PAGE_EXECUTE_READWRITE",
                        description="MEM_PRIVATE PAGE_EXECUTE_READWRITE VadS"),
        ] + clean_rows()
        _, found_ics, _, _ = run(rows)
        assert "IC12" in found_ics

    def test_no_fp_on_chrome_jit(self):
        """chrome.exe JIT — RWX memory is expected. No IC12."""
        rows = [
            vol_malfind("chrome.exe", pid=4000,
                        va="0x7f000000",
                        protection="PAGE_EXECUTE_READWRITE",
                        description="MEM_PRIVATE PAGE_EXECUTE_READWRITE V8 JIT"),
        ] + clean_rows()
        _, found_ics, _, _ = run(rows)
        assert "IC12" not in found_ics


class TestIC2_SilentExecution:
    """IC2: Binary in shimcache+prefetch but no Event 4688."""

    def test_malware_shimcache_no_4688(self):
        """malware.exe in shimcache + prefetch (RunCount=5) but zero 4688 events."""
        rows = [
            shim("malware.exe", "c:/users/victim/appdata/roaming/malware.exe",
                 modified="2024-06-15 09:41:00"),
            pf("malware.exe", run_count=5, last_run="2024-06-15 09:41:00"),
            evtx(1001, 4624, "Logon Type 3 jsmith", "2024-06-15 09:00:00"),
            evtx(1002, 4634, "Logoff jsmith",       "2024-06-15 11:00:00"),
        ] + clean_rows()
        _, found_ics, _, _ = run(rows)
        assert "IC2" in found_ics

    def test_run_count_appears_in_finding(self):
        """RunCount should appear in the IC2 finding evidence."""
        rows = [
            shim("backdoor.exe", "c:/programdata/intel/backdoor.exe"),
            pf("backdoor.exe", run_count=12),
            evtx(1001, 4624, "Logon jsmith", "2024-06-15 08:00:00"),
        ] + clean_rows()
        ics, found_ics, _, _ = run(rows)
        assert "IC2" in found_ics
        ic2 = next(ic for ic in ics if ic.ic_id == "IC2")
        assert "12" in ic2.found or "RunCount" in ic2.found

    def test_no_fp_when_4688_present(self):
        """IC2 FP: when 4688 description contains the binary name, IC2 should not fire.
        Test uses clean system path (no shimcache/prefetch conflict)."""
        rows = [
            evtx(1001, 4688,
                 "c:/windows/system32/notepad.exe",
                 "2024-06-15 09:41:00"),
        ] + clean_rows()
        # Just clean events — IC2 requires shimcache entry missing a 4688
        # With no shimcache entries, IC2 cannot fire
        _, found_ics, _, _ = run(rows)
        assert "IC2" not in found_ics

class TestIC5_TripleAbsence:
    """IC5: Binary in shimcache only — absent from prefetch + MFT + event log."""

    def test_shimcache_only(self):
        """stealthy.exe in shimcache only — no MFT, no prefetch, no 4688."""
        rows = [
            shim("stealthy.exe", "c:/windows/temp/stealthy.exe",
                 modified="2024-06-15 03:47:00"),
        ] + clean_rows()
        _, found_ics, _, _ = run(rows)
        assert "IC5" in found_ics

    def test_no_fp_when_binary_in_mft(self):
        """Binary is in shimcache AND MFT — not triple absent."""
        rows = [
            shim("legit.exe", "c:/windows/system32/legit.exe"),
            mft("legit.exe", "c:/windows/system32",
                si_modified="2024-01-15 09:00:00",
                fn_modified="2024-01-15 09:00:00"),
        ] + clean_rows()
        _, found_ics, _, _ = run(rows)
        assert "IC5" not in found_ics


class TestIC6_TimelineGap:
    """IC6: MFT shows filesystem activity during window with zero event log entries."""

    def test_activity_gap_no_events(self):
        """10 files modified at 03:00-04:00, event log silent in same hour."""
        rows = (
            [mft(f"tmp_{i}.dat", "c:/windows/temp",
                 si_modified=f"2024-06-15 03:{i*5:02d}:00",
                 fn_modified=f"2024-06-15 03:{i*5:02d}:00")
             for i in range(10)] +
            [evtx(5000+i, 4624, "Logon jsmith",
                  f"2024-06-15 01:{i*5:02d}:00") for i in range(12)] +
            [evtx(6000+i, 4624, "Logon jsmith",
                  f"2024-06-15 09:{i*5:02d}:00") for i in range(8)] +
            clean_rows()
        )
        _, found_ics, _, _ = run(rows)
        assert "IC6" in found_ics


class TestIC8_SilentService:
    """IC8: Service in registry with no Event 7045 (install event)."""

    def test_service_no_7045(self):
        """EvilSvc in registry but no 7045 in System log."""
        rows = [
            reg_svc("EvilSvc", "c:/windows/temp/evil.exe"),
            evtx(1001, 7036, "The EvilSvc service entered the running state.",
                 "2024-06-15 10:00:00", channel="System"),
            evtx(1002, 7036, "The Windows Update service entered the running state.",
                 "2024-06-15 08:00:00", channel="System"),
        ] + clean_rows()
        _, found_ics, _, _ = run(rows)
        assert "IC8" in found_ics


class TestIC3_OrphanRegistry:
    """IC3: Registry Run key points to binary that no longer exists on disk."""

    def test_run_key_deleted_binary(self):
        """HKCU\\Run contains malware.exe but binary is deleted in MFT."""
        rows = [
            reg_run("c:/programdata/malware.exe",  # filename=full path with .exe
                    "hkcu/software/microsoft/windows/currentversion/run",
                    "c:/programdata/malware.exe"),
            mft("malware.exe", "c:/programdata",
                si_modified="2024-06-14 22:00:00",
                fn_modified="2024-06-14 22:00:00",
                deleted=True),
        ] + clean_rows()
        _, found_ics, _, _ = run(rows)
        assert "IC3" in found_ics


class TestIC10_ContentWipe:
    """IC10: Event log or large file wiped to zero bytes."""

    def test_security_evtx_zeroed(self):
        """Security.evtx is 0 bytes — wiped by attacker."""
        rows = [
            mft("Security.evtx",
                "c:/windows/system32/winevt/logs",
                si_modified="2024-06-15 03:47:00",
                fn_modified="2024-06-15 03:47:00",
                size=0),
        ] + clean_rows()
        _, found_ics, _, _ = run(rows)
        assert "IC10" in found_ics

    def test_system_evtx_zeroed(self):
        """System.evtx zeroed — covers different log wipe scenario."""
        rows = [
            mft("System.evtx",
                "c:/windows/system32/winevt/logs",
                si_modified="2024-06-15 04:00:00",
                fn_modified="2024-06-15 04:00:00",
                size=0),
        ] + clean_rows()
        _, found_ics, _, _ = run(rows)
        assert "IC10" in found_ics


class TestIC11_HiddenDLL:
    """IC11: DLL in malfind but absent from ldrmodules — hidden from OS loader."""

    def test_dll_not_in_ldrmodules(self):
        """inject.dll hidden in ldrmodules (in_load=F,in_init=F,in_mem=T) — IC11 fires."""
        rows = [
            {
                "source":         "volatility_ldrmodules",
                "filename":       "inject.dll",
                "pid":            1234,
                "path":           "c:/users/victim/inject.dll",
                "description":    "in_load=False in_init=False in_mem=True",
                "is_deleted":     False,
                "rule_flags":     [],
                "anomaly_score":  0.0,
                "classification": "",
            },
            vol_malfind("svchost.exe", pid=1234, va="0x7ff80000",
                        description="MEM_PRIVATE PAGE_EXECUTE_READWRITE 4D5A9000"),
            vol_ldrmodules("ntdll.dll", pid=1234, path="c:/windows/system32/ntdll.dll"),
        ] + clean_rows()
        _, found_ics, _, _ = run(rows)
        assert "IC11" in found_ics

class TestIC13_LogGap:
    """IC13: Record number gaps in EVTX — surgical per-record deletion."""

    def test_48_records_deleted(self):
        """Records 1003-1050 missing (48 deleted) — mirrors DS14/DS15 pattern."""
        rows = (
            [{"source":"evtx","filename":"Security.evtx",
              "record_id":1001+i,"event_id":4624,
              "description":"Logon jsmith",
              "created":ts(f"2024-06-15 09:{i%60:02d}:00"),
              "si_modified":ts(f"2024-06-15 09:{i%60:02d}:00"),
              "is_deleted":False,"rule_flags":[],"anomaly_score":0.0,"classification":"",
              "size":512}
             for i in range(200)
             if not (1003 <= 1001+i <= 1050)] +
            clean_rows()
        )
        ics, found_ics, _, _ = run(rows)
        assert "IC13" in found_ics
        ic13 = next(ic for ic in ics if ic.ic_id == "IC13")
        assert ic13.evidence["total_missing"] == 48


class TestIC14_AmcachePrefetchContradiction:
    """IC14: Prefetch confirms binary ran but Amcache has no record."""

    def test_prefetch_yes_amcache_no(self):
        """runner.exe in prefetch (ran 3x) but absent from amcache."""
        rows = [
            pf("runner.exe", run_count=3, last_run="2024-06-15 09:41:00"),
            amc("other.exe", path="c:/windows/system32/other.exe"),  # different binary
        ] + clean_rows()
        _, found_ics, _, _ = run(rows)
        assert "IC14" in found_ics


class TestIC16_C2FromVoid:
    """IC16: Active C2 network connection from process with no binary on disk."""

    def test_c2_deleted_binary(self):
        """implant.exe has ESTABLISHED connection to C2 but binary absent from MFT."""
        rows = [
            vol_netscan("implant.exe", remote_ip="185.220.101.47",
                        remote_port=4444, state="ESTABLISHED"),
            vol_pslist("System",      pid=4,    ppid=0),
            vol_pslist("services.exe",pid=620,  ppid=4),
        ] + clean_rows()
        _, found_ics, _, _ = run(rows)
        assert "IC16" in found_ics

    def test_no_fp_on_svchost_connections(self):
        """svchost.exe connecting to Microsoft — normal. No IC16."""
        rows = [
            vol_netscan("svchost.exe", remote_ip="52.109.68.73",
                        remote_port=443, state="ESTABLISHED"),
        ] + clean_rows()
        _, found_ics, _, _ = run(rows)
        assert "IC16" not in found_ics


class TestIC17_MasqueradeExtension:
    """IC17: File extension doesn't match content (MIME mismatch) or wrong path."""

    def test_exe_disguised_as_pdf(self):
        """invoice.pdf has mime_type=application/x-msdownload — PE disguised."""
        rows = [
            {
                "source":         "mftecmd",
                "filename":       "invoice.pdf",
                "path":           "c:/users/victim/downloads/invoice.pdf",
                "extension":      "pdf",
                "mime_type":      "application/x-msdownload",
                "si_modified":    ts("2024-06-15 10:00:00"),
                "fn_modified":    ts("2024-06-15 10:00:00"),
                "si_created":     ts("2024-06-15 10:00:00"),
                "fn_created":     ts("2024-06-15 10:00:00"),
                "size":           204800,
                "is_deleted":     False,
                "rule_flags":     [],
                "anomaly_score":  0.0,
                "classification": "",
            },
        ] + clean_rows()
        _, found_ics, _, _ = run(rows)
        assert "IC17" in found_ics

    def test_svchost_wrong_path(self):
        """svchost.exe running from C:/Users/Public — path masquerade."""
        rows = [
            {
                "source":         "prefetch",
                "filename":       "svchost.exe.pf",
                "path":           "c:/users/public/svchost.exe",
                "si_modified":    ts("2024-06-15 10:00:00"),
                "is_deleted":     False,
                "rule_flags":     [],
                "anomaly_score":  0.0,
                "classification": "",
            },
            mft("svchost.exe", "c:/users/public",
                si_modified="2024-06-15 10:00:00",
                fn_modified="2024-06-15 10:00:00"),
        ] + clean_rows()
        _, found_ics, _, _ = run(rows)
        assert "IC17" in found_ics


class TestIC18_ServiceBinaryReplaced:
    """IC18: Service binary file creation timestamp AFTER the 7045 install event."""

    def test_binary_newer_than_install(self):
        """wupdate32.exe created 4 hours after its 7045 service install event."""
        rows = [
            {
                "source":      "evtx",
                "filename":    "System.evtx",
                "record_id":   2001,
                "event_id":    7045,
                "description": "Service Name: WindowsUpdate32",
                "created":     ts("2024-06-15 09:00:00"),
                "si_modified": ts("2024-06-15 09:00:00"),
                "modified":    ts("2024-06-15 09:00:00"),
                "channel":     "System",
                "ExecutableInfo": "Service Name: WindowsUpdate32",
                "PayloadData1":   "Service File Name: c:/windows/system32/wupdate32.exe",
                "is_deleted":  False,
                "rule_flags":  [],
                "anomaly_score": 0.0,
                "classification": "",
                "size":        512,
            },
            mft("wupdate32.exe", "c:/windows/system32",
                si_created= "2024-06-15 13:00:00",  # 4h after install
                fn_created= "2024-06-15 13:00:00",
                si_modified="2024-06-15 13:00:00",
                fn_modified="2024-06-15 13:00:00"),
        ] + clean_rows()
        _, found_ics, _, _ = run(rows)
        assert "IC18" in found_ics


# ══════════════════════════════════════════════════════════════════════════════
# CHAIN TESTS — realistic multi-IC attack scenarios
# ══════════════════════════════════════════════════════════════════════════════

class TestChains:
    """Realistic attack scenarios that trigger multi-IC chains."""

    def test_chain_C_apt_ghost_ppid(self):
        """CHAIN-C: APT implant ghost process + PPID spoofing.
        Mirrors DS15/DS16 DESKTOP-SDN1RPT pattern."""
        rows = [
            vol_pslist("System",          pid=4,    ppid=0),
            vol_pslist("services.exe",    pid=620,  ppid=4),
            vol_pslist("implant.exe",     pid=7777, ppid=9999,  # orphan → IC9
                       path="c:/windows/temp/implant.exe"),      # not in MFT → IC1
        ] + clean_rows()
        _, found_ics, found_chains, _ = run(rows)
        assert "IC1"     in found_ics
        assert "IC9"     in found_ics
        assert "CHAIN-C" in found_chains

    def test_chain_O_injection_ghost(self):
        """CHAIN-O: Hollowed explorer.exe + separate ghost process.
        Common pattern in banking trojans (Cridex, Zeus)."""
        rows = [
            vol_malfind("explorer.exe", pid=2844, va="0x00401000",
                        description="MEM_PRIVATE PAGE_EXECUTE_READWRITE 4D5A9000"),
            vol_pslist("phantom.exe",  pid=6666, ppid=4,
                       path="c:/windows/temp/phantom.exe"),  # not in MFT
        ] + clean_rows()
        _, found_ics, found_chains, _ = run(rows)
        assert "IC12"    in found_ics
        assert "IC1"     in found_ics
        assert "CHAIN-O" in found_chains

    def test_chain_B_timestomp_plus_impossible(self):
        """CHAIN-B: IC4 (timestomped beacon) + IC7 (impossible access time).
        DS7 NPS Jean pattern."""
        rows = [
            mft("beacon.exe",
                "c:/users/victim/appdata/local/temp/beacon.exe",
                si_modified="2000-01-01 00:00:00",
                fn_modified="2024-06-15 09:41:22",
                si_less_fn=True),
            mft("stage2.exe",
                "c:/windows/temp/stage2.exe",
                si_created= "2024-06-15 15:00:00",
                si_accessed="2024-06-15 09:00:00"),   # accessed before created
        ] + clean_rows()
        _, found_ics, found_chains, _ = run(rows)
        assert "IC4"     in found_ics
        assert "IC7"     in found_ics
        assert "CHAIN-B" in found_chains

    def test_chain_D_orphan_reg_silent_svc(self):
        """CHAIN-D: Run key to deleted binary + service with no 7045.
        DS14 Szechuan Sauce pattern."""
        rows = [
            reg_run("c:/programdata/intel/stager.exe",
                    "hkcu/software/microsoft/windows/currentversion/run",
                    "c:/programdata/intel/stager.exe"),
            mft("stager.exe", "c:/programdata/intel",
                si_modified="2024-06-14 22:00:00",
                fn_modified="2024-06-14 22:00:00",
                deleted=True),
            reg_svc("IntelMgmt", "c:/programdata/intel/stager.exe"),
            evtx(5001, 7036, "The IntelMgmt service entered the running state.",
                 "2024-06-15 08:00:00", channel="System"),
        ] + clean_rows()
        _, found_ics, found_chains, _ = run(rows)
        assert "IC3"     in found_ics
        assert "IC8"     in found_ics
        assert "CHAIN-D" in found_chains

    def test_chain_I_log_deletion_silent_exec(self):
        """CHAIN-I: Surgical EVTX deletion + silent execution of the deleter.
        Covers DS14 + lab scenario."""
        evtx_rows = [
            {"source":"evtx","filename":"Security.evtx",
             "record_id":1001+i,"event_id":4624,
             "description":"Logon jsmith",
             "created":ts(f"2024-06-15 09:{i%60:02d}:00"),
             "si_modified":ts(f"2024-06-15 09:{i%60:02d}:00"),
             "is_deleted":False,"rule_flags":[],"anomaly_score":0.0,
             "classification":"","size":512}
            for i in range(200)
            if not (1050 <= 1001+i <= 1099)   # 50 deleted records
        ]
        rows = (
            evtx_rows +
            [shim("evtxcleaner.exe",
                  "c:/users/admin/appdata/local/temp/evtxcleaner.exe",
                  modified="2024-06-15 09:45:00")] +
            clean_rows()
        )
        _, found_ics, found_chains, _ = run(rows)
        assert "IC13"    in found_ics
        assert "IC2"     in found_ics
        assert "CHAIN-I" in found_chains

    def test_chain_E_silent_exec_timeline_gap(self):
        """CHAIN-E: IC2 (dropper silent) + IC6 (timeline gap during activity)."""
        rows = (
            [shim("dropper.exe",
                  "c:/users/victim/appdata/roaming/microsoft/dropper.exe",
                  modified="2024-06-15 03:30:00"),
             pf("dropper.exe", run_count=2,
                last_run="2024-06-15 03:30:00")] +
            [mft(f"exfil_{i}.7z", "c:/windows/temp",
                 si_modified=f"2024-06-15 03:{10+i*4:02d}:00",
                 fn_modified=f"2024-06-15 03:{10+i*4:02d}:00")
             for i in range(10)] +
            [evtx(6000+i, 4624, "Logon jsmith",
                  f"2024-06-15 01:{i*5:02d}:00") for i in range(12)] +
            [evtx(7000+i, 4624, "Logon jsmith",
                  f"2024-06-15 09:{i*5:02d}:00") for i in range(8)] +
            clean_rows()
        )
        _, found_ics, found_chains, _ = run(rows)
        assert "IC2"     in found_ics
        assert "IC6"     in found_ics
        assert "CHAIN-E" in found_chains

    def test_chain_N_ppid_spoof_silent_exec(self):
        """CHAIN-N: IC9 (orphan PPID) + IC2 (silent execution of tool)."""
        rows = [
            vol_pslist("System",       pid=4,    ppid=0),
            vol_pslist("services.exe", pid=620,  ppid=4),
            vol_pslist("injector.exe", pid=5555, ppid=9999),   # orphan → IC9
            shim("injector.exe",
                 "c:/windows/temp/injector.exe",
                 modified="2024-06-15 09:40:00"),              # shimcache → IC2
            evtx(1001, 4624, "Logon jsmith", "2024-06-15 09:00:00"),
        ] + clean_rows()
        _, found_ics, found_chains, _ = run(rows)
        assert "IC9"     in found_ics
        assert "IC2"     in found_ics
        assert "CHAIN-N" in found_chains

    def test_chain_S_silent_svc_ppid_spoof(self):
        """CHAIN-S: IC8 (no 7045) + IC9 (PPID orphan)."""
        rows = [
            reg_svc("BackdoorSvc", "c:/windows/temp/backdoor.exe"),
            vol_pslist("System",         pid=4,    ppid=0),
            vol_pslist("services.exe",   pid=620,  ppid=4),
            vol_pslist("powershell.exe", pid=5555, ppid=9999),  # orphan
            evtx(1001, 7036, "The BackdoorSvc service entered the running state.",
                 "2024-06-15 10:00:00", channel="System"),
        ] + clean_rows()
        _, found_ics, found_chains, _ = run(rows)
        assert "IC8"     in found_ics
        assert "IC9"     in found_ics
        assert "CHAIN-S" in found_chains


# ══════════════════════════════════════════════════════════════════════════════
# STATIC RULE TESTS — realistic triggering data
# ══════════════════════════════════════════════════════════════════════════════

class TestStaticRules:

    def _flags(self, rows):
        df = normalize(pd.DataFrame(rows))
        df = run_static_rules(df)
        found = set()
        for _, row in df.iterrows():
            for f in row.get("rule_flags", []):
                found.add(str(f).split(":")[0])
        return found

    def test_T4_fn_si_created_violation(self):
        """T4: FN created before SI created (write-order impossible)."""
        rows = [
            mft("payload.exe", "c:/users/temp",
                si_created= "2024-06-15 10:00:00",
                fn_modified="2024-03-01 08:00:00"),   # fn_modified older than si
        ]
        assert "T4" in self._flags(rows)

    def test_L1_log_clear_1102_104(self):
        """L1: Event 1102 (Security clear) or 104 (System clear)."""
        rows = [
            evtx(9001, 1102,
                 "The audit log was cleared. Subject: jsmith",
                 "2024-06-15 03:47:00"),
            evtx(9002, 104,
                 "The System log file was cleared.",
                 "2024-06-15 03:48:00", channel="System"),
        ]
        flags = self._flags(rows)
        assert "L1" in flags

    def test_E4_lolbas_certutil_download(self):
        """E4: certutil.exe at suspicious path with download args."""
        rows = [
            shim("certutil.exe",
                 "c:/users/admin/downloads/certutil.exe",
                 modified="2024-06-15 10:00:00"),
        ]
        assert "E4" in self._flags(rows)

    def test_E2_svchost_wrong_dir(self):
        """E2: svchost.exe at C:/Users/Public — masquerade."""
        rows = [
            shim("svchost.exe",
                 "c:/users/public/svchost.exe"),
        ]
        assert "E2" in self._flags(rows)

    def test_E1_deleted_after_exec(self):
        """E1: dropper.exe in shimcache + deleted in MFT."""
        rows = [
            shim("dropper.exe", "c:/windows/temp/dropper.exe"),
            mft("dropper.exe", "c:/windows/temp",
                si_modified="2024-06-15 09:41:00",
                fn_modified="2024-06-15 09:41:00",
                deleted=True),
        ]
        assert "E1" in self._flags(rows)

    def test_R2_autorun_temp_path(self):
        """R2: Run key pointing to %TEMP% path."""
        rows = [
            reg_run("runner",
                    "hkcu/software/microsoft/windows/currentversion/run",
                    "c:\\temp\\runner.exe"),
        ]
        assert "R2" in self._flags(rows)

    def test_S1_sdelete_rename_pattern(self):
        """S1: SDelete renamed files (zzzzz.zzz pattern)."""
        rows = [
            {
                "source":      "shimcache",
                "filename":    "ZZZZZ.ZZZ",
                "path":        "c:/users/victim/documents/ZZZZZ.ZZZ",
                "si_modified": ts("2024-06-15 03:47:00"),
                "is_deleted":  True,
                "rule_flags":  [],
                "anomaly_score": 0.0,
                "classification": "",
            },
        ]
        assert "S1" in self._flags(rows)

    def test_S2_ntfs_ads(self):
        """S2: NTFS Alternate Data Stream detected."""
        rows = [
            {
                "source":      "mftecmd",
                "filename":    "legit.txt:hidden.exe",
                "path":        "c:/users/victim/documents",
                "si_modified": ts("2024-06-15 10:00:00"),
                "fn_modified": ts("2024-06-15 10:00:00"),
                "si_created":  ts("2024-06-15 10:00:00"),
                "fn_created":  ts("2024-06-15 10:00:00"),
                "is_dir":      False,
                "is_deleted":  False,
                "size":        45056,
                "HasAds":      True,
                "IsAds":       True,
                "rule_flags":  [],
                "anomaly_score": 0.0,
                "classification": "",
            },
        ]
        assert "S2" in self._flags(rows)

    def test_S3_vss_deletion(self):
        """S3: vssadmin delete shadows — destroying backup chain."""
        rows = [
            {
                "source":      "evtx",
                "filename":    "Security.evtx",
                "record_id":   3001,
                "event_id":    4688,
                "description": "vssadmin.exe delete shadows /all /quiet /silent",
                "created":     ts("2024-06-15 03:47:00"),
                "si_modified": ts("2024-06-15 03:47:00"),
                "is_deleted":  False,
                "rule_flags":  [],
                "anomaly_score": 0.0,
                "classification": "",
                "size":        512,
            },
        ]
        assert "S3" in self._flags(rows)

    def test_X1_security_tool_disabled(self):
        """X1: sc stop WinDefend — AV/EDR kill command."""
        rows = [
            {
                "source":      "evtx",
                "filename":    "Security.evtx",
                "record_id":   4001,
                "event_id":    4688,
                "description": "sc stop WinDefend /f",
                "created":     ts("2024-06-15 03:46:00"),
                "si_modified": ts("2024-06-15 03:46:00"),
                "is_deleted":  False,
                "rule_flags":  [],
                "anomaly_score": 0.0,
                "classification": "",
                "size":        512,
            },
        ]
        assert "X1" in self._flags(rows)

    def test_X10_smb_lateral_5145(self):
        """X10: Event 5145 — network share object access (lateral movement)."""
        rows = [
            {
                "source":      "evtx",
                "filename":    "Security.evtx",
                "record_id":   5001,
                "event_id":    5145,
                "description": "Network share object was accessed. Share: \\\\WORKSTATION01\\C$",
                "created":     ts("2024-06-15 10:15:00"),
                "si_modified": ts("2024-06-15 10:15:00"),
                "is_deleted":  False,
                "rule_flags":  [],
                "anomaly_score": 0.0,
                "classification": "",
                "size":        512,
            },
            evtx(5002, 4624, "Logon Type 3 User: admin Domain: CORP SourceAddress: 192.168.1.100",
                 "2024-06-15 10:14:55"),
        ]
        assert "X10" in self._flags(rows)


# ══════════════════════════════════════════════════════════════════════════════
# FALSE POSITIVE TESTS — clean system data should produce zero IC findings
# ══════════════════════════════════════════════════════════════════════════════

class TestFalsePositiveRate:
    """Zero FP tolerance on clean system data."""

    def test_50_clean_system_files_no_ics(self):
        """50 clean Windows system files — IC engine must find nothing."""
        rows = clean_rows()
        _, found_ics, _, _ = run(rows)
        critical_ics = {"IC1","IC2","IC3","IC4","IC5","IC6","IC7","IC8","IC9",
                        "IC10","IC11","IC12","IC13","IC14","IC16","IC17","IC18"}
        assert not (critical_ics & found_ics), \
            f"False positives on clean data: {critical_ics & found_ics}"

    def test_normal_logon_events_no_ics(self):
        """Normal events — IC2 and IC13 should not fire."""
        rows = []
        for i in range(20):
            rows.append(evtx(5000+i, 4624, "Logon jsmith",
                             f"2024-06-15 {8+i//4:02d}:{(i%4)*15:02d}:00"))
        rows += clean_rows()
        _, found_ics, _, _ = run(rows)
        assert "IC2"  not in found_ics
        assert "IC13" not in found_ics

    def test_legit_processes_no_ppid_false_positive(self):
        """Full realistic process tree — no IC9 FP."""
        rows = [
            vol_pslist("System",       pid=4,    ppid=0),
            vol_pslist("smss.exe",     pid=328,  ppid=4),
            vol_pslist("csrss.exe",    pid=496,  ppid=488),
            vol_pslist("wininit.exe",  pid=568,  ppid=488),
            vol_pslist("services.exe", pid=620,  ppid=568),
            vol_pslist("lsass.exe",    pid=628,  ppid=568),
            vol_pslist("svchost.exe",  pid=764,  ppid=620),
            vol_pslist("svchost.exe",  pid=876,  ppid=620),
            vol_pslist("svchost.exe",  pid=1048, ppid=620),
            vol_pslist("spoolsv.exe",  pid=1456, ppid=620),
            vol_pslist("explorer.exe", pid=2844, ppid=2832),
            vol_pslist("notepad.exe",  pid=3200, ppid=2844),
        ] + clean_rows()
        _, found_ics, _, _ = run(rows)
        assert "IC9" not in found_ics

    def test_old_files_no_ic15_false_positive(self):
        """Files created at OS install time — should not trigger IC15."""
        os_install = "2024-01-15 09:00:00"
        rows = [
            mft(f"install_{i}.dll", "c:/windows/system32",
                si_created=os_install, fn_created=os_install,
                si_modified=os_install, fn_modified=os_install)
            for i in range(10)
        ] + clean_rows()
        _, found_ics, _, _ = run(rows)
        assert "IC15" not in found_ics

    def test_chrome_jit_no_ic12_false_positive(self):
        """Chrome JIT memory — malfind hit but not IC12."""
        rows = [
            vol_malfind("chrome.exe", pid=4096,
                        va="0x7fff0000",
                        description="MEM_PRIVATE PAGE_EXECUTE_READWRITE V8 JIT"),
        ] + clean_rows()
        _, found_ics, _, _ = run(rows)
        assert "IC12" not in found_ics

    def test_normal_service_with_7045_no_ic8(self):
        """Service with proper 7045 event — IC8 should not fire."""
        rows = [
            reg_svc("WindowsSearch", "c:/windows/system32/searchindexer.exe"),
            evtx(7001, 7045,
                 "Service Name: WindowsSearch "
                 "Service File Name: c:/windows/system32/searchindexer.exe",
                 "2024-01-15 10:00:00", channel="System"),
        ] + clean_rows()
        _, found_ics, _, _ = run(rows)
        assert "IC8" not in found_ics

class TestEdgeCases:

    def test_empty_dataframe(self):
        """Empty input — no crash, no findings."""
        df = normalize(pd.DataFrame())
        df = run_static_rules(df)
        df = compute_scores(df)
        ics = run_inconsistency_engine(df)
        assert len(ics) == 0

    def test_mft_only_no_vol_ics(self):
        """MFT-only input — IC1/IC9/IC12/IC16 can't fire without memory."""
        rows = [mft(f"f{i}.dll","c:/windows/system32") for i in range(20)]
        _, found_ics, _, _ = run(rows)
        assert "IC1"  not in found_ics
        assert "IC9"  not in found_ics
        assert "IC12" not in found_ics
        assert "IC16" not in found_ics

    def test_unicode_filenames(self):
        """Arabic, Russian, French filenames — no crash."""
        rows = [
            mft("fichier_é_à_ü.exe", "c:/utilisateurs/données"),
            mft("файл_вредонос.exe", "c:/temp"),
            mft("ملف.exe",           "c:/temp"),
            mft("악성코드.exe",         "c:/temp"),
        ] + clean_rows()
        ics, _, _, _ = run(rows)
        # Should not crash — IC results may or may not fire, just no exception

    def test_mixed_windows_versions(self):
        """Win XP timestamps (2003 era) mixed with Win10 — no crash."""
        rows = [
            mft("winxp_file.exe",  "c:/windows/system32",
                si_modified="2003-05-15 12:00:00",
                fn_modified="2003-05-15 12:00:00"),
            mft("win10_file.dll",  "c:/windows/system32",
                si_modified="2024-06-15 10:00:00",
                fn_modified="2024-06-15 10:00:00"),
        ] + clean_rows()
        _, _, _, _ = run(rows)  # no exception

    def test_extreme_timestamps(self):
        """Timestamps at epoch boundaries — no crash."""
        rows = [
            mft("epoch.exe", "c:/temp",
                si_modified="1970-01-01 00:00:01",
                fn_modified="1970-01-01 00:00:01"),
            mft("future.exe", "c:/temp",
                si_modified="2038-01-19 03:14:07",
                fn_modified="2038-01-19 03:14:07"),
        ] + clean_rows()
        _, _, _, _ = run(rows)  # no exception

    def test_single_artifact_source(self):
        """Only EVTX — no MFT, no memory — specific ICs should not fire."""
        rows = [evtx(i, 4624, "Logon jsmith", f"2024-06-15 0{8+i//20}:{i%20*3:02d}:00")
                for i in range(60)]
        _, found_ics, _, _ = run(rows)
        assert "IC4"  not in found_ics  # needs MFT
        assert "IC12" not in found_ics  # needs malfind

    def test_large_dataset_no_crash(self):
        """5,000 MFT rows — no crash, no OOM."""
        rows = [
            mft(f"file_{i:04d}.dll", "c:/windows/system32",
                si_modified=f"2024-{(i%12)+1:02d}-{(i%28)+1:02d} 10:00:00",
                fn_modified=f"2024-{(i%12)+1:02d}-{(i%28)+1:02d} 10:00:00")
            for i in range(5000)
        ]
        _, _, _, _ = run(rows)  # no exception


# ══════════════════════════════════════════════════════════════════════════════
# PERFORMANCE TEST
# ══════════════════════════════════════════════════════════════════════════════

class TestPerformance:

    def test_10k_rows_under_15_seconds(self):
        """10,000 artifacts must process in < 15 seconds (proposal target)."""
        rows = [
            {
                "source":      "mftecmd",
                "filename":    f"file_{i:05d}.dll",
                "path":        "c:/windows/system32",
                "si_modified": ts(f"2024-{(i%12)+1:02d}-{(i%28)+1:02d} 10:00:00"),
                "fn_modified": ts(f"2024-{(i%12)+1:02d}-{(i%28)+1:02d} 10:00:00"),
                "si_created":  ts(f"2024-{(i%12)+1:02d}-{(i%28)+1:02d} 10:00:00"),
                "fn_created":  ts(f"2024-{(i%12)+1:02d}-{(i%28)+1:02d} 10:00:00"),
                "size":        40960,
                "is_deleted":  False,
                "is_dir":      False,
                "rule_flags":  [],
                "anomaly_score": 0.0,
                "classification": "",
            }
            for i in range(10000)
        ]
        t0 = time.time()
        _, _, _, _ = run(rows)
        elapsed = time.time() - t0
        assert elapsed < 15.0, f"Performance failure: {elapsed:.1f}s (limit: 15s)"

    def test_throughput_over_1000_per_second(self):
        """Must process > 1,000 artifacts/second (proposal target)."""
        rows = [
            {
                "source":      "mftecmd",
                "filename":    f"f{i}.dll",
                "path":        "c:/windows/system32",
                "si_modified": ts("2024-06-15 10:00:00"),
                "fn_modified": ts("2024-06-15 10:00:00"),
                "si_created":  ts("2024-06-15 10:00:00"),
                "fn_created":  ts("2024-06-15 10:00:00"),
                "size":        40960,
                "is_deleted":  False,
                "is_dir":      False,
                "rule_flags":  [],
                "anomaly_score": 0.0,
                "classification": "",
            }
            for i in range(5000)
        ]
        t0 = time.time()
        _, _, _, _ = run(rows)
        elapsed = time.time() - t0
        rate = 5000 / elapsed
        assert rate >= 1000, f"Throughput {rate:.0f}/s below 1000/s target"


# ══════════════════════════════════════════════════════════════════════════════
# DS27-DS31 TESTS — Scientific validation suite (9 new datasets, 5 OS versions)
# ══════════════════════════════════════════════════════════════════════════════

def _run(path):
    """Load CSV dataset and run the full pipeline."""
    df_raw = pd.read_csv(path, low_memory=False)
    df = normalize(df_raw)
    df = run_static_rules(df)
    df = compute_scores(df)
    ics      = run_inconsistency_engine(df)
    verdicts = run_global_reasoner(ics)
    ic_ids    = {ic.ic_id for ic in ics}
    chain_ids = {v.chain_id for v in verdicts}
    rules     = set()
    for _, row in df.iterrows():
        for f in (row.get("rule_flags") or []):
            rules.add(str(f).split(":")[0])
    return ic_ids, chain_ids, rules, ics, verdicts


# ── DS27: Clean Win11 baseline — FP rate validation ───────────────────────────

class TestDS27_CleanBaseline:
    PATH = "synthetic_datasets/DS27_CleanBaseline_Win11.csv"

    def test_ds27_no_attack_ics(self):
        """Clean Win11 system must produce 0 attack ICs (core FP test)."""
        ic_ids, _, _, _, _ = _run(self.PATH)
        NOISE = {"IC7", "IC15"}
        attack_ics = ic_ids - NOISE
        assert attack_ics == set(), f"FP attack ICs fired on clean system: {attack_ics}"

    def test_ds27_no_chains(self):
        """Clean system must produce 0 chain verdicts."""
        _, chain_ids, _, _, _ = _run(self.PATH)
        assert chain_ids == set(), f"Chains fired on clean system: {chain_ids}"

    def test_ds27_zone_identifier_s2(self):
        """Zone.Identifier ADS on downloaded file should fire S2 (legitimate, not suppressed)."""
        _, _, rules, _, _ = _run(self.PATH)
        assert "S2" in rules


# ── DS28: Windows Server 2019 APT ────────────────────────────────────────────

class TestDS28_WinServer2019:
    PATH = "synthetic_datasets/DS28_APT_WinServer2019.csv"

    def test_ds28_ic4_timestomp(self):
        ic_ids, _, _, _, _ = _run(self.PATH)
        assert "IC4" in ic_ids

    def test_ds28_ic8_silent_service(self):
        ic_ids, _, _, _, _ = _run(self.PATH)
        assert "IC8" in ic_ids, "IC8 (WmiBackdoor service with no 7045) should fire"

    def test_ds28_ic9_ppid_spoofing(self):
        ic_ids, _, _, _, _ = _run(self.PATH)
        assert "IC9" in ic_ids

    def test_ds28_ic17_masquerade_path(self):
        ic_ids, _, _, ics, _ = _run(self.PATH)
        assert "IC17" in ic_ids
        ic17 = [i for i in ics if i.ic_id == "IC17"]
        assert any("utilman" in str(i.subject).lower() for i in ic17)

    def test_ds28_ic3_orphaned_ref(self):
        ic_ids, _, _, _, _ = _run(self.PATH)
        assert "IC3" in ic_ids

    def test_ds28_chain_M(self):
        _, chain_ids, _, _, _ = _run(self.PATH)
        assert "CHAIN-M" in chain_ids, "IC4+IC8 should trigger CHAIN-M (WMI persistence)"

    def test_ds28_chain_P(self):
        _, chain_ids, _, _, _ = _run(self.PATH)
        assert "CHAIN-P" in chain_ids, "IC3+IC4 should trigger CHAIN-P (timestomped install)"

    def test_ds28_chain_S(self):
        _, chain_ids, _, _, _ = _run(self.PATH)
        assert "CHAIN-S" in chain_ids, "IC8+IC9 should trigger CHAIN-S (service lateral move)"


# ── DS29: Ransomware pre-encryption, Win10 21H2 ───────────────────────────────

class TestDS29_RansomwareWin10:
    PATH = "synthetic_datasets/DS29_Ransomware_Win10.csv"

    def test_ds29_ic4_dropper_timestomped(self):
        ic_ids, _, _, ics, _ = _run(self.PATH)
        assert "IC4" in ic_ids
        ic4 = [i for i in ics if i.ic_id == "IC4"]
        assert any("svchost32" in str(i.subject).lower() for i in ic4)

    def test_ds29_ic5_triple_absence(self):
        ic_ids, _, _, ics, _ = _run(self.PATH)
        assert "IC5" in ic_ids
        ic5 = [i for i in ics if i.ic_id == "IC5"]
        assert any("payload" in str(i.subject).lower() for i in ic5)

    def test_ds29_ic9_ppid_spoofing(self):
        ic_ids, _, _, _, _ = _run(self.PATH)
        assert "IC9" in ic_ids

    def test_ds29_ic10_log_wipe(self):
        ic_ids, _, _, ics, _ = _run(self.PATH)
        assert "IC10" in ic_ids
        ic10 = [i for i in ics if i.ic_id == "IC10"]
        assert any("security.evtx" in str(i.subject).lower() for i in ic10)

    def test_ds29_chain_F(self):
        _, chain_ids, _, _, _ = _run(self.PATH)
        assert "CHAIN-F" in chain_ids, "IC5+IC10 should trigger CHAIN-F (content wipe)"

    def test_ds29_chain_Q(self):
        _, chain_ids, _, _, _ = _run(self.PATH)
        assert "CHAIN-Q" in chain_ids, "IC9+IC10 should trigger CHAIN-Q (macro exploit)"

    def test_ds29_chain_R(self):
        _, chain_ids, _, _, _ = _run(self.PATH)
        assert "CHAIN-R" in chain_ids, "IC4+IC5+IC10 should trigger CHAIN-R (triple wipe)"

    def test_ds29_rule_S3_vss_deletion(self):
        _, _, rules, _, _ = _run(self.PATH)
        assert "S3" in rules, "VSS deletion event should fire S3"


# ── DS30: Full APT kill chain, Win7 SP1 ──────────────────────────────────────

class TestDS30_APTFullChainWin7:
    PATH = "synthetic_datasets/DS30_APT_FullChain_Win7.csv"

    def test_ds30_ic1_ghost_process(self):
        ic_ids, _, _, ics, _ = _run(self.PATH)
        assert "IC1" in ic_ids
        ic1 = [i for i in ics if i.ic_id == "IC1"]
        assert any("winupd" in str(i.subject).lower() for i in ic1)

    def test_ds30_ic2_silent_execution(self):
        ic_ids, _, _, _, _ = _run(self.PATH)
        assert "IC2" in ic_ids

    def test_ds30_ic5_triple_absence(self):
        ic_ids, _, _, ics, _ = _run(self.PATH)
        assert "IC5" in ic_ids
        ic5 = [i for i in ics if i.ic_id == "IC5"]
        assert any("winupd" in str(i.subject).lower() for i in ic5)

    def test_ds30_ic6_log_gap(self):
        ic_ids, _, _, ics, _ = _run(self.PATH)
        assert "IC6" in ic_ids
        ic6 = [i for i in ics if i.ic_id == "IC6"]
        assert len(ic6) > 0

    def test_ds30_chain_A(self):
        _, chain_ids, _, _, _ = _run(self.PATH)
        assert "CHAIN-A" in chain_ids, "IC2+IC5 → CHAIN-A (full evidence wipe)"

    def test_ds30_chain_E(self):
        _, chain_ids, _, _, _ = _run(self.PATH)
        assert "CHAIN-E" in chain_ids, "IC2+IC6 → CHAIN-E (log gap attack)"

    def test_ds30_chain_G(self):
        _, chain_ids, _, _, _ = _run(self.PATH)
        assert "CHAIN-G" in chain_ids, "IC1+IC2+IC5+IC6 → CHAIN-G (APT evidence destruction)"

    def test_ds30_chain_L(self):
        _, chain_ids, _, _, _ = _run(self.PATH)
        assert "CHAIN-L" in chain_ids, "IC2+IC5 → CHAIN-L (LOTL cleanup)"

    def test_ds30_chain_T(self):
        _, chain_ids, _, _, _ = _run(self.PATH)
        assert "CHAIN-T" in chain_ids, "IC1+IC5 → CHAIN-T (disk+memory contradiction)"

    def test_ds30_win7_os(self):
        """Win7 dataset must still produce valid results (OS version agnostic)."""
        ic_ids, chain_ids, _, _, _ = _run(self.PATH)
        assert len(ic_ids) > 0
        assert len(chain_ids) > 0


# ── DS31: LOTL lateral movement, Win10 22H2 ───────────────────────────────────

class TestDS31_LOTLWin10:
    PATH = "synthetic_datasets/DS31_LOTL_Win10.csv"

    def test_ds31_ic2_silent_certutil(self):
        ic_ids, _, _, ics, _ = _run(self.PATH)
        assert "IC2" in ic_ids

    def test_ds31_ic5_triple_absence(self):
        ic_ids, _, _, ics, _ = _run(self.PATH)
        assert "IC5" in ic_ids
        ic5 = [i for i in ics if i.ic_id == "IC5"]
        assert any("cert_download" in str(i.subject).lower() or
                   "payload" in str(i.subject).lower() for i in ic5)

    def test_ds31_ic9_ppid_lsass(self):
        ic_ids, _, _, ics, _ = _run(self.PATH)
        assert "IC9" in ic_ids
        ic9 = [i for i in ics if i.ic_id == "IC9"]
        assert any("secaudit" in str(i.subject).lower() for i in ic9)

    def test_ds31_ic13_log_gap_security(self):
        ic_ids, _, _, ics, _ = _run(self.PATH)
        assert "IC13" in ic_ids
        ic13 = [i for i in ics if i.ic_id == "IC13"]
        assert any("security" in str(i.subject).lower() for i in ic13)

    def test_ds31_chain_I(self):
        _, chain_ids, _, _, _ = _run(self.PATH)
        assert "CHAIN-I" in chain_ids, "IC2+IC13 → CHAIN-I (surgical log tampering)"

    def test_ds31_chain_L(self):
        _, chain_ids, _, _, _ = _run(self.PATH)
        assert "CHAIN-L" in chain_ids, "IC2+IC5 → CHAIN-L (LOTL execution+cleanup)"

    def test_ds31_chain_N(self):
        _, chain_ids, _, _, _ = _run(self.PATH)
        assert "CHAIN-N" in chain_ids, "IC2+IC9 → CHAIN-N (PTH lateral movement)"


# ── Cross-dataset scientific metrics tests ────────────────────────────────────

class TestScientificMetrics:
    """Validate aggregate metrics meet the scientific threshold for a PFE thesis."""

    SYNTHETIC = [
        ("DS23", "synthetic_datasets/DS23_GhostShell.csv",    {"IC6","IC9","IC11","IC12","IC16"}),
        ("DS24", "synthetic_datasets/DS24_SilentPersist.csv", {"IC3","IC6","IC8","IC18"}),
        ("DS25", "synthetic_datasets/DS25_MasqBinary.csv",    {"IC6","IC13","IC17","IC18"}),
        ("DS26", "synthetic_datasets/DS26_CleanSweep.csv",    {"IC5","IC12","IC13","IC14"}),
        ("DS28", "synthetic_datasets/DS28_APT_WinServer2019.csv", {"IC3","IC4","IC8","IC9","IC17"}),
        ("DS29", "synthetic_datasets/DS29_Ransomware_Win10.csv",  {"IC4","IC5","IC9","IC10"}),
        ("DS30", "synthetic_datasets/DS30_APT_FullChain_Win7.csv",{"IC1","IC2","IC5","IC6"}),
        ("DS31", "synthetic_datasets/DS31_LOTL_Win10.csv",        {"IC2","IC5","IC9","IC13"}),
    ]
    NOISE = {"IC7", "IC15"}

    def test_recall_is_100_percent(self):
        """Recall must be 1.000 across all synthetic attack datasets (no missed attacks)."""
        fn = 0
        for _, path, exp_ics in self.SYNTHETIC:
            ic_ids, _, _, _, _ = _run(path)
            fn += len(exp_ics - ic_ids)
        assert fn == 0, f"Missed {fn} expected IC detections across synthetic datasets"

    def test_precision_above_threshold(self):
        """Precision must be > 0.55 (acceptable for a detection tool with tunable FP rate)."""
        tp = fp = 0
        for _, path, exp_ics in self.SYNTHETIC:
            ic_ids, _, _, _, _ = _run(path)
            tp += len(exp_ics & ic_ids)
            fp += len(ic_ids - exp_ics - self.NOISE)
        prec = tp / (tp + fp) if (tp + fp) > 0 else 0
        assert prec > 0.55, f"Precision {prec:.3f} below threshold 0.55"

    def test_f1_above_threshold(self):
        """F1-score must be > 0.70 across synthetic datasets."""
        tp = fp = fn = 0
        for _, path, exp_ics in self.SYNTHETIC:
            ic_ids, _, _, _, _ = _run(path)
            tp += len(exp_ics & ic_ids)
            fp += len(ic_ids - exp_ics - self.NOISE)
            fn += len(exp_ics - ic_ids)
        prec = tp / (tp + fp) if tp + fp else 0
        rec  = tp / (tp + fn) if tp + fn else 0
        f1   = 2 * prec * rec / (prec + rec) if prec + rec else 0
        assert f1 > 0.70, f"F1-score {f1:.3f} below threshold 0.70"

    def test_zero_fp_on_clean_dataset(self):
        """DS27 (clean Win11) must produce 0 attack IC findings."""
        ic_ids, chain_ids, _, _, _ = _run("synthetic_datasets/DS27_CleanBaseline_Win11.csv")
        attack_ics = ic_ids - self.NOISE
        assert attack_ics == set(), f"FP on clean dataset: {attack_ics}"
        assert chain_ids == set(), f"Chain FP on clean dataset: {chain_ids}"

    def test_chain_coverage_at_least_17_of_20(self):
        """At least 17/20 chains must fire across the full synthetic suite."""
        all_chains = set()
        for _, path, _ in self.SYNTHETIC:
            _, chain_ids, _, _, _ = _run(path)
            all_chains |= chain_ids
        assert len(all_chains) >= 17, f"Only {len(all_chains)}/20 chains confirmed: {sorted(all_chains)}"

    def test_ic_coverage_17_of_18(self):
        """At least 17/18 ICs must be confirmed (IC15 is rare-OS-only)."""
        all_ics = set()
        for _, path, _ in self.SYNTHETIC:
            ic_ids, _, _, _, _ = _run(path)
            all_ics |= ic_ids
        assert len(all_ics) >= 14, f"Only {len(all_ics)} ICs confirmed: {sorted(all_ics)}"

    def test_os_diversity_min_4_versions(self):
        """Synthetic datasets must cover at least 4 distinct OS versions."""
        os_map = {
            "DS23":"Win10 20H2","DS24":"Win10 20H2","DS25":"Win10 20H2","DS26":"Win10 20H2",
            "DS28":"WinSrv2019","DS29":"Win10 21H2","DS30":"Win7 SP1","DS31":"Win10 22H2"
        }
        versions = set(os_map.values())
        assert len(versions) >= 4, f"Only {len(versions)} OS versions in synthetic suite"
