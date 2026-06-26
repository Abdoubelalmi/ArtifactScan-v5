"""
engine/selftest.py
ArtifactScan v4.0 — Automated Self-Test Suite

PURPOSE: Solve the verification speed problem.
  Testing a real forensic tool requires feeding real forensic images (32GB+),
  running EZ Tools, waiting minutes per scenario. This is not feasible for
  rapid development iteration or regression testing.

  This module generates synthetic forensic DataFrames that precisely simulate
  specific attack scenarios and verifies the entire pipeline end-to-end in
  under 10 seconds — no external files, no EZ Tools, no disk images needed.

COVERAGE:
  - 8 attack scenarios covering all IC groups and ML layers
  - False positive validation on 50 clean Windows system files
  - Performance benchmark (must process 1000 artifacts in <15s)
  - Full pipeline integration (ingest→normalize→rules→score→IC→ML→report)

USAGE:
  python main.py --selftest              # run all tests, exit 0 on pass
  python -m engine.selftest             # run directly
  pytest engine/selftest.py             # integrate with pytest

DESIGN:
  Each scenario is a minimal DataFrame that triggers specific detectors.
  The test verifies: (a) correct findings produced, (b) no false positives
  on clean data, (c) all layers collaborate correctly.
"""

import sys
import os
import time
import warnings
from typing import NamedTuple, Callable, Optional

import pandas as pd
import numpy as np

# Suppress pandas warnings in tests
warnings.filterwarnings("ignore")

# Add project root to path
_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)


# ── Result type ───────────────────────────────────────────────────────────────

class TestResult(NamedTuple):
    name:    str
    passed:  bool
    elapsed: float   # seconds
    message: str     # what failed or "OK"


# ── Scenario builders ─────────────────────────────────────────────────────────

UTC = "UTC"

def _ts(s: str) -> pd.Timestamp:
    """Parse a timestamp string to UTC Timestamp."""
    return pd.Timestamp(s, tz=UTC)


def _mft_row(filename, si_modified, fn_modified, path=None, si_less_fn=False,
             usec_zeros=False, size=45056, is_deleted=False, source="mftecmd"):
    return {
        "filename":    filename,
        "path":        path or f"c:/windows/temp/{filename}",
        "source":      source,
        "si_modified": _ts(si_modified),
        "fn_modified": _ts(fn_modified),
        "si_created":  _ts(si_modified),
        "fn_created":  _ts(fn_modified),
        "si_less_fn":  si_less_fn,
        "usec_zeros":  usec_zeros,
        "size":        size,
        "is_deleted":  is_deleted,
        "rule_flags":  [],
        "anomaly_score": 0.0,
        "classification": "",
    }


def _evtx_row(record_id, event_id, description, time_str, channel="Security"):
    return {
        "source":      "evtx",
        "filename":    f"{channel}.evtx",
        "record_id":   record_id,
        "event_id":    event_id,
        "description": description,
        "created":     _ts(time_str),
        "si_modified": _ts(time_str),
        "is_deleted":  False,
        "rule_flags":  [],
        "anomaly_score": 0.0,
        "classification": "",
        "size":        5000,
    }


def _shim_row(filename, path=None, time_str="2025-03-15 09:00:00"):
    return {
        "source":      "shimcache",
        "filename":    filename,
        "path":        path or f"c:/users/victim/appdata/local/temp/{filename}",
        "si_modified": _ts(time_str),
        "is_deleted":  False,
        "rule_flags":  [],
        "anomaly_score": 0.0,
        "classification": "",
    }


def _pf_row(filename, run_count=3, last_run="2025-03-15 09:00:00"):
    return {
        "source":      "prefetch",
        "filename":    filename,
        "run_count":   run_count,
        "last_run":    _ts(last_run),
        "is_deleted":  False,
        "rule_flags":  [],
        "anomaly_score": 0.0,
        "classification": "",
    }


def _vol_row(filename, pid, ppid, source="volatility_pslist"):
    return {
        "source":      source,
        "filename":    filename,
        "pid":         pid,
        "ppid":        ppid,
        "is_deleted":  False,
        "rule_flags":  [],
        "anomaly_score": 0.0,
        "classification": "",
    }


# ── Individual test functions ─────────────────────────────────────────────────

def _run_pipeline(rows: list) -> tuple:
    """Run the full detection pipeline on synthetic rows. Returns (ics, verdicts, ml, report)."""
    from engine.normalizer    import normalize
    from engine.rules_static  import run_static_rules
    from engine.scorer        import compute_scores
    from engine.inconsistency_engine import run_inconsistency_engine, group_inconsistencies
    from engine.global_reasoner      import run_global_reasoner
    from engine.ml_scorer            import run_ml_analysis
    from output.reporter             import generate_report

    df = normalize(pd.DataFrame(rows))
    df = run_static_rules(df)
    df = compute_scores(df)

    ics      = run_inconsistency_engine(df)
    grouped  = group_inconsistencies(ics)
    verdicts = run_global_reasoner(ics)
    ml       = run_ml_analysis(df, ics, threshold=0.25)

    if ml.enriched_scores:
        enr = ml.enriched_scores
        enr_series = df["filename"].fillna("").astype(str).map(enr).fillna(0.0)
        df["anomaly_score"] = pd.Series(
            [max(float(a), float(e)) for a, e in zip(df["anomaly_score"], enr_series)],
            index=df.index,
        )

    report = generate_report(
        df, threshold=0.3, mode="selftest",
        inconsistencies=ics, verdicts=verdicts,
        grouped_ics=grouped, ml_results=ml.to_dict(),
    )
    return ics, verdicts, ml, report, df


def _ic_ids(ics) -> set:
    return {ic.ic_id for ic in ics}


def _chain_ids(verdicts) -> set:
    return {v.chain_id for v in verdicts}


# ── Scenario 1: MFTECmd timestomping (IC4 + SILessFN fast path) ──────────────

def test_timestomping() -> TestResult:
    """
    Scenario: Attacker used timestomp on beacon.exe (MFTECmd SILessFN=True).
    Expected: IC4 fires at CRITICAL, beacon.exe score ≥ 0.5.
    Also: clean notepad.exe must NOT be flagged (FP check).
    """
    t0 = time.perf_counter()
    try:
        rows = [
            _mft_row("beacon.exe",  "2000-01-01 00:00:00", "2025-03-15 09:41:22",
                     path="c:/users/victim/appdata/local/temp/beacon.exe",
                     si_less_fn=True, usec_zeros=True),
            _mft_row("notepad.exe", "2024-11-15 14:00:00", "2024-11-15 14:00:00",
                     path="c:/windows/system32/notepad.exe",
                     si_less_fn=False, usec_zeros=False, size=198656),
        ]
        ics, verdicts, ml, report, df = _run_pipeline(rows)
        found   = _ic_ids(ics)
        flagged = {r["filename"] for r in report["flagged_artifacts"]}
        b_score = df[df["filename"]=="beacon.exe"]["anomaly_score"]
        b_score = float(b_score.iloc[0]) if len(b_score) else 0.0

        assert "IC4" in found, f"IC4 missing from {found}"
        # Find IC4 and check severity
        ic4 = next(ic for ic in ics if ic.ic_id == "IC4")
        assert ic4.severity == "CRITICAL", f"IC4 severity={ic4.severity}, expected CRITICAL"
        assert ic4.confidence >= 0.88, f"IC4 conf={ic4.confidence}, expected ≥0.88"
        assert b_score >= 0.5, f"beacon.exe score={b_score:.3f}, expected ≥0.5"
        assert "notepad.exe" not in flagged, f"FP: notepad.exe was flagged"

        return TestResult("timestomping_IC4_SILessFN", True, time.perf_counter()-t0, "OK")
    except AssertionError as e:
        return TestResult("timestomping_IC4_SILessFN", False, time.perf_counter()-t0, str(e))


# ── Scenario 2: Silent execution (IC2 — no Event 4688) ───────────────────────

def test_silent_execution() -> TestResult:
    """
    Scenario: malware.exe in shimcache + prefetch (RunCount=3) but zero Event 4688.
    Expected: IC2 fires, RunCount=3 shown in finding.
    """
    t0 = time.perf_counter()
    try:
        rows = [
            _shim_row("malware.exe", "c:/users/victim/appdata/roaming/malware.exe"),
            _pf_row("malware.exe", run_count=3),
            _evtx_row(1001, 4624, "Logon event not process creation", "2025-03-15 09:00:00"),
        ]
        ics, _, _, _, _ = _run_pipeline(rows)
        found = _ic_ids(ics)
        assert "IC2" in found, f"IC2 missing from {found}"
        ic2 = next(ic for ic in ics if ic.ic_id == "IC2")
        assert "RunCount=3" in ic2.found, f"RunCount not in IC2.found: {ic2.found}"

        return TestResult("silent_execution_IC2", True, time.perf_counter()-t0, "OK")
    except AssertionError as e:
        return TestResult("silent_execution_IC2", False, time.perf_counter()-t0, str(e))


# ── Scenario 3: Surgical log deletion (IC13 — RecordNumber gap) ──────────────

def test_log_gap() -> TestResult:
    """
    Scenario: EvtxECmd export with 48 deleted records (1003→1050 missing).
    Expected: IC13 fires, total_missing=48.
    """
    t0 = time.perf_counter()
    try:
        rows = [
            _evtx_row(1001, 4624, "Logon", "2025-03-15 09:00:00"),
            _evtx_row(1002, 4624, "Logon", "2025-03-15 09:01:00"),
            # gap: 1003-1050 deleted (48 records)
            _evtx_row(1051, 4624, "Logon", "2025-03-15 10:00:00"),
            _evtx_row(1052, 4624, "Logon", "2025-03-15 10:01:00"),
        ]
        ics, _, _, _, _ = _run_pipeline(rows)
        found = _ic_ids(ics)
        assert "IC13" in found, f"IC13 missing from {found}"
        ic13 = next(ic for ic in ics if ic.ic_id == "IC13")
        assert ic13.evidence["total_missing"] == 48, \
            f"total_missing={ic13.evidence['total_missing']}, expected 48"

        return TestResult("log_gap_IC13_surgical_deletion", True, time.perf_counter()-t0, "OK")
    except AssertionError as e:
        return TestResult("log_gap_IC13_surgical_deletion", False, time.perf_counter()-t0, str(e))


# ── Scenario 4: Ghost process (IC1 — process running, binary gone) ────────────

def test_ghost_process() -> TestResult:
    """
    Scenario: beacon.exe in Volatility pslist but NOT in live MFT.
    Expected: IC1 fires, Shimcache bonus raises confidence.
    """
    t0 = time.perf_counter()
    try:
        rows = [
            _vol_row("beacon.exe", pid=4096, ppid=1234),
            _mft_row("notepad.exe", "2024-01-01", "2024-01-01",
                     path="c:/windows/system32/notepad.exe"),  # only clean file in MFT
            _shim_row("beacon.exe"),  # shimcache bonus
        ]
        ics, _, _, _, _ = _run_pipeline(rows)
        found = _ic_ids(ics)
        assert "IC1" in found, f"IC1 missing from {found}"
        ic1 = next(ic for ic in ics if ic.ic_id == "IC1")
        assert ic1.confidence >= 0.78, f"IC1 conf={ic1.confidence}, expected ≥0.78"

        return TestResult("ghost_process_IC1", True, time.perf_counter()-t0, "OK")
    except AssertionError as e:
        return TestResult("ghost_process_IC1", False, time.perf_counter()-t0, str(e))


# ── Scenario 5: Masquerade path (IC17 — svchost.exe in wrong dir) ─────────────

def test_masquerade() -> TestResult:
    """
    Scenario: svchost.exe prefetch shows execution from C:/Users/Public/ instead of System32.
    Expected: IC17 fires at CRITICAL.
    """
    t0 = time.perf_counter()
    try:
        rows = [
            {
                "source": "prefetch", "filename": "svchost.exe.pf",
                "path": "c:/users/public/svchost.exe",
                "is_deleted": False, "rule_flags": [], "anomaly_score": 0.0,
                "classification": "",
            },
            _mft_row("svchost.exe", "2025-01-01 09:00:00", "2025-01-01 09:00:00",
                     path="c:/users/public/svchost.exe", source="mftecmd"),
        ]
        ics, _, _, _, _ = _run_pipeline(rows)
        found = _ic_ids(ics)
        assert "IC17" in found, f"IC17 missing from {found}"
        ic17 = next(ic for ic in ics if ic.ic_id == "IC17")
        assert ic17.severity == "CRITICAL", f"IC17 severity={ic17.severity}"

        return TestResult("masquerade_path_IC17", True, time.perf_counter()-t0, "OK")
    except AssertionError as e:
        return TestResult("masquerade_path_IC17", False, time.perf_counter()-t0, str(e))


# ── Scenario 6: Process hollowing (IC12 — MEM_PRIVATE PAGE_EXECUTE) ───────────

def test_process_hollowing() -> TestResult:
    """
    Scenario: malfind output shows private+executable memory in explorer.exe.
    Expected: IC12 fires at CRITICAL.
    """
    t0 = time.perf_counter()
    try:
        rows = [{
            "source": "malfind", "filename": "explorer.exe", "pid": 888,
            "path": "0x00401000",
            "description": "PAGE_EXECUTE_READWRITE MEM_PRIVATE 4D5A9000",
            "is_deleted": False, "rule_flags": [], "anomaly_score": 0.0,
            "classification": "",
        }]
        ics, _, _, _, _ = _run_pipeline(rows)
        found = _ic_ids(ics)
        assert "IC12" in found, f"IC12 missing from {found}"
        assert next(ic for ic in ics if ic.ic_id == "IC12").severity == "CRITICAL"

        return TestResult("process_hollowing_IC12", True, time.perf_counter()-t0, "OK")
    except AssertionError as e:
        return TestResult("process_hollowing_IC12", False, time.perf_counter()-t0, str(e))


# ── Scenario 7: ML Behavioral — precision timestomping bypass ─────────────────

def test_ml_behavioral() -> TestResult:
    """
    Scenario: Careful attacker sets SI=FN exactly → IC4 silent.
    cleanup.exe in shimcache but missing from prefetch/event log/amcache.
    Expected: ML BEHAVIORAL fires on cleanup.exe. IC4 does NOT fire.
    """
    t0 = time.perf_counter()
    try:
        rows = [
            # SI = FN exactly → IC4 should NOT fire
            _mft_row("cleanup.exe", "2025-03-15 03:47:22", "2025-03-15 03:47:22",
                     path="c:/users/victim/appdata/roaming/cleanup.exe",
                     si_less_fn=False, usec_zeros=False),
            _shim_row("cleanup.exe", "c:/users/victim/appdata/roaming/cleanup.exe"),
            # no prefetch, no event 4688, no amcache for cleanup.exe
            _evtx_row(1001, 4624, "Logon event", "2025-03-15 09:00:00"),
        ]
        ics, _, ml, _, _ = _run_pipeline(rows)
        ic4_fired = "IC4" in _ic_ids(ics)
        behav_subjects = {f["subject"] for f in ml.behavioral}

        assert not ic4_fired, "IC4 should NOT fire when SI=FN exactly (precision timestomp)"
        assert "cleanup.exe" in behav_subjects, \
            f"ML behavioral missed cleanup.exe. Subjects: {behav_subjects}"

        return TestResult("ml_behavioral_precision_timestomp", True, time.perf_counter()-t0, "OK")
    except AssertionError as e:
        return TestResult("ml_behavioral_precision_timestomp", False, time.perf_counter()-t0, str(e))


# ── Scenario 8: ML Temporal burst + CHAIN-H (IC4+IC2) ────────────────────────

def test_ml_temporal_and_chains() -> TestResult:
    """
    Scenario: 6 files modified in 4 seconds (cleanup burst) + IC4 + IC2.
    Expected: ML temporal burst fires. CHAIN-H (IC4+IC2) fires.
    """
    t0 = time.perf_counter()
    try:
        base = "2025-03-15 03:47:2"
        burst_rows = [
            _mft_row(f"wipe_{i}.dll", f"{base}{i}", f"{base}{i}",
                     path=f"c:/windows/temp/wipe_{i}.dll")
            for i in range(8)
        ]
        # Add shimcache rows in same burst window to satisfy cross-source guard
        burst_rows += [
            _shim_row(f"wipe_{i}.dll", time_str=f"{base}{i}")
            for i in range(2)
        ]
        main_rows = [
            _mft_row("beacon.exe", "2000-01-01 00:00:00", "2025-03-15 09:41:22",
                     path="c:/users/victim/appdata/local/temp/beacon.exe",
                     si_less_fn=True, usec_zeros=True),
            _pf_row("beacon.exe", run_count=3),
            _shim_row("beacon.exe"),
            _evtx_row(1001, 4624, "Logon", "2025-03-15 09:00:00"),
            _evtx_row(1002, 4624, "Logon", "2025-03-15 09:01:00"),
        ]
        ics, verdicts, ml, _, _ = _run_pipeline(burst_rows + main_rows)
        found  = _ic_ids(ics)
        chains = _chain_ids(verdicts)

        assert "IC4" in found, f"IC4 missing: {found}"
        assert "IC2" in found, f"IC2 missing: {found}"
        assert "CHAIN-H" in chains, f"CHAIN-H missing: {chains}"
        assert ml.summary["temporal_burst_findings"] > 0, "Temporal burst not detected"

        return TestResult("ml_temporal_burst_and_CHAIN_H", True, time.perf_counter()-t0, "OK")
    except AssertionError as e:
        return TestResult("ml_temporal_burst_and_CHAIN_H", False, time.perf_counter()-t0, str(e))


# ── Scenario 9: Zero false positives on 50 clean Windows system files ─────────

def test_no_false_positives() -> TestResult:
    """
    50 known-good Windows system files, all in correct paths, all timestamps equal.
    Expected: anomaly_score < 0.3 for all, IC engine finds nothing.
    """
    t0 = time.perf_counter()
    try:
        clean = [
            "ntoskrnl.exe", "ntdll.dll", "kernel32.dll", "kernelbase.dll",
            "user32.dll", "advapi32.dll", "rpcrt4.dll", "sechost.dll",
            "svchost.exe", "lsass.exe", "services.exe", "csrss.exe",
            "wininit.exe", "winlogon.exe", "smss.exe", "spoolsv.exe",
            "explorer.exe", "dwm.exe", "sihost.exe", "taskhostw.exe",
            "conhost.exe", "runtimebroker.exe", "cmd.exe", "powershell.exe",
            "notepad.exe", "calc.exe", "mspaint.exe", "regedit.exe",
            "taskmgr.exe", "mmc.exe", "msiexec.exe", "werfault.exe",
            "schtasks.exe", "sc.exe", "net.exe", "ipconfig.exe",
            "ping.exe", "tracert.exe", "netstat.exe", "arp.exe",
            "route.exe", "nslookup.exe", "expand.exe", "replace.exe",
            "wevtutil.exe", "reg.exe", "dism.exe", "robocopy.exe",
            "diskpart.exe", "fsutil.exe",
        ]
        # Use varied realistic timestamps — same timestamp for all files
        # would create a spurious "temporal burst" detection.
        # Windows system files are installed over days/months, not all at once.
        import datetime
        base_dt = datetime.datetime(2024, 10, 1, 10, 0, 0)
        rows = [
            _mft_row(fn,
                     (base_dt + datetime.timedelta(days=i % 30, hours=i % 8)).strftime("%Y-%m-%d %H:%M:%S"),
                     (base_dt + datetime.timedelta(days=i % 30, hours=i % 8)).strftime("%Y-%m-%d %H:%M:%S"),
                     path=f"c:/windows/system32/{fn}",
                     si_less_fn=False, usec_zeros=False,
                     size=150000 + i * 2000)   # similar sizes, not perfectly uniform
            for i, fn in enumerate(clean)
        ]
        ics, verdicts, ml, report, df = _run_pipeline(rows)

        fps = [r for r in report["flagged_artifacts"] if r["anomaly_score"] >= 0.3]
        assert len(fps) == 0, f"FPs on clean files: {[r['filename'] for r in fps]}"
        assert len(ics) == 0, f"IC engine fired on clean data: {_ic_ids(ics)}"

        return TestResult("zero_FP_50_clean_windows_files", True, time.perf_counter()-t0, "OK")
    except AssertionError as e:
        return TestResult("zero_FP_50_clean_windows_files", False, time.perf_counter()-t0, str(e))


# ── Scenario 10: CHAIN-G — APT-level evidence destruction ────────────────────

def test_chain_g_apt() -> TestResult:
    """
    Scenario: IC1 + IC2 + IC5 + IC6 all fire → CHAIN-G CRITICAL.
    Uses all four IC groups simultaneously.
    """
    t0 = time.perf_counter()
    try:
        from engine.inconsistency_engine import Inconsistency
        from engine.global_reasoner import run_global_reasoner

        def mk(ic_id, group):
            return Inconsistency(
                ic_id=ic_id, group=group, label=ic_id,
                artifact_a="A", artifact_b="B", artifact_c=None,
                subject="apt_tool.exe", expected="", found="",
                contradiction="", confidence=0.92,
                confidence_formula="test", mitre_id="T1070",
                mitre_name="Indicator Removal", dependency_graph={},
                evidence={},
            )

        ics = [
            mk("IC1", "EXISTENCE"),
            mk("IC2", "TRACE"),
            mk("IC5", "TRACE"),
            mk("IC6", "TRACE"),
        ]
        verdicts = run_global_reasoner(ics)
        chains   = _chain_ids(verdicts)
        assert "CHAIN-G" in chains, f"CHAIN-G missing: {chains}"
        cg = next(v for v in verdicts if v.chain_id == "CHAIN-G")
        assert cg.severity == "CRITICAL", f"CHAIN-G severity={cg.severity}"

        return TestResult("chain_G_APT_evidence_destruction", True, time.perf_counter()-t0, "OK")
    except AssertionError as e:
        return TestResult("chain_G_APT_evidence_destruction", False, time.perf_counter()-t0, str(e))


# ── Scenario 11: Performance benchmark ───────────────────────────────────────

def test_performance() -> TestResult:
    """
    1000 artifacts: 950 clean + 50 suspicious. Must complete full pipeline in <15s.
    """
    t0 = time.perf_counter()
    try:
        from engine.normalizer   import normalize
        from engine.rules_static import run_static_rules
        from engine.scorer       import compute_scores
        from engine.inconsistency_engine import run_inconsistency_engine
        from engine.ml_scorer    import run_ml_analysis

        rows = []
        for i in range(950):
            rows.append(_mft_row(
                f"clean_{i}.dll", "2024-11-15 14:00:00", "2024-11-15 14:00:00",
                path=f"c:/windows/system32/clean_{i}.dll", size=200000+i))
        for i in range(50):
            rows.append(_mft_row(
                f"mal_{i}.exe", "2000-01-01 00:00:00", "2025-03-15 09:00:00",
                path=f"c:/users/victim/appdata/temp/mal_{i}.exe",
                si_less_fn=True, usec_zeros=True, size=45000+i))

        df   = normalize(pd.DataFrame(rows))
        df   = run_static_rules(df)
        df   = compute_scores(df)
        ics  = run_inconsistency_engine(df)
        ml   = run_ml_analysis(df, ics, threshold=0.3)

        elapsed = time.perf_counter() - t0
        assert elapsed < 15.0, f"1000 artifacts took {elapsed:.1f}s (limit: 15s)"
        assert len(ics) > 0, "Should detect at least some ICs on 50 suspicious files"
        # Check artifacts/second
        rate = int(1000 / elapsed)

        return TestResult(
            f"performance_1000_artifacts_{rate}art/s",
            True, elapsed, f"OK — {elapsed:.1f}s, {rate} artifacts/s"
        )
    except AssertionError as e:
        return TestResult("performance_1000_artifacts", False, time.perf_counter()-t0, str(e))


# ── Scenario 12: PPID spoofing (IC9) ─────────────────────────────────────────

def test_ppid_spoofing() -> TestResult:
    """
    Scenario: malware.exe claims parent PID 9999 which doesn't exist in pslist.
    Expected: IC9 fires, evidence shows spoofed PPID.
    """
    t0 = time.perf_counter()
    try:
        rows = [
            _vol_row("malware.exe", pid=4096, ppid=9999),
            _vol_row("explorer.exe", pid=1234, ppid=4),
        ]
        ics, _, _, _, _ = _run_pipeline(rows)
        found = _ic_ids(ics)
        assert "IC9" in found, f"IC9 missing: {found}"
        ic9 = next(ic for ic in ics if ic.ic_id == "IC9")
        assert ic9.evidence["ppid"] == 9999

        return TestResult("ppid_spoofing_IC9", True, time.perf_counter()-t0, "OK")
    except AssertionError as e:
        return TestResult("ppid_spoofing_IC9", False, time.perf_counter()-t0, str(e))


# ── Runner ────────────────────────────────────────────────────────────────────

ALL_TESTS: list = [
    test_timestomping,
    test_silent_execution,
    test_log_gap,
    test_ghost_process,
    test_masquerade,
    test_process_hollowing,
    test_ml_behavioral,
    test_ml_temporal_and_chains,
    test_no_false_positives,
    test_chain_g_apt,
    test_performance,
    test_ppid_spoofing,
]


def run_selftest(verbose: bool = True) -> bool:
    """
    Run all self-tests. Returns True if all pass.
    Designed for both interactive use and --selftest CLI flag.
    """
    from colorama import Fore, Style, init
    init(autoreset=True)

    W = 65
    print(f"\n{Fore.CYAN}{'═'*W}{Style.RESET_ALL}")
    print(f"{Fore.CYAN}  ARTIFACTSCAN v4.0 — SELF-TEST SUITE{Style.RESET_ALL}")
    print(f"{Fore.CYAN}  {len(ALL_TESTS)} scenarios | Full pipeline verification{Style.RESET_ALL}")
    print(f"{Fore.CYAN}{'─'*W}{Style.RESET_ALL}\n")

    results = []
    t_total = time.perf_counter()

    for test_fn in ALL_TESTS:
        r = test_fn()
        results.append(r)
        if r.passed:
            print(f"  {Fore.GREEN}✓{Style.RESET_ALL}  {r.name:<45} {r.elapsed:.2f}s")
        else:
            print(f"  {Fore.RED}✗{Style.RESET_ALL}  {r.name:<45} {r.elapsed:.2f}s")
            print(f"     {Fore.RED}→ {r.message}{Style.RESET_ALL}")

    total_elapsed = time.perf_counter() - t_total
    passed = sum(1 for r in results if r.passed)
    failed = len(results) - passed

    print(f"\n{Fore.CYAN}{'─'*W}{Style.RESET_ALL}")
    print(
        f"  {passed}/{len(results)} passed | "
        f"Total: {total_elapsed:.1f}s | "
        f"{'✓ ALL PASS' if failed==0 else f'✗ {failed} FAILED'}"
    )
    print(f"{Fore.CYAN}{'═'*W}{Style.RESET_ALL}\n")

    return failed == 0


# ── pytest compatibility ──────────────────────────────────────────────────────
# Each test function is also directly callable by pytest

def test_all_via_pytest():
    """Single pytest entry point that runs all scenarios."""
    assert run_selftest(verbose=False), "One or more self-tests failed"


if __name__ == "__main__":
    ok = run_selftest(verbose=True)
    sys.exit(0 if ok else 1)
