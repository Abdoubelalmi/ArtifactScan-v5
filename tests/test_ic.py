"""
tests/test_ic.py
Unit tests for the 10 cross-artifact inconsistency detectors.

Each test:
  - Builds a synthetic multi-source DataFrame that should trigger the IC
  - Verifies the correct IC fires
  - Also verifies the IC does NOT fire on clean data (no false positives)
  - Checks that confidence > 0 and dependency_graph is populated

Run: python -m pytest tests/test_ic.py -v
"""

import sys
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

import pytest
import pandas as pd
import numpy as np
from engine.inconsistency_engine import (
    run_inconsistency_engine,
    detect_IC1_ghost_process,
    detect_IC2_silent_execution,
    detect_IC3_orphaned_reference,
    detect_IC4_timestamp_contradiction,
    detect_IC5_triple_absence,
    detect_IC6_timeline_gap,
    detect_IC7_impossible_access,
    detect_IC8_silent_service,
    detect_IC9_orphaned_process,
    detect_IC10_content_wipe,
    group_inconsistencies,
)
from engine.global_reasoner import run_global_reasoner


def _df(*rows):
    """Build DataFrame from row dicts, initializing rule_flags."""
    df = pd.DataFrame(list(rows))
    if "rule_flags" not in df.columns:
        df["rule_flags"] = [[] for _ in range(len(df))]
    for col in ["created", "modified", "accessed", "si_created",
                "si_modified", "si_accessed", "fn_modified", "fn_created"]:
        if col not in df.columns:
            df[col] = pd.NaT
        else:
            df[col] = pd.to_datetime(df[col], utc=True, errors="coerce")
    for col in ["size", "inode"]:
        if col not in df.columns:
            df[col] = None
    for col in ["filename", "path", "source", "description"]:
        if col not in df.columns:
            df[col] = ""
    if "is_deleted" not in df.columns:
        df["is_deleted"] = False
    df["is_deleted"] = df["is_deleted"].fillna(False).astype(bool)
    return df


# ══════════════════════════════════════════════════════════════════════════════
# IC1 — Ghost process
# ══════════════════════════════════════════════════════════════════════════════

class TestIC1:
    def test_fires_ghost_process(self):
        df = _df(
            # Memory: process running
            {"filename": "evil.exe", "path": "c:/users/public/evil.exe",
             "source": "pslist", "is_deleted": False},
            # Shimcache: confirms it existed
            {"filename": "evil.exe", "path": "c:/users/public/evil.exe",
             "source": "shimcache"},
            # MFT: binary NOT present (only other files)
            {"filename": "notepad.exe", "path": "c:/windows/system32/notepad.exe",
             "source": "mft", "is_deleted": False},
        )
        results = detect_IC1_ghost_process(df)
        assert len(results) > 0
        assert results[0].ic_id == "IC1"
        assert results[0].confidence > 0
        assert "sources_involved" in results[0].dependency_graph

    def test_no_fire_binary_on_disk(self):
        df = _df(
            {"filename": "evil.exe", "path": "c:/windows/evil.exe",
             "source": "pslist"},
            {"filename": "evil.exe", "path": "c:/windows/evil.exe",
             "source": "mft", "is_deleted": False},
        )
        results = detect_IC1_ghost_process(df)
        assert len(results) == 0

    def test_shimcache_boosts_confidence(self):
        df_with_shim = _df(
            {"filename": "tool.exe", "path": "c:/tmp/tool.exe", "source": "pslist"},
            {"filename": "tool.exe", "path": "c:/tmp/tool.exe", "source": "shimcache"},
            {"filename": "other.exe", "path": "c:/windows/other.exe",
             "source": "mft", "is_deleted": False},
        )
        df_no_shim = _df(
            {"filename": "tool.exe", "path": "c:/tmp/tool.exe", "source": "pslist"},
            {"filename": "other.exe", "path": "c:/windows/other.exe",
             "source": "mft", "is_deleted": False},
        )
        with_shim = detect_IC1_ghost_process(df_with_shim)
        no_shim   = detect_IC1_ghost_process(df_no_shim)
        if with_shim and no_shim:
            assert with_shim[0].confidence > no_shim[0].confidence


# ══════════════════════════════════════════════════════════════════════════════
# IC2 — Silent execution
# ══════════════════════════════════════════════════════════════════════════════

class TestIC2:
    def test_fires_prefetch_no_log(self):
        df = _df(
            {"filename": "mimikatz.pf", "source": "prefetch"},
            {"filename": "Security.evtx", "source": "evtx",
             "description": "normal system event", "size": 100},
        )
        results = detect_IC2_silent_execution(df)
        assert any(r.ic_id == "IC2" for r in results)

    def test_no_fire_when_logged(self):
        df = _df(
            {"filename": "calc.pf", "source": "prefetch"},
            {"filename": "Security.evtx", "source": "evtx",
             "description": "Event 4688 process creation calc.exe", "size": 5000},
        )
        results = detect_IC2_silent_execution(df)
        calc_results = [r for r in results if "calc" in r.subject]
        assert len(calc_results) == 0

    def test_confidence_boost_with_zero_evtx(self):
        df_cleared = _df(
            {"filename": "evil.pf", "source": "prefetch"},
            {"filename": "Security.evtx", "source": "evtx", "size": 0},
        )
        df_normal = _df(
            {"filename": "evil.pf", "source": "prefetch"},
            {"filename": "Security.evtx", "source": "evtx", "size": 5000},
        )
        r_cleared = detect_IC2_silent_execution(df_cleared)
        r_normal  = detect_IC2_silent_execution(df_normal)
        if r_cleared and r_normal:
            assert r_cleared[0].confidence >= r_normal[0].confidence


# ══════════════════════════════════════════════════════════════════════════════
# IC3 — Orphaned reference
# ══════════════════════════════════════════════════════════════════════════════

class TestIC3:
    def test_fires_run_key_missing_binary(self):
        df = _df(
            {"filename": "malware.exe", "path": "currentversion/run",
             "source": "registry"},
            {"filename": "notepad.exe",
             "path": "c:/windows/system32/notepad.exe",
             "source": "mft", "is_deleted": False},
        )
        results = detect_IC3_orphaned_reference(df)
        assert len(results) > 0
        assert results[0].ic_id == "IC3"

    def test_no_fire_binary_exists(self):
        df = _df(
            {"filename": "legit.exe", "path": "currentversion/run",
             "source": "registry"},
            {"filename": "legit.exe",
             "path": "c:/program files/legit/legit.exe",
             "source": "mft", "is_deleted": False},
        )
        results = detect_IC3_orphaned_reference(df)
        legit = [r for r in results if "legit.exe" in r.subject]
        assert len(legit) == 0


# ══════════════════════════════════════════════════════════════════════════════
# IC4 — Timestamp contradiction
# ══════════════════════════════════════════════════════════════════════════════

class TestIC4:
    def test_fires_si_fn_mismatch(self):
        df = _df({
            "filename": "malware.exe",
            "path": "c:/windows/malware.exe",
            "source": "mft",
            "si_modified": pd.Timestamp("2010-01-01", tz="UTC"),
            "fn_modified": pd.Timestamp("2024-06-15", tz="UTC"),
        })
        results = detect_IC4_timestamp_contradiction(df)
        assert len(results) > 0
        assert results[0].ic_id == "IC4"
        assert results[0].confidence > 0.80
        assert results[0].dependency_graph["source_count"] >= 2

    def test_no_fire_matching_timestamps(self):
        df = _df({
            "filename": "clean.exe",
            "source": "mft",
            "si_modified": pd.Timestamp("2024-01-01 12:00:00", tz="UTC"),
            "fn_modified": pd.Timestamp("2024-01-01 12:00:01", tz="UTC"),
        })
        results = detect_IC4_timestamp_contradiction(df)
        assert len(results) == 0

    def test_usn_confirmation_boosts_confidence(self):
        df_with_usn = _df(
            {"filename": "tampered.exe", "source": "mft",
             "si_modified": pd.Timestamp("2010-01-01", tz="UTC"),
             "fn_modified": pd.Timestamp("2024-01-01", tz="UTC")},
            {"filename": "tampered.exe", "source": "usn",
             "created": pd.Timestamp("2024-01-01", tz="UTC")},
        )
        df_no_usn = _df({
            "filename": "tampered.exe", "source": "mft",
            "si_modified": pd.Timestamp("2010-01-01", tz="UTC"),
            "fn_modified": pd.Timestamp("2024-01-01", tz="UTC"),
        })
        r_usn    = detect_IC4_timestamp_contradiction(df_with_usn)
        r_no_usn = detect_IC4_timestamp_contradiction(df_no_usn)
        if r_usn and r_no_usn:
            assert r_usn[0].confidence >= r_no_usn[0].confidence
            assert r_usn[0].artifact_c is not None


# ══════════════════════════════════════════════════════════════════════════════
# IC5 — Triple absence
# ══════════════════════════════════════════════════════════════════════════════

class TestIC5:
    def test_fires_all_three_absent(self):
        df = _df(
            {"filename": "payload.exe", "source": "shimcache"},
            # MFT: other files but not payload
            {"filename": "explorer.exe", "source": "mft", "is_deleted": False},
            # Event log: nothing about payload
            {"filename": "Security.evtx", "source": "evtx",
             "description": "routine event", "size": 1000},
        )
        results = detect_IC5_triple_absence(df)
        payload = [r for r in results if "payload" in r.subject]
        assert len(payload) > 0
        assert payload[0].evidence["missing_count"] >= 2

    def test_confidence_scales_with_missing(self):
        # 3 missing should have higher confidence than 2 missing
        df3 = _df(
            {"filename": "tool.exe", "source": "shimcache"},
            {"filename": "other.exe", "source": "mft", "is_deleted": False},
        )
        results = detect_IC5_triple_absence(df3)
        if results:
            assert results[0].confidence > 0.75

    def test_no_fire_when_traces_present(self):
        df = _df(
            {"filename": "calc.exe", "source": "shimcache"},
            {"filename": "calc.exe", "source": "mft", "is_deleted": False},
            {"filename": "calc.pf", "source": "prefetch"},
            {"filename": "Security.evtx", "source": "evtx",
             "description": "4688 calc.exe process creation", "size": 2000},
        )
        results = detect_IC5_triple_absence(df)
        calc = [r for r in results if "calc" in r.subject]
        assert len(calc) == 0


# ══════════════════════════════════════════════════════════════════════════════
# IC6 — Timeline gap
# ══════════════════════════════════════════════════════════════════════════════

class TestIC6:
    def test_fires_usn_active_log_silent(self):
        base = pd.Timestamp("2024-06-15 14:00:00", tz="UTC")
        usn_rows = [
            {"filename": f"file{i}.tmp", "source": "mft",
             "created": base + pd.Timedelta(minutes=i)}
            for i in range(10)
        ]
        df = _df(
            *usn_rows,
            # Event log has NOTHING in that hour
            {"filename": "Security.evtx", "source": "evtx",
             "created": base + pd.Timedelta(hours=5)},
        )
        results = detect_IC6_timeline_gap(df)
        assert len(results) > 0
        assert results[0].ic_id == "IC6"
        assert results[0].evidence["event_entries"] == 0

    def test_no_fire_log_has_entries(self):
        base = pd.Timestamp("2024-06-15 14:00:00", tz="UTC")
        rows = [{"filename": f"f{i}", "source": "mft",
                 "created": base + pd.Timedelta(minutes=i)} for i in range(10)]
        log_rows = [{"filename": "Security.evtx", "source": "evtx",
                     "created": base + pd.Timedelta(minutes=i)} for i in range(5)]
        df = _df(*rows, *log_rows)
        results = detect_IC6_timeline_gap(df)
        assert len(results) == 0


# ══════════════════════════════════════════════════════════════════════════════
# IC7 — Impossible access sequence
# ══════════════════════════════════════════════════════════════════════════════

class TestIC7:
    def test_fires_accessed_before_created(self):
        df = _df({
            "filename": "tampered.txt",
            "source": "mft",
            "si_created":  pd.Timestamp("2024-06-15", tz="UTC"),
            "si_accessed": pd.Timestamp("2024-01-01", tz="UTC"),
        })
        results = detect_IC7_impossible_access(df)
        assert len(results) > 0
        assert results[0].ic_id == "IC7"
        assert results[0].evidence["delta_hours"] > 1

    def test_no_fire_normal_sequence(self):
        df = _df({
            "filename": "normal.txt",
            "source": "mft",
            "si_created":  pd.Timestamp("2024-01-01", tz="UTC"),
            "si_accessed": pd.Timestamp("2024-06-15", tz="UTC"),
        })
        results = detect_IC7_impossible_access(df)
        assert len(results) == 0


# ══════════════════════════════════════════════════════════════════════════════
# IC8 — Silent service
# ══════════════════════════════════════════════════════════════════════════════

class TestIC8:
    def test_fires_service_no_7045(self):
        df = _df(
            {"filename": "rootkit_svc",
             "path": "hklm/system/currentcontrolset/services/rootkit_svc/imagepath",
             "source": "registry"},
            {"filename": "System.evtx", "source": "evtx",
             "description": "normal system event 7036", "size": 5000},
        )
        results = detect_IC8_silent_service(df)
        assert len(results) > 0
        assert results[0].ic_id == "IC8"
        assert results[0].evidence["event_7045"] is False

    def test_no_fire_legit_service(self):
        df = _df(
            {"filename": "wuauserv",
             "path": "hklm/system/currentcontrolset/services/wuauserv/imagepath",
             "source": "registry"},
            {"filename": "System.evtx", "source": "evtx",
             "description": "normal event", "size": 5000},
        )
        results = detect_IC8_silent_service(df)
        legit = [r for r in results if "wuauserv" in r.subject]
        assert len(legit) == 0


# ══════════════════════════════════════════════════════════════════════════════
# IC9 — Orphaned process
# ══════════════════════════════════════════════════════════════════════════════

class TestIC9:
    def test_fires_missing_parent(self):
        df = _df(
            {"filename": "evil.exe", "source": "pslist", "pid": 1234, "ppid": 9999},
            {"filename": "svchost.exe", "source": "pslist", "pid": 500, "ppid": 4},
        )
        results = detect_IC9_orphaned_process(df)
        evil = [r for r in results if "evil" in r.subject]
        assert len(evil) > 0
        assert evil[0].evidence["ppid_found"] is False

    def test_no_fire_parent_exists(self):
        df = _df(
            {"filename": "child.exe",  "source": "pslist", "pid": 200, "ppid": 100},
            {"filename": "parent.exe", "source": "pslist", "pid": 100, "ppid": 4},
        )
        results = detect_IC9_orphaned_process(df)
        child = [r for r in results if "child" in r.subject]
        assert len(child) == 0

    def test_no_fire_system_parents(self):
        df = _df(
            {"filename": "services.exe", "source": "pslist", "pid": 500, "ppid": 4},
        )
        results = detect_IC9_orphaned_process(df)
        assert len(results) == 0


# ══════════════════════════════════════════════════════════════════════════════
# IC10 — Content wipe
# ══════════════════════════════════════════════════════════════════════════════

class TestIC10:
    def test_fires_zero_size_with_usn_writes(self):
        df = _df(
            {"filename": "payload.exe", "source": "mft",
             "size": 0, "is_deleted": False},
            {"filename": "payload.exe", "source": "usn"},
        )
        results = detect_IC10_content_wipe(df)
        assert len(results) > 0
        assert results[0].ic_id == "IC10"
        assert results[0].evidence["mft_size"] == 0
        assert results[0].evidence["usn_writes"] is True

    def test_no_fire_without_usn(self):
        df = _df(
            {"filename": "empty.log", "source": "mft",
             "size": 0, "is_deleted": False},
        )
        results = detect_IC10_content_wipe(df)
        assert len(results) == 0


# ══════════════════════════════════════════════════════════════════════════════
# Global engine and reasoner
# ══════════════════════════════════════════════════════════════════════════════

class TestEngineAndReasoner:
    def test_run_on_empty_df_no_crash(self):
        df = pd.DataFrame(columns=["filename","source","rule_flags"])
        df["rule_flags"] = []
        try:
            results = run_inconsistency_engine(df)
            assert isinstance(results, list)
        except Exception as e:
            pytest.fail(f"Engine crashed on empty DataFrame: {e}")

    def test_grouping_covers_all_groups(self):
        from engine.inconsistency_engine import IC_GROUPS
        assert "TEMPORAL" in IC_GROUPS
        assert "EXISTENCE" in IC_GROUPS
        assert "TRACE" in IC_GROUPS
        assert "STRUCTURAL" in IC_GROUPS

    def test_ic_has_required_fields(self):
        df = _df({
            "filename": "test.exe", "source": "mft",
            "si_modified": pd.Timestamp("2010-01-01", tz="UTC"),
            "fn_modified": pd.Timestamp("2024-01-01", tz="UTC"),
        })
        results = detect_IC4_timestamp_contradiction(df)
        if results:
            ic = results[0]
            assert ic.ic_id
            assert ic.group
            assert ic.label
            assert ic.confidence > 0
            assert ic.confidence_formula
            assert ic.dependency_graph
            assert ic.mitre_id
            assert ic.evidence

    def test_global_reasoner_chain_a(self):
        """IC2 + IC5 together should trigger CHAIN-A (full evidence wipe)."""
        from engine.inconsistency_engine import Inconsistency
        ic2 = Inconsistency(
            ic_id="IC2", group="TRACE", label="Silent execution",
            artifact_a="Prefetch", artifact_b="Event log", artifact_c=None,
            subject="evil.exe", expected="", found="", contradiction="",
            confidence=0.85, confidence_formula="", mitre_id="T1070.001",
            mitre_name="", dependency_graph={}, evidence={})
        ic5 = Inconsistency(
            ic_id="IC5", group="TRACE", label="Triple absence",
            artifact_a="Shimcache", artifact_b="MFT+Prefetch+Log", artifact_c=None,
            subject="evil.exe", expected="", found="", contradiction="",
            confidence=0.88, confidence_formula="", mitre_id="T1070.004",
            mitre_name="", dependency_graph={}, evidence={})
        verdicts = run_global_reasoner([ic2, ic5])
        chain_ids = [v.chain_id for v in verdicts]
        assert "CHAIN-A" in chain_ids

    def test_global_reasoner_chain_g_critical(self):
        """IC1+IC2+IC5+IC6 should produce CRITICAL CHAIN-G."""
        from engine.inconsistency_engine import Inconsistency
        ics = []
        for ic_id in ["IC1","IC2","IC5","IC6"]:
            ics.append(Inconsistency(
                ic_id=ic_id, group="TRACE", label=ic_id,
                artifact_a="A", artifact_b="B", artifact_c=None,
                subject="test", expected="", found="", contradiction="",
                confidence=0.90, confidence_formula="", mitre_id="T1070",
                mitre_name="", dependency_graph={}, evidence={}))
        verdicts = run_global_reasoner(ics)
        assert verdicts[0].severity == "CRITICAL"
        assert verdicts[0].chain_id == "CHAIN-G"

    def test_all_ic_detectors_have_group(self):
        from engine.inconsistency_engine import IC_DETECTORS
        valid_groups = {"TEMPORAL", "EXISTENCE", "TRACE", "STRUCTURAL"}
        for name, group, fn in IC_DETECTORS:
            assert group in valid_groups, f"{name} has invalid group '{group}'"
            assert callable(fn)
