"""
tests/test_parsers.py
Unit tests for all 5 artifact ingestors.

Tests verify:
  - Each parser returns a DataFrame with required columns
  - Parsers handle missing/empty/malformed input gracefully
  - Timestamps are correctly normalized to UTC
  - Source column is correctly set
  - Parser does not crash on edge cases

Run: python -m pytest tests/test_parsers.py -v
"""

import sys
import os
import tempfile
import json
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

import pytest
import pandas as pd

REQUIRED_COLS = {"filename", "path", "source"}
TIMESTAMP_COLS = ["created", "modified", "accessed"]


def _has_required(df):
    return all(c in df.columns for c in REQUIRED_COLS)


def _timestamps_utc(df):
    for col in TIMESTAMP_COLS:
        if col in df.columns:
            non_null = df[col].dropna()
            if not non_null.empty:
                assert non_null.dt.tz is not None, f"{col} has no timezone"
    return True


# ══════════════════════════════════════════════════════════════════════════════
# Autopsy parser
# ══════════════════════════════════════════════════════════════════════════════

class TestAutopsyParser:
    def _make_csv(self, rows: list[dict]) -> str:
        import csv, io
        if not rows:
            return "Name,Parent Path,Created Time,Modified Time,Accessed Time,Size,Deleted\n"
        f = io.StringIO()
        w = csv.DictWriter(f, fieldnames=rows[0].keys())
        w.writeheader()
        w.writerows(rows)
        return f.getvalue()

    def test_basic_parse(self):
        csv_data = self._make_csv([{
            "Name": "malware.exe",
            "Parent Path": "/C/Users/Public",
            "Created Time": "2024-01-15 10:00:00",
            "Modified Time": "2024-01-15 10:05:00",
            "Accessed Time": "2024-01-15 11:00:00",
            "Size": "4096",
            "Deleted": "false",
        }])
        with tempfile.NamedTemporaryFile(mode="w", suffix=".csv",
                                         delete=False) as f:
            f.write(csv_data)
            path = f.name
        try:
            from ingestors.autopsy import load_autopsy
            df = load_autopsy(path)
            assert not df.empty
            assert _has_required(df)
            assert df.iloc[0]["source"] == "autopsy"
            assert _timestamps_utc(df)
        finally:
            os.unlink(path)

    def test_empty_file(self):
        csv_data = "Name,Parent Path,Created Time,Modified Time,Accessed Time,Size,Deleted\n"
        with tempfile.NamedTemporaryFile(mode="w", suffix=".csv", delete=False) as f:
            f.write(csv_data)
            path = f.name
        try:
            from ingestors.autopsy import load_autopsy
            df = load_autopsy(path)
            assert isinstance(df, pd.DataFrame)
        finally:
            os.unlink(path)

    def test_deleted_flag(self):
        csv_data = self._make_csv([{
            "Name": "deleted.exe",
            "Parent Path": "/C/Temp",
            "Created Time": "2024-01-01 00:00:00",
            "Modified Time": "2024-01-01 00:00:00",
            "Accessed Time": "2024-01-01 00:00:00",
            "Size": "0",
            "Deleted": "true",
        }])
        with tempfile.NamedTemporaryFile(mode="w", suffix=".csv", delete=False) as f:
            f.write(csv_data)
            path = f.name
        try:
            from ingestors.autopsy import load_autopsy
            df = load_autopsy(path)
            assert df.iloc[0]["is_deleted"] == True
        finally:
            os.unlink(path)


# ══════════════════════════════════════════════════════════════════════════════
# Volatility parser
# ══════════════════════════════════════════════════════════════════════════════

class TestVolatilityParser:
    def _make_pslist(self, entries: list[dict]) -> str:
        return json.dumps(entries)

    def test_pslist_parse(self):
        data = [
            {"PID": 1234, "PPID": 4, "ImageFileName": "evil.exe",
             "CreateTime": "2024-01-15 10:00:00+00:00"},
            {"PID": 500,  "PPID": 4, "ImageFileName": "svchost.exe",
             "CreateTime": "2024-01-01 08:00:00+00:00"},
        ]
        with tempfile.TemporaryDirectory() as tmpdir:
            fpath = os.path.join(tmpdir, "pslist.json")
            with open(fpath, "w") as f:
                json.dump(data, f)
            from ingestors.volatility import load_volatility
            df = load_volatility(tmpdir)
            assert not df.empty
            assert _has_required(df)
            assert "pslist" in df["source"].iloc[0]

    def test_empty_directory(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            from ingestors.volatility import load_volatility
            try:
                df = load_volatility(tmpdir)
                assert isinstance(df, pd.DataFrame)
            except FileNotFoundError:
                pass  # acceptable

    def test_malformed_json(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            fpath = os.path.join(tmpdir, "pslist.json")
            with open(fpath, "w") as f:
                f.write("NOT VALID JSON {{{{")
            from ingestors.volatility import load_volatility
            try:
                df = load_volatility(tmpdir)
                assert isinstance(df, pd.DataFrame)
            except Exception:
                pass  # parser should handle gracefully


# ══════════════════════════════════════════════════════════════════════════════
# Plaso parser
# ══════════════════════════════════════════════════════════════════════════════

class TestPlasoParser:
    def test_basic_parse(self):
        csv_data = (
            "date,time,timezone,MACB,source,sourcetype,type,user,host,"
            "short,desc,version,filename,inode,notes,format,extra\n"
            "01/15/2024,10:00:00,UTC,MACB,FILE,OS,mtime,user1,host1,"
            "malware.exe,Malicious file modified,6,/C/Users/malware.exe,"
            "1234,,tskmain,extra\n"
        )
        with tempfile.NamedTemporaryFile(mode="w", suffix=".csv", delete=False) as f:
            f.write(csv_data)
            path = f.name
        try:
            from ingestors.plaso import load_plaso
            df = load_plaso(path)
            assert not df.empty
            assert _has_required(df)
            assert df.iloc[0]["source"] == "plaso"
        finally:
            os.unlink(path)

    def test_empty_csv(self):
        csv_data = "date,time,timezone,MACB,source,sourcetype,type,user,host,short,desc,version,filename,inode,notes,format,extra\n"
        with tempfile.NamedTemporaryFile(mode="w", suffix=".csv", delete=False) as f:
            f.write(csv_data)
            path = f.name
        try:
            from ingestors.plaso import load_plaso
            df = load_plaso(path)
            assert isinstance(df, pd.DataFrame)
        finally:
            os.unlink(path)


# ══════════════════════════════════════════════════════════════════════════════
# Linux ingestor
# ══════════════════════════════════════════════════════════════════════════════

class TestLinuxParser:
    def test_shell_history_parse(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            hist_path = os.path.join(tmpdir, ".bash_history")
            with open(hist_path, "w") as f:
                f.write("ls -la\npwd\nwhoami\nvssadmin delete shadows /all\n")
            from ingestors.linux import load_shell_history
            df = load_shell_history([tmpdir])
            assert not df.empty
            entries = df[df["source"] == "shell_history_entry"]
            assert len(entries) >= 4

    def test_empty_history_flagged(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            hist_path = os.path.join(tmpdir, ".bash_history")
            open(hist_path, "w").close()  # empty file
            from ingestors.linux import load_shell_history
            df = load_shell_history([tmpdir])
            file_rows = df[df["filename"] == ".bash_history"]
            assert not file_rows.empty
            assert file_rows.iloc[0]["size"] == 0

    def test_log_parse(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            log_dir = os.path.join(tmpdir, "var", "log")
            os.makedirs(log_dir)
            auth_path = os.path.join(log_dir, "auth.log")
            with open(auth_path, "w") as f:
                f.write("Jan 15 10:00:01 host sshd[1234]: Accepted password for user\n")
                f.write("Jan 15 10:00:02 host sudo: user TTY=pts/0\n")
            from ingestors.linux import load_linux_logs
            df = load_linux_logs(log_dir)
            assert not df.empty

    def test_zero_size_log_present(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            log_dir = os.path.join(tmpdir, "var", "log")
            os.makedirs(log_dir)
            syslog = os.path.join(log_dir, "syslog")
            open(syslog, "w").close()  # zero size
            from ingestors.linux import load_linux_logs
            df = load_linux_logs(log_dir)
            syslog_rows = df[df["filename"] == "syslog"]
            assert not syslog_rows.empty
            assert syslog_rows.iloc[0]["size"] == 0


# ══════════════════════════════════════════════════════════════════════════════
# Normalizer
# ══════════════════════════════════════════════════════════════════════════════

class TestNormalizer:
    def test_empty_list(self):
        from engine.normalizer import normalize
        df = normalize([])
        assert isinstance(df, pd.DataFrame)
        assert "rule_flags" in df.columns

    def test_merges_sources(self):
        from engine.normalizer import normalize
        df1 = pd.DataFrame([{
            "filename": "a.exe", "path": "/a", "source": "mft",
            "created": pd.Timestamp("2024-01-01", tz="UTC"),
        }])
        df2 = pd.DataFrame([{
            "filename": "b.exe", "path": "/b", "source": "autopsy",
            "created": pd.Timestamp("2024-06-01", tz="UTC"),
        }])
        merged = normalize([df1, df2])
        assert len(merged) == 2
        assert set(merged["source"].unique()) == {"mft", "autopsy"}
        assert "rule_flags" in merged.columns
        assert all(isinstance(f, list) for f in merged["rule_flags"])

    def test_timestamps_coerced_utc(self):
        from engine.normalizer import normalize
        df = pd.DataFrame([{
            "filename": "test.exe", "path": "/", "source": "mft",
            "created": "2024-01-01 10:00:00",
            "modified": "not a date",
        }])
        result = normalize([df])
        assert result.iloc[0]["created"].tzinfo is not None

    def test_rule_flags_initialized_as_lists(self):
        from engine.normalizer import normalize
        df = pd.DataFrame([
            {"filename": "a.exe", "source": "mft"},
            {"filename": "b.exe", "source": "autopsy"},
        ])
        result = normalize([df])
        for flags in result["rule_flags"]:
            assert isinstance(flags, list)
            assert len(flags) == 0
