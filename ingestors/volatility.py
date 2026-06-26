"""
ingestors/volatility.py
Parses Volatility 3 JSON plugin outputs from a directory.
Supports: cmdline, pslist, netscan, mftparser output.

Run Volatility like:
  python vol.py -f mem.dmp windows.pslist > vol_output/pslist.json
  python vol.py -f mem.dmp windows.cmdline > vol_output/cmdline.json
  python vol.py -f mem.dmp windows.mftparser > vol_output/mftparser.json
"""

import pandas as pd
import json
import os
import glob


def _load_json_file(path):
    with open(path, "r", errors="replace") as f:
        try:
            return json.load(f)
        except json.JSONDecodeError:
            # Volatility sometimes outputs JSONL (one JSON object per line)
            f.seek(0)
            records = []
            for line in f:
                line = line.strip()
                if line:
                    try:
                        records.append(json.loads(line))
                    except Exception:
                        continue
            return records


def _parse_pslist(data):
    rows = []
    for item in (data if isinstance(data, list) else [data]):
        fname = item.get("ImageFileName", "")
        # Use full path if provided in JSON, otherwise use filename only
        full_path = item.get("path", "") or item.get("Path", "") or item.get("Cmd", "")
        if not full_path:
            full_path = fname
        # Normalize to lowercase forward slashes
        full_path = full_path.lower().replace("\\", "/").replace("\\", "/")
        rows.append({
            "filename":   fname,
            "path":       full_path,
            "pid":        item.get("PID"),
            "ppid":       item.get("PPID"),
            "created":    pd.to_datetime(item.get("CreateTime"), utc=True, errors="coerce"),
            "is_deleted": False,
            "source":     "volatility_pslist",
            "plugin":     "pslist",
        })
    return pd.DataFrame(rows)


def _parse_cmdline(data):
    rows = []
    for item in (data if isinstance(data, list) else [data]):
        rows.append({
            "filename": item.get("Process", ""),
            "path":     item.get("Args", ""),
            "pid":      item.get("PID"),
            "source":   "volatility_cmdline",
            "plugin":   "cmdline",
        })
    return pd.DataFrame(rows)


def _parse_mftparser(data):
    rows = []
    for item in (data if isinstance(data, list) else [data]):
        rows.append({
            "filename":    item.get("Filename", ""),
            "path":        item.get("Parent", ""),
            "si_created":  pd.to_datetime(item.get("SI_Created"),  utc=True, errors="coerce"),
            "si_modified": pd.to_datetime(item.get("SI_Modified"), utc=True, errors="coerce"),
            "si_accessed": pd.to_datetime(item.get("SI_Accessed"), utc=True, errors="coerce"),
            "fn_created":  pd.to_datetime(item.get("FN_Created"),  utc=True, errors="coerce"),
            "fn_modified": pd.to_datetime(item.get("FN_Modified"), utc=True, errors="coerce"),
            "fn_accessed": pd.to_datetime(item.get("FN_Accessed"), utc=True, errors="coerce"),
            "is_deleted":  item.get("Allocated", "").lower() != "allocated",
            "source":      "volatility_mftparser",
            "plugin":      "mftparser",
        })
    return pd.DataFrame(rows)


PLUGIN_PARSERS = {
    "pslist":    _parse_pslist,
    "cmdline":   _parse_cmdline,
    "mftparser": _parse_mftparser,
}


def load_volatility(directory_path):
    all_frames = []
    json_files = glob.glob(os.path.join(directory_path, "*.json"))

    if not json_files:
        raise FileNotFoundError(f"No JSON files found in {directory_path}")

    for fpath in json_files:
        fname = os.path.basename(fpath).lower().replace(".json", "")
        parser = None
        for key, fn in PLUGIN_PARSERS.items():
            if key in fname:
                parser = fn
                break

        if parser is None:
            continue  # skip unrecognized plugin outputs

        try:
            data = _load_json_file(fpath)
            df = parser(data)
            if not df.empty:
                all_frames.append(df)
        except Exception as e:
            print(f"    [!] Could not parse {fpath}: {e}")

    if not all_frames:
        return pd.DataFrame()

    return pd.concat(all_frames, ignore_index=True)


def _parse_shimcache(data):
    """windows.shimcache — program execution history from AppCompatCache."""
    rows = []
    for item in (data if isinstance(data, list) else [data]):
        path = item.get("App", "") or item.get("Path", "") or item.get("AppCompatCacheEntry", "")
        fname = path.split("\\")[-1].split("/")[-1] if path else ""
        rows.append({
            "filename":   fname,
            "path":       path.lower().replace("\\", "/"),
            "modified":   pd.to_datetime(item.get("Last Modified"), utc=True, errors="coerce"),
            "is_deleted": False,
            "source":     "shimcache",
            "plugin":     "shimcache",
            "description": f"shimcache entry: {path}",
        })
    return pd.DataFrame(rows) if rows else pd.DataFrame()


def _parse_amcache(data):
    """windows.amcache — recently executed programs with SHA1 hash."""
    rows = []
    for item in (data if isinstance(data, list) else [data]):
        path = item.get("FullPath", "") or item.get("Path", "")
        fname = path.split("\\")[-1].split("/")[-1] if path else ""
        rows.append({
            "filename":   fname,
            "path":       path.lower().replace("\\", "/"),
            "modified":   pd.to_datetime(item.get("LastModified"), utc=True, errors="coerce"),
            "created":    pd.to_datetime(item.get("FileKeyLastWriteTime"), utc=True, errors="coerce"),
            "is_deleted": False,
            "source":     "amcache",
            "plugin":     "amcache",
            "description": f"SHA1:{item.get('SHA1','')} amcache:{path}",
        })
    return pd.DataFrame(rows) if rows else pd.DataFrame()


def _parse_netscan(data):
    """windows.netscan — active and closed network connections."""
    rows = []
    for item in (data if isinstance(data, list) else [data]):
        rows.append({
            "filename":   item.get("Owner", ""),
            "path":       f"net:{item.get('LocalAddr','')}:{item.get('LocalPort','')}",
            "description": (f"{item.get('Proto','')} "
                           f"{item.get('LocalAddr','')}:{item.get('LocalPort','')} -> "
                           f"{item.get('ForeignAddr','')}:{item.get('ForeignPort','')} "
                           f"[{item.get('State','')}] PID={item.get('PID','')}"),
            "pid":        item.get("PID"),
            "is_deleted": False,
            "source":     "volatility_netscan",
            "plugin":     "netscan",
        })
    return pd.DataFrame(rows) if rows else pd.DataFrame()


def _parse_dlllist(data):
    """windows.dlllist — DLLs loaded per process."""
    rows = []
    for item in (data if isinstance(data, list) else [data]):
        path = item.get("Path", "") or item.get("Base", "")
        fname = path.split("\\")[-1].split("/")[-1] if path else ""
        rows.append({
            "filename":   fname,
            "path":       path.lower().replace("\\", "/"),
            "pid":        item.get("PID"),
            "is_deleted": False,
            "source":     "volatility_dlllist",
            "plugin":     "dlllist",
            "description": f"dll loaded by PID {item.get('PID','')}",
        })
    return pd.DataFrame(rows) if rows else pd.DataFrame()


def _parse_malfind(data):
    """windows.malfind — memory regions with suspicious characteristics."""
    rows = []
    for item in (data if isinstance(data, list) else [data]):
        rows.append({
            "filename":   item.get("Process", ""),
            "path":       f"mem:0x{item.get('Start',''):}",
            "pid":        item.get("PID"),
            "is_deleted": False,
            "source":     "volatility_malfind",
            "plugin":     "malfind",
            "description": (f"malfind: {item.get('Process','')} PID={item.get('PID','')} "
                           f"VA={item.get('Start','')} protection={item.get('Protection','')}"),
        })
    return pd.DataFrame(rows) if rows else pd.DataFrame()


def _parse_userassist(data):
    """windows.userassist — recently run programs from user's perspective."""
    rows = []
    for item in (data if isinstance(data, list) else [data]):
        name = item.get("Name", "") or item.get("Subkey", "")
        rows.append({
            "filename":   name.split("\\")[-1] if name else "",
            "path":       name.lower().replace("\\", "/"),
            "modified":   pd.to_datetime(item.get("LastExecuted"), utc=True, errors="coerce"),
            "is_deleted": False,
            "source":     "userassist",
            "plugin":     "userassist",
            "description": f"userassist: {name} count={item.get('RunCount',0)}",
        })
    return pd.DataFrame(rows) if rows else pd.DataFrame()


def _parse_prefetch(data):
    """windows.prefetch — prefetch entries from memory."""
    rows = []
    for item in (data if isinstance(data, list) else [data]):
        exe = item.get("Executable", "") or item.get("Name", "")
        rows.append({
            "filename":   exe,
            "path":       item.get("PrefetchFile", exe).lower().replace("\\", "/"),
            "modified":   pd.to_datetime(item.get("LastRun"), utc=True, errors="coerce"),
            "is_deleted": False,
            "source":     "prefetch",
            "plugin":     "prefetch",
            "description": f"prefetch: {exe} runs={item.get('TimesExecuted',0)}",
        })
    return pd.DataFrame(rows) if rows else pd.DataFrame()


# Register all new parsers
PLUGIN_PARSERS.update({
    "shimcache":  _parse_shimcache,
    "amcache":    _parse_amcache,
    "netscan":    _parse_netscan,
    "dlllist":    _parse_dlllist,
    "malfind":    _parse_malfind,
    "userassist": _parse_userassist,
    "prefetch":   _parse_prefetch,
})


# ── Text-format Volatility output parser (Vol2 block format + Vol3 TSV) ──────
def load_volatility_text(file_path: str, plugin_hint: str = "") -> pd.DataFrame:
    """
    Parse Volatility text output files (not JSON).
    Supports:
      - Volatility 2 block format (pslist, psscan, malfind, ldrmodules, shimcache)
      - Volatility 3 TSV format  (malfind, pslist, netscan, ldrmodules)
    plugin_hint: 'malfind', 'pslist', 'psscan', 'netscan', 'ldrmodules',
                 'shimcache', 'svcscan', 'cmdline'
    """
    import re, os

    rows = []
    try:
        with open(file_path, encoding="utf-8", errors="replace") as f:
            content = f.read()
    except Exception:
        return pd.DataFrame()

    lines = [l.rstrip("\r\n") for l in content.splitlines()]
    # Detect Volatility 3 TSV by framework header
    is_vol3 = any(l.startswith("Volatility 3") for l in lines[:3])

    # ── Volatility 3 TSV ──────────────────────────────────────────────────────
    if is_vol3:
        # Find header line (first tab-separated line with real column names)
        header = []
        data_lines = []
        for l in lines:
            if not l.strip() or l.startswith("Volatility") or l.startswith("Progress"):
                continue
            if not header:
                parts = l.split("\t")
                first = parts[0].strip()
                if first.startswith("0x") or first.isdigit():
                    data_lines.append(parts)
                else:
                    header = parts
            elif l.split("\t")[0].isdigit() or l.split("\t")[0].startswith("0x"):
                data_lines.append(l.split("\t"))

        if not header or not data_lines:
            return pd.DataFrame()

        # Determine plugin from column names
        cols = [c.lower() for c in header]
        if "start vpn" in cols or "notes" in cols:
            plugin = "malfind"
        elif "inload" in cols or "mappedpath" in cols:
            plugin = "ldrmodules"
        elif "proto" in cols or "foreign" in cols or "state" in cols:
            plugin = "netscan"
        else:
            plugin = plugin_hint or "pslist"

        for p in data_lines:
            row = dict(zip(header, p))
            try:
                pid = int(row.get("PID", row.get("Pid", 0)))
            except (ValueError, TypeError):
                pid = 0

            if plugin == "malfind":
                prot = row.get("Protection", "").strip()
                notes = row.get("Notes", "").strip()
                if "EXECUTE" not in prot:
                    continue
                rows.append({
                    "filename":    row.get("Process", "").strip(),
                    "path":        f'[injected@{row.get("Start VPN", "")}]',
                    "pid":         pid,
                    "protection":  prot,
                    "description": f"MEM_PRIVATE {prot}",
                    "has_mz_header": "MZ header" in notes,
                    "is_rwx":      True,
                    "is_deleted":  False,
                    "source":      "volatility_malfind",
                })

            elif plugin == "ldrmodules":
                path = row.get("MappedPath", "").strip()
                rows.append({
                    "filename": os.path.basename(path.replace("\\", "/")) if path else f'anon_{row.get("Base","")}',
                    "path":     path,
                    "pid":      pid,
                    "in_load":  row.get("InLoad", "False").strip() == "True",
                    "in_init":  row.get("InInit", "False").strip() == "True",
                    "in_mem":   row.get("InMem",  "False").strip() == "True",
                    "is_deleted": False,
                    "source":   "volatility_ldrmodules",
                })

            elif plugin == "netscan":
                remote = row.get("ForeignAddr", row.get("Foreign Address", "")).strip()
                state  = row.get("State", "").strip()
                rows.append({
                    "filename":    row.get("Owner", f"pid_{pid}").strip(),
                    "path":        remote,
                    "pid":         pid,
                    "remote_addr": remote,
                    "remote_ip":   remote.split(":")[0],
                    "protocol":    row.get("Proto", "").strip(),
                    "state":       state,
                    "is_deleted":  False,
                    "source":      "volatility_netscan",
                })

            else:  # pslist-like
                name  = row.get("ImageFileName", row.get("Name", "")).strip()
                ppid  = int(row.get("PPID", row.get("PPid", 0)) or 0)
                start = pd.to_datetime(row.get("CreateTime", ""), utc=True, errors="coerce")
                rows.append({
                    "filename":   name,
                    "path":       f"C:/windows/system32/{name}",
                    "pid":        pid,
                    "ppid":       ppid,
                    "si_modified": start,
                    "is_deleted": False,
                    "source":     "volatility_pslist",
                })

    # ── Volatility 2 block / column format ────────────────────────────────────
    else:
        hint = plugin_hint.lower()

        # malfind: "Process: NAME Pid: N Address: 0xADDR"
        if hint == "malfind" or "process:" in content.lower():
            blocks = re.split(r"\nProcess:", "\nProcess:" + content.lstrip())
            for block in blocks:
                bl = block.strip().split("\n")
                if not bl:
                    continue
                m = re.match(r"(?:Process:\s*)?(\S+)\s+Pid:\s*(\d+)\s+Address:\s*(0x\S+)", bl[0])
                if not m:
                    continue
                name, pid_s, addr = m.group(1), m.group(2), m.group(3)
                vad_prot = ""
                has_mz   = False
                for l in bl:
                    vm = re.search(r"Protection:\s*(PAGE_\w+)", l)
                    if vm:
                        vad_prot = vm.group(1)
                    if "MZ" in l:
                        has_mz = True
                if "EXECUTE" not in vad_prot:
                    continue
                rows.append({
                    "filename":    name,
                    "path":        f"[injected@{addr}]",
                    "pid":         int(pid_s),
                    "protection":  vad_prot,
                    "description": f"MEM_PRIVATE {vad_prot}",
                    "has_mz_header": has_mz,
                    "is_rwx":      True,
                    "is_deleted":  False,
                    "source":      "volatility_malfind",
                })

        # ldrmodules: "Pid Process Base InLoad InInit InMem MappedPath"
        elif hint == "ldrmodules" or "inload" in content.lower():
            for line in lines:
                p = line.split()
                if len(p) < 6 or not p[0].isdigit():
                    continue
                if not p[2].startswith("0x"):
                    continue
                pid_s, proc, base = p[0], p[1], p[2]
                inload, ininit, inmem = p[3], p[4], p[5]
                path = " ".join(p[6:]) if len(p) > 6 else ""
                rows.append({
                    "filename": os.path.basename(path.replace("\\", "/")) if path else f"anon_{base}",
                    "path":     path,
                    "pid":      int(pid_s),
                    "in_load":  inload == "True",
                    "in_init":  ininit == "True",
                    "in_mem":   inmem  == "True",
                    "is_deleted": False,
                    "source":   "volatility_ldrmodules",
                })

        # pslist / psscan: offset-based columnar format
        elif hint in ("pslist", "psscan", ""):
            for line in lines:
                p = line.split()
                if len(p) < 4 or not p[0].startswith("0x"):
                    continue
                try:
                    name  = p[1]
                    pid   = int(p[2])
                    ppid  = int(p[3])
                    start = pd.to_datetime(
                        p[6] + " " + p[7] if len(p) >= 8 and "UTC" in "".join(p[6:8]) else "",
                        utc=True, errors="coerce"
                    )
                    rows.append({
                        "filename":    name,
                        "path":        f"C:/windows/system32/{name}",
                        "pid":         pid,
                        "ppid":        ppid,
                        "si_modified": start,
                        "is_deleted":  False,
                        "source":      f"volatility_{hint or 'pslist'}",
                    })
                except (ValueError, IndexError):
                    continue

        # shimcache: "Last Modified  Last Update  Path"
        elif hint == "shimcache":
            for line in lines:
                p = line.split()
                if len(p) < 5:
                    continue
                try:
                    mod_time = pd.to_datetime(p[0] + " " + p[1], utc=True, errors="coerce")
                    path     = p[4]
                    name     = os.path.basename(path.replace("\\", "/").replace("?", ""))
                    rows.append({
                        "filename":    name,
                        "path":        path,
                        "si_modified": mod_time,
                        "is_deleted":  False,
                        "source":      "shimcache",
                    })
                except Exception:
                    continue

    if not rows:
        return pd.DataFrame()
    df = pd.DataFrame(rows)
    for col in ("rule_flags",):
        if col not in df.columns:
            df[col] = [[] for _ in range(len(df))]
    for col in ("anomaly_score", "classification", "size"):
        if col not in df.columns:
            df[col] = 0.0 if col == "anomaly_score" else ""
    return df
