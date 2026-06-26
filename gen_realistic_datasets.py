"""
Generate 4 forensically realistic multi-source datasets
covering all 8 missing ICs and unlocking all remaining chains.

Each dataset simulates a real Windows investigation output:
- MFTECmd CSV  (mftecmd)
- EVTXECmd CSV (evtxecmd)
- PECmd CSV    (pecmd / prefetch)
- AmcacheParser CSV (amcacheparser)
- AppCompatCacheParser CSV (shimcache)
- Volatility outputs: pslist, netscan, malfind, dlllist/ldrmodules (where applicable)
- RECmd CSV (regedit)

Scenarios:
DS19: APT Lateral Movement + PPID Spoofing + Injected DLL  → IC1 IC9 IC11 IC16 CHAIN-C CHAIN-J CHAIN-O CHAIN-N
DS20: Persistence + Registry Cleanup + Silent Service      → IC3 IC6 IC8 IC18 CHAIN-D CHAIN-E CHAIN-M CHAIN-S
DS21: Evidence Destruction + Log Gap + Process Hollowing   → IC5 IC12 IC13 IC14 CHAIN-A CHAIN-I CHAIN-J CHAIN-O
DS22: Masquerading + Timeline Gap + Service Timestamp      → IC6 IC17 IC18 CHAIN-E CHAIN-K
"""

import pandas as pd, numpy as np, os, random, string
from datetime import datetime, timedelta, timezone

random.seed(42)
np.random.seed(42)

OUT = "/home/claude/synthetic_datasets"
os.makedirs(OUT, exist_ok=True)

# ── Realistic timestamp helpers ────────────────────────────────────────────
def ts(dt): return dt.strftime("%Y-%m-%d %H:%M:%S")
def tsr(base, delta_minutes, jitter=30):
    """Random timestamp near base+delta"""
    return base + timedelta(minutes=delta_minutes) + timedelta(seconds=random.randint(-jitter,jitter))

BASE = datetime(2024, 3, 15, 8, 0, 0)   # incident starts 08:00
BOOT = datetime(2024, 3, 15, 7, 42, 0)  # system boot
OS_INSTALL = datetime(2023, 11, 2, 14, 0, 0)

# ── Realistic Windows baseline noise ──────────────────────────────────────
WIN_SYSTEM_DLLS = [
    "ntdll.dll","kernel32.dll","kernelbase.dll","user32.dll","gdi32.dll",
    "advapi32.dll","ole32.dll","oleaut32.dll","rpcrt4.dll","sechost.dll",
    "msvcrt.dll","combase.dll","ucrtbase.dll","msvcp_win.dll","win32u.dll",
]
WIN_PROCESSES = [
    ("System","4","0","NT AUTHORITY\\SYSTEM"),
    ("smss.exe","352","4","NT AUTHORITY\\SYSTEM"),
    ("csrss.exe","452","352","NT AUTHORITY\\SYSTEM"),
    ("wininit.exe","512","352","NT AUTHORITY\\SYSTEM"),
    ("services.exe","596","512","NT AUTHORITY\\SYSTEM"),
    ("lsass.exe","604","512","NT AUTHORITY\\SYSTEM"),
    ("svchost.exe","768","596","NT AUTHORITY\\SYSTEM"),
    ("svchost.exe","880","596","NT AUTHORITY\\NETWORK SERVICE"),
    ("svchost.exe","996","596","NT AUTHORITY\\LOCAL SERVICE"),
    ("explorer.exe","2488","1832","WORKSTATION\\user"),
    ("taskhostw.exe","3012","768","WORKSTATION\\user"),
    ("SearchIndexer.exe","2804","596","NT AUTHORITY\\SYSTEM"),
    ("spoolsv.exe","1440","596","NT AUTHORITY\\SYSTEM"),
    ("OneDrive.exe","4512","2488","WORKSTATION\\user"),
    ("chrome.exe","5024","2488","WORKSTATION\\user"),
]
WIN_SYSTEM_BINS = [
    "C:\\Windows\\System32\\ntdll.dll",
    "C:\\Windows\\System32\\kernel32.dll",
    "C:\\Windows\\System32\\svchost.exe",
    "C:\\Windows\\System32\\lsass.exe",
    "C:\\Windows\\System32\\services.exe",
    "C:\\Windows\\System32\\csrss.exe",
    "C:\\Windows\\System32\\smss.exe",
    "C:\\Windows\\SysWOW64\\ntdll.dll",
]
# ── Large MFT baseline (realistic noise ~3000 entries) ────────────────────
def make_mft_baseline(hostname, n=3000):
    rows = []
    dirs = ["C:\\Windows\\System32","C:\\Windows\\SysWOW64","C:\\Program Files",
            "C:\\Program Files (x86)","C:\\Users\\user\\AppData\\Local",
            "C:\\Users\\user\\AppData\\Roaming","C:\\Users\\user\\Documents",
            "C:\\Windows\\WinSxS","C:\\Windows\\Prefetch","C:\\ProgramData"]
    exts = ["exe","dll","sys","mui","dat","log","evt","evtx","tmp","ini","xml","json","txt","lnk"]
    for i in range(n):
        d = random.choice(dirs)
        ext = random.choice(exts)
        fname = ''.join(random.choices(string.ascii_lowercase, k=random.randint(4,12)))+f".{ext}"
        created = OS_INSTALL + timedelta(days=random.randint(0,133), seconds=random.randint(0,86400))
        modified = created + timedelta(days=random.randint(0,30), seconds=random.randint(0,86400))
        size = random.randint(1024, 5*1024*1024)
        rows.append({
            "EntryNumber": 1000+i, "SequenceNumber": 1, "InUse": True,
            "ParentPath": d, "FileName": fname, "Extension": ext,
            "FileSize": size, "IsDirectory": False, "HasAds": False,
            "IsAds": False, "SI<FN": False, "uSecZeros": False, "Copied": False,
            "SiFlags": "Archive",
            "Created0x10": ts(created), "Created0x30": ts(created),
            "LastModified0x10": ts(modified), "LastModified0x30": ts(modified),
            "LastRecordChange0x10": ts(modified), "LastAccess0x10": ts(modified),
            "source": "mftecmd",
        })
    return rows

# ── Realistic EVTX baseline ──────────────────────────────────────────────
def make_evtx_baseline(n_events=800):
    rows = []
    normal_eids = [
        (4624,"Security","An account was successfully logged on."),
        (4634,"Security","An account was logged off."),
        (4688,"Security","A new process has been created."),
        (4689,"Security","A process has exited."),
        (7036,"System","The {svc} service entered the running state."),
        (7040,"System","The start type of the {svc} service was changed."),
        (4625,"Security","An account failed to log on."),
        (1074,"System","The process {proc} has initiated the power off of computer."),
        (6013,"System","The system uptime is {n} seconds."),
    ]
    svc_names = ["Spooler","BITS","WSearch","WinDefend","EventLog","Schedule","Themes"]
    for i in range(n_events):
        eid, chan, msg_tmpl = random.choice(normal_eids)
        msg = msg_tmpl.replace("{svc}", random.choice(svc_names)) \
                       .replace("{proc}", "explorer.exe") \
                       .replace("{n}", str(random.randint(3600,864000)))
        t = BOOT + timedelta(seconds=i*random.randint(10,120))
        rows.append({
            "RecordNumber": i+1, "EventRecordId": i+1,
            "TimeCreated": ts(t), "EventId": eid,
            "Level": "Information", "Channel": chan,
            "Provider": "Microsoft-Windows-Security-Auditing" if chan=="Security" else "Service Control Manager",
            "Computer": "WORKSTATION-TARGET",
            "Description": msg,
            "source": "evtxecmd",
        })
    return rows

# ── Prefetch baseline ────────────────────────────────────────────────────
def make_prefetch_baseline():
    procs = ["CHROME.EXE","EXPLORER.EXE","SVCHOST.EXE","TASKHOSTW.EXE",
             "NOTEPAD.EXE","CALC.EXE","CMD.EXE","POWERSHELL.EXE","MSIEXEC.EXE",
             "REGSVR32.EXE","RUNDLL32.EXE","DISM.EXE","WUAUCLT.EXE"]
    rows = []
    for p in procs:
        last_run = BASE - timedelta(hours=random.randint(1,72))
        rows.append({
            "ExecutableName": p,
            "Hash": ''.join(random.choices('0123456789ABCDEF',k=8)),
            "Size": random.randint(50000,500000),
            "RunCount": random.randint(1,50),
            "LastRun": ts(last_run),
            "PreviousRun0": ts(last_run - timedelta(days=random.randint(1,7))),
            "source": "pecmd",
        })
    return rows

# ── Amcache baseline ─────────────────────────────────────────────────────
def make_amcache_baseline():
    rows = []
    for p in WIN_SYSTEM_BINS + [
        "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe",
        "C:\\Windows\\System32\\cmd.exe",
        "C:\\Windows\\System32\\powershell.exe",
        "C:\\Windows\\System32\\msiexec.exe",
    ]:
        rows.append({
            "Name": os.path.basename(p),
            "FullPath": p,
            "SHA1": ''.join(random.choices('0123456789abcdef',k=40)),
            "FileSize": random.randint(10000,2000000),
            "FileDescription": "",
            "FileVersion": f"{random.randint(6,10)}.0.{random.randint(1,22000)}.{random.randint(1,5000)}",
            "LastWriteTime": ts(OS_INSTALL + timedelta(days=random.randint(0,100))),
            "source": "amcacheparser",
        })
    return rows

# ── Shimcache baseline ───────────────────────────────────────────────────
def make_shimcache_baseline():
    rows = []
    for p in WIN_SYSTEM_BINS:
        modified = OS_INSTALL + timedelta(days=random.randint(0,50))
        rows.append({
            "Path": p,
            "LastModifiedTime": ts(modified),
            "Executed": True,
            "source": "shimcache",
        })
    return rows

print("Generator helpers defined.")

# ═══════════════════════════════════════════════════════════════════════════
# DS23 — "Operation GhostShell"
# Scenario: APT actor used PPID spoofing + reflective DLL injection +
#           network C2 via hollowed svchost + log gap during exfil
# ICs: IC6 IC9 IC11 IC12 IC16 | Chains: CHAIN-E CHAIN-J CHAIN-N CHAIN-O
# ═══════════════════════════════════════════════════════════════════════════
def gen_DS23():
    rows = make_mft_baseline("CORP-WS01") + make_prefetch_baseline() + \
           make_amcache_baseline() + make_shimcache_baseline()

    # ── EVTX baseline with DELIBERATE GAP for IC6 ──────────────────────────
    # Normal events up to T+60min, then SILENT for 47 minutes, then resumes
    evtx = []
    rec_n = 1
    svc_names = ["Spooler","BITS","WSearch","WinDefend","EventLog"]

    # Phase 1: normal events before attack (0 → 58 min)
    for i in range(400):
        t = BOOT + timedelta(seconds=i * random.randint(5, 30))
        if t >= BASE - timedelta(minutes=2): break
        eid = random.choice([4624,4634,4688,7036,4625])
        evtx.append({
            "RecordNumber": rec_n, "EventRecordId": rec_n,
            "TimeCreated": ts(t), "EventId": eid,
            "Level": "Information",
            "Channel": "Security" if eid<5000 else "System",
            "Provider": "Microsoft-Windows-Security-Auditing",
            "Computer": "CORP-WS01",
            "Description": f"Normal event {eid}",
            "source": "evtxecmd",
        })
        rec_n += 1

    # ATTACKER drops: 08:01 — powershell encoded command (4688 event — present)
    atk_t1 = tsr(BASE, 1)
    evtx.append({
        "RecordNumber": rec_n, "EventRecordId": rec_n,
        "TimeCreated": ts(atk_t1), "EventId": 4688,
        "Level": "Information", "Channel": "Security",
        "Provider": "Microsoft-Windows-Security-Auditing",
        "Computer": "CORP-WS01",
        "Description": "A new process has been created. Process: C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe  CommandLine: -nop -w hidden -enc JABjAGwAaQBlAG4AdAA=",
        "source": "evtxecmd",
    })
    rec_n += 1

    # LOG GAP: 08:02 → 08:49 — attacker cleared selective records (IC6 window)
    # MFT/USN will show filesystem activity during this window but evtx is silent
    # (We add USN-style MFT rows showing activity during gap window)
    gap_start = tsr(BASE, 2)
    gap_end   = tsr(BASE, 49)

    # Add MFT rows showing filesystem activity during the gap (IC6 trigger)
    for i in range(15):
        t_gap = gap_start + timedelta(minutes=i*3 + random.randint(0,2))
        rows.append({
            "EntryNumber": 9000+i, "SequenceNumber": 1, "InUse": True,
            "ParentPath": "C:\\Windows\\Temp",
            "FileName": f"rad{random.randint(10000,99999)}.tmp",
            "Extension": "tmp", "FileSize": random.randint(1024,512000),
            "IsDirectory": False, "HasAds": False, "IsAds": False,
            "SI<FN": False, "uSecZeros": False, "Copied": False,
            "SiFlags": "Archive",
            "Created0x10": ts(t_gap), "Created0x30": ts(t_gap),
            "LastModified0x10": ts(t_gap), "LastModified0x30": ts(t_gap),
            "LastRecordChange0x10": ts(t_gap), "LastAccess0x10": ts(t_gap),
            "source": "mftecmd",
        })

    # Resume events after gap (records jump from ~350 to ~900 — GAP of ~550)
    rec_n = 900  # big jump in record numbers — IC13 would fire here
    for i in range(100):
        t = gap_end + timedelta(seconds=i * random.randint(5,30))
        evtx.append({
            "RecordNumber": rec_n, "EventRecordId": rec_n,
            "TimeCreated": ts(t), "EventId": random.choice([4624,4634,4688]),
            "Level": "Information", "Channel": "Security",
            "Provider": "Microsoft-Windows-Security-Auditing",
            "Computer": "CORP-WS01",
            "Description": "Normal post-gap event",
            "source": "evtxecmd",
        })
        rec_n += 1

    # ── PPID SPOOFING (IC9): malware spawns as child of explorer.exe (PID 2488)
    # but real parent is the powershell we saw (PID 7720)
    atk_t2 = tsr(BASE, 3)
    pslist_rows = []
    for name, pid, ppid, user in WIN_PROCESSES:
        pslist_rows.append({
            "Name": name, "PID": int(pid), "PPID": int(ppid),
            "Offset": f"0x{random.randint(0xffff800000000000,0xffffffffffffffff):016x}",
            "Threads": random.randint(1,50), "Handles": random.randint(10,1000),
            "SessionId": 1, "CreateTime": ts(BOOT + timedelta(seconds=random.randint(5,300))),
            "ExitTime": "", "source": "volatility_pslist",
        })

    # Malicious process: cmd.exe claiming explorer.exe (2488) as parent
    # But cmd.exe at this PID was actually spawned from powershell.exe (7720)
    pslist_rows.append({
        "Name": "cmd.exe", "PID": 7840, "PPID": 2488,  # spoofed — says explorer
        "Offset": "0xffff8a0c1234ab00",
        "Threads": 2, "Handles": 45, "SessionId": 1,
        "CreateTime": ts(atk_t2), "ExitTime": "",
        "source": "volatility_pslist",
    })
    # The real powershell (7720) — briefly visible
    pslist_rows.append({
        "Name": "powershell.exe", "PID": 7720, "PPID": 2488,
        "Offset": "0xffff8a0c5678cd00",
        "Threads": 8, "Handles": 320, "SessionId": 1,
        "CreateTime": ts(atk_t1), "ExitTime": ts(atk_t2 + timedelta(minutes=2)),
        "source": "volatility_pslist",
    })

    # IC9 trigger: cmd.exe (7840) claims PPID=2488 (explorer) but
    # there's no 4688 event showing explorer spawning cmd.exe
    # (and no shimcache/prefetch entry for the payload)
    # We do NOT add shimcache entry for cmd.exe at this time → IC1 also fires

    # ── INJECTED DLL (IC11): ldrmodules shows hidden dll ───────────────────
    atk_t3 = tsr(BASE, 5)
    ldrmod_rows = []
    # Normal DLL entries for svchost
    for dll in WIN_SYSTEM_DLLS[:8]:
        ldrmod_rows.append({
            "Pid": 768, "Process": "svchost.exe",
            "MappedPath": f"C:\\Windows\\System32\\{dll}",
            "InLoad": True, "InInit": True, "InMem": True,
            "source": "volatility_ldrmodules",
        })
    # Injected DLL: in memory, NOT in load/init lists, NOT on disk
    ldrmod_rows.append({
        "Pid": 768, "Process": "svchost.exe",
        "MappedPath": "",  # no path — not on disk
        "InLoad": False, "InInit": False, "InMem": True,
        "source": "volatility_ldrmodules",
    })

    # ── PROCESS HOLLOWING (IC12): malfind shows RWX region in svchost ──────
    malfind_rows = []
    # Normal malfind noise (JIT processes — should be whitelisted)
    for proc, pid in [("chrome.exe",5024),("chrome.exe",5025)]:
        malfind_rows.append({
            "Process": proc, "PID": pid,
            "Start": f"0x{random.randint(0x10000000,0x7fffffff):08x}",
            "End":   f"0x{random.randint(0x10000000,0x7fffffff):08x}",
            "Tag": "VadS", "Protection": "PAGE_EXECUTE_READWRITE",
            "Hexdump": "4d 5a 90 00 03 00 00 00 04 00 00 00 ff ff 00 00",
            "Disasm": "MZ header followed by PE stub",
            "Description": "MZ header PAGE_EXECUTE_READWRITE private region",
            "source": "volatility_malfind",
        })
    # Real hollowing: svchost with MZ header in private memory
    malfind_rows.append({
        "Process": "svchost.exe", "PID": 768,
        "Start": "0x00400000",
        "End": "0x00420000",
        "Tag": "VadS", "Protection": "PAGE_EXECUTE_READWRITE",
        "Hexdump": "4d 5a 90 00 03 00 00 00 04 00 00 00 ff ff 00 00 b8 00 00 00",
        "Disasm": "MZ header: 0x00400000  4d 5a  MZ  0x00400002  90  NOP",
        "Description": "MZ header in PAGE_EXECUTE_READWRITE private region not backed by any file on disk",
        "source": "volatility_malfind",
    })

    # ── NETWORK C2 (IC16): svchost has foreign connection, no binary on MFT ─
    atk_t4 = tsr(BASE, 8)
    netscan_rows = []
    # Normal connections
    netscan_rows += [
        {"Offset":"0xffff8001","Proto":"TCPv4","LocalAddr":"10.0.0.45","LocalPort":49152,
         "ForeignAddr":"13.107.42.14","ForeignPort":443,"State":"ESTABLISHED",
         "PID":5024,"Owner":"chrome.exe","Created":ts(BASE-timedelta(minutes=5)),
         "source":"volatility_netscan"},
        {"Offset":"0xffff8002","Proto":"TCPv4","LocalAddr":"10.0.0.45","LocalPort":49153,
         "ForeignAddr":"52.96.0.10","ForeignPort":443,"State":"ESTABLISHED",
         "PID":4512,"Owner":"OneDrive.exe","Created":ts(BASE-timedelta(minutes=3)),
         "source":"volatility_netscan"},
    ]
    # Malicious: svchost beaconing to C2 (IC16 — binary should be in System32 but isn't)
    # We do NOT add a MFT entry for the svchost at this path variant
    netscan_rows.append({
        "Offset":"0xffff8003","Proto":"TCPv4","LocalAddr":"10.0.0.45","LocalPort":49200,
        "ForeignAddr":"185.220.101.47","ForeignPort":4444,"State":"ESTABLISHED",
        "PID":9900,"Owner":"svchost.exe","Created":ts(atk_t4),
        "source":"volatility_netscan",
    })
    # Fake pslist entry for PID 9900 — NOT in normal process list (ghost)
    pslist_rows.append({
        "Name": "svchost.exe", "PID": 9900, "PPID": 596,
        "Offset": "0xffff8a0cfeed0000",
        "Threads": 3, "Handles": 88, "SessionId": 0,
        "CreateTime": ts(atk_t4), "ExitTime": "",
        "source": "volatility_pslist",
    })
    # IC16: this svchost.exe (PID 9900) running from unusual path
    # MFT has svchost.exe in System32 (normal) but NOT at the actual path this one uses
    rows.append({
        "EntryNumber": 9990, "SequenceNumber": 1, "InUse": False,  # deleted!
        "ParentPath": "C:\\Users\\user\\AppData\\Local\\Temp",
        "FileName": "svchost.exe", "Extension": "exe",
        "FileSize": 48128, "IsDirectory": False, "HasAds": False, "IsAds": False,
        "SI<FN": False, "uSecZeros": False, "Copied": True,
        "SiFlags": "Archive",
        "Created0x10": ts(atk_t4-timedelta(minutes=1)),
        "Created0x30": ts(atk_t4-timedelta(minutes=1)),
        "LastModified0x10": ts(atk_t4-timedelta(minutes=1)),
        "LastModified0x30": ts(atk_t4-timedelta(minutes=1)),
        "LastRecordChange0x10": ts(atk_t4), "LastAccess0x10": ts(atk_t4),
        "source": "mftecmd",
    })

    # ── WRITE CSVs ──────────────────────────────────────────────────────────
    all_rows = rows + evtx + pslist_rows + ldrmod_rows + malfind_rows + netscan_rows
    df = pd.DataFrame(all_rows)
    df.to_csv(f"{OUT}/DS23_GhostShell.csv", index=False)
    print(f"DS23: {len(df):,} rows — {df['source'].value_counts().to_dict()}")
    return df

df23 = gen_DS23()

# ═══════════════════════════════════════════════════════════════════════════
# DS24 — "Operation SilentPersist"
# Scenario: Attacker installs backdoor service via direct registry write
#   (bypasses SCM → no EID 7045), creates Run key pointing to deleted binary,
#   clears event log during exfil window creating timeline gap
# ICs: IC3 IC6 IC8 IC18 | Chains: CHAIN-D CHAIN-E CHAIN-M CHAIN-S
# ═══════════════════════════════════════════════════════════════════════════
def gen_DS24():
    rows  = make_mft_baseline("CORP-WS02")
    evtx  = make_evtx_baseline(600)
    pf    = make_prefetch_baseline()
    amc   = make_amcache_baseline()
    shim  = make_shimcache_baseline()

    atk_t1 = tsr(BASE, 15)   # attacker gains access
    atk_t2 = tsr(BASE, 22)   # drops dropper, installs service
    atk_t3 = tsr(BASE, 38)   # clears event log window
    atk_t4 = tsr(BASE, 55)   # binary self-deletes

    # ── IC8: service in registry, NO matching EID 7045 ─────────────────────
    reg_rows = []
    # Legitimate services (have matching 7045 events)
    for svc, start in [("Spooler","auto"),("BITS","demand"),("WSearch","auto"),
                       ("WinDefend","auto"),("Schedule","auto")]:
        reg_rows.append({
            "HivePath": "C:\\Windows\\System32\\config\\SYSTEM",
            "KeyPath": f"ROOT\\ControlSet001\\Services\\{svc}",
            "ValueName": "Start", "ValueData": f"{start}",
            "Description": f"Service control: {svc}",
            "LastWriteTimestamp": ts(OS_INSTALL + timedelta(days=random.randint(0,50))),
            "source": "regedit",
        })
        reg_rows.append({
            "HivePath": "C:\\Windows\\System32\\config\\SYSTEM",
            "KeyPath": f"ROOT\\ControlSet001\\Services\\{svc}",
            "ValueName": "ImagePath",
            "ValueData": f"%SystemRoot%\\System32\\svchost.exe -k {svc}Group",
            "Description": "",
            "LastWriteTimestamp": ts(OS_INSTALL + timedelta(days=random.randint(0,50))),
            "source": "regedit",
        })

    # Add matching 7045 events for legitimate services
    for i, svc in enumerate(["Spooler","BITS","WSearch","WinDefend","Schedule"]):
        evtx.append({
            "RecordNumber": 5000+i, "EventRecordId": 5000+i,
            "TimeCreated": ts(OS_INSTALL + timedelta(hours=i)),
            "EventId": 7045, "Level": "Information", "Channel": "System",
            "Provider": "Service Control Manager", "Computer": "CORP-WS02",
            "Description": f"A service was installed in the system. Service Name: {svc}  Service File Name: %SystemRoot%\\System32\\svchost.exe  Service Type: share process  Service Start Type: auto start",
            "source": "evtxecmd",
        })

    # MALICIOUS: "WindowsNetworkHelper" service written directly to registry
    # NO 7045 event — attacker bypassed SCM (direct HKLM write via reg.exe/regedit)
    reg_rows.append({
        "HivePath": "C:\\Windows\\System32\\config\\SYSTEM",
        "KeyPath": "ROOT\\ControlSet001\\Services\\WindowsNetworkHelper",
        "ValueName": "ImagePath",
        "ValueData": "C:\\Windows\\Temp\\wnh_svc.exe",
        "Description": "Malicious service binary",
        "LastWriteTimestamp": ts(atk_t2),
        "source": "regedit",
    })
    reg_rows.append({
        "HivePath": "C:\\Windows\\System32\\config\\SYSTEM",
        "KeyPath": "ROOT\\ControlSet001\\Services\\WindowsNetworkHelper",
        "ValueName": "Start", "ValueData": "2",
        "Description": "auto start",
        "LastWriteTimestamp": ts(atk_t2),
        "source": "regedit",
    })
    # MFT entry for wnh_svc.exe EXISTS at install time but is DELETED later (IC3)
    rows.append({
        "EntryNumber": 8100, "SequenceNumber": 1, "InUse": False,  # deleted
        "ParentPath": "C:\\Windows\\Temp",
        "FileName": "wnh_svc.exe", "Extension": "exe",
        "FileSize": 77824, "IsDirectory": False, "HasAds": False, "IsAds": False,
        "SI<FN": False, "uSecZeros": False, "Copied": False, "SiFlags": "Archive",
        "Created0x10": ts(atk_t2), "Created0x30": ts(atk_t2),
        "LastModified0x10": ts(atk_t2), "LastModified0x30": ts(atk_t2),
        "LastRecordChange0x10": ts(atk_t4), "LastAccess0x10": ts(atk_t2),
        "source": "mftecmd",
    })

    # ── IC3: Run key references deleted binary ──────────────────────────────
    # Attacker added Run key → binary self-deleted after first run
    reg_rows.append({
        "HivePath": "C:\\Users\\user\\NTUSER.DAT",
        "KeyPath": "ROOT\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
        "ValueName": "WindowsUpdateHelper",
        "ValueData": "C:\\Users\\user\\AppData\\Roaming\\wuh.exe",
        "Description": "Persistence via Run key",
        "LastWriteTimestamp": ts(atk_t2 + timedelta(minutes=3)),
        "source": "regedit",
    })
    # wuh.exe NOT in MFT (deleted, or dropped in memory — IC3 fires because
    # MFT has no entry for wuh.exe at that path, and path is not in mft_fnames)
    # (We intentionally do NOT add MFT entry for wuh.exe)

    # Add some legitimate Run keys (noise — these have matching MFT entries)
    for name, path in [
        ("OneDrive", "C:\\Users\\user\\AppData\\Local\\Microsoft\\OneDrive\\OneDrive.exe"),
        ("SecurityHealth", "C:\\Windows\\System32\\SecurityHealthSystray.exe"),
    ]:
        reg_rows.append({
            "HivePath": "C:\\Users\\user\\NTUSER.DAT",
            "KeyPath": "ROOT\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
            "ValueName": name, "ValueData": path, "Description": "",
            "LastWriteTimestamp": ts(OS_INSTALL + timedelta(days=random.randint(1,30))),
            "source": "regedit",
        })
        rows.append({
            "EntryNumber": 8200 + len(reg_rows), "SequenceNumber": 1, "InUse": True,
            "ParentPath": "\\".join(path.split("\\")[:-1]),
            "FileName": path.split("\\")[-1], "Extension": "exe",
            "FileSize": random.randint(100000, 2000000),
            "IsDirectory": False, "HasAds": False, "IsAds": False,
            "SI<FN": False, "uSecZeros": False, "Copied": False, "SiFlags": "Archive",
            "Created0x10": ts(OS_INSTALL), "Created0x30": ts(OS_INSTALL),
            "LastModified0x10": ts(OS_INSTALL), "LastModified0x30": ts(OS_INSTALL),
            "LastRecordChange0x10": ts(OS_INSTALL), "LastAccess0x10": ts(OS_INSTALL),
            "source": "mftecmd",
        })

    # ── IC6: event log silent during active window (38→55 min) ─────────────
    # Add MFT activity during gap (IC6 trigger)
    gap_start = atk_t3
    gap_end   = atk_t4
    for i in range(20):
        t_gap = gap_start + timedelta(minutes=i + random.randint(0,1))
        if t_gap >= gap_end: break
        rows.append({
            "EntryNumber": 8300+i, "SequenceNumber": 1, "InUse": True,
            "ParentPath": "C:\\Windows\\Temp",
            "FileName": f"~tmp{random.randint(100,999)}.dat",
            "Extension": "dat", "FileSize": random.randint(512, 65536),
            "IsDirectory": False, "HasAds": False, "IsAds": False,
            "SI<FN": False, "uSecZeros": False, "Copied": False, "SiFlags": "Archive",
            "Created0x10": ts(t_gap), "Created0x30": ts(t_gap),
            "LastModified0x10": ts(t_gap), "LastModified0x30": ts(t_gap),
            "LastRecordChange0x10": ts(t_gap), "LastAccess0x10": ts(t_gap),
            "source": "mftecmd",
        })
    # EVTX: no events between gap_start and gap_end (log cleared via wevtutil)
    evtx_sorted = sorted(evtx, key=lambda x: x.get("TimeCreated",""))
    evtx_clean = [e for e in evtx_sorted
                  if not (ts(gap_start) <= str(e.get("TimeCreated","")) <= ts(gap_end))]

    # ── IC18: service binary (wnh_svc.exe) created AFTER EID 7045 would fire
    # We prove IC18 via: MFT shows wnh_svc.exe created at atk_t2 but
    # we ADD a fake 7045-looking event with timestamp BEFORE atk_t2 for a
    # different service whose binary was dropped AFTER the install event
    # Service: "HostNetworkSvc" — 7045 at atk_t1 (15 min), binary at atk_t2+5 (27 min)
    evtx_clean.append({
        "RecordNumber": 6001, "EventRecordId": 6001,
        "TimeCreated": ts(atk_t1),  # service installed at T+15
        "EventId": 7045, "Level": "Information", "Channel": "System",
        "Provider": "Service Control Manager", "Computer": "CORP-WS02",
        "Description": "A service was installed in the system. Service Name: HostNetworkSvc  Service File Name: C:\\Windows\\System32\\hostnetsvc.exe  Service Type: own process  Service Start Type: auto start",
        "source": "evtxecmd",
    })
    rows.append({  # binary dropped 12 minutes AFTER the install event → IC18
        "EntryNumber": 8500, "SequenceNumber": 1, "InUse": True,
        "ParentPath": "C:\\Windows\\System32",
        "FileName": "hostnetsvc.exe", "Extension": "exe",
        "FileSize": 94208, "IsDirectory": False, "HasAds": False, "IsAds": False,
        "SI<FN": False, "uSecZeros": False, "Copied": False, "SiFlags": "Archive",
        "Created0x10": ts(atk_t1 + timedelta(minutes=12)),  # AFTER the 7045 event
        "Created0x30": ts(atk_t1 + timedelta(minutes=12)),
        "LastModified0x10": ts(atk_t1 + timedelta(minutes=12)),
        "LastModified0x30": ts(atk_t1 + timedelta(minutes=12)),
        "LastRecordChange0x10": ts(atk_t1 + timedelta(minutes=12)),
        "LastAccess0x10": ts(atk_t1 + timedelta(minutes=12)),
        "source": "mftecmd",
    })

    all_rows = rows + evtx_clean + pf + amc + shim + reg_rows
    df = pd.DataFrame(all_rows)
    df.to_csv(f"{OUT}/DS24_SilentPersist.csv", index=False)
    print(f"DS24: {len(df):,} rows — {df['source'].value_counts().to_dict()}")
    return df

df24 = gen_DS24()

# ═══════════════════════════════════════════════════════════════════════════
# DS25 — "Operation MasqBinary"
# Scenario: Attacker places sethc.exe copy in wrong directory (masquerading),
#   service binary timestamp anomaly, timeline gap during lateral movement
# ICs: IC6 IC13 IC17 IC18 | Chains: CHAIN-E CHAIN-I CHAIN-K
# ═══════════════════════════════════════════════════════════════════════════
def gen_DS25():
    rows = make_mft_baseline("CORP-SRV03")
    pf   = make_prefetch_baseline()
    amc  = make_amcache_baseline()
    shim = make_shimcache_baseline()

    atk_t1 = tsr(BASE, 5)
    atk_t2 = tsr(BASE, 20)
    atk_t3 = tsr(BASE, 35)

    # ── IC17: sethc.exe at wrong path (T1546.008 sticky keys backdoor) ──────
    # Legitimate sethc.exe should be in C:\Windows\System32\
    # Attacker dropped a backdoored copy at C:\Windows\
    rows.append({
        "EntryNumber": 8600, "SequenceNumber": 1, "InUse": True,
        "ParentPath": "C:\\Windows",          # WRONG — should be System32
        "FileName": "sethc.exe", "Extension": "exe",
        "FileSize": 31232, "IsDirectory": False, "HasAds": False, "IsAds": False,
        "SI<FN": True,   # timestomped to match original
        "uSecZeros": True, "Copied": False, "SiFlags": "Archive",
        "Created0x10": ts(datetime(2019, 3, 19, 12, 0, 0)),  # stomped to old date
        "Created0x30": ts(atk_t1),                            # FN shows real drop time
        "LastModified0x10": ts(datetime(2019, 3, 19, 12, 0, 0)),
        "LastModified0x30": ts(atk_t1),
        "LastRecordChange0x10": ts(atk_t1),
        "LastAccess0x10": ts(atk_t1),
        "source": "mftecmd",
    })
    # Correct sethc.exe in System32 (legitimate — different size than fake)
    rows.append({
        "EntryNumber": 8601, "SequenceNumber": 1, "InUse": True,
        "ParentPath": "C:\\Windows\\System32",
        "FileName": "sethc.exe", "Extension": "exe",
        "FileSize": 31232, "IsDirectory": False, "HasAds": False, "IsAds": False,
        "SI<FN": False, "uSecZeros": False, "Copied": False, "SiFlags": "Archive",
        "Created0x10": ts(OS_INSTALL), "Created0x30": ts(OS_INSTALL),
        "LastModified0x10": ts(OS_INSTALL), "LastModified0x30": ts(OS_INSTALL),
        "LastRecordChange0x10": ts(OS_INSTALL), "LastAccess0x10": ts(OS_INSTALL),
        "source": "mftecmd",
    })

    # Also: cmd.exe at wrong path (C:\Users\user\AppData\Local\Temp\cmd.exe)
    rows.append({
        "EntryNumber": 8602, "SequenceNumber": 1, "InUse": False,
        "ParentPath": "C:\\Users\\user\\AppData\\Local\\Temp",
        "FileName": "cmd.exe", "Extension": "exe",
        "FileSize": 278528, "IsDirectory": False, "HasAds": False, "IsAds": False,
        "SI<FN": True, "uSecZeros": True, "Copied": True, "SiFlags": "Archive",
        "Created0x10": ts(datetime(2018, 5, 12, 10, 0, 0)),
        "Created0x30": ts(atk_t1 + timedelta(minutes=2)),
        "LastModified0x10": ts(datetime(2018, 5, 12, 10, 0, 0)),
        "LastModified0x30": ts(atk_t1 + timedelta(minutes=2)),
        "LastRecordChange0x10": ts(atk_t2),
        "LastAccess0x10": ts(atk_t1 + timedelta(minutes=2)),
        "source": "mftecmd",
    })

    # ── IC18: RemoteAccSvc binary created after its 7045 event ─────────────
    evtx = []
    rec_n = 1
    # Normal events
    for i in range(300):
        t = BOOT + timedelta(seconds=i * random.randint(8, 40))
        if t >= BASE: break
        eid = random.choice([4624, 4634, 4688, 7036])
        evtx.append({
            "RecordNumber": rec_n, "EventRecordId": rec_n,
            "TimeCreated": ts(t), "EventId": eid,
            "Level": "Information",
            "Channel": "Security" if eid < 5000 else "System",
            "Provider": "Microsoft-Windows-Security-Auditing",
            "Computer": "CORP-SRV03", "Description": f"Baseline event {eid}",
            "source": "evtxecmd",
        })
        rec_n += 1

    # 7045 for RemoteAccSvc at atk_t1 (service registered first)
    evtx.append({
        "RecordNumber": rec_n, "EventRecordId": rec_n,
        "TimeCreated": ts(atk_t1),
        "EventId": 7045, "Level": "Information", "Channel": "System",
        "Provider": "Service Control Manager", "Computer": "CORP-SRV03",
        "Description": "A service was installed in the system. Service Name: RemoteAccSvc  Service File Name: C:\\Windows\\System32\\racsvc.exe  Service Type: own process  Service Start Type: auto start",
        "source": "evtxecmd",
    })
    rec_n += 1

    # racsvc.exe dropped 18 minutes AFTER the 7045 → IC18
    rows.append({
        "EntryNumber": 8610, "SequenceNumber": 1, "InUse": True,
        "ParentPath": "C:\\Windows\\System32",
        "FileName": "racsvc.exe", "Extension": "exe",
        "FileSize": 61440, "IsDirectory": False, "HasAds": False, "IsAds": False,
        "SI<FN": False, "uSecZeros": False, "Copied": False, "SiFlags": "Archive",
        "Created0x10": ts(atk_t1 + timedelta(minutes=18)),
        "Created0x30": ts(atk_t1 + timedelta(minutes=18)),
        "LastModified0x10": ts(atk_t1 + timedelta(minutes=18)),
        "LastModified0x30": ts(atk_t1 + timedelta(minutes=18)),
        "LastRecordChange0x10": ts(atk_t1 + timedelta(minutes=18)),
        "LastAccess0x10": ts(atk_t1 + timedelta(minutes=18)),
        "source": "mftecmd",
    })

    # ── IC6 + IC13: log gap window + record ID jump ─────────────────────────
    gap_start = atk_t2
    gap_end   = atk_t3

    # MFT activity during gap (IC6 trigger)
    for i in range(12):
        t_gap = gap_start + timedelta(minutes=i * 1.2 + random.uniform(0, 0.5))
        rows.append({
            "EntryNumber": 8700+i, "SequenceNumber": 1, "InUse": True,
            "ParentPath": "C:\\Windows\\Temp",
            "FileName": f"tmp{random.randint(1000,9999)}.log",
            "Extension": "log", "FileSize": random.randint(256, 8192),
            "IsDirectory": False, "HasAds": False, "IsAds": False,
            "SI<FN": False, "uSecZeros": False, "Copied": False, "SiFlags": "Archive",
            "Created0x10": ts(t_gap), "Created0x30": ts(t_gap),
            "LastModified0x10": ts(t_gap), "LastModified0x30": ts(t_gap),
            "LastRecordChange0x10": ts(t_gap), "LastAccess0x10": ts(t_gap),
            "source": "mftecmd",
        })

    # Events AFTER gap — record numbers jump (IC13: gap of ~280 records)
    # Before gap: up to rec_n ~302. After gap: starts at 590
    rec_n = 590
    for i in range(80):
        t = gap_end + timedelta(seconds=i * random.randint(10, 45))
        eid = random.choice([4624, 4634, 4688, 4689])
        evtx.append({
            "RecordNumber": rec_n, "EventRecordId": rec_n,
            "TimeCreated": ts(t), "EventId": eid,
            "Level": "Information", "Channel": "Security",
            "Provider": "Microsoft-Windows-Security-Auditing",
            "Computer": "CORP-SRV03", "Description": f"Post-gap event {eid}",
            "source": "evtxecmd",
        })
        rec_n += 1

    all_rows = rows + evtx + pf + amc + shim
    df = pd.DataFrame(all_rows)
    df.to_csv(f"{OUT}/DS25_MasqBinary.csv", index=False)
    print(f"DS25: {len(df):,} rows — {df['source'].value_counts().to_dict()}")
    return df

df25 = gen_DS25()

# ═══════════════════════════════════════════════════════════════════════════
# DS26 — "Operation CleanSweep"
# Scenario: Ransomware-style evidence cleanup — triple absence of execution
#   traces + surgical log record deletion + process hollowing for delivery
# ICs: IC5 IC12 IC13 IC14 | Chains: CHAIN-A CHAIN-F CHAIN-I CHAIN-O
# ═══════════════════════════════════════════════════════════════════════════
def gen_DS26():
    rows = make_mft_baseline("CORP-WS04")
    pf   = make_prefetch_baseline()
    amc  = make_amcache_baseline()
    shim = make_shimcache_baseline()

    atk_t1 = tsr(BASE, 10)
    atk_t2 = tsr(BASE, 25)
    atk_t3 = tsr(BASE, 40)

    # ── IC5: Triple absence for "payload.exe" ───────────────────────────────
    # payload.exe ran (we know from network conn + MFT partial evidence)
    # but Shimcache, Prefetch, AND Amcache all have NO entry for it
    # (attacker deleted all three evidence sources)
    # The only residual is an MFT entry (deleted) and a network connection
    rows.append({
        "EntryNumber": 9100, "SequenceNumber": 1, "InUse": False,  # deleted
        "ParentPath": "C:\\Users\\user\\AppData\\Local\\Temp",
        "FileName": "payload.exe", "Extension": "exe",
        "FileSize": 143360, "IsDirectory": False, "HasAds": False, "IsAds": False,
        "SI<FN": False, "uSecZeros": False, "Copied": False, "SiFlags": "Archive",
        "Created0x10": ts(atk_t1), "Created0x30": ts(atk_t1),
        "LastModified0x10": ts(atk_t1), "LastModified0x30": ts(atk_t1),
        "LastRecordChange0x10": ts(atk_t2), "LastAccess0x10": ts(atk_t1),
        "source": "mftecmd",
    })
    # NO shimcache, NO prefetch, NO amcache entry for payload.exe
    # (deliberately absent — attacker cleaned them)
    # Shimcache DOES have entries for other benign tools (shows the gap)
    shim.append({
        "Path": "C:\\Users\\user\\AppData\\Local\\Temp\\installer.msi",
        "LastModifiedTime": ts(atk_t1 - timedelta(hours=2)),
        "Executed": True, "source": "shimcache",
    })
    # IC14: Amcache has entry for a related binary but Prefetch does NOT
    amc.append({
        "Name": "setup_helper.exe",
        "FullPath": "C:\\Users\\user\\AppData\\Local\\Temp\\setup_helper.exe",
        "SHA1": ''.join(random.choices('0123456789abcdef',k=40)),
        "FileSize": 98304, "FileDescription": "Setup Helper",
        "FileVersion": "1.0.0.1",
        "LastWriteTime": ts(atk_t1),
        "source": "amcacheparser",
    })
    # Prefetch does NOT have setup_helper.exe → IC14 fires (amcache yes, prefetch no)

    # ── IC12: process hollowing in explorer.exe ─────────────────────────────
    malfind_rows = [
        # Whitelisted JIT noise
        {"Process":"chrome.exe","PID":5024,"Start":"0x04400000","End":"0x04500000",
         "Tag":"VadS","Protection":"PAGE_EXECUTE_READWRITE",
         "Hexdump":"4d 5a 90 00","Disasm":"MZ header",
         "Description":"JIT compiler region","source":"volatility_malfind"},
        # Real hollowing in explorer.exe (not a JIT process)
        {"Process":"explorer.exe","PID":2488,"Start":"0x00900000","End":"0x00950000",
         "Tag":"VadS","Protection":"PAGE_EXECUTE_READWRITE",
         "Hexdump":"4d 5a 90 00 03 00 00 00 04 00 00 00 ff ff 00 00 b8 00 00 00",
         "Disasm":"0x00900000  4d 5a  MZ  PE header present in private executable region",
         "Description":"MZ header in PAGE_EXECUTE_READWRITE private region not backed by any file on disk",
         "source":"volatility_malfind"},
    ]

    # ── IC13: surgical log deletion — Security log has record ID gaps ───────
    evtx = []
    rec_n = 1
    # Phase 1: normal events 0→500 records
    for i in range(500):
        t = BOOT + timedelta(seconds=i * random.randint(5, 25))
        if t >= atk_t1: break
        eid = random.choice([4624,4634,4688,4689,4625])
        evtx.append({
            "RecordNumber": rec_n, "EventRecordId": rec_n,
            "TimeCreated": ts(t), "EventId": eid,
            "Level": "Information", "Channel": "Security",
            "Provider": "Microsoft-Windows-Security-Auditing",
            "Computer": "CORP-WS04", "Description": f"Normal {eid}",
            "source": "evtxecmd",
        })
        rec_n += 1

    # Attack: records 501→540 DELETED (attacker ran wevtutil /r to delete specific records)
    # NO 1102 event (no full clear) — just a gap in the sequential IDs
    # Jump: 500 → 541
    rec_n = 541
    for i in range(200):
        t = atk_t1 + timedelta(seconds=i * random.randint(5, 20))
        eid = random.choice([4624,4634,4688,4689])
        evtx.append({
            "RecordNumber": rec_n, "EventRecordId": rec_n,
            "TimeCreated": ts(t), "EventId": eid,
            "Level": "Information", "Channel": "Security",
            "Provider": "Microsoft-Windows-Security-Auditing",
            "Computer": "CORP-WS04", "Description": f"Post-deletion {eid}",
            "source": "evtxecmd",
        })
        rec_n += 1

    # Second gap: records 741→800 deleted (another surgical pass)
    rec_n = 801
    for i in range(100):
        t = atk_t2 + timedelta(seconds=i * random.randint(10, 30))
        eid = random.choice([4624,4634,4688])
        evtx.append({
            "RecordNumber": rec_n, "EventRecordId": rec_n,
            "TimeCreated": ts(t), "EventId": eid,
            "Level": "Information", "Channel": "Security",
            "Provider": "Microsoft-Windows-Security-Auditing",
            "Computer": "CORP-WS04", "Description": f"Late event {eid}",
            "source": "evtxecmd",
        })
        rec_n += 1
    # NO 1102 event in evtx — confirms IC13 (surgical, not full clear)

    all_rows = rows + evtx + pf + amc + shim + malfind_rows
    df = pd.DataFrame(all_rows)
    df.to_csv(f"{OUT}/DS26_CleanSweep.csv", index=False)
    print(f"DS26: {len(df):,} rows — {df['source'].value_counts().to_dict()}")
    return df

df26 = gen_DS26()

print("\n=== ALL DATASETS GENERATED ===")
for ds, name in [("DS23","GhostShell"),("DS24","SilentPersist"),
                 ("DS25","MasqBinary"),("DS26","CleanSweep")]:
    import os
    path = f"{OUT}/{ds}_{name}.csv"
    size = os.path.getsize(path)
    print(f"  {ds}_{name}.csv  {size//1024} KB")
