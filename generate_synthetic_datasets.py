"""
Synthetic DFIR Dataset Generator — ArtifactScan v5
Generates 4 realistic forensic datasets covering all remaining ICs/Chains
Each dataset mimics real EZ Tools / Volatility CSV output format exactly.

DS19: APT Lateral Movement     → IC1, IC9, IC12, IC16 → CHAIN-C, CHAIN-J, CHAIN-O, CHAIN-T
DS20: Persistence + Cleanup    → IC3, IC8, IC18, IC4  → CHAIN-D, CHAIN-M, CHAIN-P, CHAIN-S
DS21: Evidence Destruction     → IC2, IC5, IC6, IC14  → CHAIN-A, CHAIN-E, CHAIN-G, CHAIN-N
DS22: Masquerading + Injection → IC11, IC15, IC17     → CHAIN-K

Author: Belalmi Abdessamie / ArtifactScan PFE
"""

import csv, os, random, datetime

OUT = "/home/claude/synthetic_datasets"
os.makedirs(OUT, exist_ok=True)

# ─── Helpers ──────────────────────────────────────────────────────────────────

def ts(dt):
    if isinstance(dt, str): return dt
    return dt.strftime("%Y-%m-%d %H:%M:%S")

BASE = datetime.datetime(2024, 3, 15, 8, 0, 0)   # base date for all datasets
INSTALL = datetime.datetime(2023, 6, 12, 14, 22, 0)  # OS install date (for IC15)

def after(h=0, m=0, s=0):
    return ts(BASE + datetime.timedelta(hours=h, minutes=m, seconds=s))

def before(h=0, m=0, s=0):
    return ts(BASE - datetime.timedelta(hours=h, minutes=m, seconds=s))

def write_csv(path, rows, fieldnames=None):
    if not rows: return
    fnames = fieldnames or list(rows[0].keys())
    with open(path, "w", newline="", encoding="utf-8-sig") as f:
        w = csv.DictWriter(f, fieldnames=fnames, extrasaction="ignore")
        w.writeheader()
        w.writerows(rows)
    print(f"  ✓ {os.path.basename(path):<45} {len(rows):>5} rows")

# ══════════════════════════════════════════════════════════════════════════════
# DS19 — APT Lateral Movement
# Scenario: Attacker compromises DESKTOP-7HK2P01 (Windows 10 22H2)
#   - Phase 1: spearphish → Word macro → cmd.exe child with PPID spoofed to explorer.exe
#   - Phase 2: Cobalt Strike beacon injected into svchost.exe (IC12)
#   - Phase 3: C2 beacon binary deleted from disk, network conn persists (IC1, IC16)
#   - Phase 4: PPID spoofing: cmd.exe shows parent=explorer.exe but real parent=winword.exe (IC9)
# ══════════════════════════════════════════════════════════════════════════════

def generate_DS19():
    ddir = f"{OUT}/DS19_APT_Lateral"
    os.makedirs(ddir, exist_ok=True)
    print("\n[*] DS19 — APT Lateral Movement")

    # ── Volatility pslist ─────────────────────────────────────────────────────
    # Format: PID,PPID,ImageFileName,Offset,Threads,Handles,SessionId,Wow64,CreateTime,ExitTime,File output
    # IC1 trigger: cs_beacon.exe is in pslist but will be ABSENT from MFT
    # IC9 trigger: cmd.exe claims PPID=2884 (explorer.exe) but real parent is winword.exe
    pslist = [
        # Normal system processes
        {"PID":4,    "PPID":0,    "ImageFileName":"System",       "Offset":"0xffff9f8c1a000040","Threads":155,"Handles":None,"SessionId":None,"Wow64":False,"CreateTime":before(72),"ExitTime":"","source":"pslist"},
        {"PID":316,  "PPID":4,    "ImageFileName":"smss.exe",     "Offset":"0xffff9f8c1c4e0340","Threads":2,  "Handles":None,"SessionId":None,"Wow64":False,"CreateTime":before(72),"ExitTime":"","source":"pslist"},
        {"PID":420,  "PPID":316,  "ImageFileName":"csrss.exe",    "Offset":"0xffff9f8c1ca20080","Threads":12, "Handles":None,"SessionId":0,   "Wow64":False,"CreateTime":before(72),"ExitTime":"","source":"pslist"},
        {"PID":512,  "PPID":316,  "ImageFileName":"wininit.exe",  "Offset":"0xffff9f8c1ca77080","Threads":1,  "Handles":None,"SessionId":0,   "Wow64":False,"CreateTime":before(72),"ExitTime":"","source":"pslist"},
        {"PID":580,  "PPID":512,  "ImageFileName":"services.exe", "Offset":"0xffff9f8c1cad5080","Threads":9,  "Handles":None,"SessionId":0,   "Wow64":False,"CreateTime":before(72),"ExitTime":"","source":"pslist"},
        {"PID":588,  "PPID":512,  "ImageFileName":"lsass.exe",    "Offset":"0xffff9f8c1cad6080","Threads":10, "Handles":None,"SessionId":0,   "Wow64":False,"CreateTime":before(72),"ExitTime":"","source":"pslist"},
        # Legitimate svchost instances
        {"PID":788,  "PPID":580,  "ImageFileName":"svchost.exe",  "Offset":"0xffff9f8c1cb40340","Threads":23, "Handles":None,"SessionId":0,   "Wow64":False,"CreateTime":before(72),"ExitTime":"","source":"pslist"},
        {"PID":856,  "PPID":580,  "ImageFileName":"svchost.exe",  "Offset":"0xffff9f8c1cc02340","Threads":18, "Handles":None,"SessionId":0,   "Wow64":False,"CreateTime":before(72),"ExitTime":"","source":"pslist"},
        {"PID":924,  "PPID":580,  "ImageFileName":"svchost.exe",  "Offset":"0xffff9f8c1cc6a340","Threads":32, "Handles":None,"SessionId":0,   "Wow64":False,"CreateTime":before(72),"ExitTime":"","source":"pslist"},
        # User session
        {"PID":1944, "PPID":924,  "ImageFileName":"dwm.exe",      "Offset":"0xffff9f8c1d1f0340","Threads":14, "Handles":None,"SessionId":1,   "Wow64":False,"CreateTime":before(8),"ExitTime":"","source":"pslist"},
        {"PID":2348, "PPID":1944, "ImageFileName":"winlogon.exe",  "Offset":"0xffff9f8c1d344340","Threads":5,  "Handles":None,"SessionId":1,   "Wow64":False,"CreateTime":before(8),"ExitTime":"","source":"pslist"},
        {"PID":2884, "PPID":2348, "ImageFileName":"explorer.exe", "Offset":"0xffff9f8c1d820340","Threads":88, "Handles":None,"SessionId":1,   "Wow64":False,"CreateTime":before(7, 58),"ExitTime":"","source":"pslist"},
        {"PID":3204, "PPID":2884, "ImageFileName":"winword.exe",  "Offset":"0xffff9f8c1e120340","Threads":22, "Handles":None,"SessionId":1,   "Wow64":False,"CreateTime":after(0,12),"ExitTime":"","source":"pslist"},
        # IC9: cmd.exe claims PPID=2884 (explorer.exe) but was spawned by winword.exe (PPID=3204)
        # In reality: PPID=2884 exists (explorer) so it looks legit — but the timing is wrong:
        # cmd.exe was created 3 seconds after winword.exe opened the malicious doc
        # PPID spoofing via CreateProcess with PROCESS_CREATE_PROCESS handle inheritance
        {"PID":3512, "PPID":2884, "ImageFileName":"cmd.exe",      "Offset":"0xffff9f8c1e5f0340","Threads":1,  "Handles":None,"SessionId":1,   "Wow64":False,"CreateTime":after(0,12,4),"ExitTime":"","source":"pslist"},
        # IC12: svchost.exe with injected Cobalt Strike shellcode (hollowed)
        # This is a SECOND svchost — same PPID as legit ones (580=services.exe) but created later during attack
        {"PID":3648, "PPID":580,  "ImageFileName":"svchost.exe",  "Offset":"0xffff9f8c1e710340","Threads":4,  "Handles":None,"SessionId":0,   "Wow64":False,"CreateTime":after(0,13),"ExitTime":"","source":"pslist"},
        # IC1: cs_beacon.exe — in memory right now but binary will be absent from MFT (deleted after injection)
        {"PID":3712, "PPID":3512, "ImageFileName":"cs_beacon.exe","Offset":"0xffff9f8c1e820340","Threads":2,  "Handles":None,"SessionId":1,   "Wow64":False,"CreateTime":after(0,14),"ExitTime":"","source":"pslist"},
        # Legit background processes
        {"PID":4012, "PPID":924,  "ImageFileName":"SearchHost.exe","Offset":"0xffff9f8c1f010340","Threads":18, "Handles":None,"SessionId":1,   "Wow64":False,"CreateTime":before(2),"ExitTime":"","source":"pslist"},
        {"PID":4248, "PPID":2884, "ImageFileName":"chrome.exe",   "Offset":"0xffff9f8c1f220340","Threads":44, "Handles":None,"SessionId":1,   "Wow64":False,"CreateTime":before(3),"ExitTime":"","source":"pslist"},
    ]

    # ── Volatility dlllist ────────────────────────────────────────────────────
    # Normal dlllist for the hollowed svchost (PID 3648)
    # The loaded DLLs look normal but malfind will show injected shellcode
    dlllist = [
        {"PID":3648,"Process":"svchost.exe","Base":"0x7ff6c3a00000","Size":"0x2c000","LoadCount":1,"Path":"C:\\Windows\\System32\\svchost.exe","source":"dlllist"},
        {"PID":3648,"Process":"svchost.exe","Base":"0x7ffb2e400000","Size":"0x1e8000","LoadCount":7,"Path":"C:\\Windows\\System32\\ntdll.dll","source":"dlllist"},
        {"PID":3648,"Process":"svchost.exe","Base":"0x7ffb2c200000","Size":"0xb1000","LoadCount":7,"Path":"C:\\Windows\\System32\\kernel32.dll","source":"dlllist"},
        {"PID":3648,"Process":"svchost.exe","Base":"0x7ffb2bb00000","Size":"0x26000","LoadCount":7,"Path":"C:\\Windows\\System32\\kernelbase.dll","source":"dlllist"},
        # IC11 target: reflective DLL — loaded in memory (in_mem=True) but NOT on disk
        # ldrmodules output shows this anomaly
        {"PID":3648,"Process":"svchost.exe","Base":"0x1c0000000","Size":"0x80000","LoadCount":0,"Path":"","in_mem":True,"in_load":False,"in_init":False,"source":"ldrmodules"},
        # Normal DLLs continue
        {"PID":3512,"Process":"cmd.exe","Base":"0x7ff7c1a00000","Size":"0x28000","LoadCount":1,"Path":"C:\\Windows\\System32\\cmd.exe","source":"dlllist"},
        {"PID":3512,"Process":"cmd.exe","Base":"0x7ffb2e400000","Size":"0x1e8000","LoadCount":7,"Path":"C:\\Windows\\System32\\ntdll.dll","source":"dlllist"},
        {"PID":3712,"Process":"cs_beacon.exe","Base":"0x7ff8a0000000","Size":"0x18000","LoadCount":1,"Path":"","source":"dlllist"},
    ]

    # ── Volatility malfind ────────────────────────────────────────────────────
    # IC12: executable private memory in svchost.exe PID 3648 — process hollowing
    malfind = [
        # Hollowed svchost — Cobalt Strike beacon shellcode
        {"PID":3648,"Process":"svchost.exe","Start":"0x1e00000","End":"0x1e0ffff","Tag":"VadS",
         "Protection":"PAGE_EXECUTE_READWRITE","Flags":"PrivateMemory",
         "Hexdump":"4d 5a 90 00 03 00 00 00 04 00 00 00 ff ff 00 00",
         "Disasm":"0x1e00000: MZ header (PE executable image)","source":"malfind"},
        # Second region — same process, reflective loader stub
        {"PID":3648,"Process":"svchost.exe","Start":"0x2a00000","End":"0x2a0ffff","Tag":"VadS",
         "Protection":"PAGE_EXECUTE_READWRITE","Flags":"PrivateMemory",
         "Hexdump":"fc 48 83 e4 f0 e8 c0 00 00 00 41 51 41 50 52 51",
         "Disasm":"0x2a00000: cld; and rsp, 0xfffffffffffffff0  (Cobalt Strike stager)","source":"malfind"},
        # cs_beacon.exe also has injected code
        {"PID":3712,"Process":"cs_beacon.exe","Start":"0x400000","End":"0x40ffff","Tag":"VadS",
         "Protection":"PAGE_EXECUTE_READWRITE","Flags":"PrivateMemory",
         "Hexdump":"4d 5a 90 00 03 00 00 00 04 00 00 00 ff ff 00 00",
         "Disasm":"0x400000: MZ header; PE image in private memory","source":"malfind"},
    ]

    # ── Volatility netscan ────────────────────────────────────────────────────
    # IC16: network connection from cs_beacon.exe whose binary is ABSENT from MFT
    netscan = [
        # Legitimate connections
        {"Offset":"0xffff9f8c1e900100","Proto":"TCPv4","LocalAddr":"192.168.10.45","LocalPort":49823,
         "ForeignAddr":"142.250.185.46","ForeignPort":443,"State":"ESTABLISHED",
         "PID":4248,"Owner":"chrome.exe","Created":after(0,5),"source":"netscan"},
        {"Offset":"0xffff9f8c1e910100","Proto":"TCPv4","LocalAddr":"192.168.10.45","LocalPort":49801,
         "ForeignAddr":"20.190.163.19","ForeignPort":443,"State":"ESTABLISHED",
         "PID":924,"Owner":"svchost.exe","Created":before(1),"source":"netscan"},
        # IC16: BEACON C2 — cs_beacon.exe has active connection but binary deleted from disk
        {"Offset":"0xffff9f8c1e930100","Proto":"TCPv4","LocalAddr":"192.168.10.45","LocalPort":49888,
         "ForeignAddr":"185.220.101.47","ForeignPort":443,"State":"ESTABLISHED",
         "PID":3712,"Owner":"cs_beacon.exe","Created":after(0,14,30),"source":"netscan"},
        # Hollowed svchost also has C2 connection (IC12 + IC16 → CHAIN-J)
        {"Offset":"0xffff9f8c1e940100","Proto":"TCPv4","LocalAddr":"192.168.10.45","LocalPort":49901,
         "ForeignAddr":"185.220.101.47","ForeignPort":8080,"State":"ESTABLISHED",
         "PID":3648,"Owner":"svchost.exe","Created":after(0,13,10),"source":"netscan"},
    ]

    # ── MFT (mftecmd format) ──────────────────────────────────────────────────
    # IC1: cs_beacon.exe is ABSENT (deleted) from MFT — but process running
    # System files and normal user files — cs_beacon.exe is NOT here
    mft_rows = []
    # System binaries (needed so IC1 doesn't misfire on svchost/cmd)
    system_bins = [
        ("svchost.exe", r"C:\Windows\System32", 46080,  before(72), before(72)),
        ("cmd.exe",     r"C:\Windows\System32", 31744,  before(72), before(72)),
        ("winword.exe", r"C:\Program Files\Microsoft Office\root\Office16", 10485760, before(720), before(720)),
        ("ntdll.dll",   r"C:\Windows\System32", 2011136, before(72), before(72)),
        ("kernel32.dll",r"C:\Windows\System32", 1167872, before(72), before(72)),
        ("explorer.exe",r"C:\Windows",           4718592, before(72), before(72)),
        ("lsass.exe",   r"C:\Windows\System32",  64000,  before(72), before(72)),
        ("services.exe",r"C:\Windows\System32",  53248,  before(72), before(72)),
        ("chrome.exe",  r"C:\Program Files\Google\Chrome\Application", 3145728, before(168), before(168)),
        ("winlogon.exe",r"C:\Windows\System32",  521216, before(72), before(72)),
        ("dwm.exe",     r"C:\Windows\System32",  573440, before(72), before(72)),
    ]
    entry = 38
    for fname, fpath, fsize, si_cr, fn_cr in system_bins:
        mft_rows.append({
            "EntryNumber": entry, "SequenceNumber": 1, "InUse": True,
            "ParentPath": fpath, "FileName": fname, "Extension": fname.split(".")[-1],
            "FileSize": fsize, "IsDirectory": False, "HasAds": False, "IsAds": False,
            "SI<FN": False, "uSecZeros": False, "Copied": False,
            "Created0x10": ts(si_cr), "LastModified0x10": ts(si_cr + datetime.timedelta(days=1)),
            "Created0x30": ts(fn_cr), "LastModified0x30": ts(fn_cr + datetime.timedelta(days=1)),
            "LastAccess0x10": after(0,5), "source": "mftecmd"
        })
        entry += 1

    # User documents (normal activity)
    user_docs = [
        ("Q1_Budget.docx", r"C:\Users\jdupont\Documents", 45056),
        ("presentation.pptx", r"C:\Users\jdupont\Documents", 2097152),
        ("report_2024.xlsx", r"C:\Users\jdupont\Documents\Finance", 131072),
        ("malicious_invoice.docm", r"C:\Users\jdupont\Downloads", 524288),  # the phishing doc
    ]
    for fname, fpath, fsize in user_docs:
        si_cr_dt = BASE + datetime.timedelta(minutes=8) if "malicious" in fname else BASE - datetime.timedelta(days=random.randint(1,30))
        si_cr = ts(si_cr_dt)
        mft_rows.append({
            "EntryNumber": entry, "SequenceNumber": 1, "InUse": True,
            "ParentPath": fpath, "FileName": fname, "Extension": fname.split(".")[-1],
            "FileSize": fsize, "IsDirectory": False, "HasAds": False, "IsAds": False,
            "SI<FN": False, "uSecZeros": False, "Copied": False,
            "Created0x10": ts(si_cr), "LastModified0x10": ts(si_cr + datetime.timedelta(hours=1)),
            "Created0x30": ts(si_cr), "LastModified0x30": ts(si_cr + datetime.timedelta(hours=1)),
            "LastAccess0x10": after(0,10), "source": "mftecmd"
        })
        entry += 1
    # NOTE: cs_beacon.exe is intentionally ABSENT from MFT → triggers IC1

    # ── EVTX ─────────────────────────────────────────────────────────────────
    evtx = []
    # Normal logon events
    for i, (eid, desc, t) in enumerate([
        (4624, "An account was successfully logged on. SubjectUserName: jdupont SessionId: 1", before(8)),
        (4688, "A new process has been created. NewProcessName: C:\\Windows\\System32\\svchost.exe", before(72)),
        (4688, "A new process has been created. NewProcessName: C:\\Windows\\explorer.exe", before(7,58)),
        (4688, "A new process has been created. NewProcessName: C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE CommandLine: winword.exe malicious_invoice.docm", after(0,12)),
        # IC9: cmd.exe created — Event 4688 shows parent as explorer.exe (PID 2884) — PPID spoofed
        (4688, "A new process has been created. NewProcessName: C:\\Windows\\System32\\cmd.exe ParentProcessName: C:\\Windows\\explorer.exe", after(0,12,4)),
        # NO 4688 for cs_beacon.exe or hollowed svchost → IC2 fires
        (4624, "An account was successfully logged on. SubjectUserName: SYSTEM LogonType: 3", after(0,15)),
        (4648, "A logon was attempted using explicit credentials. TargetUserName: Administrator TargetServerName: 192.168.10.12", after(0,16)),  # lateral movement attempt
        (4776, "The domain controller attempted to validate the credentials. Account: Administrator Workstation: DESKTOP-7HK2P01", after(0,17)),
    ]):
        evtx.append({"RecordNumber": i+1, "EventId": eid, "TimeCreated": ts(t),
                     "Channel": "Security", "Computer": "DESKTOP-7HK2P01",
                     "Description": desc, "source": "evtxecmd"})

    write_csv(f"{ddir}/DS19_pslist.csv",   pslist)
    write_csv(f"{ddir}/DS19_dlllist.csv",  dlllist)
    write_csv(f"{ddir}/DS19_malfind.csv",  malfind)
    write_csv(f"{ddir}/DS19_netscan.csv",  netscan)
    write_csv(f"{ddir}/DS19_MFT.csv",      mft_rows)
    write_csv(f"{ddir}/DS19_EVTX.csv",     evtx)
    print(f"  DS19 ICs expected: IC1, IC9, IC12, IC16 → CHAIN-C, CHAIN-J, CHAIN-O, CHAIN-T")


# ══════════════════════════════════════════════════════════════════════════════
# DS20 — Persistence + Registry Manipulation
# Scenario: Malware installed as Windows service directly via RegSetValue
#   - Service key written without Event 7045 (IC8) → CHAIN-S with IC9
#   - Run key references deleted binary (IC3) → CHAIN-D with IC8
#   - Service binary created AFTER service installed in registry (IC18)
#   - Tools were timestomped during install (IC4) → CHAIN-M, CHAIN-P
# ══════════════════════════════════════════════════════════════════════════════

def generate_DS20():
    ddir = f"{OUT}/DS20_Persistence"
    os.makedirs(ddir, exist_ok=True)
    print("\n[*] DS20 — Persistence + Registry Manipulation")

    # ── Registry (RECmd format) ───────────────────────────────────────────────
    # IC8: service key present with no matching 7045 event
    # IC3: Run key pointing to binary that doesn't exist on disk
    # IC18: service key created BEFORE the service binary appeared on disk
    reg_rows = [
        # Normal software keys
        {"HivePath": r"SOFTWARE", "KeyPath": r"Microsoft\Windows NT\CurrentVersion",
         "ValueName": "CurrentVersion", "ValueData": "10.0", "LastWriteTimestamp": before(180),
         "Description": "", "source": "regedit"},
        {"HivePath": r"SOFTWARE", "KeyPath": r"Microsoft\Windows\CurrentVersion\Run",
         "ValueName": "OneDrive", "ValueData": r"C:\Users\alice\AppData\Local\Microsoft\OneDrive\OneDrive.exe /background",
         "LastWriteTimestamp": before(60), "Description": "", "source": "regedit"},
        # IC3: Run key → binary deleted from disk
        {"HivePath": r"NTUSER.DAT", "KeyPath": r"Software\Microsoft\Windows\CurrentVersion\Run",
         "ValueName": "WindowsDefenderHelper",
         "ValueData": r"C:\ProgramData\Microsoft\Windows\WinDefend\wdhelper.exe",
         "LastWriteTimestamp": after(0, 5), "Description": "Persistence Run key", "source": "regedit"},
        # IC8: malicious service key — written directly via RegSetValue, no 7045 will fire
        {"HivePath": r"SYSTEM", "KeyPath": r"ControlSet001\Services\WinDefSvc",
         "ValueName": "ImagePath", "ValueData": r"C:\Windows\System32\wdssvc.exe",
         "LastWriteTimestamp": after(0, 3), "Description": "Malicious service binary path", "source": "regedit"},
        {"HivePath": r"SYSTEM", "KeyPath": r"ControlSet001\Services\WinDefSvc",
         "ValueName": "Start", "ValueData": "2",
         "LastWriteTimestamp": after(0, 3), "Description": "Auto-start service", "source": "regedit"},
        {"HivePath": r"SYSTEM", "KeyPath": r"ControlSet001\Services\WinDefSvc",
         "ValueName": "Type", "ValueData": "16",
         "LastWriteTimestamp": after(0, 3), "Description": "WIN32_OWN_PROCESS", "source": "regedit"},
        # Legit service (has matching 7045)
        {"HivePath": r"SYSTEM", "KeyPath": r"ControlSet001\Services\wuauserv",
         "ValueName": "ImagePath", "ValueData": r"%SystemRoot%\system32\svchost.exe -k netsvcs",
         "LastWriteTimestamp": before(180), "Description": "Windows Update", "source": "regedit"},
        # Another normal key
        {"HivePath": r"SOFTWARE", "KeyPath": r"Microsoft\Windows\CurrentVersion\Run",
         "ValueName": "SecurityHealth",
         "ValueData": r"C:\Windows\system32\SecurityHealthSystray.exe",
         "LastWriteTimestamp": before(72), "Description": "", "source": "regedit"},
    ]

    # ── MFT ───────────────────────────────────────────────────────────────────
    # wdhelper.exe is ABSENT (deleted) → IC3 fires
    # wdssvc.exe timestamp: it was CREATED AFTER the service key was written → IC18
    mft_rows = [
        # System files (present, normal)
        {"EntryNumber":38,"InUse":True,"ParentPath":r"C:\Windows\System32",
         "FileName":"svchost.exe","Extension":"exe","FileSize":46080,"IsDirectory":False,
         "HasAds":False,"IsAds":False,"SI<FN":False,"uSecZeros":False,"Copied":False,
         "Created0x10":before(180),"LastModified0x10":before(72),
         "Created0x30":before(180),"LastModified0x30":before(72),
         "LastAccess0x10":after(0,5),"source":"mftecmd"},
        # IC18: wdssvc.exe created AFTER service key was written
        # Service key: after(0,3) — binary appears: after(0,8) — gap = 5 minutes
        {"EntryNumber":230,"InUse":True,"ParentPath":r"C:\Windows\System32",
         "FileName":"wdssvc.exe","Extension":"exe","FileSize":98304,"IsDirectory":False,
         "HasAds":False,"IsAds":False,
         # IC4: timestomped — SI shows 2022 but FN shows 2024
         "SI<FN":True,"uSecZeros":True,"Copied":False,
         "Created0x10":"2022-07-14 09:22:00","LastModified0x10":"2022-07-14 09:22:00",
         "Created0x30":after(0,8),"LastModified0x30":after(0,8),
         "LastAccess0x10":after(0,10),"source":"mftecmd"},
        # wdhelper.exe is ABSENT — will trigger IC3
        # Normal user files
        {"EntryNumber":280,"InUse":True,"ParentPath":r"C:\Users\alice\Documents",
         "FileName":"budget.xlsx","Extension":"xlsx","FileSize":45056,"IsDirectory":False,
         "HasAds":False,"IsAds":False,"SI<FN":False,"uSecZeros":False,"Copied":False,
         "Created0x10":before(48),"LastModified0x10":before(24),
         "Created0x30":before(48),"LastModified0x30":before(24),
         "LastAccess0x10":before(2),"source":"mftecmd"},
        {"EntryNumber":281,"InUse":True,"ParentPath":r"C:\Windows\System32",
         "FileName":"SecurityHealthSystray.exe","Extension":"exe","FileSize":621568,
         "IsDirectory":False,"HasAds":False,"IsAds":False,"SI<FN":False,"uSecZeros":False,"Copied":False,
         "Created0x10":before(180),"LastModified0x10":before(180),
         "Created0x30":before(180),"LastModified0x30":before(180),
         "LastAccess0x10":before(1),"source":"mftecmd"},
    ]

    # ── EVTX ─────────────────────────────────────────────────────────────────
    # IC8 confirmed: NO Event 7045 for WinDefSvc service
    # Legit 7045 for wuauserv is present (so IC8 only fires on WinDefSvc, not wuauserv)
    evtx = [
        {"RecordNumber":1,"EventId":4624,"TimeCreated":before(8),
         "Channel":"Security","Computer":"WORKSTATION-ALI",
         "Description":"Logon. SubjectUserName: alice LogonType: 2","source":"evtxecmd"},
        # Legitimate service install — wuauserv — has 7045 (normal)
        {"RecordNumber":2,"EventId":7045,"TimeCreated":before(72),
         "Channel":"System","Computer":"WORKSTATION-ALI",
         "Description":"A service was installed in the system. ServiceName: wuauserv ServiceFileName: %SystemRoot%\\system32\\svchost.exe -k netsvcs AccountName: LocalSystem","source":"evtxecmd"},
        {"RecordNumber":3,"EventId":4688,"TimeCreated":before(7,50),
         "Channel":"Security","Computer":"WORKSTATION-ALI",
         "Description":"Process created. NewProcessName: C:\\Windows\\System32\\svchost.exe","source":"evtxecmd"},
        # NO 7045 for WinDefSvc → IC8 fires
        # NO 4688 for wdssvc.exe execution → IC2 fires (reinforces CHAIN-D)
        {"RecordNumber":4,"EventId":4624,"TimeCreated":after(0,1),
         "Channel":"Security","Computer":"WORKSTATION-ALI",
         "Description":"Logon. SubjectUserName: SYSTEM LogonType: 5","source":"evtxecmd"},
        {"RecordNumber":5,"EventId":4672,"TimeCreated":after(0,2),
         "Channel":"Security","Computer":"WORKSTATION-ALI",
         "Description":"Special privileges assigned to new logon. SubjectUserName: alice","source":"evtxecmd"},
        {"RecordNumber":6,"EventId":4698,"TimeCreated":after(0,6),
         "Channel":"Security","Computer":"WORKSTATION-ALI",
         "Description":"A scheduled task was created. TaskName: \\Microsoft\\Windows\\WinDefend\\WinDefHelper","source":"evtxecmd"},
    ]

    write_csv(f"{ddir}/DS20_RECmd.csv",  reg_rows)
    write_csv(f"{ddir}/DS20_MFT.csv",    mft_rows)
    write_csv(f"{ddir}/DS20_EVTX.csv",   evtx)
    print(f"  DS20 ICs expected: IC3, IC4, IC8, IC18 → CHAIN-D, CHAIN-M, CHAIN-P")


# ══════════════════════════════════════════════════════════════════════════════
# DS21 — Evidence Destruction Campaign
# Scenario: Attacker runs cleanup tool, then wipes traces
#   - Tool confirmed in Shimcache but absent from Prefetch + Amcache + MFT (IC5)
#   - USN shows filesystem activity during a 3h window where Event Log is silent (IC6)
#   - Prefetch confirms execution of a tool not in Amcache (IC14)
#   - Silent execution of cleanup tool (no 4688 for it) (IC2)
# ══════════════════════════════════════════════════════════════════════════════

def generate_DS21():
    ddir = f"{OUT}/DS21_Evidence_Destruction"
    os.makedirs(ddir, exist_ok=True)
    print("\n[*] DS21 — Evidence Destruction Campaign")

    # ── Shimcache (AppCompatCache via RECmd) ──────────────────────────────────
    # IC5: wipe_tool.exe confirmed here but absent from Prefetch, Amcache, MFT
    shimcache = [
        {"ControlSet":"ControlSet001","LastModified":before(0,30),"Executed":True,
         "Path":r"C:\Windows\System32\svchost.exe","source":"shimcache"},
        {"ControlSet":"ControlSet001","LastModified":before(24),"Executed":True,
         "Path":r"C:\Windows\System32\cmd.exe","source":"shimcache"},
        {"ControlSet":"ControlSet001","LastModified":before(2),"Executed":True,
         "Path":r"C:\Windows\System32\conhost.exe","source":"shimcache"},
        # IC5 TRIGGER: wipe_tool.exe in shimcache — absent from everything else
        {"ControlSet":"ControlSet001","LastModified":after(0,30),"Executed":True,
         "Path":r"C:\Users\mhussein\AppData\Local\Temp\wipe_tool.exe","source":"shimcache"},
        {"ControlSet":"ControlSet001","LastModified":after(1,0),"Executed":True,
         "Path":r"C:\Users\mhussein\AppData\Local\Temp\eraser.exe","source":"shimcache"},
        {"ControlSet":"ControlSet001","LastModified":before(48),"Executed":True,
         "Path":r"C:\Program Files\7-Zip\7z.exe","source":"shimcache"},
    ]

    # ── Prefetch (PECmd format) ───────────────────────────────────────────────
    # IC14: meterpreter_x64.exe in Prefetch — absent from Amcache
    prefetch = [
        {"ExecutableName":"SVCHOST.EXE","Hash":"A7C8D3F1","RunCount":45,"LastRun":before(1),"source":"pecmd"},
        {"ExecutableName":"CMD.EXE","Hash":"B2E4F8A3","RunCount":12,"LastRun":before(2),"source":"pecmd"},
        {"ExecutableName":"CONHOST.EXE","Hash":"C3D5E7B2","RunCount":8,"LastRun":before(1),"source":"pecmd"},
        # IC14 TRIGGER: meterpreter ran (prefetch confirms) but Amcache has no entry
        {"ExecutableName":"METERPRETER_X64.EXE","Hash":"D8F2A4C1","RunCount":3,"LastRun":after(0,45),"source":"pecmd"},
        # Normal tools — present in both prefetch and amcache
        {"ExecutableName":"7Z.EXE","Hash":"E1F3B5D4","RunCount":2,"LastRun":before(48),"source":"pecmd"},
        {"ExecutableName":"NOTEPAD.EXE","Hash":"F2A4C6E5","RunCount":15,"LastRun":before(3),"source":"pecmd"},
    ]

    # ── Amcache (UnassociatedFileEntries) ─────────────────────────────────────
    # meterpreter_x64.exe is ABSENT here → IC14 fires
    amcache = [
        {"ProgramName":"svchost.exe","FileEntryDate":before(72),
         "FullPath":r"C:\Windows\System32\svchost.exe","SHA1":"aabbccdd11223344aabbccdd11223344aabbccdd","source":"amcacheparser"},
        {"ProgramName":"cmd.exe","FileEntryDate":before(72),
         "FullPath":r"C:\Windows\System32\cmd.exe","SHA1":"11223344aabbccdd11223344aabbccdd11223344","source":"amcacheparser"},
        {"ProgramName":"7z.exe","FileEntryDate":before(50),
         "FullPath":r"C:\Program Files\7-Zip\7z.exe","SHA1":"ccddee11223344aabbccdd11223344aabbccddee","source":"amcacheparser"},
        # notepad is present
        {"ProgramName":"notepad.exe","FileEntryDate":before(72),
         "FullPath":r"C:\Windows\System32\notepad.exe","SHA1":"ddeeff11223344aabbccddee11223344aabbccdd","source":"amcacheparser"},
        # meterpreter_x64.exe intentionally ABSENT → IC14
    ]

    # ── MFT ───────────────────────────────────────────────────────────────────
    # wipe_tool.exe and eraser.exe are ABSENT (deleted) → reinforces IC5
    # meterpreter_x64.exe also ABSENT
    mft_rows = [
        {"EntryNumber":38,"InUse":True,"ParentPath":r"C:\Windows\System32",
         "FileName":"svchost.exe","Extension":"exe","FileSize":46080,"IsDirectory":False,
         "HasAds":False,"IsAds":False,"SI<FN":False,"uSecZeros":False,"Copied":False,
         "Created0x10":before(180),"LastModified0x10":before(72),
         "Created0x30":before(180),"LastModified0x30":before(72),
         "LastAccess0x10":before(1),"source":"mftecmd"},
        {"EntryNumber":39,"InUse":True,"ParentPath":r"C:\Windows\System32",
         "FileName":"cmd.exe","Extension":"exe","FileSize":31744,"IsDirectory":False,
         "HasAds":False,"IsAds":False,"SI<FN":False,"uSecZeros":False,"Copied":False,
         "Created0x10":before(180),"LastModified0x10":before(72),
         "Created0x30":before(180),"LastModified0x30":before(72),
         "LastAccess0x10":before(2),"source":"mftecmd"},
        {"EntryNumber":40,"InUse":True,"ParentPath":r"C:\Program Files\7-Zip",
         "FileName":"7z.exe","Extension":"exe","FileSize":831488,"IsDirectory":False,
         "HasAds":False,"IsAds":False,"SI<FN":False,"uSecZeros":False,"Copied":False,
         "Created0x10":before(60),"LastModified0x10":before(60),
         "Created0x30":before(60),"LastModified0x30":before(60),
         "LastAccess0x10":before(48),"source":"mftecmd"},
        {"EntryNumber":41,"InUse":True,"ParentPath":r"C:\Windows\System32",
         "FileName":"notepad.exe","Extension":"exe","FileSize":201728,"IsDirectory":False,
         "HasAds":False,"IsAds":False,"SI<FN":False,"uSecZeros":False,"Copied":False,
         "Created0x10":before(180),"LastModified0x10":before(72),
         "Created0x30":before(180),"LastModified0x30":before(72),
         "LastAccess0x10":before(3),"source":"mftecmd"},
        # USN entries — needed for IC6 (filesystem activity with no log entries)
        # Recorded as MFT rows with timestamp in the attack window (hours 0.5–3.5)
        {"EntryNumber":300,"InUse":False,"ParentPath":r"C:\Users\mhussein\AppData\Local\Temp",
         "FileName":"wipe_tool.exe","Extension":"exe","FileSize":0,"IsDirectory":False,
         "HasAds":False,"IsAds":False,"SI<FN":False,"uSecZeros":False,"Copied":False,
         "Created0x10":after(0,30),"LastModified0x10":after(0,31),
         "Created0x30":after(0,30),"LastModified0x30":after(0,31),
         "LastAccess0x10":after(1,0),"source":"mftecmd"},
    ]

    # ── USN Journal ───────────────────────────────────────────────────────────
    # IC6: USN shows heavy activity between after(0h30) and after(3h30)
    # EVTX is completely silent during this window
    usn_rows = []
    # Pre-attack normal activity
    for i in range(15):
        t = before(1, i*4)
        usn_rows.append({
            "FileName": random.choice(["budget.xlsx","report.docx","image.jpg","notes.txt"]),
            "ParentPath": r"C:\Users\mhussein\Documents",
            "UpdateSequenceNumber": 2000000 + i*100,
            "TimeStamp": ts(t),
            "Reason": "DATA_EXTEND|CLOSE",
            "source": "mftecmd"
        })
    # Attack window: heavy filesystem activity (attacker working) — NO corresponding EVTX
    attack_files = [
        "wipe_tool.exe","credentials.txt","dump.bin","meterpreter_x64.exe",
        "eraser.exe","config.dat","output.log","cleanup.bat","readme.txt",
        r"C:\Windows\System32\winevt\Logs\Security.evtx",
        r"C:\Windows\System32\winevt\Logs\System.evtx",
        "hash_dump.txt","sam.hive","system.hive","lsass.dmp",
    ]
    for i, fname in enumerate(attack_files):
        t = after(0, 30 + i*8)
        usn_rows.append({
            "FileName": os.path.basename(fname),
            "ParentPath": r"C:\Users\mhussein\AppData\Local\Temp",
            "UpdateSequenceNumber": 3000000 + i*100,
            "TimeStamp": ts(t),
            "Reason": "FILE_DELETE|CLOSE" if i > 5 else "DATA_EXTEND|CLOSE",
            "source": "mftecmd"
        })

    # ── EVTX ─────────────────────────────────────────────────────────────────
    # IC6: completely silent during attack window [after(0h30) to after(3h30)]
    # IC2: no 4688 for wipe_tool.exe, eraser.exe, meterpreter_x64.exe
    evtx = []
    # Events BEFORE the attack window
    for i, (eid, desc, t) in enumerate([
        (4624, "Logon. SubjectUserName: mhussein LogonType: 2", before(8)),
        (4688, "Process created. NewProcessName: C:\\Windows\\System32\\svchost.exe", before(2)),
        (4688, "Process created. NewProcessName: C:\\Windows\\System32\\notepad.exe", before(1)),
    ]):
        evtx.append({"RecordNumber":i+1,"EventId":eid,"TimeCreated":ts(t),
                     "Channel":"Security","Computer":"SERVER-2K19","Description":desc,"source":"evtxecmd"})
    # Events AFTER the attack window (after 3h30) — gap is visible
    for i, (eid, desc, t) in enumerate([
        (4624, "Logon. SubjectUserName: mhussein LogonType: 2", after(3,35)),
        (4688, "Process created. NewProcessName: C:\\Windows\\System32\\cmd.exe", after(3,36)),
        (1102, "The audit log was cleared. SubjectUserName: mhussein", after(3,40)),  # L1 rule
    ]):
        evtx.append({"RecordNumber":i+4,"EventId":eid,"TimeCreated":ts(t),
                     "Channel":"Security","Computer":"SERVER-2K19","Description":desc,"source":"evtxecmd"})

    write_csv(f"{ddir}/DS21_Shimcache.csv", shimcache)
    write_csv(f"{ddir}/DS21_Prefetch.csv",  prefetch)
    write_csv(f"{ddir}/DS21_Amcache.csv",   amcache)
    write_csv(f"{ddir}/DS21_MFT.csv",       mft_rows)
    write_csv(f"{ddir}/DS21_USN.csv",       usn_rows)
    write_csv(f"{ddir}/DS21_EVTX.csv",      evtx)
    print(f"  DS21 ICs expected: IC2, IC5, IC6, IC14 → CHAIN-A, CHAIN-E, CHAIN-G, CHAIN-N")


# ══════════════════════════════════════════════════════════════════════════════
# DS22 — Masquerading + Memory Injection + Timestamp Forgery
# Scenario: Sticky-keys backdoor + reflective DLL injection + antique timestamp
#   - sethc.exe replaced with cmd.exe in wrong path (IC17) → CHAIN-K with IC4
#   - DLL loaded in lsass.exe from memory only, not on disk (IC11)
#   - Binary with SI timestamp before OS install date 1993 (IC15)
#   - IC4: timestomped binary (SI<FN)
# ══════════════════════════════════════════════════════════════════════════════

def generate_DS22():
    ddir = f"{OUT}/DS22_Masquerading_Memory"
    os.makedirs(ddir, exist_ok=True)
    print("\n[*] DS22 — Masquerading + Memory Injection")

    # ── ldrmodules (Volatility) ───────────────────────────────────────────────
    # IC11: DLL in memory (in_mem=True) not on disk (in_load=False, in_init=False)
    ldrmodules = [
        # Normal lsass.exe DLLs
        {"PID":588,"Process":"lsass.exe","Base":"0x7ffb2e400000","MappedPath":r"C:\Windows\System32\ntdll.dll",
         "in_load":True,"in_init":True,"in_mem":True,"source":"ldrmodules"},
        {"PID":588,"Process":"lsass.exe","Base":"0x7ffb2c200000","MappedPath":r"C:\Windows\System32\kernel32.dll",
         "in_load":True,"in_init":True,"in_mem":True,"source":"ldrmodules"},
        {"PID":588,"Process":"lsass.exe","Base":"0x7ffb2bb00000","MappedPath":r"C:\Windows\System32\kernelbase.dll",
         "in_load":True,"in_init":True,"in_mem":True,"source":"ldrmodules"},
        # IC11 TRIGGER: reflective DLL — in_mem only, no path, no disk presence
        {"PID":588,"Process":"lsass.exe","Base":"0x2c00000","MappedPath":"",
         "in_load":False,"in_init":False,"in_mem":True,"source":"ldrmodules"},
        # Another legitimate DLL
        {"PID":588,"Process":"lsass.exe","Base":"0x7ffb1a300000","MappedPath":r"C:\Windows\System32\lsasrv.dll",
         "in_load":True,"in_init":True,"in_mem":True,"source":"ldrmodules"},
        # Normal process with all DLLs healthy
        {"PID":924,"Process":"svchost.exe","Base":"0x7ffb2e400000","MappedPath":r"C:\Windows\System32\ntdll.dll",
         "in_load":True,"in_init":True,"in_mem":True,"source":"ldrmodules"},
    ]

    # ── MFT ───────────────────────────────────────────────────────────────────
    mft_rows = [
        # Normal system files
        {"EntryNumber":38,"InUse":True,"ParentPath":r"C:\Windows\System32",
         "FileName":"svchost.exe","Extension":"exe","FileSize":46080,"IsDirectory":False,
         "HasAds":False,"IsAds":False,"SI<FN":False,"uSecZeros":False,"Copied":False,
         "Created0x10":before(180),"LastModified0x10":before(72),
         "Created0x30":before(180),"LastModified0x30":before(72),
         "LastAccess0x10":before(1),"source":"mftecmd"},
        {"EntryNumber":39,"InUse":True,"ParentPath":r"C:\Windows\System32",
         "FileName":"lsass.exe","Extension":"exe","FileSize":64000,"IsDirectory":False,
         "HasAds":False,"IsAds":False,"SI<FN":False,"uSecZeros":False,"Copied":False,
         "Created0x10":before(180),"LastModified0x10":before(72),
         "Created0x30":before(180),"LastModified0x30":before(72),
         "LastAccess0x10":before(1),"source":"mftecmd"},
        # Legit sethc.exe in System32 (accessibility)
        {"EntryNumber":190,"InUse":True,"ParentPath":r"C:\Windows\System32",
         "FileName":"sethc.exe","Extension":"exe","FileSize":311296,"IsDirectory":False,
         "HasAds":False,"IsAds":False,"SI<FN":False,"uSecZeros":False,"Copied":False,
         "Created0x10":before(180),"LastModified0x10":before(180),
         "Created0x30":before(180),"LastModified0x30":before(180),
         "LastAccess0x10":before(30),"source":"mftecmd"},
        # IC17: cmd.exe impersonating sethc.exe in wrong directory (accessibility backdoor)
        # Wrong path: C:\Windows\sethc.exe (not System32)
        {"EntryNumber":235,"InUse":True,"ParentPath":r"C:\Windows",
         "FileName":"sethc.exe","Extension":"exe","FileSize":31744,"IsDirectory":False,
         "HasAds":False,"IsAds":False,"SI<FN":True,"uSecZeros":True,"Copied":False,
         # IC4 + IC17 combo: timestomped AND in wrong location
         "Created0x10":"2019-08-15 11:30:00","LastModified0x10":"2019-08-15 11:30:00",
         "Created0x30":after(0,2),"LastModified0x30":after(0,2),
         "LastAccess0x10":after(0,5),"source":"mftecmd"},
        # IC15: binary with timestamp before NT 3.1 (1993-07-27) — impossible
        {"EntryNumber":240,"InUse":True,"ParentPath":r"C:\ProgramData\Microsoft",
         "FileName":"mssvc32.exe","Extension":"exe","FileSize":73728,"IsDirectory":False,
         "HasAds":False,"IsAds":False,"SI<FN":True,"uSecZeros":True,"Copied":False,
         # SI timestamp set to 1991 — before Windows NT existed
         "Created0x10":"1991-03-22 00:00:00","LastModified0x10":"1991-03-22 00:00:00",
         "Created0x30":after(0,1),"LastModified0x30":after(0,1),
         "LastAccess0x10":after(0,3),"source":"mftecmd"},
        # Windows directory itself (needed for IC15 OS install date detection)
        {"EntryNumber":5,"InUse":True,"ParentPath":r"C:",
         "FileName":"Windows","Extension":"","FileSize":0,"IsDirectory":True,
         "HasAds":False,"IsAds":False,"SI<FN":False,"uSecZeros":False,"Copied":False,
         "Created0x10":ts(INSTALL),"LastModified0x10":ts(INSTALL),
         "Created0x30":ts(INSTALL),"LastModified0x30":ts(INSTALL),
         "LastAccess0x10":before(1),"source":"mftecmd"},
    ]

    # ── Amcache ───────────────────────────────────────────────────────────────
    # For IC17: path mismatch detection — sethc.exe at wrong path in amcache
    amcache = [
        {"ProgramName":"sethc.exe","FileEntryDate":after(0,2),
         "FullPath":r"C:\Windows\sethc.exe",
         "SHA1":"deadbeef11223344aabbccdd11223344deadbeef","source":"amcacheparser"},
        {"ProgramName":"svchost.exe","FileEntryDate":before(180),
         "FullPath":r"C:\Windows\System32\svchost.exe",
         "SHA1":"aabbccdd11223344aabbccdd11223344aabbccdd","source":"amcacheparser"},
        {"ProgramName":"mssvc32.exe","FileEntryDate":after(0,1),
         "FullPath":r"C:\ProgramData\Microsoft\mssvc32.exe",
         "SHA1":"cafebabe11223344aabbccdd11223344cafebabe","source":"amcacheparser"},
    ]

    write_csv(f"{ddir}/DS22_ldrmodules.csv", ldrmodules)
    write_csv(f"{ddir}/DS22_MFT.csv",        mft_rows)
    write_csv(f"{ddir}/DS22_Amcache.csv",    amcache)
    print(f"  DS22 ICs expected: IC4, IC11, IC15, IC17 → CHAIN-K")


# ══════════════════════════════════════════════════════════════════════════════
# RUN ALL
# ══════════════════════════════════════════════════════════════════════════════

if __name__ == "__main__":
    print("="*65)
    print("  GENERATING SYNTHETIC DFIR DATASETS — ArtifactScan v5")
    print("="*65)
    generate_DS19()
    generate_DS20()
    generate_DS21()
    generate_DS22()
    print("\n[✓] All datasets generated in:", OUT)
    for ds in os.listdir(OUT):
        files = os.listdir(f"{OUT}/{ds}")
        print(f"  {ds}/  ({len(files)} files)")
