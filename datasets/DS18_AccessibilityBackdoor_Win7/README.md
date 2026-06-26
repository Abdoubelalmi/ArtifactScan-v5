# DS18 — Accessibility Backdoor, Silent Service Install, and Timestomping (Windows 7 SP1)

**Scenario:** Accessibility feature (sethc.exe) replaced with cmd.exe backdoor, combined with silent service installation and MFT timestomping.

**ICs confirmed:** IC2, IC3, IC4, IC5, IC8, IC17

**Attack tools used:** Metasploit timestomp, sc.exe, PowerShell, binary replacement

**Windows version:** Windows 7 SP1 (VMware Workstation 17)

## Contents

- `DS18_MFT.csv` — MFTECmd output
- `DS18_EVTX.csv` — EvtxECmd output
- `DS18_Registry.csv` — RECmd output
- `DS18_Prefetch.csv` — PECmd output
- `DS18_Shimcache.csv` — AppCompatCacheParser output
- `DS18_Amcache.csv` — AmcacheParser output
- `DS18_procedure_log.txt` — Exact attack tool sequence and timestamps

## Reconstruction

A researcher with VMware Workstation 17 can reconstruct this dataset from the procedure log in approximately 45 minutes.
