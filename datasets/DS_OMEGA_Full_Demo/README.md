# DS_OMEGA — Full 18-IC Demonstration Scenario

**Scenario:** Complete demonstration dataset designed to exercise all 18 Inconsistency Classes in a single session. This is the primary validation dataset confirming full IC coverage.

**ICs confirmed:** IC1–IC18 (all 18 classes)

**Attack tools used:** Metasploit, Cobalt Strike, PowerShell, wevtutil, vssadmin, sc.exe, bitsadmin, custom kernel driver (for IC4/IC1 evasion demonstration)

**Windows version:** Windows Server 2019 (VMware Workstation 17)

## Contents

- `DS_OMEGA_MFT.csv` — MFTECmd output
- `DS_OMEGA_EVTX.csv` — EvtxECmd output
- `DS_OMEGA_Registry.csv` — RECmd output
- `DS_OMEGA_Prefetch.csv` — PECmd output
- `DS_OMEGA_Shimcache.csv` — AppCompatCacheParser output
- `DS_OMEGA_Amcache.csv` — AmcacheParser output
- `DS_OMEGA_pslist.csv` — Volatility pslist
- `DS_OMEGA_psscan.csv` — Volatility psscan
- `DS_OMEGA_malfind.csv` — Volatility malfind
- `DS_OMEGA_ldrmodules.csv` — Volatility ldrmodules
- `DS_OMEGA_netscan.csv` — Volatility netscan
- `DS_OMEGA_procedure_log.txt` — Exact attack tool sequence and timestamps

## Reconstruction

A researcher with VMware Workstation 17 can reconstruct this dataset from the procedure log in approximately 45 minutes.
