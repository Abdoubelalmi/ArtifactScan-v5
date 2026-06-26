# DS_BETA — Silent Service Persistence and Bulk Timestomping (Windows 10 22H2)

**Scenario:** Silent service persistence installation combined with bulk MFT timestomping using Metasploit's timestomp module.

**ICs confirmed:** IC2, IC4, IC5, IC8

**Attack tools used:** Metasploit timestomp, sc.exe, PowerShell

**Windows version:** Windows 10 22H2 (VMware Workstation 17)

## Contents

- `DS_BETA_MFT.csv` — MFTECmd output
- `DS_BETA_EVTX.csv` — EvtxECmd output
- `DS_BETA_Registry.csv` — RECmd output
- `DS_BETA_Prefetch.csv` — PECmd output
- `DS_BETA_Shimcache.csv` — AppCompatCacheParser output
- `DS_BETA_Amcache.csv` — AmcacheParser output
- `DS_BETA_procedure_log.txt` — Exact attack tool sequence and timestamps

## Reconstruction

A researcher with VMware Workstation 17 can reconstruct this dataset from the procedure log in approximately 45 minutes.
