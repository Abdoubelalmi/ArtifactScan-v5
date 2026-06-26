# DS21 — Multi-Stage APT Exfiltration and Evidence Wipe (Windows 10)

**Scenario:** Multi-stage APT attack including data exfiltration followed by aggressive evidence destruction: VSS shadow copy deletion, bulk Prefetch deletion, event log clearing, and MFT entry zeroing.

**ICs confirmed:** IC1, IC2, IC4, IC5, IC6, IC10, IC13 (controlled only)

**Attack tools used:** PowerShell, vssadmin, wevtutil, bitsadmin, custom exfiltration tool

**Windows version:** Windows 10 (VMware Workstation 17)

## Contents

- `DS21_MFT.csv` — MFTECmd output
- `DS21_EVTX.csv` — EvtxECmd output
- `DS21_Registry.csv` — RECmd output
- `DS21_Prefetch.csv` — PECmd output
- `DS21_Shimcache.csv` — AppCompatCacheParser output
- `DS21_Amcache.csv` — AmcacheParser output
- `DS21_procedure_log.txt` — Exact attack tool sequence and timestamps

## Reconstruction

A researcher with VMware Workstation 17 can reconstruct this dataset from the procedure log in approximately 45 minutes.
