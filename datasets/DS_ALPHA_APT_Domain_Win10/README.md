# DS_ALPHA — APT Domain Compromise (Windows 10 22H2)

**Scenario:** APT domain compromise using Cobalt Strike, PPID spoofing, and surgical EVTX deletion.

**ICs confirmed:** IC1, IC2, IC6, IC9, IC13, IC15

**Attack tools used:** Cobalt Strike, PowerShell, wevtutil

**Windows version:** Windows 10 22H2 (VMware Workstation 17)

## Contents

- `DS_ALPHA_MFT.csv` — MFTECmd output
- `DS_ALPHA_EVTX.csv` — EvtxECmd output
- `DS_ALPHA_Registry.csv` — RECmd output
- `DS_ALPHA_Prefetch.csv` — PECmd output
- `DS_ALPHA_Shimcache.csv` — AppCompatCacheParser output
- `DS_ALPHA_Amcache.csv` — AmcacheParser output
- `DS_ALPHA_pslist.csv` — Volatility pslist
- `DS_ALPHA_psscan.csv` — Volatility psscan
- `DS_ALPHA_malfind.csv` — Volatility malfind
- `DS_ALPHA_netscan.csv` — Volatility netscan
- `DS_ALPHA_procedure_log.txt` — Exact attack tool sequence and timestamps

## Reconstruction

A researcher with VMware Workstation 17 can reconstruct this dataset from the procedure log in approximately 45 minutes.
