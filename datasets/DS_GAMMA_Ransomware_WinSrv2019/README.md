# DS_GAMMA — Two-Phase Ransomware and DSRM Attack (Windows Server 2019)

**Scenario:** Two-phase ransomware deployment combined with Directory Services Restore Mode (DSRM) password change for persistence.

**ICs confirmed:** IC13, IC18

**Attack tools used:** Custom ransomware payload, ntdsutil, vssadmin, wevtutil

**Windows version:** Windows Server 2019 (VMware Workstation 17)

## Contents

- `DS_GAMMA_MFT.csv` — MFTECmd output
- `DS_GAMMA_EVTX.csv` — EvtxECmd output
- `DS_GAMMA_Registry.csv` — RECmd output
- `DS_GAMMA_Prefetch.csv` — PECmd output
- `DS_GAMMA_Shimcache.csv` — AppCompatCacheParser output
- `DS_GAMMA_Amcache.csv` — AmcacheParser output
- `DS_GAMMA_procedure_log.txt` — Exact attack tool sequence and timestamps

## Reconstruction

A researcher with VMware Workstation 17 can reconstruct this dataset from the procedure log in approximately 45 minutes.
