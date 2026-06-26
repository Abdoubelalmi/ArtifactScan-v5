# DS19 — Pass-the-Hash Lateral Movement and Surgical Log Tampering (Windows Server 2019)

**Scenario:** Pass-the-hash lateral movement using Mimikatz, followed by surgical event log entry deletion (individual record removal rather than full log clear) to evade IC13's record-number gap detection.

**ICs confirmed:** IC2, IC6, IC13 (controlled only)

**Attack tools used:** Mimikatz, wevtutil, PowerShell

**Windows version:** Windows Server 2019 (VMware Workstation 17)

## Contents

- `DS19_MFT.csv` — MFTECmd output
- `DS19_EVTX.csv` — EvtxECmd output
- `DS19_Registry.csv` — RECmd output
- `DS19_Prefetch.csv` — PECmd output
- `DS19_Shimcache.csv` — AppCompatCacheParser output
- `DS19_procedure_log.txt` — Exact attack tool sequence and timestamps

## Reconstruction

A researcher with VMware Workstation 17 can reconstruct this dataset from the procedure log in approximately 45 minutes.
