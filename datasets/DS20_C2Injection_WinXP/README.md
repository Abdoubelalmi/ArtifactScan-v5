# DS20 — Process Injection with Active C2 (Windows XP SP3)

**Scenario:** Process injection with an active command-and-control socket from a deleted originating binary. This dataset provides the second independent confirmation of IC16 (Socket ⟹ disk binary), separate from DS_OMEGA.

**ICs confirmed:** IC1, IC9, IC12, IC16

**Attack tools used:** Metasploit Meterpreter, custom injector

**Windows version:** Windows XP SP3 (VMware Workstation 17)

## Contents

- `DS20_MFT.csv` — MFTECmd output
- `DS20_EVTX.csv` — EvtxECmd output (EVT format for XP)
- `DS20_Registry.csv` — RECmd output
- `DS20_pslist.csv` — Volatility pslist
- `DS20_psscan.csv` — Volatility psscan
- `DS20_malfind.csv` — Volatility malfind
- `DS20_netscan.csv` — Volatility netscan
- `DS20_procedure_log.txt` — Exact attack tool sequence and timestamps

## Note on IC16

IC16 requires a memory capture precisely when an active C2 socket coexists with a deleted originating binary. This narrow timing window is documented in the procedure log.

## Reconstruction

A researcher with VMware Workstation 17 can reconstruct this dataset from the procedure log in approximately 45 minutes.
