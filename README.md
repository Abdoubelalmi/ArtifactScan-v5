# ArtifactScan v5.0

**Automated Detection of Anti-Forensic Activities Through Cross-Artifact Inconsistency Analysis on Windows Systems**

> Belalmi Abdessamie · Oussama Allama · Burhan Ul Islam Khan  
> ESTIN, Béjaïa, Algeria · Universiti Malaya, Kuala Lumpur, Malaysia

---

## Overview

ArtifactScan is the first open-source system that combines **formal cross-artifact logical predicates** with **unsupervised machine learning** to detect anti-forensic activity across all four Windows artifact domains simultaneously — without requiring any labelled training data.

| Metric | Value |
|---|---|
| Precision | 90.6% |
| Recall | 100% |
| F1 Score | 95.1% |
| False Positive Rate | 0.015% |
| Corpus | 402,396 artifacts · 26 datasets · Windows XP → Server 2022 |
| Triage reduction | 97.6% (analyst reviews flagged artifacts only) |
| Analysis time | 82 seconds on 84,217-artifact dataset |

### Key contributions

1. **18-class Inconsistency Taxonomy** covering all four Windows artifact domains with cross-source logical predicates mapped to MITRE ATT&CK Enterprise v14.0.
2. **Five-layer hybrid pipeline**: 57 static rules (107 calibrated weights) + 18-IC cross-artifact engine + four-layer ML engine (Isolation Forest · IC correlation · behavioural footprint · temporal burst).
3. **Empirical validation** on a labelled subset of 84,356 artifacts: F1 = 95.1%, 97.6% triage reduction, zero COVERT-class false positives.
4. **Open-source Python CLI** supporting four input modes and five output formats.

---

## Installation

```bash
git clone https://github.com/Abdoubelalmi/ArtifactScan-v5.git
cd ArtifactScan-v5
pip install -r requirements.txt
```

Python 3.9–3.12 required.

---

## Usage

```bash
# Post-mortem: EZ Tools / Autopsy / Volatility CSV exports
python main.py --mode tools --autopsy C:\Cases\Output\ --html report.html

# Post-mortem: combine tool exports and Volatility output
python main.py --mode tools --autopsy out.csv --volatility vol/ --plaso tl.csv

# Post-mortem: raw disk image (requires pytsk3)
python main.py --mode image --image disk.E01 --classify

# Live Windows monitoring (run as Administrator)
python main.py --mode live-win

# Live Linux monitoring (run as root)
sudo python main.py --mode live-linux --output live.json
```

### Input modes

| Flag | Description |
|---|---|
| `--mode tools` | EZ Tools / Autopsy / Volatility CSV exports |
| `--mode image` | Raw disk image (E01/DD/VMDK) via pytsk3 |
| `--mode both` | Combined: image + tool exports |
| `--mode live-win` | Live Windows via ETW (Administrator required) |
| `--mode live-linux` | Live Linux via eBPF (root required) |

### Output formats

| Format | Flag | Description |
|---|---|---|
| JSON report | `--json report.json` | Machine-readable full findings |
| HTML report | `--html report.html` | Interactive analyst dashboard |
| MITRE Navigator | `--navigator layer.json` | ATT&CK Navigator layer |
| IOC export | `--ioc iocs.txt` | Plain IOC list keyed by artifact + MITRE ID |
| Timeline CSV | `--timeline timeline.csv` | Chronological artifact timeline |

### Self-test

```bash
python -W ignore -m engine.selftest
# Expected: 12/12 PASS
```

---

## Architecture

```
Input Sources                    Layer 1          Layer 2         Layer 3
MFTECmd (MFT CSV)  ──┐          Normaliser   →   Static Rules →  IC Engine
EvtxECmd (EVTX CSV) ─┤          50+ aliases       57 rules        18 ICs
RECmd (Registry)  ───┤  ──────► 33-col           107 weights     4 groups
PECmd (Prefetch)  ───┤          DataFrame         7 categories    cross-artifact
AppCompat          ──┤
AmcacheParser      ──┤          Layer 4a          Layer 4b        Layer 4c
Volatility 2/3    ───┘          Composite   ───► Global    ────► ML Engine
                                Scorer           Reasoner        A·B·C·D
                                                 20 chains
                                                                     │
                                                              Layer 5 ▼
                                              JSON · HTML · MITRE · IOC · CSV
```

**Severity thresholds** (enriched score E(a)):

| Class | Range | Meaning |
|---|---|---|
| CLEAN | E < 0.30 | No anti-forensic indicators |
| OVERT | 0.30 – 0.60 | Possible but explainable anomaly |
| HIGH | 0.60 – 0.85 | Strong anti-forensic indicator |
| COVERT / CRITICAL | E ≥ 0.85 | Confirmed structural contradiction |

---

## Inconsistency Classes (18 ICs)

| IC | Group | Constraint | MITRE |
|---|---|---|---|
| IC1 | Existence | Process ⟹ disk binary | T1070.004 |
| IC2 | Trace | Shimcache ⟹ EID 4688 | T1070.001 |
| IC3 | Existence | Run key ⟹ MFT binary | T1547.001 |
| IC4 | Temporal | \|T_SI − T_FN\| < 1h (NTFS invariant) | T1070.006 |
| IC5 | Trace | SC ⟹ PF + Amcache + EID | T1070.004 |
| IC6 | Trace | USN ⟹ EVTX entries | T1070.001 |
| IC7 | Temporal | atime < crtime forbidden | T1070.006 |
| IC8 | Existence | Service reg. ⟹ EID 7045 | T1543.003 |
| IC9 | Existence | PPID ∈ pslist/psscan | T1134.004 |
| IC10 | Structural | InUse ⟹ Size > 0 | T1485 |
| IC11 | Existence | VAD DLL ⟹ LDR list | T1055.001 |
| IC12 | Existence | RWX VAD ⟹ disk binary | T1055.012 |
| IC13 | Trace | RecordNum gap, no EID 1102 | T1070.001 |
| IC14 | Existence | Amcache ⟹ Prefetch | T1070.004 |
| IC15 | Temporal | T_SI ≥ OS install date | T1070.006 |
| IC16 | Existence | Socket ⟹ disk binary | T1070.004 |
| IC17 | Structural | Extension = magic bytes | T1036.005 |
| IC18 | Temporal | Disk mtime ≤ svc reg. | T1543.003 |

---

## Datasets

The `datasets/` directory contains nine controlled evaluation scenarios produced inside VMware Workstation 17 VMs running Windows 7 SP1 through Windows Server 2019. Each subdirectory holds the raw EZ Tools / Volatility CSV exports and an attack procedure log.

| Directory | Scenario | Windows Version |
|---|---|---|
| `DS_ALPHA_APT_Domain_Win10/` | APT domain compromise (Cobalt Strike, PPID spoofing, surgical EVTX deletion) | Windows 10 22H2 |
| `DS_BETA_Linux_Win10/` | Silent service persistence and bulk timestomping | Windows 10 22H2 |
| `DS_GAMMA_Ransomware_WinSrv2019/` | Two-phase ransomware and DSRM attack | Windows Server 2019 |
| `DS_OMEGA_Full_Demo/` | Full 18-IC demonstration scenario | Windows Server 2019 |
| `DS18_AccessibilityBackdoor_Win7/` | Accessibility backdoor, silent service install, and timestomping | Windows 7 SP1 |
| `DS19_PassTheHash_WinSrv2019/` | Pass-the-hash lateral movement and surgical log tampering | Windows Server 2019 |
| `DS20_C2Injection_WinXP/` | Process injection with active C2 (second IC16 confirmation) | Windows XP SP3 |
| `DS21_APTDestruction_Win10/` | Multi-stage APT exfiltration and evidence wipe | Windows 10 |
| `DS22_MacroExploit_Win10/` | Macro exploit, process injection, and PPID spoofing | Windows 10 |

The `synthetic_datasets/` directory contains generated datasets used during development for pipeline testing (DS19–DS31).

---

## Reproducibility

```bash
# Run self-test suite (12/12 PASS on Python 3.9–3.12)
python -W ignore -m engine.selftest

# Required tools for artifact extraction:
# - EZ Tools  https://ericzimmerman.github.io
# - Volatility 2 or 3  https://www.volatilityfoundation.org
```

The 17 public datasets are drawn from:
- [Digital Corpora](https://digitalcorpora.org)
- [CyberDefenders](https://cyberdefenders.org)
- [Ali Hadi DFIR Challenges](https://ashemery.com/dfir.html)
- [NIST CFReDS](https://cfreds.nist.gov)

---

## Citation

```bibtex
@article{belalmi2026artifactscan,
  title   = {ArtifactScan: Automated Detection of Anti-Forensic Activities Through
             Cross-Artifact Inconsistency Analysis on Windows Systems},
  author  = {Belalmi, Abdessamie and Allama, Oussama and Khan, Burhan Ul Islam},
  journal = {Preprint submitted to Elsevier},
  year    = {2026}
}
```

---

## License

MIT License — see [LICENSE](LICENSE) for details.
