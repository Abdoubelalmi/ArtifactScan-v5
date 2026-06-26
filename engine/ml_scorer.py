"""
engine/ml_scorer.py
ArtifactScan v4.0 — Integrated ML Detection Engine

Design philosophy:
  Rule-based detection catches KNOWN patterns. ML catches UNKNOWN ones.
  Both feed the same confidence score — they are additive, not competing.

Architecture:
  The ML engine runs AFTER the IC engine and reads its findings.
  It never duplicates IC work. It adds what rules cannot do:

  LAYER A — Cross-IC Correlation Amplifier
    When N independent IC classes fire on the same subject,
    confidence is multiplied, not just summed.
    Rationale: evading N independent artifact sources simultaneously
    is exponentially harder than evading any single one.
    This makes precision attackers who bypass individual ICs
    still detectable through their collective footprint.

  LAYER B — Behavioral Footprint Anomaly
    Every legitimately executed Windows binary leaves a predictable
    artifact sequence: shimcache → prefetch → Event 4688 → amcache.
    Gaps in this sequence that IC engine cannot flag (because no single
    IC fires when SI=FN exactly) are caught here via weighted absence scoring.
    Covers LOLBAS, living-off-the-land, precision timestomping.

  LAYER C — Temporal Burst Detector
    Anti-forensic cleanup scripts run in tight bursts.
    Legitimate Windows activity distributes modifications over time.
    Detects N artifact modifications within W seconds as anomalous.
    Not caught by any IC because IC engine is cross-source, not temporal.

  LAYER D — Per-Artifact Score Enrichment
    Takes all findings from A+B+C+IC+rules and computes a final
    enriched_score per artifact. This is what the reporter and HTML
    output use — one number that incorporates everything.

Output contract:
  run_ml_analysis(df, ic_findings, threshold) → AnalysisResult
  AnalysisResult.to_dict() → serializable report dict
  AnalysisResult.enriched_scores → {filename: float} for reporter

Integration:
  main.py calls this ONCE after IC engine and global reasoner.
  Output flows into generate_report() → HTML/JSON report.
  No circular calls. No repeated work.
"""

import re
import pandas as pd
import numpy as np
from dataclasses import dataclass, field, asdict
from typing import Optional


# ── Shared helpers (avoid duplicating IC engine helpers) ─────────────────────

def _norm(s: str) -> str:
    if not s or not isinstance(s, str):
        return ""
    return s.lower().replace("\\", "/").strip()


def _fname(s: str) -> str:
    n = _norm(s)
    return n.split("/")[-1] if "/" in n else n


def _src(df: pd.DataFrame, pattern: str) -> pd.DataFrame:
    if df.empty or "source" not in df.columns:
        return pd.DataFrame()
    return df[df["source"].fillna("").str.contains(
        pattern, case=False, regex=True, na=False
    )].copy()


# Executables that are always present in shimcache on clean Windows systems.
# Absence of prefetch/event log for these is NORMAL, not suspicious.
ALWAYS_PRESENT = {
    "ntoskrnl.exe", "ntdll.dll", "kernel32.dll", "kernelbase.dll",
    "user32.dll", "advapi32.dll", "rpcrt4.dll", "sechost.dll",
    "svchost.exe", "lsass.exe", "services.exe", "csrss.exe",
    "wininit.exe", "winlogon.exe", "smss.exe", "spoolsv.exe",
    "explorer.exe", "dwm.exe", "sihost.exe", "taskhostw.exe",
    "conhost.exe", "runtimebroker.exe",
    "cmd.exe", "powershell.exe", "notepad.exe", "calc.exe",
    "mspaint.exe", "regedit.exe", "taskmgr.exe", "mmc.exe",
    "chrome.exe", "firefox.exe", "msedge.exe",
}

SUSPICIOUS_DIRS = ("temp", "tmp", "appdata/roaming", "appdata/local/temp",
                   "public", "downloads", "recycle", "perflogs")


# ── Data structures ───────────────────────────────────────────────────────────

@dataclass
class MLFinding:
    """One ML detection result, directly comparable to an IC finding."""
    ml_type:     str    # CORRELATION | BEHAVIORAL | TEMPORAL_BURST
    subject:     str    # filename, process, or timestamp window
    score:       float  # 0.0–1.0 calibrated confidence
    mitre_id:    str    # best-fit MITRE technique
    mitre_name:  str
    severity:    str    # CRITICAL / HIGH / MEDIUM
    explanation: str    # plain English for the analyst
    evidence:    dict   # supporting structured data


@dataclass
class AnalysisResult:
    """Complete output of run_ml_analysis, ready for reporter."""
    correlation:     list = field(default_factory=list)  # list[dict]
    behavioral:      list = field(default_factory=list)
    temporal_burst:  list = field(default_factory=list)
    enriched_scores: dict = field(default_factory=dict)  # filename → final_score
    summary: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "correlation":      self.correlation,
            "behavioral":       self.behavioral,
            "temporal_burst":   self.temporal_burst,
            "enriched_scores":  self.enriched_scores,
            "summary":          self.summary,
        }


# ── Layer A: Cross-IC Correlation Amplifier ──────────────────────────────────

def _cross_ic_correlation(ic_findings: list) -> tuple[list, dict]:
    """
    Group IC findings by subject. When N ICs from M independent groups
    fire on the same subject, compute an amplified combined confidence.

    Formula:
      base  = mean(confidence_i for all ICs on subject)
      boost = (n_ics - 1) × 0.05 + (n_groups - 1) × 0.08
      score = min(0.99, base + boost)

    The boost is additive to keep calibration interpretable.
    Groups covered: TEMPORAL, EXISTENCE, TRACE, STRUCTURAL.
    Crossing group boundaries is what makes this powerful:
    an attacker who simultaneously evades TEMPORAL and EXISTENCE checks
    is effectively impossible to explain as coincidence.
    """
    if not ic_findings:
        return [], {}

    # Build subject → IC list mapping
    by_subject: dict = {}
    for ic in ic_findings:
        subj  = ic.get("subject", "") if isinstance(ic, dict) else getattr(ic, "subject", "")
        ic_id = ic.get("ic_id", "")  if isinstance(ic, dict) else getattr(ic, "ic_id", "")
        conf  = ic.get("confidence", 0.7) if isinstance(ic, dict) else getattr(ic, "confidence", 0.7)
        grp   = ic.get("group", "")  if isinstance(ic, dict) else getattr(ic, "group", "")
        if not subj:
            continue
        by_subject.setdefault(subj, []).append(
            {"ic_id": ic_id, "confidence": float(conf), "group": grp}
        )

    findings = []
    enriched = {}

    for subj, ics in by_subject.items():
        n       = len(ics)
        groups  = {ic["group"] for ic in ics if ic["group"]}
        n_grp   = len(groups)
        mean_c  = sum(ic["confidence"] for ic in ics) / n

        # Only populate enriched (and emit findings) when N >= 2 independent ICs
        # confirm the same subject. A single IC should not get a correlation boost —
        # correlation by definition requires multiple independent signals agreeing.
        if n >= 2:
            # Compute score inside the block — only meaningful when n >= 2
            boost = (n - 1) * 0.05 + (n_grp - 1) * 0.08
            score = round(min(0.99, mean_c + boost), 3)
            enriched[subj] = score

            ic_ids = sorted({ic["ic_id"] for ic in ics})
            sev    = "CRITICAL" if score >= 0.90 else "HIGH" if score >= 0.75 else "MEDIUM"
            findings.append(MLFinding(
                ml_type    = "CORRELATION",
                subject    = subj,
                score      = score,
                mitre_id   = "T1070",
                mitre_name = "Indicator Removal",
                severity   = sev,
                explanation = (
                    f"{n} independent IC class(es) [{', '.join(ic_ids)}] across "
                    f"{n_grp} artifact domain(s) ({', '.join(sorted(groups))}) "
                    f"all point to '{subj}'. "
                    f"Evading {n} independent sources simultaneously requires "
                    f"coordinated manipulation across {n} forensic artifact types."
                ),
                evidence={
                    "ic_ids":        ic_ids,
                    "n_ics":         n,
                    "n_groups":      n_grp,
                    "groups":        sorted(groups),
                    "base_conf":     round(mean_c, 3),
                    "boost":         round(boost, 3),
                    "final_score":   score,
                }
            ))

    findings.sort(key=lambda f: -f.score)
    return findings, enriched


# ── Layer B: Behavioral Footprint Anomaly ────────────────────────────────────

# Weighted penalty for each missing artifact source.
# Weights reflect empirical reliability of each source:
#   - Event 4688 is the strongest: auditing must be disabled or logs cleared
#   - MFT entry missing means binary was deleted after execution
#   - Prefetch missing: deleted or execution < 10s (very short runs)
#   - Amcache missing: manually wiped or Amcache never updated
# Each weight is the added suspicion for that absence given shimcache hit.
_BEHAV_WEIGHTS = {
    "no_event_4688": 0.38,  # no process creation event
    "no_mft_live":   0.42,  # binary deleted from disk
    "no_prefetch":   0.32,  # no prefetch file
    "no_amcache":    0.28,  # no amcache entry
    "suspicious_dir": 0.18, # executed from Temp/AppData/Public/Downloads
    "single_run":    0.08,  # RunCount = 1 (run-and-hide pattern)
}


def _behavioral_footprint(df: pd.DataFrame) -> list:
    """
    For each executable in shimcache, score the gap between its
    expected artifact footprint and what actually exists.

    Does NOT re-run IC5 logic. IC5 fires when ALL sources are absent.
    This fires when SOME sources are absent — catching partial cleanup
    that IC5 misses. The two are complementary:
      IC5 = total wipe (high confidence)
      BEHAVIORAL = partial wipe / LOLBAS (medium-high confidence)

    Also catches precision timestomping:
      Attacker sets SI=FN exactly → IC4 silent
      But binary is still in suspicious dir with no prefetch → BEHAVIORAL fires
    """
    shim = _src(df, r"shimcache|appcompat|volatility_shimcache")
    if shim.empty:
        return []

    pf_fns    = _build_fname_set(df, r"prefetch|pecmd|volatility_prefetch", strip_pf=True)
    amc_fns   = _build_fname_set(df, r"amcache|volatility_amcache")
    mft_live  = _build_fname_set(df, r"mft|autopsy|mftecmd", live_only=True)
    evt_4688  = _build_event_4688(df)

    findings = []

    # Vectorized: extract normalized filenames from shimcache rows
    shim = shim.copy()
    path_col = "path" if "path" in shim.columns else "filename" if "filename" in shim.columns else None
    fn_col   = "filename" if "filename" in shim.columns else "path" if "path" in shim.columns else None
    if path_col is None and fn_col is None:
        return []

    raw_paths = (
        shim[fn_col].fillna("").where(shim[fn_col].fillna("") != "",
        shim[path_col].fillna("") if path_col else "")
        .str.lower().str.replace("\\", "/", regex=False).str.strip()
    ) if fn_col else shim[path_col].fillna("").str.lower().str.replace("\\", "/", regex=False).str.strip()

    shim["_raw_path"] = raw_paths
    shim["_fn"]       = raw_paths.str.split("/").str[-1]
    shim["_in_susp"]  = raw_paths.apply(lambda p: any(d in p for d in SUSPICIOUS_DIRS))

    run_counts = shim["run_count"].fillna(0) if "run_count" in shim.columns else pd.Series(0, index=shim.index)

    for _, row in shim.iterrows():
        fn       = row["_fn"]
        raw_path = row["_raw_path"]
        in_susp  = bool(row["_in_susp"])

        if not fn or not fn.endswith(".exe"):
            continue
        if fn in ALWAYS_PRESENT:
            continue

        absent = []
        score  = 0.0

        if fn not in evt_4688:
            score += _BEHAV_WEIGHTS["no_event_4688"]
            absent.append("Event 4688")
        if fn not in mft_live:
            score += _BEHAV_WEIGHTS["no_mft_live"]
            absent.append("MFT live entry")
        if fn not in pf_fns:
            score += _BEHAV_WEIGHTS["no_prefetch"]
            absent.append("Prefetch (.pf)")
        if fn not in amc_fns:
            score += _BEHAV_WEIGHTS["no_amcache"]
            absent.append("Amcache")

        if not absent:
            continue

        if in_susp:
            score += _BEHAV_WEIGHTS["suspicious_dir"]

        try:
            rc = row.get("run_count")
            if rc is not None and int(float(rc)) == 1:
                score += _BEHAV_WEIGHTS["single_run"]
        except (ValueError, TypeError):
            pass

        score = round(min(0.97, score), 3)
        if score < 0.30:
            continue

        n_absent = len(absent)
        sev   = "HIGH" if n_absent >= 3 or in_susp else "MEDIUM"
        mitre = "T1070.004" if "MFT live entry" in absent else "T1070.001"

        findings.append(MLFinding(
            ml_type    = "BEHAVIORAL",
            subject    = fn,
            score      = score,
            mitre_id   = mitre,
            mitre_name = ("Indicator Removal: File Deletion"
                          if "MFT live entry" in absent
                          else "Indicator Removal: Clear Windows Event Logs"),
            severity   = sev,
            explanation=(
                f"'{fn}' executed (shimcache hit) but missing from "
                f"{n_absent} expected source(s): {', '.join(absent)}. "
                f"{'Executed from suspicious path. ' if in_susp else ''}"
                f"Full legitimate execution always produces: "
                f"shimcache + prefetch + Event 4688 + amcache."
            ),
            evidence={
                "filename":          fn,
                "path":              raw_path,
                "absent_sources":    absent,
                "n_absent":          n_absent,
                "in_suspicious_path": in_susp,
                "behavioral_score":  score,
            }
        ))

    findings.sort(key=lambda f: -f.score)
    return findings


def _build_fname_set(
    df: pd.DataFrame,
    source_pattern: str,
    strip_pf: bool = False,
    live_only: bool = False,
) -> set:
    """
    Build a set of normalized filenames from rows matching source_pattern.
    Fully vectorized — no row-by-row Python loop.
    """
    sub = _src(df, source_pattern)
    if sub.empty:
        return set()
    if live_only and "is_deleted" in sub.columns:
        sub = sub[~sub["is_deleted"].fillna(False).astype(bool)]
    if sub.empty:
        return set()

    # Prefer 'filename', fall back to 'path'; vectorized string ops
    fn_col = (
        sub["filename"].fillna("") if "filename" in sub.columns
        else pd.Series("", index=sub.index)
    )
    path_col = (
        sub["path"].fillna("") if "path" in sub.columns
        else pd.Series("", index=sub.index)
    )
    raw = fn_col.where(fn_col != "", path_col)                 .str.lower().str.replace("\\", "/", regex=False).str.strip()                 .str.split("/").str[-1]  # take basename

    if strip_pf:
        is_pf  = raw.str.endswith(".pf")
        # .pf rows: strip suffix and hash
        raw_pf = raw.str[:-3].str.replace(r"-[A-F0-9]{8}$", "", regex=True).str.lower()
        raw    = raw.where(~is_pf, raw_pf)
        # non-.pf rows stay as-is

    return set(raw[raw != ""].tolist())


def _build_event_4688(df: pd.DataFrame) -> set:
    """Extract process names seen in Event ID 4688 (process creation) records.

    Handles both integer and string event_id values defensively.
    """
    evtlog = _src(df, r"evtx|event_log|security|system|plaso|evtxecmd")
    result = set()
    for _, row in evtlog.iterrows():
        eid  = row.get("event_id")
        desc = str(row.get("description", "") or "")
        # Normalize event_id: compare as string to handle int/str/float
        try:
            eid_str = str(int(float(eid))) if eid is not None else ""
        except (ValueError, TypeError):
            eid_str = str(eid) if eid is not None else ""
        is_4688 = (eid_str == "4688" or "4688" in desc or "process creation" in desc.lower())
        if is_4688:
            for m in re.findall(r"([a-z0-9_\-]+\.exe)", desc.lower()):
                result.add(m)
    return result


# ── Layer C: Temporal Burst Detector ─────────────────────────────────────────

def _temporal_burst(
    df: pd.DataFrame,
    window_sec:  int = 60,
    min_size:    int = 8,
    min_span_ms: int = 500,
) -> list:
    """
    Detect artifact modification bursts: N distinct events within W seconds.

    Anti-forensic cleanup tools and wiper scripts modify many artifacts in
    rapid succession. Legitimate Windows file system activity distributes
    modifications over minutes and hours.

    CRITICAL FALSE-POSITIVE GUARD:
    Forensic export tools (Autopsy, EZ Tools, Plaso) write ALL artifact records
    with the same export timestamp — producing hundreds of records with identical
    timestamps. This is NOT a cleanup burst. We require:
      1. min_span_ms >= 500ms: the burst must span at least 500 milliseconds,
         filtering out exports where all timestamps are the EXACT same second.
      2. Source diversity: burst must cover >= 2 distinct source types, since
         a single-source burst (all "mftecmd") = export artifact, not an attack.
      3. min_size >= 8: small clusters are too common in normal activity.

    Does NOT duplicate IC6 (Timeline Gap). IC6 detects absence of events.
    This detects sudden presence of many events — the cleanup spike itself.

    Scoring:
      density = count / span_seconds
      score   = min(0.95, 0.45 + 0.04 × count + 0.06 × density)
    """
    ts_col = next(
        (c for c in ("si_modified", "modified", "created") if c in df.columns),
        None,
    )
    if ts_col is None or df.empty:
        return []

    # Keep only rows that also have a source so we can check diversity
    work = df[[ts_col, "source"]].copy() if "source" in df.columns else df[[ts_col]].copy()
    work["_ts"] = pd.to_datetime(work[ts_col], utc=True, errors="coerce")
    work = work.dropna(subset=["_ts"])
    # Remove epoch-zero artifacts: timestamps before 1990 are failed parses
    # (NaT that survived coerce, or zero-filled Change Time from FAT32 exports)
    work = work[work["_ts"].dt.year >= 1990]
    if len(work) < min_size:
        return []

    work = work.sort_values("_ts").reset_index(drop=True)
    ts_ns  = work["_ts"].values.astype("int64")
    srcs   = work["source"].values if "source" in work.columns else None

    window_ns    = window_sec * 1_000_000_000
    min_span_ns  = min_span_ms * 1_000_000    # 500ms guard
    findings     = []
    i            = 0
    last_cluster_end = -1

    while i < len(ts_ns):
        window_end = ts_ns[i] + window_ns
        mask       = (ts_ns >= ts_ns[i]) & (ts_ns <= window_end)
        count      = int(mask.sum())

        if count >= min_size and ts_ns[i] > last_cluster_end:
            cluster_vals = ts_ns[mask]
            span_ns  = int(cluster_vals[-1] - cluster_vals[0])
            span_s   = max(1, span_ns // 1_000_000_000)

            # ── GUARD 1: require real time spread, not export artifacts ──────
            if span_ns < min_span_ns:
                i += count
                continue

            # ── GUARD 2: require cross-source diversity ───────────────────────
            if srcs is not None:
                cluster_srcs = srcs[mask]
                unique_srcs  = len(set(cluster_srcs))
                if unique_srcs < 2:
                    i += count
                    continue

            density  = round(count / span_s, 3)
            score    = round(min(0.95, 0.45 + 0.04 * count + 0.06 * density), 3)
            # Use the actual pandas Timestamp from work, not reconstructed from int64
            start_ts = work["_ts"].iloc[i]
            if not hasattr(start_ts, 'strftime'):
                start_ts = pd.Timestamp(int(ts_ns[i]), unit="ns", tz="UTC")
            # Sanity check: burst start must be in plausible forensic range (1995-2030)
            if start_ts.year < 1995 or start_ts.year > 2035:
                i += count
                continue
            sev      = "HIGH" if score >= 0.75 else "MEDIUM"

            findings.append(MLFinding(
                ml_type    = "TEMPORAL_BURST",
                subject    = start_ts.strftime("%Y-%m-%d %H:%M:%S UTC"),
                score      = score,
                mitre_id   = "T1070",
                mitre_name = "Indicator Removal",
                severity   = sev,
                explanation=(
                    f"{count} cross-source artifact modifications in {span_s}s "
                    f"({start_ts.strftime('%Y-%m-%d %H:%M:%S UTC')}), "
                    f"density {density:.1f}/s across "
                    f"{unique_srcs if srcs is not None else '?'} artifact source(s). "
                    f"Legitimate activity distributes modifications over minutes. "
                    f"This tight cross-source burst indicates scripted cleanup or a wiper tool."
                ),
                evidence={
                    "burst_start":    str(start_ts),
                    "artifact_count": count,
                    "span_seconds":   span_s,
                    "density_per_s":  density,
                    "unique_sources": int(unique_srcs) if srcs is not None else 1,
                    "score":          score,
                },
            ))
            last_cluster_end = int(cluster_vals[-1])
            i += count
        else:
            i += 1

    findings.sort(key=lambda f: -f.score)
    return findings


# ── Layer D: Per-artifact score enrichment ───────────────────────────────────

def _enrich_artifact_scores(
    df: pd.DataFrame,
    ic_findings:       list,
    corr_enriched:     dict,
    behav_findings:    list,
    temporal_findings: list,
) -> dict:
    """
    Vectorized enrichment: combines rule+IF score with IC correlation,
    behavioral footprint, IC single-hit boost, and temporal burst signals.

    Formula per artifact:
      enriched = min(0.99, base + ic_boost + 0.30×corr_mult + 0.25×behav + 0.15×temporal)

    Where:
      ic_boost     = 0.15 × max_IC_confidence for subject (any single IC firing)
      corr_mult    = correlation amplifier from N≥2 ICs (from _cross_ic_correlation)
                     applied as additive: 0.30 × corr_enriched_score
      behav        = behavioral footprint score from _behavioral_footprint
      temporal     = burst score for artifacts inside a detected burst window

    Layer collaboration:
      - IC engine fires on definite cross-source contradictions (rule-based)
      - ML behavioral catches partial-wipe cases IC engine misses (statistical)
      - ML correlation amplifies when N ICs agree on same subject
      - ML temporal catches burst patterns that span across all artifact types
      All four signals are additive, giving a single enriched_score per artifact.

    Uses pandas map/vectorized ops — O(n) not O(n²).
    """
    if "filename" not in df.columns or "anomaly_score" not in df.columns:
        return {}

    fn_series = df["filename"].fillna("").astype(str)
    base      = df["anomaly_score"].fillna(0.0).astype(float)

    # ── IC single-hit boost ───────────────────────────────────────────────────
    # Even when only one IC fires on a subject, that IC's confidence should
    # slightly boost the artifact score. This bridges IC engine → ML layer.
    # Use pid-qualified subject when PID is available to avoid boosting all
    # instances of a common process name (e.g. svchost.exe) when only one PID
    # has an IC finding.
    ic_conf_map: dict = {}
    for ic in ic_findings:
        subj = ic.get("subject", "") if isinstance(ic, dict) else getattr(ic, "subject", "")
        conf = ic.get("confidence", 0.7) if isinstance(ic, dict) else getattr(ic, "confidence", 0.7)
        ev   = ic.get("evidence", {}) if isinstance(ic, dict) else getattr(ic, "evidence", {})
        pid  = ev.get("pid") if ev else None
        # Build pid-qualified key when PID is known
        key = f"{subj}|{pid}" if pid else subj
        if key and (key not in ic_conf_map or float(conf) > ic_conf_map[key]):
            ic_conf_map[key] = float(conf)
        # Also store by plain subject for non-pid cross-referencing
        if subj and (subj not in ic_conf_map or float(conf) > ic_conf_map[subj]):
            # Only store plain subject if NOT a common process name to avoid
            # boosting all instances. Flag common names.
            MULTI_INSTANCE = {"svchost.exe","dllhost.exe","chrome.exe","iexplore.exe",
                              "conhost.exe","taskhostw.exe","rundll32.exe"}
            if subj.lower() not in MULTI_INSTANCE:
                ic_conf_map[subj] = float(conf)

    # Build per-row IC boost using pid-qualified lookup where possible
    def _ic_boost_for_row(row):
        fn  = str(row.get("filename","") or "")
        pid = row.get("pid")
        if pid:
            key = f"{fn}|{pid}"
            if key in ic_conf_map:
                return 0.15 * ic_conf_map[key]
        return 0.15 * ic_conf_map.get(fn, 0.0)

    if "pid" in df.columns:
        ic_boost = df.apply(_ic_boost_for_row, axis=1).fillna(0.0)
    else:
        ic_s     = pd.Series(ic_conf_map)
        ic_boost = 0.15 * fn_series.map(ic_s).fillna(0.0)

    # ── Correlation boost (N≥2 ICs only) ─────────────────────────────────────
    # corr_enriched is only populated for subjects with ≥2 independent ICs
    # (enforced in _cross_ic_correlation). Apply full 0.30 weight.
    corr_s    = pd.Series(corr_enriched) if corr_enriched else pd.Series(dtype=float)
    corr_boost = 0.30 * fn_series.map(corr_s).fillna(0.0)

    # ── Behavioral footprint boost ────────────────────────────────────────────
    behav_s     = pd.Series({f.subject: f.score for f in behav_findings}) if behav_findings else pd.Series(dtype=float)
    behav_boost = 0.25 * fn_series.map(behav_s).fillna(0.0)

    # ── Temporal burst boost ──────────────────────────────────────────────────
    # When a burst is confirmed, ALL rows whose timestamp falls within the burst
    # window are boosted. The weight is 0.60 (not 0.15) because a confirmed burst
    # is a strong finding — 30 cross-source modifications in 8s is not legitimate.
    # 0 + 0.60 × 0.95 = 0.57 > default threshold of 0.5.
    # For rows that already have rule hits (base > 0), the boost adds on top.
    temporal_boost = pd.Series(0.0, index=df.index)
    if temporal_findings:
        burst_windows = []
        for tf in temporal_findings:
            try:
                bstart = pd.Timestamp(tf.evidence["burst_start"], tz="UTC")
                span_s = tf.evidence["span_seconds"]
                burst_windows.append(
                    (bstart.value,
                     (bstart + pd.Timedelta(seconds=max(span_s, 60))).value,
                     tf.score)
                )
            except (KeyError, Exception):
                pass

        if burst_windows:
            ts_col = next(
                (c for c in ("si_modified", "modified", "created") if c in df.columns),
                None,
            )
            if ts_col:
                ts_ns = pd.to_datetime(df[ts_col], utc=True, errors="coerce").values.astype("int64")
                for bstart_ns, bend_ns, bscore in burst_windows:
                    in_burst = pd.Series(
                        (ts_ns >= bstart_ns) & (ts_ns <= bend_ns),
                        index=df.index,
                    )
                    # Vectorized: set burst-window rows to max(existing, 0.60*score)
                    burst_contribution = 0.60 * bscore
                    temporal_boost = temporal_boost.copy()
                    temporal_boost[in_burst] = temporal_boost[in_burst].clip(lower=burst_contribution)

    # ── IC6 window-based score propagation ────────────────────────────────────
    # IC6 detects a TIME WINDOW where USN is active but event log is silent.
    # Its subject is a time window string, not a filename — so no rows get
    # enriched from the ic_boost path above.
    #
    # IMPORTANT: Only propagate IC6 boost to files that ALSO have at least one
    # static rule hit (rule_score > 0). Without this gate, IC6 will boost ALL
    # files in the time window — which on a clean Windows XP image means ALL
    # 1997-1998 system files (compiled before the OS was installed).
    # The gate ensures IC6 amplifies existing suspicion but does not create it.
    ic6_boost = pd.Series(0.0, index=df.index)
    ic6_findings_list = [ic for ic in ic_findings if (ic.get("ic_id") if isinstance(ic,dict) else getattr(ic,"ic_id","")) == "IC6"]
    if ic6_findings_list:
        # Build rule_fired mask: True where at least one static rule fired
        if "rule_flags" in df.columns:
            rule_fired_mask = df["rule_flags"].apply(lambda x: len(x) > 0 if isinstance(x, list) else False)
        else:
            rule_fired_mask = pd.Series(False, index=df.index)

        ts_col = next(
            (c for c in ("si_modified", "modified", "created") if c in df.columns),
            None,
        )
        if ts_col:
            ts_ser = pd.to_datetime(df[ts_col], utc=True, errors="coerce")
            for ic6 in ic6_findings_list:
                subj = ic6.get("subject", "")
                conf = float(ic6.get("confidence", 0.80))
                # Parse window from subject string "YYYY-MM-DD HH:MM:SS UTC – YYYY..."
                try:
                    parts = subj.split(" – ")
                    wstart = pd.Timestamp(parts[0].strip(), tz="UTC")
                    wend   = pd.Timestamp(parts[1].strip(), tz="UTC")
                    # Only boost files in the window that ALSO have a rule hit
                    in_window = (ts_ser >= wstart) & (ts_ser <= wend) & rule_fired_mask
                    ic6_boost[in_window] = ic6_boost[in_window].apply(
                        lambda x: max(float(x), conf * 0.70)
                    )
                except Exception:
                    pass

    # Gate: IC boost only applies when the row ALSO has a static rule hit.
    # This prevents IC4 (which fires on many XP/installed-software files) from
    # boosting 300+ files to 0.9+ scores when those files have no rule evidence.
    # Without this gate, high IC count → high contamination → mass FP via IF+enrichment.
    if "rule_flags" in df.columns:
        rule_fired_for_ic = df["rule_flags"].apply(lambda x: len(x) > 0 if isinstance(x, list) else False)
    else:
        rule_fired_for_ic = pd.Series(False, index=df.index)
    ic_boost = ic_boost * rule_fired_for_ic.astype(float)

    final = (base + ic_boost + corr_boost + behav_boost + temporal_boost + ic6_boost).clip(upper=0.99).round(4)

    # Return the maximum enriched score per filename.
    #
    # CRITICAL: Do NOT use mask=(final > base) to filter rows.
    # When a row's base score is already near the 0.99 ceiling (e.g. 0.994 from
    # IsolationForest + heavy rule hits), clipping to 0.99 makes final=0.99 which
    # is LESS than base=0.994, so (final > base) = False → the best row gets excluded
    # and only the low-base rows (e.g. a shimcache row with base=0.0) survive.
    # This makes the enriched score LOWER than the base score for the worst case.
    #
    # Fix: include ALL rows for any filename that had at least one boost signal,
    # then take the max. A row with no boosts has final==base, so groupby-max
    # naturally returns the base score for it — harmless.
    has_boost = (ic_boost + corr_boost + behav_boost + temporal_boost + ic6_boost) > 1e-6
    active    = has_boost & (fn_series != "")
    if not active.any():
        return {}

    # Multi-instance processes: if 'pid' column is available, store per (filename,pid)
    # key so that a malicious svchost.exe PID=3300 does not boost all 37 svchost rows.
    pid_series = df.get("pid", pd.Series(dtype=object)) if "pid" in df.columns else pd.Series(dtype=object)
    MULTI_INST = {"svchost.exe","dllhost.exe","chrome.exe","iexplore.exe",
                  "conhost.exe","taskhostw.exe","rundll32.exe"}

    result: dict = {}
    for idx in df.index[active]:
        fn      = fn_series.iloc[idx] if idx < len(fn_series) else ""
        base_v  = float(base.iloc[idx]) if idx < len(base) else 0.0
        final_v = float(final.iloc[idx]) if idx < len(final) else base_v
        best    = max(base_v, final_v)
        # Use pid-qualified key for multi-instance processes
        pid_v = None
        if not pid_series.empty and idx < len(pid_series):
            try: pid_v = int(float(pid_series.iloc[idx]))
            except Exception: pass
        if pid_v and fn.lower() in MULTI_INST:
            key = f"{fn}|{pid_v}"
        else:
            key = fn
        if key not in result or best > result[key]:
            result[key] = round(best, 4)
        # Also store plain filename key for non-memory/non-pid sources
        if pid_v and fn.lower() in MULTI_INST:
            pass  # Don't propagate to plain key for multi-instance
        else:
            if fn not in result or best > result.get(fn, 0):
                result[fn] = round(best, 4)

    # Also build per-row index → score dict for precise application
    # This avoids the filename-collision problem entirely
    index_scores: dict = {}
    for idx in df.index[active]:
        fn      = fn_series.iloc[idx] if idx < len(fn_series) else ""
        base_v  = float(base.iloc[idx]) if idx < len(base) else 0.0
        final_v = float(final.iloc[idx]) if idx < len(final) else base_v
        best    = max(base_v, final_v)
        index_scores[idx] = round(best, 4)
    result["__index_scores__"] = index_scores

    return result


# ── Public API ────────────────────────────────────────────────────────────────

def apply_enriched_scores(df: pd.DataFrame, enriched_scores: dict) -> pd.Series:
    """Apply enriched scores to df rows, using per-index lookup when available.

    This is the canonical way to apply ML enrichment — it uses the
    per-row index scores to avoid the filename-collision problem where
    all svchost.exe rows (clean + malicious) get the same score.

    Args:
        df: The artifact DataFrame
        enriched_scores: Dict returned by _enrich_artifact_scores (via run_ml_analysis)

    Returns:
        pd.Series of enriched scores aligned to df.index
    """
    if not enriched_scores:
        return df["anomaly_score"].copy() if "anomaly_score" in df.columns else pd.Series(0.0, index=df.index)

    index_scores = enriched_scores.get("__index_scores__", {})
    result = pd.Series(0.0, index=df.index)

    for idx in df.index:
        base = float(df.loc[idx, "anomaly_score"]) if "anomaly_score" in df.columns else 0.0
        # Prefer per-index score (precise, no collision)
        if idx in index_scores:
            result[idx] = max(base, index_scores[idx])
        else:
            # Fallback: pid-qualified then plain filename
            fn  = str(df.loc[idx].get("filename", "") or "")
            pid = df.loc[idx].get("pid")
            if pid is not None:
                try:
                    key = f"{fn}|{int(float(pid))}"
                    if key in enriched_scores:
                        result[idx] = max(base, enriched_scores[key])
                        continue
                except Exception:
                    pass
            result[idx] = max(base, enriched_scores.get(fn, base))

    return result

def run_ml_analysis(
    df:          pd.DataFrame,
    ic_findings: list,
    threshold:   float = 0.30,
) -> AnalysisResult:
    """
    Run all ML detection layers and return a unified AnalysisResult.

    Call order in main.py:
      ic_findings = run_inconsistency_engine(df)       ← IC engine first
      verdicts    = run_global_reasoner(ic_findings)   ← chain reasoning second
      ml_result   = run_ml_analysis(df, ic_findings)   ← ML third (uses IC output)
      report      = generate_report(df, ..., ml=ml_result)  ← report last

    Args:
      df:          Unified artifact DataFrame (after normalizer + rules + scorer)
      ic_findings: Output of run_inconsistency_engine() — list of Inconsistency objects
      threshold:   Minimum score to include in filtered output lists

    Returns:
      AnalysisResult with .to_dict() for JSON serialization
    """
    # Convert Inconsistency objects to plain dicts if needed
    ic_dicts = []
    for ic in ic_findings:
        if isinstance(ic, dict):
            ic_dicts.append(ic)
        else:
            ic_dicts.append({
                "subject":    getattr(ic, "subject", ""),
                "ic_id":      getattr(ic, "ic_id", ""),
                "confidence": getattr(ic, "confidence", 0.7),
                "group":      getattr(ic, "group", ""),
            })

    # Run all three detection layers
    corr_all, corr_enriched = _cross_ic_correlation(ic_dicts)
    behav_all               = _behavioral_footprint(df)
    burst_all               = _temporal_burst(df)

    # Enrich per-artifact scores (combines all signals)
    enriched_scores = _enrich_artifact_scores(
        df, ic_dicts, corr_enriched, behav_all, burst_all
    )

    # Filter by threshold for output lists
    corr_out  = [asdict(f) for f in corr_all  if f.score >= threshold]
    behav_out = [asdict(f) for f in behav_all if f.score >= threshold]
    burst_out = [asdict(f) for f in burst_all if f.score >= threshold]

    # Summary — use dict to get max score per subject in O(n), not O(n²)
    _score_map: dict = {}
    for f in corr_all + behav_all:
        if f.score >= 0.80:
            if f.subject not in _score_map or f.score > _score_map[f.subject]:
                _score_map[f.subject] = f.score
    high_conf = sorted(_score_map, key=lambda s: -_score_map[s])

    summary = {
        "correlation_findings":    len(corr_out),
        "behavioral_findings":     len(behav_out),
        "temporal_burst_findings": len(burst_out),
        "total_ml_findings":       len(corr_out) + len(behav_out) + len(burst_out),
        "enriched_artifacts":      len(enriched_scores),
        "high_confidence_subjects": list(dict.fromkeys(high_conf))[:10],
    }

    return AnalysisResult(
        correlation     = corr_out,
        behavioral      = behav_out,
        temporal_burst  = burst_out,
        enriched_scores = enriched_scores,
        summary         = summary,
    )
