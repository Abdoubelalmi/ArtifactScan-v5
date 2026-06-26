"""
output/reporter.py
ArtifactScan v4.0 — Report Generator

Report structure (priority order):
  1. ml_analysis      — ML engine findings (correlation, behavioral, temporal)
  2. meta             — run metadata
  3. verdicts         — multi-IC reasoning chain conclusions
  4. inconsistencies  — per-group IC findings with full detail
  5. flagged_artifacts— per-artifact anomaly scores above threshold
  6. summary          — rule hit counts and source statistics
"""

from collections import Counter
from datetime import datetime, timezone
from dataclasses import asdict
from typing import Optional

import pandas as pd
from colorama import Fore, Style

SEVERITY_COLOR = {
    "CRITICAL": Fore.RED,
    "HIGH":     Fore.YELLOW,
    "MEDIUM":   Fore.WHITE,
    "LOW":      Fore.CYAN,
}

GROUP_COLORS = {
    "TEMPORAL":   Fore.CYAN,
    "EXISTENCE":  Fore.MAGENTA,
    "TRACE":      Fore.YELLOW,
    "STRUCTURAL": Fore.WHITE,
}

# Single authoritative IC group descriptions — imported from here by other modules
IC_GROUPS = {
    "TEMPORAL":   "Time-based contradictions ($SI/$FN timestamps, impossible sequences)",
    "EXISTENCE":  "Existence contradictions (ghost processes, orphaned keys, injected DLLs)",
    "TRACE":      "Execution trace contradictions (silent execution, log gaps, prefetch absent)",
    "STRUCTURAL": "Structural impossibilities (content wiped while file live in MFT)",
}

_ML_EMPTY = {
    "correlation":      [],
    "behavioral":       [],
    "temporal_burst":   [],
    "enriched_scores":  {},
    "summary": {
        "correlation_findings":     0,
        "behavioral_findings":      0,
        "temporal_burst_findings":  0,
        "total_ml_findings":        0,
        "enriched_artifacts":       0,
        "high_confidence_subjects": [],
    },
}


def generate_report(
    df:              pd.DataFrame,
    threshold:       float = 0.5,
    mode:            str   = "tools",
    inconsistencies: Optional[list] = None,
    verdicts:        Optional[list] = None,
    grouped_ics:     Optional[dict] = None,
    ml_results:      Optional[dict] = None,
) -> dict:
    """
    Build the complete ArtifactScan report dictionary.

    Args:
        df:              Scored artifact DataFrame (anomaly_score + rule_flags columns required)
        threshold:       Minimum anomaly_score to include in flagged_artifacts
        mode:            Pipeline mode string ('tools', 'image', 'both', etc.)
        inconsistencies: List of Inconsistency dataclass objects from IC engine
        verdicts:        List of Verdict dataclass objects from global reasoner
        grouped_ics:     Dict {group_name: [Inconsistency]} from group_inconsistencies()
        ml_results:      Dict from AnalysisResult.to_dict() from ML engine

    Returns:
        Serialisable dict — safe to json.dump() with default=str
    """
    # Ensure required columns exist
    if "anomaly_score" not in df.columns:
        df = df.copy()
        df["anomaly_score"] = 0.0
    if "rule_flags" not in df.columns:
        df = df.copy()
        df["rule_flags"] = [[] for _ in range(len(df))]

    flagged = df[df["anomaly_score"] >= threshold].sort_values(
        "anomaly_score", ascending=False
    )

    all_rule_flags: list = [tag for flags in df["rule_flags"] for tag in flags]

    return {
        "ml_analysis": ml_results or _ML_EMPTY,

        "meta": {
            "tool":               "ArtifactScan v4.0",
            "generated":          datetime.now(timezone.utc).isoformat(),
            "mode":               mode,
            "threshold":          threshold,
            "total_artifacts":    len(df),
            "flagged_count":      len(flagged),
            "inconsistency_count": len(inconsistencies) if inconsistencies else 0,
            "verdict_count":      len(verdicts) if verdicts else 0,
            "sources":            list(df["source"].unique()) if "source" in df.columns else [],
        },

        "verdicts": [asdict(v) for v in (verdicts or [])],

        "inconsistencies": {
            grp: [asdict(ic) for ic in ics]
            for grp, ics in (grouped_ics or {}).items()
        },

        "flagged_artifacts": [
            {
                "filename":      str(row["filename"]),
                "path":          str(row.get("path", "")),
                "source":        str(row.get("source", "")),
                "anomaly_score": round(float(row["anomaly_score"]), 4),
                "rule_flags":    list(row.get("rule_flags") or []),
                "classification": str(row.get("classification", "")),
                "is_deleted":    bool(row.get("is_deleted", False)),
                "timestamps": {
                    "created":     str(row.get("created",     "")),
                    "modified":    str(row.get("modified",    "")),
                    "si_modified": str(row.get("si_modified", "")),
                    "fn_modified": str(row.get("fn_modified", "")),
                },
            }
            for _, row in flagged.iterrows()
        ],

        "summary": {
            "rules_fired":  dict(Counter(all_rule_flags)),
            "top_sources":  df["source"].value_counts().to_dict() if "source" in df.columns else {},
            "ic_by_group":  {g: len(ics) for g, ics in (grouped_ics or {}).items()},
        },
    }


def print_terminal_summary(
    df:              pd.DataFrame,
    threshold:       float = 0.5,
    inconsistencies: Optional[list] = None,
    verdicts:        Optional[list] = None,
    grouped_ics:     Optional[dict] = None,
) -> None:
    """Print a coloured terminal triage report."""
    flagged = df[df["anomaly_score"] >= threshold].sort_values(
        "anomaly_score", ascending=False
    )
    inconsistencies = inconsistencies or []
    verdicts        = verdicts or []
    grouped_ics     = grouped_ics or {}
    W = 68

    def hdr(title: str) -> None:
        print(f"\n{Fore.CYAN}{'═'*W}{Style.RESET_ALL}")
        print(f"{Fore.CYAN}  {title}{Style.RESET_ALL}")
        print(f"{Fore.CYAN}{'─'*W}{Style.RESET_ALL}")

    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    print(f"\n{Fore.CYAN}{'═'*W}{Style.RESET_ALL}")
    print(f"{Fore.WHITE}  ARTIFACTSCAN v4.0 — TRIAGE REPORT{Style.RESET_ALL}")
    print(f"  {now} UTC")
    print(
        f"  Artifacts: {len(df):,} | Flagged: {len(flagged):,} | "
        f"ICs: {len(inconsistencies)} | Verdicts: {len(verdicts)}"
    )

    # ── 1. VERDICTS ──────────────────────────────────────────────────────────
    hdr("SECTION 1 — MULTI-IC REASONING VERDICTS")
    if verdicts:
        for v in verdicts:
            col = SEVERITY_COLOR.get(v.severity, Fore.WHITE)
            print(f"\n  {col}[{v.chain_id}] {v.label}{Style.RESET_ALL}")
            print(f"  Severity   : {col}{v.severity}{Style.RESET_ALL}")
            print(f"  Confidence : {v.confidence:.0%}")
            print(f"  ICs used   : {', '.join(v.ic_ids)}")
            print(f"  MITRE      : {', '.join(v.mitre_ids)}")
            print(f"  Class      : {v.classification}")
            print(f"  {col}Implication: {v.implication[:120]}...{Style.RESET_ALL}")
    else:
        print(f"  {Fore.GREEN}No multi-IC reasoning chains triggered.{Style.RESET_ALL}")

    # ── 2. INCONSISTENCIES BY GROUP ───────────────────────────────────────────
    hdr("SECTION 2 — CROSS-ARTIFACT INCONSISTENCIES")
    if inconsistencies:
        for grp, desc in IC_GROUPS.items():
            ics = grouped_ics.get(grp, [])
            if not ics:
                continue
            col = GROUP_COLORS.get(grp, Fore.WHITE)
            print(f"\n  {col}[{grp}] {desc} — {len(ics)} finding(s){Style.RESET_ALL}")
            print(f"  {'IC':<6} {'Conf':<7} {'Subject':<28} {'MITRE':<14} Contradiction")
            print(f"  {'─'*6} {'─'*7} {'─'*28} {'─'*14} {'─'*20}")
            for ic in sorted(ics, key=lambda x: x.confidence, reverse=True):
                conf     = f"{ic.confidence:.0%}"
                subj     = str(ic.subject)[:26]
                strength = ic.dependency_graph.get("contradiction_strength", "—")
                c2 = Fore.RED if ic.confidence >= 0.90 else Fore.YELLOW
                print(
                    f"  {c2}{ic.ic_id:<6} {conf:<7} {subj:<28} "
                    f"{ic.mitre_id:<14} {strength}{Style.RESET_ALL}"
                )
    else:
        print(f"  {Fore.GREEN}No cross-artifact inconsistencies detected.{Style.RESET_ALL}")

    # ── 3. TOP SUSPICIOUS ARTIFACTS ───────────────────────────────────────────
    hdr("SECTION 3 — TOP SUSPICIOUS ARTIFACTS")
    if flagged.empty:
        print(f"  {Fore.GREEN}No artifacts above threshold {threshold}.{Style.RESET_ALL}")
    else:
        print(f"  {'Score':<8} {'Class':<8} {'Source':<16} {'Rules':<24} File")
        print(f"  {'─'*8} {'─'*8} {'─'*16} {'─'*24} {'─'*18}")
        for _, row in flagged.head(20).iterrows():
            score = round(float(row["anomaly_score"]), 3)
            cls   = str(row.get("classification", ""))[:7]
            src   = str(row.get("source", ""))[:14]
            rules = ", ".join(list(row.get("rule_flags") or []))[:22]
            fname = str(row["filename"])[:18]
            col   = Fore.RED if score >= 0.8 else Fore.YELLOW if score >= 0.6 else Fore.WHITE
            print(f"  {col}{score:<8} {cls:<8} {src:<16} {rules:<24} {fname}{Style.RESET_ALL}")

    # ── 4. RULE HIT SUMMARY ───────────────────────────────────────────────────
    hdr("SECTION 4 — RULE HIT SUMMARY")
    all_flags = [tag for flags in df["rule_flags"] for tag in flags]
    counts    = Counter(all_flags)
    if counts:
        for rule, count in sorted(counts.items(), key=lambda x: -x[1])[:15]:
            bar = "█" * min(20, count)
            print(f"  {Fore.YELLOW}{rule:<44}{Style.RESET_ALL} {count:>4}  {bar}")
    else:
        print(f"  {Fore.GREEN}No rules fired.{Style.RESET_ALL}")

    print(f"\n{Fore.CYAN}{'═'*W}{Style.RESET_ALL}\n")


def export_mitre_navigator(ics: list, verdicts: list, output_path: str) -> None:
    """Export findings as MITRE ATT&CK Navigator layer JSON.
    
    Open at https://mitre-attack.github.io/attack-navigator/
    Upload the exported JSON to visualize which techniques were detected.
    """
    import json, datetime
    
    # Collect all MITRE technique IDs from findings
    technique_scores: dict = {}
    
    # From IC findings
    for ic in ics:
        mitre_id = getattr(ic, 'mitre_id', None)
        if mitre_id and mitre_id.startswith('T'):
            score = min(100, int(getattr(ic, 'confidence', 0.5) * 100))
            if mitre_id not in technique_scores or technique_scores[mitre_id]['score'] < score:
                technique_scores[mitre_id] = {
                    'score': score,
                    'comment': f"{ic.ic_id}: {ic.label[:80]}",
                    'color': '#ff6600' if score >= 80 else '#ffcc00',
                }
    
    # From chain verdicts
    for v in verdicts:
        for mitre_id in getattr(v, 'mitre_ids', []):
            if mitre_id and mitre_id.startswith('T'):
                score = min(100, int(getattr(v, 'confidence', 0.5) * 100))
                if mitre_id not in technique_scores or technique_scores[mitre_id]['score'] < score:
                    technique_scores[mitre_id] = {
                        'score': score,
                        'comment': f"{v.chain_id}: {v.label[:80]}",
                        'color': '#ff0000' if score >= 90 else '#ff6600',
                    }
    
    techniques = []
    for tid, info in technique_scores.items():
        techniques.append({
            "techniqueID": tid,
            "score": info['score'],
            "color": info['color'],
            "comment": info['comment'],
            "enabled": True,
        })
    
    layer = {
        "name": f"ArtifactScan — {datetime.datetime.now().strftime('%Y-%m-%d')}",
        "versions": {"attack": "14", "navigator": "4.9", "layer": "4.5"},
        "domain": "enterprise-attack",
        "description": "ArtifactScan anti-forensics detection findings",
        "techniques": techniques,
        "gradient": {
            "colors": ["#ffffff", "#ffcc00", "#ff6600", "#ff0000"],
            "minValue": 0, "maxValue": 100
        },
        "legendItems": [
            {"label": "Low confidence (50-70)", "color": "#ffcc00"},
            {"label": "High confidence (70-90)", "color": "#ff6600"},
            {"label": "Critical (90+)", "color": "#ff0000"},
        ],
        "metadata": [],
        "showTacticRowBackground": True,
        "tacticRowBackground": "#dddddd",
        "selectTechniquesAcrossTactics": True,
    }
    
    with open(output_path, 'w') as f:
        json.dump(layer, f, indent=2)


def export_timeline_csv(df, output_path: str, threshold: float = 0.3) -> None:
    """Export a flat timeline CSV sorted by timestamp with only flagged artifacts.
    
    Format: timestamp, filename, source, score, rules, path
    Sorted chronologically — gives analysts a timeline view of suspicious activity.
    """
    import csv
    
    flagged = df[df['anomaly_score'] >= threshold].copy()
    if flagged.empty:
        return
    
    # Get best timestamp per row
    ts_cols = ['si_modified', 'si_created', 'fn_modified', 'created', 'modified']
    def _best_ts(row):
        for col in ts_cols:
            val = row.get(col)
            if val is not None and str(val) not in ('NaT', 'nan', 'None', ''):
                return str(val)[:19]
        return ''
    
    flagged['_ts'] = flagged.apply(_best_ts, axis=1)
    flagged = flagged.sort_values('_ts', na_position='last')
    
    with open(output_path, 'w', newline='', encoding='utf-8') as f:
        writer = csv.writer(f)
        writer.writerow(['Timestamp', 'Filename', 'Source', 'Score', 'Rules', 'Path'])
        for _, row in flagged.iterrows():
            rules = ' | '.join(row.get('rule_flags', []) or [])
            writer.writerow([
                row.get('_ts', ''),
                row.get('filename', ''),
                row.get('source', ''),
                f"{row.get('anomaly_score', 0):.3f}",
                rules,
                row.get('path', ''),
            ])
