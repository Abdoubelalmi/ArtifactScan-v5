"""
ArtifactScan v4.0 — Anti-Forensic Activity Detector
PFE — ESTIN 2025-2026 — Belalmi Abdessamie
Supervisor: Dr. Oussama Allama

"Detection of Anti-Forensic Activities Through Analysis of Digital Artifact Inconsistencies"

Modes:
  --mode image       Post-mortem: raw disk image (E01/DD/VMDK)
  --mode tools       Post-mortem: EZ Tools / Autopsy / Volatility / Plaso CSV exports
  --mode both        Post-mortem: image + tool exports combined
  --mode live-win    Dynamic: live Windows via ETW  (run as Administrator)
  --mode live-linux  Dynamic: live Linux via eBPF   (run as root)

Examples:
  python main.py --mode tools --autopsy C:\\Cases\\Output\\ --html report.html
  python main.py --mode tools --autopsy out.csv --volatility vol/ --plaso tl.csv
  python main.py --mode image --image disk.E01 --classify
  sudo python main.py --mode live-linux --output live.json
"""

import argparse
import sys
import os
import json
import importlib
import platform
from datetime import datetime, timezone

from colorama import init, Fore, Style

_ROOT = os.path.dirname(os.path.abspath(__file__))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

init(autoreset=True)

BANNER = f"""
{Fore.CYAN}
   _____         __  .__  _____              __   _________
  /  _  \\_______|  | |__|/ ____\\____   _____/  |_/ _____/  _____  ____
 /  /_\\  \\  __ \\   __|  \\   __\\\\__  \\_/ ___\\   __\\_____\\ / ____\\/ ___\\
/    |    \\  | \\/|  | |  ||  |   / __ \\  \\___|  | /        \\  \\___\\  \\___
\\____|__  /__|   |__| |__||__|  (____  /\\___  >__|/_______  /\\___  >\\___  >
        \\/                           \\/     \\/            \\/     \\/     \\/
{Style.RESET_ALL}
{Fore.WHITE}  ArtifactScan v4.0 — Anti-Forensic Detector via Cross-Artifact Inconsistency Analysis
  PFE 2025-2026 — ESTIN Béjaïa — Belalmi Abdessamie | Supervisor: Dr. Oussama Allama
{Style.RESET_ALL}"""


# ── Terminal helpers ──────────────────────────────────────────────────────────
def p_info(m): print(f"{Fore.CYAN}[*]{Style.RESET_ALL} {m}")
def p_ok(m):   print(f"{Fore.GREEN}[+]{Style.RESET_ALL} {m}")
def p_warn(m): print(f"{Fore.YELLOW}[!]{Style.RESET_ALL} {m}")
def p_sep():   print(f"{Fore.CYAN}{'─'*60}{Style.RESET_ALL}")

def p_err(m):
    print(f"{Fore.RED}[X]{Style.RESET_ALL} {m}")
    sys.exit(1)


# ── Argument parsing ──────────────────────────────────────────────────────────
def parse_args() -> argparse.Namespace:
    ap = argparse.ArgumentParser(
        description="ArtifactScan v4.0 — Professional DFIR Cross-Artifact Inconsistency Detector",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    ap.add_argument("--mode", required=True,
                    choices=["image", "tools", "both", "live-win", "live-linux"])
    ap.add_argument("--image",      help="Disk image path (E01/DD/VMDK) — image/both modes")
    ap.add_argument("--autopsy",    help="Autopsy/EZ Tools CSV file or directory — tools/both modes")
    ap.add_argument("--volatility", help="Volatility 3 JSON output directory — tools/both modes")
    ap.add_argument("--plaso",      help="Plaso super-timeline CSV — tools/both modes")
    ap.add_argument("--evtx",       help="Directory of raw .evtx files (direct parsing, no EZ Tools needed)")
    ap.add_argument("--linux-root", default="/",
                    help="Root path of mounted Linux image (default: /)")
    ap.add_argument("--output",     default="artifactscan_report.json",
                    help="JSON report output path (default: artifactscan_report.json)")
    ap.add_argument("--html",       help="HTML report output path (e.g. report.html)")
    ap.add_argument("--threshold",  type=float, default=0.5,
                    help="Anomaly score threshold 0.0–1.0 (default: 0.5)")
    ap.add_argument("--classify",   action="store_true",
                    help="Enable overt/covert classification of flagged artifacts")
    ap.add_argument("--verbose",    action="store_true",
                    help="Print detailed per-artifact debug output")
    ap.add_argument("--chunk-size", type=int, default=50_000,
                    help="Chunk size for large dataset processing (default: 50000)")
    ap.add_argument("--selftest", action="store_true",
                    help="Run built-in self-test suite and exit (no forensic input needed)")
    return ap.parse_args()


def validate(args: argparse.Namespace) -> None:
    if getattr(args, "selftest", False):
        return  # selftest doesn't need any mode-specific args
    if args.mode in ("image", "both") and not args.image:
        p_err("--image is required for modes 'image' and 'both'")
    if args.mode == "tools" and not any([args.autopsy, args.volatility, args.plaso, args.evtx]):
        p_err("At least one input required for mode 'tools': --autopsy / --volatility / --plaso / --evtx")
    if args.image and not os.path.exists(args.image):
        p_err(f"Image not found: {args.image}")
    if not 0.0 <= args.threshold <= 1.0:
        p_err("--threshold must be between 0.0 and 1.0")
    if args.mode == "live-win" and platform.system() != "Windows":
        p_err("Mode 'live-win' requires Windows")
    if args.mode == "live-linux":
        if platform.system() == "Windows":
            p_err("Mode 'live-linux' requires Linux — use WSL or a Linux VM")
        if platform.system() == "Linux" and hasattr(os, "geteuid") and os.geteuid() != 0:
            p_err("Mode 'live-linux' requires root: sudo python3 main.py ...")


# ── Live modes ────────────────────────────────────────────────────────────────
def run_live_windows(args: argparse.Namespace) -> None:
    from dynamic.etw_agent import start_etw_session
    start_etw_session(output_path=args.output, threshold=args.threshold)


def run_live_linux(args: argparse.Namespace) -> None:
    from dynamic.ebpf_agent import start_ebpf_session
    start_ebpf_session(output_path=args.output, threshold=args.threshold)


# ── Post-mortem pipeline ──────────────────────────────────────────────────────

def run_postmortem(args: argparse.Namespace) -> None:
    """
    Full post-mortem forensic analysis pipeline.

    Layer architecture:
      LAYER 2a — Ingest: load raw artifacts from all configured sources
      LAYER 2b — Normalize: merge into unified DataFrame with canonical schema
      LAYER 3a — Static rules: 54 calibrated rules across 7 MITRE categories
      LAYER 3b — IC engine: 18 cross-artifact inconsistency classes, 4 groups
      LAYER 4a — Anomaly scoring: adaptive IsolationForest + rule weights
      LAYER 4b — Global reasoning: 10 multi-IC reasoning chains → verdicts
      LAYER 4c — ML analysis: correlation + behavioral + temporal burst + enrichment
      LAYER 4d — Overt/covert classification (optional --classify)
      LAYER 5  — JSON + HTML report generation
    """
    import pandas as pd
    frames = []

    # ── LAYER 2a: INGEST ──────────────────────────────────────────────────────
    p_sep()
    p_info("LAYER 2a — Ingesting artifacts from configured sources")

    if args.mode in ("image", "both") and args.image:
        p_info(f"Opening disk image: {args.image}")
        try:
            from ingestors.mft import extract_from_image
            _df = extract_from_image(args.image)
            deleted = int(_df["is_deleted"].sum()) if "is_deleted" in _df.columns else 0
            p_ok(f"MFT: {len(_df):,} records ({deleted:,} deleted)")
            frames.append(_df)
        except Exception as exc:
            p_warn(f"MFT extraction failed: {exc}")

    if args.mode in ("tools", "both") and args.autopsy:
        p_info(f"Parsing EZ Tools / Autopsy: {args.autopsy}")
        try:
            from ingestors.autopsy import load_autopsy
            _df = load_autopsy(args.autopsy)
            if not _df.empty:
                srcs = _df["source"].value_counts().to_dict() if "source" in _df.columns else {}
                p_ok(f"Autopsy/EZ Tools: {len(_df):,} records | sources: {srcs}")
                frames.append(_df)
            else:
                p_warn("Autopsy/EZ Tools: no records loaded")
        except Exception as exc:
            p_warn(f"Autopsy parser failed: {exc}")

    if args.mode in ("tools", "both") and args.volatility:
        p_info(f"Parsing Volatility 3 output: {args.volatility}")
        try:
            from ingestors.volatility import load_volatility
            _df = load_volatility(args.volatility)
            if not _df.empty:
                p_ok(f"Volatility: {len(_df):,} records")
                frames.append(_df)
        except Exception as exc:
            p_warn(f"Volatility parser failed: {exc}")

    if args.mode in ("tools", "both") and args.plaso:
        p_info(f"Parsing Plaso timeline: {args.plaso}")
        try:
            from ingestors.plaso import load_plaso
            _df = load_plaso(args.plaso)
            if not _df.empty:
                p_ok(f"Plaso: {len(_df):,} records")
                frames.append(_df)
        except Exception as exc:
            p_warn(f"Plaso parser failed: {exc}")

    if args.evtx and os.path.isdir(args.evtx):
        p_info(f"Parsing EVTX files: {args.evtx}")
        try:
            from ingestors.evtx_parser import load_evtx_directory
            _df = load_evtx_directory(args.evtx)
            if not _df.empty:
                p_ok(f"EVTX: {len(_df):,} events")
                frames.append(_df)
        except Exception as exc:
            p_warn(f"EVTX parser failed: {exc}")
    elif args.evtx:
        p_warn(f"--evtx path not found or not a directory: {args.evtx}")

    linux_root = getattr(args, "linux_root", "/")
    if os.path.isdir(os.path.join(linux_root, "var", "log")):
        p_info(f"Parsing Linux artifacts: {linux_root}")
        try:
            from ingestors.linux import load_linux_all
            _df = load_linux_all(linux_root)
            if not _df.empty:
                p_ok(f"Linux: {len(_df):,} records")
                frames.append(_df)
        except Exception as exc:
            p_warn(f"Linux parser failed: {exc}")

    if not frames:
        p_err("No artifact data loaded — check your input paths and mode.")

    # ── LAYER 2b: NORMALIZE ───────────────────────────────────────────────────
    p_sep()
    p_info("LAYER 2b — Normalizing to unified schema")
    from engine.normalizer import normalize
    df = normalize(frames)
    src_counts = df["source"].value_counts().to_dict()
    p_ok(
        f"Unified DataFrame: {len(df):,} artifacts | "
        f"{df['source'].nunique()} source(s): {src_counts}"
    )

    # ── ROUTE: large datasets → two-pass chunked processor ───────────────────
    if len(df) > args.chunk_size:
        p_sep()
        p_warn(f"Large dataset: {len(df):,} artifacts > chunk_size {args.chunk_size:,}")
        p_info("Routing to two-pass chunked processor (global IsolationForest)")
        from engine.stream_processor import process_large_dataset
        scored_df, inconsistencies, grouped, verdicts, ml_result, stats = (
            process_large_dataset(
                df,
                chunk_size=args.chunk_size,
                threshold=args.threshold,
                verbose=args.verbose,
            )
        )
        p_ok(stats.summary())
        df = scored_df if not scored_df.empty else df

    else:
        # ── LAYER 3a: STATIC RULES ────────────────────────────────────────────
        p_sep()
        p_info("LAYER 3a — Static rules (54 rules, 7 categories)")
        from engine.rules_static import run_static_rules
        df = run_static_rules(df)
        n_flagged = int(df["rule_flags"].apply(len).gt(0).sum())
        p_ok(f"Static rules: {n_flagged:,} artifacts flagged")

        # ── LAYER 3b: INCONSISTENCY ENGINE ───────────────────────────────────
        p_sep()
        p_info("LAYER 3b — Inconsistency engine (18 IC classes, 4 groups)")
        from engine.inconsistency_engine import (
            run_inconsistency_engine,
            group_inconsistencies,
            IC_GROUPS,
        )
        inconsistencies = run_inconsistency_engine(df)
        grouped = group_inconsistencies(inconsistencies)
        p_ok(f"IC engine: {len(inconsistencies)} cross-artifact contradiction(s)")
        for grp, ics in grouped.items():
            if ics:
                p_ok(f"  [{grp}] {len(ics)} finding(s) — {IC_GROUPS[grp]}")

        # ── LAYER 4a: ANOMALY SCORING ─────────────────────────────────────────
        p_sep()
        p_info("LAYER 4a — Anomaly scoring (adaptive IF contamination + rule weights)")
        from engine.scorer import compute_scores
        df = compute_scores(df)
        n_above = int((df["anomaly_score"] >= args.threshold).sum())
        p_ok(f"Scorer: {n_above:,} artifacts above threshold {args.threshold}")

        # ── LAYER 4b: GLOBAL REASONING ────────────────────────────────────────
        p_sep()
        p_info("LAYER 4b — Global reasoning (10 chains, IC1–IC18)")
        from engine.global_reasoner import run_global_reasoner
        verdicts = run_global_reasoner(inconsistencies)
        if verdicts:
            for v in verdicts:
                col = Fore.RED if v.severity == "CRITICAL" else Fore.YELLOW
                p_ok(
                    f"{col}[{v.chain_id}] {v.label} — "
                    f"{v.severity} — conf={v.confidence:.0%}{Style.RESET_ALL}"
                )
        else:
            p_warn("No reasoning chains triggered")

        # ── LAYER 4c: ML ANALYSIS ─────────────────────────────────────────────
        p_sep()
        p_info(
            "LAYER 4c — ML analysis "
            "(correlation + behavioral + temporal burst + enrichment)"
        )
        from engine.ml_scorer import run_ml_analysis
        ml_result = run_ml_analysis(df, inconsistencies, threshold=args.threshold)
        s = ml_result.summary
        p_ok(
            f"ML engine: {s['total_ml_findings']} finding(s) | "
            f"corr={s['correlation_findings']} "
            f"behav={s['behavioral_findings']} "
            f"burst={s['temporal_burst_findings']}"
        )
        if s["enriched_artifacts"]:
            p_ok(f"Score enrichment: {s['enriched_artifacts']} artifact(s) boosted")
        if s["high_confidence_subjects"]:
            p_warn(
                f"High-confidence subjects: "
                f"{', '.join(s['high_confidence_subjects'][:5])}"
            )

        # Apply ML-enriched scores back to DataFrame (vectorized)
        if ml_result.enriched_scores:
            enr = ml_result.enriched_scores
            enr_series = df["filename"].fillna("").astype(str).map(enr).fillna(0.0)
            # Only apply enrichment when base score > 0 (artifact has static rule evidence)
            # This prevents shimcache/pslist filename collisions from cross-contaminating scores
            df["anomaly_score"] = pd.Series(
                [max(float(a), float(e)) if float(a) > 0 else float(a)
                 for a, e in zip(df["anomaly_score"], enr_series)],
                index=df.index,
            )
            n_above = int((df["anomaly_score"] >= args.threshold).sum())
            p_ok(
                f"After ML enrichment: {n_above:,} artifacts "
                f"above threshold {args.threshold}"
            )

    # ── LAYER 4d: OVERT/COVERT CLASSIFICATION (optional) ─────────────────────
    if args.classify:
        p_info("LAYER 4d — Overt/covert classification")
        from classifier.overt_covert import classify
        df = classify(df)

    # ── LAYER 5: REPORT ───────────────────────────────────────────────────────
    p_sep()
    p_info("LAYER 5 — Generating reports")
    from output.reporter import generate_report, print_terminal_summary

    report = generate_report(
        df,
        threshold       = args.threshold,
        mode            = args.mode,
        inconsistencies = inconsistencies,
        verdicts        = verdicts,
        grouped_ics     = grouped,
        ml_results      = ml_result.to_dict() if ml_result is not None else None,
    )

    with open(args.output, "w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2, default=str)
    p_ok(f"JSON report → {args.output}")

    if args.html:
        try:
            from output.html_reporter import generate_html_report
            generate_html_report(report, args.html)
            p_ok(f"HTML report → {args.html}")
        except Exception as exc:
            p_warn(f"HTML report failed: {exc}")

    # ── MITRE ATT&CK Navigator layer ─────────────────────────────────────────
    navigator_path = args.output.replace(".json", "_navigator.json")
    try:
        from output.reporter import export_mitre_navigator
        export_mitre_navigator(inconsistencies, verdicts, navigator_path)
        p_ok(f"MITRE Navigator layer → {navigator_path}")
        p_info("  Open: https://mitre-attack.github.io/attack-navigator/ → Open Existing Layer")
    except Exception as exc:
        p_warn(f"Navigator export failed: {exc}")

    # ── Timeline CSV ──────────────────────────────────────────────────────────
    timeline_path = args.output.replace(".json", "_timeline.csv")
    try:
        from output.reporter import export_timeline_csv
        export_timeline_csv(df, timeline_path, threshold=args.threshold)
        p_ok(f"Timeline CSV → {timeline_path}")
    except Exception as exc:
        p_warn(f"Timeline CSV failed: {exc}")

    print()
    print_terminal_summary(
        df,
        threshold       = args.threshold,
        inconsistencies = inconsistencies,
        verdicts        = verdicts,
        grouped_ics     = grouped,
    )

def main() -> None:
    print(BANNER)
    args = parse_args()
    validate(args)
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    p_info(f"Mode: {args.mode.upper()} | {now} UTC | threshold={args.threshold}")
    print()
    if getattr(args, "selftest", False):
        from engine.selftest import run_selftest
        ok = run_selftest(verbose=True)
        sys.exit(0 if ok else 1)

    if args.mode == "live-win":
        run_live_windows(args)
    elif args.mode == "live-linux":
        run_live_linux(args)
    else:
        run_postmortem(args)


if __name__ == "__main__":
    main()
