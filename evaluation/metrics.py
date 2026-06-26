"""
evaluation/metrics.py
ArtifactScan — Detection Performance Evaluation Framework

From the research proposal:
  "Evaluate detection accuracy (precision, recall, F1-score) across scenarios.
   Measure computational performance and scalability.
   Document false positive/negative rates."

This module implements the full evaluation framework described in Section 4.8
of the research proposal, including all metrics defined in the metrics table.

Usage:
  from evaluation.metrics import EvaluationResult, evaluate_scenario, print_report

  # Build ground truth
  gt = GroundTruth(
      true_positive_ids={"artifact_001", "artifact_002"},
      true_negative_ids={"artifact_003", "artifact_004"},
  )

  # Run evaluation
  result = evaluate_scenario(df_results, gt, threshold=0.5, scenario_name="Scenario B")
  print_report([result])
"""

import time
import psutil
import os
from dataclasses import dataclass, field
import pandas as pd
import numpy as np


# ── Data structures ────────────────────────────────────────────────────────────

@dataclass
class GroundTruth:
    """
    Ground truth for a forensic test scenario.
    Identifies which artifacts are genuinely suspicious (True Positives)
    and which are clean (True Negatives).
    """
    scenario_name:       str
    description:         str
    true_positive_ids:   set   # artifact identifiers that ARE anti-forensic
    true_negative_ids:   set   # artifact identifiers that are clean
    # Optional: IC-level ground truth
    expected_ic_ids:     set = field(default_factory=set)   # expected IC classes
    expected_chains:     set = field(default_factory=set)   # expected reasoning chains
    anti_forensic_techniques: list[str] = field(default_factory=list)  # MITRE IDs


@dataclass
class EvaluationResult:
    """Complete evaluation result for one scenario."""
    scenario_name:    str
    threshold:        float

    # Core detection metrics
    tp: int = 0   # True Positives  — correctly flagged anti-forensic artifacts
    fp: int = 0   # False Positives — clean artifacts incorrectly flagged
    tn: int = 0   # True Negatives  — clean artifacts correctly not flagged
    fn: int = 0   # False Negatives — anti-forensic artifacts missed

    # Derived metrics (computed in __post_init__)
    precision:    float = 0.0
    recall:       float = 0.0
    f1:           float = 0.0
    specificity:  float = 0.0
    fpr:          float = 0.0   # False Positive Rate
    fnr:          float = 0.0   # False Negative Rate
    accuracy:     float = 0.0
    mcc:          float = 0.0   # Matthews Correlation Coefficient

    # IC-level metrics
    ic_detected:  set = field(default_factory=set)
    ic_missed:    set = field(default_factory=set)
    ic_precision: float = 0.0
    ic_recall:    float = 0.0

    # Chain-level metrics
    chains_triggered: set = field(default_factory=set)
    chains_expected:  set = field(default_factory=set)

    # Triage effectiveness
    reduction_factor:    float = 0.0   # original/prioritized artifacts
    total_artifacts:     int   = 0
    flagged_artifacts:   int   = 0

    # Performance metrics
    analysis_time_sec:   float = 0.0
    throughput_per_sec:  float = 0.0   # artifacts/second
    memory_peak_mb:      float = 0.0

    def __post_init__(self):
        self._compute_derived()

    def _compute_derived(self):
        total_pos = self.tp + self.fn
        total_neg = self.fp + self.tn

        self.precision   = self.tp / (self.tp + self.fp) if (self.tp + self.fp) > 0 else 0.0
        self.recall      = self.tp / total_pos if total_pos > 0 else 0.0
        self.specificity = self.tn / total_neg if total_neg > 0 else 0.0
        self.fpr         = self.fp / total_neg if total_neg > 0 else 0.0
        self.fnr         = self.fn / total_pos if total_pos > 0 else 0.0
        self.accuracy    = (self.tp + self.tn) / (self.tp + self.fp + self.tn + self.fn) \
                           if (self.tp + self.fp + self.tn + self.fn) > 0 else 0.0

        if (self.tp + self.fp) > 0 and (self.tp + self.fn) > 0:
            self.f1 = 2 * self.precision * self.recall / (self.precision + self.recall) \
                      if (self.precision + self.recall) > 0 else 0.0
        else:
            self.f1 = 0.0

        # MCC (Matthews Correlation Coefficient) — more robust than F1 for imbalanced data
        denom = np.sqrt(
            (self.tp + self.fp) * (self.tp + self.fn) *
            (self.tn + self.fp) * (self.tn + self.fn)
        )
        self.mcc = ((self.tp * self.tn) - (self.fp * self.fn)) / denom if denom > 0 else 0.0

        # IC-level recall
        if self.chains_expected:
            self.ic_recall = len(self.ic_detected & self.ic_missed) / len(self.chains_expected) \
                             if self.chains_expected else 0.0

        # Triage reduction factor
        if self.total_artifacts > 0 and self.flagged_artifacts > 0:
            self.reduction_factor = self.total_artifacts / self.flagged_artifacts

    def meets_targets(self) -> dict[str, bool]:
        """Check against research proposal targets: precision>90%, recall>85%, FPR<5%"""
        return {
            "precision > 90%": self.precision > 0.90,
            "recall > 85%":    self.recall > 0.85,
            "FPR < 5%":        self.fpr < 0.05,
            "F1 > 87%":        self.f1 > 0.87,
        }


# ── Evaluation functions ───────────────────────────────────────────────────────

def evaluate_scenario(
    df: pd.DataFrame,
    ground_truth: GroundTruth,
    threshold: float = 0.5,
    inconsistencies: list = None,
    verdicts: list = None,
    analysis_time_sec: float = 0.0,
    memory_peak_mb: float = 0.0,
) -> EvaluationResult:
    """
    Evaluate ArtifactScan output against ground truth.

    Args:
        df: Output DataFrame from run_postmortem pipeline
        ground_truth: GroundTruth object with TP/TN artifact IDs
        threshold: Anomaly score threshold used
        inconsistencies: List of Inconsistency objects from IC engine
        verdicts: List of Verdict objects from global reasoner
        analysis_time_sec: Wall time for analysis
        memory_peak_mb: Peak memory usage during analysis
    """
    flagged_ids = set(
        df[df["anomaly_score"] >= threshold]["filename"].str.lower().dropna()
    )

    gt_pos = ground_truth.true_positive_ids
    gt_neg = ground_truth.true_negative_ids

    tp = len(flagged_ids & gt_pos)
    fp = len(flagged_ids & gt_neg)
    fn = len(gt_pos - flagged_ids)
    tn = len(gt_neg - flagged_ids)

    # IC-level detection
    detected_ics = set()
    missed_ics   = set()
    if inconsistencies:
        detected_ics = {ic.ic_id for ic in inconsistencies}
        missed_ics   = ground_truth.expected_ic_ids - detected_ics

    # Chain-level detection
    triggered_chains = set()
    if verdicts:
        triggered_chains = {v.chain_id for v in verdicts}

    result = EvaluationResult(
        scenario_name     = ground_truth.scenario_name,
        threshold         = threshold,
        tp=tp, fp=fp, tn=tn, fn=fn,
        ic_detected       = detected_ics,
        ic_missed         = missed_ics,
        chains_triggered  = triggered_chains,
        chains_expected   = ground_truth.expected_chains,
        total_artifacts   = len(df),
        flagged_artifacts = len(flagged_ids),
        analysis_time_sec = analysis_time_sec,
        throughput_per_sec= len(df) / analysis_time_sec if analysis_time_sec > 0 else 0.0,
        memory_peak_mb    = memory_peak_mb,
    )

    # Recompute after setting values
    result._compute_derived()
    return result


class PerformanceTimer:
    """Context manager to measure analysis time and memory usage."""
    def __init__(self):
        self.elapsed = 0.0
        self.peak_memory_mb = 0.0
        self._start = 0.0
        self._proc = psutil.Process(os.getpid())

    def __enter__(self):
        self._start = time.perf_counter()
        return self

    def __exit__(self, *_):
        self.elapsed = time.perf_counter() - self._start
        try:
            self.peak_memory_mb = self._proc.memory_info().rss / 1024 / 1024
        except Exception:
            self.peak_memory_mb = 0.0


# ── Report printing ────────────────────────────────────────────────────────────

def print_report(results: list[EvaluationResult]):
    """Print a formatted evaluation report for one or more scenarios."""
    W = 72
    print(f"\n{'═'*W}")
    print("  ARTIFACTSCAN — EVALUATION REPORT")
    print(f"{'═'*W}")

    for r in results:
        print(f"\n  Scenario: {r.scenario_name}  |  threshold={r.threshold}")
        print(f"  {'─'*W}")

        # Confusion matrix
        print("  Confusion matrix:")
        print(f"    TP={r.tp:<6} FP={r.fp:<6} TN={r.tn:<6} FN={r.fn}")
        print()

        # Core metrics
        print("  Detection metrics:")
        print(f"    Precision   : {r.precision:.1%}  {'✓' if r.precision > 0.90 else '✗'} (target >90%)")
        print(f"    Recall      : {r.recall:.1%}  {'✓' if r.recall > 0.85 else '✗'} (target >85%)")
        print(f"    F1-Score    : {r.f1:.1%}  {'✓' if r.f1 > 0.87 else '✗'} (target >87%)")
        print(f"    Specificity : {r.specificity:.1%}")
        print(f"    FPR         : {r.fpr:.1%}  {'✓' if r.fpr < 0.05 else '✗'} (target <5%)")
        print(f"    FNR         : {r.fnr:.1%}")
        print(f"    Accuracy    : {r.accuracy:.1%}")
        print(f"    MCC         : {r.mcc:.3f}")
        print()

        # IC-level
        if r.ic_detected or r.ic_missed:
            print("  IC-level detection:")
            print(f"    Detected ICs : {', '.join(sorted(r.ic_detected)) or 'none'}")
            if r.ic_missed:
                print(f"    Missed ICs   : {', '.join(sorted(r.ic_missed))}")
        print()

        # Chain-level
        if r.chains_triggered:
            print(f"  Reasoning chains triggered: {', '.join(sorted(r.chains_triggered))}")
        print()

        # Triage effectiveness
        print("  Triage effectiveness:")
        print(f"    Total artifacts     : {r.total_artifacts}")
        print(f"    Flagged artifacts   : {r.flagged_artifacts}")
        print(f"    Reduction factor    : {r.reduction_factor:.1f}x")
        print()

        # Performance
        if r.analysis_time_sec > 0:
            print("  Performance:")
            print(f"    Analysis time  : {r.analysis_time_sec:.2f}s  {'✓' if r.analysis_time_sec < 900 else '✗'} (target <15min)")
            print(f"    Throughput     : {r.throughput_per_sec:.0f} artifacts/sec  {'✓' if r.throughput_per_sec > 1000 else '✗'} (target >1000/s)")
            print(f"    Memory peak    : {r.memory_peak_mb:.1f} MB")

        # Overall verdict
        targets = r.meets_targets()
        passed = sum(targets.values())
        print(f"\n  Targets met: {passed}/{len(targets)}")
        if passed == len(targets):
            print("  ✓ All research proposal performance targets met")

    print(f"\n{'═'*W}\n")


def compare_scenarios(results: list[EvaluationResult]) -> pd.DataFrame:
    """Return a comparison DataFrame for multiple scenarios."""
    rows = []
    for r in results:
        rows.append({
            "Scenario":        r.scenario_name,
            "Threshold":       r.threshold,
            "TP": r.tp, "FP": r.fp, "TN": r.tn, "FN": r.fn,
            "Precision":       f"{r.precision:.1%}",
            "Recall":          f"{r.recall:.1%}",
            "F1":              f"{r.f1:.1%}",
            "FPR":             f"{r.fpr:.1%}",
            "Reduction":       f"{r.reduction_factor:.1f}x",
            "Time(s)":         f"{r.analysis_time_sec:.1f}",
            "Throughput(/s)":  f"{r.throughput_per_sec:.0f}",
        })
    return pd.DataFrame(rows)
