"""
output/html_reporter.py
ArtifactScan v4.0 — HTML Report Generator

Generates a self-contained HTML report that:
  - Works offline (no CDN dependencies)
  - Has collapsible sections
  - Shows MITRE ATT&CK heatmap
  - Has sortable evidence tables
  - Includes severity color coding
  - Exportable to PDF via browser print

Real analysts use HTML reports because:
  - Easy to share (single file, no install needed)
  - Browser = universal viewer
  - Printable / court-admissible format
  - Timeline view built-in
"""

import html
from datetime import datetime, timezone


SEVERITY_COLORS = {
    "CRITICAL": "#d32f2f",
    "HIGH":     "#f57c00",
    "MEDIUM":   "#fbc02d",
    "LOW":      "#388e3c",
}

SEVERITY_BG = {
    "CRITICAL": "#ffebee",
    "HIGH":     "#fff3e0",
    "MEDIUM":   "#fffde7",
    "LOW":      "#e8f5e9",
}

MITRE_URL = "https://attack.mitre.org/techniques/{}"

HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>ArtifactScan Report — {hostname} — {date}</title>
<style>
  * {{ box-sizing: border-box; margin: 0; padding: 0; }}
  body {{ font-family: 'Segoe UI', Arial, sans-serif; background: #f5f5f5; color: #212121; font-size: 14px; }}
  .header {{ background: #1a237e; color: white; padding: 20px 32px; }}
  .header h1 {{ font-size: 22px; font-weight: 600; }}
  .header .meta {{ font-size: 12px; opacity: 0.8; margin-top: 6px; }}
  .container {{ max-width: 1200px; margin: 24px auto; padding: 0 16px; }}
  .card {{ background: white; border-radius: 6px; box-shadow: 0 1px 4px rgba(0,0,0,0.12); margin-bottom: 20px; }}
  .card-header {{ padding: 14px 20px; border-bottom: 1px solid #e0e0e0; cursor: pointer; display: flex; justify-content: space-between; align-items: center; }}
  .card-header h2 {{ font-size: 16px; font-weight: 600; }}
  .card-body {{ padding: 16px 20px; }}
  .stat-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 12px; }}
  .stat {{ background: #e8eaf6; border-radius: 6px; padding: 14px; text-align: center; }}
  .stat .num {{ font-size: 28px; font-weight: 700; color: #1a237e; }}
  .stat .label {{ font-size: 12px; color: #666; margin-top: 4px; }}
  .finding {{ border-left: 4px solid #ccc; padding: 12px 16px; margin-bottom: 10px; border-radius: 0 4px 4px 0; }}
  .finding .ic-id {{ font-weight: 700; font-size: 13px; }}
  .finding .label {{ font-size: 15px; font-weight: 600; margin: 4px 0; }}
  .finding .subject {{ color: #555; font-size: 13px; margin-bottom: 6px; }}
  .finding .detail {{ font-size: 12px; color: #333; background: #f9f9f9; padding: 8px; border-radius: 4px; margin-top: 8px; font-family: monospace; white-space: pre-wrap; word-break: break-all; }}
  .mitre {{ display: inline-block; font-size: 11px; padding: 2px 8px; border-radius: 12px; background: #e8eaf6; color: #1a237e; margin-top: 6px; text-decoration: none; }}
  .badge {{ display: inline-block; font-size: 11px; font-weight: 700; padding: 2px 8px; border-radius: 12px; color: white; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
  th {{ background: #e8eaf6; text-align: left; padding: 8px 10px; font-weight: 600; }}
  td {{ padding: 7px 10px; border-bottom: 1px solid #f0f0f0; }}
  tr:hover td {{ background: #f5f5f5; }}
  .group-header {{ background: #37474f; color: white; padding: 10px 16px; font-size: 13px; font-weight: 600; border-radius: 4px; margin: 12px 0 6px; }}
  .chain {{ background: #fff8e1; border: 1px solid #ffd54f; border-radius: 6px; padding: 12px 16px; margin-bottom: 8px; }}
  .chain .chain-id {{ font-weight: 700; color: #f57c00; }}
  details summary {{ cursor: pointer; }}
  .timeline {{ display: flex; flex-direction: column; gap: 6px; }}
  .tl-item {{ display: flex; gap: 12px; align-items: flex-start; }}
  .tl-time {{ font-size: 11px; color: #666; white-space: nowrap; width: 140px; flex-shrink: 0; }}
  .tl-dot {{ width: 10px; height: 10px; border-radius: 50%; flex-shrink: 0; margin-top: 4px; }}
  .tl-text {{ font-size: 13px; }}
  @media print {{
    .card {{ break-inside: avoid; }}
    .header {{ background: #1a237e !important; -webkit-print-color-adjust: exact; }}
  }}
</style>
</head>
<body>
<div class="header">
  <h1>&#x1F50D; ArtifactScan v4.0 — Forensic Triage Report</h1>
  <div class="meta">
    Host: <strong>{hostname}</strong> &nbsp;|&nbsp;
    Analysis: <strong>{date}</strong> &nbsp;|&nbsp;
    Mode: <strong>{mode}</strong> &nbsp;|&nbsp;
    Threshold: <strong>{threshold}</strong>
  </div>
</div>
<div class="container">

<!-- EXECUTIVE SUMMARY -->
<div class="card">
  <div class="card-header"><h2>&#x1F4CA; Executive Summary</h2></div>
  <div class="card-body">
    <div class="stat-grid">
      <div class="stat"><div class="num">{total_artifacts}</div><div class="label">Artifacts Analyzed</div></div>
      <div class="stat"><div class="num" style="color:{flagged_color}">{total_flagged}</div><div class="label">Flagged Artifacts</div></div>
      <div class="stat"><div class="num" style="color:#d32f2f">{total_ics}</div><div class="label">IC Findings</div></div>
      <div class="stat"><div class="num" style="color:#f57c00">{total_chains}</div><div class="label">Reasoning Chains</div></div>
      <div class="stat"><div class="num">{critical_count}</div><div class="label">CRITICAL Findings</div></div>
      <div class="stat"><div class="num">{analysis_time}s</div><div class="label">Analysis Time</div></div>
    </div>
    {verdict_banner}
  </div>
</div>

<!-- REASONING CHAINS -->
{chains_section}

<!-- IC FINDINGS -->
{ic_section}

<!-- FLAGGED ARTIFACTS -->
{artifacts_section}
{ml_section}

<!-- MITRE COVERAGE -->
{mitre_section}

</div>
</body>
</html>"""


def _sev_badge(sev: str) -> str:
    badge_color = SEVERITY_COLORS.get(sev, "#666")
    return f'<span class="badge" style="background:{badge_color}">{html.escape(sev)}</span>'


def _finding_card(ic: dict) -> str:
    sev   = ic.get("severity", "HIGH")
    border_color = SEVERITY_COLORS.get(sev, "#ccc")
    bg    = SEVERITY_BG.get(sev, "#fff")
    ic_id = html.escape(str(ic.get("ic_id", "")))
    label = html.escape(str(ic.get("label", "")))
    subj  = html.escape(str(ic.get("subject", "")))
    found = html.escape(str(ic.get("found", "")))
    contr = html.escape(str(ic.get("contradiction", "")))
    conf  = ic.get("confidence", 0)
    mitre = ic.get("mitre_id", "")
    mname = html.escape(str(ic.get("mitre_name", "")))
    mitre_link = ""
    if mitre:
        url = MITRE_URL.format(mitre.replace(".", "/"))
        mitre_link = f'<a class="mitre" href="{url}" target="_blank">&#x1F517; {html.escape(mitre)} — {mname}</a>'

    formula = html.escape(str(ic.get("confidence_formula", "")))

    return f"""
<div class="finding" style="border-left-color:{border_color}; background:{bg}">
  <div style="display:flex; justify-content:space-between; align-items:flex-start;">
    <span class="ic-id">{ic_id}</span>
    {_sev_badge(sev)}
  </div>
  <div class="label">{label}</div>
  <div class="subject">&#x1F4CC; {subj}</div>
  <div class="detail"><strong>Found:</strong> {found}

<strong>Contradiction:</strong> {contr}

<strong>Confidence:</strong> {conf:.2f} — {formula}</div>
  {mitre_link}
</div>"""


def generate_html_report(
    report: dict,
    output_path: str,
    analysis_time: float = 0.0,
) -> str:
    """
    Generate a self-contained HTML report from the ArtifactScan JSON report dict.

    Args:
        report:        The JSON report dict from reporter.py
        output_path:   Where to write the .html file
        analysis_time: How long the analysis took in seconds

    Returns:
        Path to the written HTML file
    """
    meta      = report.get("meta", {})
    verdicts  = report.get("verdicts", [])
    ics       = report.get("inconsistencies", {})
    flagged   = report.get("flagged_artifacts", [])

    total_arts  = meta.get("total_artifacts", len(flagged))
    total_flag  = len(flagged)
    total_ics   = sum(len(v) for v in ics.values() if isinstance(v, list))
    total_chains = len(verdicts)
    critical    = sum(1 for ic in sum(ics.values(), []) if ic.get("severity") == "CRITICAL")
    critical   += sum(1 for v in verdicts if v.get("severity") == "CRITICAL")

    hostname = meta.get("hostname", "Unknown")
    mode     = meta.get("mode", "tools")
    threshold = meta.get("threshold", 0.5)
    date     = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    flagged_color = "#d32f2f" if total_flag > 0 else "#388e3c"

    # ── Verdict banner ────────────────────────────────────────────────────
    if critical > 0:
        banner_color = "#d32f2f"
        banner_text = f"&#x26A0;&#xFE0F; CRITICAL: {critical} high-confidence anti-forensic indicators detected. Immediate investigation recommended."
    elif total_ics > 0:
        banner_color = "#f57c00"
        banner_text = f"&#x26A0;&#xFE0F; WARNING: {total_ics} cross-artifact inconsistencies detected."
    elif total_flag > 0:
        banner_color = "#fbc02d"
        banner_text = "&#x26A0;&#xFE0F; REVIEW: Flagged artifacts found. Manual review recommended."
    else:
        banner_color = "#388e3c"
        banner_text = "&#x2705; CLEAN: No significant anti-forensic indicators detected."

    verdict_banner = f'<div style="margin-top:14px;padding:10px 16px;border-radius:6px;background:{banner_color};color:white;font-weight:600">{banner_text}</div>'

    # ── Reasoning chains ─────────────────────────────────────────────────
    chains_html = ""
    if verdicts:
        items = ""
        for v in sorted(verdicts, key=lambda x: {"CRITICAL":0,"HIGH":1,"MEDIUM":2,"LOW":3}.get(x.get("severity","LOW"),4)):
            sev   = v.get("severity", "HIGH")
            items += f"""<div class="chain">
  <div style="display:flex;justify-content:space-between;align-items:center">
    <span class="chain-id">{html.escape(v.get('chain_id',''))}</span>
    {_sev_badge(sev)}
  </div>
  <div style="font-weight:600;margin:6px 0">{html.escape(v.get('label',''))}</div>
  <div style="font-size:12px;color:#555">{html.escape(v.get('implication',''))}</div>
  <div style="font-size:12px;margin-top:6px">Confidence: <strong>{v.get('confidence',0):.2f}</strong> | ICs: {html.escape(str(v.get('triggered_ics','')))} </div>
</div>"""
        chains_html = f"""<div class="card">
  <div class="card-header"><h2>&#x1F9E0; Reasoning Chain Verdicts ({len(verdicts)})</h2></div>
  <div class="card-body">{items}</div>
</div>"""

    # ── IC findings ───────────────────────────────────────────────────────
    ic_html = ""
    all_ic_list = sum([v for v in ics.values() if isinstance(v, list)], [])
    if all_ic_list:
        all_ic_sorted = sorted(all_ic_list,
            key=lambda x: {"CRITICAL":0,"HIGH":1,"MEDIUM":2,"LOW":3}.get(x.get("severity","LOW"),4))
        items = ""
        for group in ["TEMPORAL","EXISTENCE","TRACE","STRUCTURAL"]:
            group_ics = [ic for ic in all_ic_sorted if ic.get("group") == group]
            if group_ics:
                items += f'<div class="group-header">{group} ({len(group_ics)})</div>'
                for ic in group_ics:
                    items += _finding_card(ic)
        ic_html = f"""<div class="card">
  <div class="card-header"><h2>&#x1F50E; Cross-Artifact Inconsistencies ({len(all_ic_list)})</h2></div>
  <div class="card-body">{items}</div>
</div>"""

    # ── Flagged artifacts table ───────────────────────────────────────────
    art_html = ""
    if flagged:
        rows = ""
        for a in sorted(flagged[:200], key=lambda x: -float(x.get("anomaly_score",0))):
            score = float(a.get("anomaly_score", 0))
            fname = html.escape(str(a.get("filename",""))[:60])
            path  = html.escape(str(a.get("path",""))[:80])
            tags  = html.escape(", ".join(a.get("rule_flags",[])[:5]))
            cls   = html.escape(str(a.get("overt_covert","?")))
            score_color = "#d32f2f" if score > 0.8 else ("#f57c00" if score > 0.5 else "#388e3c")
            rows += f"""<tr>
  <td><strong style="color:{score_color}">{score:.3f}</strong></td>
  <td>{fname}</td>
  <td style="font-size:11px;color:#666">{path}</td>
  <td style="font-size:11px">{tags}</td>
  <td>{cls}</td>
</tr>"""
        art_html = f"""<div class="card">
  <div class="card-header"><h2>&#x1F6A9; Top Flagged Artifacts (showing {min(200,len(flagged))} of {len(flagged)})</h2></div>
  <div class="card-body">
    <table>
      <thead><tr><th>Score</th><th>Filename</th><th>Path</th><th>Rules Fired</th><th>Class</th></tr></thead>
      <tbody>{rows}</tbody>
    </table>
  </div>
</div>"""

    # ── MITRE coverage ────────────────────────────────────────────────────
    # ML findings section
    ml_data  = report.get("ml_analysis", {})
    ml_total = ml_data.get("summary", {}).get("total_ml_findings", 0)
    ml_html  = ""
    if ml_total > 0:
        all_ml = sorted(
            ml_data.get("correlation",[]) + ml_data.get("behavioral",[]) + ml_data.get("temporal_burst",[]),
            key=lambda x: -x.get("score",0)
        )[:50]
        _sev_icon = {"CRITICAL":"&#x1F534;","HIGH":"&#x1F7E0;","MEDIUM":"&#x1F7E1;"}
        rows = "".join(
            f'<tr><td>{_sev_icon.get(f.get("severity","MEDIUM"),"&#x26AA;")}'
            f' {html.escape(f.get("ml_type",""))}</td>'
            f'<td>{html.escape(str(f.get("subject",""))[:60])}</td>'
            f'<td style="font-weight:600">{f.get("score",0):.2f}</td>'
            f'<td style="font-size:11px">{html.escape(str(f.get("explanation",""))[:100])}</td>'
            f'<td style="font-size:11px;color:#555">{html.escape(str(f.get("mitre_id","")))}</td></tr>'
            for f in all_ml
        )
        ml_html = (
            '<div class="card"><div class="card-header"><h2>&#x1F9E0; ML Engine Findings ('
            + str(ml_total) + ')</h2></div><div class="card-body">'
            '<table><thead><tr><th>Type</th><th>Subject</th><th>Score</th>'
            '<th>Explanation</th><th>MITRE</th></tr></thead>'
            '<tbody>' + rows + '</tbody></table></div></div>'
        )

    mitre_ids = {}
    for ic in all_ic_list:
        mid = ic.get("mitre_id","")
        if mid:
            mitre_ids[mid] = mitre_ids.get(mid,0) + 1
    mitre_html = ""
    if mitre_ids:
        rows = ""
        for mid, count in sorted(mitre_ids.items(), key=lambda x: -x[1]):
            url = MITRE_URL.format(mid.replace(".","/"))
            name = next((ic.get("mitre_name","") for ic in all_ic_list if ic.get("mitre_id")==mid),"")
            rows += f'<tr><td><a href="{url}" target="_blank">{html.escape(mid)}</a></td><td>{html.escape(name)}</td><td><strong>{count}</strong></td></tr>'
        mitre_html = f"""<div class="card">
  <div class="card-header"><h2>&#x1F5FA;&#xFE0F; MITRE ATT&CK Coverage</h2></div>
  <div class="card-body">
    <table>
      <thead><tr><th>Technique ID</th><th>Name</th><th>Findings</th></tr></thead>
      <tbody>{rows}</tbody>
    </table>
  </div>
</div>"""

    # ── Render ────────────────────────────────────────────────────────────
    rendered = HTML_TEMPLATE.format(
        hostname=html.escape(hostname),
        date=date,
        mode=html.escape(str(mode)),
        threshold=threshold,
        total_artifacts=f"{total_arts:,}",
        total_flagged=f"{total_flag:,}",
        flagged_color=flagged_color,
        total_ics=total_ics,
        total_chains=total_chains,
        critical_count=critical,
        analysis_time=f"{analysis_time:.1f}",
        verdict_banner=verdict_banner,
        chains_section=chains_html,
        ic_section=ic_html,
        artifacts_section=art_html,
        ml_section=ml_html,
        mitre_section=mitre_html,
    )

    with open(output_path, "w", encoding="utf-8") as f:
        f.write(rendered)

    return output_path
