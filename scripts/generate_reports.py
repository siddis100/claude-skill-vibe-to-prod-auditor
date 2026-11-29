#!/usr/bin/env python3
"""Merge scan findings into a unified JSON report, HTML dashboard, and patch suggestions."""

import argparse
import json
import sys
from collections import defaultdict
from datetime import datetime
from pathlib import Path

SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}


def _risk_label(score: int) -> str:
    if score >= 70:
        return "DANGER — Do Not Ship"
    elif score >= 40:
        return "WARNING — Address Before Release"
    elif score >= 20:
        return "CAUTION — Review Recommended"
    else:
        return "GOOD — Low Risk"


def build_report(raw_findings: list, raw_errors: list, sources: list) -> dict:
    """Build a consistent merged report from raw lists."""
    def sort_key(f):
        sev = f.get("severity", "LOW")
        return (SEVERITY_ORDER.get(sev, 3), f.get("file", ""), f.get("line", 0))

    sorted_findings = sorted(raw_findings, key=sort_key)
    critical = sum(1 for f in sorted_findings if f.get("severity") == "CRITICAL")
    high = sum(1 for f in sorted_findings if f.get("severity") == "HIGH")
    medium = sum(1 for f in sorted_findings if f.get("severity") == "MEDIUM")
    risk_score = min(100, critical * 15 + high * 8 + medium * 3)

    return {
        "generated_at": datetime.utcnow().isoformat() + "Z",
        "sources_scanned": sources,
        "summary": {
            "total_findings": len(sorted_findings),
            "critical": critical,
            "high": high,
            "medium": medium,
            "risk_score": risk_score,
            "risk_label": _risk_label(risk_score),
        },
        "errors": raw_errors,
        "findings": sorted_findings,
    }


def merge_source_files(file_list: list[str]) -> tuple[list, list, list]:
    """Load multiple finding JSON files and flatten all findings/errors."""
    raw_findings: list = []
    raw_errors: list = []
    sources: list = []

    for fp_str in file_list:
        path = Path(fp_str)
        if not path.exists():
            raw_errors.append({"source": fp_str, "error": "File not found"})
            continue
        try:
            with open(path, "r", encoding="utf-8") as f:
                data = json.load(f)
            sources.append(path.name)
            # Accept nested or flat structure
            if isinstance(data, dict):
                findings = data.get("findings", [])
                errors = data.get("errors", [])
                if isinstance(findings, list):
                    raw_findings.extend(findings)
                if isinstance(errors, list):
                    raw_errors.extend(errors)
            elif isinstance(data, list):
                raw_findings.extend(data)
        except json.JSONDecodeError as e:
            raw_errors.append({"source": fp_str, "error": f"Invalid JSON: {e}"})
        except OSError as e:
            raw_errors.append({"source": fp_str, "error": str(e)})

    return raw_findings, raw_errors, sources


def generate_html(report: dict, output_path: str) -> None:
    """Produce a self-contained HTML dashboard from the merged report."""
    summary = report["summary"]
    findings = report["findings"]
    errors = report["errors"]

    severity_colors = {
        "CRITICAL": "#dc2626",
        "HIGH":     "#f97316",
        "MEDIUM":   "#eab308",
        "LOW":      "#22c55e",
        "UNKNOWN":  "#6b7280",
    }

    rows_html = ""
    for f in findings:
        sev = f.get("severity", "UNKNOWN")
        color = severity_colors.get(sev, "#6b7280")
        line_info = (f"<code>L{f['line']}</code>"
                     if f.get("line") is not None
                     else "<code>&mdash;</code>")
        desc = f.get("description", "")
        fix = f.get("fix_suggestion", "")
        file_short = Path(f.get("file", "")).name
        rows_html += (
            f'<tr>'
            f'<td><span style="background:{color};color:#fff;padding:2px 8px;'
            f'border-radius:4px;font-size:0.85em">{sev}</span></td>'
            f'<td><code>{f.get("pattern", "")}</code></td>'
            f'<td>{line_info} <small style="color:#475569">{file_short}</small></td>'
            f'<td>{desc}</td>'
            f'<td style="color:#94a3b8;font-size:0.9em">{fix}</td>'
            f'</tr>'
        )

    errors_html = ""
    for e in errors:
        errors_html += (
            f'<tr><td><code>{e.get("source", "")}</code></td>'
            f'<td>{e.get("error", "")}</td></tr>'
        )

    errors_section = (
        '<h2>Errors</h2>\n'
        '<table><thead><tr><th>Source</th><th>Error</th></tr></thead>'
        '<tbody>' + errors_html + '</tbody></table>'
        if errors else ""
    )

    rs = summary.get("risk_score", 0)
    sc = "#dc2626" if rs >= 70 else "#f97316" if rs >= 40 else "#eab308"
    sources_str = ", ".join(report.get("sources_scanned", [])) or "&mdash;"

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Security Audit Report &mdash; {report["generated_at"][:10]}</title>
<style>
  :root {{ font-family: system-ui, -apple-system, sans-serif; background: #0f172a; color: #e2e8f0; }}
  body {{ margin: 0; padding: 2rem; max-width: 1200px; margin-left: auto; margin-right: auto; }}
  h1 {{ color: #f8fafc; border-bottom: 2px solid #334155; padding-bottom: 0.5rem; }}
  h2 {{ color: #cbd5e1; margin-top: 2rem; }}
  .score-box {{ display: inline-block; padding: 1rem 2rem; border-radius: 12px;
    background: linear-gradient(135deg, #1e293b, #334155); margin: 1rem 0; }}
  .score-num {{ font-size: 3rem; font-weight: 800; color: {sc}; }}
  table {{ width: 100%; border-collapse: collapse; margin-top: 1.5rem; font-size: 0.95rem; }}
  th, td {{ text-align: left; padding: 0.75rem 1rem; border-bottom: 1px solid #1e293b; vertical-align: top; }}
  th {{ background: #1e293b; color: #94a3b8; font-weight: 600; text-transform: uppercase; font-size: 0.75rem; letter-spacing: 0.05em; }}
  tr:hover {{ background: #1e293b; }}
  code {{ background: #1e293b; padding: 2px 6px; border-radius: 4px; font-size: 0.88em; }}
  .stats {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(140px, 1fr)); gap: 1rem; margin: 1.5rem 0; }}
  .stat-card {{ background: #1e293b; padding: 1rem; border-radius: 8px; text-align: center; }}
  .stat-num {{ font-size: 2rem; font-weight: 700; }}
  .footer {{ margin-top: 2rem; color: #475569; font-size: 0.85rem; text-align: center; }}
</style>
</head>
<body>
<h1>&#x1F512; Security Audit Report</h1>
<p style="color:#94a3b8">Generated: {report["generated_at"]} &nbsp;|&nbsp; Sources: {sources_str}</p>

<div class="score-box">
  <div class="score-num">{rs}</div>
  <div style="color:#94a3b8">Risk Score / 100</div>
  <div style="margin-top:0.5rem;font-weight:600;color:#f8fafc">{summary.get('risk_label', '')}</div>
</div>

<div class="stats">
  <div class="stat-card"><div class="stat-num" style="color:#dc2626">{summary.get('critical',0)}</div><div class="stat-label">Critical</div></div>
  <div class="stat-card"><div class="stat-num" style="color:#f97316">{summary.get('high',0)}</div><div class="stat-label">High</div></div>
  <div class="stat-card"><div class="stat-num" style="color:#eab308">{summary.get('medium',0)}</div><div class="stat-label">Medium</div></div>
  <div class="stat-card"><div class="stat-num" style="color:#22c55e">{summary.get('total_findings',0)}</div><div class="stat-label">Total Issues</div></div>
</div>

<h2>Detailed Findings</h2>
<table>
<thead><tr><th>Severity</th><th>Pattern</th><th>Location</th><th>Description</th><th>Fix Suggestion</th></tr></thead>
<tbody>
{rows_html}
</tbody>
</table>

{errors_section}

<div class="footer">Produced by vibe-to-prod-auditor &middot; Agent Skills standard</div>
</body>
</html>"""

    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(html, encoding="utf-8")


def generate_patches(report: dict, patches_dir: str) -> list[str]:
    """Generate .patch suggestion files for each CRITICAL and HIGH finding."""
    created = []
    patch_root = Path(patches_dir)
    patch_root.mkdir(parents=True, exist_ok=True)

    critical_high = [f for f in report["findings"] if f.get("severity") in ("CRITICAL", "HIGH")]
    if not critical_high:
        return created

    lines_out = [
        f"# Patch Suggestions — vibe-to-prod-auditor",
        f"# Generated: {report['generated_at']}",
        f"# Total actionable items: {len(critical_high)}",
        "",
    ]
    for idx, f in enumerate(critical_high, start=1):
        lines_out.append(f"\n## #{idx} [{f.get('severity')}] {f.get('pattern', 'unknown')}")
        lines_out.append(f"- **File:** `{f.get('file', 'N/A')}`")
        if f.get("line"):
            lines_out.append(f"- **Line:** {f['line']}")
        lines_out.append(f"- **Description:** {f.get('description', '')}")
        lines_out.append(f"- **Suggested Fix:** {f.get('fix_suggestion', 'Review manually.')}")
        lines_out.append("")
        lines_out.append("---")
    lines_out.append("")

    patch_file = patch_root / "suggested-patches.md"
    patch_file.write_text("\n".join(lines_out), encoding="utf-8")
    created.append(str(patch_file))

    by_file: dict[str, list[dict]] = defaultdict(list)
    for f in critical_high:
        by_file[f.get("file", "unknown")].append(f)

    for filepath, issues in by_file.items():
        safe_name = "".join(c for c in Path(filepath).stem if c.isalnum()) or "unknown"
        pfile = patch_root / f"{safe_name}.patch.txt"
        plines = [f"# Auto-generated patch hints for {Path(filepath).name}", ""]
        for iss in issues:
            ln = iss.get("line", "?")
            plines.append(f"@@ Line {ln} :: {iss.get('pattern','')} @@")
            plines.append(f"FIX: {iss.get('fix_suggestion','')}")
            plines.append("")
        pfile.write_text("\n".join(plines), encoding="utf-8")
        created.append(str(pfile))

    return created


def main():
    parser = argparse.ArgumentParser(
        description="Generate audit reports from merged findings.")
    parser.add_argument("--input", required=True, help="Path to merged findings JSON")
    parser.add_argument("--output-dir", required=True, help="Directory for outputs")
    args = parser.parse_args()

    try:
        with open(args.input, "r", encoding="utf-8") as f:
            raw_data = json.load(f)
    except (json.JSONDecodeError, FileNotFoundError) as e:
        print(json.dumps({"error": str(e)}), file=sys.stderr)
        sys.exit(1)

    # Case 1: already a full report dict (has "summary" key)
    if isinstance(raw_data, dict) and "summary" in raw_data:
        report = raw_data
    # Case 2: raw findings list format produced by run_evals.py merge step
    elif isinstance(raw_data, dict) and "findings" in raw_data:
        report = build_report(
            raw_data.get("findings", []),
            raw_data.get("errors", []),
            raw_data.get("sources_scanned", []),
        )
    # Case 3: list of source-file paths to merge
    elif isinstance(raw_data, list):
        raw_findings, raw_errors, sources = merge_source_files(raw_data)
        report = build_report(raw_findings, raw_errors, sources)
    else:
        print(
            json.dumps({"error": "Input must be a report dict, a findings list, "
                                 "or a list of file paths"}),
            file=sys.stderr,
        )
        sys.exit(1)

    out = Path(args.output_dir)
    out.mkdir(parents=True, exist_ok=True)

    # Write JSON report
    report_path = out / "report.json"
    report_path.write_text(json.dumps(report, indent=2), encoding="utf-8")

    # Generate HTML dashboard
    html_path = str(out / "report.html")
    generate_html(report, html_path)

    # Generate patch suggestions
    patches_created = generate_patches(report, str(out / "patches"))

    print(f"Reports generated:", file=sys.stderr)
    print(f"  JSON: {report_path}", file=sys.stderr)
    print(f"  HTML: {html_path}", file=sys.stderr)
    if patches_created:
        print(f"  Patches: {', '.join(patches_created)}", file=sys.stderr)
    else:
        print(f"  Patches: none needed (no CRITICAL/HIGH findings)", file=sys.stderr)
    sys.exit(0)


if __name__ == "__main__":
    main()
