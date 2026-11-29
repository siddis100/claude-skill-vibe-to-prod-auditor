#!/usr/bin/env python3
"""Scan SQL files for missing Row-Level Security policies and overly permissive grants."""

import argparse
import json
import re
import sys
from pathlib import Path

CREATE_TABLE_RE = re.compile(r'(?mi)^CREATE\s+TABLE\s+(\w+)\s*\(')
ENABLE_RLS_RE = re.compile(r'(?i)\bENABLE\s+ROW\s+LEVEL\s+SECURITY\b')
DROP_DISABLE_RLS_RE = re.compile(r'(?i)\b(DISABLE)\s+.*ROW\s+LEVEL\s+SECURITY\b')
GRANT_ALL_TO_PUBLIC_RE = re.compile(
    r'(?mi)^GRANT\s+ALL(\s+\S+)*\s+ON\s+(?:TABLE\s+)?([a-zA-Z_]\w*)\s+TO\s+PUBLIC\s*;'
)
# Match specific DML grants to PUBLIC on a single line
GRANT_DML_TO_PUBLIC_RE = re.compile(
    r'(?mi)^GRANT\s+(SELECT|INSERT|UPDATE|DELETE)(\s+\S+)*\s+ON\s+(?:TABLE\s+)?([a-zA-Z_]\w*)\s+TO\s+PUBLIC\s*;'
)


def _short_rel(fp: Path) -> str:
    try:
        return str(fp.relative_to(Path.cwd()))
    except ValueError:
        s = str(fp)
        return s.lstrip("/") if s.startswith("/") else s


def sql_line_number(sql_text: str, char_pos: int) -> int:
    """Return 1-based line number for a character position."""
    return sql_text.count("\n", 0, char_pos) + 1


def scan_sql_file(filepath: Path) -> list[dict]:
    findings = []
    try:
        text = filepath.read_text(encoding="utf-8", errors="replace")
    except OSError as e:
        return [{"file": _short_rel(filepath), "error": str(e)}]

    tables_found: dict[str, int] = {}
    tables_with_rls: set[str] = set()

    for m in CREATE_TABLE_RE.finditer(text):
        tbl = m.group(1).lower()
        if tbl not in tables_found:
            tables_found[tbl] = sql_line_number(text, m.start())

    for m in ENABLE_RLS_RE.finditer(text):
        tables_with_rls.add("*global*")

    for m in DROP_DISABLE_RLS_RE.finditer(text):
        findings.append({
            "file": _short_rel(filepath),
            "line": sql_line_number(text, m.start()),
            "pattern": "DISABLE_RLS",
            "severity": "HIGH",
            "description": "Row-Level Security is being disabled. This removes table-level access controls.",
            "fix_suggestion": "Ensure RLS remains enabled; add explicit policies for each role.",
        })

    for line_no, line_text in enumerate(text.splitlines(), start=1):
        stripped = line_text.strip()
        if not stripped or stripped.startswith("--"):
            continue

        m = GRANT_ALL_TO_PUBLIC_RE.match(stripped)
        if m:
            tbl = m.group(2).lower()
            findings.append({
                "file": _short_rel(filepath),
                "line": line_no,
                "pattern": "BROAD_GRANT_PUBLIC",
                "severity": "HIGH",
                "description": f"Table '{tbl}' has GRANT ALL issued to PUBLIC, bypassing intended access controls.",
                "fix_suggestion": f"Remove public grant on '{tbl}'. Use role-based policies instead.",
            })

        m = GRANT_DML_TO_PUBLIC_RE.match(stripped)
        if m:
            dml = m.group(1).upper()
            tbl = m.group(3).lower()
            findings.append({
                "file": _short_rel(filepath),
                "line": line_no,
                "pattern": "PUBLIC_SELECT_GRANT",
                "severity": "MEDIUM",
                "description": f"{dml} privilege on '{tbl}' granted to PUBLIC role.",
                "fix_suggestion": f"Remove PUBLIC grant on '{tbl}'; require specific role.",
            })

    rls_globally_enabled = "*global*" in tables_with_rls
    for tbl, ln in sorted(tables_found.items()):
        if tbl not in tables_with_rls and not rls_globally_enabled:
            findings.append({
                "file": _short_rel(filepath),
                "line": ln,
                "pattern": "TABLE_NO_RLS",
                "severity": "HIGH",
                "description": f"Table '{tbl}' has no ENABLE ROW LEVEL SECURITY policy.",
                "fix_suggestion": f"Add: ALTER TABLE {tbl} ENABLE ROW LEVEL SECURITY; then CREATE POLICY.",
            })

    return findings


def main():
    parser = argparse.ArgumentParser(description="Scan SQL files for missing RLS policies.")
    parser.add_argument("--files", required=True, help="Path to JSON array of .sql file paths")
    parser.add_argument("--output", required=True, help="Output JSON file path")
    args = parser.parse_args()

    input_path = Path(args.files)
    if not input_path.exists():
        print(json.dumps({"error": f"Invalid input: file not found: {input_path}"}), file=sys.stderr)
        sys.exit(1)
    try:
        with open(input_path, "r", encoding="utf-8") as f:
            file_list = json.load(f)
    except json.JSONDecodeError as e:
        print(json.dumps({"error": f"Invalid input: {e}"}), file=sys.stderr)
        sys.exit(1)

    all_findings: list[dict] = []
    scanned = 0

    for fp_str in file_list:
        fp = Path(fp_str)
        if not fp.is_absolute():
            fp = Path.cwd() / fp
        fp = fp.resolve()
        if not fp.exists():
            continue
        if fp.suffix.lower() != ".sql":
            continue
        findings = scan_sql_file(fp)
        scanned += 1
        all_findings.extend(findings)

    report = {
        "scanned_files": scanned,
        "total_findings": len(all_findings),
        "critical_count": sum(1 for f in all_findings if f.get("severity") == "CRITICAL"),
        "high_count": sum(1 for f in all_findings if f.get("severity") == "HIGH"),
        "medium_count": sum(1 for f in all_findings if f.get("severity") == "MEDIUM"),
        "findings": all_findings,
    }

    out = Path(args.output)
    out.parent.mkdir(parents=True, exist_ok=True)
    with open(out, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)

    print(f"SQL scan complete: {len(all_findings)} findings in {scanned} files.", file=sys.stderr)
    sys.exit(1 if report["high_count"] > 0 or report["critical_count"] > 0 else 0)


if __name__ == "__main__":
    main()
