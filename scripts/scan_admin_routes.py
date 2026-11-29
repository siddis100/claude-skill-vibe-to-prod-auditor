#!/usr/bin/env python3
"""Scan source code for admin routes lacking authentication guards."""

import argparse
import json
import re
import sys
from pathlib import Path

# Route definition patterns by framework
ROUTE_PATTERNS = {
    "express": [
        re.compile(r'(?i)(app|router|server)\.(get|post|put|delete|patch)\s*\(\s*["\'](/admin|/dashboard|/settings|/users|/api/admin|/manage)'),
        re.compile(r'(?i)router\.(use|get|post|put|delete)\s*\(\s*["\'](/admin|/dashboard|/settings)'),
    ],
    "nextjs": [
        re.compile(r'(?i)export\s+default\s+function\s+\w+[Aa]dmin\w*'),
        re.compile(r'(?i)export\s+(async\s+)?function\s+getServerSideProps'),
        re.compile(r'(?i)export\s+const\s+metadata\s*=\s*\{[^}]*title:[^,]*admin'),
    ],
    "fastapi": [
        re.compile(r'(?i)@app\.(get|post|put|delete)\s*\(["\'](/admin|/dashboard|/settings|/manage)'),
        re.compile(r'(?i)@router\.(get|post|put|delete)\s*\(["\'](/admin|/dashboard|/settings)'),
    ],
    "flask": [
        re.compile(r'(?i)@(app|blueprint)\.(route|get|post|put|delete)\s*\(["\'](/admin|/dashboard|/settings)'),
    ],
}

AUTH_GUARD_PATTERNS = [
    re.compile(r'(?i)require[_ ]?auth|authenticate|is_authenticated|@login_required|@guard|@protected|@requires_auth|with_auth|auth_middleware|verify_token|check_permission|has_role|useAuth|isAuth'),
    re.compile(r'(?i)if\s+not\s+(user|request\.user|auth|token|session):'),
    re.compile(r'(?i)return\s+(401|403|Forbidden|Unauthorized)'),
    re.compile(r'(?i)throw\s+(new\s+)?(Error|UnauthorizedException|ForbiddenException)'),
]

EXCLUDE_PATHS = {"node_modules", "dist", "build", "__pycache__", ".git", "test", "tests", "spec", "__tests__"}


def has_auth_guard(lines: list[str], route_line_idx: int) -> bool:
    """Check if auth guard exists within 15 lines after route definition."""
    look_ahead = min(15, len(lines) - route_line_idx)
    context = "\n".join(lines[route_line_idx:route_line_idx + look_ahead])
    for pat in AUTH_GUARD_PATTERNS:
        if pat.search(context):
            return True
    return False


def scan_file(filepath: Path) -> list[dict]:
    findings = []
    try:
        text = filepath.read_text(encoding="utf-8", errors="replace")
    except OSError as e:
        return [{"file": str(filepath), "error": str(e)}]

    lines = text.splitlines()
    rel_path = str(filepath)

    for i, line in enumerate(lines, start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or stripped.startswith("//"):
            continue

        for framework, patterns in ROUTE_PATTERNS.items():
            for pat in patterns:
                if pat.search(stripped):
                    if not has_auth_guard(lines, i - 1):
                        findings.append({
                            "file": rel_path,
                            "line": i,
                            "pattern": f"UNPROTECTED_{framework.upper()}_ADMIN_ROUTE",
                            "severity": "HIGH",
                            "description": f"Admin/dashbord route detected ({framework}) without visible authentication guard.",
                            "route_line": stripped[:100],
                            "fix_suggestion": f"Add authentication middleware or decorator to protect this route.",
                        })
                    break  # avoid duplicate matches on same line

    return findings


def main():
    parser = argparse.ArgumentParser(description="Find unprotected admin/dashboard routes.")
    parser.add_argument("--path", required=True, help="Project root directory")
    parser.add_argument("--output", required=True, help="Output JSON file path")
    args = parser.parse_args()

    base = Path(args.path)
    all_findings: list[dict] = []
    scanned = 0

    extensions = [".js", ".ts", ".tsx", ".jsx", ".py"]
    for ext in extensions:
        for fp in base.rglob(f"*{ext}"):
            parts = fp.parts
            if any(p in EXCLUDE_PATHS for p in parts):
                continue
            findings = scan_file(fp)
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

    with open(args.output, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)

    print(f"Admin route scan complete: {len(all_findings)} findings in {scanned} files.", file=sys.stderr)
    sys.exit(1 if report["high_count"] > 0 else 0)


if __name__ == "__main__":
    main()
