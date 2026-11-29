#!/usr/bin/env python3
"""Scan source files for CORS misconfigs and missing security headers."""

import argparse
import json
import re
import sys
from pathlib import Path

# Match wildcard origin: Allow-Origin = '*' in various syntaxes
WILDCARD_ORIGIN_PATTERNS = [
    re.compile(r'(?i)access-control-allow-origin\s*[:=]\s*[\'\"]?\s*\*\s*[\'\"]?'),
    # JavaScript res.setHeader('Access-Control-Allow-Origin', '*');
    re.compile(r"(?i)\.setHeader\s*\(\s*['\"]Access-Control-Allow-Origin['\"],\s*['\"]\*['\"]"),
    re.compile(r"(?i)\.header\s*\(\s*['\"]Access-Control-Allow-Origin['\"],\s*['\"]\*\s*['\"]"),
    re.compile(r"(?i)cors\(\s*\{[^}]*origin\s*:\s*['\"]\*['\"]"),
]

CREDENTIALS_TRUE_PATTERNS = [
    re.compile(r'(?i)access-control-allow-credentials\s*[:=]\s*[\'\"]?(true|True)'),
    re.compile(r"(?i)\.setHeader\s*\(\s*['\"]Access-Control-Allow-Credentials['\"],\s*['\"]true['\"]"),
    re.compile(r"(?i)\.header\s*\(\s*['\"]Access-Control-Allow-Credentials['\"],\s*['\"]true['\"]"),
]

MISSING_HEADERS = [
    ("X-Content-Type-Options", re.compile(r'(?i)x-content-type-options')),
    ("X-Frame-Options",        re.compile(r'(?i)\bx-frame-options\b')),
    ("Content-Security-Policy",re.compile(r'(?i)\bcontent-security-policy\b')),
    ("Strict-Transport-Security", re.compile(r'(?i)(?:strict.transport.security|hsts)')),
    ("X-XSS-Protection",       re.compile(r'(?i)\bx-xss-protection\b')),
]
HEADER_SETTER_KWS = {"res.header", ".set(", "header(", "app.use", "middleware", "helmet", "setHeader"}


def _short_rel(fp: Path) -> str:
    try:
        return str(fp.relative_to(Path.cwd()))
    except ValueError:
        s = str(fp)
        return s.lstrip("/") if s.startswith("/") else s


def scan_file(filepath: Path) -> list[dict]:
    findings = []
    try:
        text = filepath.read_text(encoding="utf-8", errors="replace")
    except OSError as e:
        return [{"file": _short_rel(filepath), "error": str(e)}]

    lines = text.splitlines()
    full_text = "\n".join(lines)

    # Check for wildcard origin + credentials combo
    has_wildcard = any(p.search(full_text) for p in WILDCARD_ORIGIN_PATTERNS)
    has_credentials = any(p.search(full_text) for p in CREDENTIALS_TRUE_PATTERNS)
    if has_wildcard and has_credentials:
        findings.append({
            "file": _short_rel(filepath),
            "line": None,
            "pattern": "CORS_WILDCARD_CREDENTIALS",
            "severity": "CRITICAL",
            "description": "Access-Control-Allow-Origin: * combined with Allow-Credentials: true exposes users to credential theft via cross-origin requests.",
            "fix_suggestion": "Replace '*' with a specific allowed origin from an allowlist.",
        })

    # Missing security headers when header-setting code is present
    if any(kw in full_text.lower() for kw in HEADER_SETTER_KWS):
        defined_headers: set[str] = set()
        for hdr_name, hdr_re in MISSING_HEADERS:
            if hdr_re.search(full_text):
                defined_headers.add(hdr_name)
        for hdr_name, _ in MISSING_HEADERS:
            if hdr_name not in defined_headers:
                findings.append({
                    "file": _short_rel(filepath),
                    "line": None,
                    "pattern": f"MISSING_{hdr_name.replace('-', '_')}",
                    "severity": "MEDIUM",
                    "description": f"'{hdr_name}' header is never defined despite apparent header-setting middleware being present.",
                    "fix_suggestion": f"Add '{hdr_name}' header configuration to your middleware/response setup.",
                })

    return findings


def main():
    parser = argparse.ArgumentParser(description="Scan for CORS and security header issues.")
    parser.add_argument("--path", required=True, help="Directory to scan")
    parser.add_argument("--output", required=True, help="Output JSON file path")
    args = parser.parse_args()

    base = Path(args.path)
    all_findings: list[dict] = []
    scanned_files = 0
    skip_dirs = {"node_modules", "dist", "build", "__pycache__", ".git", ".venv", "venv"}
    exts = [".js", ".ts", ".tsx", ".jsx", ".py", ".env"]

    for ext in exts:
        for fp in base.rglob(f"*{ext}"):
            parts = fp.parts
            if any(p in skip_dirs for p in parts):
                continue
            findings = scan_file(fp)
            scanned_files += 1
            all_findings.extend(findings)

    report = {
        "scanned_files": scanned_files,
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

    print(f"Header scan complete: {len(all_findings)} findings in {scanned_files} files.", file=sys.stderr)
    sys.exit(1 if report["critical_count"] > 0 else 0)


if __name__ == "__main__":
    main()
