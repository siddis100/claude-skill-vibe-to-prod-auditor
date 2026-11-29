#!/usr/bin/env python3
"""Detect debug/beta configurations that should not be present in production."""

import argparse
import json
import re
import sys
from pathlib import Path

DEBUG_PATTERNS: list[tuple[re.Pattern, str, str]] = [
    (re.compile(r'(?m)^\s*DEBUG\s*=\s*True\s*$'), "DJANGO_DEBUG_TRUE",
     "Django DEBUG mode is enabled. Never ship with DEBUG=True."),
    (re.compile(r'(?mi)^\s*debug\s*[:=]\s*(true|True|1|yes)\b'), "PYTHON_DEBUG_TRUE",
     "Python script has debug mode explicitly set."),
    (re.compile(r"(?m)^\s*NODE_ENV\s*=\s*development\s*$"), "NODE_ENV_DEV",
     "NODE_ENV set to 'development'. Production should use 'production'."),
    (re.compile(r"(?i)devtool\s*[:=]\s*['\"]?(source-map|eval|inline-source-map|hidden-source-map)['\"]?"),
     "DEVTOOLS_SOURCE_MAP", "Source maps enabled — exposes full source code in browser devtools."),
    (re.compile(r'(?i)console\.(log|debug|warn)\s*\([^)]*(password|secret|token|key|credential|authorization)'),
     "SENSITIVE_CONSOLE_LOG", "Console logging of potentially sensitive data detected."),
    (re.compile(r'(?m)^\s*FLASK_DEBUG\s*=\s*1\b'), "FLASK_DEBUG",
     "Flask debug mode enabled. Werkzeug debugger allows arbitrary code execution."),
    (re.compile(r'(?m)^\s*APPENV\s*[:=]\s*[\'"]?local[\'"]?'), "LOCAL_ENV_PROD",
     "Environment set to 'local' — likely running dev config in a deployed setting."),
]

# Note: intentionally does NOT exclude "fixtures" — test data may contain patterns worth flagging
EXCLUDE_DIRS = {"node_modules", "dist", "build", "__pycache__", ".git", ".venv",
                "venv", "vendor", "test", "tests", "__tests__"}


def _is_hidden_env(name: str) -> bool:
    """Return True for .env family files (Path.suffix returns '' for these)."""
    return name in {".env", ".env.local", ".env.production", ".env.development", ".env.test"}


def _matches_ext(p: Path) -> bool:
    exts = {".js", ".ts", ".py", ".yaml", ".yml", ".toml", ".cfg", ".ini", ".json"}
    if p.suffix in exts:
        return True
    return _is_hidden_env(p.name)


def _short_rel(filepath: Path) -> str:
    try:
        return str(filepath.relative_to(Path.cwd()))
    except ValueError:
        pass
    s = str(filepath)
    return s.lstrip("/") if s.startswith("/") else s


def scan_file(filepath: Path) -> list[dict]:
    findings = []
    basename_lower = filepath.name.lower()

    # Skip known safe documentation files
    if basename_lower in ("readme.md", "changelog.md", "contributing.md", "license", "note.txt"):
        return []

    try:
        text = filepath.read_text(encoding="utf-8", errors="replace")
    except OSError as e:
        return [{"file": _short_rel(filepath), "error": str(e)}]

    for i, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if not stripped:
            continue
        # Skip comment lines
        if stripped.startswith("#") or stripped.startswith("//") or stripped.startswith("/*"):
            continue
        for pattern, name, desc in DEBUG_PATTERNS:
            if pattern.search(line):
                findings.append({
                    "file": _short_rel(filepath),
                    "line": i,
                    "pattern": name,
                    "severity": "MEDIUM",
                    "description": desc,
                    "matched_line": stripped[:120],
                    "fix_suggestion": f"Remove or conditionally disable '{name}' before deploying to production.",
                })

    return findings


def main():
    parser = argparse.ArgumentParser(description="Scan for debug/beta configs in production code.")
    parser.add_argument("--path", required=True, help="Project root directory")
    parser.add_argument("--output", required=True, help="Output JSON file path")
    args = parser.parse_args()

    base = Path(args.path).resolve()
    all_findings: list[dict] = []
    scanned = 0

    for fp in base.rglob("*"):
        if not fp.is_file():
            continue
        if any(part in EXCLUDE_DIRS for part in fp.parts):
            continue
        if not _matches_ext(fp):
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

    out = Path(args.output)
    out.parent.mkdir(parents=True, exist_ok=True)
    with open(out, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)

    print(f"Debug scan complete: {len(all_findings)} findings in {scanned} files.", file=sys.stderr)
    sys.exit(1 if report["high_count"] > 0 or report["critical_count"] > 0 else 0)


if __name__ == "__main__":
    main()
