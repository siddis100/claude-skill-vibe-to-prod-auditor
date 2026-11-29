#!/usr/bin/env python3
"""Scan source files for hardcoded secrets and API keys."""

import argparse
import json
import os
import re
import sys
from pathlib import Path

# Pattern catalog: (name, compiled_regex, description)
SECRET_PATTERNS: list[tuple[str, re.Pattern, str]] = [
    # AWS Access Key ID — starts with AKIA, followed by exactly 16 uppercase alphanum chars
    ("AWS_ACCESS_KEY", re.compile(r'AKIA[A-Z0-9]{16}'), "AWS Access Key ID"),
    # AWS Secret Access Key
    ("AWS_SECRET_KEY", re.compile(
        r'(?i)\b[Aa]ws[_\-]?[Ss]ecret[_\-]?[Kk]ey["\']?\s*[:=]\s*["\']?([A-Za-z0-9/+=]{40})'),
     "AWS Secret Access Key"),
    # GitHub Personal Access Token
    ("GITHUB_TOKEN", re.compile(r'ghp_[A-Za-z0-9_]{36}'), "GitHub Personal Access Token"),
    # Stripe secret key (test or live)
    ("STRIPE_SECRET", re.compile(r'sk_(test|live)_[0-9a-zA-Z]{20,}'), "Stripe Secret Key"),
    # Slack bot/user token
    ("SLACK_BOT_TOKEN", re.compile(r'xoxb-[A-Za-z0-9\-]{10,}'), "Slack Bot Token"),
    # OpenAI key
    ("OPENAI_KEY", re.compile(r'sk-[A-Za-z0-9]{20,}'), "OpenAI API Key"),
    # Generic API key pattern
    ("GENERIC_API_KEY", re.compile(
        r'(?i)["\']?(api[_\-]?key|apikey)["\']?\s*[:=]\s*["\']?([A-Za-z0-9]{20,})'),
     "Generic API Key"),
    # Private key block
    ("PRIVATE_KEY", re.compile(
        r'-----BEGIN (RSA|EC|DSA|PGP)? PRIVATE KEY-----'), "Private Key Block"),
    # Database connection string with embedded password
    ("DATABASE_URL_WITH_PASS", re.compile(
        r'(?i)(postgres|mysql|mongodb|redis)://[^:\s]+:[^@\s]+@'),
     "Connection String with Password"),
    # JWT secret
    ("JWT_SECRET", re.compile(
        r'(?i)\bjwt[_\-]?secret["\']?\s*[:=]\s*["\']?([^\s"\']{20,})'),
     "JWT Secret"),
    # SendGrid key
    ("SENDGRID_KEY", re.compile(r'SG\.[A-Za-z0-9\-._~]{20,}'), "SendGrid API Key"),
]

# Only exclude genuine mock/stub placeholders, NOT real example credentials
def _is_exclude_match(line: str) -> bool:
    """Only skip lines where exclusion keywords appear in variable names or paths,
    not in secret values (e.g., AWS example key AKIAIOSFODNN7EXAMPLE should still be caught)."""
    # Split on = or : to get LHS (variable name part)
    lhs_end = len(line)
    for sep in ('=', ':'):
        idx = line.find(sep)
        if 0 <= idx < len(line) - 1:
            lhs_end = min(lhs_end, idx)
    lhs = line[:lhs_end]

    for kw in ('_TEST', '_MOCK', 'stub', 'fixture'):
        m = re.search(rf'\b{re.escape(kw)}\b', lhs, re.IGNORECASE)
        if m:
            return True
    return False


def _is_hidden_env(name: str) -> bool:
    return name in {".env", ".env.local", ".env.production", ".env.development", ".env.test"}


def _short_rel(filepath: Path) -> str:
    try:
        return str(filepath.relative_to(Path.cwd()))
    except ValueError:
        pass
    s = str(filepath)
    return s.lstrip("/") if s.startswith("/") else s


def scan_file(filepath: Path) -> list[dict]:
    findings = []
    try:
        text = filepath.read_text(encoding="utf-8", errors="replace")
    except OSError as e:
        return [{"file": _short_rel(filepath), "error": str(e)}]

    lines = text.splitlines()
    for i, line in enumerate(lines, start=1):
        stripped = line.strip()
        if not stripped:
            continue
        # Skip comment lines (.env uses #, JS/TS uses //, SQL uses --)
        if stripped.startswith("#") or stripped.startswith("//") or stripped.startswith("--"):
            continue
        if _is_exclude_match(line):
            continue
        for name, pat, desc in SECRET_PATTERNS:
            if pat.search(line):
                masked = re.sub(
                    r'([A-Za-z0-9+/=]{8})([A-Za-z0-9+/=]*)', r'\1****', stripped
                )
                findings.append({
                    "file": _short_rel(filepath),
                    "line": i,
                    "pattern": name,
                    "severity": "CRITICAL",
                    "description": desc,
                    "masked_line": masked[:120],
                    "raw_excerpt": stripped[:120],
                })
                break  # one finding per line max
    return findings


def _is_scannable(filepath: Path) -> bool:
    """Check if a file path should be included in scanning."""
    # Accept files with standard extensions
    accepted = {".js", ".ts", ".tsx", ".jsx", ".py", ".sql", ".json",
                ".yaml", ".yml", ".toml", ".cfg", ".ini", ".env"}
    if filepath.suffix in accepted:
        return True
    # Also accept hidden .env family files
    if _is_hidden_env(filepath.name):
        return True
    return False


def main():
    parser = argparse.ArgumentParser(description="Scan files for hardcoded secrets.")
    parser.add_argument("--files", required=True, help="Path to JSON array of file paths")
    parser.add_argument("--output", required=True, help="Output JSON file path")
    parser.add_argument("--verbose", action="store_true", help="Print progress to stderr")
    args = parser.parse_args()

    input_path = Path(args.files)
    if not input_path.exists():
        print(json.dumps({"error": f"Invalid input file: {input_path} not found"}), file=sys.stderr)
        sys.exit(1)

    try:
        with open(input_path, "r", encoding="utf-8") as f:
            file_list = json.load(f)
    except json.JSONDecodeError as e:
        print(json.dumps({"error": f"Invalid input file: {e}"}), file=sys.stderr)
        sys.exit(1)

    all_findings: list[dict] = []
    scanned = 0
    errors: list[dict] = []

    for fp_str in file_list:
        fp = Path(fp_str)
        # Resolve to absolute if relative
        if not fp.is_absolute():
            fp = Path.cwd() / fp
        fp = fp.resolve()
        if not fp.exists():
            errors.append({"file": fp_str, "error": "File not found"})
            scanned += 1
            continue
        if not _is_scannable(fp):
            continue
        if args.verbose:
            print(f"  Scanning: {fp}", file=sys.stderr)
        result = scan_file(fp)
        scanned += 1
        for item in result:
            if "error" in item:
                errors.append(item)
            else:
                all_findings.append(item)

    report = {
        "scanned_files": scanned,
        "total_findings": len(all_findings),
        "critical_count": sum(1 for f in all_findings if f.get("severity") == "CRITICAL"),
        "high_count": sum(1 for f in all_findings if f.get("severity") == "HIGH"),
        "medium_count": sum(1 for f in all_findings if f.get("severity") == "MEDIUM"),
        "errors": errors,
        "findings": all_findings,
    }

    out_path = Path(args.output)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)

    print(f"Secret scan complete: {len(all_findings)} findings in {scanned} files.", file=sys.stderr)
    sys.exit(1 if report["critical_count"] > 0 else 0)


if __name__ == "__main__":
    main()
