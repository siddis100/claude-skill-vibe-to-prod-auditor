#!/usr/bin/env python3
"""Collect scannable source files from a project directory."""

import argparse
import json
import sys
from pathlib import Path

SUPPORTED_EXTENSIONS = {".js", ".ts", ".tsx", ".jsx", ".py", ".sql", ".json"}
# .env is handled separately because Path.suffix ignores leading-dot names
SKIP_DIRS = {"node_modules", "dist", "build", "__pycache__", ".git", ".venv", "venv", "vendor", ".next"}


def _matches_ext(p: Path, exts: set[str]) -> bool:
    """Check if filename matches any supported extension, including hidden .env files."""
    # Standard extensions via suffix (works for .js, .ts, .py, .sql, .json, etc.)
    if p.suffix in exts:
        return True
    # Hidden files like .env / .env.local / .env.production — match by name
    return p.name in {".env", ".env.local", ".env.production", ".env.development", ".env.test"}


def collect_files(path: str, extensions: list[str], exclude: list[str]) -> dict:
    base = Path(path).resolve()
    if not base.is_dir():
        return {"error": f"Target directory not found: {path}", "files": []}

    ext_set = set()
    for ext in extensions:
        if not ext.startswith("."):
            ext = "." + ext
        ext_set.add(ext)

    exclude_set = set(exclude) | SKIP_DIRS
    results: list[str] = []
    errors: list[dict] = []

    for p in base.rglob("*"):
        if not p.is_file():
            continue
        rel = str(p.relative_to(base))
        parts = p.parts
        if any(part in exclude_set for part in parts):
            continue
        if not _matches_ext(p, ext_set):
            continue
        try:
            if p.stat().st_size == 0:
                continue
            results.append(rel)
        except OSError as e:
            errors.append({"file": rel, "error": str(e)})

    return {"path": path, "total_files": len(results), "files": sorted(results), "errors": errors}


def main():
    parser = argparse.ArgumentParser(description="Collect scannable source files.")
    parser.add_argument("--path", required=True, help="Root directory to scan")
    parser.add_argument("--extensions", nargs="+", default=["js", "ts", "py", "sql", "env"],
                        help="File extensions to include (without dot)")
    parser.add_argument("--exclude", nargs="*", default=[], help="Directory names to skip")
    args = parser.parse_args()

    result = collect_files(args.path, args.extensions, args.exclude)
    print(json.dumps(result, indent=2))
    if result.get("error"):
        sys.exit(1)
    sys.exit(0)


if __name__ == "__main__":
    main()
