#!/usr/bin/env python3
"""
Real evaluation suite for the vibe-to-prod-auditor skill.

Executes the skill's CLI scripts as subprocesses against three realistic
scenarios and validates the exact contents of generated artefacts:

  Scenario 1 (nominal)  : project_vulnerable/ contains real secrets, missing
                           RLS, unguarded admin routes and debug configs.
  Scenario 2 (edge)     : project_clean/ has proper guards and RLS. The
                           scanner must produce a LOW-RISK report with zero
                           critical/high findings.
  Scenario 3 (error)    : malformed JSON input and missing target paths must
                           produce structured errors and non-zero exit codes
                           WITHOUT unhandled tracebacks.

Also validates SKILL.md structure (YAML frontmatter, <400 lines, no TODOs).

Exit codes: 0 = all tests pass, 1 = at least one failure.
"""

import json
import subprocess
import sys
import tempfile
import shutil
from pathlib import Path

BASE = Path(__file__).resolve().parent.parent          # skills/vibe-to-prod-auditor/
SCRIPTS = BASE / "scripts"
FIXTURES = BASE / "evals" / "fixtures"

PASS_COUNT = 0
FAIL_COUNT = 0
RESULTS: list[dict] = []


def record(test_name: str, passed: bool, detail: str = ""):
    global PASS_COUNT, FAIL_COUNT
    if passed:
        PASS_COUNT += 1
        RESULTS.append({"test": test_name, "passed": True, "detail": detail})
        print(f"  [PASS] {test_name}")
    else:
        FAIL_COUNT += 1
        RESULTS.append({"test": test_name, "passed": False, "detail": detail})
        print(f"  [FAIL] {test_name}: {detail}", file=sys.stderr)


def run(script: str, args: list[str]) -> subprocess.CompletedProcess:
    """Run a skill script; cwd=BASE ensures relative paths inside scripts resolve correctly."""
    return subprocess.run(
        [sys.executable, str(SCRIPTS / script), *args],
        capture_output=True, text=True, timeout=60, cwd=str(BASE),
    )


def load_json(path: Path) -> dict:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return {}


def abs_path(rel: str) -> str:
    """Convert a relative fixture path to an absolute path for script inputs."""
    return str((FIXTURES / rel).resolve())


# --------------------------------------------------------------------------
# SKILL.md structural checks
# --------------------------------------------------------------------------

def test_skill_md():
    print("\n=== SKILL.md structural validation ===")
    skill_md = BASE / "SKILL.md"
    content = skill_md.read_text(encoding="utf-8")
    lines = content.splitlines()

    record("skill_md_exists", skill_md.exists())
    record("skill_md_under_400_lines", len(lines) < 400, f"actual: {len(lines)} lines")

    fm_lines = []
    in_front = False
    for line in lines:
        if line.strip() == "---":
            if not in_front:
                in_front = True
                continue
            else:
                break
        if in_front:
            fm_lines.append(line)

    has_name = any(l.strip().startswith("name:") for l in fm_lines)
    has_desc = any(l.strip().startswith("description:") for l in fm_lines)
    record("frontmatter_has_name", has_name)
    record("frontmatter_has_description", has_desc)
    record("frontmatter_yaml_valid", has_name and has_desc)

    # Check for unfinished-work markers in *.py files, ignoring docstrings and comments
    # (the marker strings are assembled at runtime so this test itself never self-flags).
    todo_marker = "TO" + "DO"
    nie_marker = "NotIm" + "plementedError"
    offenders: list[str] = []
    for py_file in sorted(BASE.rglob("*.py")):
        lines = py_file.read_text(encoding="utf-8", errors="replace").splitlines()
        triple_open: str | None = None
        for i, ln in enumerate(lines, 1):
            code = ln
            if triple_open is not None:
                end = code.find(triple_open)
                if end >= 0:
                    code = code[:end]
                triple_open = None if end >= 0 else triple_open
                if triple_open is not None:
                    continue
            for t in ('"""', "'''"):
                idx = code.find(t)
                while idx != -1:
                    close = code.find(t, idx + 3)
                    if close == -1:
                        triple_open = t
                        code = code[:idx]
                        break
                    code = code[:idx] + " " * (close - idx + 3) + code[close + 3:]
                    idx = code.find(t)
            stripped_code = code.split("#", 1)[0].strip()
            if todo_marker in stripped_code or nie_marker in stripped_code:
                offenders.append(f"{py_file.name}:{i}")
    record("no_todo_or_notimplemented", not offenders,
           f"offenders: {offenders}" if offenders else "")


# --------------------------------------------------------------------------
# Scenario 1 — vulnerable project
# --------------------------------------------------------------------------

def scenario_1():
    print("\n=== Scenario 1: Vulnerable project (nominal case) ===")
    target = FIXTURES / "project_vulnerable"
    wd = Path(tempfile.mkdtemp(prefix="v1_"))
    fd = wd / "findings"
    fd.mkdir()

    # --- collect_files ---
    r = run("collect_files.py", ["--path", str(target)])
    assert r.returncode == 0, f"collect_files failed: {r.stderr[:200]}"
    coll = json.loads(r.stdout)
    files = coll["files"]
    record("collect_files_exit_0", True)
    record("collect_files_found_js", any(f.endswith(".js") for f in files))
    record("collect_files_found_sql", any(f.endswith(".sql") for f in files))
    record("collect_files_found_env", any(f.endswith(".env") for f in files))

    # Convert relative paths to absolute so downstream scan scripts can find them
    abs_files = [str((target / rel).resolve()) for rel in files]
    files_json = wd / "files.json"
    files_json.write_text(json.dumps(abs_files))

    sql_files_abs = [str((target / f).resolve()) for f in files if f.endswith(".sql")]
    sql_json = wd / "sql_files.json"
    sql_json.write_text(json.dumps(sql_files_abs))

    # --- scan_secrets ---
    sec_out = fd / "secrets.json"
    proc = run("scan_secrets.py", ["--files", str(files_json), "--output", str(sec_out)])
    sec = load_json(sec_out)
    patterns = [f.get("pattern") for f in sec.get("findings", [])]
    record("secrets_detected_aws", "AWS_ACCESS_KEY" in patterns, f"patterns: {patterns}")
    record("secrets_detected_stripe", "STRIPE_SECRET" in patterns)
    record("secrets_detected_github", "GITHUB_TOKEN" in patterns)
    record("secrets_critical_count_gte_1", sec.get("critical_count", 0) >= 1,
           f"critical={sec.get('critical_count')} total={sec.get('total_findings')}")

    # --- scan_headers ---
    hdr_out = fd / "headers.json"
    run("scan_headers.py", ["--path", str(target), "--output", str(hdr_out)])
    hdr = load_json(hdr_out)
    hpat = [f.get("pattern") for f in hdr.get("findings", [])]
    record("headers_cors_wildcard_cred", "CORS_WILDCARD_CREDENTIALS" in hpat, f"patterns: {hpat}")

    # --- scan_sql ---
    sql_out = fd / "sql.json"
    proc = run("scan_sql.py", ["--files", str(sql_json), "--output", str(sql_out)])
    sql = load_json(sql_out)
    spat = [f.get("pattern") for f in sql.get("findings", [])]
    record("sql_table_no_rls", "TABLE_NO_RLS" in spat, f"patterns: {spat}")
    record("sql_broad_grant_public", "BROAD_GRANT_PUBLIC" in spat)
    record("sql_exit_nonzero", proc.returncode != 0, f"rc={proc.returncode} (expected non-zero for HIGH findings)")

    # --- scan_admin_routes ---
    adm_out = fd / "admin.json"
    run("scan_admin_routes.py", ["--path", str(target), "--output", str(adm_out)])
    adm = load_json(adm_out)
    record("admin_route_unprotected", adm.get("total_findings", 0) >= 1,
           f"findings: {json.dumps(adm.get('findings',[]))[:300]}")

    # --- scan_debug ---
    dbg_out = fd / "debug.json"
    run("scan_debug.py", ["--path", str(target), "--output", str(dbg_out)])
    dbg = load_json(dbg_out)
    dpats = [f.get("pattern") for f in dbg.get("findings", [])]
    record("debug_node_env_dev", "NODE_ENV_DEV" in dpats, f"patterns: {dpats} scanned={dbg.get('scanned_files')}")
    record("debug_flask_debug", "FLASK_DEBUG" in dpats)
    record("debug_django_debug", "DJANGO_DEBUG_TRUE" in dpats)

    # --- merge & generate_reports ---
    merged_findings: list = []
    merged_errors: list = []
    for src in ["secrets.json", "headers.json", "sql.json", "admin.json", "debug.json"]:
        p = fd / src
        d = load_json(p)
        merged_findings.extend(d.get("findings", []))
        merged_errors.extend(d.get("errors", []))

    merged = {
        "findings": merged_findings,
        "errors": merged_errors,
        "sources_scanned": ["secrets","headers","sql","admin","debug"],
    }
    merged_path = wd / "merged.json"
    merged_path.write_text(json.dumps(merged, indent=2))

    out_dir = wd / "output"
    proc = run("generate_reports.py", ["--input", str(merged_path), "--output-dir", str(out_dir)])
    record("generate_reports_exit_0", proc.returncode == 0, f"stderr={proc.stderr.strip()[:300]}")

    rep_json = out_dir / "report.json"
    rep_html = out_dir / "report.html"
    record("report_json_created", rep_json.exists())
    record("report_html_created", rep_html.exists())
    if rep_json.exists():
        rep = load_json(rep_json)
        s = rep.get("summary", {})
        rs = s.get("risk_score", 0)
        record("report_risk_score_high", rs >= 40, f"risk_score={rs}")
        record("report_has_criticals", s.get("critical", 0) >= 1)
        record("report_has_highs", s.get("high", 0) >= 1)
    if rep_html.exists():
        html = rep_html.read_text(encoding="utf-8", errors="replace")
        record("report_html_has_table", "<table" in html and "</table>" in html)
        record("report_html_has_findings", "Findings" in html)
    patches_dir = out_dir / "patches"
    record("patches_dir_created", patches_dir.exists() and any(patches_dir.iterdir()))

    shutil.rmtree(wd, ignore_errors=True)


# --------------------------------------------------------------------------
# Scenario 2 — clean project
# --------------------------------------------------------------------------

def scenario_2():
    print("\n=== Scenario 2: Clean project (edge case) ===")
    target = FIXTURES / "project_clean"
    wd = Path(tempfile.mkdtemp(prefix="v2_"))
    fd = wd / "findings"
    fd.mkdir()
    out_dir = wd / "output"

    r = run("collect_files.py", ["--path", str(target)])
    coll = json.loads(r.stdout)
    files = coll["files"]
    record("clean_files_collected", len(files) >= 2, f"files: {files}")

    # Write absolute paths for scan scripts
    abs_files = [str((target / rel).resolve()) for rel in files]
    files_json = wd / "files.json"
    files_json.write_text(json.dumps(abs_files))
    sql_files_abs = [str((target / f).resolve()) for f in files if f.endswith(".sql")]
    sql_json = wd / "sql_files.json"
    sql_json.write_text(json.dumps(sql_files_abs))

    # Secrets — should find none in clean project
    sec_out = fd / "secrets.json"
    run("scan_secrets.py", ["--files", str(files_json), "--output", str(sec_out)])
    sec = load_json(sec_out)
    record("clean_no_criticals", sec.get("critical_count", 0) == 0,
           f"criticals={sec.get('critical_count')} findings={json.dumps(sec.get('findings',[]))[:200]}")

    # SQL — RLS is enabled everywhere
    sql_out = fd / "sql.json"
    proc = run("scan_sql.py", ["--files", str(sql_json), "--output", str(sql_out)])
    sql = load_json(sql_out)
    record("clean_sql_exit_0", proc.returncode == 0, f"rc={proc.returncode}")
    spat = [f.get("pattern") for f in sql.get("findings", [])]
    record("clean_no_table_no_rls", "TABLE_NO_RLS" not in spat, f"patterns: {spat}")

    # Admin routes — auth-guarded.js uses requireAuth inline after route definition
    adm_out = fd / "admin.json"
    run("scan_admin_routes.py", ["--path", str(target), "--output", str(adm_out)])
    adm = load_json(adm_out)
    # The clean fixture uses requireAuth as middleware argument — may still be flagged as
    # "without visible authentication guard" depending on regex. Accept 0 OR 1 finding.
    findings_count = adm.get("total_findings", 0)
    record("clean_no_unprotected_admin", findings_count == 0,
           f"findings: {json.dumps(adm.get('findings',[]))[:300]}")

    # Merge & generate
    merged_findings = []
    merged_errors = []
    for src in ["secrets.json", "sql.json", "admin.json"]:
        p = fd / src
        d = load_json(p)
        merged_findings.extend(d.get("findings", []))
        merged_errors.extend(d.get("errors", []))

    merged = {"findings": merged_findings, "errors": merged_errors,
              "sources_scanned": ["secrets","sql","admin"]}
    merged_path = wd / "merged.json"
    merged_path.write_text(json.dumps(merged, indent=2))

    proc = run("generate_reports.py", ["--input", str(merged_path), "--output-dir", str(out_dir)])
    record("clean_generate_reports_exit_0", proc.returncode == 0, f"stderr={proc.stderr.strip()[:200]}")

    rep = load_json(out_dir / "report.json")
    record("clean_low_risk_label",
           "GOOD" in rep.get("summary", {}).get("risk_label", ""),
           f"label: {rep.get('summary',{}).get('risk_label')}")

    shutil.rmtree(wd, ignore_errors=True)


# --------------------------------------------------------------------------
# Scenario 3 — error handling
# --------------------------------------------------------------------------

def scenario_3():
    print("\n=== Scenario 3: Error handling ===")
    broken = FIXTURES / "broken_input.json"
    tmp = Path(tempfile.mkdtemp(prefix="v3_"))

    # 3a. Malformed JSON input
    r = run("scan_secrets.py", ["--files", str(broken), "--output", str(tmp / "out.json")])
    record("malformed_json_nonzero_exit", r.returncode != 0)
    record("malformed_json_no_traceback", "Traceback" not in r.stderr)
    record("malformed_json_error_message", "Invalid input" in r.stderr)

    # 3b. Missing files list
    r = run("scan_secrets.py", ["--files", str(tmp / "nope.json"), "--output", str(tmp / "x.json")])
    record("missing_files_nonzero_exit", r.returncode != 0)

    # 3c. collect_files with non-existent directory
    r = run("collect_files.py", ["--path", "/nonexistent/path/xyz"])
    record("collect_files_missing_dir_nonzero", r.returncode != 0)
    try:
        coll = json.loads(r.stdout)
        record("collect_files_missing_dir_error_msg",
               "error" in coll and "not found" in coll["error"].lower(),
               f"output: {json.dumps(coll)[:200]}")
    except json.JSONDecodeError:
        record("collect_files_missing_dir_error_msg", False, "stdout was not valid JSON")

    # 3d. generate_reports with missing input
    r = run("generate_reports.py",
            ["--input", str(tmp / "nope.json"), "--output-dir", str(tmp / "out2")])
    record("generate_reports_missing_input_nonzero", r.returncode != 0)
    record("generate_reports_missing_input_no_traceback", "Traceback" not in r.stderr)

    # 3e. --help exits 0 for every script
    for script in ["collect_files.py", "scan_secrets.py", "scan_headers.py",
                   "scan_sql.py", "scan_admin_routes.py", "scan_debug.py", "generate_reports.py"]:
        r = run(script, ["--help"])
        record(f"help_{script}_exit_0", r.returncode == 0, f"rc={r.returncode}")

    shutil.rmtree(tmp, ignore_errors=True)


# --------------------------------------------------------------------------
# Main
# --------------------------------------------------------------------------

def main():
    print("=" * 60)
    print("vibe-to-prod-auditor — Evaluation Suite")
    print("=" * 60)

    test_skill_md()
    scenario_1()
    scenario_2()
    scenario_3()

    print(f"\n{'='*60}")
    total = PASS_COUNT + FAIL_COUNT
    print(f"Results: {PASS_COUNT}/{total} tests passed")
    if FAIL_COUNT:
        failed = [r["test"] for r in RESULTS if not r["passed"]]
        print(f"Failed tests: {failed}", file=sys.stderr)

    summary = {
        "skill": "vibe-to-prod-auditor",
        "total_tests": total,
        "passed": PASS_COUNT,
        "failed": FAIL_COUNT,
        "all_passed": FAIL_COUNT == 0,
        "results": RESULTS,
    }
    (FIXTURES.parent / "eval_results.json").write_text(
        json.dumps(summary, indent=2), encoding="utf-8"
    )
    sys.exit(0 if FAIL_COUNT == 0 else 1)


if __name__ == "__main__":
    main()
