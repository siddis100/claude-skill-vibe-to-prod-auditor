---
name: vibe-to-prod-auditor
description: >
  Triggers when the user asks to audit a codebase for security vulnerabilities,
  scan for exposed secrets, check Supabase RLS policies, validate CORS/WASM configs,
  or review Stripe webhook signing. Also triggers on requests like "security scan",
  "find leaked keys", "audit my repo", or "check deployment safety".
version: 1.0.0
min_claude_version: 2025.01.01
---

# Vibe-to-Prod Auditor — Security Gatekeeper

Scans a project directory for common production-security anti-patterns across
JS/TS, Python, SQL, and `.env` files. Produces a prioritised JSON report plus an
HTML dashboard and optional patch suggestions.

## When to Use This Skill

Invoke when the user:
- Asks you to scan a repository for security issues before deploy
- Requests detection of exposed secrets or API keys in source code
- Wants a pre-production compliance gate (Supabase RLS, Stripe sigs, CORS)
- Asks "is this safe to ship?" or "what security problems does this have?"

## Pre-flight Checks

Before starting, verify:
1. The target path exists and is readable
2. At least one supported file type is present (`*.js`, `*.ts`, `*.py`, `*.sql`, `*.env`, `package.json`)
3. The user has not excluded specific paths via `--exclude`

If the target path does not exist, exit with code 1 and message:
`Error: Target directory not found: <path>`

## Workflow

### Step 1 — Collect Files

Run `scripts/collect_files.py` passing the target directory and optional exclude list.
Example invocation:

```bash
python scripts/collect_files.py --path /project --extensions js ts py sql env --exclude node_modules dist __pycache__
```

The script outputs a JSON array of relative paths to stdout. If no files are
found, print a warning and exit 0 with an empty array — nothing to scan.

Store the output in a temporary variable (do not write to disk).

### Step 2 — Scan for Secrets

Run `scripts/scan_secrets.py` against the collected file paths.

```bash
python scripts/scan_secrets.py --files <json-array-file> --output findings_secrets.json
```

The script detects:
- Hardcoded API keys (AWS, GCP, Stripe, GitHub, Slack, OpenAI, etc.)
- Private keys and certificates
- Database connection strings with embedded passwords
- Tokens in `.env` files checked into version control

### Step 3 — Scan for CORS & Header Misconfigs

Run `scripts/scan_headers.py`.

```bash
python scripts/scan_headers.py --path /project --output findings_headers.json
```

Detects:
- `Access-Control-Allow-Origin: *` paired with `Access-Control-Allow-Credentials: true`
- Overly permissive `Access-Control-Allow-Methods` and `Allow-Headers`
- Missing `X-Content-Type-Options` or `X-Frame-Options` headers

### Step 4 — Scan SQL for Missing RLS

Run `scripts/scan_sql.py` on all `.sql` files.

```bash
python scripts/scan_sql.py --files <json-array-file> --output findings_sql.json
```

Detects:
- Tables with no Row-Level Security policy defined
- Policies granting overly broad access (e.g. FULL on public tables)
- Hardcoded credentials in migration scripts

### Step 5 — Scan for Unprotected Admin Routes

Run `scripts/scan_admin_routes.py`.

```bash
python scripts/scan_admin_routes.py --path /project --output findings_admin.json
```

Detects:
- Routes under `/admin`, `/dashboard`, `/settings` without middleware guards
- Next.js pages with no auth check in `getServerSideProps` or `_app.tsx`
- FastAPI/Flask routes missing `@require_auth` decorators
- Express middleware that skips authentication for certain paths

### Step 6 — Scan for Debug/Leak Config in Prod

Run `scripts/scan_debug.py`.

```bash
python scripts/scan_debug.py --path /project --output findings_debug.json
```

Detects:
- `DEBUG=True` or `NODE_ENV=production` missing from `.env.production`
- Django `DEBUG = True` in settings files
- Source maps enabled in production builds (`devtool: 'source-map'`)
- verbose logging of sensitive data in error handlers

### Step 7 — Merge & Classify

Load all finding JSONs and merge them into a single report. Assign severity:

| Finding Type                  | Default Severity |
|-------------------------------|-----------------|
| Exposed secret/key            | CRITICAL        |
| Table without RLS             | HIGH            |
| CORS wildcard + credentials   | CRITICAL        |
| Admin route without auth      | HIGH            |
| Debug mode in prod config     | MEDIUM          |
| Missing security headers      | MEDIUM          |
| Overly broad SQL policy       | HIGH            |
| Webhook without signature chk | HIGH            |

Count totals per severity and compute a risk score (0–100):
- Each CRITICAL = 15 points
- Each HIGH = 8 points
- Each MEDIUM = 3 points
- Cap at 100.

### Step 8 — Generate Reports

Run `scripts/generate_reports.py` to produce three artefacts:

```bash
python scripts/generate_reports.py \
  --input merged_findings.json \
  --risk-score 72 \
  --output-dir ./audit_output
```

Outputs:
- `audit_output/report.json` — machine-readable findings
- `audit_output/report.html` — human-readable dashboard using `assets/template.html`
- `audit_output/patches/` — directory with `.patch` suggestions for each CRITICAL/HIGH issue

### Step 9 — Present Summary

Display a concise summary to the user:

```
Scan complete.
Found 12 issues: 3 CRITICAL, 5 HIGH, 4 MEDIUM
Risk score: 72/100
Report saved to: audit_output/report.html
Patches saved to: audit_output/patches/
```

Exit with code 0 on success, code 1 if any CRITICAL findings exist (signals
the user to address them before shipping).

## Error Handling

All scripts must handle:
- **Missing files**: log warning, skip, continue
- **Malformed JSON**: return structured error, do not crash
- **Permission errors**: log error, skip the file, continue
- **Empty results**: still produce valid (empty) reports

Never suppress errors silently. Every error must appear in the JSON report under
a `"errors"` key with filename, line number, and message.

## Edge Cases

1. **No supported files found** → exit 0 with empty report, message:
   `"No scannable files found in target path."`
2. **Target is a single file** → scan just that file; skip recursive discovery.
3. **Nested `.env` files** → always include `*.env`, `*.env.local`, `*.env.production`.
4. **Binary files** → skip automatically (detected by magic bytes or extension).
5. **Symlinks** → resolve and scan the target; warn if circular.
6. **Large repos (>500 MB)** → add a progress indicator; allow `--max-depth` flag.

## Tool Invocations

| Script                    | Purpose                              |
|---------------------------|--------------------------------------|
| `scripts/collect_files.py` | Discover all target files            |
| `scripts/scan_secrets.py`  | Find hardcoded secrets and API keys  |
| `scripts/scan_headers.py`  | Check CORS and security headers      |
| `scripts/scan_sql.py`      | Audit SQL for missing RLS policies   |
| `scripts/scan_admin_routes.py` | Locate unprotected admin routes  |
| `scripts/scan_debug.py`    | Detect debug/beta config in prod     |
| `scripts/generate_reports.py` | Produce final JSON + HTML reports |

Use these exact commands inside your agent workflow. Do not hard-code paths
different from those listed here.

## Post-scan Actions

After presenting the summary, offer the user:
1. View the full HTML report in a browser
2. Apply all suggested patches automatically
3. Re-run the scan after fixes to confirm remediation
4. Export findings as CSV for ticketing systems (Jira, Linear)

Do not modify source files unless explicitly requested with `--apply-patches`.

## References

Full vulnerability pattern definitions and threshold values are documented in
`references/patterns.md` and `references/severity-rules.md`. Read those files
when the user asks about how a specific rule was derived.
