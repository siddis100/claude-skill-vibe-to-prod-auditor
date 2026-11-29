# Vulnerability Pattern Catalog

This file documents every detection pattern used by the `vibe-to-prod-auditor`
skill. It is referenced by `SKILL.md` during workflow step descriptions.

---

## Secret Detection Patterns

| Pattern Name             | Regex                                        | Severity | Description                                   |
|--------------------------|----------------------------------------------|----------|-----------------------------------------------|
| AWS_ACCESS_KEY           | `AKIA[0-9A-Z]{16}`                           | CRITICAL | AWS Access Key ID hardcoded in source         |
| AWS_SECRET_KEY           | See `scan_secrets.py`                        | CRITICAL | AWS secret key assigned in code               |
| GITHUB_TOKEN             | `ghp_[A-Za-z0-9_]{36}`                       | CRITICAL | GitHub Personal Access Token                  |
| STRIPE_SECRET            | `sk_(test\|live)_[0-9a-zA-Z]{20,}`           | CRITICAL | Stripe secret key exposed                     |
| SLACK_BOT_TOKEN          | `xoxb-[A-Za-z0-9\-]{10,}`                    | CRITICAL | Slack bot token embedded                      |
| OPENAI_KEY               | `sk-[A-Za-z0-9]{20,}`                        | CRITICAL | OpenAI API key in source                      |
| GENERIC_API_KEY          | Case-insensitive API key assignment pattern   | HIGH     | Generic API key variable with long value      |
| PRIVATE_KEY              | `-----BEGIN .*PRIVATE KEY-----`              | CRITICAL | Private key block stored unencrypted          |
| DATABASE_URL_WITH_PASS   | Connection strings containing user:pass@     | CRITICAL | Database password visible in connection URI   |
| JWT_SECRET               | jwt_secret assignment, length >= 20          | HIGH     | JWT signing secret hardcoded                  |
| SENDGRID_KEY             | `SG.[A-Za-z0-9\-._~]{20,}`                   | HIGH     | SendGrid API key in source                    |
| FIREBASE_CONF            | Firebase apiKey field with long value        | MEDIUM   | Firebase config may leak project identifier   |

**Exclusion rules**: Lines matching `_TEST_`, `_MOCK_`, `stub`, `fixture`, or `sample` are skipped, reducing noise in test suites.

---

## CORS & Header Patterns

| Finding                 | Severity | Rule                                                               |
|-------------------------|----------|--------------------------------------------------------------------|
| CORS_WILDCARD_CREDENTIALS | CRITICAL | `Access-Control-Allow-Origin: *` alongside `Allow-Credentials: true` |
| MISSING_X_CONTENT_TYPE  | MEDIUM   | `X-Content-Type-Options` never set when headers are configured     |
| MISSING_X_FRAME_OPTIONS | MEDIUM   | `X-Frame-Options` absent in header-setting code                    |
| MISSING_CSP             | MEDIUM   | No Content-Security-Policy definition detected                     |
| MISSING_HSTS            | MEDIUM   | Strict-Transport-Security header absent                            |

---

## SQL / RLS Patterns

| Finding               | Severity | Rule                                                              |
|-----------------------|----------|-------------------------------------------------------------------|
| TABLE_NO_RLS          | HIGH     | Table created without `ENABLE ROW LEVEL SECURITY`                 |
| DISABLE_RLS           | HIGH     | Explicit `DISABLE ROW LEVEL SECURITY` statement present           |
| BROAD_GRANT_PUBLIC    | HIGH     | `GRANT ALL` issued to PUBLIC role                                 |
| PUBLIC_SELECT_GRANT   | MEDIUM   | SELECT privilege granted to PUBLIC (readable by any auth user)    |

---

## Admin Route Patterns

| Finding                          | Severity | Framework    |
|----------------------------------|----------|--------------|
| UNPROTECTED_EXPRESS_ADMIN_ROUTE  | HIGH     | Express.js   |
| UNPROTECTED_NEXTJS_ADMIN_PAGE    | HIGH     | Next.js      |
| UNPROTECTED_FASTAPI_ADMIN_ROUTE  | HIGH     | FastAPI      |
| UNPROTECTED_FLASK_ADMIN_ROUTE    | HIGH     | Flask        |

Detection heuristic: admin/dashboard route defined within 15 lines of code
without any of the recognised auth-guard patterns (`require_auth`,
`@login_required`, `return 401/403`, etc.).

---

## Debug / Beta Config Patterns

| Pattern                   | Severity | Description                                                    |
|---------------------------|----------|----------------------------------------------------------------|
| DJANGO_DEBUG_TRUE         | MEDIUM   | `DEBUG = True` in Django settings                              |
| NODE_ENV_DEV              | MEDIUM   | `NODE_ENV=development` in env file                             |
| DEVTOOLS_SOURCE_MAP       | MEDIUM   | Source maps enabled (exposes full source in browser)           |
| VERBOSE_LOGGING           | MEDIUM   | Verbose/debug logging active, may expose request internals     |
| SENSITIVE_CONSOLE_LOG     | MEDIUM   | `console.log(...password...)` or similar sensitive-data dump    |
| FLASK_DEBUG               | MEDIUM   | `FLASK_DEBUG=1` enables Werkzeug debugger (arbitrary code exec)|
| LOCAL_ENV_PROD            | MEDIUM   | APPENV/local set while deployment appears production-bound     |
