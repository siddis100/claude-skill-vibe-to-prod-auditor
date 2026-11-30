# Vibe-to-Prod Auditor

Catch hardcoded secrets, missing Postgres/Supabase RLS, unsafe CORS, exposed admin routes and active debug flags before a vibe-coded app reaches production.

Runs entirely locally in Claude Code with Python 3 standard library only. No API key, no SaaS, no telemetry.

![Preview](docs/proof-tech-01-security-report.png)

## Install in 30 seconds

```bash
git clone <your-repo-url> ~/.claude/skills/vibe-to-prod-auditor
```

Or copy this folder directly into `.claude/skills/vibe-to-prod-auditor/`, then restart Claude Code.

## Example CLI

```bash
python scripts/collect_files.py --path ./my-app
python scripts/scan_secrets.py --files files.json --output secrets.json
python scripts/generate_reports.py --input merged.json --output-dir ./report
```

A dark-mode `report.html`, a JSON report and suggested patches are produced locally.

## Free standalone skill

Try it first ($0+, pay what you want): [https://ko-fi.com/s/737406508d](https://ko-fi.com/s/737406508d)

## Full Local Toolkit

Want the other six local dev skills (GEO Auditor, LLM Token Optimizer, MCP Forge Bench, Compliance Mapper, Stripe Revenue Forensics, UI Drift Enforcer)? Get the [https://ko-fi.com/s/6edb76a734](https://ko-fi.com/s/6edb76a734).

## License

MIT.
