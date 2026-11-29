# Severity Classification Rules

Each vulnerability class has a default severity. Overrides may apply based on
contextual factors such as environment detection or scope of exposure.

## Severity Levels

### CRITICAL
Immediate action required before any deployment. These findings represent
direct paths to account takeover, data breach, or full application compromise.

- Exposed API keys / secrets in source code
- CORS wildcard with credentials enabled
- Private keys stored unencrypted
- Database credentials in connection strings

### HIGH
Must be resolved before production release. High-severity issues give
attackers a realistic foothold or bypass fundamental access controls.

- Tables missing Row-Level Security
- Admin routes without authentication middleware
- Overly broad database grants to PUBLIC
- JWT secrets hardcoded

### MEDIUM
Should be addressed in the current sprint. Medium issues increase attack
surface or violate defence-in-depth best practices but do not alone permit
exploitation.

- Debug mode enabled in deploy config
- Missing security headers (CSP, HSTS, X-Frame-Options)
- Verbose logging that could leak internals
- Source maps in production build

### LOW
Informational. Consider fixing when convenient; do not block releases.

---

## Risk Scoring Formula

```
risk_score = clamp(
    (CRITICAL_count × 15) +
    (HIGH_count      × 8)  +
    (MEDIUM_count    × 3),
    0, 100
)
```

Risk labels:
- `0–19`  → GOOD — Low Risk
- `20–39` → CAUTION — Review Recommended
- `40–69` → WARNING — Address Before Release
- `70–100`→ DANGER — Do Not Ship
