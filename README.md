# corti-fhir-gate

AI clinical tools turning doctor notes into EHR-ready FHIR bundles can silently ship ambiguous dates, the wrong person's name, `in-progress` statuses, dropped times or timezones, or synthetic EHR IDs, while Corti's 5-minute OAuth token with no refresh token and default `retain` data setting can break production or retain PHI unintentionally. Run `corti-fhir-gate` from the command line or connect its local stdio MCP server to your AI coding agent to catch every documented Corti Beta FHIR trap and generate clinician-reviewable fix proposals before anything touches an EHR.

Built for integrations with [@corti_ai](https://x.com/corti_ai)'s Beta FHIR Extraction API (`POST /v2/tools/fhir/`). Zero runtime dependencies. Node 20+ ESM. MIT licensed.

---

## What It Catches

### 1. FHIR Extraction Review Gate (`validate` / `review` / `propose`)
Accepts either a raw FHIR R4 `Bundle` or a Corti `{ bundle, usageInfo }` API response and checks:
- **Ambiguous, partial, or timezone-less dates**: catches `03/04/2026` (DD/MM vs MM/DD), free-text dates, `YYYY-MM` partials on clinical timestamps, missing time-of-day on `Encounter.period`, and FHIR R4 `dateTime` strings without timezone offsets.
- **Wrong or mismatched names**: compares `Patient.name` against optional EHR `--context`, known relatives/companions, practitioners, and cross-resource `subject.display` / `patient.display` fields.
- **Default `in-progress` or `preliminary` statuses**: flags Corti's default `Encounter.status: "in-progress"` on finalized notes/discharge summaries, `unknown` encounter status, missing `Encounter.class` (`data-absent-reason`), and `preliminary`/`registered` reports.
- **Synthetic or mismatched EHR identifiers**: catches generated UUIDs, `urn:uuid:`, `temp-*`, `patient-1`, or IDs that disagree with your EHR's `patient.identifier` / `encounter.identifier`.
- **Missing or dangling references & transaction integrity**: verifies required `subject`/`patient`/`encounter` references, resolves every internal `urn:uuid:` or `ResourceType/id`, and checks transaction `fullUrl` + `request`.
- **Clinical coding traps**: flags ICD-10-CM codes missing a decimal (e.g. `M751` vs `M75.1`), missing `coding[].system`/`code`, context code conflicts, and pre-coordinated negated SNOMED concepts.
- **Non-destructive clinician review proposals**: `propose` / `--propose-fixes` never mutates clinical data; every proposed patch carries `requiresClinicianConfirmation: true`.

### 2. Corti Integration Preflight (`preflight`)
Audits a project directory or config file for documented Corti API traps:
- **P1 (Auth)**: 300-second access token lifetime with no `refresh_token`, missing proactive refresh, missing 401 `WWW-Authenticate` handling, or printing `access_token` / `client_secret` to stdout.
- **P2 (Region & Tenant)**: missing `Tenant-Name` header, mixed `us`/`eu`/`fr`/`dk` hosts, EU-only decision models (`mammoth-1`, `joey-1`) on US configs, or full-scope tokens passed to browser WebSockets instead of `openid transcribe` / `openid streams`.
- **P3 (Streaming Resilience)**: WebSocket `/transcribe` or `/streams` missing 10s config timeout, 1 MB chunk guard, or reconnect handling.
- **P6 (Zero Retention)**: missing `X-Corti-Retention-Policy: none` or `retentionPolicy: "none"` (Corti defaults to `retain`).
- **P7 (Deprecations)**: deprecated Documents Classic endpoints (January 18, 2027 shutdown) and legacy Agentic `COMPLETED` status message parsing instead of `lastChunk`.

### 3. Live Corti Auth & Smoke Mode (`auth-check --live`, `extract-and-review --live`)
Uses `CORTI_CLIENT_ID`, `CORTI_CLIENT_SECRET`, `CORTI_TENANT` (default `base`), and `CORTI_ENV` (`us|eu|fr|dk`) with proactive `<300s` in-memory token caching, single 401 re-exchange with `WWW-Authenticate` inspection, strict HTTPS-only host allowlist, `redirect: "manual"`, secret redaction, and `X-Corti-Retention-Policy: none` by default.

---

## CLI Quickstart

```bash
# Validate a FHIR R4 Bundle or Corti /v2/tools/fhir/ JSON response
npx corti-fhir-gate validate ./bundle.json --context ./ehr-context.json --propose-fixes

# Audit your Corti integration repository for P1/P2/P3/P6/P7 traps
npx corti-fhir-gate preflight ./src

# Verify Corti OAuth credentials live (never prints tokens or secrets)
CORTI_ENV=us CORTI_TENANT=base CORTI_CLIENT_ID=... CORTI_CLIENT_SECRET=... \
  npx corti-fhir-gate auth-check --live

# Run a zero-retention live FHIR extraction + review gate on a synthetic test note
npx corti-fhir-gate extract-and-review --live --note "58-year-old woman with type 2 diabetes. BP 150/90." --propose-fixes
```

Exit codes: `0` = pass (0 CRITICAL / 0 HIGH), `2` = blocked (clinician or developer review required), `1` = usage/runtime error.

---

## Local stdio MCP Server Quickstart

`corti-fhir-gate-mcp` exposes four read-only / review-only MCP tools over stdio JSON-RPC 2.0:
- `validate_fhir_bundle`
- `propose_fhir_fixes`
- `audit_corti_config`
- `check_corti_auth_health`

### Claude Desktop (`claude_desktop_config.json`) or Cursor (`.cursor/mcp.json`)

```json
{
  "mcpServers": {
    "corti-fhir-gate": {
      "command": "node",
      "args": ["/path/to/corti-fhir-gate/bin/corti-fhir-gate-mcp.js"],
      "env": {
        "CORTI_ENV": "us",
        "CORTI_TENANT": "base"
      }
    }
  }
}
```

---

## Security & Privacy
- **Zero-retention default**: live extraction requests send `X-Corti-Retention-Policy: none` by default.
- **No secret leakage**: bearer tokens, JWTs, and `client_secret` values are redacted from all errors and logs.
- **Hardened parser & file access**: enforces a 2 MB payload cap, 64-level JSON nesting cap, prototype-pollution rejection (`__proto__`, `constructor`, `prototype`), null-byte rejection, and `realpath` containment against path traversal and symlink escapes.
- **Clinician-in-the-loop**: never silently mutates clinical records; all fix proposals require explicit clinician confirmation.

## License

MIT — see [LICENSE](./LICENSE).
