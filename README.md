# absec

Local code security checks for web apps and APIs, by [Agent Breach](https://agentbreach.com).

absec runs on your machine, in CI, and inside coding agents (through `absec-mcp`). One command reviews your code with four engines and tells you exactly which ones ran:

| Engine | What it checks | Binary |
|--------|----------------|--------|
| `absec` | Built-in rules: secrets, JWT `none`, cookie flags, plus **proof candidates** (see below) | none, always on |
| `gitleaks` | Hard-coded secrets and credentials | [gitleaks](https://github.com/gitleaks/gitleaks) (MIT) |
| `osv-scanner` | Dependencies with known vulnerabilities (npm, PyPI, Go, Maven, Cargo, and more) | [osv-scanner](https://github.com/google/osv-scanner) (Apache-2.0) |
| `sast` | The bundled absec SAST rule pack for JavaScript/TypeScript and Python | [opengrep](https://github.com/opengrep/opengrep) (preferred) or the Semgrep CE engine |

Every engine is optional. If a binary is missing, absec reports that engine as `not_assessed` with an install hint. It never reports a clean result for something it did not check.

No Agent Breach account required. No telemetry.

## Quick start

```bash
npm i -D @agentbreach/absec
npx absec engines                # which engines are installed, how to add the rest
npx absec check --fail-on medium # review the whole workspace
npx absec check src/api --format sarif > absec.sarif
```

Install the external engines you want (all optional):

```bash
brew install gitleaks osv-scanner
# SAST engine: opengrep (see https://github.com/opengrep/opengrep#installation) or
brew install semgrep
```

## Proof candidates: what static analysis can only suspect

Some of the most damaging web and API flaws cannot be confirmed by reading code. absec flags the code patterns behind them and marks each finding as needing runtime proof:

| Rule | Class | Fires when |
|------|-------|------------|
| `ABSEC-BOLA-001` | `bola` | An id-addressed route loads or changes a record by that id with no visible ownership, tenant or permission check |
| `ABSEC-MASS-001` | `mass_assignment` | A write route stores the request body (or a schema with privileged fields) without a field allowlist |
| `ABSEC-SSRF-001` | `ssrf` | A route fetches a URL taken from request input with no host allowlist |
| `ABSEC-REDIR-001` | `open_redirect` | A route redirects to a location taken from request input with no same-site check |
| `ABSEC-PATH-001` | `path_traversal` | A route reads, writes or serves a file whose path comes from request input with no containment check |
| `ABSEC-AUTH-001` | `missing_auth` | A POST/PUT/PATCH/DELETE route has no visible authentication |

Supported frameworks: Express-style routers (Express, Fastify, Koa router, Hono), Next.js App Router and Pages API routes, FastAPI, Flask and Django function views.

These findings are **suspected, never confirmed**. Each carries a `proof` object:

```json
{
  "ruleId": "ABSEC-BOLA-001",
  "severity": "medium",
  "file": "src/routes/invoices.js",
  "line": 8,
  "message": "Suspected, not confirmed: GET /api/invoices/:id loads or changes a record by \"id\" with no visible ownership, tenant or permission check in the handler.",
  "proof": {
    "needs_runtime_proof": true,
    "class": "bola",
    "route": "GET /api/invoices/:id",
    "plan_scan_request": "Test GET /api/invoices/:id for broken object level authorization (BOLA/IDOR): as one user, request objects owned by another user or tenant by changing the identifier (parameter \"id\"), and confirm whether their data is returned or changed."
  }
}
```

`plan_scan_request` is written for the Agent Breach `plan_scan` tool, which tests the route on the running application and records the evidence. It names the route and the class only; it never contains code, secrets or request data.

## Commands

- `absec check [paths]`: all engines over the workspace or the given files/folders
  - `--engines absec,gitleaks,osv-scanner,sast` to choose engines
  - `--require-engines` exits 3 when a requested engine could not run
  - `--offline` runs osv-scanner against its local database only
  - `--format text|json|sarif|report` (`json` is the finding list; `report` adds engine coverage)
  - `--fail-on <severity>`, `--baseline <file>`
- `absec engines`: installed engines and install hints
- `absec openapi <file>`: securitySchemes and write-path auth in an OpenAPI document
- `absec headers <url>`: CSP, HSTS, framing and cookie flags (localhost only unless `--allow-remote`, for systems you own)
- `absec baseline create|verify`: fail only on new findings
- `absec hook install`: git pre-commit hook on staged files
- `absec init`: config file and a GitHub Actions workflow

Exit codes: `0` clean (below threshold), `1` findings at or above `--fail-on`, `2` usage error, `3` engine not assessed with `--require-engines`.

## Finding shape

Every engine produces the same shape: `ruleId`, `engine` (`absec`, `gitleaks`, `osv-scanner`, `sast`), `tool` (binary and version), `severity`, `cwe`, `file`, `line`, `message`, `fix`, a redacted `snippet`, and `proof` or `dependency` where relevant. Snippets from every engine pass through the same redaction; secret values are never returned.

## Rule catalog

- Built-in: `ABSEC-HDR-*`, `ABSEC-CKE-*`, `ABSEC-OAS-*`, `ABSEC-SEC-001..003`, `ABSEC-JWT-001`, `ABSEC-AUTHZ-001`
- Proof candidates: `ABSEC-BOLA-001`, `ABSEC-MASS-001`, `ABSEC-SSRF-001`, `ABSEC-REDIR-001`, `ABSEC-PATH-001`, `ABSEC-AUTH-001`
- Engines: `ABSEC-SEC-100` (gitleaks), `ABSEC-DEP-001` (osv-scanner)
- SAST pack: `ABSEC-SAST-JS-001..014`, `ABSEC-SAST-PY-001..015` (command and SQL injection, eval, unsafe deserialisation, TLS verification off, hard-coded JWT/session/framework secrets, weak password hashing, insecure randomness, XSS sinks, permissive CORS, cookie flags, JWT verification gaps, debug mode)

absec-mcp exposes the catalog through `list_rules` and `explain_finding`. The SAST rules live in [`packages/core/rules/sast`](packages/core/rules/sast); they are original absec rules under Apache-2.0. absec runs them through a local `--config` path only and never pulls rules from the Semgrep Registry.

## Config (`absec.config.json`)

```json
{
  "severityThreshold": "medium",
  "disabledRules": [],
  "ignorePaths": ["**/node_modules/**", "**/dist/**"],
  "baselinePath": ".absec-baseline.json"
}
```

Inline suppression for any engine: `// absec-ignore: ABSEC-BOLA-001` (or `#` in Python) anywhere in the file.

Environment: `ABSEC_GITLEAKS_BIN`, `ABSEC_OSV_BIN`, `ABSEC_SAST_BIN` (binary paths; a path that does not exist forces `not_assessed`), `ABSEC_OSV_OFFLINE=1`, `ABSEC_ENGINE_TIMEOUT_MS` (default 300000).

## Data handling

- Source code never leaves your machine. gitleaks and opengrep/semgrep run locally; absec disables Semgrep metrics and version checks.
- osv-scanner sends package names and versions (not code) to the public OSV API (api.osv.dev) and, for Python requirements files, may resolve transitive dependencies online. Use `--offline` / `ABSEC_OSV_OFFLINE=1` to keep it local.
- Secret-like files (`.env`, keys, credential files) are never read by the built-in engine or returned by absec-mcp. gitleaks may scan them to detect committed credentials; it runs with `--redact` and absec never returns the matched value.

## Packages

| Package | Role |
|---------|------|
| `@agentbreach/absec` | CLI (`absec`) |
| `@agentbreach/absec-core` | Engine orchestration, rules, SARIF (used by the CLI and absec-mcp) |
| `@agentbreach/absec-mcp` | Local stdio MCP server for coding agents ([packages/mcp](packages/mcp/README.md)) |

## Releasing

Maintainers publish from GitHub Actions only: run the `publish` workflow by hand (it defaults to a dry run). It tests, then publishes `@agentbreach/absec-core`, `@agentbreach/absec` and `@agentbreach/absec-mcp` with npm provenance. No package runs install scripts.

## Scope

absec is static analysis. It does not run your application and cannot confirm exploitability; proof candidates exist so that a runtime test can settle them. It does not replace an independent security assessment.

## License

Apache-2.0 © Agent Breach
