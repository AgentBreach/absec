# Security Policy

## Supported versions

We support the latest published minor releases of `@agentbreach/absec`, `@agentbreach/absec-core` and `@agentbreach/absec-mcp`.

## Reporting a vulnerability

Email **security@agentbreach.com** with a description, reproduction steps, and impact.
Do not open a public GitHub issue for security vulnerabilities.

## Product safety defaults

- No Agent Breach account or cloud API is required.
- No telemetry. Semgrep metrics and version checks are disabled when absec runs it.
- Source code stays local. osv-scanner looks up package names and versions on api.osv.dev unless `--offline` / `ABSEC_OSV_OFFLINE=1` is set.
- `absec headers` refuses non-localhost URLs unless `--allow-remote` is set.
- absec-mcp refuses paths and symlinks outside the workspace and never reads or returns secret-like files (`.env`, keys, credential files).
- Snippets are redacted; treat reports as sensitive anyway.
- Do not paste production secrets into chat when using review tools.
