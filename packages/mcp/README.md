# absec-mcp

Local stdio MCP server that lets coding agents (Claude Code, Cursor, Codex, VS Code Copilot) review code with [absec](https://github.com/AgentBreach/absec), by [Agent Breach](https://agentbreach.com).

It runs the same engines as the `absec` CLI on your machine: built-in rules and proof candidates, gitleaks (secrets), osv-scanner (dependencies) and opengrep or semgrep with the bundled absec SAST rules. Engines whose binary is missing are reported as `not_assessed` with an install hint. No account required.

## Setup

Claude Code:

```bash
claude mcp add absec -- npx -y @agentbreach/absec-mcp@0.2.1
```

Cursor (`.cursor/mcp.json`), VS Code and other clients:

```json
{
  "mcpServers": {
    "absec": {
      "command": "npx",
      "args": ["-y", "@agentbreach/absec-mcp@0.2.1"],
      "env": { "ABSEC_WORKSPACE": "${workspaceFolder}" }
    }
  }
}
```

Then ask the agent: "Review my staged changes with absec, fix what it finds and run it again."

## Tools

| Tool | Purpose |
|------|---------|
| `review_diff` | Changed files (`mode`: `staged` default, `unstaged`, `all` incl. untracked) |
| `review_file` | One file (workspace-sandboxed) |
| `review_paths` | The whole workspace, paths containing `filter`, or an explicit list in `paths` |
| `explain_finding` | Rule details: CWE, when it fires and when not, fix, proof class |
| `apply_fix_preview` | Flagged line and suggested fix pattern for a finding (guidance, not a patch; does not write files) |
| `list_rules` | Rule catalog (optionally one `pack`) and which engines are available |

The three review tools accept an optional `engines` array (`absec`, `gitleaks`, `osv-scanner`, `sast`) and return:

```json
{
  "count": 3,
  "proof_candidates": 1,
  "coverage": [
    { "engine": "absec", "status": "assessed", "findings": 2, "filesScanned": 4 },
    { "engine": "gitleaks", "status": "assessed", "tool": "gitleaks 8.30.1", "findings": 1 },
    { "engine": "osv-scanner", "status": "not_applicable", "reason": "No dependency manifest or lockfile among the scanned files." },
    { "engine": "sast", "status": "not_assessed", "reason": "Neither opengrep nor semgrep was found; ...", "installHint": "..." }
  ],
  "not_assessed": ["sast"],
  "findings": [ ... ],
  "note": "..."
}
```

Findings use one shape for every engine: `ruleId`, `engine`, `tool`, `severity`, `cwe`, `file`, `line`, `message`, `fix`, redacted `snippet`, plus `dependency` (osv-scanner) or `proof` (proof candidates).

## Proof candidates

Rules `ABSEC-BOLA-001`, `ABSEC-MASS-001`, `ABSEC-SSRF-001`, `ABSEC-REDIR-001`, `ABSEC-PATH-001` and `ABSEC-AUTH-001` flag code that static analysis can only suspect. Their findings are worded "Suspected, not confirmed" and carry:

```json
"proof": {
  "needs_runtime_proof": true,
  "class": "bola",
  "route": "GET /api/invoices/:id",
  "plan_scan_request": "Test GET /api/invoices/:id for broken object level authorization (BOLA/IDOR): ..."
}
```

An agent connected to the Agent Breach MCP server can pass `plan_scan_request` to `plan_scan` to test the route on the running application. The request names the route and class only, never code or secrets.

## Safety

- Every path is resolved inside the workspace; `..` escapes, sibling folders sharing the root prefix, and symlinks that point outside are refused.
- When `ABSEC_WORKSPACE` is set, a `workspace` argument from the agent must stay inside it.
- Secret-like files (`.env`, `*.pem`, SSH keys, credential files) are never read or returned. gitleaks may scan them in diffs to catch committed credentials; it runs with `--redact` and values are never returned.
- Source code stays on the machine. osv-scanner looks up package names and versions on api.osv.dev unless `ABSEC_OSV_OFFLINE=1`.
- External engines run without a shell, with output caps and timeouts (`ABSEC_ENGINE_TIMEOUT_MS`).

Suppress with `# absec-ignore: ABSEC-JWT-001` (any engine) or `absec.config.json`.

## License

Apache-2.0 © Agent Breach
