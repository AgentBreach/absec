# Changelog

## 0.2.1 (unreleased)

### Fixed

- Proof candidates for open redirect, SSRF and path traversal now name the real request parameter in the message and in `proof.plan_scan_request` (for example `next` for `res.redirect(req.query.next)`, also through a local variable or destructuring). Before, the hint could say `req.query`. When the handler does not show the parameter, no parameter is named.
- `review_diff` with `mode: "all"` no longer fails in a repository with no commits; it reviews staged, unstaged and untracked files. With `staged` or `unstaged` and nothing to review, the response says how many files `mode: "all"` would cover.
- `ABSEC-BOLA-001` says "loads a record" on read-only routes and "loads or changes" only on write routes.

### Changed

- Every tool is annotated read-only (`readOnlyHint`), so clients that run without a human to approve tool calls (for example `codex exec`) can use them.
- `review_paths` accepts `paths`, an explicit list of files (sandboxed to the workspace, secret-like files refused, 200 per call). `filter` still works.
- `list_rules` accepts `pack` and lists the built-in `absec` engine next to the external ones.
- `apply_fix_preview` is described as what it is: the flagged line and the fix pattern (guidance, not a patch). The response carries `kind: "guidance"`.
- `review_diff` documents its `mode` values and default in the tool schema; the result note says what it means when `plan_scan` is not available.

## 0.2.0 (2026-12-13)

Local code scanning with multiple engines, and proof candidates for runtime testing.

### Added

- Engine orchestration in `@agentbreach/absec-core` (`scan()`): built-in rules plus gitleaks (secrets), osv-scanner (dependencies) and opengrep or the Semgrep CE engine (SAST). Each external engine is optional; a missing binary is reported as `not_assessed` with an install hint, never as a pass.
- Per-engine coverage (`assessed`, `not_assessed`, `not_applicable`, files scanned and skipped, tool version) in the CLI, SARIF and MCP responses.
- Bundled absec SAST rule pack (29 original Apache-2.0 rules for JavaScript/TypeScript and Python) with annotated test fixtures. Runs from a local path only; never uses Semgrep Registry rules.
- Proof-candidate rules for Express-style routers, Next.js (App Router and Pages API), FastAPI, Flask and Django: `ABSEC-BOLA-001`, `ABSEC-MASS-001`, `ABSEC-SSRF-001`, `ABSEC-REDIR-001`, `ABSEC-PATH-001`, `ABSEC-AUTH-001`. Findings are marked "Suspected, not confirmed" and carry `proof: { needs_runtime_proof, class, route, plan_scan_request }` for the Agent Breach `plan_scan` tool.
- Unified finding fields: `engine`, `tool`, `proof`, `dependency`.
- CLI: `absec headers` now also checks `Set-Cookie` attributes (values redacted); SARIF output lists engines that were not assessed as tool execution notifications.
- CLI: `absec engines`, `check --engines`, `--require-engines` (exit 3), `--offline`, `--format report`, `--version`; Python files are now checked.
- `@agentbreach/absec-mcp` now lives in this repository (`packages/mcp`) and ships with the same version as the CLI and core.

### Changed

- `review_diff`, `review_file` and `review_paths` run every engine and return `coverage`, `not_assessed` and `proof_candidates` next to the existing `count` and `findings`. Tool names and existing arguments are unchanged; `engines` is a new optional argument.
- `review_paths` scans the whole workspace instead of the first 40 files; caps and skipped files are reported in coverage.
- `review_diff` includes renamed files, and untracked files in `all` mode.
- `ABSEC-AUTHZ-001` only fires when no route handler is recognised in the file (route-aware `ABSEC-BOLA-001` supersedes it) and is skipped in client components and Next.js pages. It now carries a `bola` proof hint.
- Snippets from every engine pass through one redaction step.
- The rule catalog now lists every rule absec can emit.

### Security

- MCP sandbox: workspace containment uses path relations instead of string prefixes (a sibling folder sharing the root prefix is refused), symlinks that resolve outside the workspace are refused, and a `workspace` argument must stay inside `ABSEC_WORKSPACE` when it is set.
- More secret-like file names are refused (`.env.*`, `.npmrc`, `.netrc`, SSH keys, keystores).
- External engines run without a shell, with output caps and timeouts.
- The pre-commit hook no longer scans the whole repository when nothing is staged.
- Engine targets are always passed as `./relative` paths after a workspace check, so a file named like a flag (`--config=...`) cannot change engine arguments.
- `git` runs with external diff, textconv, fsmonitor and pagers disabled, so repository config cannot run commands during `review_diff`.
- The workspace walk does not follow symlinked directories, and file symlinks are followed only when they resolve inside the workspace.
- Redaction also applies to SARIF snippets, CLI output, MCP fix previews and `Set-Cookie` values in header findings.
- MCP tool inputs have length and count limits.
- Without `ABSEC_WORKSPACE`, the MCP server refuses the filesystem root or a folder containing the home folder as `workspace`.
- `zod` moved to 4.x (GHSA-mrhx-c7xc-m3w5); dev tooling moved to vitest 4. `npm audit` and osv-scanner report no known vulnerabilities in the lockfile.
- GitHub Actions are pinned to commit SHAs, the composite action passes inputs through environment variables instead of interpolating them into shell, and CI installs a checksum-verified opengrep release instead of piping an install script to a shell.

### Release

- Publishing moved to a manual `publish` workflow (npm provenance, OIDC trusted publishing, dry run by default). No package has install scripts.

## 0.1.0 (2026-07-29)

- Initial release of `@agentbreach/absec-core` and `@agentbreach/absec` CLI.
- Headers, OpenAPI, static check, baselines, SARIF, hooks, and GitHub Action.
