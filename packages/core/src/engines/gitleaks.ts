import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { EngineCoverage, Finding } from "../types.js";
import { binaryVersion, findBinary, run, safeTarget } from "./exec.js";
import { isSecretPath } from "../redact.js";

export const GITLEAKS_INSTALL_HINT =
  "Install gitleaks (MIT): brew install gitleaks, or download a release from https://github.com/gitleaks/gitleaks/releases. Override the path with ABSEC_GITLEAKS_BIN.";

export interface EngineRunOptions {
  root: string;
  /** Relative paths to scan. Undefined means the whole root. */
  targets?: string[];
  timeoutMs?: number;
  offline?: boolean;
}

interface GitleaksResult {
  RuleID: string;
  Description?: string;
  StartLine?: number;
  StartColumn?: number;
  File?: string;
}

export function parseGitleaks(json: string, root: string): Finding[] {
  let rows: GitleaksResult[];
  try {
    rows = JSON.parse(json || "[]") as GitleaksResult[];
  } catch {
    return [];
  }
  if (!Array.isArray(rows)) return [];
  return rows.map((r) => {
    const file = (r.File ?? "").replace(/\\/g, "/").replace(/^\.\//, "").replace(`${root.replace(/\\/g, "/")}/`, "");
    return {
      ruleId: "ABSEC-SEC-100",
      pack: "secrets",
      engine: "gitleaks",
      tool: "gitleaks",
      title: `Secret detected: ${r.RuleID}`,
      message: `gitleaks rule ${r.RuleID} matched${r.Description ? `: ${r.Description}` : "."}${isSecretPath(file) ? " The file is secret-like; its content is not returned." : ""}`,
      severity: "critical",
      cwe: "CWE-798",
      file,
      line: r.StartLine,
      column: r.StartColumn,
      // gitleaks runs with --redact; absec never returns the matched value.
      snippet: `${r.RuleID}: [redacted]`,
      fix: "Revoke and rotate the credential, remove it from the code and git history, and load it from a secret manager or environment variable at runtime.",
    } satisfies Finding;
  });
}

export async function runGitleaks(opts: EngineRunOptions): Promise<{ coverage: EngineCoverage; findings: Finding[] }> {
  const started = Date.now();
  const bin = findBinary(["gitleaks"], process.env.ABSEC_GITLEAKS_BIN);
  if (!bin) {
    return {
      coverage: {
        engine: "gitleaks",
        status: "not_assessed",
        reason: "gitleaks binary not found; secrets were NOT scanned by gitleaks (absec built-in secret rules still ran on source files).",
        installHint: GITLEAKS_INSTALL_HINT,
        findings: 0,
      },
      findings: [],
    };
  }
  const version = await binaryVersion(bin, ["version"]);
  const targets = (opts.targets ?? ["."]).map(safeTarget);
  if (opts.targets && opts.targets.length === 0) {
    return {
      coverage: { engine: "gitleaks", tool: `gitleaks ${version ?? ""}`.trim(), status: "not_applicable", reason: "No files to scan.", findings: 0 },
      findings: [],
    };
  }
  const tmp = mkdtempSync(join(tmpdir(), "absec-gitleaks-"));
  const findings: Finding[] = [];
  const errors: string[] = [];
  try {
    let i = 0;
    for (const target of targets) {
      const report = join(tmp, `r${i++}.json`);
      const r = await run(
        bin,
        ["dir", target, "--report-format", "json", "--report-path", report, "--no-banner", "--redact", "--exit-code", "0", "--log-level", "error"],
        { cwd: opts.root, timeoutMs: opts.timeoutMs },
      );
      if (r.timedOut) errors.push(`timed out on ${target}`);
      else if (r.error || (r.code !== 0 && r.code !== null)) errors.push((r.error || r.stderr || `exit ${r.code}`).trim().slice(0, 300));
      let json = "[]";
      try {
        json = readFileSync(report, "utf8");
      } catch {
        // no report written
      }
      findings.push(...parseGitleaks(json, opts.root));
    }
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
  const failedAll = errors.length > 0 && errors.length >= targets.length;
  return {
    coverage: {
      engine: "gitleaks",
      tool: `gitleaks ${version ?? ""}`.trim(),
      status: failedAll ? "not_assessed" : "assessed",
      reason: errors.length ? `${errors.length} of ${targets.length} target(s) failed: ${errors[0]}` : undefined,
      findings: findings.length,
      filesScanned: opts.targets ? targets.length - errors.length : undefined,
      filesSkipped: errors.length || undefined,
      durationMs: Date.now() - started,
    },
    findings,
  };
}
