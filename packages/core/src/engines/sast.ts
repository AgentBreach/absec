import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { parse as parseYaml } from "yaml";
import type { EngineCoverage, Finding, Severity } from "../types.js";
import { binaryVersion, findBinary, run, safeTarget } from "./exec.js";
import type { EngineRunOptions } from "./gitleaks.js";
import { redactSnippet } from "../redact.js";

export const SAST_INSTALL_HINT =
  "Install opengrep (LGPL-2.1 engine): see https://github.com/opengrep/opengrep#installation, or the Semgrep CE engine (pipx install semgrep / brew install semgrep). absec only runs its own bundled rules, never the Semgrep Registry. Override the path with ABSEC_SAST_BIN.";

/** Directory of the bundled absec SAST rule pack (shipped in the package). */
export function sastRulesDir(): string {
  return fileURLToPath(new URL("../../rules/sast", import.meta.url));
}

export interface SastRuleMeta {
  id: string;
  engineRuleId: string;
  title: string;
  severity: Severity;
  cwe?: string;
  message: string;
  fix?: string;
  languages: string[];
}

let cachedRules: SastRuleMeta[] | null = null;

/** Read the bundled rule pack (for the catalog and for result mapping). */
export function loadSastRules(): SastRuleMeta[] {
  if (cachedRules) return cachedRules;
  const out: SastRuleMeta[] = [];
  const dir = sastRulesDir();
  let files: string[] = [];
  try {
    files = readdirSync(dir).filter((f) => /\.ya?ml$/.test(f));
  } catch {
    return (cachedRules = []);
  }
  for (const f of files) {
    const doc = parseYaml(readFileSync(join(dir, f), "utf8")) as { rules?: Record<string, unknown>[] };
    for (const r of doc.rules ?? []) {
      const md = (r.metadata ?? {}) as Record<string, string>;
      out.push({
        id: md.absec_id,
        engineRuleId: String(r.id),
        title: md.title ?? String(r.id),
        severity: (md.absec_severity as Severity) ?? "medium",
        cwe: md.cwe,
        message: String(r.message ?? ""),
        fix: md.fix,
        languages: (r.languages as string[]) ?? [],
      });
    }
  }
  return (cachedRules = out);
}

interface SemgrepOutput {
  results?: {
    check_id: string;
    path: string;
    start: { line: number; col: number };
    extra: { message?: string; metadata?: Record<string, unknown>; lines?: string };
  }[];
  errors?: { message?: string; level?: string; type?: unknown }[];
  paths?: { scanned?: string[]; skipped?: { path: string; reason: string }[] };
}

export function parseSast(json: string, root: string, tool: string): { findings: Finding[]; scanned?: number; skipped?: number; errors: string[] } {
  let doc: SemgrepOutput;
  try {
    doc = JSON.parse(json) as SemgrepOutput;
  } catch {
    return { findings: [], errors: ["could not parse engine JSON output"] };
  }
  const rules = new Map(loadSastRules().map((r) => [r.engineRuleId, r]));
  const rootN = root.replace(/\\/g, "/").replace(/\/$/, "");
  const findings: Finding[] = [];
  for (const r of doc.results ?? []) {
    const engineId = r.check_id.split(".").pop() as string;
    const meta = rules.get(engineId);
    const md = (r.extra.metadata ?? {}) as Record<string, string>;
    const lines = r.extra.lines && r.extra.lines !== "requires login" ? r.extra.lines : undefined;
    findings.push({
      ruleId: meta?.id ?? md.absec_id ?? `ABSEC-SAST-${engineId}`,
      pack: "sast",
      engine: "sast",
      tool,
      title: meta?.title ?? md.title ?? engineId,
      message: r.extra.message ?? meta?.message ?? engineId,
      severity: meta?.severity ?? (md.absec_severity as Severity) ?? "medium",
      cwe: meta?.cwe ?? md.cwe,
      file: r.path.replace(/\\/g, "/").replace(`${rootN}/`, "").replace(/^\.\//, ""),
      line: r.start.line,
      column: r.start.col,
      snippet: redactSnippet(lines),
      fix: meta?.fix ?? md.fix,
    });
  }
  const errors = (doc.errors ?? [])
    .filter((e) => (e.level ?? "error").toLowerCase() === "error")
    .map((e) => String(e.message ?? "engine error").split("\n")[0].slice(0, 200));
  return {
    findings,
    scanned: doc.paths?.scanned?.length,
    skipped: doc.paths?.skipped?.length,
    errors,
  };
}

export async function runSast(opts: EngineRunOptions): Promise<{ coverage: EngineCoverage; findings: Finding[] }> {
  const started = Date.now();
  const bin = findBinary(["opengrep", "semgrep"], process.env.ABSEC_SAST_BIN);
  if (!bin) {
    return {
      coverage: {
        engine: "sast",
        status: "not_assessed",
        reason: "Neither opengrep nor semgrep was found; the absec SAST rule pack did NOT run.",
        installHint: SAST_INSTALL_HINT,
        findings: 0,
      },
      findings: [],
    };
  }
  const isOpengrep = /opengrep/i.test(bin.split(/[/\\]/).pop() ?? "");
  const version = await binaryVersion(bin);
  const tool = `${isOpengrep ? "opengrep" : "semgrep"} ${version ?? ""}`.trim();
  const targets = (opts.targets ?? ["."]).map(safeTarget);
  if (opts.targets && opts.targets.length === 0) {
    return { coverage: { engine: "sast", tool, status: "not_applicable", reason: "No files to scan.", findings: 0 }, findings: [] };
  }
  // Only the bundled absec rules: a local --config path. Never the Registry.
  const args = [
    "scan",
    "--json",
    "--quiet",
    "--config",
    sastRulesDir(),
    ...(isOpengrep ? [] : ["--metrics=off", "--disable-version-check"]),
    "--",
    ...targets,
  ];
  const r = await run(bin, args, {
    cwd: opts.root,
    timeoutMs: opts.timeoutMs,
    env: { SEMGREP_SEND_METRICS: "off", SEMGREP_ENABLE_VERSION_CHECK: "0" },
  });
  if (r.timedOut || r.error || !r.stdout.trim().startsWith("{")) {
    return {
      coverage: {
        engine: "sast",
        tool,
        status: "not_assessed",
        reason: `${tool} failed: ${(r.timedOut ? "timed out" : r.error || r.stderr || `exit ${r.code}`).trim().split("\n").slice(-2).join(" ").slice(0, 300)}`,
        findings: 0,
        durationMs: Date.now() - started,
      },
      findings: [],
    };
  }
  const parsed = parseSast(r.stdout, opts.root, tool);
  if (parsed.scanned === 0 && parsed.findings.length === 0) {
    // Never report a pass for files the engine did not look at.
    return {
      coverage: {
        engine: "sast",
        tool,
        status: "not_assessed",
        reason: `${tool} scanned 0 files: the targets may be excluded by .gitignore or .semgrepignore, or contain no JavaScript, TypeScript or Python.`,
        findings: 0,
        filesScanned: 0,
        durationMs: Date.now() - started,
      },
      findings: [],
    };
  }
  return {
    coverage: {
      engine: "sast",
      tool,
      status: "assessed",
      reason: parsed.errors.length ? `${parsed.errors.length} file(s) could not be fully parsed: ${parsed.errors[0]}` : undefined,
      findings: parsed.findings.length,
      filesScanned: parsed.scanned,
      filesSkipped: parsed.skipped || undefined,
      durationMs: Date.now() - started,
    },
    findings: parsed.findings,
  };
}
