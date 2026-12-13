#!/usr/bin/env node
import { readFileSync, writeFileSync, mkdirSync, existsSync, statSync } from "node:fs";
import { resolve, relative, sep } from "node:path";
import {
  ALL_ENGINES,
  analyzeHeaders,
  analyzeOpenApi,
  applyBaseline,
  findBinary,
  fingerprint,
  GITLEAKS_INSTALL_HINT,
  loadBaseline,
  loadConfig,
  OSV_INSTALL_HINT,
  SAST_INSTALL_HINT,
  scan,
  severityAtLeast,
  toSarif,
  analyzeSetCookie,
  walkWorkspace,
  redactFindings,
  type EngineCoverage,
  type EngineId,
  type Finding,
  type Severity,
  type BaselineFile,
  DEFAULT_CONFIG,
} from "@agentbreach/absec-core";

const VERSION = "0.2.1";

type Format = "text" | "json" | "sarif" | "report";

function usage(): never {
  console.log(`absec ${VERSION}: local code security checks by Agent Breach

Usage:
  absec check [paths...] [--engines absec,gitleaks,osv-scanner,sast] [--offline]
              [--require-engines] [--format text|json|sarif|report] [--fail-on medium] [--baseline file]
  absec engines                      Show which engine binaries are installed
  absec init
  absec headers <url> [--allow-remote] [--format text|json|sarif] [--fail-on medium]
  absec openapi <file> [--format ...] [--fail-on ...]
  absec baseline create|verify [--path .absec-baseline.json] [paths...]
  absec hook install
  absec --help | --version

Engines: absec (built-in rules and proof candidates), gitleaks (secrets),
osv-scanner (dependencies), sast (opengrep or semgrep CE with the bundled absec rules).
A missing engine is reported as not_assessed with an install hint; it never passes silently.
--require-engines exits 3 when any requested engine was not assessed.

Safety: headers only allows localhost/127.0.0.1/[::1] unless --allow-remote.
No Agent Breach account required. No telemetry.
`);
  process.exit(0);
}

function parseArgs(argv: string[]) {
  const args = argv.slice(2);
  const flags = new Map<string, string | boolean>();
  const positional: string[] = [];
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === "--help" || a === "-h") flags.set("help", true);
    else if (a.startsWith("--")) {
      const key = a.slice(2);
      const next = args[i + 1];
      if (next && !next.startsWith("--")) {
        flags.set(key, next);
        i++;
      } else flags.set(key, true);
    } else positional.push(a);
  }
  return { flags, positional };
}

function isLocalUrl(urlStr: string): boolean {
  try {
    const u = new URL(urlStr);
    const host = u.hostname.toLowerCase();
    return host === "localhost" || host === "127.0.0.1" || host === "[::1]" || host === "::1";
  } catch {
    return false;
  }
}

function printCoverage(coverage: EngineCoverage[], format: Format) {
  const lines = coverage.map((c) => {
    const head = `  ${c.engine.padEnd(12)} ${c.status.padEnd(15)}${c.tool ? ` ${c.tool}` : ""}`;
    const tail = c.status === "assessed" ? `, ${c.findings} finding(s)${c.reason ? ` (${c.reason})` : ""}` : c.reason ? `${c.tool ? ": " : " "}${c.reason}` : "";
    const hint = c.installHint ? `\n      install: ${c.installHint}` : "";
    return `${head}${tail}${hint}`;
  });
  const text = `Engine coverage:\n${lines.join("\n")}\n`;
  // Machine formats keep stdout clean; coverage goes to stderr.
  if (format === "text") console.log(text);
  else console.error(text);
}

function printFindings(raw: Finding[], format: Format, coverage: EngineCoverage[] = []) {
  const findings = redactFindings(raw);
  if (format === "report") {
    console.log(JSON.stringify({ version: VERSION, coverage, findings }, null, 2));
    return;
  }
  if (format === "json") {
    console.log(JSON.stringify(findings, null, 2));
    return;
  }
  if (format === "sarif") {
    console.log(JSON.stringify(toSarif(findings, "absec", coverage.length ? coverage : undefined), null, 2));
    return;
  }
  if (!findings.length) {
    console.log("No findings.");
    return;
  }
  for (const f of findings) {
    const loc = f.file ? `${f.file}${f.line ? `:${f.line}` : ""}` : "";
    console.log(`[${f.severity.toUpperCase()}] ${f.ruleId} ${f.title}`);
    if (loc) console.log(`  at ${loc}`);
    console.log(`  ${f.message}`);
    if (f.fix) console.log(`  fix: ${f.fix}`);
    if (f.proof) console.log(`  needs runtime proof (${f.proof.class}): ${f.proof.plan_scan_request}`);
    console.log("");
  }
}

function gate(findings: Finding[], failOn: Severity): number {
  const hit = findings.some((f) => severityAtLeast(f.severity, failOn));
  return hit ? 1 : 0;
}

function toPosix(p: string): string {
  return p.split(sep).join("/");
}

/** Expand CLI path arguments into workspace-relative files (undefined = whole workspace). */
function resolveTargets(paths: string[]): string[] | undefined {
  if (!paths.length || (paths.length === 1 && resolve(paths[0]) === process.cwd())) return undefined;
  const cfg = loadConfig();
  const out: string[] = [];
  for (const p of paths) {
    const abs = resolve(p);
    if (!existsSync(abs)) continue;
    if (statSync(abs).isDirectory()) {
      for (const f of walkWorkspace(abs, cfg).files) out.push(toPosix(relative(process.cwd(), resolve(abs, f))));
    } else out.push(toPosix(relative(process.cwd(), abs)));
  }
  return out;
}

function parseEngines(flags: Map<string, string | boolean>): EngineId[] | undefined {
  const raw = flags.get("engines");
  if (typeof raw !== "string") return undefined;
  const list = raw.split(",").map((s) => s.trim()).filter(Boolean);
  const bad = list.filter((e) => !(ALL_ENGINES as string[]).includes(e));
  if (bad.length) {
    console.error(`Unknown engine(s): ${bad.join(", ")}. Valid: ${ALL_ENGINES.join(", ")}`);
    process.exit(2);
  }
  return list as EngineId[];
}

async function cmdHeaders(url: string, flags: Map<string, string | boolean>) {
  const allowRemote = !!flags.get("allow-remote");
  if (!isLocalUrl(url) && !allowRemote) {
    console.error("Refusing non-localhost URL. Pass --allow-remote to override (use only on systems you own).");
    process.exit(2);
  }
  const res = await fetch(url, { redirect: "manual" });
  const headers: Record<string, string> = {};
  res.headers.forEach((v, k) => {
    headers[k] = v;
  });
  const https = url.startsWith("https:");
  const findings = analyzeHeaders(headers, { https, file: url });
  const cookies = res.headers.getSetCookie();
  if (cookies.length) findings.push(...analyzeSetCookie(cookies, { requireSecure: https }, url));
  const format = (flags.get("format") as Format) || "text";
  printFindings(findings, format);
  const failOn = (flags.get("fail-on") as Severity) || loadConfig().severityThreshold;
  process.exit(gate(findings, failOn));
}

function cmdOpenapi(file: string, flags: Map<string, string | boolean>) {
  const raw = JSON.parse(readFileSync(file, "utf8"));
  const findings = analyzeOpenApi(raw, file);
  const format = (flags.get("format") as Format) || "text";
  printFindings(findings, format);
  const failOn = (flags.get("fail-on") as Severity) || loadConfig().severityThreshold;
  process.exit(gate(findings, failOn));
}

async function collectCheck(paths: string[], flags: Map<string, string | boolean>) {
  const files = resolveTargets(paths);
  return scan({
    root: process.cwd(),
    files,
    engines: parseEngines(flags),
    offline: flags.get("offline") === true ? true : undefined,
  });
}

async function cmdCheck(paths: string[], flags: Map<string, string | boolean>) {
  const { findings, coverage } = await collectCheck(paths, flags);
  const format = (flags.get("format") as Format) || "text";
  const baselinePath = (flags.get("baseline") as string) || loadConfig().baselinePath;
  let novel = findings;
  if (baselinePath) {
    const bl = loadBaseline(resolve(baselinePath));
    const applied = applyBaseline(findings, bl);
    novel = applied.novel as Finding[];
    if (format === "text") console.log(`Baseline suppressed ${applied.suppressed} finding(s).`);
  }
  if (format !== "report") printCoverage(coverage, format);
  printFindings(novel, format, coverage);
  const failOn = (flags.get("fail-on") as Severity) || loadConfig().severityThreshold;
  const missing = coverage.filter((c) => c.status === "not_assessed");
  if (flags.get("require-engines") && missing.length) {
    console.error(`Not assessed: ${missing.map((c) => c.engine).join(", ")} (--require-engines).`);
    process.exit(3);
  }
  process.exit(gate(novel, failOn));
}

function cmdEngines() {
  const rows: [string, string | null, string][] = [
    ["absec", "built-in", "Built-in rules and proof candidates (always available)."],
    ["gitleaks", findBinary(["gitleaks"], process.env.ABSEC_GITLEAKS_BIN), GITLEAKS_INSTALL_HINT],
    ["osv-scanner", findBinary(["osv-scanner"], process.env.ABSEC_OSV_BIN), OSV_INSTALL_HINT],
    ["sast", findBinary(["opengrep", "semgrep"], process.env.ABSEC_SAST_BIN), SAST_INSTALL_HINT],
  ];
  for (const [name, bin, hint] of rows) {
    console.log(`${name.padEnd(12)} ${bin ? `installed (${bin})` : "MISSING"}`);
    if (!bin) console.log(`             ${hint}`);
  }
  process.exit(0);
}

async function cmdBaseline(mode: string, paths: string[], flags: Map<string, string | boolean>) {
  const path = resolve((flags.get("path") as string) || ".absec-baseline.json");
  const { findings } = await collectCheck(paths, flags);
  if (mode === "create") {
    const bl: BaselineFile = {
      version: 1,
      createdAt: new Date().toISOString(),
      fingerprints: findings.map((f) => fingerprint(f)),
    };
    writeFileSync(path, JSON.stringify(bl, null, 2));
    console.log(`Wrote baseline with ${bl.fingerprints.length} fingerprint(s) to ${path}`);
    process.exit(0);
  }
  if (mode === "verify") {
    const bl = loadBaseline(path);
    const { novel, suppressed } = applyBaseline(findings, bl);
    console.log(`Suppressed ${suppressed}; novel ${novel.length}`);
    printFindings(novel as Finding[], "text");
    process.exit(novel.length ? 1 : 0);
  }
  console.error("Usage: absec baseline create|verify");
  process.exit(2);
}

function cmdInit() {
  const cfgPath = resolve("absec.config.json");
  if (!existsSync(cfgPath)) {
    writeFileSync(
      cfgPath,
      JSON.stringify(
        {
          ...DEFAULT_CONFIG,
          baselinePath: ".absec-baseline.json",
          openapiPath: "openapi.json",
        },
        null,
        2,
      ),
    );
    console.log("Wrote absec.config.json");
  }
  const actionDir = resolve(".github/workflows");
  mkdirSync(actionDir, { recursive: true });
  const wf = resolve(actionDir, "absec.yml");
  if (!existsSync(wf)) {
    writeFileSync(
      wf,
      `name: absec
on:
  pull_request:
  push:
    branches: [main, master]
jobs:
  absec:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with:
          node-version: "20"
      - run: npx --yes @agentbreach/absec@0.2.1 check --format sarif > absec.sarif || true
      - run: npx --yes @agentbreach/absec@0.2.1 check --fail-on medium
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: absec.sarif
`,
    );
    console.log("Wrote .github/workflows/absec.yml");
  }
  console.log("Next: npm i -D @agentbreach/absec && npx absec check");
}

function cmdHookInstall() {
  const hookDir = resolve(".git/hooks");
  if (!existsSync(resolve(".git"))) {
    console.error("Not a git repository (.git missing).");
    process.exit(2);
  }
  mkdirSync(hookDir, { recursive: true });
  const preCommit = resolve(hookDir, "pre-commit");
  const script = `#!/bin/sh
# absec pre-commit (by Agent Breach)
FILES=$(git diff --cached --name-only --diff-filter=ACM | tr '\\n' ' ')
[ -z "$FILES" ] && exit 0
npx --no-install absec check $FILES --fail-on medium
`;
  writeFileSync(preCommit, script, { mode: 0o755 });
  console.log("Installed .git/hooks/pre-commit");
  console.log("For Husky/Lefthook, add: npx absec check --fail-on medium");
}

async function main() {
  const { flags, positional } = parseArgs(process.argv);
  if (flags.get("version")) {
    console.log(VERSION);
    process.exit(0);
  }
  if (flags.get("help") || positional.length === 0) usage();
  const cmd = positional[0];
  try {
    if (cmd === "init") return cmdInit();
    if (cmd === "headers") {
      if (!positional[1]) {
        console.error("absec headers <url>");
        process.exit(2);
      }
      return await cmdHeaders(positional[1], flags);
    }
    if (cmd === "openapi") {
      if (!positional[1]) {
        console.error("absec openapi <file>");
        process.exit(2);
      }
      return cmdOpenapi(positional[1], flags);
    }
    if (cmd === "check") return await cmdCheck(positional.slice(1), flags);
    if (cmd === "engines") return cmdEngines();
    if (cmd === "baseline") return await cmdBaseline(positional[1] || "", positional.slice(2), flags);
    if (cmd === "hook") {
      if (positional[1] === "install") return cmdHookInstall();
      console.error("absec hook install");
      process.exit(2);
    }
    if (cmd === "sarif") {
      // alias: absec sarif == check --format sarif
      flags.set("format", "sarif");
      return await cmdCheck(positional.slice(1), flags);
    }
    console.error(`Unknown command: ${cmd}`);
    usage();
  } catch (err) {
    console.error(err instanceof Error ? err.message : err);
    process.exit(2);
  }
}

main().catch((err) => {
  console.error(err instanceof Error ? err.message : err);
  process.exit(2);
});
