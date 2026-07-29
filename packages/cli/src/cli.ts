#!/usr/bin/env node
import { readFileSync, writeFileSync, mkdirSync, existsSync, readdirSync, statSync } from "node:fs";
import { resolve, join, relative } from "node:path";
import { pathToFileURL } from "node:url";
import {
  analyzeHeaders,
  analyzeOpenApi,
  analyzeText,
  applyBaseline,
  fingerprint,
  loadBaseline,
  loadConfig,
  severityAtLeast,
  toSarif,
  type Finding,
  type Severity,
  type BaselineFile,
  DEFAULT_CONFIG,
} from "@agentbreach/absec-core";

type Format = "text" | "json" | "sarif";

function usage(): never {
  console.log(`absec — web-app security gates by Agent Breach

Usage:
  absec init
  absec headers <url> [--allow-remote] [--format text|json|sarif] [--fail-on medium]
  absec openapi <file> [--format ...] [--fail-on ...]
  absec check [paths...] [--format ...] [--fail-on ...]
  absec baseline create|verify [--path .absec-baseline.json] [paths...]
  absec hook install
  absec --help

Safety: headers only allows localhost/127.0.0.1/[::1] unless --allow-remote.
No Agent Breach account required. Telemetry off by default.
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

function printFindings(findings: Finding[], format: Format) {
  if (format === "json") {
    console.log(JSON.stringify(findings, null, 2));
    return;
  }
  if (format === "sarif") {
    console.log(JSON.stringify(toSarif(findings), null, 2));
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
    console.log("");
  }
}

function gate(findings: Finding[], failOn: Severity): number {
  const hit = findings.some((f) => severityAtLeast(f.severity, failOn));
  return hit ? 1 : 0;
}

function walkFiles(root: string, ignoreGlobs: string[]): string[] {
  const out: string[] = [];
  const ignore = ignoreGlobs.map((g) => g.replace(/^\*\*\//, "").replace(/\/\*\*$/, ""));
  function skip(p: string): boolean {
    const rel = relative(process.cwd(), p).replace(/\\/g, "/");
    return ignore.some((ig) => rel.includes(ig.replace(/\*\*/g, "").replace(/\*/g, "")));
  }
  function walk(dir: string) {
    if (skip(dir)) return;
    let entries: string[];
    try {
      entries = readdirSync(dir);
    } catch {
      return;
    }
    for (const name of entries) {
      const p = join(dir, name);
      if (skip(p)) continue;
      let st;
      try {
        st = statSync(p);
      } catch {
        continue;
      }
      if (st.isDirectory()) walk(p);
      else if (/\.(ts|tsx|js|jsx|mjs|cjs|json)$/i.test(name)) out.push(p);
    }
  }
  const st = statSync(root);
  if (st.isFile()) return [root];
  walk(root);
  return out;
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

function collectCheckFindings(paths: string[]): Finding[] {
  const cfg = loadConfig();
  const roots = paths.length ? paths : ["."];
  const findings: Finding[] = [];
  for (const root of roots) {
    const abs = resolve(root);
    for (const file of walkFiles(abs, cfg.ignorePaths)) {
      const text = readFileSync(file, "utf8");
      findings.push(...analyzeText(text, relative(process.cwd(), file) || file));
    }
  }
  const disabled = new Set(cfg.disabledRules.map((r) => r.toUpperCase()));
  return findings.filter((f) => !disabled.has(f.ruleId));
}

function cmdCheck(paths: string[], flags: Map<string, string | boolean>) {
  const findings = collectCheckFindings(paths);
  const format = (flags.get("format") as Format) || "text";
  const baselinePath = (flags.get("baseline") as string) || loadConfig().baselinePath;
  let novel = findings;
  if (baselinePath) {
    const bl = loadBaseline(resolve(baselinePath));
    const applied = applyBaseline(findings, bl);
    novel = applied.novel as Finding[];
    if (format === "text") console.log(`Baseline suppressed ${applied.suppressed} finding(s).`);
  }
  printFindings(novel, format);
  const failOn = (flags.get("fail-on") as Severity) || loadConfig().severityThreshold;
  process.exit(gate(novel, failOn));
}

function cmdBaseline(mode: string, paths: string[], flags: Map<string, string | boolean>) {
  const path = resolve((flags.get("path") as string) || ".absec-baseline.json");
  const findings = collectCheckFindings(paths);
  if (mode === "create") {
    const bl: BaselineFile = {
      version: 1,
      createdAt: new Date().toISOString(),
      fingerprints: findings.map((f) => fingerprint(f)),
    };
    writeFileSync(path, JSON.stringify(bl, null, 2));
    console.log(`Wrote baseline with ${bl.fingerprints.length} fingerprint(s) → ${path}`);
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
      - run: npx --yes @agentbreach/absec@0.1.0 check --format sarif > absec.sarif || true
      - run: npx --yes @agentbreach/absec@0.1.0 check --fail-on medium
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
# absec pre-commit — by Agent Breach
npx --no-install absec check $(git diff --cached --name-only --diff-filter=ACM | tr '\\n' ' ') --fail-on medium
`;
  writeFileSync(preCommit, script, { mode: 0o755 });
  console.log("Installed .git/hooks/pre-commit");
  console.log("For Husky/Lefthook, add: npx absec check --fail-on medium");
}

async function main() {
  const { flags, positional } = parseArgs(process.argv);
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
    if (cmd === "check") return cmdCheck(positional.slice(1), flags);
    if (cmd === "baseline") return cmdBaseline(positional[1] || "", positional.slice(2), flags);
    if (cmd === "hook") {
      if (positional[1] === "install") return cmdHookInstall();
      console.error("absec hook install");
      process.exit(2);
    }
    if (cmd === "sarif") {
      // alias: absec sarif == check --format sarif
      flags.set("format", "sarif");
      return cmdCheck(positional.slice(1), flags);
    }
    console.error(`Unknown command: ${cmd}`);
    usage();
  } catch (err) {
    console.error(err instanceof Error ? err.message : err);
    process.exit(2);
  }
}

const isDirect = process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href;
if (isDirect) {
  main();
}
