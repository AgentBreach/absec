/**
 * Orchestrates every engine over a workspace and returns one finding list
 * plus per-engine coverage. Engines that cannot run are reported as
 * not_assessed with an install hint; nothing is ever silently passed.
 */
import { existsSync, lstatSync, readdirSync, readFileSync, realpathSync, statSync } from "node:fs";
import { join, relative, resolve, sep } from "node:path";
import { loadConfig, type AbsecConfig } from "./config.js";
import { analyzeText } from "./text.js";
import { collectDjangoRoutes, type ProjectContext } from "./routes.js";
import { isSecretPath } from "./redact.js";
import { runGitleaks } from "./engines/gitleaks.js";
import { runOsv, isDependencyManifest } from "./engines/osv.js";
import { runSast } from "./engines/sast.js";
import { parseInlineIgnores, SEVERITY_RANK, type EngineCoverage, type EngineId, type Finding } from "./types.js";

export const ALL_ENGINES: EngineId[] = ["absec", "gitleaks", "osv-scanner", "sast"];

export const SOURCE_FILE = /\.(?:ts|tsx|js|jsx|mjs|cjs|mts|cts|py|json)$/i;

const SKIP_DIRS = new Set([
  "node_modules",
  ".git",
  "dist",
  "build",
  "out",
  ".next",
  ".nuxt",
  ".turbo",
  ".cache",
  "coverage",
  "venv",
  ".venv",
  "env",
  "__pycache__",
  ".mypy_cache",
  ".pytest_cache",
  ".tox",
  "site-packages",
  "vendor",
]);

export interface ScanOptions {
  root: string;
  /** Exact relative files to scan (diff / single-file mode). */
  files?: string[];
  /** Substring filter on relative paths (paths mode). */
  filter?: string;
  /** Engines to run. Default: all. */
  engines?: EngineId[];
  /** Cap for files read by the built-in engine. Default 5000. */
  maxFiles?: number;
  /** osv-scanner offline mode (no network; local database only). */
  offline?: boolean;
  timeoutMs?: number;
  config?: AbsecConfig;
}

export interface ScanResult {
  root: string;
  findings: Finding[];
  coverage: EngineCoverage[];
}

function toPosix(p: string): string {
  return p.split(sep).join("/");
}

function ignoredByConfig(rel: string, cfg: AbsecConfig): boolean {
  const r = `/${toPosix(rel)}/`;
  return cfg.ignorePaths.some((g) => {
    const core = g.replace(/\*\*\//g, "").replace(/\/\*\*/g, "").replace(/\*/g, "");
    return core && r.includes(`/${core}/`);
  });
}

/** Walk the workspace for source files the built-in engine reads. */
export function walkWorkspace(root: string, cfg: AbsecConfig, limit = 100_000): { files: string[]; secretFiles: number } {
  const files: string[] = [];
  let secretFiles = 0;
  let rootReal: string;
  try {
    rootReal = realpathSync(root);
  } catch {
    rootReal = root;
  }
  const insideRoot = (p: string) => {
    try {
      const rel = relative(rootReal, realpathSync(p));
      return rel === "" || (!rel.startsWith("..") && !rel.startsWith(sep) && !/^[A-Za-z]:/.test(rel));
    } catch {
      return false;
    }
  };
  const walk = (dir: string) => {
    if (files.length >= limit) return;
    let entries: string[];
    try {
      entries = readdirSync(dir);
    } catch {
      return;
    }
    for (const name of entries) {
      if (files.length >= limit) return;
      const p = join(dir, name);
      let st;
      try {
        st = lstatSync(p);
        // Symlinks are followed only when they resolve inside the workspace; linked directories are never walked.
        if (st.isSymbolicLink()) {
          if (!insideRoot(p)) continue;
          st = statSync(p);
          if (st.isDirectory()) continue;
        }
      } catch {
        continue;
      }
      const rel = toPosix(relative(root, p));
      if (st.isDirectory()) {
        if (SKIP_DIRS.has(name) || name.startsWith(".test-tmp") || ignoredByConfig(rel, cfg)) continue;
        walk(p);
      } else if (st.isFile()) {
        if (isSecretPath(name)) {
          secretFiles++;
          continue;
        }
        if ((SOURCE_FILE.test(name) || isDependencyManifest(name)) && !ignoredByConfig(rel, cfg)) files.push(rel);
      }
    }
  };
  walk(root);
  return { files, secretFiles };
}

/** Project-level facts that make per-file route rules more accurate. */
export function buildProjectContext(root: string, files: string[]): ProjectContext {
  const ctx: ProjectContext = {
    hasNextMiddleware: ["middleware.ts", "middleware.js", "src/middleware.ts", "src/middleware.js"].some((f) =>
      existsSync(join(root, f)),
    ),
  };
  const urls = files.filter((f) => /(?:^|\/)urls\.py$/.test(f)).slice(0, 100);
  if (urls.length) {
    const map: Record<string, string> = {};
    for (const f of urls) {
      try {
        collectDjangoRoutes(readFileSync(join(root, f), "utf8"), map);
      } catch {
        // unreadable urls.py
      }
    }
    ctx.djangoRoutes = map;
  }
  return ctx;
}

function runNative(root: string, files: string[], ctx: ProjectContext, maxFiles: number, secretFiles: number): { coverage: EngineCoverage; findings: Finding[] } {
  const started = Date.now();
  const sources = files.filter((f) => SOURCE_FILE.test(f));
  const take = sources.slice(0, maxFiles);
  const findings: Finding[] = [];
  let unreadable = 0;
  for (const rel of take) {
    let text: string;
    try {
      const abs = join(root, rel);
      if (statSync(abs).size > 2_000_000) {
        unreadable++;
        continue;
      }
      text = readFileSync(abs, "utf8");
    } catch {
      unreadable++;
      continue;
    }
    for (const f of analyzeText(text, rel, ctx)) findings.push({ ...f, engine: f.engine ?? "absec" });
  }
  const capped = sources.length - take.length;
  const reasons: string[] = [];
  if (capped > 0) reasons.push(`file cap reached: ${capped} source file(s) NOT assessed (raise maxFiles)`);
  if (unreadable > 0) reasons.push(`${unreadable} file(s) unreadable or larger than 2 MB`);
  if (secretFiles > 0) reasons.push(`${secretFiles} secret-like file(s) (.env, keys) were not read by design`);
  return {
    coverage: {
      engine: "absec",
      tool: "absec built-in rules",
      status: take.length || !sources.length ? (sources.length ? "assessed" : "not_applicable") : "not_assessed",
      reason: reasons.length ? reasons.join("; ") : sources.length ? undefined : "No JavaScript, TypeScript, Python or JSON files to scan.",
      findings: findings.length,
      filesScanned: take.length - unreadable,
      filesSkipped: capped + unreadable + secretFiles || undefined,
      durationMs: Date.now() - started,
    },
    findings,
  };
}

/** Apply config disables, ignore paths and inline absec-ignore comments to engine findings. */
function applySuppressions(root: string, findings: Finding[], cfg: AbsecConfig): Finding[] {
  const disabled = new Set(cfg.disabledRules.map((r) => r.toUpperCase()));
  const enabled = cfg.enabledRules?.length ? new Set(cfg.enabledRules.map((r) => r.toUpperCase())) : null;
  const ignoreCache = new Map<string, Set<string>>();
  const inlineIgnores = (file: string): Set<string> => {
    let s = ignoreCache.get(file);
    if (!s) {
      s = new Set();
      if (!isSecretPath(file)) {
        try {
          s = parseInlineIgnores(readFileSync(join(root, file), "utf8"));
        } catch {
          // missing file
        }
      }
      ignoreCache.set(file, s);
    }
    return s;
  };
  return findings.filter((f) => {
    const id = f.ruleId.toUpperCase();
    if (disabled.has(id) || (enabled && !enabled.has(id))) return false;
    if (f.file && ignoredByConfig(f.file, cfg)) return false;
    if (f.engine && f.engine !== "absec" && f.file && inlineIgnores(f.file).has(id)) return false;
    return true;
  });
}

export async function scan(opts: ScanOptions): Promise<ScanResult> {
  const root = resolve(opts.root);
  const cfg = opts.config ?? loadConfig(root);
  const engines = new Set(opts.engines?.length ? opts.engines : ALL_ENGINES);
  const timeoutMs = opts.timeoutMs ?? (Number(process.env.ABSEC_ENGINE_TIMEOUT_MS) || 300_000);
  const offline = opts.offline ?? process.env.ABSEC_OSV_OFFLINE === "1";

  // Resolve the file set.
  let files: string[];
  let secretFiles = 0;
  const secretList: string[] = [];
  let engineTargets: string[] | undefined;
  if (opts.files) {
    files = [];
    for (const f of opts.files) {
      const rel = toPosix(f);
      if (isSecretPath(rel)) {
        secretFiles++;
        secretList.push(rel);
      } else files.push(rel);
    }
    engineTargets = files;
  } else {
    const walked = walkWorkspace(root, cfg);
    secretFiles = walked.secretFiles;
    files = walked.files;
    if (opts.filter) {
      files = files.filter((f) => f.includes(opts.filter as string));
      engineTargets = files;
    }
  }
  const ctxFiles = opts.files || opts.filter ? walkWorkspace(root, cfg, 20_000).files : files;
  const ctx = buildProjectContext(root, ctxFiles);

  const tasks: Promise<{ coverage: EngineCoverage; findings: Finding[] }>[] = [];
  const order: EngineId[] = [];
  const engineOpts = { root, targets: engineTargets, timeoutMs, offline };
  if (engines.has("absec")) {
    order.push("absec");
    tasks.push(Promise.resolve(runNative(root, files, ctx, opts.maxFiles ?? 5000, secretFiles)));
  }
  if (engines.has("gitleaks")) {
    order.push("gitleaks");
    // gitleaks may read secret-like files (a staged .env is exactly what it should catch);
    // it runs with --redact and absec never returns the matched value.
    tasks.push(runGitleaks({ ...engineOpts, targets: engineTargets && [...engineTargets, ...secretList] }));
  }
  if (engines.has("osv-scanner")) {
    order.push("osv-scanner");
    tasks.push(runOsv(engineOpts));
  }
  if (engines.has("sast")) {
    order.push("sast");
    // SAST rules only cover JS/TS/Python sources.
    const isCode = (f: string) => /\.(?:ts|tsx|js|jsx|mjs|cjs|mts|cts|py)$/i.test(f);
    const sastTargets = engineTargets?.filter(isCode);
    if (!engineTargets && !files.some(isCode)) {
      tasks.push(
        Promise.resolve({
          coverage: { engine: "sast" as const, status: "not_applicable" as const, reason: "No JavaScript, TypeScript or Python sources in the workspace.", findings: 0 },
          findings: [],
        }),
      );
    } else tasks.push(runSast({ ...engineOpts, targets: sastTargets }));
  }
  const results = await Promise.all(tasks);

  let findings = results.flatMap((r) => r.findings);
  // When gitleaks assessed, drop duplicate built-in secret hits on the same line.
  const gl = results[order.indexOf("gitleaks")];
  if (gl && gl.coverage.status === "assessed") {
    const at = new Set(gl.findings.map((f) => `${f.file}:${f.line}`));
    findings = findings.filter((f) => !(f.pack === "secrets" && f.engine === "absec" && at.has(`${f.file}:${f.line}`)));
  }
  findings = applySuppressions(root, findings, cfg);
  findings.sort(
    (a, b) =>
      SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity] ||
      (a.file ?? "").localeCompare(b.file ?? "") ||
      (a.line ?? 0) - (b.line ?? 0),
  );
  const coverage = results.map((r) => r.coverage);
  // Recount after suppressions so coverage matches the returned list.
  for (const c of coverage) {
    if (c.status === "assessed") c.findings = findings.filter((f) => (f.engine ?? "absec") === c.engine).length;
  }
  return { root, findings, coverage };
}

/** One-line human summary of engine coverage. */
export function summarizeCoverage(coverage: EngineCoverage[]): string {
  return coverage
    .map((c) => `${c.engine}: ${c.status}${c.tool ? ` (${c.tool})` : ""}${c.status === "assessed" ? `, ${c.findings} finding(s)` : c.reason ? `, ${c.reason}` : ""}`)
    .join("; ");
}
