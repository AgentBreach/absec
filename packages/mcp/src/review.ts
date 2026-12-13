import { execFileSync } from "node:child_process";
import { existsSync, realpathSync, statSync } from "node:fs";
import { homedir } from "node:os";
import { isAbsolute, relative, resolve, sep } from "node:path";
import {
  explainRule,
  findBinary,
  isSecretPath,
  redactFindings,
  redactSnippet,
  RULE_CATALOG,
  scan,
  type EngineCoverage,
  type EngineId,
  type Finding,
} from "@agentbreach/absec-core";

export { isSecretPath, RULE_CATALOG, explainRule };

export const MAX_RETURNED_FINDINGS = 200;
const MAX_DIFF_FILES = 500;

export interface ReviewResult {
  findings: Finding[];
  coverage: EngineCoverage[];
  /** Files left out before the engines ran (caps, deleted, outside workspace). */
  skipped?: { count: number; reason: string }[];
}

function inside(root: string, abs: string): boolean {
  const rel = relative(root, abs);
  return rel === "" || (!rel.startsWith("..") && !isAbsolute(rel) && !rel.split(/[/\\]/).includes(".."));
}

function real(p: string): string {
  try {
    return realpathSync(p);
  } catch {
    return resolve(p);
  }
}

/**
 * Resolve the workspace root. When ABSEC_WORKSPACE is set (the IDE pins it),
 * a `workspace` argument from the agent must stay inside it.
 */
export function workspaceRoot(explicit?: string): string {
  const pinned = process.env.ABSEC_WORKSPACE ? real(process.env.ABSEC_WORKSPACE) : null;
  const base = pinned ?? real(process.cwd());
  if (!explicit) return base;
  const candidate = real(resolve(base, explicit));
  if (pinned && !inside(pinned, candidate)) {
    throw new Error(`Workspace escapes ABSEC_WORKSPACE: ${explicit}`);
  }
  // Without a pinned workspace, still refuse folders that are never a single project.
  const home = (() => {
    try {
      return real(homedir());
    } catch {
      return null;
    }
  })();
  if (candidate === resolve(candidate, "/") || (home && candidate === home) || (home && inside(candidate, home))) {
    throw new Error(`Refusing workspace that is the filesystem root or contains the home folder: ${explicit}`);
  }
  return candidate;
}

/** Resolve `target` under `root`; refuse anything (including symlinks) that escapes it. */
export function assertInsideWorkspace(root: string, target: string): string {
  const rootReal = real(root);
  const abs = resolve(rootReal, target);
  if (!inside(rootReal, abs)) throw new Error(`Path escapes workspace: ${target}`);
  if (existsSync(abs) && !inside(rootReal, real(abs))) {
    throw new Error(`Path escapes workspace via symlink: ${target}`);
  }
  return abs;
}

function secretSkipped(relPath: string): Finding {
  return {
    ruleId: "ABSEC-MCP-001",
    pack: "secrets",
    engine: "absec",
    title: "Secret file skipped",
    message: `Refusing to analyze secret-like file ${relPath}`,
    severity: "info",
    file: relPath,
    fix: "Keep secrets out of the repo; use a secret manager.",
  };
}

function toPosix(p: string): string {
  return p.split(sep).join("/");
}

export async function reviewFile(root: string, relPath: string, engines?: EngineId[]): Promise<ReviewResult> {
  const abs = assertInsideWorkspace(root, relPath);
  const rel = toPosix(relative(real(root), abs));
  if (isSecretPath(abs)) return { findings: [secretSkipped(relPath)], coverage: [] };
  if (!existsSync(abs) || !statSync(abs).isFile()) throw new Error(`File not found: ${relPath}`);
  const r = await scan({ root: real(root), files: [rel], engines });
  return { findings: r.findings, coverage: r.coverage };
}

export const MAX_REVIEW_PATHS = 200;

/**
 * Review the whole workspace, the files whose path contains `filter`, or an
 * explicit list of files (`paths`, each sandboxed like review_file).
 */
export async function reviewPaths(root: string, filter?: string, engines?: EngineId[], paths?: string[]): Promise<ReviewResult> {
  if (!paths?.length) {
    const r = await scan({ root: real(root), filter: filter || undefined, engines });
    return { findings: r.findings, coverage: r.coverage };
  }
  const rootReal = real(root);
  const files: string[] = [];
  const refused: Finding[] = [];
  let missing = 0;
  for (const p of paths.slice(0, MAX_REVIEW_PATHS)) {
    const abs = assertInsideWorkspace(rootReal, p);
    if (isSecretPath(abs)) refused.push(secretSkipped(p));
    else if (!existsSync(abs) || !statSync(abs).isFile()) missing++;
    else files.push(toPosix(relative(rootReal, abs)));
  }
  const skipped: { count: number; reason: string }[] = [];
  if (missing) skipped.push({ count: missing, reason: "not a file in the workspace" });
  if (paths.length > MAX_REVIEW_PATHS) skipped.push({ count: paths.length - MAX_REVIEW_PATHS, reason: `more than ${MAX_REVIEW_PATHS} paths; send the rest in another call` });
  const unique = [...new Set(files)];
  if (!unique.length) return { findings: refused, coverage: [], skipped: [...skipped, { count: 0, reason: "no files to review" }] };
  const r = await scan({ root: rootReal, files: unique, engines });
  return { findings: [...r.findings, ...refused], coverage: r.coverage, skipped: skipped.length ? skipped : undefined };
}

/**
 * Repository config must not be able to run commands while we list changes
 * (core.fsmonitor, external diff drivers, textconv, pagers).
 */
const SAFE_GIT = ["-c", "core.quotepath=off", "-c", "core.fsmonitor=false", "-c", "core.pager=cat", "-c", "diff.external="];
const SAFE_GIT_ENV = { ...process.env, GIT_TERMINAL_PROMPT: "0", GIT_EXTERNAL_DIFF: "", GIT_PAGER: "cat" };

export function changedFiles(root: string, mode: "staged" | "unstaged" | "all"): string[] {
  const git = (a: string[]) => execFileSync("git", [...SAFE_GIT, ...a], { cwd: root, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"], env: SAFE_GIT_ENV });
  const names = (a: string[]) => git(a).split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
  const diff = (...extra: string[]) => names(["diff", "--no-ext-diff", "--no-textconv", ...extra, "--name-only", "--diff-filter=ACMR"]);
  if (mode === "staged") return [...new Set(diff("--cached"))];
  if (mode === "unstaged") return [...new Set(diff())];
  // A repository with no commits yet has no HEAD to diff against: staged + unstaged covers the same files.
  let hasHead = true;
  try {
    git(["rev-parse", "--verify", "--quiet", "HEAD"]);
  } catch {
    hasHead = false;
  }
  const files = hasHead ? diff("HEAD") : [...diff("--cached"), ...diff()];
  // Untracked files are part of "all changes" for an agent that just wrote them.
  files.push(...names(["ls-files", "--others", "--exclude-standard", "--full-name"]));
  return [...new Set(files)];
}

export async function reviewDiff(
  root: string,
  mode: "staged" | "unstaged" | "all" = "staged",
  engines?: EngineId[],
): Promise<ReviewResult> {
  const rootReal = real(root);
  let gitTop: string;
  try {
    gitTop = execFileSync("git", [...SAFE_GIT, "rev-parse", "--show-toplevel"], {
      cwd: rootReal,
      encoding: "utf8",
      stdio: ["ignore", "pipe", "pipe"],
      env: SAFE_GIT_ENV,
    }).trim();
  } catch {
    throw new Error("Workspace is not a git repository; use review_paths instead.");
  }
  // git prints paths relative to the repository top level.
  const all = changedFiles(rootReal, mode).map((f) => resolve(real(gitTop), f));
  const skipped: { count: number; reason: string }[] = [];
  const files: string[] = [];
  let outside = 0;
  let missing = 0;
  for (const abs of all) {
    if (!inside(rootReal, abs) || (existsSync(abs) && !inside(rootReal, real(abs)))) {
      outside++;
      continue;
    }
    if (!existsSync(abs)) {
      missing++;
      continue;
    }
    files.push(toPosix(relative(rootReal, abs)));
  }
  if (outside) skipped.push({ count: outside, reason: "outside the workspace" });
  if (missing) skipped.push({ count: missing, reason: "no longer on disk" });
  const take = files.slice(0, MAX_DIFF_FILES);
  if (files.length > take.length) {
    skipped.push({ count: files.length - take.length, reason: `diff larger than ${MAX_DIFF_FILES} files; run review_paths for the rest` });
  }
  if (!take.length) {
    // Say so when the changes exist but are in a state this mode does not look at (e.g. new untracked files).
    let hint = "";
    if (mode !== "all" && !all.length) {
      const other = changedFiles(rootReal, "all").length;
      if (other) hint = `; ${other} changed or untracked file(s) are visible with mode "all"`;
    }
    return { findings: [], coverage: [], skipped: [...skipped, { count: 0, reason: `no ${mode} changes to review${hint}` }] };
  }
  const r = await scan({ root: rootReal, files: take, engines });
  return { findings: r.findings, coverage: r.coverage, skipped: skipped.length ? skipped : undefined };
}

export function engineAvailability(): Record<string, string | null> {
  return {
    gitleaks: findBinary(["gitleaks"], process.env.ABSEC_GITLEAKS_BIN),
    "osv-scanner": findBinary(["osv-scanner"], process.env.ABSEC_OSV_BIN),
    sast: findBinary(["opengrep", "semgrep"], process.env.ABSEC_SAST_BIN),
  };
}

/** Shape a tool response: counts, coverage, capped finding list. */
export function toResponse(extra: Record<string, unknown>, r: ReviewResult) {
  const proofCandidates = r.findings.filter((f) => f.proof).length;
  const notAssessed = r.coverage.filter((c) => c.status === "not_assessed").map((c) => c.engine);
  return {
    ...extra,
    count: r.findings.length,
    proof_candidates: proofCandidates,
    coverage: r.coverage,
    not_assessed: notAssessed,
    ...(r.skipped ? { skipped: r.skipped } : {}),
    findings: redactFindings(r.findings.slice(0, MAX_RETURNED_FINDINGS)),
    ...(r.findings.length > MAX_RETURNED_FINDINGS
      ? {
          truncated: r.findings.length - MAX_RETURNED_FINDINGS,
          truncated_note: "Highest severity first; narrow with review_file or the filter argument.",
        }
      : {}),
    note: [
      "Local static analysis by absec; source code does not leave the machine (osv-scanner looks up dependency names and versions online unless ABSEC_OSV_OFFLINE=1).",
      notAssessed.length ? `Engines NOT assessed: ${notAssessed.join(", ")} (see coverage[].installHint).` : "",
      proofCandidates
        ? "Findings with proof.needs_runtime_proof are suspected, not confirmed: Agent Breach plan_scan can test them on the running app with proof.plan_scan_request (if plan_scan is not available, the Agent Breach server is not connected or not signed in yet)."
        : "",
    ]
      .filter(Boolean)
      .join(" "),
  };
}

/**
 * Guidance for a finding: the flagged line and the fix pattern to apply.
 * It is not a patch (absec does not rewrite code) and never writes files.
 */
export function fixPreview(finding: Finding): string {
  const rule = explainRule(finding.ruleId);
  const fix = finding.fix || rule?.fix || "See rule documentation.";
  const where = `${finding.file ?? "file"}${finding.line ? `:${finding.line}` : ""}`;
  return [
    `suggested fix for ${finding.ruleId} (${where})`,
    `flagged: ${redactSnippet(finding.snippet) ?? finding.message}`,
    `fix:     ${fix}`,
    `This is guidance, not a patch: edit the code yourself, then rescan.`,
  ].join("\n");
}
