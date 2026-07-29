import { readFileSync, existsSync } from "node:fs";
import { resolve } from "node:path";
import type { Severity } from "./types.js";

export interface AbsecConfig {
  severityThreshold: Severity;
  disabledRules: string[];
  enabledRules?: string[];
  ignorePaths: string[];
  baselinePath?: string;
  openapiPath?: string;
}

export const DEFAULT_CONFIG: AbsecConfig = {
  severityThreshold: "medium",
  disabledRules: [],
  ignorePaths: ["**/node_modules/**", "**/dist/**", "**/.git/**"],
};

export function loadConfig(cwd = process.cwd()): AbsecConfig {
  const candidates = ["absec.config.json", ".absecrc", ".absecrc.json"];
  for (const name of candidates) {
    const p = resolve(cwd, name);
    if (!existsSync(p)) continue;
    const raw = JSON.parse(readFileSync(p, "utf8")) as Partial<AbsecConfig>;
    return {
      ...DEFAULT_CONFIG,
      ...raw,
      disabledRules: raw.disabledRules ?? DEFAULT_CONFIG.disabledRules,
      ignorePaths: raw.ignorePaths ?? DEFAULT_CONFIG.ignorePaths,
    };
  }
  return { ...DEFAULT_CONFIG };
}

export interface BaselineFile {
  version: 1;
  createdAt: string;
  fingerprints: string[];
}

export function fingerprint(finding: {
  ruleId: string;
  file?: string;
  message: string;
}): string {
  return `${finding.ruleId}|${finding.file ?? ""}|${hash(finding.message)}`;
}

function hash(s: string): string {
  let h = 0;
  for (let i = 0; i < s.length; i++) h = (h * 31 + s.charCodeAt(i)) | 0;
  return (h >>> 0).toString(16);
}

export function loadBaseline(path: string): BaselineFile | null {
  if (!existsSync(path)) return null;
  return JSON.parse(readFileSync(path, "utf8")) as BaselineFile;
}

export function applyBaseline(
  findings: { ruleId: string; file?: string; message: string }[],
  baseline: BaselineFile | null,
): { novel: typeof findings; suppressed: number } {
  if (!baseline) return { novel: findings, suppressed: 0 };
  const set = new Set(baseline.fingerprints);
  const novel = findings.filter((f) => !set.has(fingerprint(f)));
  return { novel, suppressed: findings.length - novel.length };
}
