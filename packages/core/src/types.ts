export type Severity = "critical" | "high" | "medium" | "low" | "info";

/** Engines absec orchestrates. "absec" is the built-in rule engine. */
export type EngineId = "absec" | "gitleaks" | "osv-scanner" | "sast";

/**
 * Hint attached to findings that static analysis can only suspect.
 * Agent Breach can try to prove these on the running application.
 * A finding with a proof hint is never a confirmed vulnerability.
 */
export interface ProofHint {
  needs_runtime_proof: true;
  class:
    | "bola"
    | "mass_assignment"
    | "ssrf"
    | "open_redirect"
    | "path_traversal"
    | "missing_auth";
  route: string;
  plan_scan_request: string;
}

export interface DependencyInfo {
  ecosystem: string;
  name: string;
  version: string;
  advisory: string;
  aliases?: string[];
  fixedVersions?: string[];
}

export interface Finding {
  ruleId: string;
  title: string;
  message: string;
  severity: Severity;
  cwe?: string;
  file?: string;
  line?: number;
  column?: number;
  snippet?: string;
  fix?: string;
  pack: string;
  /** Engine that produced the finding (defaults to "absec" when absent). */
  engine?: EngineId;
  /** Concrete tool behind the engine, e.g. "opengrep" or "semgrep" for sast. */
  tool?: string;
  /** Present only on suspected classes that need runtime proof. */
  proof?: ProofHint;
  dependency?: DependencyInfo;
}

export type EngineStatus = "assessed" | "not_assessed" | "not_applicable";

export interface EngineCoverage {
  engine: EngineId;
  /** Binary actually used (e.g. "gitleaks 8.30.1"), when one ran. */
  tool?: string;
  status: EngineStatus;
  /** Why the engine did not assess, or what limited it. */
  reason?: string;
  /** How to install the missing binary. */
  installHint?: string;
  findings: number;
  filesScanned?: number;
  /** Files known to the engine but left out (caps, unreadable). Never silent. */
  filesSkipped?: number;
  durationMs?: number;
}

export interface AnalyzeOptions {
  /** Absolute or relative path label for findings */
  file?: string;
  enabledRules?: string[];
  disabledRules?: string[];
  ignoreRuleIds?: Set<string>;
}

export const SEVERITY_RANK: Record<Severity, number> = {
  critical: 5,
  high: 4,
  medium: 3,
  low: 2,
  info: 1,
};

export function severityAtLeast(sev: Severity, threshold: Severity): boolean {
  return SEVERITY_RANK[sev] >= SEVERITY_RANK[threshold];
}

export function filterFindings(
  findings: Finding[],
  opts: AnalyzeOptions = {},
): Finding[] {
  const disabled = new Set(opts.disabledRules ?? []);
  const ignore = opts.ignoreRuleIds ?? new Set<string>();
  const enabled = opts.enabledRules ? new Set(opts.enabledRules) : null;
  return findings.filter((f) => {
    if (disabled.has(f.ruleId) || ignore.has(f.ruleId)) return false;
    if (enabled && !enabled.has(f.ruleId)) return false;
    return true;
  });
}

export function parseInlineIgnores(text: string): Set<string> {
  const ids = new Set<string>();
  const re = /absec-ignore:\s*([A-Z0-9_,\-\s]+)/gi;
  let m: RegExpExecArray | null;
  while ((m = re.exec(text))) {
    for (const part of m[1].split(/[,\s]+/)) {
      const id = part.trim();
      if (id) ids.add(id.toUpperCase());
    }
  }
  return ids;
}
