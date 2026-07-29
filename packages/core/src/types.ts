export type Severity = "critical" | "high" | "medium" | "low" | "info";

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
