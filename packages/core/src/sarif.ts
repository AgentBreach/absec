import type { EngineCoverage, Finding } from "./types.js";
import { redactSnippet } from "./redact.js";

/**
 * SARIF 2.1.0 minimal document for GitHub Code Scanning.
 * When coverage is given, engines that were not assessed are reported as
 * tool execution notifications so an empty result set is never read as a pass.
 */
export function toSarif(findings: Finding[], toolName = "absec", coverage?: EngineCoverage[]): object {
  const rulesMap = new Map<string, Finding>();
  for (const f of findings) {
    if (!rulesMap.has(f.ruleId)) rulesMap.set(f.ruleId, f);
  }

  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: toolName,
            informationUri: "https://github.com/AgentBreach/absec",
            version: "0.2.1",
            rules: [...rulesMap.values()].map((f) => ({
              id: f.ruleId,
              name: f.title,
              shortDescription: { text: f.title },
              fullDescription: { text: f.message },
              help: { text: f.fix ?? f.message },
              properties: {
                tags: [f.pack, f.cwe, f.engine ?? "absec", f.proof ? "needs-runtime-proof" : undefined].filter(Boolean),
                "security-severity": securitySeverity(f.severity),
              },
              defaultConfiguration: {
                level: sarifLevel(f.severity),
              },
            })),
          },
        },
        ...(coverage
          ? {
              invocations: [
                {
                  executionSuccessful: true,
                  toolExecutionNotifications: coverage
                    .filter((c) => c.status === "not_assessed")
                    .map((c) => ({
                      level: "warning",
                      descriptor: { id: `engine-not-assessed/${c.engine}` },
                      message: { text: `${c.engine} not assessed: ${c.reason ?? "engine unavailable"}` },
                    })),
                },
              ],
              properties: { coverage },
            }
          : {}),
        results: findings.map((f) => ({
          ruleId: f.ruleId,
          level: sarifLevel(f.severity),
          message: { text: f.message },
          properties: {
            engine: f.engine ?? "absec",
            ...(f.tool ? { tool: f.tool } : {}),
            ...(f.proof ? { proof: f.proof } : {}),
            ...(f.dependency ? { dependency: f.dependency } : {}),
          },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: f.file ?? "unknown" },
                region: {
                  startLine: f.line ?? 1,
                  startColumn: f.column ?? 1,
                  snippet: f.snippet ? { text: redactSnippet(f.snippet) } : undefined,
                },
              },
            },
          ],
        })),
      },
    ],
  };
}

function sarifLevel(sev: Finding["severity"]): "error" | "warning" | "note" {
  if (sev === "critical" || sev === "high") return "error";
  if (sev === "medium") return "warning";
  return "note";
}

function securitySeverity(sev: Finding["severity"]): string {
  switch (sev) {
    case "critical":
      return "9.0";
    case "high":
      return "7.0";
    case "medium":
      return "5.0";
    case "low":
      return "3.0";
    default:
      return "1.0";
  }
}
