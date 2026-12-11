import type { Finding } from "./types.js";

/** SARIF 2.1.0 minimal document for GitHub Code Scanning */
export function toSarif(findings: Finding[], toolName = "absec"): object {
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
            version: "0.2.0",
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
                  snippet: f.snippet ? { text: f.snippet } : undefined,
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
