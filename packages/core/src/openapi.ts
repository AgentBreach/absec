import type { Finding } from "./types.js";

type Json = Record<string, unknown>;

function isObject(v: unknown): v is Json {
  return !!v && typeof v === "object" && !Array.isArray(v);
}

const WRITE_METHODS = new Set(["post", "put", "patch", "delete"]);

export function analyzeOpenApi(doc: unknown, file = "<openapi>"): Finding[] {
  const findings: Finding[] = [];
  if (!isObject(doc)) {
    findings.push({
      ruleId: "ABSEC-OAS-000",
      pack: "openapi",
      title: "Invalid OpenAPI document",
      message: "Document is not a JSON object.",
      severity: "high",
      file,
    });
    return findings;
  }

  const schemes =
    (doc.components as Json | undefined)?.securitySchemes ??
    (doc.securityDefinitions as Json | undefined);
  if (!isObject(schemes) || Object.keys(schemes).length === 0) {
    findings.push({
      ruleId: "ABSEC-OAS-001",
      pack: "openapi",
      title: "No security schemes defined",
      message: "OpenAPI document defines no securitySchemes / securityDefinitions.",
      severity: "high",
      cwe: "CWE-306",
      file,
      fix: "Define bearer/oauth2/apiKey schemes under components.securitySchemes.",
    });
  }

  const paths = doc.paths;
  if (!isObject(paths)) return findings;

  for (const [pathKey, pathItem] of Object.entries(paths)) {
    if (!isObject(pathItem)) continue;
    const pathLooksAdmin = /admin|internal|manage/i.test(pathKey);
    for (const [method, op] of Object.entries(pathItem)) {
      if (!WRITE_METHODS.has(method.toLowerCase()) && method.toLowerCase() !== "get") {
        continue;
      }
      if (!isObject(op)) continue;
      const opSecurity = op.security;
      const rootSecurity = doc.security;
      const hasOpSec = Array.isArray(opSecurity);
      const hasRootSec = Array.isArray(rootSecurity) && rootSecurity.length > 0;
      const explicitlyEmpty =
        hasOpSec && (opSecurity as unknown[]).length === 0;
      const missingAuth =
        (!hasOpSec && !hasRootSec) || explicitlyEmpty;

      if (WRITE_METHODS.has(method.toLowerCase()) && missingAuth) {
        findings.push({
          ruleId: "ABSEC-OAS-002",
          pack: "openapi",
          title: "Write operation without security",
          message: `${method.toUpperCase()} ${pathKey} has no security requirement.`,
          severity: "high",
          cwe: "CWE-306",
          file,
          fix: "Attach a security requirement (e.g. bearerAuth: []) to this operation or the document root.",
        });
      }

      if (pathLooksAdmin && missingAuth) {
        findings.push({
          ruleId: "ABSEC-OAS-003",
          pack: "openapi",
          title: "Admin-like path without security",
          message: `${method.toUpperCase()} ${pathKey} looks sensitive but has no security requirement.`,
          severity: "critical",
          cwe: "CWE-306",
          file,
          fix: "Require authentication/authorization on administrative endpoints.",
        });
      }
    }
  }

  return findings;
}
