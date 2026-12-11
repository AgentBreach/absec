// absec-ignore: ABSEC-AUTHZ-001
// (this file implements the rule, it serves no routes)
import type { Finding } from "./types.js";
import { parseInlineIgnores } from "./types.js";
import { redactSecret } from "./redact.js";
import { analyzeRoutes, type ProjectContext } from "./routes.js";

const SECRET_PATTERNS: { id: string; title: string; re: RegExp; cwe: string }[] = [
  {
    id: "ABSEC-SEC-001",
    title: "AWS access key id",
    re: /\bAKIA[0-9A-Z]{16}\b/g,
    cwe: "CWE-798",
  },
  {
    id: "ABSEC-SEC-002",
    title: "Generic API key assignment",
    re: /\b(?:api[_-]?key|secret[_-]?key|access[_-]?token)\s*[:=]\s*['"][^'"]{12,}['"]/gi,
    cwe: "CWE-798",
  },
  {
    id: "ABSEC-SEC-003",
    title: "Private key block",
    re: /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/g,
    cwe: "CWE-321",
  },
];

function lineOf(text: string, index: number): number {
  return text.slice(0, index).split(/\r?\n/).length;
}

export function analyzeText(
  text: string,
  file = "<text>",
  ctx: ProjectContext = {},
): Finding[] {
  const ignores = parseInlineIgnores(text);
  const findings: Finding[] = [];

  for (const pat of SECRET_PATTERNS) {
    if (ignores.has(pat.id)) continue;
    pat.re.lastIndex = 0;
    let m: RegExpExecArray | null;
    while ((m = pat.re.exec(text))) {
      findings.push({
        ruleId: pat.id,
        pack: "secrets",
        title: pat.title,
        message: `Possible secret detected (${pat.title}).`,
        severity: "critical",
        cwe: pat.cwe,
        file,
        line: lineOf(text, m.index),
        snippet: redactSecret(m[0]),
        fix: "Remove the secret from source; load from a secret manager or environment at runtime.",
      });
    }
  }

  // JWT none algorithm
  if (!ignores.has("ABSEC-JWT-001")) {
    const jwtNone =
      /algorithms?\s*:\s*\[\s*['"]none['"]\s*\]/gi;
    let m: RegExpExecArray | null;
    while ((m = jwtNone.exec(text))) {
      findings.push({
        ruleId: "ABSEC-JWT-001",
        pack: "jwt",
        title: "JWT algorithms includes none",
        message: "JWT verification appears to allow the 'none' algorithm.",
        severity: "critical",
        cwe: "CWE-347",
        file,
        line: lineOf(text, m.index),
        snippet: m[0],
        fix: "Only allow strong algorithms (e.g. HS256/RS256); never include 'none'.",
      });
    }
  }

  // Express cookie without httpOnly
  if (!ignores.has("ABSEC-CKE-010") && /cookie\s*\(\s*['"][^'"]+['"]/i.test(text)) {
    if (/res\.cookie\s*\([^)]*\)/i.test(text) && !/httpOnly\s*:\s*true/i.test(text)) {
      const idx = text.search(/res\.cookie\s*\(/i);
      if (idx >= 0) {
        findings.push({
          ruleId: "ABSEC-CKE-010",
          pack: "cookies",
          title: "res.cookie without HttpOnly",
          message: "A res.cookie(...) call may omit httpOnly: true.",
          severity: "medium",
          cwe: "CWE-1004",
          file,
          line: lineOf(text, idx),
          fix: "Pass { httpOnly: true, secure: true, sameSite: 'lax' } to res.cookie.",
        });
      }
    }
  }

  // Next.js headers config smell: missing CSP in next.config
  if (
    !ignores.has("ABSEC-HDR-010") &&
    /next\.config\.(js|mjs|ts)/i.test(file) &&
    /headers\s*\(\s*\)\s*\{/.test(text) === false &&
    /content-security-policy/i.test(text) === false
  ) {
    findings.push({
      ruleId: "ABSEC-HDR-010",
      pack: "headers",
      title: "next.config may lack security headers",
      message: "next.config file does not appear to set Content-Security-Policy.",
      severity: "low",
      cwe: "CWE-693",
      file,
      fix: "Export async headers() from next.config that sets CSP, HSTS, and X-Content-Type-Options.",
    });
  }

  // Route-aware proof-candidate rules (BOLA, mass assignment, SSRF, ...).
  const routeResult = analyzeRoutes(text, file, ctx);
  for (const f of routeResult.findings) {
    if (!ignores.has(f.ruleId)) findings.push(f);
  }

  // Authz hint: params.id used without obvious ownership check nearby.
  // Only when no route handler was recognised: ABSEC-BOLA-001 supersedes it.
  // Client components and Next.js pages read params for rendering, not data access.
  const clientOnly =
    /^\s*(?:\/\/[^\n]*\n\s*)*['"]use client['"]/.test(text) ||
    /(?:^|[/\\])(?:page|layout|loading|error|not-found)\.[jt]sx?$|-client\.[jt]sx?$/.test(file);
  if (!ignores.has("ABSEC-AUTHZ-001") && routeResult.routes === 0 && !clientOnly) {
    const paramId = /(?:req\.params\.id|params\.id|request\.params\[['\"]id['\"]\])/g;
    let m: RegExpExecArray | null;
    while ((m = paramId.exec(text))) {
      const window = text.slice(Math.max(0, m.index - 200), m.index + 400);
      const hasOwnership =
        /(?:userId|ownerId|ownedBy|currentUser|session\.user|authorize|canAccess|assertOwner)/i.test(
          window,
        );
      if (!hasOwnership) {
        findings.push({
          ruleId: "ABSEC-AUTHZ-001",
          pack: "authz-hints",
          title: "Resource id access without nearby ownership check",
          message:
            "Use of params.id without an obvious ownership/authorization check in the surrounding code.",
          severity: "medium",
          cwe: "CWE-639",
          file,
          line: lineOf(text, m.index),
          snippet: m[0],
          fix: "Verify the authenticated user owns or may access the resource before returning it (see absec-assert expectNoIdor / expectAccessMatrix).",
          proof: {
            needs_runtime_proof: true,
            class: "bola",
            route: "unknown (route not recognised in this file)",
            plan_scan_request:
              "Check the routes served by this code for broken object level authorization (BOLA/IDOR): as one user, request objects that belong to another user by changing the id, and confirm whether data is returned or changed.",
          },
        });
        break; // one per file to keep FP low
      }
    }
  }

  return findings;
}

