export interface RuleMeta {
  id: string;
  pack: string;
  title: string;
  severity: string;
  cwe?: string;
  whenFires: string;
  whenNot: string;
  fix: string;
}

export const RULE_CATALOG: RuleMeta[] = [
  {
    id: "ABSEC-HDR-001",
    pack: "headers",
    title: "Missing Content-Security-Policy",
    severity: "medium",
    cwe: "CWE-693",
    whenFires: "Response has no CSP header.",
    whenNot: "Any CSP header is present (even weak — see HDR-002).",
    fix: "Add a CSP with nonces/hashes.",
  },
  {
    id: "ABSEC-HDR-002",
    pack: "headers",
    title: "CSP allows unsafe directives",
    severity: "medium",
    cwe: "CWE-693",
    whenFires: "CSP contains 'unsafe-inline', 'unsafe-eval', or broad *.",
    whenNot: "CSP uses nonces/hashes without those directives.",
    fix: "Remove unsafe directives.",
  },
  {
    id: "ABSEC-HDR-003",
    pack: "headers",
    title: "Missing Strict-Transport-Security",
    severity: "medium",
    cwe: "CWE-319",
    whenFires: "HTTPS response lacks HSTS.",
    whenNot: "HTTP (non-TLS) responses; HSTS present.",
    fix: "Add HSTS max-age.",
  },
  {
    id: "ABSEC-CKE-001",
    pack: "cookies",
    title: "Cookie missing HttpOnly",
    severity: "high",
    cwe: "CWE-1004",
    whenFires: "Set-Cookie without HttpOnly.",
    whenNot: "Non-session cookies you intentionally expose to JS (disable rule).",
    fix: "Add HttpOnly.",
  },
  {
    id: "ABSEC-OAS-002",
    pack: "openapi",
    title: "Write operation without security",
    severity: "high",
    cwe: "CWE-306",
    whenFires: "POST/PUT/PATCH/DELETE with no security requirement.",
    whenNot: "Operation or root security is set.",
    fix: "Attach securitySchemes requirement.",
  },
  {
    id: "ABSEC-JWT-001",
    pack: "jwt",
    title: "JWT algorithms includes none",
    severity: "critical",
    cwe: "CWE-347",
    whenFires: "Code allows algorithms: ['none'].",
    whenNot: "Strong algorithms only.",
    fix: "Remove none from allowed algorithms.",
  },
  {
    id: "ABSEC-AUTHZ-001",
    pack: "authz-hints",
    title: "params.id without ownership check",
    severity: "medium",
    cwe: "CWE-639",
    whenFires: "params.id used without nearby ownership keywords.",
    whenNot: "Nearby authorize/ownerId/session.user checks exist.",
    fix: "Add authorization checks; cover with absec-assert matrix tests.",
  },
];

export function explainRule(ruleId: string): RuleMeta | undefined {
  return RULE_CATALOG.find((r) => r.id.toUpperCase() === ruleId.toUpperCase());
}
