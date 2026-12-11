// absec-ignore: ABSEC-JWT-001
// (rule descriptions mention the pattern they detect)
import { loadSastRules } from "./engines/sast.js";
import type { EngineId, ProofHint } from "./types.js";

export interface RuleMeta {
  id: string;
  pack: string;
  title: string;
  severity: string;
  cwe?: string;
  whenFires: string;
  whenNot: string;
  fix: string;
  /** Engine that produces findings for this rule. */
  engine?: EngineId;
  /** Set on proof-candidate rules: Agent Breach can try to prove these at runtime. */
  proofClass?: ProofHint["class"];
}

const BUILTIN: RuleMeta[] = [
  // Headers and cookies (absec headers / analyzeHeaders)
  { id: "ABSEC-HDR-001", pack: "headers", title: "Missing Content-Security-Policy", severity: "medium", cwe: "CWE-693", whenFires: "Response has no CSP header.", whenNot: "Any CSP header is present (even weak, see HDR-002).", fix: "Add a CSP with nonces/hashes." },
  { id: "ABSEC-HDR-002", pack: "headers", title: "CSP allows unsafe directives", severity: "medium", cwe: "CWE-693", whenFires: "CSP contains 'unsafe-inline', 'unsafe-eval', or broad *.", whenNot: "CSP uses nonces/hashes without those directives.", fix: "Remove unsafe directives." },
  { id: "ABSEC-HDR-003", pack: "headers", title: "Missing Strict-Transport-Security", severity: "medium", cwe: "CWE-319", whenFires: "HTTPS response lacks HSTS.", whenNot: "HTTP (non-TLS) responses; HSTS present.", fix: "Add HSTS max-age." },
  { id: "ABSEC-HDR-004", pack: "headers", title: "Clickjacking controls missing", severity: "low", cwe: "CWE-1021", whenFires: "No X-Frame-Options and no CSP frame-ancestors.", whenNot: "Either control is present.", fix: "Set CSP frame-ancestors 'none' or 'self' (or X-Frame-Options DENY)." },
  { id: "ABSEC-HDR-005", pack: "headers", title: "Missing X-Content-Type-Options", severity: "low", cwe: "CWE-693", whenFires: "No X-Content-Type-Options: nosniff.", whenNot: "Header present.", fix: "Send X-Content-Type-Options: nosniff." },
  { id: "ABSEC-HDR-010", pack: "headers", title: "next.config may lack security headers", severity: "low", cwe: "CWE-693", whenFires: "next.config without headers() or a CSP string.", whenNot: "Security headers configured in next.config or middleware.", fix: "Export async headers() that sets CSP, HSTS and X-Content-Type-Options." },
  { id: "ABSEC-CKE-001", pack: "cookies", title: "Cookie missing HttpOnly", severity: "high", cwe: "CWE-1004", whenFires: "Set-Cookie without HttpOnly.", whenNot: "Non-session cookies you intentionally expose to JS (disable rule).", fix: "Add HttpOnly." },
  { id: "ABSEC-CKE-002", pack: "cookies", title: "Cookie missing Secure", severity: "high", cwe: "CWE-614", whenFires: "Set-Cookie without Secure.", whenNot: "Local HTTP development only.", fix: "Add Secure." },
  { id: "ABSEC-CKE-003", pack: "cookies", title: "Cookie SameSite mismatch", severity: "medium", cwe: "CWE-1275", whenFires: "SameSite=None without Secure.", whenNot: "SameSite=None; Secure, or Lax/Strict.", fix: "Use SameSite=Lax/Strict, or add Secure with None." },
  { id: "ABSEC-CKE-010", pack: "cookies", title: "res.cookie without HttpOnly", severity: "medium", cwe: "CWE-1004", whenFires: "res.cookie(...) in a file that never sets httpOnly: true.", whenNot: "httpOnly: true is passed.", fix: "Pass { httpOnly: true, secure: true, sameSite: 'lax' }." },
  // OpenAPI
  { id: "ABSEC-OAS-000", pack: "openapi", title: "Invalid OpenAPI document", severity: "high", whenFires: "Document is not a JSON object.", whenNot: "Valid OpenAPI JSON.", fix: "Provide a valid OpenAPI 3 document." },
  { id: "ABSEC-OAS-001", pack: "openapi", title: "No security schemes defined", severity: "high", cwe: "CWE-306", whenFires: "No securitySchemes / securityDefinitions.", whenNot: "At least one scheme defined.", fix: "Define bearer/oauth2/apiKey schemes." },
  { id: "ABSEC-OAS-002", pack: "openapi", title: "Write operation without security", severity: "high", cwe: "CWE-306", whenFires: "POST/PUT/PATCH/DELETE with no security requirement.", whenNot: "Operation or root security is set.", fix: "Attach securitySchemes requirement." },
  { id: "ABSEC-OAS-003", pack: "openapi", title: "Admin-like path without security", severity: "critical", cwe: "CWE-306", whenFires: "Path containing admin/internal with no security.", whenNot: "Security requirement present.", fix: "Require authentication and an admin role." },
  // Built-in source rules
  { id: "ABSEC-SEC-001", pack: "secrets", title: "AWS access key id", severity: "critical", cwe: "CWE-798", whenFires: "AKIA... key id in source.", whenNot: "Documented example keys (suppress inline).", fix: "Rotate the key and load credentials from the environment or a role." },
  { id: "ABSEC-SEC-002", pack: "secrets", title: "Generic API key assignment", severity: "critical", cwe: "CWE-798", whenFires: "api_key/secret_key/access_token assigned a 12+ char literal.", whenNot: "Value read from the environment.", fix: "Move the value to a secret manager." },
  { id: "ABSEC-SEC-003", pack: "secrets", title: "Private key block", severity: "critical", cwe: "CWE-321", whenFires: "PEM private key header in source.", whenNot: "Public keys.", fix: "Remove the key, rotate it, store it in a secret manager." },
  { id: "ABSEC-JWT-001", pack: "jwt", title: "JWT algorithms includes none", severity: "critical", cwe: "CWE-347", whenFires: "Code allows algorithms: ['none'].", whenNot: "Strong algorithms only.", fix: "Remove none from allowed algorithms." },
  { id: "ABSEC-AUTHZ-001", pack: "authz-hints", title: "params.id without ownership check", severity: "medium", cwe: "CWE-639", whenFires: "params.id used without nearby ownership keywords, in a file where no route handler was recognised.", whenNot: "Nearby authorize/ownerId/session.user checks exist, or ABSEC-BOLA-001 analysed the route.", fix: "Add authorization checks; cover with absec-assert matrix tests.", proofClass: "bola" },
  // Proof candidates (route-aware; suspected only, never confirmed)
  { id: "ABSEC-BOLA-001", pack: "proof-candidates", title: "Id-addressed route without ownership or tenant check", severity: "medium", cwe: "CWE-639", proofClass: "bola", whenFires: "A route with an id path parameter loads or changes a record by that id and the handler shows no ownership, tenant or permission check (Express, Next.js, FastAPI, Flask, Django). High for write methods.", whenNot: "The query is scoped to the caller (owner/tenant id) or an authorization policy is called in the handler.", fix: "Scope lookups to the caller or call an authorization policy before returning or changing the object." },
  { id: "ABSEC-MASS-001", pack: "proof-candidates", title: "Request body written to a model without a field allowlist", severity: "medium", cwe: "CWE-915", proofClass: "mass_assignment", whenFires: "A write route passes the whole request body (or a model built from it) to create/update/assign. High when the file names privileged fields (role, isAdmin, ownerId, tenantId, plan, credits).", whenNot: "Fields are picked explicitly, or input is validated by a schema that contains no privileged fields.", fix: "Copy only caller-editable fields; set server-owned fields on the server." },
  { id: "ABSEC-SSRF-001", pack: "proof-candidates", title: "Outbound request to a user-controlled URL", severity: "high", cwe: "CWE-918", proofClass: "ssrf", whenFires: "fetch/axios/got/http/requests/httpx/urlopen is called with a URL-like value from request input inside a route handler.", whenNot: "A host allowlist, hostname comparison or private-address check is visible; relative URLs on the same origin.", fix: "Allow only https and an explicit host allowlist; block private, loopback and link-local addresses after DNS resolution." },
  { id: "ABSEC-REDIR-001", pack: "proof-candidates", title: "Redirect to a user-controlled location", severity: "medium", cwe: "CWE-601", proofClass: "open_redirect", whenFires: "res.redirect/NextResponse.redirect/redirect/RedirectResponse/HttpResponseRedirect receives request input.", whenNot: "A startsWith('/'), same-origin, url_has_allowed_host_and_scheme or allowlist check is visible.", fix: "Redirect only to relative paths starting with a single '/' or to allowlisted hosts." },
  { id: "ABSEC-PATH-001", pack: "proof-candidates", title: "File system access with a user-controlled path", severity: "high", cwe: "CWE-22", proofClass: "path_traversal", whenFires: "fs read/write, sendFile/download, open/send_file/FileResponse receives a path derived from request input.", whenNot: "basename/secure_filename/safe_join, a resolved-path prefix check, or sendFile with a root option is visible.", fix: "Resolve the path and verify it stays inside the base directory, or map ids to files server-side." },
  { id: "ABSEC-AUTH-001", pack: "proof-candidates", title: "Write route without visible authentication", severity: "medium", cwe: "CWE-306", proofClass: "missing_auth", whenFires: "A POST/PUT/PATCH/DELETE route has no auth middleware, dependency, decorator or session check in its file. High for DELETE.", whenNot: "Public flows (login, signup, webhooks, password reset, health); Next.js projects with middleware.ts; file-level router auth.", fix: "Require an authenticated principal for the route." },
  // Engine-backed rules
  { id: "ABSEC-SEC-100", pack: "secrets", engine: "gitleaks", title: "Secret detected (gitleaks)", severity: "critical", cwe: "CWE-798", whenFires: "A gitleaks rule matched a credential pattern. The value is always redacted.", whenNot: "Test fixtures with fake values (suppress inline or with a .gitleaksignore).", fix: "Revoke and rotate the credential, remove it from code and history, load it at runtime." },
  { id: "ABSEC-DEP-001", pack: "dependencies", engine: "osv-scanner", title: "Vulnerable dependency (osv-scanner)", severity: "varies", whenFires: "A locked dependency version is affected by an OSV advisory. Severity follows the advisory CVSS score.", whenNot: "The version is outside the affected range.", fix: "Upgrade to a fixed version and regenerate the lockfile." },
  { id: "ABSEC-MCP-001", pack: "secrets", title: "Secret file skipped", severity: "info", whenFires: "A secret-like file (.env, keys) was requested for review.", whenNot: "Ordinary source files.", fix: "Keep secrets out of the repo; use a secret manager." },
];

function sastCatalog(): RuleMeta[] {
  return loadSastRules().map((r) => ({
    id: r.id,
    pack: "sast",
    engine: "sast" as const,
    title: r.title,
    severity: r.severity,
    cwe: r.cwe,
    whenFires: r.message,
    whenNot: "Constant arguments or the safe API shown in the fix.",
    fix: r.fix ?? "",
  }));
}

export const RULE_CATALOG: RuleMeta[] = [...BUILTIN, ...sastCatalog()];

export function explainRule(ruleId: string): RuleMeta | undefined {
  return RULE_CATALOG.find((r) => r.id.toUpperCase() === ruleId.toUpperCase());
}
