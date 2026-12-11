import type { Finding } from "./types.js";

function headerMap(headers: Headers | Record<string, string>): Map<string, string> {
  const map = new Map<string, string>();
  if (typeof Headers !== "undefined" && headers instanceof Headers) {
    headers.forEach((v, k) => map.set(k.toLowerCase(), v));
  } else {
    for (const [k, v] of Object.entries(headers as Record<string, string>)) {
      map.set(k.toLowerCase(), v);
    }
  }
  return map;
}

export function analyzeHeaders(
  headers: Headers | Record<string, string>,
  opts: { https?: boolean; file?: string } = {},
): Finding[] {
  const h = headerMap(headers);
  const findings: Finding[] = [];
  const file = opts.file ?? "<response-headers>";
  const https = opts.https ?? true;

  const csp = h.get("content-security-policy");
  if (!csp) {
    findings.push({
      ruleId: "ABSEC-HDR-001",
      pack: "headers",
      title: "Missing Content-Security-Policy",
      message: "No Content-Security-Policy header was present.",
      severity: "medium",
      cwe: "CWE-693",
      file,
      fix: "Add a Content-Security-Policy with nonces/hashes; avoid 'unsafe-inline' and '*'.",
    });
  } else {
    const unsafe: string[] = [];
    if (csp.includes("'unsafe-inline'")) unsafe.push("'unsafe-inline'");
    if (csp.includes("'unsafe-eval'")) unsafe.push("'unsafe-eval'");
    if (/(?:^|[;\s])\*(?:$|[;\s])/.test(csp) || csp.includes(" * ")) unsafe.push("*");
    if (unsafe.length) {
      findings.push({
        ruleId: "ABSEC-HDR-002",
        pack: "headers",
        title: "CSP allows unsafe directives",
        message: `Content-Security-Policy contains unsafe directives: ${unsafe.join(", ")}`,
        severity: "medium",
        cwe: "CWE-693",
        file,
        snippet: csp.slice(0, 200),
        fix: "Remove unsafe-inline/unsafe-eval; prefer nonces or hashes. Avoid wildcard sources.",
      });
    }
  }

  if (https && !h.get("strict-transport-security")) {
    findings.push({
      ruleId: "ABSEC-HDR-003",
      pack: "headers",
      title: "Missing Strict-Transport-Security",
      message: "HTTPS response lacks Strict-Transport-Security (HSTS).",
      severity: "medium",
      cwe: "CWE-319",
      file,
      fix: "Add Strict-Transport-Security: max-age=31536000; includeSubDomains",
    });
  }

  const xfo = h.get("x-frame-options");
  const frameAncestors = csp?.toLowerCase().includes("frame-ancestors");
  if (!xfo && !frameAncestors) {
    findings.push({
      ruleId: "ABSEC-HDR-004",
      pack: "headers",
      title: "Clickjacking controls missing",
      message: "Neither X-Frame-Options nor CSP frame-ancestors is set.",
      severity: "low",
      cwe: "CWE-1021",
      file,
      fix: "Set Content-Security-Policy: frame-ancestors 'none' (or 'self').",
    });
  }

  if (!h.get("x-content-type-options")) {
    findings.push({
      ruleId: "ABSEC-HDR-005",
      pack: "headers",
      title: "Missing X-Content-Type-Options",
      message: "X-Content-Type-Options: nosniff is not set.",
      severity: "low",
      cwe: "CWE-693",
      file,
      fix: "Add X-Content-Type-Options: nosniff",
    });
  }

  return findings;
}

export type CookieProfile = {
  requireSecure?: boolean;
  requireHttpOnly?: boolean;
  sameSite?: "Strict" | "Lax" | "None" | "any";
};

export function analyzeSetCookie(
  setCookie: string | string[],
  profile: CookieProfile = {},
  file = "<set-cookie>",
): Finding[] {
  const requireSecure = profile.requireSecure ?? true;
  const requireHttpOnly = profile.requireHttpOnly ?? true;
  const sameSite = profile.sameSite ?? "any";
  const cookies = Array.isArray(setCookie) ? setCookie : [setCookie];
  const findings: Finding[] = [];

  for (const raw of cookies) {
    if (!raw?.trim()) continue;
    const lower = raw.toLowerCase();
    const name = raw.split("=")[0]?.trim() || "cookie";
    if (requireHttpOnly && !lower.includes("httponly")) {
      findings.push({
        ruleId: "ABSEC-CKE-001",
        pack: "cookies",
        title: "Cookie missing HttpOnly",
        message: `Set-Cookie for "${name}" lacks HttpOnly.`,
        severity: "high",
        cwe: "CWE-1004",
        file,
        snippet: cookieSnippet(raw),
        fix: "Add HttpOnly to session cookies.",
      });
    }
    if (requireSecure && !lower.includes("secure")) {
      findings.push({
        ruleId: "ABSEC-CKE-002",
        pack: "cookies",
        title: "Cookie missing Secure",
        message: `Set-Cookie for "${name}" lacks Secure.`,
        severity: "high",
        cwe: "CWE-614",
        file,
        snippet: cookieSnippet(raw),
        fix: "Add Secure so the cookie is only sent over HTTPS.",
      });
    }
    if (sameSite !== "any") {
      const m = lower.match(/samesite=([^;]+)/);
      const val = m?.[1]?.trim();
      if (!val || val.toLowerCase() !== sameSite.toLowerCase()) {
        findings.push({
          ruleId: "ABSEC-CKE-003",
          pack: "cookies",
          title: "Cookie SameSite mismatch",
          message: `Expected SameSite=${sameSite} for "${name}", got ${val ?? "missing"}.`,
          severity: "medium",
          cwe: "CWE-1275",
          file,
          fix: `Set SameSite=${sameSite}`,
        });
      }
    }
  }
  return findings;
}

/** Set-Cookie without its value: "sid=<redacted>; Path=/; Secure". */
export function cookieSnippet(raw: string): string {
  const [first, ...attrs] = raw.split(";");
  const name = (first ?? "").split("=")[0]?.trim() || "cookie";
  return [`${name}=<redacted>`, ...attrs.map((a) => a.trim())].join("; ").slice(0, 160);
}
