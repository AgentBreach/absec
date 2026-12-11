/**
 * Redaction helpers. Every snippet absec returns (CLI, SARIF, MCP) passes
 * through redactSnippet so secret-looking values never leave the machine
 * in clear text, whichever engine produced them.
 */

const MAX_SNIPPET = 240;

/** Mask a value known to be a secret: keep 4 leading and 2 trailing chars. */
export function redactSecret(s: string): string {
  if (s.length <= 8) return "***";
  return `${s.slice(0, 4)}…${s.slice(-2)}`;
}

const INLINE_SECRET_PATTERNS: RegExp[] = [
  // Known token prefixes (cloud keys, VCS tokens, payment keys, chat tokens).
  /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g,
  /\bgh[pousr]_[A-Za-z0-9]{20,}\b/g,
  /\bglpat-[A-Za-z0-9_-]{16,}\b/g,
  /\b(?:sk|rk|pk)_(?:live|test)_[A-Za-z0-9]{10,}\b/g,
  /\bxox[abprs]-[A-Za-z0-9-]{10,}\b/g,
  /\bAIza[0-9A-Za-z_-]{30,}\b/g,
  /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{5,}\b/g,
  /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)/g,
];

// key = "value" style assignments where the key name suggests a credential.
const ASSIGNMENT =
  /((?:pass(?:word|wd)?|secret|token|api[_-]?key|apikey|access[_-]?key|private[_-]?key|client[_-]?secret|auth|credential|bearer)[A-Za-z0-9_-]*["']?\s*[:=]\s*["'`]?)([^"'`\s,;)]{6,})/gi;

// URLs with inline credentials: scheme://user:pass@host
const URL_CREDS = /(\b[a-z][a-z0-9+.-]*:\/\/[^\s:/@]+:)([^\s@/]+)(@)/gi;

/**
 * Redact anything secret-looking from a code snippet and cap its length.
 * Used on every snippet regardless of engine.
 */
export function redactSnippet(s: string | undefined): string | undefined {
  if (s == null) return undefined;
  let out = s;
  for (const re of INLINE_SECRET_PATTERNS) {
    re.lastIndex = 0;
    out = out.replace(re, (m) => redactSecret(m));
  }
  out = out.replace(URL_CREDS, (_m, a: string, _b: string, c: string) => `${a}***${c}`);
  out = out.replace(ASSIGNMENT, (_m, k: string, v: string) => `${k}${redactSecret(v)}`);
  out = out.replace(/\s+/g, " ").trim();
  if (out.length > MAX_SNIPPET) out = `${out.slice(0, MAX_SNIPPET)}…`;
  return out;
}

const SECRET_FILE_NAMES = new Set([
  ".env",
  ".env.local",
  ".env.development",
  ".env.production",
  ".env.staging",
  ".env.test",
  ".npmrc",
  ".pypirc",
  ".netrc",
  "credentials",
  "credentials.json",
  "secrets.json",
  "secrets-values.json",
  "id_rsa",
  "id_ed25519",
  "id_ecdsa",
]);

const SECRET_FILE_EXT = [".pem", ".ppk", ".key", ".p12", ".pfx", ".jks", ".keystore"];

/** True for files whose content must never be read into or returned by absec. */
export function isSecretPath(p: string): boolean {
  const base = (p.split(/[/\\]/).pop() || "").toLowerCase();
  if (SECRET_FILE_NAMES.has(base)) return true;
  if (base.startsWith(".env.") && !base.endsWith(".example") && !base.endsWith(".sample") && !base.endsWith(".template")) {
    return true;
  }
  return SECRET_FILE_EXT.some((ext) => base.endsWith(ext));
}

/** Redact snippets on a finding list before it leaves absec (CLI, MCP, SARIF). */
export function redactFindings<T extends { snippet?: string }>(findings: T[]): T[] {
  return findings.map((f) => (f.snippet ? { ...f, snippet: redactSnippet(f.snippet) } : f));
}
