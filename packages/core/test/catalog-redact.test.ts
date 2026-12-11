import { describe, expect, it } from "vitest";
import { explainRule, isSecretPath, loadSastRules, redactSnippet, RULE_CATALOG, toSarif, type Finding } from "../src/index.js";

describe("rule catalog", () => {
  it("has unique ids, including every bundled SAST rule", () => {
    const ids = RULE_CATALOG.map((r) => r.id);
    expect(new Set(ids).size).toBe(ids.length);
    const sast = loadSastRules();
    expect(sast.length).toBeGreaterThanOrEqual(29);
    for (const r of sast) {
      expect(r.id).toMatch(/^ABSEC-SAST-(JS|PY)-\d{3}$/);
      expect(r.cwe).toMatch(/^CWE-\d+$/);
      expect(r.fix).toBeTruthy();
      expect(explainRule(r.id)?.engine).toBe("sast");
    }
  });
  it("marks every proof-candidate rule with its proof class", () => {
    for (const id of ["ABSEC-BOLA-001", "ABSEC-MASS-001", "ABSEC-SSRF-001", "ABSEC-REDIR-001", "ABSEC-PATH-001", "ABSEC-AUTH-001"]) {
      expect(explainRule(id)?.proofClass).toBeTruthy();
    }
  });
});

describe("redaction", () => {
  const gh = ["ghp", "_aB3dE5fG7hI9jK1lM3nO5pQ7rS9tU1vW3xY5"].join("");
  it("masks known token shapes, credential assignments and URL passwords", () => {
    const out = redactSnippet(`const t = "${gh}"; password = "hunter2hunter2"; db = "postgres://app:s3cretpw@db/x"`) ?? "";
    expect(out).not.toContain(gh);
    expect(out).not.toContain("hunter2hunter2");
    expect(out).not.toContain("s3cretpw");
  });
  it("caps snippet length", () => {
    expect((redactSnippet("x".repeat(1000)) ?? "").length).toBeLessThan(260);
  });
  it("recognises secret-like files", () => {
    for (const p of [".env", "config/.env.production", "certs/server.pem", "id_rsa", "deploy.ppk", ".npmrc"]) expect(isSecretPath(p)).toBe(true);
    for (const p of [".env.example", "src/env.ts", "README.md"]) expect(isSecretPath(p)).toBe(false);
  });
});

describe("SARIF", () => {
  it("carries engine and proof in result properties", () => {
    const f: Finding = {
      ruleId: "ABSEC-SSRF-001",
      pack: "proof-candidates",
      engine: "absec",
      title: "t",
      message: "m",
      severity: "high",
      file: "a.ts",
      line: 3,
      proof: { needs_runtime_proof: true, class: "ssrf", route: "GET /x", plan_scan_request: "Test GET /x for SSRF" },
    };
    const s = toSarif([f]) as { runs: { results: { properties: Record<string, unknown> }[] }[] };
    expect(s.runs[0].results[0].properties).toMatchObject({ engine: "absec", proof: { class: "ssrf" } });
  });
});
