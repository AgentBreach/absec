import { describe, expect, it } from "vitest";
import {
  analyzeHeaders,
  analyzeOpenApi,
  analyzeSetCookie,
  analyzeText,
  toSarif,
  fingerprint,
} from "../src/index.js";

describe("analyzeHeaders", () => {
  it("flags missing CSP and HSTS", () => {
    const f = analyzeHeaders({});
    expect(f.some((x) => x.ruleId === "ABSEC-HDR-001")).toBe(true);
    expect(f.some((x) => x.ruleId === "ABSEC-HDR-003")).toBe(true);
  });

  it("flags unsafe CSP", () => {
    const f = analyzeHeaders({
      "content-security-policy": "default-src 'unsafe-inline' *",
      "strict-transport-security": "max-age=1",
      "x-content-type-options": "nosniff",
      "x-frame-options": "DENY",
    });
    expect(f.some((x) => x.ruleId === "ABSEC-HDR-002")).toBe(true);
  });
});

describe("cookies", () => {
  it("requires HttpOnly and Secure", () => {
    const f = analyzeSetCookie("sid=abc; Path=/");
    expect(f.some((x) => x.ruleId === "ABSEC-CKE-001")).toBe(true);
    expect(f.some((x) => x.ruleId === "ABSEC-CKE-002")).toBe(true);
  });
});

describe("openapi", () => {
  it("flags unauthenticated POST", () => {
    const f = analyzeOpenApi({
      openapi: "3.0.0",
      paths: {
        "/items": {
          post: { responses: { "200": { description: "ok" } } },
        },
      },
    });
    expect(f.some((x) => x.ruleId === "ABSEC-OAS-002")).toBe(true);
  });
});

describe("text + sarif", () => {
  it("detects jwt none and builds sarif", () => {
    const f = analyzeText("jwt.verify(token, key, { algorithms: ['none'] })", "a.ts");
    expect(f.some((x) => x.ruleId === "ABSEC-JWT-001")).toBe(true);
    const sarif = toSarif(f) as { runs: { results: unknown[] }[] };
    expect(sarif.runs[0].results.length).toBeGreaterThan(0);
    expect(fingerprint(f[0])).toContain("ABSEC-JWT-001");
  });
});
