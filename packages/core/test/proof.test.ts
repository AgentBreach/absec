import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { analyzeText, buildProjectContext, walkWorkspace, DEFAULT_CONFIG, type Finding } from "../src/index.js";

const FIX = join(__dirname, "fixtures", "proof");

function analyze(framework: string, file: string): Finding[] {
  const root = join(FIX, framework);
  const ctx = buildProjectContext(root, walkWorkspace(root, DEFAULT_CONFIG).files);
  return analyzeText(readFileSync(join(root, file), "utf8"), file, ctx);
}

function hits(findings: Finding[], ruleId: string): string[] {
  return findings.filter((f) => f.ruleId === ruleId).map((f) => f.proof?.route ?? "");
}

describe("proof candidates: shape and wording", () => {
  const all = [
    ...analyze("express", "vulnerable.js"),
    ...analyze("fastapi", "vulnerable.py"),
    ...analyze("flask", "vulnerable.py"),
    ...analyze("django", "views.py"),
    ...analyze("next", "app/api/orders/[id]/route.ts"),
    ...analyze("next", "app/api/proxy/route.ts"),
    ...analyze("next", "pages/api/files/[name].ts"),
  ];

  it("every proof candidate carries a runtime-proof hint and never claims confirmation", () => {
    expect(all.length).toBeGreaterThan(20);
    for (const f of all) {
      expect(f.proof).toBeDefined();
      expect(f.proof?.needs_runtime_proof).toBe(true);
      expect(f.message.startsWith("Suspected, not confirmed:")).toBe(true);
      expect(f.message.toLowerCase()).not.toContain("confirmed vulnerab");
      expect(f.proof?.plan_scan_request).toContain(f.proof?.route as string);
      expect(f.engine).toBe("absec");
      expect(f.line).toBeGreaterThan(0);
    }
  });

  it("covers every proof class", () => {
    const classes = new Set(all.map((f) => f.proof?.class));
    expect([...classes].sort()).toEqual(["bola", "mass_assignment", "missing_auth", "open_redirect", "path_traversal", "ssrf"]);
  });

  it("plan_scan_request names the route and class without secret material", () => {
    for (const f of all) {
      const req = f.proof?.plan_scan_request ?? "";
      expect(req).not.toMatch(/AKIA|ghp_|-----BEGIN|password=|token=/i);
      expect(req.length).toBeLessThan(600);
    }
  });
});

describe("Express", () => {
  const v = analyze("express", "vulnerable.js");
  const s = analyze("express", "safe.js");

  it("flags BOLA on id-addressed routes without ownership checks", () => {
    expect(hits(v, "ABSEC-BOLA-001")).toEqual(
      expect.arrayContaining(["GET /api/invoices/:id", "PATCH /api/users/:userId/profile", "DELETE /api/projects/:projectId"]),
    );
  });
  it("flags mass assignment of the raw body, high when privileged fields exist", () => {
    const f = v.find((x) => x.ruleId === "ABSEC-MASS-001");
    expect(f?.proof?.route).toBe("PATCH /api/users/:userId/profile");
    expect(f?.severity).toBe("high");
  });
  it("flags SSRF, open redirect, path traversal and missing auth on DELETE", () => {
    expect(hits(v, "ABSEC-SSRF-001")).toEqual(["POST /api/preview"]);
    expect(hits(v, "ABSEC-REDIR-001")).toEqual(["GET /go"]);
    expect(hits(v, "ABSEC-PATH-001")).toEqual(["GET /download"]);
    expect(hits(v, "ABSEC-AUTH-001")).toEqual(["DELETE /api/projects/:projectId"]);
  });
  it("stays quiet on the guarded twin (ownership, allowlists, basename, router auth, client calls)", () => {
    expect(s.filter((f) => f.proof)).toEqual([]);
  });
});

describe("Next.js", () => {
  it("App Router: BOLA, mass assignment and missing auth on [id] route", () => {
    const f = analyze("next", "app/api/orders/[id]/route.ts");
    expect(hits(f, "ABSEC-BOLA-001")).toEqual(["GET /api/orders/:id", "PUT /api/orders/:id"]);
    expect(hits(f, "ABSEC-MASS-001")).toEqual(["PUT /api/orders/:id"]);
    expect(hits(f, "ABSEC-AUTH-001")).toEqual(["PUT /api/orders/:id"]);
  });
  it("App Router: SSRF via searchParams and open redirect via request.json()", () => {
    const f = analyze("next", "app/api/proxy/route.ts");
    expect(hits(f, "ABSEC-SSRF-001")).toEqual(["GET /api/proxy"]);
    expect(hits(f, "ABSEC-REDIR-001")).toEqual(["POST /api/proxy"]);
  });
  it("Pages API: path traversal from req.query, no missing-auth when a session is checked", () => {
    const f = analyze("next", "pages/api/files/[name].ts");
    expect(hits(f, "ABSEC-PATH-001")).toEqual(["GET /api/files/:name"]);
    expect(hits(f, "ABSEC-AUTH-001")).toEqual([]);
  });
  it("skips missing-auth when the project has middleware.ts", () => {
    const text = readFileSync(join(FIX, "next", "app/api/orders/[id]/route.ts"), "utf8");
    const f = analyzeText(text, "app/api/orders/[id]/route.ts", { hasNextMiddleware: true });
    expect(hits(f, "ABSEC-AUTH-001")).toEqual([]);
    expect(hits(f, "ABSEC-BOLA-001").length).toBe(2);
  });
});

describe("FastAPI", () => {
  const v = analyze("fastapi", "vulnerable.py");
  it("flags BOLA, schema-based mass assignment, SSRF and missing auth", () => {
    expect(hits(v, "ABSEC-BOLA-001")).toEqual(["GET /items/{item_id}", "PUT /users/{user_id}", "DELETE /notes/{note_id}"]);
    expect(hits(v, "ABSEC-MASS-001")).toEqual(["PUT /users/{user_id}"]);
    expect(hits(v, "ABSEC-SSRF-001")).toEqual(["GET /fetch"]);
    expect(hits(v, "ABSEC-AUTH-001")).toEqual(["PUT /users/{user_id}", "DELETE /notes/{note_id}"]);
  });
  it("stays quiet with owner-scoped queries, auth dependencies, safe schemas and webhooks", () => {
    expect(analyze("fastapi", "safe.py").filter((f) => f.proof)).toEqual([]);
  });
});

describe("Flask", () => {
  it("flags path traversal, open redirect, BOLA and missing auth", () => {
    const v = analyze("flask", "vulnerable.py");
    expect(hits(v, "ABSEC-PATH-001")).toEqual(["GET /download"]);
    expect(hits(v, "ABSEC-REDIR-001")).toEqual(["GET /logout-then"]);
    expect(hits(v, "ABSEC-BOLA-001")).toEqual(["POST /posts/<int:post_id>"]);
    expect(hits(v, "ABSEC-AUTH-001")).toEqual(["POST /posts/<int:post_id>"]);
  });
  it("stays quiet with login_required, secure_filename, url_for and author scoping", () => {
    expect(analyze("flask", "safe.py").filter((f) => f.proof)).toEqual([]);
  });
});

describe("Django", () => {
  it("resolves routes from urls.py and flags unscoped views only", () => {
    const v = analyze("django", "views.py");
    expect(hits(v, "ABSEC-BOLA-001")).toEqual(["GET /invoices/<int:pk>/", "POST /invoices/<int:pk>/delete/"]);
    expect(hits(v, "ABSEC-REDIR-001")).toEqual(["POST /invoices/<int:pk>/delete/"]);
    expect(hits(v, "ABSEC-AUTH-001")).toEqual(["POST /invoices/<int:pk>/delete/"]);
    expect(v.some((f) => f.proof?.route.includes("/mine/"))).toBe(false);
  });
});

describe("suppression and the legacy hint", () => {
  it("absec-ignore silences a proof rule in that file", () => {
    const text = `${readFileSync(join(FIX, "express", "vulnerable.js"), "utf8")}\n// absec-ignore: ABSEC-BOLA-001\n`;
    expect(analyzeText(text, "vulnerable.js").some((f) => f.ruleId === "ABSEC-BOLA-001")).toBe(false);
  });
  it("ABSEC-AUTHZ-001 still fires outside recognised routes and carries a bola proof hint", () => {
    const f = analyzeText("const item = await db.items.get(req.params.id);\n", "lib/items.ts");
    const hit = f.find((x) => x.ruleId === "ABSEC-AUTHZ-001");
    expect(hit?.proof?.class).toBe("bola");
  });
  it("ABSEC-AUTHZ-001 is superseded when a route handler is recognised", () => {
    expect(analyze("express", "safe.js").some((f) => f.ruleId === "ABSEC-AUTHZ-001")).toBe(false);
  });
  it("client components and HTTP client calls are not routes", () => {
    const client = `"use client";\nexport default function P({ params }) { api.post("/api/items", { name }); return params.id; }\n`;
    expect(analyzeText(client, "app/items/[id]/page.tsx")).toEqual([]);
  });
});
