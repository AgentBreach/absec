import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync, realpathSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, afterEach, beforeAll, describe, expect, it } from "vitest";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { assertInsideWorkspace, fixPreview, reviewDiff, reviewFile, reviewPaths, toResponse, workspaceRoot } from "../src/review.js";

const ROUTE = `const express = require("express");
const router = express.Router();
router.get("/api/invoices/:id", async (req, res) => {
  const invoice = await Invoice.findById(req.params.id);
  res.json(invoice);
});
module.exports = router;
`;

let ws: string;
let outside: string;
beforeAll(() => {
  ws = realpathSync(mkdtempSync(join(tmpdir(), "absec-mcp-ws-")));
  outside = realpathSync(mkdtempSync(join(tmpdir(), "absec-mcp-out-")));
  writeFileSync(join(outside, "secret.ts"), "jwt.verify(t, k, { algorithms: ['none'] })\n");
  mkdirSync(join(ws, "src"));
  writeFileSync(join(ws, "src", "routes.js"), ROUTE);
  writeFileSync(join(ws, "src", "auth.ts"), "jwt.verify(t, k, { algorithms: ['none'] })\n");
  writeFileSync(join(ws, ".env"), "API_KEY=do-not-read\n");
  symlinkSync(join(outside, "secret.ts"), join(ws, "src", "link.ts"));
  const git = (...a: string[]) => execFileSync("git", a, { cwd: ws, stdio: "ignore" });
  git("init", "-q");
  git("-c", "user.email=t@example.com", "-c", "user.name=t", "commit", "-q", "--allow-empty", "-m", "init");
});
afterAll(() => {
  rmSync(ws, { recursive: true, force: true });
  rmSync(outside, { recursive: true, force: true });
});

const saved = { ...process.env };
afterEach(() => {
  process.env = { ...saved };
});

// Built-in engine only: these tests are about the MCP layer, not external binaries.
const ABSEC_ONLY = ["absec" as const];

describe("workspace sandbox", () => {
  it("refuses path escapes", () => {
    expect(() => assertInsideWorkspace(ws, "../etc/passwd")).toThrow(/escapes/);
    expect(() => assertInsideWorkspace(ws, "/etc/passwd")).toThrow(/escapes/);
  });
  it("refuses a sibling directory that shares the root prefix", () => {
    expect(() => assertInsideWorkspace(ws, `../${ws.split("/").pop()}-evil/x.ts`)).toThrow(/escapes/);
  });
  it("refuses symlinks that point outside the workspace", () => {
    expect(() => assertInsideWorkspace(ws, "src/link.ts")).toThrow(/symlink/);
  });
  it("keeps the agent-supplied workspace inside ABSEC_WORKSPACE", () => {
    process.env.ABSEC_WORKSPACE = ws;
    expect(workspaceRoot("src")).toBe(join(ws, "src"));
    expect(() => workspaceRoot(outside)).toThrow(/escapes ABSEC_WORKSPACE/);
  });
});

describe("review_file", () => {
  it("refuses secret-like files without reading them", async () => {
    const r = await reviewFile(ws, ".env", ABSEC_ONLY);
    expect(r.findings).toHaveLength(1);
    expect(r.findings[0].ruleId).toBe("ABSEC-MCP-001");
    expect(JSON.stringify(r)).not.toContain("do-not-read");
  });
  it("returns findings with coverage and proof hints", async () => {
    const r = await reviewFile(ws, "src/routes.js", ABSEC_ONLY);
    const bola = r.findings.find((f) => f.ruleId === "ABSEC-BOLA-001");
    expect(bola?.proof).toMatchObject({ needs_runtime_proof: true, class: "bola", route: "GET /api/invoices/:id" });
    expect(r.coverage[0]).toMatchObject({ engine: "absec", status: "assessed" });
  });
  it("keeps the 0.1 behaviour for JWT none and fix previews", async () => {
    const r = await reviewFile(ws, "src/auth.ts", ABSEC_ONLY);
    const jwt = r.findings.find((f) => f.ruleId === "ABSEC-JWT-001");
    expect(jwt).toBeDefined();
    expect(fixPreview(jwt!)).toContain("suggested fix");
  });
});

describe("review_paths and review_diff", () => {
  it("review_paths covers the workspace and skips the secret file by design", async () => {
    const r = await reviewPaths(ws, undefined, ABSEC_ONLY);
    expect(r.findings.some((f) => f.ruleId === "ABSEC-BOLA-001")).toBe(true);
    expect(r.coverage[0].reason).toMatch(/secret-like/);
  });
  it("review_diff reviews staged files only", async () => {
    execFileSync("git", ["add", "src/routes.js"], { cwd: ws });
    const r = await reviewDiff(ws, "staged", ABSEC_ONLY);
    expect(new Set(r.findings.map((f) => f.file))).toEqual(new Set(["src/routes.js"]));
    const none = await reviewDiff(ws, "unstaged", ABSEC_ONLY);
    expect(none.skipped?.some((s) => /no unstaged changes/.test(s.reason))).toBe(true);
  });
  it("tool responses report engines that were not assessed", async () => {
    process.env.ABSEC_GITLEAKS_BIN = "/nonexistent/gitleaks";
    const r = await reviewFile(ws, "src/routes.js", ["absec", "gitleaks"]);
    const res = toResponse({ path: "src/routes.js" }, r);
    expect(res.not_assessed).toEqual(["gitleaks"]);
    expect(res.proof_candidates).toBeGreaterThan(0);
    expect(res.note).toMatch(/Engines NOT assessed: gitleaks/);
    expect(res.note).toMatch(/suspected, not confirmed/);
  });
});

describe("review_paths with explicit paths", () => {
  it("reviews only the listed files and refuses secrets and escapes", async () => {
    const r = await reviewPaths(ws, undefined, ABSEC_ONLY, ["src/routes.js", ".env", "src/nope.js"]);
    expect(new Set(r.findings.filter((f) => f.ruleId !== "ABSEC-MCP-001").map((f) => f.file))).toEqual(new Set(["src/routes.js"]));
    expect(r.findings.some((f) => f.ruleId === "ABSEC-MCP-001")).toBe(true);
    expect(r.findings.some((f) => f.ruleId === "ABSEC-JWT-001")).toBe(false);
    expect(r.skipped?.some((s) => /not a file/.test(s.reason))).toBe(true);
    await expect(reviewPaths(ws, undefined, ABSEC_ONLY, ["../x.ts"])).rejects.toThrow(/escapes/);
  });
});

describe("review_diff in a repository with no commits", () => {
  let fresh: string;
  beforeAll(() => {
    fresh = realpathSync(mkdtempSync(join(tmpdir(), "absec-mcp-fresh-")));
    execFileSync("git", ["init", "-q"], { cwd: fresh, stdio: "ignore" });
    writeFileSync(join(fresh, "routes.js"), ROUTE);
  });
  afterAll(() => rmSync(fresh, { recursive: true, force: true }));

  it("mode all reviews new untracked files instead of failing on a missing HEAD", async () => {
    const r = await reviewDiff(fresh, "all", ABSEC_ONLY);
    expect(r.findings.some((f) => f.ruleId === "ABSEC-BOLA-001" && f.file === "routes.js")).toBe(true);
  });
  it("mode staged says the changes are visible with mode all", async () => {
    const r = await reviewDiff(fresh, "staged", ABSEC_ONLY);
    expect(r.findings).toEqual([]);
    expect(r.skipped?.some((s) => /no staged changes.*mode "all"/.test(s.reason))).toBe(true);
  });
  it("mode all also covers staged files before the first commit", async () => {
    execFileSync("git", ["add", "routes.js"], { cwd: fresh });
    const r = await reviewDiff(fresh, "all", ABSEC_ONLY);
    expect(r.findings.some((f) => f.file === "routes.js")).toBe(true);
  });
});

describe("stdio server", () => {
  it("exposes the same six tools as 0.1 and answers review_file", async () => {
    const transport = new StdioClientTransport({
      command: process.execPath,
      args: [join(__dirname, "..", "dist", "server.js")],
      env: { ...process.env, ABSEC_WORKSPACE: ws, ABSEC_GITLEAKS_BIN: "", PATH: process.env.PATH ?? "" } as Record<string, string>,
      stderr: "pipe",
    });
    const client = new Client({ name: "absec-test", version: "0.0.0" });
    await client.connect(transport);
    try {
      const listed = (await client.listTools()).tools;
      // Read-only hints let non-interactive clients (Codex exec, ask modes) call the tools without an approval prompt.
      expect(listed.every((t) => t.annotations?.readOnlyHint === true && t.annotations?.destructiveHint === false)).toBe(true);
      const tools = listed.map((t) => t.name).sort();
      expect(tools).toEqual(["apply_fix_preview", "explain_finding", "list_rules", "review_diff", "review_file", "review_paths"]);
      const res = (await client.callTool({ name: "review_file", arguments: { path: "src/routes.js", engines: ["absec"] } })) as {
        content: { text: string }[];
      };
      const body = JSON.parse(res.content[0].text);
      expect(body.coverage[0].engine).toBe("absec");
      expect(body.findings.some((f: { proof?: { class: string } }) => f.proof?.class === "bola")).toBe(true);
      const esc = (await client.callTool({ name: "review_file", arguments: { path: "../x.ts" } })) as { isError?: boolean };
      expect(esc.isError).toBe(true);
      const byPath = (await client.callTool({ name: "review_paths", arguments: { paths: ["src/routes.js"], engines: ["absec"] } })) as {
        content: { text: string }[];
      };
      const byPathBody = JSON.parse(byPath.content[0].text);
      expect(new Set(byPathBody.findings.map((f: { file: string }) => f.file))).toEqual(new Set(["src/routes.js"]));
      const rules = (await client.callTool({ name: "list_rules", arguments: { pack: "proof-candidates" } })) as { content: { text: string }[] };
      const catalog = JSON.parse(rules.content[0].text);
      expect(catalog.engines.absec).toBe("built-in");
      expect(catalog.rules.length).toBeGreaterThan(0);
      expect(catalog.rules.every((r: { pack: string }) => r.pack === "proof-candidates")).toBe(true);
      const preview = (await client.callTool({ name: "apply_fix_preview", arguments: { ruleId: "ABSEC-BOLA-001", file: "src/routes.js" } })) as {
        content: { text: string }[];
      };
      expect(JSON.parse(preview.content[0].text)).toMatchObject({ kind: "guidance", writesFiles: false });
    } finally {
      await client.close();
    }
  });
});
