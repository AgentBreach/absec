import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

const CLI = join(__dirname, "..", "dist", "cli.js");
const MISSING = { ABSEC_GITLEAKS_BIN: "/nonexistent/a", ABSEC_OSV_BIN: "/nonexistent/b", ABSEC_SAST_BIN: "/nonexistent/c" };

let ws: string;
beforeAll(() => {
  ws = mkdtempSync(join(tmpdir(), "absec-cli-"));
  mkdirSync(join(ws, "src"));
  writeFileSync(
    join(ws, "src", "routes.js"),
    `router.get("/api/invoices/:id", async (req, res) => {\n  res.json(await Invoice.findById(req.params.id));\n});\n`,
  );
  writeFileSync(join(ws, "src", "auth.ts"), "jwt.verify(t, k, { algorithms: ['none'] })\n");
});
afterAll(() => rmSync(ws, { recursive: true, force: true }));

function absec(args: string[], env: Record<string, string> = {}) {
  return spawnSync(process.execPath, [CLI, ...args], { cwd: ws, encoding: "utf8", env: { ...process.env, ...env } });
}

describe("absec CLI", () => {
  it("prints its version", () => {
    expect(absec(["--version"]).stdout.trim()).toBe("0.2.0");
  });

  it("check --format json prints findings with engine and proof fields; coverage goes to stderr", () => {
    const r = absec(["check", "--format", "json", "--fail-on", "critical"], MISSING);
    const findings = JSON.parse(r.stdout) as { ruleId: string; engine: string; proof?: { class: string } }[];
    expect(findings.some((f) => f.ruleId === "ABSEC-JWT-001" && f.engine === "absec")).toBe(true);
    expect(findings.some((f) => f.ruleId === "ABSEC-BOLA-001" && f.proof?.class === "bola")).toBe(true);
    expect(r.stderr).toMatch(/gitleaks\s+not_assessed/);
    expect(r.status).toBe(1); // JWT none is critical
  });

  it("report format bundles coverage and findings", () => {
    const r = absec(["check", "--format", "report", "--engines", "absec", "--fail-on", "critical"]);
    const body = JSON.parse(r.stdout);
    expect(body.version).toBe("0.2.0");
    expect(body.coverage.map((c: { engine: string }) => c.engine)).toEqual(["absec"]);
  });

  it("--require-engines exits 3 when an engine could not run", () => {
    const r = absec(["check", "src/routes.js", "--require-engines", "--fail-on", "critical"], MISSING);
    expect(r.status).toBe(3);
  });

  it("rejects unknown engines", () => {
    expect(absec(["check", "--engines", "nope"]).status).toBe(2);
  });

  it("engines lists missing binaries with install hints", () => {
    const r = absec(["engines"], MISSING);
    expect(r.stdout).toMatch(/gitleaks\s+MISSING/);
    expect(r.stdout).toMatch(/brew install gitleaks/);
  });
});
