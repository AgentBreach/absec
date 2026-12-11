import { execFileSync } from "node:child_process";
import { mkdtempSync, mkdirSync, rmSync, writeFileSync, cpSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, afterEach, beforeAll, describe, expect, it } from "vitest";
import {
  findBinary,
  parseGitleaks,
  parseOsv,
  parseSast,
  runGitleaks,
  runOsv,
  runSast,
  scan,
  summarizeCoverage,
} from "../src/index.js";

// Fake credentials are assembled at runtime so the repository holds no literal secrets.
const FAKE_AWS = ["AKIA", "IOSFODNN7", "EXAMPLQ"].join("");
const FAKE_GH = ["ghp", "_aB3dE5fG7hI9jK1lM3nO5pQ7rS9tU1vW3xY5"].join("");

let ws: string;
beforeAll(() => {
  ws = mkdtempSync(join(tmpdir(), "absec-engines-"));
  mkdirSync(join(ws, "src"));
  writeFileSync(join(ws, "src", "config.js"), `const aws = "${FAKE_AWS}";\nconst gh = "${FAKE_GH}";\n`);
  writeFileSync(
    join(ws, "package-lock.json"),
    JSON.stringify({
      name: "x",
      version: "1.0.0",
      lockfileVersion: 3,
      packages: { "": { name: "x", dependencies: { lodash: "4.17.15" } }, "node_modules/lodash": { version: "4.17.15" } },
    }),
  );
  cpSync(join(__dirname, "sast"), join(ws, "sast"), { recursive: true });
});
afterAll(() => rmSync(ws, { recursive: true, force: true }));

const saved = { ...process.env };
afterEach(() => {
  process.env = { ...saved };
});

describe("engine missing: reported as not_assessed with an install hint, never a silent pass", () => {
  it("gitleaks", async () => {
    process.env.ABSEC_GITLEAKS_BIN = "/nonexistent/gitleaks";
    const r = await runGitleaks({ root: ws });
    expect(r.coverage.status).toBe("not_assessed");
    expect(r.coverage.installHint).toMatch(/gitleaks/);
    expect(r.findings).toEqual([]);
  });
  it("osv-scanner", async () => {
    process.env.ABSEC_OSV_BIN = "/nonexistent/osv-scanner";
    const r = await runOsv({ root: ws });
    expect(r.coverage.status).toBe("not_assessed");
    expect(r.coverage.installHint).toMatch(/osv-scanner/);
  });
  it("sast (opengrep / semgrep)", async () => {
    process.env.ABSEC_SAST_BIN = "/nonexistent/opengrep";
    const r = await runSast({ root: ws });
    expect(r.coverage.status).toBe("not_assessed");
    expect(r.coverage.installHint).toMatch(/opengrep/);
    expect(r.coverage.installHint).toMatch(/never the Semgrep Registry/);
  });
  it("scan() lists every engine in coverage and still runs the built-in rules", async () => {
    process.env.ABSEC_GITLEAKS_BIN = "/nonexistent/a";
    process.env.ABSEC_OSV_BIN = "/nonexistent/b";
    process.env.ABSEC_SAST_BIN = "/nonexistent/c";
    const r = await scan({ root: ws });
    expect(r.coverage.map((c) => [c.engine, c.status])).toEqual([
      ["absec", "assessed"],
      ["gitleaks", "not_assessed"],
      ["osv-scanner", "not_assessed"],
      ["sast", "not_assessed"],
    ]);
    // The built-in secret rule still catches the AWS key id, redacted.
    const aws = r.findings.find((f) => f.ruleId === "ABSEC-SEC-001");
    expect(aws?.snippet).not.toContain(FAKE_AWS);
    expect(summarizeCoverage(r.coverage)).toMatch(/gitleaks: not_assessed/);
  });
});

describe("parsers map engine output to the unified finding shape", () => {
  it("gitleaks: rule, file, line, no secret value", () => {
    const f = parseGitleaks(
      JSON.stringify([{ RuleID: "github-pat", Description: "GitHub PAT", StartLine: 3, StartColumn: 5, File: "src/a.js", Secret: "REDACTED", Match: "REDACTED" }]),
      "/w",
    );
    expect(f[0]).toMatchObject({ ruleId: "ABSEC-SEC-100", engine: "gitleaks", file: "src/a.js", line: 3, severity: "critical", cwe: "CWE-798" });
    expect(f[0].snippet).toBe("github-pat: [redacted]");
  });
  it("osv-scanner: one finding per advisory group with fixed versions and CVSS-based severity", () => {
    const out = {
      results: [
        {
          source: { path: "/w/package-lock.json", type: "lockfile" },
          packages: [
            {
              package: { name: "lodash", version: "4.17.15", ecosystem: "npm" },
              groups: [{ ids: ["GHSA-35jh-r3h4-6jhm"], aliases: ["CVE-2021-23337"], max_severity: "7.2" }],
              vulnerabilities: [
                {
                  id: "GHSA-35jh-r3h4-6jhm",
                  aliases: ["CVE-2021-23337"],
                  summary: "Command Injection in lodash",
                  database_specific: { severity: "HIGH", cwe_ids: ["CWE-77"] },
                  affected: [{ ranges: [{ events: [{ introduced: "0" }, { fixed: "4.17.21" }] }] }],
                },
              ],
            },
          ],
        },
      ],
    };
    const f = parseOsv(JSON.stringify(out), "/w");
    expect(f).toHaveLength(1);
    expect(f[0]).toMatchObject({ ruleId: "ABSEC-DEP-001", engine: "osv-scanner", file: "package-lock.json", severity: "high", cwe: "CWE-77" });
    expect(f[0].dependency).toMatchObject({ name: "lodash", version: "4.17.15", advisory: "GHSA-35jh-r3h4-6jhm", fixedVersions: ["4.17.21"] });
    expect(f[0].fix).toContain("4.17.21");
  });
  it("sast: maps bundled rule ids to ABSEC ids and redacts snippets", () => {
    const out = {
      results: [
        {
          check_id: "packages.core.rules.sast.absec-js-hardcoded-jwt-secret",
          path: "/w/src/auth.js",
          start: { line: 4, col: 3 },
          extra: { message: "JWT signed with a hard-coded secret.", lines: `jwt.sign(p, "secret_key=${FAKE_GH}")` },
        },
      ],
      errors: [],
      paths: { scanned: ["src/auth.js"] },
    };
    const r = parseSast(JSON.stringify(out), "/w", "semgrep 1.0.0");
    expect(r.findings[0]).toMatchObject({ ruleId: "ABSEC-SAST-JS-005", engine: "sast", tool: "semgrep 1.0.0", file: "src/auth.js", line: 4, severity: "high", cwe: "CWE-798" });
    expect(r.findings[0].snippet).not.toContain(FAKE_GH);
    expect(r.scanned).toBe(1);
  });
});

const hasGitleaks = !!findBinary(["gitleaks"]);
const hasOsv = !!findBinary(["osv-scanner"]);
const hasSast = !!findBinary(["opengrep", "semgrep"]);

describe("real engines (run when the binary is installed)", () => {
  it.skipIf(!hasGitleaks)("gitleaks finds the fake tokens and never returns their values", async () => {
    const r = await runGitleaks({ root: ws, targets: ["src/config.js"] });
    expect(r.coverage.status).toBe("assessed");
    expect(r.findings.length).toBeGreaterThanOrEqual(1);
    expect(JSON.stringify(r.findings)).not.toContain(FAKE_GH);
    expect(JSON.stringify(r.findings)).not.toContain(FAKE_AWS);
  });

  it.skipIf(!hasOsv || process.env.ABSEC_SKIP_NETWORK === "1")("osv-scanner reports the vulnerable lodash lockfile entry", async () => {
    const r = await runOsv({ root: ws, targets: ["package-lock.json"] });
    expect(r.coverage.status).toBe("assessed");
    expect(r.findings.some((f) => f.dependency?.name === "lodash")).toBe(true);
  });

  it.skipIf(!hasOsv)("osv-scanner is not_applicable when no manifest is in the target set", async () => {
    const r = await runOsv({ root: ws, targets: ["src/config.js"] });
    expect(r.coverage.status).toBe("not_applicable");
  });

  it.skipIf(!hasSast)("SAST runs only the bundled absec rules and maps them to ABSEC ids", async () => {
    const r = await runSast({ root: ws, targets: ["sast/absec-javascript.js", "sast/absec-python.py"] });
    expect(r.coverage.status).toBe("assessed");
    const ids = new Set(r.findings.map((f) => f.ruleId));
    expect(ids.has("ABSEC-SAST-JS-001")).toBe(true);
    expect(ids.has("ABSEC-SAST-PY-006")).toBe(true);
    expect([...ids].every((id) => id.startsWith("ABSEC-SAST-"))).toBe(true);
  });

  it.skipIf(!hasGitleaks)("scan() drops built-in secret duplicates when gitleaks reports the same line", async () => {
    const r = await scan({ root: ws, files: ["src/config.js"], engines: ["absec", "gitleaks"] });
    const lines = r.findings.filter((f) => f.pack === "secrets").map((f) => `${f.engine}:${f.line}`);
    expect(lines.filter((l) => l.endsWith(":1")).length).toBe(1);
  });
});

describe("no silent pass when the SAST engine sees nothing", () => {
  it.skipIf(!hasSast)("reports not_assessed when every target is excluded", async () => {
    const dir = mkdtempSync(join(tmpdir(), "absec-ignored-"));
    try {
      execFileSync("git", ["init", "-q"], { cwd: dir });
      writeFileSync(join(dir, ".gitignore"), "ignored.js\n");
      writeFileSync(join(dir, "ignored.js"), "eval(input)\n");
      const r = await runSast({ root: dir });
      expect(r.coverage.status).toBe("not_assessed");
      expect(r.coverage.reason).toMatch(/scanned 0 files/);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
  it("is not_applicable for a workspace without JS/TS/Python", async () => {
    const dir = mkdtempSync(join(tmpdir(), "absec-nocode-"));
    try {
      writeFileSync(join(dir, "README.md"), "# hi\n");
      const r = await scan({ root: dir, engines: ["sast"] });
      expect(r.coverage[0]).toMatchObject({ engine: "sast", status: "not_applicable" });
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
