import { execFileSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { findBinary, safeTarget, toSarif } from "@agentbreach/absec-core";
import { assertInsideWorkspace, fixPreview, reviewDiff, reviewFile, reviewPaths, toResponse } from "../src/review.js";

const FAKE_GH = ["ghp", "_aB3dE5fG7hI9jK1lM3nO5pQ7rS9tU1vW3xY5"].join("");
const ENV_VALUE = "env-value-must-never-leave";
const VULN = `router.get("/api/invoices/:id", async (req, res) => {\n  res.json(await Invoice.findById(req.params.id));\n});\neval(req.query.code);\n`;

let ws: string;
let outside: string;
const git = (...a: string[]) => execFileSync("git", ["-c", "user.email=t@example.com", "-c", "user.name=t", ...a], { cwd: ws, stdio: "ignore" });

beforeAll(() => {
  ws = realpathSync(mkdtempSync(join(tmpdir(), "absec-sec-ws-")));
  outside = realpathSync(mkdtempSync(join(tmpdir(), "absec-sec-out-")));
  writeFileSync(join(outside, "x.ts"), "jwt.verify(t, k, { algorithms: ['none'] })\n");
  mkdirSync(join(ws, "src"));
  writeFileSync(join(ws, ".env"), `API_KEY=${ENV_VALUE}\n`);
  writeFileSync(join(ws, "src", "--version.js"), VULN); // flag-shaped file name
  writeFileSync(join(ws, "src", "-rf.js"), VULN);
  symlinkSync(outside, join(ws, "linkdir"));
  git("init", "-q");
  git("commit", "-q", "--allow-empty", "-m", "init");
});
afterAll(() => {
  rmSync(ws, { recursive: true, force: true });
  rmSync(outside, { recursive: true, force: true });
});

describe("path sandbox", () => {
  const escapes = [
    "../x.ts",
    "../../etc/passwd",
    "/etc/passwd",
    "src/../../x.ts",
    "linkdir/x.ts",
    "..\\..\\etc\\passwd",
    ...(process.platform === "win32" ? ["C:\\Windows\\win.ini", "\\\\server\\share\\x"] : []),
  ];
  for (const p of escapes) {
    it(`refuses ${JSON.stringify(p)}`, async () => {
      // On POSIX, "..\\..\\etc" is a literal file name inside the workspace: refused as missing, never read outside.
      if (p.includes("\\") && process.platform !== "win32") {
        await expect(reviewFile(ws, p, ["absec"])).rejects.toThrow(/escapes|not found/);
        return;
      }
      expect(() => assertInsideWorkspace(ws, p)).toThrow(/escapes/);
      await expect(reviewFile(ws, p, ["absec"])).rejects.toThrow(/escapes/);
    });
  }
  it("review_paths does not follow a symlinked directory out of the workspace", async () => {
    const r = await reviewPaths(ws, undefined, ["absec"]);
    expect(r.findings.some((f) => f.file?.startsWith("linkdir"))).toBe(false);
  });
});

describe("workspace argument without ABSEC_WORKSPACE", () => {
  it("refuses the filesystem root and the home folder", async () => {
    const { workspaceRoot } = await import("../src/review.js");
    const saved = process.env.ABSEC_WORKSPACE;
    delete process.env.ABSEC_WORKSPACE;
    try {
      expect(() => workspaceRoot("/")).toThrow(/filesystem root|home folder/);
      expect(() => workspaceRoot(homedir())).toThrow(/filesystem root|home folder/);
      expect(workspaceRoot(ws)).toBe(realpathSync(ws));
    } finally {
      if (saved !== undefined) process.env.ABSEC_WORKSPACE = saved;
    }
  });
});

describe("engine arguments cannot be injected through file names", () => {
  it("safeTarget prefixes ./ and refuses escapes", () => {
    expect(safeTarget("--config=/etc/x")).toBe("./--config=/etc/x");
    expect(safeTarget("-rf.js")).toBe("./-rf.js");
    for (const bad of ["/etc/passwd", "../x", "a/../../x", "C:\\x", "C:x", "..\\x", "a\0b", ""]) expect(() => safeTarget(bad)).toThrow();
  });
  it("staged flag-shaped files are scanned as files by every installed engine", async () => {
    git("add", "src/--version.js", "src/-rf.js");
    const r = await reviewDiff(ws, "staged");
    for (const c of r.coverage) {
      if (c.engine === "osv-scanner") continue; // no manifest in this diff
      if (c.status === "not_assessed") expect(c.reason).toMatch(/not found|was found; .* did NOT run/); // binary absent on this machine
      else expect(c.status).toBe("assessed");
    }
    const files = new Set(r.findings.map((f) => f.file));
    expect(files.has("src/--version.js")).toBe(true);
    expect(files.has("src/-rf.js")).toBe(true);
    if (findBinary(["opengrep", "semgrep"])) expect(r.findings.some((f) => f.engine === "sast" && f.file === "src/--version.js")).toBe(true);
    git("reset", "-q");
  });
  it("repository git config cannot run commands during review_diff", async () => {
    const marker = join(outside, "pwned");
    const hook = join(outside, "hook.sh");
    writeFileSync(hook, `#!/bin/sh\ntouch "${marker}"\n`, { mode: 0o755 });
    writeFileSync(join(ws, "src", "new.js"), VULN);
    git("add", "src/new.js");
    // Hostile config set last, then only absec touches the repository.
    const cfg = join(ws, ".git", "config");
    const original = readFileSync(cfg, "utf8");
    writeFileSync(cfg, `${original}[core]\n\tfsmonitor = ${hook}\n[diff]\n\texternal = ${hook}\n`);
    try {
      await reviewDiff(ws, "staged", ["absec"]);
      await reviewDiff(ws, "unstaged", ["absec"]);
      await reviewDiff(ws, "all", ["absec"]);
      expect(existsSync(marker)).toBe(false);
    } finally {
      writeFileSync(cfg, original);
      git("reset", "-q");
    }
  });
});

describe("secret-file refusal on every tool", () => {
  it("review_file refuses .env and variants", async () => {
    for (const p of [".env", "./.env", "src/../.env"]) {
      const r = await reviewFile(ws, p);
      expect(r.findings.map((f) => f.ruleId)).toEqual(["ABSEC-MCP-001"]);
      expect(JSON.stringify(r)).not.toContain(ENV_VALUE);
    }
  });
  it("review_paths and review_diff never return .env content", async () => {
    const paths = await reviewPaths(ws);
    expect(JSON.stringify(toResponse({}, paths))).not.toContain(ENV_VALUE);
    git("add", "-f", ".env");
    const diff = await reviewDiff(ws, "staged");
    expect(JSON.stringify(toResponse({}, diff))).not.toContain(ENV_VALUE);
    git("reset", "-q");
  });
});

describe("redaction in every output", () => {
  const leaky = {
    ruleId: "ABSEC-SEC-002",
    pack: "secrets",
    title: "t",
    message: "m",
    severity: "critical" as const,
    file: "a.js",
    line: 1,
    snippet: `const token = "${FAKE_GH}"`,
  };
  it("MCP responses redact snippets even if an engine did not", () => {
    expect(JSON.stringify(toResponse({}, { findings: [leaky], coverage: [] }))).not.toContain(FAKE_GH);
  });
  it("SARIF redacts snippets", () => {
    expect(JSON.stringify(toSarif([leaky]))).not.toContain(FAKE_GH);
  });
  it("SARIF reports engines that were not assessed instead of an empty pass", () => {
    const sarif = toSarif([], "absec", [
      { engine: "absec", status: "assessed", findings: 0 },
      { engine: "gitleaks", status: "not_assessed", reason: "gitleaks binary not found", findings: 0 },
    ]) as { runs: { invocations: { toolExecutionNotifications: { descriptor: { id: string } }[] }[] }[] };
    const ids = sarif.runs[0].invocations[0].toolExecutionNotifications.map((n) => n.descriptor.id);
    expect(ids).toEqual(["engine-not-assessed/gitleaks"]);
  });
  it("apply_fix_preview redacts the snippet and writes nothing", () => {
    const before = readdirSync(ws).sort();
    expect(fixPreview(leaky)).not.toContain(FAKE_GH);
    expect(readdirSync(ws).sort()).toEqual(before);
  });
  it("header cookie findings never echo cookie values", async () => {
    const { analyzeHeaders } = await import("@agentbreach/absec-core");
    const f = analyzeHeaders({ "set-cookie": "sid=abcdef0123456789secret; Path=/" });
    expect(JSON.stringify(f)).not.toContain("abcdef0123456789secret");
  });
});

describe("no install scripts in published packages", () => {
  it("package.json files declare no lifecycle install hooks", () => {
    for (const pkg of ["core", "cli", "mcp"]) {
      const j = JSON.parse(readFileSync(join(__dirname, "..", "..", pkg, "package.json"), "utf8"));
      for (const k of ["preinstall", "install", "postinstall", "prepare"]) expect(j.scripts?.[k]).toBeUndefined();
    }
  });
});
