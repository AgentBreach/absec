#!/usr/bin/env node
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { z } from "zod";
import {
  engineAvailability,
  explainRule,
  fixPreview,
  reviewDiff,
  reviewFile,
  reviewPaths,
  RULE_CATALOG,
  toResponse,
  workspaceRoot,
} from "./review.js";

export const VERSION = "0.2.0";

const server = new McpServer({
  name: "absec-mcp",
  version: VERSION,
});

function json(data: unknown) {
  return {
    content: [{ type: "text" as const, text: JSON.stringify(data, null, 2) }],
  };
}

function fail(err: unknown) {
  return {
    isError: true,
    content: [{ type: "text" as const, text: JSON.stringify({ error: err instanceof Error ? err.message : String(err) }) }],
  };
}

// Input caps: agent-supplied strings are bounded before they reach the file system.
const PATH = z.string().min(1).max(4096);
const enginesArg = z
  .array(z.enum(["absec", "gitleaks", "osv-scanner", "sast"]))
  .max(4)
  .optional()
  .describe("Engines to run (default: all). absec = built-in rules incl. proof candidates; sast = opengrep/semgrep with the bundled absec rule pack.");

server.tool(
  "review_diff",
  "Review changed files (staged | unstaged | all, default staged) with every absec engine: built-in rules and proof candidates, gitleaks secrets, osv-scanner dependencies, opengrep/semgrep SAST. Returns findings plus per-engine coverage; engines that cannot run are listed as not_assessed with an install hint.",
  {
    mode: z.enum(["staged", "unstaged", "all"]).optional(),
    workspace: PATH.optional(),
    engines: enginesArg,
  },
  async ({ mode, workspace, engines }) => {
    try {
      const root = workspaceRoot(workspace);
      const r = await reviewDiff(root, mode ?? "staged", engines);
      return json(toResponse({ workspace: root, mode: mode ?? "staged" }, r));
    } catch (err) {
      return fail(err);
    }
  },
);

server.tool(
  "review_file",
  "Review one file under the workspace with absec engines (path is sandboxed to the workspace; secret-like files such as .env are refused).",
  {
    path: PATH,
    workspace: PATH.optional(),
    engines: enginesArg,
  },
  async ({ path, workspace, engines }) => {
    try {
      const root = workspaceRoot(workspace);
      const r = await reviewFile(root, path, engines);
      return json(toResponse({ path }, r));
    } catch (err) {
      return fail(err);
    }
  },
);

server.tool(
  "review_paths",
  "Review the whole workspace (or files whose path contains `filter`) with every absec engine. Returns findings plus per-engine coverage, highest severity first.",
  {
    filter: z.string().max(512).optional(),
    workspace: PATH.optional(),
    engines: enginesArg,
  },
  async ({ filter, workspace, engines }) => {
    try {
      const root = workspaceRoot(workspace);
      const r = await reviewPaths(root, filter, engines);
      return json(toResponse({ workspace: root, ...(filter ? { filter } : {}) }, r));
    } catch (err) {
      return fail(err);
    }
  },
);

server.tool(
  "explain_finding",
  "Explain an absec rule id (CWE, when it fires, when it does not, fix pattern, and whether Agent Breach can prove it at runtime).",
  { ruleId: z.string().max(64) },
  async ({ ruleId }) => {
    const meta = explainRule(ruleId);
    if (!meta) return json({ error: `Unknown rule ${ruleId}` });
    return json(meta);
  },
);

server.tool(
  "apply_fix_preview",
  "Return a unified-diff style preview for a finding (does not write files).",
  {
    ruleId: z.string().max(64),
    file: z.string().max(4096).optional(),
    message: z.string().max(4000).optional(),
    snippet: z.string().max(4000).optional(),
    fix: z.string().max(4000).optional(),
  },
  async (args) => {
    const preview = fixPreview({
      ruleId: args.ruleId,
      title: args.ruleId,
      message: args.message ?? "",
      severity: "medium",
      pack: "mcp",
      file: args.file,
      snippet: args.snippet,
      fix: args.fix,
    });
    return json({ preview, writesFiles: false });
  },
);

server.tool("list_rules", "List the absec rule catalog (all packs and engines) and which engine binaries are installed.", {}, async () => {
  const bins = engineAvailability();
  return json({
    version: VERSION,
    engines: Object.fromEntries(Object.entries(bins).map(([k, v]) => [k, v ? "installed" : "missing"])),
    rules: RULE_CATALOG,
  });
});

async function main() {
  const transport = new StdioServerTransport();
  await server.connect(transport);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
