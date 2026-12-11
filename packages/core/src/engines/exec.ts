import { spawn } from "node:child_process";
import { existsSync, statSync } from "node:fs";
import { delimiter, join } from "node:path";

export interface RunResult {
  code: number | null;
  stdout: string;
  stderr: string;
  timedOut: boolean;
  error?: string;
}

const MAX_OUTPUT = 64 * 1024 * 1024;

/**
 * Run a binary without a shell (arguments are never interpolated into a
 * command line). Output is capped; the process is killed on timeout.
 */
export function run(
  bin: string,
  args: string[],
  opts: { cwd?: string; timeoutMs?: number; env?: NodeJS.ProcessEnv } = {},
): Promise<RunResult> {
  return new Promise((resolvePromise) => {
    let stdout = "";
    let stderr = "";
    let timedOut = false;
    let settled = false;
    const child = spawn(bin, args, {
      cwd: opts.cwd,
      env: { ...process.env, ...opts.env },
      stdio: ["ignore", "pipe", "pipe"],
      shell: false,
      windowsHide: true,
    });
    const timer = setTimeout(() => {
      timedOut = true;
      child.kill("SIGKILL");
    }, opts.timeoutMs ?? 300_000);
    child.stdout.on("data", (d: Buffer) => {
      if (stdout.length < MAX_OUTPUT) stdout += d.toString("utf8");
    });
    child.stderr.on("data", (d: Buffer) => {
      if (stderr.length < MAX_OUTPUT) stderr += d.toString("utf8");
    });
    const done = (r: RunResult) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolvePromise(r);
    };
    child.on("error", (err) => done({ code: null, stdout, stderr, timedOut, error: err.message }));
    child.on("close", (code) => done({ code, stdout, stderr, timedOut }));
  });
}

/**
 * Locate a binary. `override` (from an env var such as ABSEC_GITLEAKS_BIN)
 * wins; an override that does not exist means "missing", never a fallback,
 * so tests and users can force the not_assessed path.
 */
export function findBinary(names: string[], override?: string): string | null {
  if (override !== undefined && override !== "") {
    return existsSync(override) ? override : null;
  }
  const dirs = (process.env.PATH || "").split(delimiter).filter(Boolean);
  const exts = process.platform === "win32" ? (process.env.PATHEXT || ".EXE;.CMD;.BAT").split(";") : [""];
  for (const name of names) {
    for (const dir of dirs) {
      for (const ext of exts) {
        const p = join(dir, name + ext.toLowerCase());
        const P = join(dir, name + ext);
        for (const cand of [p, P]) {
          try {
            if (existsSync(cand) && statSync(cand).isFile()) return cand;
          } catch {
            // ignore unreadable PATH entries
          }
        }
      }
    }
  }
  return null;
}

/**
 * Make a workspace-relative path safe to pass as a CLI argument: refuse
 * absolute paths and ".." escapes, and prefix "./" so a file named like a
 * flag ("--config=x") can never be parsed as an option.
 */
export function safeTarget(p: string): string {
  // Check with both separators so Windows-style escapes are refused everywhere,
  // but pass the original string on (a POSIX file name may contain "\\").
  const n = p.replace(/\\/g, "/");
  if (!p || /^[A-Za-z]:/.test(n) || n.startsWith("/") || n.split("/").includes("..") || p.includes("\0")) {
    throw new Error(`Refusing engine target outside the workspace: ${p}`);
  }
  if (p === "." || p.startsWith("./")) return p;
  return `./${p}`;
}

export async function binaryVersion(bin: string, args: string[] = ["--version"]): Promise<string | undefined> {
  const r = await run(bin, args, { timeoutMs: 20_000 });
  const text = `${r.stdout}\n${r.stderr}`;
  const m = /(\d+\.\d+\.\d+)/.exec(text);
  return m?.[1];
}
