import type { EngineCoverage, Finding, Severity } from "../types.js";
import { binaryVersion, findBinary, run, safeTarget } from "./exec.js";
import type { EngineRunOptions } from "./gitleaks.js";

export const OSV_INSTALL_HINT =
  "Install osv-scanner (Apache-2.0): brew install osv-scanner, or download a release from https://github.com/google/osv-scanner/releases. Override the path with ABSEC_OSV_BIN.";

/** Manifest and lockfile names osv-scanner understands. */
const MANIFEST =
  /(?:^|[/\\])(?:package-lock\.json|npm-shrinkwrap\.json|yarn\.lock|pnpm-lock\.yaml|bun\.lock|requirements[\w.-]*\.txt|poetry\.lock|Pipfile\.lock|pdm\.lock|uv\.lock|pylock\.toml|go\.mod|Cargo\.lock|Gemfile\.lock|composer\.lock|pom\.xml|gradle\.lockfile|buildscript-gradle\.lockfile|packages\.lock\.json|pubspec\.lock|mix\.lock|renv\.lock|conan\.lock)$/i;

export function isDependencyManifest(p: string): boolean {
  return MANIFEST.test(p);
}

interface OsvVuln {
  id: string;
  aliases?: string[];
  summary?: string;
  database_specific?: { severity?: string; cwe_ids?: string[] };
  affected?: { ranges?: { events?: { fixed?: string }[] }[] }[];
}
interface OsvPackage {
  package: { name: string; version: string; ecosystem: string };
  vulnerabilities?: OsvVuln[];
  groups?: { ids: string[]; aliases?: string[]; max_severity?: string }[];
}
interface OsvOutput {
  results?: { source: { path: string }; packages?: OsvPackage[] }[];
}

function severityFrom(score?: string, label?: string): Severity {
  const n = score ? Number.parseFloat(score) : Number.NaN;
  if (!Number.isNaN(n)) {
    if (n >= 9) return "critical";
    if (n >= 7) return "high";
    if (n >= 4) return "medium";
    if (n > 0) return "low";
  }
  switch ((label || "").toUpperCase()) {
    case "CRITICAL":
      return "critical";
    case "HIGH":
      return "high";
    case "MODERATE":
    case "MEDIUM":
      return "medium";
    case "LOW":
      return "low";
  }
  return "medium";
}

function isSemverish(v: string): boolean {
  return /^v?\d+(?:\.\d+)*(?:[-+][\w.]+)?$/.test(v);
}

export function parseOsv(json: string, root: string): Finding[] {
  let doc: OsvOutput;
  try {
    doc = JSON.parse(json) as OsvOutput;
  } catch {
    return [];
  }
  const findings: Finding[] = [];
  const rootN = root.replace(/\\/g, "/").replace(/\/$/, "");
  for (const res of doc.results ?? []) {
    const file = res.source.path.replace(/\\/g, "/").replace(`${rootN}/`, "");
    for (const pkg of res.packages ?? []) {
      const vulns = pkg.vulnerabilities ?? [];
      const groups = pkg.groups?.length ? pkg.groups : vulns.map((v) => ({ ids: [v.id], aliases: v.aliases, max_severity: undefined }));
      for (const g of groups) {
        const vs = vulns.filter((v) => g.ids.includes(v.id));
        const primary = vs.find((v) => v.id.startsWith("GHSA")) ?? vs[0];
        if (!primary) continue;
        const fixed = new Set<string>();
        for (const v of vs)
          for (const a of v.affected ?? [])
            for (const r of a.ranges ?? []) for (const e of r.events ?? []) if (e.fixed && isSemverish(e.fixed)) fixed.add(e.fixed);
        const cwe = vs.flatMap((v) => v.database_specific?.cwe_ids ?? [])[0];
        const aliases = [...new Set([...(g.aliases ?? []), ...vs.flatMap((v) => [v.id, ...(v.aliases ?? [])])])];
        const cve = aliases.find((a) => a.startsWith("CVE-"));
        const name = `${pkg.package.name}@${pkg.package.version}`;
        const fixedList = [...fixed];
        findings.push({
          ruleId: "ABSEC-DEP-001",
          pack: "dependencies",
          engine: "osv-scanner",
          tool: "osv-scanner",
          title: `Vulnerable dependency ${name} (${primary.id})`,
          message: `${name} (${pkg.package.ecosystem}) is affected by ${primary.id}${cve && cve !== primary.id ? ` / ${cve}` : ""}${primary.summary ? `: ${primary.summary}` : "."}`,
          severity: severityFrom(g.max_severity, primary.database_specific?.severity),
          cwe,
          file,
          fix: fixedList.length
            ? `Upgrade ${pkg.package.name} to a fixed version (${fixedList.slice(0, 3).join(", ")}) and regenerate the lockfile.`
            : `No fixed version is published for ${pkg.package.name}; evaluate a replacement or mitigation for ${primary.id}.`,
          dependency: {
            ecosystem: pkg.package.ecosystem,
            name: pkg.package.name,
            version: pkg.package.version,
            advisory: primary.id,
            aliases: aliases.filter((a) => a !== primary.id),
            fixedVersions: fixedList,
          },
        });
      }
    }
  }
  return findings;
}

export async function runOsv(opts: EngineRunOptions): Promise<{ coverage: EngineCoverage; findings: Finding[] }> {
  const started = Date.now();
  const bin = findBinary(["osv-scanner"], process.env.ABSEC_OSV_BIN);
  if (!bin) {
    return {
      coverage: {
        engine: "osv-scanner",
        status: "not_assessed",
        reason: "osv-scanner binary not found; dependencies were NOT checked for known vulnerabilities.",
        installHint: OSV_INSTALL_HINT,
        findings: 0,
      },
      findings: [],
    };
  }
  const version = await binaryVersion(bin);
  const tool = `osv-scanner ${version ?? ""}`.trim();
  const lockfiles = opts.targets?.filter(isDependencyManifest);
  if (lockfiles && lockfiles.length === 0) {
    return {
      coverage: {
        engine: "osv-scanner",
        tool,
        status: "not_applicable",
        reason: "No dependency manifest or lockfile among the scanned files.",
        findings: 0,
      },
      findings: [],
    };
  }
  const major = Number.parseInt(version?.split(".")[0] ?? "2", 10);
  const scanArgs = major >= 2 ? ["scan", "source"] : [];
  const targetArgs = lockfiles ? lockfiles.flatMap((l) => ["-L", safeTarget(l)]) : ["-r", "."];
  const args = [...scanArgs, "--format", "json", ...(opts.offline ? ["--offline"] : []), ...targetArgs];
  const r = await run(bin, args, { cwd: opts.root, timeoutMs: opts.timeoutMs });
  // 0: no vulns, 1: vulns found, 128: no packages found.
  if (r.code === 128) {
    return {
      coverage: { engine: "osv-scanner", tool, status: "not_applicable", reason: "No supported lockfile or manifest found.", findings: 0, durationMs: Date.now() - started },
      findings: [],
    };
  }
  if (r.timedOut || r.error || (r.code !== 0 && r.code !== 1)) {
    return {
      coverage: {
        engine: "osv-scanner",
        tool,
        status: "not_assessed",
        reason: `osv-scanner failed: ${(r.timedOut ? "timed out" : r.error || r.stderr || `exit ${r.code}`).trim().split("\n").slice(-2).join(" ").slice(0, 300)}`,
        findings: 0,
        durationMs: Date.now() - started,
      },
      findings: [],
    };
  }
  const findings = parseOsv(r.stdout, opts.root);
  return {
    coverage: {
      engine: "osv-scanner",
      tool,
      status: "assessed",
      reason: opts.offline ? "Offline mode: local vulnerability database only." : undefined,
      findings: findings.length,
      filesScanned: lockfiles?.length,
      durationMs: Date.now() - started,
    },
    findings,
  };
}
