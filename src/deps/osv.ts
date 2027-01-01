import { customRegistries } from "../scan/rules/dependencies";
import { printable } from "../scan/util";
import type { Context, Finding } from "../types";
import { parseLockfile, type Package } from "./lockfile";

const API = "https://api.osv.dev/v1/querybatch";
const LOOKUP_FAILED = "Could not check packages for known malware";
export const lookupFailed = (findings: Finding[]) => findings.some((f) => f.reason.startsWith(LOOKUP_FAILED));
const PUBLIC = /^https:\/\/registry\.(?:npmjs\.org|yarnpkg\.com)\//;

/** Decides which packages come from a private registry, so their names are never sent out. */
export function privateFilter(npmrcs: string[]): (p: Package) => boolean {
  const scopes = new Set<string>();
  let all = false;
  for (const text of npmrcs) {
    for (const line of text.split("\n")) {
      if (customRegistries(line).length === 0) continue;
      const scope = /^\s*(@[\w.-]+):registry/.exec(line)?.[1];
      if (scope) scopes.add(scope);
      else all = true;
    }
  }
  return (p) => (p.url ? !PUBLIC.test(p.url) : all || scopes.has(p.name.split("/")[0]!));
}

export async function checkOsv(ctx: Context, packages: Package[], path: string, isPrivate: (p: Package) => boolean): Promise<Finding[]> {
  const findings: Finding[] = [];
  const hiddenName = (p: Package) => (p.ecosystem ? Boolean(p.isPrivate) : isPrivate(p));
  const hidden = packages.filter((p) => p.source !== "local" && (p.source === "remote" || hiddenName(p)));
  if (hidden.length) {
    const names = hidden.slice(0, 5).map((p) => p.name).join(", ");
    findings.push({
      severity: "medium", rule: "not-verified", path,
      reason: `${hidden.length} package(s) from outside the public registry were not looked up: ${printable(names, 120)}${hidden.length > 5 ? "…" : ""}`,
    });
  }

  const unique = new Map(packages.filter((p) => p.source === "npm" && !hiddenName(p)).map((p) => [`${p.ecosystem ?? "npm"}:${p.name}@${p.version}`, p]));
  type Query = { p: Package; token?: string };
  let pending: Query[] = [...unique.values()].map((p) => ({ p }));
  const vulnerable = new Set<string>();
  try {
    for (let round = 0; pending.length > 0; round++) {
      if (round > 100) throw new Error("too many result pages");
      const batch = pending.splice(0, 1000);
      const res = await ctx.fetch(API, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ queries: batch.map(({ p, token }) => ({ package: { name: p.name, ecosystem: p.ecosystem ?? "npm" }, version: p.version, ...(token && { page_token: token }) })) }),
        signal: AbortSignal.timeout(30_000),
      });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const results = ((await res.json()) as any)?.results;
      if (!Array.isArray(results) || results.length !== batch.length) throw new Error("unexpected answer");
      for (const [i, result] of results.entries()) {
        const { p } = batch[i]!;
        for (const { id } of result?.vulns ?? []) {
          if (!String(id).startsWith("MAL-")) vulnerable.add(`${p.name}@${p.version}`);
          else findings.push({ severity: "critical", rule: "known-malware", path, reason: `${printable(p.name, 80)}@${printable(p.version, 30)} is known malware (https://osv.dev/${printable(String(id), 40)})` });
        }
        if (result?.next_page_token) pending.push({ p, token: result.next_page_token });
      }
    }
  } catch (error) {
    findings.push({ severity: "medium", rule: "not-verified", path, reason: `${LOOKUP_FAILED}: ${printable(String((error as Error).message), 100)}` });
  }
  if (vulnerable.size) {
    findings.push({ severity: "info", rule: "vulnerable", path, reason: `${vulnerable.size} package(s) have published security bugs (not malware)${packages.some((p) => p.ecosystem) ? "" : '. "bun audit" lists them'}` });
  }
  return findings;
}

export async function homeNpmrc(): Promise<string> {
  return Bun.file(`${process.env.HOME}/.npmrc`).text().catch(() => "");
}

export async function checkLockfiles(ctx: Context, lockfiles: Map<string, string>, npmrcs: string[]): Promise<Finding[]> {
  const isPrivate = privateFilter([...npmrcs, await homeNpmrc()]);
  const findings: Finding[] = [];
  for (const [path, text] of lockfiles) {
    let packages: Package[] | undefined;
    try {
      if (/(?:^|\/)go\.mod$/.test(path)) continue; // Only read alongside go.sum.
      packages = parseLockfile(path, text, lockfiles);
    } catch {
      findings.push({ severity: "medium", rule: "not-verified", path, reason: "This lockfile could not be read, so its packages were not checked" });
      continue;
    }
    if (!packages) findings.push({ severity: "info", rule: "not-scanned", path, reason: "Packages in this lockfile format are not checked here; \"sclone install\" checks them" });
    else findings.push(...(await checkOsv(ctx, packages, path, isPrivate)));
  }
  return findings;
}
