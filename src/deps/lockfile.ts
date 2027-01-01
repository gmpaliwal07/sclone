import { parseJsonc } from "../scan/util";
import { parsePackageList, type Ecosystem } from "./ecosystems";

export interface Package {
  /** Set for packages that are not from npm. */
  ecosystem?: Ecosystem;
  /** From a private or unknown registry, for ecosystems where the lockfile says so. */
  isPrivate?: boolean;
  name: string;
  version: string;
  /** npm: from a registry, of any language. remote: git, GitHub or a direct download. local: part of the project. */
  source: "npm" | "remote" | "local";
  /** Registry or download address when the lockfile records one. */
  url?: string;
  integrity?: string;
  /** Platform limits; packages for other systems are never installed. */
  os?: string[];
  cpu?: string[];
}

const list = (v: unknown): string[] | undefined => (typeof v === "string" ? [v] : Array.isArray(v) ? v.filter((x) => typeof x === "string") : undefined);

function dedupe(packages: Package[]): Package[] {
  const seen = new Map<string, Package>();
  for (const p of packages) seen.set(`${p.name}@${p.version}|${p.url ?? ""}|${p.integrity ?? ""}`, p);
  return [...seen.values()];
}

export function parseBunLock(text: string): Package[] {
  const json = parseJsonc(text);
  if (!json || typeof json.packages !== "object") {
    if (json?.workspaces) return [];
    throw new Error("Unrecognised bun.lock");
  }
  const out: Package[] = [];
  for (const entry of Object.values(json.packages) as any[]) {
    if (!Array.isArray(entry) || typeof entry[0] !== "string") throw new Error("Unrecognised entry in bun.lock");
    const at = entry[0].indexOf("@", 1);
    const name = entry[0].slice(0, at);
    const version = entry[0].slice(at + 1);
    const last = entry[entry.length - 1];
    const integrity = typeof last === "string" && /^sha\d+-/.test(last) ? last : undefined;
    if (/^(?:workspace|file|link|root):/.test(version)) out.push({ name, version, source: "local" });
    else if (/^\d+\.\d+\.\d+/.test(version)) {
      const info = entry.find((x) => x && typeof x === "object") ?? {};
      out.push({ name, version, source: "npm", url: (typeof entry[1] === "string" && entry[1]) || undefined, integrity, os: list(info.os), cpu: list(info.cpu) });
    } else out.push({ name, version, source: /^\.{0,2}\//.test(version) ? "local" : "remote", url: version, integrity });
  }
  return dedupe(out);
}

export function parsePackageLock(text: string): Package[] {
  const json = parseJsonc(text);
  const out: Package[] = [];
  const add = (name: string, p: any) => {
    if (!p || p.link || typeof p.version !== "string") return;
    const resolved = typeof p.resolved === "string" ? p.resolved : undefined;
    const source = resolved && !/^https?:/.test(resolved) ? (resolved.startsWith("file:") ? "local" : "remote") : "npm";
    out.push({ name, version: p.version, source, url: resolved, integrity: p.integrity, os: list(p.os), cpu: list(p.cpu) });
  };
  if (json?.packages) {
    for (const [path, p] of Object.entries(json.packages) as [string, any][]) {
      const at = path.lastIndexOf("node_modules/");
      if (at !== -1) add(typeof p?.name === "string" ? p.name : path.slice(at + 13), p);
    }
  } else if (json?.dependencies || json?.lockfileVersion) {
    const walk = (deps: any) => {
      for (const [name, p] of Object.entries(deps ?? {}) as [string, any][]) {
        add(name, p);
        walk(p?.dependencies);
      }
    };
    walk(json.dependencies);
  } else throw new Error("Unrecognised package-lock.json");
  return dedupe(out);
}

export function parseLockfile(path: string, text: string, all: Map<string, string> = new Map()): Package[] | undefined {
  const name = path.slice(path.lastIndexOf("/") + 1);
  if (name === "bun.lock") return parseBunLock(text);
  if (name === "package-lock.json" || name === "npm-shrinkwrap.json") return parsePackageLock(text);
  return parsePackageList(path, text, all);
}

export function runsHere(p: Package): boolean {
  const allowed = (limits: string[] | undefined, value: string) => {
    if (!limits?.length) return true;
    if (limits.includes("!" + value)) return false;
    const positive = limits.filter((l) => !l.startsWith("!"));
    return positive.length === 0 || positive.includes(value) || positive.includes("any");
  };
  return allowed(p.os, process.platform) && allowed(p.cpu, process.arch);
}
