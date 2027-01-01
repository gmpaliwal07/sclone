import { copyFileSync, existsSync, lstatSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, relative, resolve } from "node:path";
import { onInterrupt, withFolder } from "../cleanup";
import { parseBunLock, runsHere, type Package } from "../deps/lockfile";
import { checkOsv, homeNpmrc, lookupFailed, privateFilter } from "../deps/osv";
import { scanPackage } from "../deps/tarball";
import { run } from "../proc";
import { decide, done, title } from "../report";
import { RULES_VERSION, scanFile } from "../scan/engine";
import { customRegistries } from "../scan/rules/dependencies";
import { parseJsonc, parseToml, printable } from "../scan/util";
import { UserError, type Context, type Finding } from "../types";

export interface InstallOptions {
  /** Packages to add; empty for a plain install. */
  packages: string[];
  /** Flags passed on to "bun add". */
  flags: string[];
  allowScripts: boolean;
}

const LOCKFILES = ["bun.lock", "bun.lockb", "package-lock.json", "yarn.lock", "pnpm-lock.yaml"];

const readJson = (path: string) => {
  try {
    return parseJsonc(readFileSync(path, "utf8"));
  } catch {
    throw new UserError(`Could not read ${path}`);
  }
};

function workspacePatterns(manifest: any): string[] {
  const w = manifest?.workspaces;
  return (Array.isArray(w) ? w : Array.isArray(w?.packages) ? w.packages : []).filter((x: unknown) => typeof x === "string");
}

function workspaceManifests(root: string, manifest: any): string[] {
  const paths = new Set<string>();
  for (const raw of workspacePatterns(manifest)) {
    const negated = raw.startsWith("!");
    const pattern = raw.replace(/^!/, "").replace(/^\.\//, "").replace(/\/+$/, "");
    for (const path of new Bun.Glob(`${pattern}/package.json`).scanSync({ cwd: root, dot: true, followSymlinks: false })) {
      if (path.split("/").includes("node_modules") || path.startsWith("..")) continue;
      if (negated) paths.delete(path);
      else paths.add(path);
    }
  }
  return [...paths];
}

function findProject(cwd: string): { root: string; member: string } {
  let nearest: string | undefined;
  for (let dir = cwd; ; dir = dirname(dir)) {
    if (existsSync(join(dir, "package.json"))) {
      nearest ??= dir;
      const inside = relative(dir, nearest);
      if (inside && workspaceManifests(dir, readJson(join(dir, "package.json"))).includes(join(inside, "package.json"))) return { root: dir, member: inside };
    }
    if (dirname(dir) === dir) break;
  }
  if (!nearest) throw new UserError("No package.json found here");
  return { root: nearest, member: "" };
}

/** Local folders and patches that Bun needs in order to resolve versions. */
function localFiles(root: string, manifests: string[]): string[] {
  const out: string[] = [];
  for (const path of manifests) {
    const json = readJson(join(root, path));
    for (const patch of Object.values(json?.patchedDependencies ?? {})) if (typeof patch === "string") out.push(patch);
    for (const field of ["dependencies", "devDependencies", "optionalDependencies"]) {
      for (const spec of Object.values(json?.[field] ?? {})) {
        if (typeof spec !== "string" || !spec.startsWith("file:")) continue;
        const local = join(dirname(path), spec.slice(5));
        out.push(/\.(?:tgz|tar\.gz)$/.test(local) ? local : join(local, "package.json"));
      }
    }
  }
  return out;
}

function copyInto(root: string, temp: string, path: string): void {
  const from = resolve(root, path);
  if (relative(root, from).startsWith("..")) throw new UserError(`This project refers to a file outside its folder, which is not supported: ${printable(path)}`);
  if (!existsSync(from)) return;
  if (!lstatSync(from).isFile()) throw new UserError(`Expected a regular file: ${from}`);
  mkdirSync(dirname(join(temp, path)), { recursive: true });
  copyFileSync(from, join(temp, path));
}

/**
 * Keeps only harmless settings from the project's bunfig.toml. Preloads and custom
 * scanners run code, and a changed registry needs the user's agreement first.
 */
function safeBunfig(root: string): { toml: string; findings: Finding[] } {
  const path = join(root, "bunfig.toml");
  if (!existsSync(path)) return { toml: "", findings: [] };
  let install: any;
  try {
    install = parseToml(readFileSync(path, "utf8"))?.install ?? {};
  } catch {
    throw new UserError("bunfig.toml could not be read");
  }
  const lines = ["[install]"];
  for (const key of ["linker", "exact", "optional", "dev", "peer", "minimumReleaseAge"]) {
    if (["string", "boolean", "number"].includes(typeof install[key])) lines.push(`${key} = ${JSON.stringify(install[key])}`);
  }
  const findings: Finding[] = [];
  const addRegistry = (key: string, value: any) => {
    const url = typeof value === "string" ? value : value?.url;
    if (typeof url !== "string") return;
    if (!/^https:\/\/registry\.npmjs\.org\/?$/.test(url)) findings.push({ severity: "medium", rule: "custom-registry", path: "bunfig.toml", reason: `Downloads packages from ${printable(url, 80)}` });
    const fields = typeof value === "string" ? { url } : value;
    const inline = Object.entries(fields).filter(([k, v]) => /^\w+$/.test(k) && typeof v === "string").map(([k, v]) => `${k} = ${JSON.stringify(v)}`);
    lines.push(`${key} = { ${inline.join(", ")} }`);
  };
  if (install.registry) addRegistry("registry", install.registry);
  const scopes = Object.entries(install.scopes ?? {});
  if (scopes.length) lines.push("[install.scopes]");
  for (const [scope, value] of scopes) addRegistry(JSON.stringify(scope), value);
  return { toml: lines.join("\n") + "\n", findings };
}

type Remembered = Record<string, { hasScript: boolean }>;

/** Remembers packages by checksum once they were clean or accepted, so they are not scanned again. */
class Memory {
  private path: string;
  private data: Remembered = {};
  constructor(dir: string) {
    mkdirSync(dir, { recursive: true, mode: 0o700 });
    this.path = join(dir, `packages-v${RULES_VERSION}.json`);
    try {
      this.data = JSON.parse(readFileSync(this.path, "utf8"));
    } catch {}
  }
  get(p: Package) {
    return p.integrity && Object.hasOwn(this.data, p.integrity) ? this.data[p.integrity] : undefined;
  }
  add(items: Remembered) {
    Object.assign(this.data, items);
    writeFileSync(this.path, JSON.stringify(this.data), { mode: 0o600 });
  }
}

async function inParallel<T>(items: T[], limit: number, task: (item: T) => Promise<void>): Promise<void> {
  let next = 0;
  await Promise.all(Array.from({ length: limit }, async () => {
    while (next < items.length) await task(items[next++]!);
  }));
}

export async function install(ctx: Context, options: InstallOptions, cwd = process.cwd()): Promise<number> {
  for (const p of options.packages) {
    if (p.startsWith("-")) throw new UserError(`Unsupported option: ${printable(p)}`);
    if (/^(?:\.|\/|~|file:|link:)/.test(p)) throw new UserError("Adding local folders or files is not supported");
  }
  const { root, member } = findProject(cwd);
  const manifest = readJson(join(root, "package.json"));
  const manifests = ["package.json", ...workspaceManifests(root, manifest)];
  const inputs = [...manifests, ...LOCKFILES, "pnpm-workspace.yaml"];

  title(ctx, options.packages.length ? `add ${options.packages.map((p) => printable(p, 80)).join(" ")}` : "install", root);

  // Settings that redirect downloads could also send login tokens elsewhere, so ask before using them.
  const bunfig = safeBunfig(root);
  const npmrc = existsSync(join(root, ".npmrc")) ? readFileSync(join(root, ".npmrc"), "utf8") : "";
  const registries = customRegistries(npmrc);
  const before: Finding[] = [...bunfig.findings, ...registries.map((url): Finding => ({ severity: "medium", rule: "custom-registry", path: ".npmrc", reason: `Downloads packages from ${printable(url, 80)}` }))];
  if (before.length && !(await decide(ctx, before, "Use these registries"))) return 1;

  return withFolder(tmpdir(), false, async (temp) => {
    const work = join(temp, "work");
    mkdirSync(work);
    const config = join(temp, "bunfig.toml");
    writeFileSync(config, bunfig.toml);
    for (const path of [...inputs, ...localFiles(root, manifests), ...(registries.length ? [".npmrc"] : [])]) copyInto(root, work, path);
    const original = new Map(inputs.map((path) => [path, existsSync(join(root, path)) ? readFileSync(join(root, path)) : undefined]));

    ctx.progress("Working out which packages are needed…");
    // Bun unpacks GitHub and direct-download packages while resolving, so give it a cache that is deleted afterwards.
    const cache = join(temp, "cache");
    const verb = options.packages.length ? ["add", ...options.flags] : ["install"];
    const resolved = await run("bun", [...verb, `--config=${config}`, `--cache-dir=${cache}`, "--lockfile-only", "--save-text-lockfile", "--ignore-scripts", ...options.packages], { cwd: join(work, member), env: { BUN_INSTALL_CACHE_DIR: cache } });
    if (resolved.code !== 0) throw new UserError(`Bun could not resolve the packages:\n${resolved.stderr.trim().split("\n").slice(-8).map((l) => printable(l, 300)).join("\n")}`);

    const lockPath = join(work, "bun.lock");
    const packages = existsSync(lockPath) ? parseBunLock(readFileSync(lockPath, "utf8")) : [];
    done(ctx, `Found ${packages.length} packages`);
    ctx.progress("Looking up known malware…");
    const findings: Finding[] = [];
    for (const path of manifests) {
      const bytes = readFileSync(join(work, path));
      findings.push(...scanFile({ path, bytes, size: bytes.length }, "repo"));
    }
    const scopeLines = Object.keys(existsSync(join(root, "bunfig.toml")) ? (parseToml(bunfig.toml)?.install?.scopes ?? {}) : {}).map((s) => `@${s.replace(/^@/, "")}:registry=custom`);
    const isPrivate = privateFilter([npmrc, await homeNpmrc(), ...scopeLines, bunfig.findings.length && parseToml(bunfig.toml)?.install?.registry ? "registry=custom" : ""]);
    findings.push(...(await checkOsv(ctx, packages, "bun.lock", isPrivate)));
    if (!lookupFailed(findings)) done(ctx, "Checked packages for known malware");

    const memory = new Memory(ctx.cacheDir);
    const remote = packages.filter((p) => p.source !== "local");
    const local = packages.filter((p) => p.source === "local" && !p.version.startsWith("workspace:"));
    if (local.length) findings.push({ severity: "info", rule: "not-scanned", path: "bun.lock", reason: `${local.length} local package(s): use "sclone scan" on their folders` });
    const here = remote.filter(runsHere);
    const fresh = here.filter((p) => !memory.get(p));
    let finished = 0;
    ctx.progress(`Scanning packages… 0/${fresh.length}`);
    const scanned: Remembered = {};
    const withScripts = here.filter((p) => memory.get(p)?.hasScript).map((p) => p.name);
    await inParallel(fresh, 16, async (p) => {
      const result = await scanPackage(ctx, p);
      findings.push(...result.findings);
      ctx.progress(`Scanning packages… ${++finished}/${fresh.length}`);
      if (result.hasScript) withScripts.push(p.name);
      if (p.integrity && !result.findings.some((f) => f.rule === "not-verified")) scanned[p.integrity] = { hasScript: result.hasScript };
    });

    done(ctx, `Scanned ${fresh.length} packages`, `${here.length - fresh.length} checked earlier, ${remote.length - here.length} for other systems`);

    if (!(await decide(ctx, findings, "Install"))) {
      ctx.out("\n  Cancelled. Your project was not changed.");
      return 1;
    }
    memory.add(scanned);
    ctx.out("");

    for (const [path, content] of original) {
      const now = existsSync(join(root, path)) ? readFileSync(join(root, path)) : undefined;
      if (content === undefined ? now !== undefined : !now?.equals(content)) throw new UserError(`${path} changed during the check. Please run this again`);
    }
    const outputs = [...manifests, "bun.lock"];
    const restore = () => {
      for (const path of outputs) {
        const content = original.get(path);
        if (content) writeFileSync(join(root, path), content);
        else rmSync(join(root, path), { force: true });
      }
    };
    const stopWatching = onInterrupt(restore);
    try {
      for (const path of outputs) if (existsSync(join(work, path))) copyFileSync(join(work, path), join(root, path));
      const installed = await run("bun", ["install", `--config=${config}`, "--frozen-lockfile", ...(options.allowScripts ? [] : ["--ignore-scripts"])], { cwd: root, show: true });
      if (installed.code !== 0) throw new UserError("bun install failed. package.json and bun.lock were restored");
    } catch (error) {
      restore();
      throw error;
    } finally {
      stopWatching();
    }

    const skipped = [...new Set(withScripts)].sort();
    const own = ["preinstall", "install", "postinstall", "prepare"].filter((s) => manifest?.scripts?.[s]);
    if (!options.allowScripts && (skipped.length || own.length)) {
      if (skipped.length) ctx.out(`\n  Install scripts were skipped for: ${skipped.map((s) => printable(s, 60)).join(", ")}`);
      if (own.length) ctx.out(`  This project's own scripts were skipped: ${own.join(", ")}`);
      ctx.out("  If something does not work without them, repeat with --allow-scripts.");
    }
    return 0;
  });
}
