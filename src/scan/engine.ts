import type { Finding, Origin, SourceFile, TextFile } from "../types";
import { isPackageList } from "../deps/ecosystems";
import { autorun } from "./rules/autorun";
import { behaviour } from "./rules/behaviour";
import { configFiles, isExecutableConfig } from "./rules/config-files";
import { dependencies } from "./rules/dependencies";
import { disguised, symlink } from "./rules/disguised";
import { obfuscation } from "./rules/obfuscation";
import { otherLanguages } from "./rules/other-languages";

/** Increase whenever rules change, so remembered package results are discarded. */
export const RULES_VERSION = 4;
export const MAX_FILE_SIZE = 20 * 1024 * 1024;

const CODE = new Set("js cjs mjs jsx ts cts mts tsx vue svelte astro".split(" "));
const TEXT_RULES = [obfuscation, behaviour, configFiles, autorun, dependencies, otherLanguages];

function isBinary(bytes: Uint8Array): boolean {
  return bytes.subarray(0, 8000).includes(0);
}

function isMinified(text: string): boolean {
  let lines = 1;
  let start = 0;
  for (let i = text.indexOf("\n"); i !== -1; i = text.indexOf("\n", start)) {
    if (i - start > 5000) return true;
    lines++;
    start = i + 1;
  }
  return text.length - start > 5000 || (text.length > 2000 && text.length / lines > 400);
}

export function scanFile(file: SourceFile, origin: Origin): Finding[] {
  if (file.submodule) return [{ severity: "info", rule: "not-scanned", path: file.path, reason: "Submodule: not downloaded and not scanned" }];
  if (file.linkTarget !== undefined) return symlink(file);

  const name = file.path.slice(file.path.lastIndexOf("/") + 1).toLowerCase();
  const dot = name.lastIndexOf(".");
  const ext = dot > 0 ? name.slice(dot + 1) : "";
  if (file.bytes.length < file.size) {
    const executable = CODE.has(ext) || ext === "";
    return [{ severity: executable ? "medium" : "info", rule: "not-scanned", path: file.path, reason: `Too large to scan (${Math.round(file.size / 1048576)} MB)` }];
  }

  const binary = isBinary(file.bytes);
  const out = disguised(file, ext, binary, origin);
  // A NUL byte does not stop a script from running, so script files are always read as text.
  if (binary && !CODE.has(ext)) return out;

  const text = new TextDecoder().decode(file.bytes);
  if (text.startsWith("version https://git-lfs.github.com/spec/")) {
    return [{ severity: "info", rule: "not-scanned", path: file.path, reason: "Git LFS file: content not downloaded and not scanned" }];
  }
  const isCode = CODE.has(ext) || /^#!.{0,60}\b(?:node|bun|deno)\b/.test(text);
  // Minified code is normal in published packages and vendored files, but never in a config file.
  const textFile: TextFile = { path: file.path, name, ext, text, origin, isCode, isMinified: isMinified(text) };
  for (const rule of TEXT_RULES) out.push(...rule(textFile));
  // Each is suspicious alone. Together they have no innocent explanation.
  const obfuscated = out.find((f) => f.rule === "obfuscated-js" || f.rule === "global-loader");
  const hidden = out.some((f) => f.rule === "hidden-by-whitespace");
  if (obfuscated && (hidden || (origin === "repo" && isExecutableConfig(name)))) {
    out.push({
      ...obfuscated, severity: "critical", rule: "hidden-loader",
      reason: hidden ? "Scrambled code is hidden off-screen, a common way to plant malware" : "Scrambled code in a config file that runs on every build, a common way to plant malware",
    });
  }
  return out;
}

export interface ScanResult {
  files: number;
  findings: Finding[];
  /** Lockfile contents by path, kept for the dependency check. */
  lockfiles: Map<string, string>;
  registryConfig: string[];
}

const LOCKFILES = new Set(["bun.lock", "bun.lockb", "package-lock.json", "npm-shrinkwrap.json"]);

export interface Inspected {
  findings: Finding[];
  lockfile?: string;
  npmrc?: string;
}

export function inspect(file: SourceFile, origin: Origin): Inspected {
  const result: Inspected = { findings: scanFile(file, origin) };
  const name = file.path.slice(file.path.lastIndexOf("/") + 1);
  const readable = file.linkTarget === undefined && !file.submodule && file.bytes.length === file.size;
  if (LOCKFILES.has(name) || (readable && isPackageList(file.path))) result.lockfile = name === "bun.lockb" ? "" : new TextDecoder().decode(file.bytes);
  if (name === ".npmrc") result.npmrc = new TextDecoder().decode(file.bytes);
  return result;
}

export async function scanAll(files: AsyncIterable<SourceFile>, origin: Origin): Promise<ScanResult> {
  const result: ScanResult = { files: 0, findings: [], lockfiles: new Map(), registryConfig: [] };
  for await (const file of files) {
    const { findings, lockfile, npmrc } = inspect(file, origin);
    result.files++;
    result.findings.push(...findings);
    if (lockfile !== undefined) result.lockfiles.set(file.path, lockfile);
    if (npmrc !== undefined) result.registryConfig.push(npmrc);
  }
  return result;
}
