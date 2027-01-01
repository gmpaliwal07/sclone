import { createHash, timingSafeEqual } from "node:crypto";
import { gunzipSync } from "node:zlib";
import { MAX_FILE_SIZE, scanFile } from "../scan/engine";
import { parseJsonc, printable } from "../scan/util";
import { UserError, type Context, type Finding, type SourceFile } from "../types";
import type { Package } from "./lockfile";

const MAX_DOWNLOAD = 250 * 1024 * 1024;
const MAX_UNPACKED = 1024 * 1024 * 1024;

export function tarballUrl(p: Package): string | undefined {
  if (p.source === "npm") {
    if (p.url && /\.tgz(?:[?#]|$)/.test(p.url)) return p.url;
    const registry = (p.url ?? "https://registry.npmjs.org/").replace(/\/*$/, "/");
    const base = p.name.slice(p.name.lastIndexOf("/") + 1);
    return `${registry}${p.name}/-/${base}-${p.version.split("+")[0]}.tgz`;
  }
  const github = /^github:([\w.-]+)\/([\w.-]+)#([\w./-]+)$/.exec(p.url ?? "");
  if (github) return `https://api.github.com/repos/${github[1]}/${github[2]}/tarball/${github[3]}`;
  return p.url?.startsWith("https://") ? p.url : undefined;
}

export function verifyIntegrity(bytes: Uint8Array, integrity: string): boolean {
  const hashes = integrity.trim().split(/\s+/).map((h) => /^(sha512|sha384|sha256|sha1)-([A-Za-z0-9+/=]+)/.exec(h)).filter((h) => h !== null);
  for (const algorithm of ["sha512", "sha384", "sha256", "sha1"]) {
    const usable = hashes.filter((h) => h[1] === algorithm);
    if (usable.length === 0) continue;
    const actual = createHash(algorithm).update(bytes).digest();
    return usable.some((h) => {
      const expected = Buffer.from(h[2]!, "base64");
      return expected.length === actual.length && timingSafeEqual(expected, actual);
    });
  }
  return false;
}

/** Reads a tar archive in memory. Nothing is written to disk. */
export function* readTar(tar: Uint8Array): Generator<SourceFile> {
  const decoder = new TextDecoder();
  const field = (h: Uint8Array, at: number, length: number) => {
    const slice = h.subarray(at, at + length);
    const end = slice.indexOf(0);
    return decoder.decode(end === -1 ? slice : slice.subarray(0, end));
  };
  let longName: string | undefined;
  let longLink: string | undefined;
  let longSize: number | undefined;
  let offset = 0;
  while (offset + 512 <= tar.length) {
    const h = tar.subarray(offset, offset + 512);
    offset += 512;
    if (h.every((b) => b === 0)) continue;
    const type = String.fromCharCode(h[156]!);
    const own = h[124]! & 0x80 ? Number(Buffer.from(h.subarray(125, 136)).readBigUInt64BE(3)) : parseInt(field(h, 124, 12).trim() || "0", 8);
    const size = "LKxg".includes(type) ? own : (longSize ?? own);
    if (!Number.isSafeInteger(size) || size < 0 || offset + size > tar.length) throw new Error("damaged archive");
    const body = tar.subarray(offset, offset + size);
    offset += Math.ceil(size / 512) * 512;

    if (type === "L") longName = field(body, 0, size);
    else if (type === "K") longLink = field(body, 0, size);
    else if (type === "x") {
      let at = 0;
      while (at < body.length) {
        const space = body.indexOf(32, at);
        const length = space === -1 ? 0 : Number(decoder.decode(body.subarray(at, space)));
        if (!(length > 0)) break;
        const record = decoder.decode(body.subarray(space + 1, at + length - 1));
        if (record.startsWith("path=")) longName = record.slice(5);
        if (record.startsWith("linkpath=")) longLink = record.slice(9);
        if (record.startsWith("size=")) longSize = Number(record.slice(5));
        at += length;
      }
    } else if (type !== "g") {
      const prefix = field(h, 257, 5) === "ustar" ? field(h, 345, 155) : "";
      const full = longName ?? (prefix ? `${prefix}/${field(h, 0, 100)}` : field(h, 0, 100));
      const link = longLink ?? field(h, 157, 100);
      longName = longLink = longSize = undefined;
      const path = full.replace(/^(?:\.\/)?[^/]*\//, ""); // Drops the leading "package/" folder.
      if (type === "0" || type === "\0" || type === "7") {
        yield { path, size, bytes: size > MAX_FILE_SIZE ? new Uint8Array() : body };
      } else if (type === "2") yield { path, size: 0, bytes: new Uint8Array(), linkTarget: link };
    }
  }
}

export interface PackageResult {
  findings: Finding[];
  /** The package wants to run its own script during install. */
  hasScript: boolean;
}

const unverified = (label: string, reason: string): PackageResult => ({
  hasScript: false,
  findings: [{ severity: "medium", rule: "not-verified", path: label, reason }],
});

export async function scanPackage(ctx: Context, p: Package): Promise<PackageResult> {
  const label = printable(`${p.name}@${p.version}`, 120);
  const url = tarballUrl(p);
  if (!url || !url.startsWith("https://")) return unverified(label, "This package source cannot be downloaded for scanning");
  if (!p.integrity) return unverified(label, "The lockfile has no checksum, so the installed code cannot be tied to the scanned code");

  let bytes: Uint8Array;
  try {
    const res = await ctx.fetch(url, { signal: AbortSignal.timeout(180_000) });
    if (!res.ok) return unverified(label, `Download failed (HTTP ${res.status}), so it was not scanned`);
    if (Number(res.headers.get("content-length") ?? 0) > MAX_DOWNLOAD) return unverified(label, "Too large to scan");
    bytes = new Uint8Array(await res.arrayBuffer());
  } catch {
    return unverified(label, "Download failed, so it was not scanned");
  }
  if (!verifyIntegrity(bytes, p.integrity)) throw new UserError(`Checksum mismatch for ${label}. The download is not what the lockfile expects, so nothing was installed.`);

  const findings: Finding[] = [];
  let hasScript = false;
  try {
    const tar = bytes[0] === 0x1f && bytes[1] === 0x8b ? gunzipSync(bytes, { maxOutputLength: MAX_UNPACKED }) : bytes;
    for (const file of readTar(tar)) {
      if (file.path === "package.json") {
        const scripts = parseJsonc(new TextDecoder().decode(file.bytes))?.scripts ?? {};
        hasScript ||= ["preinstall", "install", "postinstall"].some((s) => s in scripts);
      }
      if (file.path === "binding.gyp") hasScript = true;
      for (const f of scanFile(file, "package")) findings.push({ ...f, path: `${label} › ${f.path}` });
    }
  } catch (error) {
    return unverified(label, `The archive could not be read: ${printable(String((error as Error).message), 80)}`);
  }
  return { findings, hasScript };
}
