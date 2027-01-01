import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { gzipSync } from "node:zlib";
import type { Context, Finding, Origin } from "../src/types";
import { scanFile } from "../src/scan/engine";

/**
 * Imitation malware in the tests is broken up with "¦", for example "ev¦al(". The helpers remove
 * the marker just before use, so that scanning this repository reports only real problems.
 */
export const live = (sample: string) => sample.replaceAll("¦", "");

const folders: string[] = [];
export function temp(): string {
  const dir = mkdtempSync(join(tmpdir(), "sclone-test-"));
  folders.push(dir);
  return dir;
}
export const removeTemp = () => folders.splice(0).forEach((d) => rmSync(d, { recursive: true, force: true }));

export function write(dir: string, files: Record<string, string>): void {
  for (const [path, content] of Object.entries(files)) {
    mkdirSync(dirname(join(dir, path)), { recursive: true });
    if (content.startsWith("SYMLINK:")) symlinkSync(content.slice(8), join(dir, path));
    else writeFileSync(join(dir, path), live(content));
  }
}

export function git(dir: string, ...args: string[]): string {
  const r = Bun.spawnSync(["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false", "-c", "init.defaultBranch=main", ...args], { cwd: dir });
  if (r.exitCode !== 0) throw new Error(r.stderr.toString());
  return r.stdout.toString().trim();
}

export function commit(dir: string, files: Record<string, string>): string {
  write(dir, files);
  git(dir, "add", "-A", "-f");
  git(dir, "commit", "-qm", "c");
  return git(dir, "rev-parse", "HEAD");
}

export function repo(files: Record<string, string>): string {
  const dir = temp();
  git(dir, "init", "-q");
  commit(dir, files);
  return dir;
}

export interface TestContext extends Context {
  lines: string[];
  questions: number;
}

/** answer null means nobody is at the keyboard. */
export function context(answer: string | null = null, fetcher: Context["fetch"] = cleanOsv): TestContext {
  const ctx: TestContext = {
    lines: [],
    questions: 0,
    out: (l) => void ctx.lines.push(l),
    progress: () => {},
    ask: async () => (ctx.questions++, answer),
    fetch: fetcher,
    cacheDir: temp(),
    allowLocal: true,
  };
  return ctx;
}

export const cleanOsv: Context["fetch"] = async (_url, init) => {
  const { queries } = JSON.parse(String(init?.body));
  return Response.json({ results: queries.map(() => ({})) });
};

export function scanText(path: string, text: string, origin: Origin = "repo"): Finding[] {
  const bytes = new TextEncoder().encode(live(text));
  return scanFile({ path, bytes, size: bytes.length }, origin);
}
export const serious = (f: Finding[]) => f.filter((x) => x.severity !== "info");
export const rules = (f: Finding[]) => serious(f).map((x) => x.rule);

export function tgz(files: Record<string, string>): Buffer {
  const blocks: Buffer[] = [];
  for (const [path, content] of Object.entries(files)) {
    const body = Buffer.from(live(content));
    const h = Buffer.alloc(512);
    h.write(`package/${path}`, 0);
    h.write("0000644\0", 100);
    h.write("0000000\0", 108);
    h.write("0000000\0", 116);
    h.write(body.length.toString(8).padStart(11, "0") + "\0", 124);
    h.write("00000000000\0", 136);
    h.write("        ", 148);
    h.write("0", 156);
    h.write("ustar\0" + "00", 257);
    h.write(h.reduce((a, b) => a + b, 0).toString(8).padStart(6, "0") + "\0 ", 148);
    blocks.push(h, body, Buffer.alloc((512 - (body.length % 512)) % 512));
  }
  blocks.push(Buffer.alloc(1024));
  return gzipSync(Buffer.concat(blocks));
}
