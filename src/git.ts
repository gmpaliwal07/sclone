import { program, run, type RunOptions } from "./proc";
import { MAX_FILE_SIZE } from "./scan/engine";
import { printable } from "./scan/util";
import { UserError, type Context, type SourceFile } from "./types";

/** Settings that stop git from running anything supplied by a repository. */
function hardening(allowLocal = false): string[] {
  return [
    "core.hooksPath=/dev/null",
    "core.fsmonitor=false",
    "protocol.allow=never",
    "protocol.https.allow=always",
    "protocol.ssh.allow=always",
    `protocol.file.allow=${allowLocal ? "always" : "never"}`,
    "submodule.recurse=false",
    "fetch.recurseSubmodules=false",
  ].flatMap((setting) => ["-c", setting]);
}

/** LFS content would arrive after the scan, so it is never downloaded here. */
const ENV = { GIT_LFS_SKIP_SMUDGE: "1" };

export interface GitOptions extends RunOptions {
  allowLocal?: boolean;
}

export async function git(args: string[], options: GitOptions = {}): Promise<string> {
  const result = await tryGit(args, options);
  if (result.code !== 0) {
    const detail = result.stderr.trim().split("\n").map((l) => printable(l, 300)).join("\n");
    throw new UserError(`git ${args[0]} failed${detail ? `:\n${detail}` : ""}`);
  }
  return result.stdout;
}

export function tryGit(args: string[], options: GitOptions = {}) {
  return run("git", [...hardening(options.allowLocal), ...args], { ...options, env: { ...ENV, ...options.env } });
}

/** Runs a clone or fetch, showing only the percentage. Server messages are untrusted, so they are not printed raw. */
export async function download(ctx: Context, args: string[], cwd?: string): Promise<void> {
  ctx.progress("Downloading…");
  const result = await tryGit(args, {
    cwd,
    allowLocal: ctx.allowLocal,
    onStderr: (text) => {
      const percent = [...text.matchAll(/(?:Receiving objects|Resolving deltas):\s+(\d+)%/g)].pop()?.[1];
      if (percent) ctx.progress(`Downloading… ${percent}%`);
    },
  });
  if (result.code !== 0) throw connectionError("Download failed", result.stderr);
}

function connectionError(what: string, stderr: string): UserError {
  const lines = stderr.split(/[\r\n]+/).filter((l) => /^(?:fatal|error|remote|ssh|git@|Host key|Permission)/i.test(l) && !/^remote: (?:Enumerating|Counting|Compressing|Total)/.test(l));
  return new UserError(`${what}${lines.length ? ":\n" + lines.slice(-6).map((l) => "  " + printable(redact(l), 300)).join("\n") : ""}`);
}

/** What the server offers: every reference with its id, and the default branch. Downloads nothing. */
export async function listRemote(ctx: Context, url: string): Promise<{ refs: Map<string, string>; defaultBranch?: string }> {
  const result = await tryGit(["ls-remote", "--symref", "--", url], { allowLocal: ctx.allowLocal });
  if (result.code !== 0) throw connectionError("The repository could not be read", result.stderr);
  const refs = new Map<string, string>();
  let defaultBranch: string | undefined;
  for (const line of result.stdout.split("\n")) {
    const [value, name] = line.split("\t");
    if (!value || !name) continue;
    if (value.startsWith("ref: ")) {
      if (name === "HEAD") defaultBranch = value.slice(5);
    } else if (/^[0-9a-f]{40,64}$/.test(value)) refs.set(name, value);
  }
  return { refs, defaultBranch: defaultBranch && refs.has(defaultBranch) ? defaultBranch : undefined };
}

export function checkUrl(url: string, allowLocal = false): void {
  if (url.startsWith("-")) throw new UserError("The address must not start with '-'");
  if (/[\u0000-\u0020\u007f]/.test(url)) throw new UserError("The address contains spaces or control characters");
  if (/^https:\/\/[^/]/.test(url) || /^ssh:\/\/[^-/]/.test(url)) return;
  if (/^(?:[\w.][\w.-]*@)?[\w][\w.-]*:(?![:/]{2})(?!:)./.test(url)) return;
  if (allowLocal && url.startsWith("/")) return;
  throw new UserError(`Unsupported address: ${printable(redact(url))}\nUse https://…, ssh://… or git@host:owner/repo`);
}

/** Hides a password or token embedded in an address. */
export function redact(url: string): string {
  return url.replace(/(\w+:\/\/)[^/@\s]*@/g, "$1***@");
}

export interface TreeEntry {
  path: string;
  mode: string;
  sha: string;
}

const decoder = new TextDecoder();

/** Every file in a commit. */
export async function listTree(dir: string, commit: string): Promise<TreeEntry[]> {
  const out = await git(["ls-tree", "-r", "-z", "--full-tree", commit], { cwd: dir });
  return out.split("\0").filter(Boolean).map((record) => {
    const tab = record.indexOf("\t");
    const [mode, , sha] = record.slice(0, tab).split(" ");
    return { mode: mode!, sha: sha!, path: record.slice(tab + 1) };
  });
}

/** Files added or changed between two commits. */
export async function listChanges(dir: string, from: string, to: string): Promise<TreeEntry[]> {
  const out = await git(["diff", "--raw", "-z", "--no-abbrev", "--no-renames", "--no-ext-diff", "--ignore-submodules=none", "--diff-filter=d", from, to], { cwd: dir });
  const parts = out.split("\0");
  const entries: TreeEntry[] = [];
  for (let i = 0; i + 1 < parts.length; i += 2) {
    const [, mode, , sha] = parts[i]!.split(" ");
    entries.push({ mode: mode!, sha: sha!, path: parts[i + 1]! });
  }
  return entries;
}

/** Reads file contents straight from git's database, without creating them on disk. */
export async function* readEntries(dir: string, entries: TreeEntry[]): AsyncGenerator<SourceFile> {
  const blobs: TreeEntry[] = [];
  for (const entry of entries) {
    if (entry.mode === "160000") yield { path: entry.path, bytes: new Uint8Array(), size: 0, submodule: true };
    else blobs.push(entry);
  }
  if (blobs.length === 0) return;

  const sizes = await blobSizes(dir, blobs);
  const wanted: TreeEntry[] = [];
  for (const [i, entry] of blobs.entries()) {
    if (sizes[i]! > MAX_FILE_SIZE) yield { path: entry.path, bytes: new Uint8Array(), size: sizes[i]! };
    else wanted.push(entry);
  }
  if (wanted.length === 0) return;

  const reader = new ByteReader(catFile(dir, "--batch", wanted));
  for (const entry of wanted) {
    const header = decoder.decode(await reader.until(10)).split(" ");
    if (header[1] !== "blob") throw new Error(`git could not read ${printable(entry.path)}`);
    const size = Number(header[2]);
    const bytes = await reader.take(size);
    await reader.take(1);
    if (entry.mode === "120000") yield { path: entry.path, bytes, size, linkTarget: decoder.decode(bytes) };
    else yield { path: entry.path, bytes, size };
  }
}

function catFile(dir: string, mode: string, entries: TreeEntry[]): ReadableStream<Uint8Array> {
  return Bun.spawn([program("git"), ...hardening(), "cat-file", mode], {
    cwd: dir,
    stdin: new Blob([entries.map((e) => e.sha + "\n").join("")]),
    stdout: "pipe",
    stderr: "ignore",
  }).stdout;
}

async function blobSizes(dir: string, entries: TreeEntry[]): Promise<number[]> {
  const lines = (await new Response(catFile(dir, "--batch-check", entries)).text()).trimEnd().split("\n");
  const sizes = lines.map((l) => Number(l.split(" ")[2]));
  if (sizes.length !== entries.length || sizes.some(Number.isNaN)) throw new Error("git could not read every file in the commit");
  return sizes;
}

class ByteReader {
  private reader: { read(): Promise<{ done: boolean; value?: Uint8Array }> };
  private buffer: Uint8Array = new Uint8Array();
  constructor(stream: ReadableStream<Uint8Array>) {
    this.reader = stream.getReader();
  }
  private async next(): Promise<Uint8Array> {
    const { value, done } = await this.reader.read();
    if (done || !value) throw new Error("git stopped before every file was read");
    return value;
  }
  async take(size: number): Promise<Uint8Array> {
    if (this.buffer.length < size) {
      const chunks = [this.buffer];
      let total = this.buffer.length;
      while (total < size) {
        const chunk = await this.next();
        chunks.push(chunk);
        total += chunk.length;
      }
      this.buffer = Buffer.concat(chunks);
    }
    const out = this.buffer.subarray(0, size);
    this.buffer = this.buffer.subarray(size);
    return out;
  }
  /** Reads up to a byte value, which is consumed but not returned. */
  async until(byte: number): Promise<Uint8Array> {
    let at = this.buffer.indexOf(byte);
    while (at === -1) {
      this.buffer = Buffer.concat([this.buffer, await this.next()]);
      at = this.buffer.indexOf(byte);
    }
    const out = await this.take(at);
    await this.take(1);
    return out;
  }
}
