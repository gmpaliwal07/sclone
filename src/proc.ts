import { realpathSync } from "node:fs";
import { sep } from "node:path";
import { UserError } from "./types";

const resolved = new Map<string, string>();

/** Finds a program on PATH, refusing one that lives inside the (untrusted) current folder. */
export function program(name: string): string {
  const known = resolved.get(name);
  if (known) return known;
  const path = Bun.which(name);
  if (!path) throw new UserError(`"${name}" is not installed or not in PATH`);
  const cwd = realpathSync(process.cwd());
  if (cwd !== "/" && cwd !== process.env.HOME && realpathSync(path).startsWith(cwd + sep)) {
    throw new UserError(`Refusing to run "${name}" from inside the current folder: ${path}`);
  }
  resolved.set(name, path);
  return path;
}

export interface RunOptions {
  cwd?: string;
  env?: Record<string, string>;
  /** Show the program's output to the user instead of capturing it. */
  show?: boolean;
  /** Receives error output as it arrives, for progress display. */
  onStderr?: (text: string) => void;
}

export async function run(name: string, args: string[], options: RunOptions = {}): Promise<{ code: number; stdout: string; stderr: string }> {
  const proc = Bun.spawn([program(name), ...args], {
    cwd: options.cwd,
    env: { ...process.env, ...options.env },
    stdin: "inherit",
    stdout: options.show ? "inherit" : "pipe",
    stderr: options.show ? "inherit" : "pipe",
  });
  const read = (s: unknown) => (s instanceof ReadableStream ? new Response(s).text() : Promise.resolve(""));
  const readErrors = async () => {
    if (!options.onStderr || !(proc.stderr instanceof ReadableStream)) return read(proc.stderr);
    const decoder = new TextDecoder();
    let all = "";
    for await (const chunk of proc.stderr as unknown as AsyncIterable<Uint8Array>) {
      const text = decoder.decode(chunk, { stream: true });
      all = (all + text).slice(-20_000);
      options.onStderr(text);
    }
    return all;
  };
  const [stdout, stderr, code] = await Promise.all([read(proc.stdout), readErrors(), proc.exited]);
  return { code, stdout, stderr };
}
