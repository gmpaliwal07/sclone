import { lstatSync, readdirSync, readFileSync, readlinkSync, statSync } from "node:fs";
import { basename, join, relative, resolve } from "node:path";
import { checkLockfiles } from "../deps/osv";
import { done, needsDecision, report, title, verdict } from "../report";
import { MAX_FILE_SIZE, scanAll } from "../scan/engine";
import { printable } from "../scan/util";
import { UserError, type Context, type SourceFile } from "../types";

const SKIPPED = new Set([".git", "node_modules"]);

async function* walk(root: string, skipped: Set<string>, dir = root): AsyncGenerator<SourceFile> {
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = join(dir, entry.name);
    const path = relative(root, full);
    if (entry.isSymbolicLink()) yield { path, bytes: new Uint8Array(), size: 0, linkTarget: readlinkSync(full) };
    else if (entry.isDirectory()) {
      if (SKIPPED.has(entry.name)) skipped.add(entry.name);
      else yield* walk(root, skipped, full);
    } else if (entry.isFile()) {
      const { size } = lstatSync(full);
      yield { path, size, bytes: size > MAX_FILE_SIZE ? new Uint8Array() : readFileSync(full) };
    }
  }
}

async function* single(path: string): AsyncGenerator<SourceFile> {
  const { size } = statSync(path);
  yield { path: basename(path), size, bytes: size > MAX_FILE_SIZE ? new Uint8Array() : readFileSync(path) };
}

export async function scan(ctx: Context, path = ".", all = false): Promise<number> {
  const root = resolve(path);
  const stat = statSync(root, { throwIfNoEntry: false });
  if (!stat) throw new UserError(`Not found: ${root}`);
  const skipped = new Set<string>();
  title(ctx, `scan ${printable(root, 200)}`);
  ctx.progress("Scanning…");
  const result = await scanAll(stat.isDirectory() ? walk(root, skipped) : single(root), "repo");
  const findings = [...result.findings, ...(await checkLockfiles(ctx, result.lockfiles, result.registryConfig))];
  done(ctx, `Scanned ${result.files} files`, skipped.size ? `skipped ${[...skipped].join(" and ")}` : "");
  report(ctx, findings, all);
  verdict(ctx, findings);
  ctx.out("");
  return needsDecision(findings) ? 1 : 0;
}
