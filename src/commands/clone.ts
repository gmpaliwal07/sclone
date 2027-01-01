import { existsSync, readdirSync, renameSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { withFolder } from "../cleanup";
import { checkLockfiles, lookupFailed } from "../deps/osv";
import { checkUrl, download, git, listTree, readEntries, redact, tryGit } from "../git";
import { describeGithub } from "../github";
import { decide, done, title } from "../report";
import { scanAll } from "../scan/engine";
import { printable } from "../scan/util";
import { UserError, type Context } from "../types";

export interface CloneOptions {
  url: string;
  dir?: string;
  branch?: string;
  depth?: string;
}

function folderName(url: string): string {
  const name = url.replace(/[?#].*$/, "").replace(/\/+$/, "").replace(/\.git$/, "").split(/[/:]/).pop() ?? "";
  if (!name || name.startsWith(".") || name.startsWith("-")) throw new UserError("Please give a folder name: sclone <url> <folder>");
  return name;
}

export async function clone(ctx: Context, options: CloneOptions): Promise<number> {
  const { allowLocal } = ctx;
  checkUrl(options.url, allowLocal);
  for (const value of [options.branch, options.depth]) if (value?.startsWith("-")) throw new UserError("Option values must not start with '-'");
  const target = resolve(options.dir ?? folderName(options.url));
  if (existsSync(target) && readdirSync(target).length > 0) throw new UserError(`Folder already exists and is not empty: ${target}`);
  if (!existsSync(dirname(target))) throw new UserError(`Folder does not exist: ${dirname(target)}`);

  ctx.progress("Looking up the repository…");
  title(ctx, printable(redact(options.url).replace(/^https:\/\/|\.git$/g, ""), 200), await describeGithub(options.url));

  // Beside the target, so the final move is a rename on the same disk.
  const code = await withFolder(dirname(target), true, async (temp) => {
    const repo = join(temp, "repo");
    const extra = [...(options.branch ? ["--branch", options.branch] : []), ...(options.depth ? ["--depth", options.depth] : [])];
    await download(ctx, ["clone", "--progress", "--no-checkout", "--template=", "--no-recurse-submodules", ...extra, "--", options.url, repo]);
    done(ctx, "Downloaded", "packed data only, no files created");

    const head = await tryGit(["rev-parse", "--verify", "--quiet", "HEAD^{commit}"], { cwd: repo });
    if (head.code !== 0) {
      if ((await git(["for-each-ref", "refs/remotes"], { cwd: repo })).trim()) throw new UserError("The default branch is missing. Choose one with --branch <name>");
      ctx.out("The repository is empty.");
      renameSync(repo, target);
      return 0;
    }
    const commit = head.stdout.trim();
    const entries = await listTree(repo, commit);
    ctx.progress(`Scanning ${entries.length} files…`);
    const scan = await scanAll(readEntries(repo, entries), "repo");
    done(ctx, `Scanned ${scan.files} files`, `commit ${commit.slice(0, 10)}`);
    if (scan.lockfiles.size) ctx.progress("Checking packages…");
    const findings = [...scan.findings, ...(await checkLockfiles(ctx, scan.lockfiles, scan.registryConfig))];
    if (scan.lockfiles.size && !lookupFailed(findings)) done(ctx, "Checked packages for known malware");

    if (!(await decide(ctx, findings, "Clone"))) {
      return 1;
    }
    await git(["reset", "--hard", "--quiet", commit], { cwd: repo });
    renameSync(repo, target);
    ctx.out("");
    done(ctx, `Cloned into ${target}`);
    if (entries.some((e) => e.path.split("/").pop() === "package.json")) ctx.out('    Next: run "sclone install" there to check packages before installing them.');
    return 0;
  });
  // Printed only once the folder is really gone.
  if (code === 1) ctx.out("\n  Cancelled. The download was deleted.\n");
  return code;
}
