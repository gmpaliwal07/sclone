import { copyFileSync, existsSync, mkdirSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { withFolder } from "../cleanup";
import { checkLockfiles } from "../deps/osv";
import { checkUrl, download, git, listChanges, readEntries, tryGit } from "../git";
import { decide, done, title } from "../report";
import { scanAll } from "../scan/engine";
import { printable } from "../scan/util";
import { UserError, type Context } from "../types";

const INCOMING = "refs/sclone/incoming";
/** Connection settings from the project that the download may need. Everything else is left out. */
const CONNECTION = /^(?:remote\..+\.(?:url|proxy|proxyauthmethod|vcs)|url\..+|credential\..+|https?\..+|core\.sshcommand|ssh\..+)$/;

/**
 * Creates an empty repository that can read the project's commits but stores new
 * ones in its own folder. Deleting it removes every trace of a rejected download.
 */
async function createQuarantine(cwd: string, temp: string): Promise<string> {
  const quarantine = join(temp, "incoming.git");
  const ask = async (...args: string[]) => (await git(["rev-parse", "--path-format=absolute", ...args], { cwd })).trim();
  const common = await ask("--git-common-dir");
  await git(["init", "--quiet", "--bare", "--template=", `--object-format=${await ask("--show-object-format")}`, quarantine]);
  mkdirSync(join(quarantine, "objects", "info"), { recursive: true });
  writeFileSync(join(quarantine, "objects", "info", "alternates"), (await ask("--git-path", "objects")) + "\n");
  if (existsSync(join(common, "shallow"))) copyFileSync(join(common, "shallow"), join(quarantine, "shallow"));

  const settings = await git(["config", "--local", "--includes", "--list", "-z"], { cwd });
  for (const setting of settings.split("\0")) {
    const newline = setting.indexOf("\n");
    const key = setting.slice(0, newline);
    if (newline > 0 && CONNECTION.test(key)) await git(["config", "--file", join(quarantine, "config"), "--add", key, setting.slice(newline + 1)]);
  }
  return quarantine;
}

export async function pull(ctx: Context, cwd = process.cwd()): Promise<number> {
  const { allowLocal } = ctx;
  const value = async (args: string[]) => {
    const r = await tryGit(args, { cwd });
    return r.code === 0 ? r.stdout.trim() : undefined;
  };
  const root = await value(["rev-parse", "--show-toplevel"]);
  if (!root) throw new UserError("This is not a git repository");
  const branch = await value(["symbolic-ref", "--short", "--quiet", "HEAD"]);
  if (!branch) throw new UserError("No branch is checked out");
  const remote = await value(["config", "--get", `branch.${branch}.remote`]);
  const upstream = await value(["rev-parse", "--symbolic-full-name", "@{upstream}"]);
  if (!remote || !upstream) throw new UserError(`Branch "${printable(branch)}" does not follow a remote branch`);
  if (remote === ".") throw new UserError("This branch follows a local branch, so there is nothing to download");
  checkUrl(await git(["remote", "get-url", "--", remote], { cwd }).then((s) => s.trim()), allowLocal);

  const head = await value(["rev-parse", "--verify", "HEAD^{commit}"]);
  if (!head) throw new UserError("This branch has no commits yet");
  const remoteBranch = await value(["config", "--get", `branch.${branch}.merge`]);
  if (!remoteBranch?.startsWith("refs/")) throw new UserError(`Branch "${printable(branch)}" does not follow a remote branch`);

  title(ctx, `pull ${printable(branch)}`);
  const commit = await withFolder(tmpdir(), false, async (temp) => {
    const quarantine = await createQuarantine(cwd, temp);
    await download(ctx, ["-c", "gc.auto=0", "-c", "maintenance.auto=false", "fetch", "--progress", "--no-tags", "--no-recurse-submodules", "--refmap=", "--", remote, `+${remoteBranch}:${INCOMING}`], quarantine);

    // From here on only this commit is used, so what is merged is what was scanned.
    const incoming = (await git(["rev-parse", "--verify", `${INCOMING}^{commit}`], { cwd: quarantine })).trim();
    if ((await tryGit(["merge-base", "--is-ancestor", incoming, head], { cwd: quarantine })).code === 0) {
      done(ctx, "Already up to date");
      return "";
    }
    const shared = await tryGit(["merge-base", head, incoming], { cwd: quarantine });
    const base = shared.code === 0 ? shared.stdout.trim() : (await git(["hash-object", "-t", "tree", "/dev/null"], { cwd })).trim();
    const entries = await listChanges(quarantine, base, incoming);
    done(ctx, "Downloaded", "kept outside your project until you accept it");
    ctx.progress(`Scanning ${entries.length} changed files…`);
    const scan = await scanAll(readEntries(quarantine, entries), "repo");
    // Registry settings decide which package names are private, so the current file counts too.
    const npmrc = await Bun.file(`${root}/.npmrc`).text().catch(() => "");
    const findings = [...scan.findings, ...(await checkLockfiles(ctx, scan.lockfiles, [...scan.registryConfig, npmrc]))];
    done(ctx, `Scanned ${scan.files} changed files`, `commit ${incoming.slice(0, 10)}`);

    if (!(await decide(ctx, findings, "Merge"))) return undefined;
    // Accepted: copy the scanned commits into the project. This reads the local quarantine, not the network.
    await git(["fetch", "--quiet", "--no-tags", "--no-recurse-submodules", "--update-shallow", "--", quarantine, `+${INCOMING}:${upstream}`], { cwd, allowLocal: true });
    if ((await value(["rev-parse", "--verify", `${upstream}^{commit}`])) !== incoming) throw new Error("the accepted commit could not be copied");
    return incoming;
  });
  if (commit === "") return 0;
  if (commit === undefined) {
    ctx.out("\n  Cancelled. Your project was not changed and the download was deleted.\n");
    return 1;
  }

  const rebase = (await value(["config", "--get", `branch.${branch}.rebase`])) ?? (await value(["config", "--get", "pull.rebase"])) ?? "false";
  const ffOnly = (await value(["config", "--get", "pull.ff"])) === "only";
  const merging = /^(?:false|no|off|0)$/i.test(rebase);
  const args = merging ? ["merge", "--no-edit", ...(ffOnly ? ["--ff-only"] : []), commit] : ["rebase", commit];
  const merged = await tryGit(args, { cwd, show: true });
  if (merged.code !== 0) throw new UserError(`git ${args[0]} did not finish. Follow git's message above to continue`);
  return 0;
}
