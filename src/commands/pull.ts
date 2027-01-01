import { tmpdir } from "node:os";
import { withFolder } from "../cleanup";
import { git, tryGit } from "../git";
import { accept, fetchQuarantined, reviewChanges } from "../quarantine";
import { done, title } from "../report";
import { printable } from "../scan/util";
import { UserError, type Context } from "../types";

export async function pull(ctx: Context, cwd = process.cwd()): Promise<number> {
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

  const head = await value(["rev-parse", "--verify", "HEAD^{commit}"]);
  if (!head) throw new UserError("This branch has no commits yet");
  const remoteBranch = await value(["config", "--get", `branch.${branch}.merge`]);
  if (!remoteBranch?.startsWith("refs/")) throw new UserError(`Branch "${printable(branch)}" does not follow a remote branch`);

  title(ctx, `pull ${printable(branch)}`);
  const commit = await withFolder(tmpdir(), false, async (temp) => {
    const { quarantine, incoming } = await fetchQuarantined(ctx, cwd, temp, remote, remoteBranch);
    if ((await tryGit(["merge-base", "--is-ancestor", incoming, head], { cwd: quarantine })).code === 0) {
      done(ctx, "Already up to date");
      return "";
    }
    const shared = await tryGit(["merge-base", head, incoming], { cwd: quarantine });
    const from = shared.code === 0 ? shared.stdout.trim() : (await git(["hash-object", "-t", "tree", "/dev/null"], { cwd })).trim();
    done(ctx, "Downloaded", "kept outside your project until you accept it");
    if (!(await reviewChanges(ctx, { repo: quarantine, root, from, to: incoming, action: "Merge" }))) return undefined;
    await accept(cwd, quarantine, incoming, upstream);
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
