import { tmpdir } from "node:os";
import { withFolder } from "../cleanup";
import { git, tryGit } from "../git";
import { accept, fetchQuarantined, reviewChanges } from "../quarantine";
import { done, title } from "../report";
import { printable } from "../scan/util";
import { UserError, type Context } from "../types";

export async function switchBranch(ctx: Context, branch: string, cwd = process.cwd()): Promise<number> {
  const value = async (args: string[]) => {
    const r = await tryGit(args, { cwd });
    return r.code === 0 ? r.stdout.trim() : undefined;
  };
  const shown = printable(branch, 100);
  if (branch.startsWith("-") || (await tryGit(["check-ref-format", `refs/heads/${branch}`])).code !== 0) throw new UserError(`Not a valid branch name: ${shown}`);
  const root = await value(["rev-parse", "--show-toplevel"]);
  if (!root) throw new UserError("This is not a git repository");
  const head = await value(["rev-parse", "--verify", "HEAD^{commit}"]);
  if (!head) throw new UserError("This project has no commits yet");

  title(ctx, `switch ${shown}`);
  if ((await value(["symbolic-ref", "--short", "--quiet", "HEAD"])) === branch) {
    done(ctx, `Already on ${shown}`);
    return 0;
  }

  const local = await value(["rev-parse", "--verify", "--quiet", `refs/heads/${branch}^{commit}`]);
  if (local) {
    if (!(await reviewChanges(ctx, { repo: cwd, root, from: head, to: local, action: "Switch" }))) return cancelled(ctx);
    await finish(ctx, cwd, ["switch", "--no-guess", branch], shown);
    if (await value(["config", "--get", `branch.${branch}.remote`])) ctx.out('    Next: run "sclone pull" to get the newest changes.');
    return 0;
  }

  const remotes = (await git(["remote"], { cwd })).split("\n").filter(Boolean);
  const remote = remotes.includes("origin") ? "origin" : remotes.length === 1 ? remotes[0]! : undefined;
  if (!remote) throw new UserError(`There is no local branch "${shown}", and no single remote to get it from`);

  const accepted = await withFolder(tmpdir(), false, async (temp) => {
    const { quarantine, incoming } = await fetchQuarantined(ctx, cwd, temp, remote, `refs/heads/${branch}`).catch((error) => {
      throw /couldn't find remote ref/.test(String(error)) ? new UserError(`There is no branch "${shown}" here or on ${printable(remote)}`) : error;
    });
    done(ctx, "Downloaded", "kept outside your project until you accept it");
    if (!(await reviewChanges(ctx, { repo: quarantine, root, from: head, to: incoming, action: "Switch" }))) return undefined;
    await accept(cwd, quarantine, incoming, `refs/remotes/${remote}/${branch}`);
    return incoming;
  });
  if (!accepted) return cancelled(ctx);

  await finish(ctx, cwd, ["switch", "--no-track", "-c", branch, accepted], shown);
  await git(["config", `branch.${branch}.remote`, remote], { cwd });
  await git(["config", `branch.${branch}.merge`, `refs/heads/${branch}`], { cwd });
  // A shallow clone follows only its first branch, so later pulls would not find this one.
  if ((await value(["rev-parse", "--verify", "--quiet", "@{upstream}"])) === undefined) await git(["remote", "set-branches", "--add", remote, branch], { cwd });
  return 0;
}

async function finish(ctx: Context, cwd: string, args: string[], shown: string): Promise<void> {
  const r = await tryGit(args, { cwd });
  if (r.code !== 0) throw new UserError(`git could not switch, so nothing in your files changed:\n${r.stderr.trim().split("\n").map((l) => "  " + printable(l, 300)).join("\n")}`);
  ctx.out("");
  done(ctx, `Switched to ${shown}`);
}

function cancelled(ctx: Context): number {
  ctx.out("\n  Cancelled. You are still on the same branch.\n");
  return 1;
}
