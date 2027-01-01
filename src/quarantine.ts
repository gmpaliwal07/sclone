import { copyFileSync, existsSync, mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { checkLockfiles } from "./deps/osv";
import { checkUrl, download, git, listChanges, readEntries, tryGit } from "./git";
import { decide, done } from "./report";
import { scanAll } from "./scan/engine";
import type { Context } from "./types";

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

/** Downloads one branch into a quarantine. Only the returned commit should be used from then on. */
export async function fetchQuarantined(ctx: Context, cwd: string, temp: string, remote: string, ref: string): Promise<{ quarantine: string; incoming: string }> {
  checkUrl((await git(["remote", "get-url", "--", remote], { cwd })).trim(), ctx.allowLocal);
  const quarantine = await createQuarantine(cwd, temp);
  await download(ctx, ["-c", "gc.auto=0", "-c", "maintenance.auto=false", "fetch", "--progress", "--no-tags", "--no-recurse-submodules", "--refmap=", "--", remote, `+${ref}:${INCOMING}`], quarantine);
  return { quarantine, incoming: (await git(["rev-parse", "--verify", `${INCOMING}^{commit}`], { cwd: quarantine })).trim() };
}

/** Scans what changes between two commits and asks if needed. */
export async function reviewChanges(ctx: Context, options: { repo: string; root: string; from: string; to: string; action: string }): Promise<boolean> {
  const { repo, root, from, to, action } = options;
  const entries = await listChanges(repo, from, to);
  ctx.progress(`Scanning ${entries.length} changed files…`);
  const scan = await scanAll(readEntries(repo, entries), "repo");
  // Registry settings decide which package names are private, so the current file counts too.
  const npmrc = await Bun.file(`${root}/.npmrc`).text().catch(() => "");
  const findings = [...scan.findings, ...(await checkLockfiles(ctx, scan.lockfiles, [...scan.registryConfig, npmrc]))];
  done(ctx, `Scanned ${scan.files} changed files`, `commit ${to.slice(0, 10)}`);
  return decide(ctx, findings, action);
}

/** Copies accepted commits into the project. This reads the local quarantine, not the network. */
export async function accept(cwd: string, quarantine: string, incoming: string, ref: string): Promise<void> {
  await git(["fetch", "--quiet", "--no-tags", "--no-recurse-submodules", "--update-shallow", "--", quarantine, `+${INCOMING}:${ref}`], { cwd, allowLocal: true });
  const copied = await tryGit(["rev-parse", "--verify", `${ref}^{commit}`], { cwd });
  if (copied.stdout.trim() !== incoming) throw new Error("the accepted commit could not be copied");
}
