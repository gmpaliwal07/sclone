import { tmpdir } from "node:os";
import { join } from "node:path";
import { withFolder } from "../cleanup";
import { lookupFailed } from "../deps/osv";
import { checkUrl, download, git, listRemote, redact, tryGit } from "../git";
import { describeGithub, openPullRequests, type PullRequest } from "../github";
import { done, needsDecision, report, style, summarise, title, verdict, type Checked } from "../report";
import { CommitScanner } from "../scan/refs";
import { printable } from "../scan/util";
import { UserError, type Context } from "../types";

export type Selection =
  | { kind: "one"; branch?: string }
  | { kind: "branches" }
  | { kind: "pull"; number: number }
  | { kind: "pulls" };

export interface RemoteScanOptions {
  url: string;
  select: Selection;
  /** Also show minor notes. */
  all?: boolean;
  /** Tests replace this. */
  listPulls?: (url: string) => Promise<PullRequest[]>;
}

interface Target {
  label: string;
  /** Undefined when the server does not have it. */
  ref?: string;
  /** Asked for by the user, rather than added for comparison. */
  requested: boolean;
  isDefault?: boolean;
}

const FETCH = ["-c", "gc.auto=0", "-c", "maintenance.auto=false", "fetch", "--progress", "--no-tags", "--no-recurse-submodules", "--no-write-fetch-head", "--depth=1"];
const BATCH = 100;

/** Downloads the newest commit of each target. Returns the commit ids, leaving out any that failed. */
async function fetchTargets(ctx: Context, repo: string, url: string, targets: Target[]): Promise<Map<Target, string>> {
  // Numbered local names, so that no branch name is ever used as a local path.
  const spec = (t: Target) => `+${t.ref}:refs/sclone/${targets.indexOf(t)}`;
  const available = targets.filter((t) => t.ref);
  for (let i = 0; i < available.length; i += BATCH) {
    const batch = available.slice(i, i + BATCH);
    try {
      await download(ctx, [...FETCH, "--", url, ...batch.map(spec)], repo);
    } catch (error) {
      if (available.length === 1) throw error;
      // One bad reference fails the whole batch, so try them one by one.
      for (const t of batch) await download(ctx, [...FETCH, "--", url, spec(t)], repo).catch(() => {});
    }
  }
  const commits = new Map<Target, string>();
  for (const t of available) {
    const r = await tryGit(["rev-parse", "--verify", "--quiet", `refs/sclone/${targets.indexOf(t)}^{commit}`], { cwd: repo });
    if (r.code === 0) commits.set(t, r.stdout.trim());
  }
  return commits;
}

async function chooseTargets(options: RemoteScanOptions, refs: Map<string, string>, defaultBranch: string | undefined): Promise<Target[]> {
  const { select, url } = options;
  const branch = (ref: string, requested = true): Target => ({ label: ref.slice(11), ref, requested, isDefault: ref === defaultBranch });
  if (select.kind === "one") {
    if (!select.branch) {
      if (defaultBranch) return [branch(defaultBranch)];
      if (refs.has("HEAD")) return [{ label: "HEAD", ref: "HEAD", requested: true }];
      throw new UserError("The default branch is missing. Choose one with --branch <name>");
    }
    const ref = [`refs/heads/${select.branch}`, `refs/tags/${select.branch}`].find((r) => refs.has(r));
    if (!ref) throw new UserError(`Branch not found: ${printable(select.branch)}`);
    return [{ label: select.branch, ref, requested: true }];
  }
  // The default branch is always included, to tell new problems from existing ones.
  const base = defaultBranch ? [branch(defaultBranch, select.kind === "branches")] : [];
  if (select.kind === "branches") {
    const others = [...refs.keys()].filter((r) => r.startsWith("refs/heads/") && r !== defaultBranch).sort();
    return [...base, ...others.map((r) => branch(r))];
  }
  const pulls = select.kind === "pull" ? [{ number: select.number }] : await (options.listPulls ?? openPullRequests)(url);
  return [...base, ...pulls.map((p: PullRequest): Target => ({
    label: `#${p.number}${p.title ? ` ${p.title}` : ""}${p.author ? ` (${p.author})` : ""}`,
    ref: [`refs/pull/${p.number}/head`, `refs/merge-requests/${p.number}/head`].find((r) => refs.has(r)),
    requested: true,
  }))];
}

export async function scanRemote(ctx: Context, options: RemoteScanOptions): Promise<number> {
  const { url, select } = options;
  checkUrl(url, ctx.allowLocal);
  ctx.progress("Looking up the repository…");
  title(ctx, printable(redact(url).replace(/^https:\/\/|\.git$/g, ""), 200), await describeGithub(url));

  const code = await withFolder(tmpdir(), false, async (temp) => {
    const { refs, defaultBranch } = await listRemote(ctx, url);
    if (refs.size === 0) {
      ctx.out("  The repository is empty.");
      return 0;
    }
    const targets = await chooseTargets(options, refs, defaultBranch);
    if (!targets.some((t) => t.requested)) {
      ctx.out("  There are no open pull requests.");
      return 0;
    }
    const repo = join(temp, "repo.git");
    const format = [...refs.values()][0]!.length === 64 ? "sha256" : "sha1";
    await git(["init", "--quiet", "--bare", "--template=", `--object-format=${format}`, repo]);
    const commits = await fetchTargets(ctx, repo, url, targets);
    done(ctx, "Downloaded", "packed data only, no files created");

    const scanner = new CommitScanner(ctx, repo);
    const results: Checked[] = [];
    for (const [i, t] of targets.entries()) {
      const commit = commits.get(t);
      ctx.progress(targets.length > 1 ? `Scanning ${i + 1} of ${targets.length}: ${printable(t.label, 60)}` : "Scanning…");
      const entry: Checked = { label: t.label, requested: t.requested, isDefault: t.isDefault };
      if (!commit) entry.problem = t.ref ? "could not be downloaded" : "does not exist on the server";
      else {
        try {
          entry.scan = await scanner.scan(commit);
        } catch (error) {
          if (targets.length === 1) throw error;
          entry.problem = `could not be read: ${printable(String((error as Error).message), 80)}`;
        }
      }
      results.push(entry);
    }

    const scans = results.flatMap((r) => (r.scan ? [r.scan] : []));
    if (select.kind === "one") {
      const scan = scans[0];
      if (!scan) throw new UserError("Download failed");
      done(ctx, `Scanned ${scan.files} files`, `commit ${scan.commit.slice(0, 10)}`);
      if (scan.hasLockfiles && !lookupFailed(scan.findings)) done(ctx, "Checked packages for known malware");
      report(ctx, scan.findings, options.all);
      verdict(ctx, scan.findings);
      return needsDecision(scan.findings) ? 1 : 0;
    }
    done(ctx, `Scanned ${scans.length} of ${results.length} ${select.kind === "branches" ? "branches" : "versions"}`);
    if (scans.some((s) => s.hasLockfiles) && !scans.some((s) => lookupFailed(s.findings))) done(ctx, "Checked packages for known malware");
    return summarise(ctx, results, select.kind === "branches" ? "branches" : "pull requests", options.all) ? 0 : 1;
  });
  // Printed only once the folder is really gone.
  ctx.out(style.dim("  Nothing was cloned. The download was deleted.\n"));
  return code;
}
