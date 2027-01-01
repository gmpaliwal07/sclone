import { checkLockfiles } from "../deps/osv";
import { listTree, readEntries, type TreeEntry } from "../git";
import type { Context, Finding } from "../types";
import { inspect, type Inspected } from "./engine";

export interface CommitScan {
  commit: string;
  files: number;
  hasLockfiles: boolean;
  findings: Finding[];
}

/**
 * Scans several commits of one repository. Branches are mostly identical, so each
 * file version is inspected once and each package list is looked up once.
 */
export class CommitScanner {
  private files = new Map<string, Inspected>();
  private packages = new Map<string, Finding[]>();
  constructor(private ctx: Context, private repo: string) {}

  async scan(commit: string): Promise<CommitScan> {
    const entries = await listTree(this.repo, commit);
    // The path is part of the key because the rules depend on it.
    const key = (e: TreeEntry) => `${e.mode} ${e.sha} ${e.path}`;
    const fresh = entries.filter((e) => !this.files.has(key(e)));
    const byPath = new Map(fresh.map((e) => [e.path, e]));
    for await (const file of readEntries(this.repo, fresh)) this.files.set(key(byPath.get(file.path)!), inspect(file, "repo"));

    const findings: Finding[] = [];
    const lockfiles = new Map<string, { sha: string; text: string }>();
    const npmrcs: { sha: string; text: string }[] = [];
    for (const entry of entries) {
      const result = this.files.get(key(entry));
      if (!result) throw new Error(`${entry.path} was not read`);
      findings.push(...result.findings);
      if (result.lockfile !== undefined) lockfiles.set(entry.path, { sha: entry.sha, text: result.lockfile });
      if (result.npmrc !== undefined) npmrcs.push({ sha: entry.sha, text: result.npmrc });
    }
    for (const [path, { sha, text }] of lockfiles) {
      const list = new Map([[path, text]]);
      // go.sum is read together with the go.mod beside it.
      const mod = lockfiles.get(path.replace(/go\.sum$/, "go.mod"));
      if (path.endsWith("go.sum") && mod) list.set(path.replace(/go\.sum$/, "go.mod"), mod.text);
      const id = [path, sha, mod?.sha, ...npmrcs.map((n) => n.sha).sort()].join(" ");
      let result = this.packages.get(id);
      if (!result) this.packages.set(id, (result = await checkLockfiles(this.ctx, list, npmrcs.map((n) => n.text))));
      findings.push(...result);
    }
    return { commit, files: entries.length, hasLockfiles: lockfiles.size > 0, findings };
  }
}
