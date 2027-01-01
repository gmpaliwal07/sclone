import { afterAll, expect, test } from "bun:test";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { clone } from "../src/commands/clone";
import { pull } from "../src/commands/pull";
import { scanRemote, type Selection } from "../src/commands/scan-remote";
import { switchBranch } from "../src/commands/switch";
import { cleanOsv, commit, context, git, removeTemp, repo, temp } from "./helpers";

afterAll(removeTemp);
const CLEAN = { "README.md": "hi", "src/a.ts": "export const a = 1;\n" };
const BAD = { "src/b.js": `ev¦al(at¦ob("Y29uc29sZS5sb2coMSk="))` };

/** main is clean; "good" is clean; "bad" and pull request 7 hold imitation malware. */
function project() {
  const source = repo(CLEAN);
  git(source, "switch", "-qc", "good");
  const good = commit(source, { "c.ts": "export const c = 1;" });
  git(source, "switch", "-q", "main");
  git(source, "switch", "-qc", "bad");
  const bad = commit(source, BAD);
  git(source, "switch", "-q", "main");
  // A pull request from a fork exists only as refs/pull, not as a branch.
  git(source, "switch", "-q", "--detach");
  const fork = commit(source, { "evil.js": BAD["src/b.js"] });
  git(source, "update-ref", "refs/pull/7/head", fork);
  git(source, "update-ref", "refs/pull/8/head", good);
  git(source, "switch", "-q", "main");
  return { source, good, bad, fork };
}
async function check(url: string, select: Selection, listPulls?: () => Promise<{ number: number; title?: string }[]>) {
  const ctx = context("y");
  const code = await scanRemote(ctx, { url, select, listPulls });
  expect(ctx.questions).toBe(0);
  return { code, text: ctx.lines.join("\n"), line: (name: string) => ctx.lines.find((l) => l.trim().startsWith(name)) ?? "" };
}

test("all branches: the bad one is found and main stays clean", async () => {
  const r = await check(project().source, { kind: "branches" });
  expect(r.code).toBe(1);
  expect(r.line("main")).toContain("LOOKS CLEAN");
  expect(r.line("good")).toContain("LOOKS CLEAN");
  expect(r.line("bad")).toContain("DANGEROUS");
  expect(r.line("bad")).toContain("1 new");
  expect(r.text).toContain("src/b.js");
  expect(r.text).toContain("1 of 3 branches");
  expect(r.text).not.toContain("evil.js");
});

test("all branches clean", async () => {
  const source = repo(CLEAN);
  git(source, "branch", "other");
  expect((await check(source, { kind: "branches" })).code).toBe(0);
});

test("a problem on main is not called new elsewhere", async () => {
  const source = repo({ ...CLEAN, ...BAD });
  git(source, "branch", "other");
  const r = await check(source, { kind: "branches" });
  expect(r.code).toBe(1);
  expect(r.line("other")).toContain("DANGEROUS");
  expect(r.text).not.toContain("new");
  expect(r.text).toContain("same as on main");
});

test("pull requests, including from a fork", async () => {
  const { source } = project();
  const bad = await check(source, { kind: "pull", number: 7 });
  expect(bad.code).toBe(1);
  expect(bad.line("#7")).toContain("DANGEROUS");
  expect(bad.text).toContain("evil.js");
  expect((await check(source, { kind: "pull", number: 8 })).code).toBe(0);
  const open = await check(source, { kind: "pulls" }, async () => [{ number: 7, title: "Fix \x1b[2Jlogin" }, { number: 8 }]);
  expect(open.code).toBe(1);
  expect(open.text).toContain("1 of 2 pull requests");
  expect(open.text).not.toContain("\x1b[2J");
  expect((await check(source, { kind: "pulls" }, async () => [])).code).toBe(0);
});

test("a missing pull request is never reported as clean", async () => {
  const r = await check(project().source, { kind: "pull", number: 99 });
  expect(r.code).toBe(1);
  expect(r.line("#99")).toContain("NOT CHECKED");
  expect(r.text).toContain("could not be checked");
});

test("a branch that cannot be downloaded is not reported as clean", async () => {
  const { source, good } = project();
  // Breaks only "good": its commit object is removed.
  const object = join(source, ".git/objects", good.slice(0, 2), good.slice(2));
  Bun.spawnSync(["rm", "-f", object]);
  git(source, "update-ref", "-d", "refs/pull/8/head");
  const r = await check(source, { kind: "branches" }).catch((e) => ({ code: 2, text: String(e), line: () => "NOT CHECKED" }));
  expect(r.code).not.toBe(0);
  expect(r.text).not.toContain("Nothing suspicious found (");
});

test("unknown branch is an error", async () => {
  expect(scanRemote(context(), { url: repo(CLEAN), select: { kind: "one", branch: "nope" } })).rejects.toThrow("Branch not found");
});

test("identical files and package lists are only checked once", async () => {
  const lock = `{"lockfileVersion":1,"workspaces":{"":{"name":"x"}},"packages":{"a":["a@1.0.0","",{},"sha512-AAAA"],}}`;
  const source = repo({ ...CLEAN, "bun.lock": lock });
  for (const b of ["b1", "b2", "b3"]) git(source, "branch", b);
  let lookups = 0;
  const ctx = context(null, (url, init) => (lookups++, cleanOsv(url, init)));
  expect(await scanRemote(ctx, { url: source, select: { kind: "branches" } })).toBe(0);
  expect(lookups).toBe(1);
});

async function checkout(source: string): Promise<string> {
  const target = join(temp(), "out");
  await clone(context(), { url: source, dir: target });
  return target;
}
const current = (dir: string) => git(dir, "symbolic-ref", "--short", "HEAD");

test("switch: clean branch, then it can be pulled", async () => {
  const { source } = project();
  const target = await checkout(source);
  const ctx = context();
  expect(await switchBranch(ctx, "good", target)).toBe(0);
  expect(ctx.questions).toBe(0);
  expect(current(target)).toBe("good");
  expect(existsSync(join(target, "c.ts"))).toBe(true);
  git(source, "switch", "-q", "good");
  const next = commit(source, { "d.ts": "export {};" });
  expect(await pull(context(), target)).toBe(0);
  expect(git(target, "rev-parse", "HEAD")).toBe(next);
  expect(await switchBranch(context(), "main", target)).toBe(0);
  expect(current(target)).toBe("main");
});

test("switch: bad branch", async () => {
  const { source } = project();
  // A single-branch project, so the bad commit is not there beforehand.
  const target = join(temp(), "out");
  git(source, "clone", "-q", "--single-branch", source, target);
  const bad = commit((git(source, "switch", "-q", "bad"), source), { "e.ts": "export {};" });
  expect(await switchBranch(context("n"), "bad", target)).toBe(1);
  expect(current(target)).toBe("main");
  expect(() => git(target, "cat-file", "-e", bad)).toThrow();
  expect(await switchBranch(context("y"), "bad", target)).toBe(0);
  expect(current(target)).toBe("bad");
  expect(git(target, "rev-parse", "@{upstream}")).toBe(bad);
});

test("switch: uncommitted work is never lost", async () => {
  const { source } = project();
  git(source, "switch", "-q", "good");
  commit(source, { "README.md": "changed" });
  const target = await checkout(source);
  git(target, "switch", "-q", "main");
  writeFileSync(join(target, "README.md"), "my work");
  expect(switchBranch(context("y"), "good", target)).rejects.toThrow("could not switch");
  await Bun.sleep(300);
  expect(readFileSync(join(target, "README.md"), "utf8")).toBe("my work");
  expect(current(target)).toBe("main");
});

test("switch: unknown and invalid names", async () => {
  const target = await checkout(project().source);
  expect(switchBranch(context(), "nope", target)).rejects.toThrow("There is no branch");
  for (const name of ["-f", "--orphan", "a..b", "a b"]) expect(switchBranch(context(), name, target)).rejects.toThrow("Not a valid branch name");
});
