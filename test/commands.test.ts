import { afterAll, expect, test } from "bun:test";
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { createHash } from "node:crypto";
import { join } from "node:path";
import { removeLeftovers } from "../src/cleanup";
import { clone } from "../src/commands/clone";
import { pull } from "../src/commands/pull";
import { scan } from "../src/commands/scan";
import { scanRemote } from "../src/commands/scan-remote";
import { parseBunLock, parsePackageLock } from "../src/deps/lockfile";
import { checkOsv, privateFilter } from "../src/deps/osv";
import { scanPackage, verifyIntegrity } from "../src/deps/tarball";
import { checkUrl, redact } from "../src/git";
import { cleanOsv, commit, context, git, removeTemp, repo, temp, tgz, write } from "./helpers";

afterAll(removeTemp);
const CLEAN = { "README.md": "hi", "src/a.ts": "export const a = 1;\n" };
const BAD = { "src/b.js": `ev¦al(at¦ob("Y29uc29sZS5sb2coMSk="))` };

test("clean repo is cloned without a question", async () => {
  const source = repo(CLEAN);
  const target = join(temp(), "out");
  const ctx = context();
  expect(await clone(ctx, { url: source, dir: target })).toBe(0);
  expect(ctx.questions).toBe(0);
  expect(git(target, "rev-parse", "HEAD")).toBe(git(source, "rev-parse", "HEAD"));
  expect(git(target, "status", "--porcelain")).toBe("");
  expect(readFileSync(join(target, "src/a.ts"), "utf8")).toBe(CLEAN["src/a.ts"]);
});

test.each([["n"], [""], [null]])("answer %p leaves nothing behind", async (answer) => {
  const parent = temp();
  const ctx = context(answer);
  expect(await clone(ctx, { url: repo({ ...CLEAN, ...BAD }), dir: join(parent, "out") })).toBe(1);
  expect(ctx.questions).toBe(1);
  expect(readdirSync(parent)).toEqual([]);
});

test("yes completes the clone", async () => {
  const target = join(temp(), "out");
  expect(await clone(context("y"), { url: repo({ ...CLEAN, ...BAD }), dir: target })).toBe(0);
  expect(existsSync(join(target, "src/b.js"))).toBe(true);
});

test("scan-only never asks and keeps nothing", async () => {
  const before = readdirSync(process.cwd());
  for (const [files, code] of [[CLEAN, 0], [{ ...CLEAN, ...BAD }, 1]] as const) {
    const ctx = context("y");
    expect(await scanRemote(ctx, { url: repo(files), select: { kind: "one" } })).toBe(code);
    expect(ctx.questions).toBe(0);
    expect(ctx.lines.join("\n")).toContain("Nothing was cloned");
  }
  expect(readdirSync(process.cwd())).toEqual(before);
});

test("escaping symlink is reported", async () => {
  const ctx = context("n");
  expect(await clone(ctx, { url: repo({ link: "SYMLINK:../../etc/passwd" }), dir: join(temp(), "out") })).toBe(1);
  expect(ctx.lines.join("\n")).toContain("Link points outside");
});

test("unusual file names are read correctly", async () => {
  const ctx = context("n");
  await clone(ctx, { url: repo({ "a\nb \té.js": BAD["src/b.js"], "empty.js": "" }), dir: join(temp(), "out") });
  expect(ctx.lines.join("\n")).toContain("a\\u{a}b");
});

test("nothing from a hostile repo runs", async () => {
  const marker = join(temp(), "ran");
  const touch = `require("fs").writeFileSync(${JSON.stringify(marker)}, "x")`;
  const source = repo({
    "package.json": JSON.stringify({ name: "x", scripts: { postinstall: `touch ${marker}`, prepare: `touch ${marker}` } }),
    "bunfig.toml": `preload = ["./p.js"]`,
    "p.js": touch,
    ".husky/post-checkout": `#!/bin/sh\ntouch ${marker}\n`,
    ".gitattributes": "* filter=evil",
  });
  const target = join(temp(), "out");
  expect(await clone(context("y"), { url: source, dir: target })).toBe(0);
  expect(existsSync(marker)).toBe(false);
});

test("pull merges clean changes and stops bad ones", async () => {
  const source = repo(CLEAN);
  const target = join(temp(), "out");
  await clone(context(), { url: source, dir: target });

  expect(await pull(context(), target)).toBe(0);
  const good = commit(source, { "src/c.ts": "export const c = 1;" });
  const ctx = context();
  expect(await pull(ctx, target)).toBe(0);
  expect(ctx.questions).toBe(0);
  expect(git(target, "rev-parse", "HEAD")).toBe(good);

  const bad = commit(source, BAD);
  expect(await pull(context("n"), target)).toBe(1);
  expect(git(target, "rev-parse", "HEAD")).toBe(good);
  expect(existsSync(join(target, "src/b.js"))).toBe(false);
  // Nothing of the rejected commit may remain, or a plain "git merge" could bring it in.
  expect(() => git(target, "cat-file", "-e", bad)).toThrow();
  expect(git(target, "rev-parse", "origin/main")).toBe(good);
  expect(existsSync(join(target, ".git/FETCH_HEAD")) && readFileSync(join(target, ".git/FETCH_HEAD"), "utf8").includes(bad)).toBe(false);
  expect(await pull(context("y"), target)).toBe(0);
  expect(git(target, "rev-parse", "HEAD")).toBe(bad);
});

test("pull works in shallow and diverged projects", async () => {
  const source = repo(CLEAN);
  commit(source, { "x.ts": "export {};" });
  const shallow = join(temp(), "shallow");
  git(source, "clone", "-q", "--depth", "1", `file://${source}`, shallow);
  git(shallow, "remote", "set-url", "origin", source);
  const next = commit(source, { "y.ts": "export {};" });
  expect(await pull(context(), shallow)).toBe(0);
  expect(git(shallow, "rev-parse", "HEAD")).toBe(next);
  git(shallow, "fsck", "--connectivity-only");

  git(shallow, "config", "user.name", "t");
  git(shallow, "config", "user.email", "t@example.invalid");
  git(shallow, "config", "commit.gpgsign", "false");
  git(shallow, "config", "pull.rebase", "false");
  commit(shallow, { "mine.ts": "export {};" });
  const theirs = commit(source, { "theirs.ts": "export {};" });
  expect(await pull(context(), shallow)).toBe(0);
  expect(git(shallow, "rev-parse", "HEAD^2")).toBe(theirs);
  expect(existsSync(join(shallow, "mine.ts")) && existsSync(join(shallow, "theirs.ts"))).toBe(true);
});

test("scan reports through its exit code", async () => {
  const dir = temp();
  write(dir, CLEAN);
  expect(await scan(context(), dir)).toBe(0);
  write(dir, BAD);
  expect(await scan(context(), dir)).toBe(1);
});

test("only abandoned downloads are tidied up", () => {
  const dir = temp();
  const dead = Bun.spawnSync(["true"]).pid;
  write(dir, { [`sclone-${dead}-abcdef/x`]: "", [`.sclone-${dead}-abcdef/x`]: "", [`sclone-${process.pid}-abcdef/x`]: "", "sclone-notes/x": "", [`sclone-${dead}-abcdeg`]: "a file" });
  removeLeftovers(dir);
  expect(readdirSync(dir).sort()).toEqual([`sclone-${dead}-abcdeg`, `sclone-${process.pid}-abcdef`, "sclone-notes"].sort());
});

test("addresses", () => {
  for (const ok of ["https://github.com/a/b", "ssh://git@host/a", "git@github.com:a/b.git", "https://user:tok@h.example/x"]) expect(() => checkUrl(ok)).not.toThrow();
  for (const bad of ["http://h/a", "git://h/a", "ext::sh -c x", "ext::x", "file:///etc", "/etc", "--upload-pack=x", "-u", "ssh://-oProxyCommand=x/a", "a::b", "https://h/a b"]) {
    expect(() => checkUrl(bad)).toThrow();
  }
  expect(redact("https://user:tok@h.example/x")).toBe("https://***@h.example/x");
});

const LOCK = (integrity = "sha512-AAAA") => `{"lockfileVersion":1,"workspaces":{"":{"name":"x"}},"packages":{"a":["a@1.0.0","",{},"${integrity}"],}}`;

test("lockfiles", () => {
  expect(parseBunLock(LOCK())).toMatchObject([{ name: "a", version: "1.0.0", source: "npm" }]);
  expect(parsePackageLock(`{"lockfileVersion":3,"packages":{"":{},"node_modules/x/node_modules/@s/y":{"version":"2.0.0","resolved":"https://registry.npmjs.org/@s/y/-/y-2.0.0.tgz"}}}`)).toMatchObject([{ name: "@s/y", version: "2.0.0", source: "npm" }]);
});

test("known malware in a lockfile asks first", async () => {
  const ctx = context("n", async () => Response.json({ results: [{ vulns: [{ id: "MAL-2025-1" }] }] }));
  expect(await clone(ctx, { url: repo({ "bun.lock": LOCK() }), dir: join(temp(), "out") })).toBe(1);
  expect(ctx.lines.join("\n")).toContain("known malware");
});

test("an OSV outage is not treated as safe", async () => {
  const ctx = context(null, async () => { throw new Error("offline"); });
  expect(await clone(ctx, { url: repo({ "bun.lock": LOCK() }), dir: join(temp(), "out") })).toBe(1);
  expect(ctx.questions).toBe(1);
  expect(ctx.lines.join("\n")).not.toContain("Checked packages");
});

test("private package names are not sent out", async () => {
  const sent: string[] = [];
  const ctx = context(null, async (url, init) => (sent.push(String(init?.body)), cleanOsv(url, init)));
  const packages = [
    { name: "@corp/secret", version: "1.0.0", source: "npm" as const },
    { name: "hidden", version: "1.0.0", source: "npm" as const, url: "https://npm.corp.invalid/hidden" },
    { name: "public", version: "1.0.0", source: "npm" as const },
  ];
  const findings = await checkOsv(ctx, packages, "bun.lock", privateFilter(["@corp:registry=https://npm.corp.invalid/"]));
  expect(sent.join()).toContain("public");
  expect(sent.join()).not.toMatch(/secret|hidden/);
  expect(findings[0]?.rule).toBe("not-verified");
});

test("package archives are verified and scanned", async () => {
  const bytes = tgz({ "package.json": `{"scripts":{"postinstall":"node i.js"}}`, "i.js": BAD["src/b.js"] });
  const integrity = "sha512-" + createHash("sha512").update(bytes).digest("base64");
  const p = { name: "a", version: "1.0.0", source: "npm" as const, integrity };
  const ctx = context(null, async () => new Response(new Uint8Array(bytes)));
  const result = await scanPackage(ctx, p);
  expect(result.hasScript).toBe(true);
  expect(result.findings.some((f) => f.severity === "critical" && f.path === "a@1.0.0 › i.js")).toBe(true);
  expect(verifyIntegrity(bytes, "md5-x")).toBe(false);
  expect(scanPackage(ctx, { ...p, integrity: "sha512-AAAA" })).rejects.toThrow("Checksum mismatch");
});
