import { expect, test } from "bun:test";
import { checkLockfiles } from "../src/deps/osv";
import { parseLockfile } from "../src/deps/lockfile";
import { context, rules, scanText, serious } from "./helpers";

const cases: [string, string, string, string, string][] = [
  ["requirements.txt", "Flask[async]==3.0.0 \\\n  --hash=sha256:aa\nclick>=8\n# x==1\n", "PyPI", "Flask", "3.0.0"],
  ["requirements/dev.txt", "pytest==8.0.0\n", "PyPI", "pytest", "8.0.0"],
  ["poetry.lock", '[[package]]\nname = "flask"\nversion = "3.0.0"\n', "PyPI", "flask", "3.0.0"],
  ["uv.lock", '[[package]]\nname = "flask"\nversion = "3.0.0"\nsource = { registry = "https://pypi.org/simple" }\n', "PyPI", "flask", "3.0.0"],
  ["Pipfile.lock", '{"_meta":{"sources":[{"url":"https://pypi.org/simple"}]},"default":{"flask":{"version":"==3.0.0"}}}', "PyPI", "flask", "3.0.0"],
  ["Cargo.lock", '[[package]]\nname = "serde"\nversion = "1.0.0"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\n', "crates.io", "serde", "1.0.0"],
  ["go.sum", "github.com/pkg/errors v0.9.1 h1:x=\ngithub.com/pkg/errors v0.9.1/go.mod h1:y=\n", "Go", "github.com/pkg/errors", "0.9.1"],
  ["composer.lock", '{"packages":[{"name":"monolog/monolog","version":"v3.0.0","notification-url":"https://packagist.org/downloads/"}]}', "Packagist", "monolog/monolog", "3.0.0"],
  ["Gemfile.lock", "GEM\n  remote: https://rubygems.org/\n  specs:\n    rack (3.0.0)\n      base64 (>= 0.1)\n\nPLATFORMS\n  ruby\n", "RubyGems", "rack", "3.0.0"],
  ["gradle.lockfile", "# x\ncom.google.guava:guava:33.0.0-jre=runtimeClasspath\nempty=\n", "Maven", "com.google.guava:guava", "33.0.0-jre"],
  ["pom.xml", "<project><properties><g.v>33.0.0-jre</g.v></properties><dependency><groupId>com.google.guava</groupId><artifactId>guava</artifactId><version>${g.v}</version></dependency></project>", "Maven", "com.google.guava:guava", "33.0.0-jre"],
  ["packages.lock.json", '{"version":1,"dependencies":{"net8.0":{"Newtonsoft.Json":{"type":"Direct","resolved":"13.0.3"}}}}', "NuGet", "Newtonsoft.Json", "13.0.3"],
  ["pubspec.lock", 'packages:\n  http:\n    dependency: "direct main"\n    description:\n      name: http\n      url: "https://pub.dev"\n    source: hosted\n    version: "1.2.0"\n', "Pub", "http", "1.2.0"],
  ["yarn.lock", '# yarn lockfile v1\n\n"@s/a@^1.0.0", "@s/a@^1.1.0":\n  version "1.1.0"\n  resolved "https://registry.yarnpkg.com/@s/a/-/a-1.1.0.tgz#x"\n', "npm", "@s/a", "1.1.0"],
  ["pnpm-lock.yaml", "lockfileVersion: '9.0'\n\npackages:\n\n  '@s/a@1.1.0(react@18.0.0)':\n    resolution: {integrity: x}\n", "npm", "@s/a", "1.1.0"],
];

test.each(cases)("%s is looked up in the right database", async (path, text, ecosystem, name, version) => {
  const sent: any[] = [];
  const ctx = context(null, async (_u, init) => {
    const { queries } = JSON.parse(String(init?.body));
    sent.push(...queries);
    return Response.json({ results: queries.map(() => ({ vulns: [{ id: "MAL-2025-1" }] })) });
  });
  const findings = await checkLockfiles(ctx, new Map([["sub/" + path, text]]), []);
  expect(sent).toEqual([{ package: { name, ecosystem }, version }]);
  expect(findings.map((f) => f.rule)).toEqual(["known-malware"]);
});

test("newer Yarn files and aliases", () => {
  const berry = '"a@npm:^1.0.0":\n  version: 1.2.0\n  resolution: "a@npm:1.2.0"\n\n"me@workspace:.":\n  version: 0.0.0-use.local\n  resolution: "me@workspace:."\n';
  expect(parseLockfile("yarn.lock", berry)).toMatchObject([{ name: "a", version: "1.2.0" }]);
  expect(parseLockfile("yarn.lock", 'x@npm:real@^1:\n  version "1.0.0"\n')).toMatchObject([{ name: "real" }]);
});

test("private packages are not sent out", async () => {
  const sent: string[] = [];
  const ctx = context(null, async (_u, init) => (sent.push(String(init?.body)), Response.json({ results: JSON.parse(String(init?.body)).queries.map(() => ({})) })));
  const findings = await checkLockfiles(ctx, new Map([
    ["requirements.txt", "--extra-index-url https://pypi.corp.invalid/simple\nsecret==1.0\n"],
    ["Cargo.lock", '[[package]]\nname = "secret"\nversion = "1.0.0"\nsource = "registry+https://corp.invalid/index"\n'],
    ["go.mod", "module github.com/corp/app\n"],
    ["go.sum", "github.com/corp/secret v1.0.0 h1:x=\n"],
    ["composer.lock", '{"packages":[{"name":"corp/secret","version":"1.0.0"}]}'],
  ]), []);
  expect(sent.join()).not.toContain("secret");
  expect(findings.filter((f) => f.rule === "not-verified")).toHaveLength(4);
});

test("a Maven upload address is not a private download source", () => {
  const dep = "<dependency><groupId>g</groupId><artifactId>a</artifactId><version>1.0</version></dependency>";
  const repo = "<repository><url>https://corp.invalid/maven</url></repository>";
  expect(parseLockfile("pom.xml", `<project>${dep}<distributionManagement>${repo}</distributionManagement></project>`)![0]!.isPrivate).toBe(false);
  expect(parseLockfile("pom.xml", `<project>${dep}<repositories>${repo}</repositories></project>`)![0]!.isPrivate).toBe(true);
});

test("comments in pom.xml are ignored, even when malformed", () => {
  const dep = (v: string) => `<dependency><groupId>g</groupId><artifactId>a</artifactId><version>${v}</version></dependency>`;
  const versions = (xml: string) => parseLockfile("pom.xml", xml)!.map((p) => p.version);
  expect(versions(`<!-- ${dep("1.0")} -->${dep("2.0")}<!-- x -->${dep("3.0")}`)).toEqual(["2.0", "3.0"]);
  expect(versions(`<!<!-- x -->-- ${dep("2.0")} -->`)).toEqual(["2.0"]);
  expect(versions(`${dep("2.0")}<!-- ${dep("1.0")}`)).toEqual(["2.0"]);
});

test("hostile package lists and scripts do not hang", () => {
  const start = performance.now();
  parseLockfile("Gemfile.lock", "GEM\n  remote: https://rubygems.org/\n  specs:\n    a (1" + "-a".repeat(50_000) + "!\n");
  parseLockfile("pom.xml", "<!--".repeat(200_000));
  for (const s of ["tsc" + " -a".repeat(50_000) + " !", "patch-package" + " a".repeat(50_000) + " !", "patch-package" + " ".repeat(50_000) + "!"]) {
    scanText("package.json", JSON.stringify({ scripts: { prepare: s } }));
  }
  expect(performance.now() - start).toBeLessThan(2000);
});

test("an unreadable list is reported", async () => {
  expect((await checkLockfiles(context(), new Map([["composer.lock", "{{"]]), []))[0]?.rule).toBe("not-verified");
});

test.each([
  ["PHP", "a.php", "<?php ev¦al(gzinflate(base64_decode('x')));", "runs-hidden-code"],
  ["Ruby", "a.rb", "ev¦al(Base64.decode64('x'))", "runs-hidden-code"],
  ["setup.py", "setup.py", "import os\nfrom urllib.request import urlretrieve\nurlretrieve(u, p)\nos.system(p)", "suspicious-autorun"],
  ["build.rs", "build.rs", 'fn main() { Command::new("curl").arg(u); }', "autorun"],
  ["Gradle", "app/build.gradle", 'task x(type: Exec) { commandLine "node", "service" }', "autorun"],
  ["Maven", "pom.xml", "<configuration><executable>node</executable></configuration>", "autorun"],
  ["artisan", "artisan", "<?php\nexec('node ./x > /dev/null &');", "suspicious-autorun"],
  ["Composer", "composer.json", '{"scripts":{"post-install-cmd":["@php x.php"]}}', "autorun"],
])("detects install-time code: %s", (_, path, text, rule) => expect(rules(scanText(path, text))).toContain(rule));

test.each([
  ["Laravel", "composer.json", JSON.stringify({ scripts: { "post-autoload-dump": ["Illuminate\\Foundation\\ComposerScripts::postAutoloadDump", "@php artisan package:discover --ansi"], "post-root-package-install": ["@php -r \"file_exists('.env') || copy('.env.example', '.env');\""], test: "phpunit" } })],
  ["setup.py", "setup.py", "from setuptools import setup\nsetup(name='x')"],
  ["build.rs", "build.rs", 'fn main() { println!("cargo:rerun-if-changed=x"); }'],
  ["Gradle", "build.gradle", "plugins { id 'java' }"],
])("stays quiet on ordinary files: %s", (_, path, text) => expect(serious(scanText(path, text))).toEqual([]));
