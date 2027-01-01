import { parseToml } from "../scan/util";
import type { Package } from "./lockfile";

/** Names used by the OSV database. npm is the default and is left out. */
export type Ecosystem = "PyPI" | "crates.io" | "Go" | "Packagist" | "RubyGems" | "Maven" | "NuGet" | "Pub";

type Parser = (text: string, siblings: (name: string) => string | undefined) => Package[];

const make = (ecosystem: Ecosystem, name: string, version: string, source: Package["source"] = "npm", isPrivate = false): Package => ({ ecosystem, name, version, source, isPrivate });
const entries = (value: unknown): any[] => (Array.isArray(value) ? value : []);

const PYPI = /^https:\/\/(?:pypi\.org|files\.pythonhosted\.org)(?:\/|$)/;

const requirements: Parser = (text) => {
  const lines = text.replace(/\\\r?\n/g, " ").split("\n");
  // One extra index is enough for any name in the file to be private.
  const isPrivate = lines.some((l) => {
    const url = /^\s*(?:-i|--index-url|--extra-index-url|-f|--find-links)[\s=]+(\S+)/.exec(l)?.[1];
    return url !== undefined && !PYPI.test(url);
  });
  return lines.flatMap((l) => {
    const m = /^\s*([A-Za-z0-9][\w.-]*)\s*(?:\[[^\]]*\])?\s*===?\s*([\w.!+-]+)/.exec(l);
    return m ? [make("PyPI", m[1]!, m[2]!, "npm", isPrivate)] : [];
  });
};

const poetry: Parser = (text) =>
  entries(parseToml(text)?.package).map((p) => {
    const type = p.source?.type;
    const source = type === "git" || type === "url" ? "remote" : type === "directory" || type === "file" ? "local" : "npm";
    return make("PyPI", p.name, p.version, source, Boolean(p.source?.url) && !PYPI.test(p.source.url));
  });

const uv: Parser = (text) =>
  entries(parseToml(text)?.package).filter((p) => p.version).map((p) => {
    const s = p.source ?? {};
    const source = s.git || s.url ? "remote" : s.registry ? "npm" : "local";
    return make("PyPI", p.name, p.version, source, Boolean(s.registry) && !PYPI.test(s.registry));
  });

const pipfile: Parser = (text) => {
  const json = JSON.parse(text);
  const isPrivate = entries(json._meta?.sources).some((s) => !PYPI.test(s?.url ?? ""));
  return [json.default, json.develop].flatMap((group) =>
    Object.entries(group ?? {}).map(([name, p]: [string, any]) => make("PyPI", name, String(p.version ?? "").replace(/^==/, ""), p.version ? "npm" : p.path ? "local" : "remote", isPrivate)),
  );
};

const cargo: Parser = (text) =>
  entries(parseToml(text)?.package).map((p) => {
    const s: string | undefined = p.source;
    const isPublic = s === "registry+https://github.com/rust-lang/crates.io-index" || s === "sparse+https://index.crates.io/";
    return make("crates.io", p.name, p.version, !s ? "local" : s.startsWith("git+") ? "remote" : "npm", !isPublic);
  });

const goSum: Parser = (text, sibling) => {
  // Modules from the project's own organisation are probably private.
  const own = /^module\s+"?([^\s"]+)/m.exec(sibling("go.mod") ?? "")?.[1]?.split("/").slice(0, 2).join("/");
  const patterns = (process.env.GOPRIVATE ?? "").split(",").filter(Boolean);
  const isPrivate = (name: string) => (own !== undefined && (name === own || name.startsWith(own + "/"))) || patterns.some((p) => new Bun.Glob(p).match(name) || name.startsWith(p.replace(/\/?\*?$/, "/")));
  return [...text.matchAll(/^(\S+) v(\S+?) h1:/gm)].filter((m) => !m[2]!.endsWith("/go.mod")).map((m) => make("Go", m[1]!, m[2]!.replace(/\+incompatible$/, ""), "npm", isPrivate(m[1]!)));
};

const composer: Parser = (text) => {
  const json = JSON.parse(text);
  return [...entries(json.packages), ...entries(json["packages-dev"])].map((p) =>
    // Composer records this address only for packages that came from Packagist.
    make("Packagist", p.name, String(p.version).replace(/^v/, ""), p.dist?.type === "path" ? "local" : "npm", !/^https:\/\/(?:repo\.)?packagist\.org\//.test(p["notification-url"] ?? "")),
  );
};

const gemfile: Parser = (text) =>
  text.split(/^(?=[A-Z][A-Z ]*$)/m).flatMap((section) => {
    const kind = /^[A-Z]+/.exec(section)?.[0];
    if (!kind || !["GEM", "GIT", "PATH"].includes(kind)) return [];
    const remotes = [...section.matchAll(/^  remote: (\S+)/gm)].map((m) => m[1]!);
    const isPrivate = remotes.some((r) => !/^https:\/\/rubygems\.org\/?$/.test(r));
    return [...section.matchAll(/^    ([\w.-]+) \((\d[\w.]*)(?:-[\w-]+)?\)/gm)].map((m) => make("RubyGems", m[1]!, m[2]!, kind === "GEM" ? "npm" : kind === "GIT" ? "remote" : "local", isPrivate));
  });

const gradle: Parser = (text) => [...text.matchAll(/^([\w.-]+):([\w.-]+):([\w.-]+)=/gm)].map((m) => make("Maven", `${m[1]}:${m[2]}`, m[3]!));

/** Leaves a space behind, so that removing one comment cannot join the pieces of another. */
function withoutComments(xml: string): string {
  const out: string[] = [];
  let at = 0;
  for (;;) {
    const start = xml.indexOf("<!--", at);
    if (start === -1) return out.join(" ") + (out.length ? " " : "") + xml.slice(at);
    out.push(xml.slice(at, start));
    const end = xml.indexOf("-->", start + 4);
    if (end === -1) return out.join(" ");
    at = end + 3;
  }
}

const pom: Parser = (text) => {
  // distributionManagement says where the project is uploaded to, not where packages come from.
  const xml = withoutComments(text).replace(/<distributionManagement>[\s\S]*?<\/distributionManagement>/g, "");
  const tag = (block: string, name: string) => new RegExp(`<${name}>\\s*([^<]{1,200}?)\\s*</${name}>`).exec(block)?.[1];
  const properties = xml.slice(xml.indexOf("<properties>"), xml.indexOf("</properties>"));
  const isPrivate = [...xml.matchAll(/<repository>([\s\S]*?)<\/repository>/g)].some((m) => !/^https:\/\/(?:repo\d?\.maven\.apache\.org|repo1\.maven\.org)\//.test(tag(m[1]!, "url") ?? ""));
  return [...xml.matchAll(/<(dependency|plugin)>([\s\S]*?)<\/\1>/g)].flatMap((m) => {
    const artifact = tag(m[2]!, "artifactId");
    const group = tag(m[2]!, "groupId") ?? (m[1] === "plugin" ? "org.apache.maven.plugins" : undefined);
    let version = tag(m[2]!, "version");
    const property = /^\$\{([\w.-]+)\}$/.exec(version ?? "")?.[1];
    if (property) version = tag(properties, property.replaceAll(".", "\\."));
    return group && artifact && version && !/[${[(]/.test(group + version) ? [make("Maven", `${group}:${artifact}`, version, "npm", isPrivate)] : [];
  });
};

const nuget: Parser = (text) =>
  Object.values(JSON.parse(text).dependencies ?? {}).flatMap((group: any) =>
    Object.entries(group ?? {}).map(([name, p]: [string, any]) => make("NuGet", name, String(p.resolved ?? ""), p.type === "Project" ? "local" : "npm")),
  );

const pub: Parser = (text) =>
  [...text.matchAll(/^  ([\w-]+):\n((?:    .*\n?)+)/gm)].map((m) => {
    const block = m[2]!;
    const source = /^    source: (\w+)/m.exec(block)?.[1];
    const url = /^      url: "?([^"\n]+)/m.exec(block)?.[1];
    return make("Pub", m[1]!, /^    version: "?([^"\n]+)/m.exec(block)?.[1] ?? "", source === "hosted" ? "npm" : source === "git" ? "remote" : "local", !/^https:\/\/pub\.(?:dev|dartlang\.org)/.test(url ?? ""));
  });

const yarn: Parser = (text) =>
  text.split(/\n(?=\S)/).flatMap((block): Package[] => {
    const header = /^"?((?:@[^@/\s"]+\/)?[^@/\s",]+)@(?:npm:((?:@[^@/\s"]+\/)?[^@/\s",]+)@)?/.exec(block);
    const version = /^  version:? "?([^"\s]+)/m.exec(block)?.[1];
    if (!header || !version) return [];
    const resolution = /^  resolution: "((?:@[^@/"]+\/)?[^@"]+)@([^"]+)"/m.exec(block);
    const url = /^  resolved "?([^"\s]+)/m.exec(block)?.[1];
    if (resolution && /^(?:workspace|portal|link|file):/.test(resolution[2]!)) return [];
    const remote = resolution ? !/^(?:npm|patch):/.test(resolution[2]!) : Boolean(url) && !/\.tgz(?:[#?]|$)/.test(url!);
    return [{ name: resolution?.[1] ?? header[2] ?? header[1]!, version, source: remote ? "remote" : "npm", url }];
  });

const pnpm: Parser = (text) =>
  [...text.matchAll(/^  ['"]?\/?((?:@[^/@'"\s]+\/)?[^/@'"\s:]+)[@/](\d[^:'"(\s_]*)[^\n]{0,2000}:[ \t]*$/gm)].map((m) => ({ name: m[1]!, version: m[2]!, source: "npm" }));

const PARSERS: Record<string, Parser> = {
  "poetry.lock": poetry, "pdm.lock": poetry, "uv.lock": uv, "pipfile.lock": pipfile, "cargo.lock": cargo, "go.sum": goSum,
  "composer.lock": composer, "gemfile.lock": gemfile, "gradle.lockfile": gradle, "pom.xml": pom, "packages.lock.json": nuget,
  "pubspec.lock": pub, "yarn.lock": yarn, "pnpm-lock.yaml": pnpm,
};

function parserFor(path: string): Parser | undefined {
  const name = path.slice(path.lastIndexOf("/") + 1).toLowerCase();
  if (/^(?:[\w.-]*requirements[\w.-]*|constraints[\w.-]*)\.txt$/.test(name) || /(?:^|\/)requirements\/[^/]+\.txt$/i.test(path)) return requirements;
  return Object.hasOwn(PARSERS, name) ? PARSERS[name] : undefined;
}

/** go.mod is kept as well, because go.sum does not name the project itself. */
export const isPackageList = (path: string) => parserFor(path) !== undefined || /(?:^|\/)go\.mod$/.test(path);

export function parsePackageList(path: string, text: string, all: Map<string, string>): Package[] | undefined {
  const folder = path.slice(0, path.lastIndexOf("/") + 1);
  const packages = parserFor(path)?.(text.replaceAll("\r\n", "\n"), (name) => all.get(folder + name));
  if (packages?.some((p) => typeof p.name !== "string" || typeof p.version !== "string")) throw new Error("Unrecognised entry");
  return packages?.filter((p) => p.version !== "" || p.source !== "npm");
}
