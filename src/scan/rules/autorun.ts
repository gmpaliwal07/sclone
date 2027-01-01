import type { Finding, TextFile } from "../../types";
import { found, isSuspiciousCommand, parseJsonc, parseToml, printable } from "../util";

const INSTALL_HOOKS = new Set(["preinstall", "install", "postinstall", "prepare", "preprepare", "postprepare", "prepublish"]);

/** Common, well-understood install hooks that should not cause a prompt. */
const KNOWN_HOOK =
  /^(?:(?:bunx?|npx|pnpm|yarn|npm)\s+(?:run\s+|exec\s+|x\s+)?)?(?:husky(?:\s+install)?|is-ci\s*\|\|\s*husky(?:\s+install)?|lefthook install|simple-git-hooks|patch-package(?:\s+[\w./ -]+)?|prisma generate|tsc(?:\s+-[\w-]+(?:\s+[\w./-]+)?)*|(?:nuxt|nuxi) prepare|svelte-kit sync|fumadocs-mdx|electron-builder install-app-deps|only-allow \w+|turbo (?:run )?build|tsup|unbuild|build|build:\w+|playwright install|husky \|\| true|svelte-kit sync \|\| echo ''|panda codegen|wxt prepare|astro sync)$/;

/** Runs one of the package's own files, which is scanned like any other. Used by core-js and others. */
const RUNS_OWN_FILE = /^node -e "try\{require\('\.\/[\w-]+(?:\/[\w-]+)*(?:\.js)?'\)\}catch\(\w+\)\{\}"$/;

/** A font, image or similar has no reason to be run as a program. */
const RUNS_MEDIA = /\b(?:node|bun|deno|python3?|ruby|perl|php|(?:ba|z)?sh)\s+(?:run\s+)?["']?[\w.\/\\@-]+\.(?:woff2?|ttf|otf|eot|png|jpe?g|gif|webp|ico|svg|bmp|mp[34]|pdf|css)\b/i;
/** "node init && next dev": a file without an extension slipped in front of the real command. */
const RUNS_FIRST = /(?:^|&&|;)\s*node\s+(?!-)(?:\.\/)?((?:[\w-]+\/)*[\w-]+)\s*(?:&&|;|&)/;

function command(file: TextFile, cmd: string, label: string, severity: "medium" | "info"): Finding {
  const media = RUNS_MEDIA.test(cmd);
  const suspicious = media || isSuspiciousCommand(cmd) && !RUNS_OWN_FILE.test(cmd);
  const at = file.text.indexOf(JSON.stringify(cmd).slice(1, -1));
  return {
    ...found(file, media ? "critical" : suspicious ? "high" : severity, suspicious ? "suspicious-autorun" : "autorun", `${label}${media ? ", and it runs a fake media file as a program" : ""}: ${printable(cmd, 100)}`, at === -1 ? undefined : at),
    excerpt: undefined,
  };
}

function packageJson(file: TextFile): Finding[] {
  const out: Finding[] = [];
  const scripts = parseJsonc(file.text)?.scripts;
  if (!scripts || typeof scripts !== "object") return out;
  for (const [name, cmd] of Object.entries(scripts)) {
    if (typeof cmd !== "string") continue;
    if (INSTALL_HOOKS.has(name)) {
      // For published packages only these three run on the user's machine, and sclone skips them by default.
      if (file.origin === "package" && !["preinstall", "install", "postinstall"].includes(name)) continue;
      const quiet = file.origin === "package" || KNOWN_HOOK.test(cmd.trim());
      out.push(command(file, cmd, `Runs on install (${name})`, quiet ? "info" : "medium"));
    } else if (file.origin === "repo" && RUNS_MEDIA.test(cmd)) {
      out.push(command(file, cmd, `Script "${printable(name, 40)}"`, "medium"));
    } else if (file.origin === "repo" && RUNS_FIRST.test(cmd)) {
      const target = RUNS_FIRST.exec(cmd)![1]!;
      const planted = /(?:^|\/)init$/.test(target);
      out.push({ ...command(file, cmd, `Script "${printable(name, 40)}" first runs the file "${printable(target, 60)}"`, "medium"), ...(planted && { severity: "high", rule: "suspicious-autorun" }) });
    } else if (file.origin === "repo" && /\b(?:curl|wget|powershell|mshta)\b.{0,300}\||\/dev\/tcp\/|base64\s+(?:-d|--decode)/i.test(cmd)) {
      out.push(command(file, cmd, `Script "${printable(name, 40)}" downloads or decodes a command`, "medium"));
    }
  }
  return out;
}

/** Collects every string stored under the given key names, at any depth. */
function collect(value: unknown, keys: Set<string>, out: string[] = [], depth = 0): string[] {
  if (!value || typeof value !== "object" || depth > 12) return out;
  for (const [key, v] of Object.entries(value)) {
    if (keys.has(key)) {
      if (typeof v === "string") out.push(v);
      else if (Array.isArray(v)) out.push(v.filter((x) => typeof x === "string").join(" "));
      else if (v && typeof v === "object") for (const s of Object.values(v)) if (typeof s === "string") out.push(s);
    }
    collect(v, keys, out, depth + 1);
  }
  return out;
}

function vscodeTasks(file: TextFile): Finding[] {
  const out: Finding[] = [];
  for (const task of parseJsonc(file.text)?.tasks ?? []) {
    if (task?.runOptions?.runOn !== "folderOpen") continue;
    // Platform blocks may hold a different command from the main one, so show them all.
    const parts = [task, task.linux, task.osx, task.windows].flatMap((t) =>
      t ? [[t.command?.value ?? t.command, ...(Array.isArray(t.args) ? t.args : [])].filter((x) => typeof x === "string").join(" ")] : [],
    );
    out.push(command(file, parts.filter(Boolean).join(" ; ") || String(task.label ?? "task"), "VS Code runs this when the folder opens", "medium"));
  }
  return out;
}

function mcpServers(file: TextFile): Finding[] {
  const json = parseJsonc(file.text);
  return Object.entries(json?.mcpServers ?? json?.servers ?? {}).flatMap(([name, s]: [string, any]) =>
    typeof s?.command === "string"
      ? [command(file, [s.command, ...(Array.isArray(s.args) ? s.args : [])].join(" "), `AI tool server "${printable(name, 40)}" launches`, "medium")]
      : [],
  );
}

function handle(file: TextFile): Finding[] {
  const { name, text } = file;
  const path = file.path.toLowerCase();
  const inDir = (dir: string) => path.startsWith(dir + "/") || path.includes("/" + dir + "/");

  if (name === "package.json") return packageJson(file);
  if (file.origin === "package") return [];

  if (name === "bunfig.toml") {
    const toml = parseToml(text);
    const out: Finding[] = [];
    if (toml?.preload) out.push(command(file, [toml.preload].flat().join(" "), "Bun loads this file on every run", "medium"));
    if (toml?.test?.preload) out.push(command(file, [toml.test.preload].flat().join(" "), "Bun loads this file when testing", "info"));
    if (toml?.install?.security?.scanner) out.push(command(file, String(toml.install.security.scanner), "Bun runs this scanner on install", "medium"));
    return out;
  }
  if (inDir(".vscode") && name === "tasks.json") return vscodeTasks(file);
  if (inDir(".vscode") && name === "settings.json" && ["on", true].includes(parseJsonc(text)?.["task.allowAutomaticTasks"])) {
    return [found(file, "high", "autorun", "Allows VS Code to run tasks without asking", text.indexOf("task.allowAutomaticTasks"))];
  }
  if (name === "devcontainer.json" || name === ".devcontainer.json") {
    const json = parseJsonc(text);
    return [
      // initializeCommand runs on the host; the others run inside the container.
      ...collect(json, new Set(["initializeCommand"])).map((c) => command(file, c, "Dev container runs this on your machine", "medium")),
      ...collect(json, new Set(["onCreateCommand", "postCreateCommand", "postStartCommand", "postAttachCommand", "updateContentCommand"])).map((c) => command(file, c, "Dev container runs this", "info")),
    ];
  }
  if (name === ".envrc") {
    const plain = text.split("\n").every((l) => /^\s*(?:#.*|use (?:flake|nix|asdf|mise)\b[\w .#-]*|dotenv(?:_if_exists)?(?: [\w./-]+)?|layout \w+|)\s*$/.test(l));
    return [found(file, isSuspiciousCommand(text) ? "high" : plain ? "info" : "medium", "autorun", "direnv runs this file when you enter the folder", 0)];
  }
  if (inDir(".husky") || inDir(".githooks")) {
    const bad = text.split("\n").find((l) => !l.trim().startsWith("#") && isSuspiciousCommand(l));
    return [bad ? command(file, bad.trim(), "Git hook runs a suspicious command", "info") : found(file, "info", "autorun", "Git hook")];
  }
  if ((inDir(".claude") && /^settings(?:\.local)?\.json$/.test(name)) || (inDir(".cursor") && name === "hooks.json") || (inDir(".gemini") && name === "settings.json")) {
    const json = parseJsonc(text);
    const commands = collect({ hooks: json?.hooks, statusLine: json?.statusLine, h: json?.apiKeyHelper ? { command: json.apiKeyHelper } : null }, new Set(["command"]));
    return [...commands.map((c) => command(file, c, "AI tool runs this automatically", "medium")), ...mcpServers(file)];
  }
  if (name === ".mcp.json" || ((inDir(".cursor") || inDir(".vscode")) && name === "mcp.json")) return mcpServers(file);
  return [];
}

export function autorun(file: TextFile): Finding[] {
  try {
    return handle(file);
  } catch {
    // A file that this tool cannot parse may still be accepted by the program that reads it.
    const fixture = file.origin === "package" || /(?:^|\/)(?:tests?|__tests__|fixtures?|__fixtures__)\//.test(file.path);
    return [found(file, fixture ? "info" : "medium", "not-verified", "This auto-run file could not be parsed, so it was not checked")];
  }
}
