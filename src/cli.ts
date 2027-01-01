import { existsSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import { createInterface } from "node:readline";
import { cleanUpAndExit } from "./cleanup";
import { clone } from "./commands/clone";
import { install } from "./commands/install";
import { pull } from "./commands/pull";
import { scan } from "./commands/scan";
import { scanRemote, type Selection } from "./commands/scan-remote";
import { switchBranch } from "./commands/switch";
import { style } from "./report";
import { printable } from "./scan/util";
import { UserError, type Context } from "./types";
import { version } from "../package.json";

const HELP = `sclone ${version}: check the code before you let it in

Bring code in safely:
  sclone <url> [folder]     scan a repository, then clone it
      -b, --branch <name>   clone this branch
      --depth <n>           download only the newest <n> commits
  sclone pull               scan incoming changes, then merge them
  sclone switch <branch>    scan a branch, then switch to it
  sclone install            scan packages, then install them
  sclone add <package...>   scan new packages, then add them
      -d, --dev   --optional   -E, --exact
      --allow-scripts       let trusted packages and the project run install scripts

Only look, change nothing:
  sclone scan [path]        scan a folder or file (default: this folder)
  sclone scan <url>         scan a repository without cloning it
      -b, --branch <name>   scan this branch
      --all-branches        scan every branch
      --pr <number>         scan one pull request
      --prs                 scan all open pull requests (needs gh)
      --all                 also show minor notes

Examples:
  sclone scan https://github.com/owner/repo
  sclone https://github.com/owner/repo my-folder
  sclone add zod

If something looks dangerous, sclone asks first. Pressing Enter means No.
Exit codes: 0 done, 1 cancelled or something found, 2 error`;

let statusShown = false;
function clearStatus() {
  if (statusShown) process.stdout.write("\r\x1b[2K");
  statusShown = false;
}

function ask(question: string): Promise<string | null> {
  if (!process.stdin.isTTY || !process.stdout.isTTY) return Promise.resolve(null);
  return new Promise((resolve) => {
    const rl = createInterface({ input: process.stdin, output: process.stdout });
    rl.on("SIGINT", cleanUpAndExit);
    rl.on("close", () => resolve(null));
    rl.question(question, (answer) => {
      resolve(answer);
      rl.close();
    });
  });
}

/** Splits arguments into known flags and the rest; unknown flags are an error. */
function parse(args: string[], known: Record<string, "flag" | "value">) {
  const flags = new Map<string, string>();
  const rest: string[] = [];
  for (let i = 0; i < args.length; i++) {
    const [name, inline] = args[i]!.startsWith("--") ? (args[i]!.split(/=(.*)/s) as [string, string?]) : [args[i]!, undefined];
    if (!name.startsWith("-")) {
      rest.push(args[i]!);
      continue;
    }
    const kind = known[name];
    if (!kind || (kind === "flag" && inline !== undefined)) throw new UserError(`Unknown option: ${printable(name)}`);
    const value = kind === "flag" ? "" : (inline ?? args[++i]);
    if (value === undefined) throw new UserError(`${name} needs a value`);
    flags.set(name, value);
  }
  return { flags, rest };
}

const atMost = (rest: string[], n: number) => {
  if (rest.length > n) throw new UserError(`Unexpected argument: ${printable(rest[n]!)}`);
};

async function main(argv: string[]): Promise<number> {
  const ctx: Context = {
    out: (line) => {
      clearStatus();
      console.log(line);
    },
    progress: (text) => {
      if (!process.stdout.isTTY) return;
      process.stdout.write(`\r\x1b[2K  ${style.cyan("●")} ${text}`);
      statusShown = true;
    },
    ask,
    fetch: (url, init) => fetch(url, init),
    cacheDir: join(process.env.XDG_CACHE_HOME || join(homedir(), ".cache"), "sclone"),
  };
  const [command, ...args] = argv;
  if (!command || command === "help" || command === "--help" || command === "-h") {
    console.log(HELP);
    return command ? 0 : 2;
  }
  if (command === "--version" || command === "-v") {
    console.log(version);
    return 0;
  }
  if (command === "pull") {
    atMost(parse(args, {}).rest, 0);
    return pull(ctx);
  }
  if (command === "switch") {
    const { rest } = parse(args, {});
    if (!rest.length) throw new UserError("Which branch? Usage: sclone switch <branch>");
    atMost(rest, 1);
    return switchBranch(ctx, rest[0]!);
  }
  if (command === "scan") {
    const { flags, rest } = parse(args, { "--all": "flag", "-b": "value", "--branch": "value", "--all-branches": "flag", "--pr": "value", "--prs": "flag" });
    atMost(rest, 1);
    const branch = flags.get("--branch") ?? flags.get("-b");
    const url = rest[0] && !existsSync(rest[0]) && /^[\w+.-]+:|^[\w.-]+@[\w.-]+:/.test(rest[0]) ? rest[0] : undefined;
    const choices: Selection[] = [];
    if (branch !== undefined) choices.push({ kind: "one", branch });
    if (flags.has("--all-branches")) choices.push({ kind: "branches" });
    if (flags.has("--prs")) choices.push({ kind: "pulls" });
    const pr = flags.get("--pr");
    if (pr !== undefined) {
      if (!/^#?[1-9]\d{0,8}$/.test(pr)) throw new UserError("--pr needs a number, for example --pr 12");
      choices.push({ kind: "pull", number: Number(pr.replace("#", "")) });
    }
    if (choices.length > 1) throw new UserError("Use only one of --branch, --all-branches, --pr and --prs");
    if (url) return scanRemote(ctx, { url, select: choices[0] ?? { kind: "one" }, all: flags.has("--all") });
    if (choices.length) throw new UserError("Branches and pull requests can only be scanned with a repository address");
    return scan(ctx, rest[0], flags.has("--all"));
  }
  if (command === "install" || command === "i") {
    const { flags, rest } = parse(args, { "--allow-scripts": "flag" });
    if (rest.length) throw new UserError('To add packages, use "sclone add"');
    return install(ctx, { packages: [], flags: [], allowScripts: flags.has("--allow-scripts") });
  }
  if (command === "add") {
    const { flags, rest } = parse(args, { "--allow-scripts": "flag", "-d": "flag", "--dev": "flag", "--optional": "flag", "-E": "flag", "--exact": "flag" });
    if (!rest.length) throw new UserError("Which package? Usage: sclone add <package...>");
    const allowScripts = flags.delete("--allow-scripts");
    return install(ctx, { packages: rest, flags: [...flags.keys()], allowScripts });
  }
  const { flags, rest } = parse(command === "clone" ? args : argv, { "-b": "value", "--branch": "value", "--depth": "value" });
  if (!rest.length) throw new UserError("Which repository? Usage: sclone <url> [folder]");
  atMost(rest, 2);
  return clone(ctx, { url: rest[0]!, dir: rest[1], branch: flags.get("--branch") ?? flags.get("-b"), depth: flags.get("--depth") });
}

process.on("SIGINT", cleanUpAndExit);
process.on("SIGTERM", cleanUpAndExit);
process.on("SIGHUP", cleanUpAndExit);

try {
  process.exit(await main(process.argv.slice(2)));
} catch (error) {
  const message = error instanceof UserError ? error.message : `Unexpected error, so nothing was approved: ${printable(String(error), 300)}`;
  clearStatus();
  console.error(`\n  ${style.red("✗")} ${message.replaceAll("\n", "\n  ")}\n`);
  process.exit(2);
}
