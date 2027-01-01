import type { Finding, TextFile } from "../../types";
import { found } from "../util";
import { DECODE, EVAL, PROCESS } from "./signals";

const NAMES =
  /^(?:[\w-]+\.config(?:\.[\w-]+)?|\.(?:eslintrc|babelrc|prettierrc|stylelintrc|lintstagedrc|mocharc|pnpmfile|postcssrc)|gulpfile|gruntfile|karma\.conf|metro\.config|truffle)\.(?:[cm]?[jt]s)$/;

export const isExecutableConfig = (name: string) => NAMES.test(name);

/** Reading the current commit is a common, harmless reason for a config file to launch a program. */
const GIT_ONLY = /\b(?:exec|execSync|execFileSync|spawnSync)\s{0,5}\(\s{0,5}["'`]git\b/g;
const ANY_LAUNCH = /\b(?:exec|execSync|execFile|execFileSync|spawn|spawnSync|fork)\s{0,5}\(/g;
/** Real network use only: type comments and names such as "axios" are common in config files. */
const NETWORK =
  /\bfetch\s{0,5}\(|\bhttps?\s{0,5}\.\s{0,5}(?:get|request)\s{0,5}\(|\baxios\s{0,5}(?:\(|\.\s{0,5}(?:get|post|request)\s{0,5}\()|\bnew\s{1,5}(?:XMLHttpRequest|WebSocket)\b|(?:\brequire\s{0,5}\(|\bimport\s{0,5}\(|\bfrom|\bimport)\s{0,5}["'`](?:(?:node:)?(?:https?|net|dgram|dns|tls)|axios|node-fetch|got|undici)["'`](?!\s{0,5}\)\s{0,5}\.\s{0,5}[A-Z])/;
const SHORT_BLOB = /["'`][A-Za-z0-9+/=]{200,}["'`]/;
const LONG_LINE = 1000;

/** Config files run on every dev server start or build, so they are held to a stricter standard. */
export function configFiles(file: TextFile): Finding[] {
  if (file.origin !== "repo" || !isExecutableConfig(file.name)) return [];
  const { text } = file;
  const out: Finding[] = [];
  const check = (pattern: RegExp, rule: string, reason: string) => {
    const m = pattern.exec(text);
    if (m) out.push(found(file, "high", rule, reason, m.index));
  };
  check(EVAL, "config-eval", "This config file runs text as code");
  check(DECODE, "config-decode", "This config file decodes hidden text");
  check(SHORT_BLOB, "config-blob", "This config file contains encoded text");
  check(NETWORK, "config-network", "This config file uses the network each time it runs");

  const proc = PROCESS.exec(text);
  if (proc) {
    const launches = text.match(ANY_LAUNCH)?.length ?? 0;
    const git = text.match(GIT_ONLY)?.length ?? 0;
    if (launches === 0 || launches !== git) out.push(found(file, "high", "config-process", "This config file launches programs each time it runs", proc.index));
  }

  let start = 0;
  while (start < text.length) {
    let end = text.indexOf("\n", start);
    if (end === -1) end = text.length;
    if (end - start > LONG_LINE) {
      out.push(found(file, "high", "config-long-line", `This config file has a ${end - start}-character line, which can hide code`, start));
      break;
    }
    start = end + 1;
  }
  return out;
}
