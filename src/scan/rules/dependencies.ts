import type { Finding, TextFile } from "../../types";
import { found, parseJsonc, printable } from "../util";

const POPULAR = `react react-dom next express lodash axios chalk commander typescript webpack rollup vite vitest eslint prettier
tailwindcss postcss autoprefixer mongoose sequelize prisma discord.js dotenv nodemon jsonwebtoken bcrypt bcryptjs socket.io
moment dayjs date-fns uuid nanoid cross-env cross-spawn rimraf glob minimist yargs inquirer request puppeteer playwright
electron ethers web3 viem wagmi hardhat redux react-redux zustand immer rxjs svelte angular jquery bootstrap fastify
hono drizzle-orm passport multer helmet morgan winston pino debug semver async bluebird underscore ramda cheerio jsdom
sharp esbuild turbo husky lint-staged concurrently ts-node mocha chai sinon cypress storybook framer-motion react-router
react-router-dom react-hook-form styled-components classnames body-parser cookie-parser nodemailer stripe openai mysql2
sqlite3 better-sqlite3 mongodb redis ioredis graphql apollo-server ws colors color ansi-styles strip-ansi supports-color
execa node-fetch form-data qs mkdirp fs-extra chokidar babel-loader css-loader style-loader`.split(/\s+/);
const popular = new Set(POPULAR);
/** Legitimate packages whose names happen to resemble a popular one. */
const LEGITIMATE = new Set(["preact", "preact-dom", "enzyme", "radix", "tsx", "color2k", "momento", "redis-om", "rimraf2", "glob2", "colord", "colorjs", "async3"]);

/** True when the names differ by one inserted, removed, replaced or swapped character. */
export function oneEditApart(a: string, b: string): boolean {
  if (a === b || Math.abs(a.length - b.length) > 1) return false;
  let i = 0;
  while (i < a.length && a[i] === b[i]) i++;
  if (a.length === b.length) {
    return a.slice(i + 1) === b.slice(i + 1) || (a[i] === b[i + 1] && a[i + 1] === b[i] && a.slice(i + 2) === b.slice(i + 2));
  }
  return a.length > b.length ? a.slice(i + 1) === b.slice(i) : a.slice(i) === b.slice(i + 1);
}

export function looksLike(name: string): string | undefined {
  if (name.length < 5 || popular.has(name) || LEGITIMATE.has(name)) return undefined;
  return POPULAR.find((p) => p.length >= 5 && oneEditApart(name, p));
}

export function customRegistries(npmrc: string): string[] {
  return [...npmrc.matchAll(/^\s*(?:@[\w.-]+:)?registry\s*=\s*["']?([^\s"']+)/gm)]
    .map((m) => m[1]!)
    .filter((url) => !/^https:\/\/registry\.(?:npmjs\.org|yarnpkg\.com)(?:\/|$)/.test(url));
}

export function dependencies(file: TextFile): Finding[] {
  if (file.origin !== "repo") return [];
  if (file.name === ".npmrc") {
    return customRegistries(file.text).map((url) => found(file, "medium", "custom-registry", `Downloads packages from ${printable(url, 80)}`, file.text.indexOf(url)));
  }
  if (file.name !== "package.json") return [];

  let json: any;
  try {
    json = parseJsonc(file.text);
  } catch {
    return []; // Already reported by the auto-run rule.
  }
  const out: Finding[] = [];
  for (const field of ["dependencies", "devDependencies", "optionalDependencies"]) {
    for (const [name, spec] of Object.entries(json?.[field] ?? {})) {
      if (typeof spec !== "string") continue;
      const at = Math.max(0, file.text.indexOf(`"${name}"`));
      const similar = looksLike(name);
      if (similar) out.push(found(file, "medium", "similar-name", `"${printable(name, 60)}" is one character away from the popular package "${similar}"`, at));
      if (/^(?:git\+)?http:|^git:/.test(spec)) out.push(found(file, "medium", "insecure-dependency", `"${printable(name, 60)}" is downloaded over an unencrypted connection`, at));
      else if (/^(?:git\+|https:|github:|gitlab:|bitbucket:|[\w.-]+\/[\w.-]+(?:#|$))/.test(spec)) {
        out.push(found(file, "medium", "non-registry-dependency", `"${printable(name, 60)}" does not come from the npm registry: ${printable(spec, 80)}`, at));
      }
    }
  }
  return out;
}
