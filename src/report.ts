import type { CommitScan } from "./scan/refs";
import type { Context, Finding, Severity } from "./types";
import { printable } from "./scan/util";

const ORDER: Severity[] = ["critical", "high", "medium", "info"];
const useColor = () => Boolean(process.stdout.isTTY) && !process.env.NO_COLOR;
const paint = (code: string) => (text: string) => (useColor() ? `\x1b[${code}m${text}\x1b[0m` : text);
export const style = { bold: paint("1"), dim: paint("2"), green: paint("32"), red: paint("1;31"), yellow: paint("33"), cyan: paint("36") };
const LABEL: Record<Severity, (text: string) => string> = { critical: paint("1;97;41"), high: paint("1;30;101"), medium: paint("30;43"), info: paint("2") };

const width = () => Math.min(process.stdout.columns || 100, 110);
const PREVIEW = 10;

export const needsDecision = (findings: Finding[]) => findings.some((f) => f.severity !== "info");

export function title(ctx: Context, text: string, detail?: string): void {
  ctx.out(`\n  ${style.cyan("◆")} ${style.bold("sclone")}  ${text}`);
  if (detail) ctx.out(`    ${style.dim(detail)}`);
  ctx.out("");
}

export const done = (ctx: Context, text: string, detail = "") => ctx.out(`  ${style.green("✓")} ${text}${detail ? `  ${style.dim(detail)}` : ""}`);

function wrap(text: string, max: number): string[] {
  const lines = [""];
  for (const word of text.split(" ")) {
    const last = lines[lines.length - 1]!;
    if (last && last.length + word.length + 1 > max) lines.push(word);
    else lines[lines.length - 1] = last ? `${last} ${word}` : word;
  }
  return lines;
}

interface Group {
  severity: Severity;
  places: string[];
  findings: Finding[];
}

/** One entry per file; files with exactly the same problems share an entry. */
function group(findings: Finding[]): Group[] {
  const files = new Map<string, Finding[]>();
  for (const f of findings) files.set(f.path, [...(files.get(f.path) ?? []), f]);
  const groups = new Map<string, Group>();
  for (const [path, list] of files) {
    list.sort((a, b) => ORDER.indexOf(a.severity) - ORDER.indexOf(b.severity));
    const line = list.find((f) => f.line)?.line;
    const place = printable(path, 200) + (line ? `:${line}` : "");
    const key = list.map((f) => f.severity + f.reason).join("\n");
    const same = groups.get(key);
    if (same) same.places.push(place);
    else groups.set(key, { severity: list[0]!.severity, places: [place], findings: list });
  }
  return [...groups.values()].sort((a, b) => ORDER.indexOf(a.severity) - ORDER.indexOf(b.severity) || a.places[0]!.localeCompare(b.places[0]!));
}

function show(ctx: Context, g: Group): void {
  const [first, ...others] = g.places;
  ctx.out(`  ${LABEL[g.severity](` ${g.severity.toUpperCase()} `)} ${style.bold(first!)}`);
  for (const place of others) ctx.out(`  ${" ".repeat(g.severity.length + 2)} ${style.bold(place)}`);
  for (const reason of new Set(g.findings.map((f) => f.reason))) {
    wrap(reason, width() - 8).forEach((line, i) => ctx.out(`    ${i ? " " : style.dim("•")} ${line}`));
  }
  const excerpt = g.findings.find((f) => f.excerpt)?.excerpt;
  if (excerpt) ctx.out(style.dim(`    │ ${excerpt.length > width() - 8 ? excerpt.slice(0, width() - 9) + "…" : excerpt}`));
  ctx.out("");
}

export function report(ctx: Context, findings: Finding[], all = false): void {
  const groups = group(all ? findings : findings.filter((f) => f.severity !== "info"));
  ctx.out("");
  for (const g of all ? groups : groups.slice(0, PREVIEW)) show(ctx, g);
  if (all) return;
  if (groups.length > PREVIEW) ctx.out(style.dim(`  … and ${groups.length - PREVIEW} more\n`));
  // Gaps in the scan are always stated, even when nothing else was found.
  const info = findings.filter((f) => f.severity === "info");
  const gaps = group(info.filter((f) => f.rule === "not-scanned"));
  for (const g of gaps.slice(0, 5)) {
    ctx.out(style.dim(`  Not scanned: ${g.places.slice(0, 3).join(", ")}${g.places.length > 3 ? ` and ${g.places.length - 3} more` : ""}`));
    for (const line of wrap(g.findings[0]!.reason, width() - 6)) ctx.out(style.dim(`    ${line}`));
  }
  if (gaps.length > 5) ctx.out(style.dim(`  … and ${gaps.length - 5} more not scanned`));
  const rest = info.filter((f) => f.rule !== "not-scanned").length;
  if (rest) ctx.out(style.dim(`  ${rest} minor note${rest === 1 ? "" : "s"} hidden`));
  if (gaps.length || rest) ctx.out("");
}

const VERDICTS = {
  critical: { paint: style.red, label: "✗ DANGEROUS", text: "This looks like malware. Do not run this code." },
  high: { paint: style.red, label: "✗ SUSPICIOUS", text: "Look at this yourself before you trust it." },
  medium: { paint: style.yellow, label: "! CHECK FIRST", text: "Unusual, but often harmless. Read the reasons first." },
  info: { paint: style.green, label: "✓ LOOKS CLEAN", text: "No known malware tricks found." },
};

function judge(findings: Finding[]) {
  const count = (s: Severity) => findings.filter((f) => f.severity === s).length;
  const level = ORDER.find((s) => count(s)) ?? "info";
  return { ...VERDICTS[level], counts: ORDER.slice(0, 3).filter((s) => count(s)).map((s) => `${count(s)} ${s}`).join(" · ") };
}

const rule = (ctx: Context) => ctx.out(style.dim(`  ${"─".repeat(width() - 4)}`));

export function verdict(ctx: Context, findings: Finding[]): void {
  const v = judge(findings);
  rule(ctx);
  ctx.out(`  ${v.paint(v.label)}  ${v.text}${v.counts ? `  ${style.dim(v.counts)}` : ""}`);
}

/** One branch or pull request in a scan of several. */
export interface Checked {
  label: string;
  requested: boolean;
  isDefault?: boolean;
  /** Missing when it could not be checked; `problem` then says why. */
  scan?: CommitScan;
  problem?: string;
}

const identity = (f: Finding) => JSON.stringify([f.rule, f.path, f.reason, f.excerpt]);

/** Reports on several branches or pull requests. Returns true only if every requested one was checked and is clean. */
export function summarise(ctx: Context, results: Checked[], noun: string, all = false): boolean {
  const base = results.find((r) => r.isDefault && r.scan);
  const known = new Set(base?.scan!.findings.map(identity));
  const column = Math.max(...results.map((r) => printable(r.label, 50).length));
  ctx.out("");
  for (const r of results) {
    const name = printable(r.label, 50).padEnd(column);
    const note = r.isDefault ? style.dim(r.requested ? "  default branch" : "  default branch, for comparison") : "";
    if (!r.scan) {
      ctx.out(`  ${style.bold(name)}  ${style.yellow("? NOT CHECKED")}  ${r.problem}`);
      continue;
    }
    const v = judge(r.scan.findings);
    const fresh = r === base || !base ? 0 : r.scan.findings.filter((f) => f.severity !== "info" && !known.has(identity(f))).length;
    ctx.out(`  ${style.bold(name)}  ${v.paint(v.label)}${v.counts ? `  ${style.dim(v.counts)}` : ""}${fresh ? `  ${style.red(`${fresh} new`)}` : ""}${note}`);
  }

  // Branches with exactly the same new problems share one section.
  const sections = new Map<string, { names: string[]; findings: Finding[]; inherited: number }>();
  for (const r of results) {
    if (!r.scan || !(all || needsDecision(r.scan.findings))) continue;
    const own = r === base ? r.scan.findings : r.scan.findings.filter((f) => !known.has(identity(f)));
    const inherited = r === base ? 0 : r.scan.findings.filter((f) => f.severity !== "info" && known.has(identity(f))).length;
    const key = JSON.stringify([own.map(identity).sort(), inherited, r === base]);
    const same = sections.get(key);
    if (same) same.names.push(r.label);
    else sections.set(key, { names: [r.label], findings: own, inherited });
  }
  for (const s of sections.values()) {
    ctx.out(`\n  ${style.cyan("▸")} ${style.bold(s.names.map((n) => printable(n, 80)).join(", "))}`);
    if (s.inherited) ctx.out(style.dim(`    ${s.inherited} problem${s.inherited === 1 ? " is" : "s are"} the same as on ${printable(base!.label, 60)}`));
    if (all ? s.findings.length : needsDecision(s.findings)) report(ctx, s.findings, all);
  }

  const requested = results.filter((r) => r.requested);
  const bad = requested.filter((r) => r.scan && needsDecision(r.scan.findings));
  const missing = requested.filter((r) => !r.scan);
  const worst = judge(bad.flatMap((r) => r.scan!.findings));
  if (!sections.size) ctx.out("");
  rule(ctx);
  if (bad.length) ctx.out(`  ${worst.paint(worst.label)}  ${bad.length} of ${requested.length} ${noun} ${bad.length === 1 ? "needs" : "need"} attention.`);
  if (missing.length) ctx.out(`  ${style.yellow("? NOT FINISHED")}  ${missing.length} of ${requested.length} ${noun} could not be checked.`);
  if (!bad.length && !missing.length) ctx.out(`  ${worst.paint(worst.label)}  Nothing suspicious found (${requested.length} checked).`);
  return !bad.length && !missing.length;
}

/** Shows the findings and asks whether to go on. Anything but a clear yes means no. */
export async function decide(ctx: Context, findings: Finding[], action: string): Promise<boolean> {
  report(ctx, findings);
  verdict(ctx, findings);
  if (!needsDecision(findings)) return true;
  for (;;) {
    const answer = await ctx.ask(`\n  ${style.bold(`${action} anyway?`)}  y = yes   N = no   v = view everything  ${style.cyan("›")} `);
    if (answer === null) {
      ctx.out("\n  Nobody is available to answer, so this was cancelled.");
      return false;
    }
    const a = answer.trim().toLowerCase();
    if (a === "y" || a === "yes") return true;
    if (a === "v") {
      report(ctx, findings, true);
      verdict(ctx, findings);
    } else if (a === "" || a === "n" || a === "no") return false;
  }
}
