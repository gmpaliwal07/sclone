import type { Finding, Severity, TextFile } from "../types";

const UNSAFE = /[\u0000-\u001f\u007f-\u009f\u00ad\u061c\u180e\u200b-\u200f\u2028-\u202e\u2060-\u206f\u3164\ufe00-\ufe0f\ufeff\uffa0\u{e0000}-\u{e01ef}]/gu;

/** Makes untrusted text safe to print: no terminal escapes, no invisible or reordering characters. */
export function printable(text: string, max = 140): string {
  const clean = text.slice(0, max * 2).replace(UNSAFE, (c) => (c === "\t" ? " " : `\\u{${c.codePointAt(0)!.toString(16)}}`));
  return clean.length > max ? clean.slice(0, max) + "…" : clean;
}

export function lineAt(text: string, index: number): number {
  let line = 1;
  for (let i = text.indexOf("\n"); i !== -1 && i < index; i = text.indexOf("\n", i + 1)) line++;
  return line;
}

export function excerptAt(text: string, index: number): string {
  const lineStart = text.lastIndexOf("\n", index - 1) + 1;
  const start = Math.max(lineStart, index - 30);
  const newline = text.indexOf("\n", index);
  const end = Math.min(newline === -1 ? text.length : newline, start + 160);
  return printable(text.slice(start, end).trim());
}

export function found(file: TextFile, severity: Severity, rule: string, reason: string, index?: number): Finding {
  if (index === undefined) return { severity, rule, path: file.path, reason };
  return { severity, rule, path: file.path, reason, line: lineAt(file.text, index), excerpt: excerptAt(file.text, index) };
}

/** Shell commands that have no place in something that runs automatically. */
const SUSPICIOUS_COMMAND =
  /\b(?:curl|wget|powershell|pwsh|mshta|certutil|bitsadmin|osascript|ncat)\b|\bnc\s+-|\/dev\/tcp\/|\bbase64\s+(?:-d|-D|--decode)|\b(?:node|bun|deno|python3?|ruby|perl)\s+(?:-e|-c|--eval|-p)\b|\|\s*(?:ba|z|da|fi)?sh\b|\beval\b|\$\(echo/i;

export const isSuspiciousCommand = (command: string) => SUSPICIOUS_COMMAND.test(command);

export function parseJsonc(text: string): any {
  return (Bun as any).JSONC.parse(text);
}

export function parseToml(text: string): any {
  return (Bun as any).TOML.parse(text);
}
