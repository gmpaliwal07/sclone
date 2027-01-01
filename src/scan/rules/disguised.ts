import type { Finding, Origin, SourceFile } from "../../types";
import { printable } from "../util";
import { posix } from "node:path";

const MEDIA = new Set("png jpg jpeg gif webp ico bmp avif woff woff2 ttf otf eot mp3 mp4 wav ogg webm pdf".split(" "));
const SCRIPT_TOKENS = /\brequire\s{0,5}\(|\bfunction\b|=>|\beval\s{0,5}\(|\bimport\s|\bprocess\.|^#!/;

export function executableKind(b: Uint8Array): string | undefined {
  if (b[0] === 0x7f && b[1] === 0x45 && b[2] === 0x4c && b[3] === 0x46) return "Linux program";
  if (b[0] === 0x4d && b[1] === 0x5a && b.length > 64) {
    const pe = b[0x3c]! | (b[0x3d]! << 8) | (b[0x3e]! << 16);
    if (b[pe] === 0x50 && b[pe + 1] === 0x45) return "Windows program";
  }
  if ((b[0] === 0xcf || b[0] === 0xce) && b[1] === 0xfa && b[2] === 0xed && b[3] === 0xfe) return "macOS program";
  return undefined;
}

export function symlink(file: SourceFile): Finding[] {
  const target = file.linkTarget!;
  const resolved = posix.normalize(posix.join(posix.dirname(file.path), target));
  const escapes = posix.isAbsolute(target) || resolved === ".." || resolved.startsWith("../");
  if (!escapes && !/^\.git(?:\/|$)/i.test(resolved)) return [];
  return [{ severity: "high", rule: "escaping-symlink", path: file.path, reason: `Link points outside the project: ${printable(target, 80)}` }];
}

export function disguised(file: SourceFile, ext: string, binary: boolean, origin: Origin): Finding[] {
  const kind = executableKind(file.bytes);
  if (kind) {
    if (MEDIA.has(ext)) return [{ severity: "high", rule: "disguised-program", path: file.path, reason: `A ${kind} disguised as .${ext}` }];
    return [{ severity: origin === "repo" ? "high" : "info", rule: "program", path: file.path, reason: `Contains a compiled ${kind}, which cannot be inspected` }];
  }
  if (MEDIA.has(ext) && !binary) {
    const text = new TextDecoder().decode(file.bytes);
    // PDFs often start with plain text. Node cannot run a file that begins with this marker.
    if (ext === "pdf" && text.startsWith("%PDF-")) return [];
    if (SCRIPT_TOKENS.test(text)) return [{ severity: "high", rule: "disguised-script", path: file.path, reason: `Contains script text but is named .${ext}` }];
  }
  return [];
}
