import type { Finding, TextFile } from "../../types";
import { found } from "../util";
import { EVAL } from "./signals";

const HEX_NAMES = /\b_0x[0-9a-f]{3,8}\b/g;
const ARRAY_ROTATION = /\[\s{0,5}["'`]push["'`]\s{0,5}\]\s{0,5}\(\s{0,5}[\w$]{1,40}\s{0,5}\[\s{0,5}["'`]shift["'`]\s{0,5}\]/;
/** Loader seen in malware appended to postcss/tailwind/next config files. */
const GLOBAL_LOADER = /\bglobal(?:This)?\s{0,5}(?:\[\s{0,5}["'`][^"'`\n]{1,3}["'`]\s{0,5}\]|\.[A-Za-z_])\s{0,5}=\s{0,5}(?:require\b|module\b|["'`][\d\w-]{1,20}["'`]\s{0,5};\s{0,5}(?:var|global|const|let|\())/;
const DOLLAR_DECODER = /\b_\$_[0-9a-f]{4}\b/;
const HEX_ESCAPES = /(?:\\x[0-9a-fA-F]{2}){12,}/g;
const BLOB = /["'`]([A-Za-z0-9+/=_-]{1000,})["'`]/g;
/** WebAssembly, fonts and images, which are routinely embedded as base64. */
const KNOWN_BLOB = /^(?:AGFzbQ|d09G|iVBOR|\/9j\/|R0lGOD|UklGR|AAEAAA|T1RUT|JVBER|PHN2Z)/;
const BIDI = /[\u202a-\u202e\u2066-\u2069]/;
const INVISIBLE_RUN = /[\u200b-\u200d\u2060-\u2064\u3164\uffa0\ufe00-\ufe0f\u{e0000}-\u{e01ef}]{10,}/u;

const HIDDEN_GAP = 150;

/**
 * Finds text that follows a very long run of spaces, pushed out of view in an editor.
 * With afterCode, only counts gaps that come after visible text on the same line.
 */
export function findHiddenCode(text: string, afterCode = false): number {
  let run = 0;
  let visible = false;
  for (let i = 0; i < text.length; i++) {
    const c = text.charCodeAt(i);
    if (c === 32 || c === 9) run++;
    else {
      const lineEnd = c === 10 || c === 13;
      if (run >= HIDDEN_GAP && !lineEnd && (visible || !afterCode)) return i;
      visible = !lineEnd;
      run = 0;
    }
  }
  return -1;
}

export function obfuscation(file: TextFile): Finding[] {
  const out: Finding[] = [];
  const { text } = file;

  const invisible = INVISIBLE_RUN.exec(text);
  if (invisible) out.push(found(file, "high", "invisible-text", "A long run of invisible characters can hide code or instructions", invisible.index));

  if (["md", "mdx", "map", "lock", "svg", "csv", "po"].includes(file.ext)) return out;

  if (file.isCode) {
    const bidi = BIDI.exec(text);
    if (bidi && !file.isMinified) out.push(found(file, "high", "bidi-text", "Direction-changing characters make code display differently from how it runs", bidi.index));

    // Build tools leave deeply indented comments in published packages. Attackers append after real code.
    const hidden = findHiddenCode(text, file.origin === "package");
    if (hidden !== -1) out.push(found(file, "high", "hidden-by-whitespace", "Code is pushed off-screen by a long run of spaces", hidden));
  }

  const names = new Set<string>();
  let first = -1;
  for (const m of text.matchAll(HEX_NAMES)) {
    if (first === -1) first = m.index;
    names.add(m[0]);
    if (names.size >= 5) break;
  }
  const rotation = ARRAY_ROTATION.exec(text);
  const dollar = DOLLAR_DECODER.exec(text);
  if (names.size >= 5) out.push(found(file, "high", "obfuscated-js", "Uses _0x… names typical of a JavaScript obfuscator", first));
  else if (rotation) out.push(found(file, "high", "obfuscated-js", "Contains the string-array decoder of a JavaScript obfuscator", rotation.index));
  else if (dollar) out.push(found(file, "high", "obfuscated-js", "Contains a decoder name used by known malware loaders", dollar.index));

  if (!file.isCode) return out;

  const loader = GLOBAL_LOADER.exec(text);
  if (loader && !file.isMinified) out.push(found(file, "high", "global-loader", "Stores require/module on the global object, as known malware loaders do", loader.index));

  for (const m of text.matchAll(HEX_ESCAPES)) {
    const decoded = m[0].replace(/\\x(..)/g, (_, h) => String.fromCharCode(parseInt(h, 16)));
    if (/^[\x20-\x7e]+$/.test(decoded) && /[a-z]{4}/i.test(decoded)) {
      out.push(found(file, "high", "hex-escaped-text", `Readable text is hidden as hex escapes: "${decoded.slice(0, 60)}"`, m.index));
      break;
    }
  }

  for (const m of text.matchAll(BLOB)) {
    if (KNOWN_BLOB.test(m[1]!)) continue;
    const runs = EVAL.test(text) && !file.isMinified;
    out.push(found(file, runs ? "high" : "info", "encoded-blob", runs ? "Large encoded text in a file that also evaluates text as code" : "Large encoded text", m.index));
    break;
  }
  return out;
}
