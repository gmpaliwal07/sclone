import type { Finding, TextFile } from "../../types";
import { found, isSuspiciousCommand, parseJsonc, printable } from "../util";

const PHP_DECODED = /\b(?:eval|assert)\s{0,5}\(\s{0,5}(?:@?(?:gzinflate|gzuncompress|str_rot13|strrev|rawurldecode)\s{0,5}\(\s{0,5}){0,4}@?base64_decode\s{0,5}\(/i;
const PHP_DOWNLOADED = /\beval\s{0,5}\(\s{0,5}["'?>. ]{0,10}@?(?:file_get_contents|curl_exec)\s{0,5}\(/i;
const PHP_RUNS_JS = /\b(?:exec|shell_exec|passthru|system|popen|proc_open)\s{0,5}\(\s{0,5}["'][^"'\n]{0,60}\b(?:node|bun|deno)\s/i;
const RUBY_DECODED = /\b(?:eval|instance_eval|class_eval)\s{0,5}\(?\s{0,5}(?:Base64\.(?:strict_|urlsafe_)?decode64|Zlib::|URI\.open|Net::HTTP|open\s{0,5}\(\s{0,5}["']https?:)/;
const SETUP_RUNS = /\b(?:subprocess\.|os\.(?:system|popen)\s{0,5}\()/;
const SETUP_DOWNLOADS = /\burlopen\b|\burlretrieve\b|\brequests\.(?:get|post)\b/;
const RUST_DOWNLOADS = /Command::new\s{0,5}\(\s{0,5}"(?:curl|wget|powershell|bash|sh|node)"|\b(?:reqwest|ureq)::/;
/** Build steps that start JavaScript: unusual in Java and Android projects, and used by known malware. */
const BUILD_RUNS_JS = /(?:commandLine|executable|exec)\b[^\n]{0,80}["'](?:node|bun)(?:\.exe)?["']|<executable>\s{0,20}(?:node|bun)\s{0,20}<\/executable>|\bexecutable="(?:node|bun)(?:\.exe)?"/;

const COMPOSER_KNOWN = /^(?:@(?:php artisan|composer|php vendor\/bin)\b|[A-Z]\w*(?:\\+\w+)+::\w+$|(?:vendor\/bin\/)?(?:pint|phpunit|pest|phpstan|php-cs-fixer)\b)/;
const COMPOSER_AUTO = /^(?:pre|post)-(?:install|update|autoload|root-package|create-project|package)/;

export function otherLanguages(file: TextFile): Finding[] {
  const { name, ext, text } = file;
  const out: Finding[] = [];
  const check = (pattern: RegExp, severity: "critical" | "high" | "medium", rule: string, reason: string) => {
    const m = pattern.exec(text);
    if (m) out.push(found(file, severity, rule, reason, m.index));
  };

  if (ext === "php" || name === "artisan") {
    check(PHP_DECODED, "critical", "runs-hidden-code", "Decodes hidden text and runs it as PHP");
    check(PHP_DOWNLOADED, "critical", "runs-downloaded-code", "Downloads text and runs it as PHP");
    if (name === "artisan") check(PHP_RUNS_JS, "high", "suspicious-autorun", "Laravel's command file starts a JavaScript program");
  } else if (ext === "rb" || ext === "gemspec" || name === "gemfile" || name === "rakefile") {
    check(RUBY_DECODED, "critical", "runs-hidden-code", "Decodes or downloads text and runs it as Ruby");
  } else if (name === "setup.py") {
    if (SETUP_DOWNLOADS.test(text)) check(SETUP_RUNS, "high", "suspicious-autorun", "Runs during pip install, uses the network and starts other programs");
  } else if (name === "build.rs") {
    check(RUST_DOWNLOADS, "medium", "autorun", "Runs on every cargo build, and downloads something or starts a shell");
  } else if (/^(?:[\w.-]+\.gradle(?:\.kts)?|pom\.xml|build\.xml)$/.test(name)) {
    check(BUILD_RUNS_JS, "medium", "autorun", "The build starts a JavaScript program");
  } else if (name === "composer.json") {
    let scripts: any;
    try {
      scripts = parseJsonc(text)?.scripts ?? {};
    } catch {
      return [found(file, "medium", "not-verified", "This file could not be parsed, so its install scripts were not checked")];
    }
    for (const [event, value] of Object.entries(scripts)) {
      if (!COMPOSER_AUTO.test(event)) continue;
      for (const command of [value].flat()) {
        if (typeof command !== "string" || (COMPOSER_KNOWN.test(command) && !isSuspiciousCommand(command.replace(/^@php -r\b/, "")))) continue;
        const bad = isSuspiciousCommand(command);
        // Laravel's own template copies .env.example and creates its database file this way.
        const template = /^@php -r "file_exists\('[\w./]+'\) \|\| (?:copy|touch)\('[\w./]+'(?:, '[\w./]+')?\);"$/.test(command);
        if (!template) out.push(found(file, bad ? "high" : "medium", bad ? "suspicious-autorun" : "autorun", `Runs on composer install (${printable(event, 40)}): ${printable(command, 100)}`));
      }
    }
  }
  return out;
}
