import type { Finding, TextFile } from "../../types";
import { found } from "../util";
import { DECODE, EVAL, FILE_READ, NETWORK, PROCESS } from "./signals";

const RUNNER = String.raw`(?:\beval|\bnew\s{1,5}Function|\bFunction|\bFunction\.constructor|\bvm\.runIn\w{1,20})\s{0,5}\(\s{0,5}(?:["'\x60][\w, ]{0,40}["'\x60]\s{0,5},\s{0,5}){0,3}`;
const DECODER = String.raw`(?:atob\s{0,5}\(|Buffer\.from\s{0,5}\(|unescape\s{0,5}\(|String\.fromCharCode|decodeURIComponent\s{0,5}\(\s{0,5}(?:atob|escape))`;

const RUNS_DECODED = new RegExp(`${RUNNER}(?:await\\s{1,5})?(?:\\w{1,30}\\.decode\\s{0,5}\\(\\s{0,5})?${DECODER}`);
const RUNS_RESPONSE = new RegExp(
  `${RUNNER}(?:\\(?\\s{0,5}await\\b[^;\\n]{0,80}\\b(?:fetch|axios|text\\s{0,5}\\()|(?!document\\b)[\\w$]{1,30}(?:\\.\\w{1,30}){0,3}\\.(?:data|body|responseText)\\b)`,
);
const THEN_EVAL = /\.then\s{0,5}\(\s{0,5}eval\s{0,5}\)/;
const VARIABLE_DECODED = new RegExp(`\\b([A-Za-z_$][\\w$]{0,40})\\s{0,5}=\\s{0,5}(?:await\\s{1,5})?${DECODER}`, "g");
const VARIABLE_FETCHED = /\b([A-Za-z_$][\w$]{0,40})\s{0,5}=\s{0,5}\(?\s{0,5}await\b[^;\n]{0,120}(?:\bfetch\s{0,5}\(|\baxios\b|\.text\s{0,5}\(\s{0,5}\))/g;
const EVAL_VARIABLE = new RegExp(`${RUNNER}([A-Za-z_$][\\w$]{0,40})\\s{0,5}[),.]`, "g");
const EXEC_DOWNLOAD = /\b(?:exec|execSync|spawn|spawnSync)\s{0,5}\([^;\n]{0,200}\b(?:curl|wget|mshta|certutil|(?:powershell|pwsh)\b[^;\n]{0,200}(?:Invoke-WebRequest|Invoke-Expression|DownloadString|DownloadFile|\biwr\b|\biex\b|\s-e(?:nc|ncodedcommand)?\s))\b/i;

// Some words are written as [x] so that sclone does not report its own patterns.
const SECRETS =
  /\bid_(?:rsa|ed25519|ecdsa)\b|\.ssh[\/\\"'`]|Login[ ]Data\b|Local[ ]Extension[ ]Settings|\bn[k]bihfbeogaeaoehlefnkodbefgpgknn\b|\bwallet\.dat\b|\.config\/solana|\bexodus\.wallet\b|\.gn[u]pg\b|\.git-cred[e]ntials\b|login\.keychain|\bcookies\.sqlite\b|\.aws\/credentials/;
const STARTUP_FILES = /["'`\/]\.(?:bashrc|zshrc|bash_profile|profile)\b|fish\/config\.fish|\.config\/autostart|Launch[A]gents|CurrentVersion\\{1,2}Run\b|authorized[_]keys/;
const FILE_WRITE = /\b(?:appendFile|writeFile)(?:Sync)?\b|\bBun\.write\b/;
const DUMPS_ENV = /JSON\.stringify\s{0,5}\(\s{0,5}process\.env\s{0,5}[),]/;

const PYTHON_DECODED = /\bexec\s{0,5}\([^\n]{0,200}(?:b64decode|decompress|fromhex|urlopen|requests\.get)/;
const PYTHON_NETWORK = /\burlopen\b|\burllib\.request\b|\brequests\.(?:get|post)\b|\bhttpx\.|\baiohttp\b/;
const PYTHON_RUNS_JS = /\bsubprocess\.\w{1,20}\s{0,5}\(\s{0,40}\[?\s{0,40}["'](?:node|bun|deno)\b|\bos\.(?:system|popen)\s{0,5}\(\s{0,5}f?["'](?:node|bun|deno)\b/;
/** Code stored in a blockchain transaction cannot be taken down, so malware fetches its next stage from there. */
const CHAIN_READ = /\beth_getTransactionByHash\b/;
const RUNS_ANYTHING = /\bsubprocess\.|\bexec\s{0,5}\(|\beval\s{0,5}\(|\bnew\s{1,5}Function\b|child_process/;
const SHELL_DECODED = /base64\s+(?:-d|-D|--decode)[^\n|]{0,100}\|\s{0,5}(?:ba|z|da)?sh\b|\/dev\/tcp\/\d|\bnc\s+-e\b/;

function runsVariable(text: string, sources: RegExp): number {
  const names = new Set<string>();
  for (const m of text.matchAll(sources)) names.add(m[1]!);
  if (names.size === 0) return -1;
  for (const m of text.matchAll(EVAL_VARIABLE)) if (names.has(m[1]!)) return m.index;
  return -1;
}

export function behaviour(file: TextFile): Finding[] {
  const { text } = file;
  const out: Finding[] = [];

  if (["py", "pyw"].includes(file.ext)) {
    const m = PYTHON_DECODED.exec(text);
    if (m) out.push(found(file, "critical", "runs-hidden-code", "Decodes or downloads text and runs it as code", m.index));
    const js = PYTHON_RUNS_JS.exec(text);
    const chain = CHAIN_READ.exec(text);
    if (chain && RUNS_ANYTHING.test(text)) out.push(found(file, "critical", "runs-downloaded-code", "Reads a blockchain transaction and can run code, a known way to deliver malware", chain.index));
    else if (js && PYTHON_NETWORK.test(text)) out.push(found(file, "high", "runs-downloaded-code", "Python code that uses the network and also runs JavaScript", js.index));
    return out;
  }
  const shell = ["sh", "bash", "zsh", "fish", ""].includes(file.ext) ? SHELL_DECODED.exec(text) : null;
  if (shell) out.push(found(file, "critical", "runs-hidden-code", "Runs decoded text in a shell or opens a remote shell", shell.index));
  if (!file.isCode) return out;

  const evalAt = EVAL.exec(text)?.index ?? -1;
  if (evalAt !== -1) {
    // Short variable names collide in minified bundles, so variable tracking is only used on readable code.
    const decoded = RUNS_DECODED.exec(text)?.index ?? (file.isMinified ? -1 : runsVariable(text, VARIABLE_DECODED));
    const fetched = RUNS_RESPONSE.exec(text)?.index ?? THEN_EVAL.exec(text)?.index ?? (file.isMinified ? -1 : runsVariable(text, VARIABLE_FETCHED));
    if (decoded !== -1) out.push(found(file, "critical", "runs-hidden-code", "Decodes hidden text and runs it as code", decoded));
    if (fetched !== -1) out.push(found(file, "critical", "runs-downloaded-code", "Downloads text and runs it as code", fetched));
    if (decoded === -1 && fetched === -1) {
      const nearby = text.slice(Math.max(0, evalAt - 300), evalAt + 300);
      if (!file.isMinified && file.origin === "repo" && DECODE.test(nearby)) {
        out.push(found(file, "high", "eval-near-decoder", "Evaluates text as code right next to a decoder", evalAt));
      } else out.push(found(file, "info", "eval", "Evaluates text as code", evalAt));
    }
  }

  const chain = CHAIN_READ.exec(text);
  if (chain && !file.isMinified && file.origin === "repo" && RUNS_ANYTHING.test(text)) out.push(found(file, "high", "runs-downloaded-code", "Reads a blockchain transaction and can run code, a known way to deliver malware", chain.index));

  const download = EXEC_DOWNLOAD.exec(text);
  if (download) out.push(found(file, "high", "runs-downloader", "Launches a download tool from JavaScript", download.index));

  const network = NETWORK.test(text);
  const secret = SECRETS.exec(text);
  if (secret) {
    const steals = network && FILE_READ.test(text);
    if (steals && !file.isMinified) out.push(found(file, "critical", "reads-secrets", "Refers to private keys, browser data or wallets, reads files, and uses the network", secret.index));
    else out.push(found(file, file.isMinified ? "info" : "medium", "secret-path", "Refers to private keys, browser data or wallets", secret.index));
  }
  const env = DUMPS_ENV.exec(text);
  if (env && !file.isMinified) out.push(found(file, network ? "high" : "info", "dumps-environment", network ? "Collects all environment variables and uses the network" : "Collects all environment variables", env.index));

  const startup = STARTUP_FILES.exec(text);
  if (startup && FILE_WRITE.test(text)) {
    out.push(found(file, file.isMinified ? "info" : network ? "high" : "medium", "startup-file", "Refers to files that run at login, and writes files", startup.index));
  }

  const proc = PROCESS.exec(text);
  if (proc) out.push(found(file, "info", "launches-process", "Can launch other programs", proc.index));
  return out;
}
