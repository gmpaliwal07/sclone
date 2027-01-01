/**
 * Patterns shared by several rules. Input is hostile, so every pattern must run in
 * roughly linear time: no nested or unbounded overlapping quantifiers.
 */
export const EVAL = /\beval\s{0,5}\(|\bnew\s{1,5}Function\b|\bFunction\s{0,5}\(\s{0,5}["'`]|\bFunction\.constructor\b|\bvm\.(?:runIn\w{1,20}|Script|compileFunction)\b|\._compile\s{0,5}\(|\bconstructor\s{0,5}\(\s{0,5}["'`]return\b/;

export const DECODE = /\batob\s{0,5}\(|\bBuffer\.from\s{0,5}\([^)\n]{1,2000},\s{0,5}["'`](?:base64|base64url|hex)["'`]|\bunescape\s{0,5}\(|\bString\.fromCharCode\b|\bfromBase64\s{0,5}\(/;

export const PROCESS = /["'`](?:node:)?child_process["'`]|\bBun\.(?:spawn|spawnSync|\$)|\bDeno\.(?:Command|run)\b/;

export const NETWORK = /\bfetch\s{0,5}\(|\bhttps?\s{0,5}\.\s{0,5}(?:get|request)\s{0,5}\(|\baxios\b|\bXMLHttpRequest\b|\bnew\s{1,5}WebSocket\b|["'`](?:node:)?(?:https?|net|dgram|dns|tls)["'`]|\bgot\s{0,5}\(/;

export const FILE_READ = /\breadFile(?:Sync)?\b|\bcreateReadStream\b|\bcopyFile(?:Sync)?\b|\breaddir(?:Sync)?\b|\bBun\.file\b/;
