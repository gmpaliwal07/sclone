export type Severity = "critical" | "high" | "medium" | "info";

export interface Finding {
  severity: Severity;
  rule: string;
  path: string;
  line?: number;
  excerpt?: string;
  reason: string;
}

/** Where a file came from. Published packages legitimately contain minified code and binaries. */
export type Origin = "repo" | "package";

export interface SourceFile {
  path: string;
  /** Empty when the file was too large to load. */
  bytes: Uint8Array;
  size: number;
  /** Set for symlinks. */
  linkTarget?: string;
  /** Set for git submodules, which are never fetched. */
  submodule?: boolean;
}

/** A decoded text file, as passed to the text rules. */
export interface TextFile {
  path: string;
  /** Lower-case file name without directories. */
  name: string;
  /** Lower-case extension, without the dot. */
  ext: string;
  text: string;
  origin: Origin;
  isCode: boolean;
  isMinified: boolean;
}

/** Everything that touches the user or the network, so tests can replace it. */
export interface Context {
  out(line: string): void;
  /** Shows a temporary status line, replaced by the next output. */
  progress(text: string): void;
  /** Reads one answer. Returns null when nobody can answer (not a terminal, or end of input). */
  ask(question: string): Promise<string | null>;
  fetch(url: string, init?: RequestInit): Promise<Response>;
  /** Directory for remembered package approvals. */
  cacheDir: string;
  /** Tests only: permits local paths as clone sources. Not reachable from the command line. */
  allowLocal?: boolean;
}

export class UserError extends Error {}
