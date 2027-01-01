import { lstatSync, mkdtempSync, readdirSync, rmSync } from "node:fs";
import { join } from "node:path";

const folders = new Set<string>();
const NAME = /^\.?sclone-(\d+)-[A-Za-z0-9]{6}$/;

function isRunning(pid: number): boolean {
  try {
    process.kill(pid, 0);
    return true;
  } catch (error) {
    return (error as NodeJS.ErrnoException).code !== "ESRCH";
  }
}

/** Removes downloads left by an sclone that was killed or lost power before it could tidy up. */
export function removeLeftovers(parent: string): void {
  for (const name of readdirSync(parent)) {
    const pid = NAME.exec(name)?.[1];
    if (!pid || isRunning(Number(pid))) continue;
    const path = join(parent, name);
    try {
      const stat = lstatSync(path);
      if (stat.isDirectory() && stat.uid === process.getuid?.()) rmSync(path, { recursive: true, force: true });
    } catch {} // Another sclone may have removed it already.
  }
}

/**
 * Runs a task with a temporary folder that only this user can open. It is removed
 * afterwards, including on Ctrl+C. The name holds the process id for removeLeftovers.
 */
export async function withFolder<T>(parent: string, hidden: boolean, task: (folder: string) => Promise<T>): Promise<T> {
  removeLeftovers(parent);
  const folder = mkdtempSync(join(parent, `${hidden ? "." : ""}sclone-${process.pid}-`));
  folders.add(folder);
  try {
    return await task(folder);
  } finally {
    rmSync(folder, { recursive: true, force: true });
    folders.delete(folder);
  }
}

const undo = new Set<() => void>();

/** Registers a step that restores the user's files if the program is interrupted. */
export function onInterrupt(step: () => void): () => void {
  undo.add(step);
  return () => undo.delete(step);
}

export function cleanUpAndExit(): never {
  for (const step of undo) step();
  for (const folder of folders) rmSync(folder, { recursive: true, force: true });
  process.stderr.write("\n\n  Cancelled. Temporary files were deleted.\n");
  process.exit(1);
}
