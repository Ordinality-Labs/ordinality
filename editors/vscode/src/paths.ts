import * as path from "node:path";

export interface ToPosixRepoRelativeOptions {
  excludeVcsMetadata?: boolean;
}

/**
 * Converts `fsPath` to a POSIX-separated path relative to `repoRoot`.
 * Returns `undefined` when `fsPath` equals `repoRoot`, escapes above
 * `repoRoot`, resolves to an absolute path (e.g. across Windows drives), or
 * (when `options.excludeVcsMetadata` is true) lies inside `.ord` or `.git`.
 */
export function toPosixRepoRelative(
  repoRoot: string,
  fsPath: string,
  options?: ToPosixRepoRelativeOptions
): string | undefined {
  const rel = path.relative(repoRoot, fsPath);
  if (!rel || rel === "." || rel.startsWith("..") || path.isAbsolute(rel)) {
    return undefined;
  }
  const posix = rel.split(path.sep).join("/");
  if (
    options?.excludeVcsMetadata &&
    (posix === ".ord" ||
      posix.startsWith(".ord/") ||
      posix === ".git" ||
      posix.startsWith(".git/"))
  ) {
    return undefined;
  }
  return posix;
}
