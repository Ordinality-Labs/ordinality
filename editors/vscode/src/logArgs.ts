export interface LogQueryOptions {
  /** Maximum number of revisions to return (`-n <limit>`). */
  limit?: number;
  /** Include revisions reachable from `@`, local branches, tags, and remotes (`--all`). */
  all?: boolean;
  /** Revision or revset expression (`-r <revision>`). */
  revision?: string;
  /** Positional repository-relative path filters (`-- <paths...>`). */
  paths?: string[];
  /** Follow file history across renames (`--follow`, requires a single path). */
  follow?: boolean;
  /** Filter revisions whose description contains text (`--grep <text>`). */
  grep?: string;
  /** Filter revisions whose signer contains text (`--author <text>`). */
  author?: string;
  /** AbortSignal for cancellation. */
  signal?: AbortSignal;
  /** Optional command timeout in milliseconds. */
  timeoutMs?: number;
}

/**
 * Builds `ord log` CLI arguments from either a numeric limit (backwards-compatible
 * with `client.log(50)`) or a structured {@link LogQueryOptions} object.
 */
export function buildLogArgs(
  limitOrOptions: number | LogQueryOptions = 50
): string[] {
  if (typeof limitOrOptions === "number") {
    return ["log", "--all", "-n", String(limitOrOptions)];
  }

  const args: string[] = ["log"];
  const hasRevision =
    typeof limitOrOptions.revision === "string" &&
    limitOrOptions.revision.trim().length > 0;
  const includeAll =
    limitOrOptions.all !== undefined ? limitOrOptions.all : !hasRevision;

  if (includeAll) {
    args.push("--all");
  }
  if (hasRevision) {
    args.push("-r", limitOrOptions.revision!.trim());
  }
  if (
    typeof limitOrOptions.limit === "number" &&
    Number.isFinite(limitOrOptions.limit) &&
    limitOrOptions.limit > 0
  ) {
    args.push("-n", String(Math.floor(limitOrOptions.limit)));
  }
  if (limitOrOptions.grep && limitOrOptions.grep.trim().length > 0) {
    args.push("--grep", limitOrOptions.grep.trim());
  }
  if (limitOrOptions.author && limitOrOptions.author.trim().length > 0) {
    args.push("--author", limitOrOptions.author.trim());
  }

  const paths = (limitOrOptions.paths ?? [])
    .map((p) => p.trim())
    .filter((p) => p.length > 0);
  if (limitOrOptions.follow && paths.length === 1) {
    args.push("--follow");
  }
  if (paths.length > 0) {
    args.push("--", ...paths);
  }
  return args;
}
