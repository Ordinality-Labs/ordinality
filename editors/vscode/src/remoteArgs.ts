/**
 * Pure CLI argument builders for remote sync (`ord git`, `ord pull`) and
 * pull request (`ord pr`) commands invoked by `OrdClient`.
 */

export interface GitFetchOptions {
  remote?: string;
  prune?: boolean;
  all?: boolean;
  refspecs?: string[];
}

export interface PullOptions {
  remote?: string;
  branch?: string;
  stack?: boolean;
  dryRun?: boolean;
}

export interface GitPushOptions {
  remote?: string;
  refspecs?: string[];
  dryRun?: boolean;
  forceWithLease?: boolean;
  stack?: boolean;
  tags?: boolean;
  force?: boolean;
  setUpstream?: boolean;
}

export interface PrViewOptions {
  noDiff?: boolean;
  comments?: boolean;
  unresolved?: boolean;
}

export interface PrCheckOptions {
  head?: string;
  base?: string;
  stack?: boolean;
  requireProof?: boolean;
}

export interface PrCreateOptions {
  title?: string;
  body?: string;
  base?: string;
  head?: string;
  stack?: boolean;
  push?: boolean;
  draft?: boolean;
  check?: boolean;
  dryRun?: boolean;
}

export interface PrSyncOptions {
  base?: string;
  noPush?: boolean;
  dryRun?: boolean;
}

export function buildGitFetchArgs(options?: GitFetchOptions): string[] {
  const args = ["git", "fetch"];
  if (options?.prune) {
    args.push("--prune");
  }
  if (options?.all) {
    args.push("--all");
  }
  if (options?.remote) {
    args.push(options.remote);
  }
  if (options?.refspecs && options.refspecs.length > 0) {
    args.push(...options.refspecs);
  }
  return args;
}

export function buildPullArgs(options?: PullOptions): string[] {
  const args = ["pull"];
  if (options?.stack) {
    args.push("--stack");
  }
  if (options?.dryRun) {
    args.push("--dry-run");
  }
  if (options?.remote) {
    args.push(options.remote);
    if (options.branch) {
      args.push(options.branch);
    }
  }
  return args;
}

export function buildGitPushArgs(options?: GitPushOptions): string[] {
  const args = ["git", "push"];
  if (options?.stack) {
    args.push("--stack");
  }
  if (options?.tags) {
    args.push("--tags");
  }
  if (options?.force) {
    args.push("--force");
  }
  if (options?.setUpstream) {
    args.push("--set-upstream");
  }
  if (options?.dryRun) {
    args.push("--dry-run");
  }
  if (options?.forceWithLease) {
    args.push("--force-with-lease");
  }
  if (options?.remote) {
    args.push(options.remote);
  }
  if (options?.refspecs && options.refspecs.length > 0) {
    args.push(...options.refspecs);
  }
  return args;
}

export function buildPrStackStatusArgs(base?: string): string[] {
  const args = ["pr", "status", "--stack"];
  if (base) {
    args.push("--base", base);
  }
  return args;
}

export function buildPrListArgs(state?: string, limit?: number): string[] {
  const args = ["pr", "list"];
  if (state) {
    args.push("--state", state);
  }
  if (limit !== undefined) {
    args.push("--limit", String(limit));
  }
  return args;
}

export function buildPrViewArgs(number: number, options?: PrViewOptions): string[] {
  const args = ["pr", "view", String(number)];
  if (options?.noDiff) {
    args.push("--no-diff");
  }
  if (options?.comments) {
    args.push("--comments");
    if (options.unresolved) {
      args.push("--unresolved");
    }
  }
  return args;
}

export function buildPrCommentsArgs(number: number, unresolved?: boolean): string[] {
  const args = ["pr", "comments", String(number)];
  if (unresolved) {
    args.push("--unresolved");
  }
  return args;
}

export function buildPrCheckArgs(options?: PrCheckOptions): string[] {
  const args = ["pr", "check"];
  if (options?.stack) {
    args.push("--stack");
  } else if (options?.head) {
    args.push("--head", options.head);
  }
  if (options?.base) {
    args.push("--base", options.base);
  }
  if (options?.requireProof) {
    args.push("--require-proof");
  }
  return args;
}

export function buildPrCreateArgs(options?: PrCreateOptions): string[] {
  const args = ["pr", "create"];
  if (options?.title) {
    args.push("--title", options.title);
  }
  if (options?.body) {
    args.push("--body", options.body);
  }
  if (options?.base) {
    args.push("--base", options.base);
  }
  if (options?.stack) {
    args.push("--stack");
  } else if (options?.head) {
    args.push("--head", options.head);
  }
  if (options?.push) {
    args.push("--push");
  }
  if (options?.draft) {
    args.push("--draft");
  }
  if (options?.check) {
    args.push("--check");
  }
  if (options?.dryRun) {
    args.push("--dry-run");
  }
  return args;
}

export function buildPrSyncArgs(options?: PrSyncOptions): string[] {
  const args = ["pr", "sync"];
  if (options?.base) {
    args.push("--base", options.base);
  }
  if (options?.noPush) {
    args.push("--no-push");
  }
  if (options?.dryRun) {
    args.push("--dry-run");
  }
  return args;
}

export function buildPrCheckoutArgs(number: number, dryRun?: boolean): string[] {
  const args = ["pr", "checkout", String(number)];
  if (dryRun) {
    args.push("--dry-run");
  }
  return args;
}

export function buildPrReadyArgs(
  number: number,
  options?: { undo?: boolean; dryRun?: boolean }
): string[] {
  const args = ["pr", "ready", String(number)];
  if (options?.undo) {
    args.push("--undo");
  }
  if (options?.dryRun) {
    args.push("--dry-run");
  }
  return args;
}
