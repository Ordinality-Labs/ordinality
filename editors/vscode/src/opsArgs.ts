export interface DiffOptions {
  from?: string;
  to?: string;
  stat?: boolean;
}

export function buildDiffArgs(options?: DiffOptions): string[] {
  const args = ["diff"];
  if (options?.from) {
    args.push("--from", options.from);
  }
  if (options?.to) {
    args.push("--to", options.to);
  }
  if (options?.stat) {
    args.push("--stat");
  }
  return args;
}

export interface GitPullOptions {
  rebase?: boolean;
  merge?: boolean;
  ffOnly?: boolean;
  stack?: boolean;
  prune?: boolean;
  force?: boolean;
  dryRun?: boolean;
  remote?: string;
  branch?: string;
}

export interface MergeOptions {
  message?: string;
  noFf?: boolean;
  force?: boolean;
  dryRun?: boolean;
}

export interface SplitOptions {
  revision?: string;
  message?: string;
  force?: boolean;
  dryRun?: boolean;
  paths?: string[];
}

export interface RevertOptions {
  parent?: number;
  noCommit?: boolean;
  force?: boolean;
  dryRun?: boolean;
}

export interface CleanOptions {
  dryRun?: boolean;
  force?: boolean;
  ignored?: boolean;
  tooLarge?: boolean;
  paths?: string[];
}

export interface AgentReviewDryRunOptions {
  paths?: string[];
  exclude?: string[];
}

export interface AgentRollbackOptions {
  name?: string;
  toStart?: boolean;
  runId?: string;
  dryRun?: boolean;
  force?: boolean;
}

export function buildGitPullArgs(options?: GitPullOptions): string[] {
  const args = ["git", "pull"];
  if (options?.rebase) {
    args.push("--rebase");
  } else if (options?.merge) {
    args.push("--merge");
  } else if (options?.ffOnly) {
    args.push("--ff-only");
  }
  if (options?.stack) {
    args.push("--stack");
  }
  if (options?.prune) {
    args.push("--prune");
  }
  if (options?.force) {
    args.push("--force");
  }
  if (options?.dryRun) {
    args.push("--dry-run");
  }
  if (options?.remote) {
    args.push(options.remote);
    if (options?.branch) {
      args.push(options.branch);
    }
  }
  return args;
}

export function buildMergeArgs(
  revisions: string[],
  options?: MergeOptions
): string[] {
  const args = ["merge"];
  if (options?.message !== undefined && options.message.length > 0) {
    args.push("-m", options.message);
  }
  if (options?.noFf) {
    args.push("--no-ff");
  }
  if (options?.force) {
    args.push("--force");
  }
  if (options?.dryRun) {
    args.push("--dry-run");
  }
  args.push("--", ...revisions);
  return args;
}

export function buildSplitArgs(options?: SplitOptions): string[] {
  const args = ["split"];
  if (options?.revision) {
    args.push("-r", options.revision);
  }
  if (options?.message !== undefined && options.message.length > 0) {
    args.push("-m", options.message);
  }
  if (options?.force) {
    args.push("--force");
  }
  if (options?.dryRun) {
    args.push("--dry-run");
  }
  if (options?.paths && options.paths.length > 0) {
    args.push("--", ...options.paths);
  }
  return args;
}

export function buildRevertArgs(
  revisions: string[],
  options?: RevertOptions
): string[] {
  const args = ["revert"];
  if (options?.parent !== undefined) {
    args.push("--parent", String(options.parent));
  }
  if (options?.noCommit) {
    args.push("--no-commit");
  }
  if (options?.force) {
    args.push("--force");
  }
  if (options?.dryRun) {
    args.push("--dry-run");
  }
  args.push("--", ...revisions);
  return args;
}

export function buildCleanArgs(options?: CleanOptions): string[] {
  const args = ["clean"];
  if (options?.dryRun) {
    args.push("--dry-run");
  }
  if (options?.force) {
    args.push("--force");
  }
  if (options?.ignored) {
    args.push("--ignored");
  }
  if (options?.tooLarge) {
    args.push("--too-large");
  }
  if (options?.paths && options.paths.length > 0) {
    args.push("--", ...options.paths);
  }
  return args;
}

export function buildAgentReviewDryRunArgs(
  runId: string,
  options?: AgentReviewDryRunOptions
): string[] {
  const args = ["agent", "review", "--dry-run"];
  if (options?.exclude) {
    for (const ex of options.exclude) {
      args.push("--exclude", ex);
    }
  }
  args.push("--", runId);
  if (options?.paths && options.paths.length > 0) {
    args.push(...options.paths);
  }
  return args;
}

export function buildAgentCheckpointCreateArgs(
  name: string,
  options?: { message?: string }
): string[] {
  const args = ["agent", "checkpoint"];
  if (options?.message !== undefined && options.message.length > 0) {
    args.push("-m", options.message);
  }
  args.push("--", name);
  return args;
}

export function buildAgentRollbackArgs(
  options: AgentRollbackOptions
): string[] {
  const args = ["agent", "rollback"];
  if (options.toStart) {
    args.push("--to-start");
  }
  if (options.runId) {
    args.push("--run", options.runId);
  }
  if (options.dryRun) {
    args.push("--dry-run");
  } else {
    args.push("--yes");
  }
  if (options.force) {
    args.push("--force");
  }
  if (options.name && !options.toStart) {
    args.push("--", options.name);
  }
  return args;
}

export function buildResolveTakeArgs(
  side: string,
  paths: string[],
  options?: { revision?: string; hunk?: number; dryRun?: boolean }
): string[] {
  const args = ["resolve"];
  if (options?.revision) {
    args.push("-r", options.revision);
  }
  args.push("--take", side);
  if (options?.hunk !== undefined) {
    args.push("--hunk", String(options.hunk));
  }
  if (options?.dryRun) {
    args.push("--dry-run");
  }
  args.push("--", ...paths);
  return args;
}

export function buildResolveMarkResolvedArgs(
  paths: string[],
  options?: { revision?: string; dryRun?: boolean; allowMarkers?: boolean }
): string[] {
  const args = ["resolve"];
  if (options?.revision) {
    args.push("-r", options.revision);
  }
  args.push("--mark-resolved");
  if (options?.allowMarkers) {
    args.push("--allow-markers");
  }
  if (options?.dryRun) {
    args.push("--dry-run");
  }
  args.push("--", ...paths);
  return args;
}

export function buildOpShowArgs(
  op: string,
  options?: { stat?: boolean; patch?: boolean }
): string[] {
  const args = ["op", "show"];
  if (options?.stat) {
    args.push("--stat");
  }
  if (options?.patch) {
    args.push("--patch");
  }
  args.push("--", op);
  return args;
}

export function buildGitSyncArgs(options?: {
  allowUnavailable?: boolean;
}): string[] {
  const args = ["git", "sync"];
  if (options?.allowUnavailable) {
    args.push("--allow-unavailable");
  }
  return args;
}

export function buildAgentCheckpointListArgs(runId?: string): string[] {
  const args = ["agent", "checkpoint", "list"];
  if (runId) {
    args.push("--run", runId);
  }
  return args;
}

export interface InitOptions {
  git?: boolean;
  noGit?: boolean;
  strict?: boolean;
  sha512?: boolean;
  directory?: string;
}

export interface CloneOptions {
  directory?: string;
  branch?: string;
  depth?: number;
  filter?: string;
  sparse?: boolean;
  singleBranch?: boolean;
  recursive?: boolean;
}

export function buildInitArgs(options?: InitOptions): string[] {
  const args = ["init"];
  if (options?.noGit) {
    args.push("--no-git");
  } else if (options?.git) {
    args.push("--git");
  }
  if (options?.strict) {
    args.push("--strict");
  }
  if (options?.sha512) {
    args.push("--sha512");
  }
  if (options?.directory) {
    args.push("--", options.directory);
  }
  return args;
}

export function buildCloneArgs(url: string, options?: CloneOptions): string[] {
  const args = ["clone"];
  if (options?.branch) {
    args.push("--branch", options.branch);
  }
  if (options?.depth !== undefined) {
    args.push("--depth", String(options.depth));
  }
  if (options?.filter) {
    args.push("--filter", options.filter);
  }
  if (options?.sparse) {
    args.push("--sparse");
  }
  if (options?.singleBranch) {
    args.push("--single-branch");
  }
  if (options?.recursive) {
    args.push("--recursive");
  }
  args.push("--", url);
  if (options?.directory) {
    args.push(options.directory);
  }
  return args;
}

export function resolveExecInvocation(
  executablePath: string,
  args: string[],
  platform: NodeJS.Platform = process.platform,
  execPath: string = process.execPath
): { command: string; args: string[] } {
  if (platform === "win32" && /\.(?:m|c)?js$/i.test(executablePath)) {
    return {
      command: execPath,
      args: [executablePath, ...args],
    };
  }
  return { command: executablePath, args };
}
