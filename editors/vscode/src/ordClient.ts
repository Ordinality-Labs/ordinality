import { execFile } from "node:child_process";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { promisify } from "node:util";
import {
  validateDescribeData,
  validateRebaseData,
  validateSquashData,
  validateSwitchData,
} from "./payloadValidation";
import {
  AbandonData,
  AgentCheckpointCreateData,
  AgentCheckpointListData,
  AgentListData,
  AgentReviewDryRunData,
  AgentRollbackData,
  BlameData,
  BranchCreateData,
  BranchDeleteData,
  BranchListData,
  CleanData,
  CliEnvelope,
  DescribeData,
  ENVELOPE_SCHEMA,
  EnvelopeError,
  EvologData,
  GitColocateData,
  GitFetchData,
  GitPullData,
  GitPushData,
  GitSyncData,
  LogData,
  MergeData,
  OpLogData,
  OpRestoreData,
  OpShowData,
  ProofShowData,
  RebaseData,
  RedoData,
  ResolveApplyData,
  ResolveExtractData,
  ResolveListData,
  RestoreData,
  RevertData,
  SaveData,
  ShowData,
  SplitData,
  SquashData,
  StashApplyData,
  StashDropData,
  StashListData,
  StashPushData,
  StatusData,
  SwitchData,
  UndoOpData,
  UndoPlanData,
  VerifyData,
} from "./types";

const execFileAsync = promisify(execFile);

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

export class OrdClientError extends Error {
  public readonly kind: string;
  public readonly hint?: string;
  public readonly command: string;

  constructor(command: string, kind: string, message: string, hint?: string) {
    super(message);
    this.name = "OrdClientError";
    this.command = command;
    this.kind = kind;
    this.hint = hint;
  }

  public formatForUser(): string {
    return this.hint
      ? `ord ${this.command} [${this.kind}]: ${this.message} (Hint: ${this.hint})`
      : `ord ${this.command} [${this.kind}]: ${this.message}`;
  }
}

const protocolValidationError = (
  command: string,
  message: string
): OrdClientError => new OrdClientError(command, "protocol_error", message);

export function parseEnvelope<T>(
  command: string,
  stdout: string,
  stderr: string,
  exitCode: number | null
): T {
  const trimmedOut = stdout.trim();
  if (trimmedOut.length > 0) {
    try {
      const env = JSON.parse(trimmedOut) as CliEnvelope<T>;
      if (env.schema !== ENVELOPE_SCHEMA) {
        throw new OrdClientError(
          command,
          "protocol_error",
          `unexpected JSON envelope schema '${String(env.schema)}'`
        );
      }
      if (env.ok) {
        if (env.data === undefined) {
          throw new OrdClientError(
            command,
            "protocol_error",
            "success envelope missing 'data' field"
          );
        }
        return env.data;
      }
      if (env.error) {
        throw new OrdClientError(
          env.command || command,
          env.error.kind,
          env.error.message,
          env.error.hint
        );
      }
    } catch (err) {
      if (err instanceof OrdClientError) {
        throw err;
      }
    }
  }

  const trimmedErr = stderr.trim();
  if (trimmedErr.length > 0) {
    const lines = trimmedErr.split(/\r?\n/).reverse();
    for (const rawLine of lines) {
      const line = rawLine.trim();
      if (!line.startsWith("{")) {
        continue;
      }
      try {
        const env = JSON.parse(line) as CliEnvelope<unknown>;
        if (env.schema === ENVELOPE_SCHEMA && env.error) {
          const e: EnvelopeError = env.error;
          throw new OrdClientError(
            env.command || command,
            e.kind,
            e.message,
            e.hint
          );
        }
      } catch (err) {
        if (err instanceof OrdClientError) {
          throw err;
        }
      }
    }
  }

  const detail =
    trimmedErr ||
    trimmedOut ||
    `process exited with code ${String(exitCode ?? "unknown")}`;
  throw new OrdClientError(command, "protocol_error", detail);
}

export interface OrdClientOptions {
  executablePath: string;
  repoDir: string;
  lockTimeout?: string;
  env?: NodeJS.ProcessEnv;
}

export class OrdClient {
  private readonly executablePath: string;
  private readonly repoDir: string;
  private readonly lockTimeout: string;
  private readonly env?: NodeJS.ProcessEnv;

  constructor(options: OrdClientOptions) {
    this.executablePath = options.executablePath;
    this.repoDir = options.repoDir;
    this.lockTimeout = options.lockTimeout ?? "5s";
    this.env = options.env;
  }

  public async callJson<T>(args: string[]): Promise<T> {
    const label = args[0] ?? "ord";
    const fullArgs = [
      "-C",
      this.repoDir,
      "--lock-timeout",
      this.lockTimeout,
      "--no-pager",
      "--json",
      ...args,
    ];
    const invocation = resolveExecInvocation(this.executablePath, fullArgs);
    try {
      const { stdout, stderr } = await execFileAsync(
        invocation.command,
        invocation.args,
        {
          maxBuffer: 16 * 1024 * 1024,
          env: this.env ?? process.env,
        }
      );
      return parseEnvelope<T>(label, stdout, stderr, 0);
    } catch (err: unknown) {
      const execErr = err as {
        code?: string | number;
        stdout?: string;
        stderr?: string;
        message?: string;
      };
      if (execErr.code === "ENOENT") {
        throw new OrdClientError(
          label,
          "spawn_failed",
          `could not find '${this.executablePath}' executable`,
          "configure 'ordinality.executablePath' or add `ord` to PATH"
        );
      }
      const exitCode = typeof execErr.code === "number" ? execErr.code : null;
      return parseEnvelope<T>(
        label,
        execErr.stdout ?? "",
        execErr.stderr ?? execErr.message ?? "",
        exitCode
      );
    }
  }

  public async fileShow(relPath: string, revision = "@-"): Promise<string> {
    const fullArgs = [
      "-C",
      this.repoDir,
      "--lock-timeout",
      this.lockTimeout,
      "--no-pager",
      "file",
      "show",
      "-r",
      revision,
      "--",
      relPath,
    ];
    const invocation = resolveExecInvocation(this.executablePath, fullArgs);
    try {
      const { stdout } = await execFileAsync(
        invocation.command,
        invocation.args,
        {
          maxBuffer: 16 * 1024 * 1024,
          env: this.env ?? process.env,
        }
      );
      return stdout;
    } catch {
      return "";
    }
  }

  public status(): Promise<StatusData> {
    return this.callJson<StatusData>(["status", "--no-snapshot"]);
  }

  public log(limit = 50): Promise<LogData> {
    return this.callJson<LogData>(["log", "--all", "-n", String(limit)]);
  }

  public blame(relPath: string): Promise<BlameData> {
    return this.callJson<BlameData>(["blame", "--", relPath]);
  }

  public evolog(revision = "@"): Promise<EvologData> {
    return this.callJson<EvologData>(["evolog", "-r", revision]);
  }

  public conflicts(): Promise<ResolveListData> {
    return this.callJson<ResolveListData>(["resolve", "--list"]);
  }

  public agentList(): Promise<AgentListData> {
    return this.callJson<AgentListData>(["agent", "list"]);
  }

  public undoRunDryRun(runId: string): Promise<UndoPlanData> {
    return this.callJson<UndoPlanData>(["undo", "--run", runId, "--dry-run"]);
  }

  public undoRunConfirm(runId: string): Promise<UndoPlanData> {
    return this.callJson<UndoPlanData>(["undo", "--run", runId, "--yes"]);
  }

  public verify(): Promise<VerifyData> {
    return this.callJson<VerifyData>(["verify"]);
  }

  public proofShow(bundlePath: string): Promise<ProofShowData> {
    return this.callJson<ProofShowData>(["proof", "show", "--", bundlePath]);
  }

  public getRepoDir(): string {
    return this.repoDir;
  }

  public save(
    message: string,
    options?: { dryRun?: boolean }
  ): Promise<SaveData> {
    const args = ["save", "-m", message, "--non-interactive"];
    if (options?.dryRun) {
      args.push("--dry-run");
    }
    return this.callJson<SaveData>(args);
  }

  public describe(
    message: string,
    options?: { revision?: string; dryRun?: boolean }
  ): Promise<DescribeData> {
    const args = ["describe"];
    if (options?.revision) {
      args.push("-r", options.revision);
    }
    args.push("-m", message);
    if (options?.dryRun) {
      args.push("--dry-run");
    }
    return this.callJson<unknown>(args).then((data) =>
      validateDescribeData(data, protocolValidationError)
    );
  }

  public branchList(): Promise<BranchListData> {
    return this.callJson<BranchListData>(["branch", "list"]);
  }

  public branchCreate(
    name: string,
    options?: { revision?: string }
  ): Promise<BranchCreateData> {
    const args = ["branch", "create"];
    if (options?.revision) {
      args.push("-r", options.revision);
    }
    args.push("--", name);
    return this.callJson<BranchCreateData>(args);
  }

  public branchDelete(name: string): Promise<BranchDeleteData> {
    return this.callJson<BranchDeleteData>(["branch", "delete", "--", name]);
  }

  public switchTarget(
    target: string,
    options?: {
      create?: boolean;
      detach?: boolean;
      carry?: boolean;
      discard?: boolean;
      dryRun?: boolean;
    }
  ): Promise<SwitchData> {
    const args = ["switch", "--non-interactive"];
    if (options?.create) {
      args.push("-c");
    }
    if (options?.detach) {
      args.push("--detach");
    }
    if (options?.carry) {
      args.push("--carry");
    }
    if (options?.discard) {
      args.push("--discard");
    }
    if (options?.dryRun) {
      args.push("--dry-run");
    }
    args.push("--", target);
    return this.callJson<unknown>(args).then((data) =>
      validateSwitchData(data, protocolValidationError)
    );
  }

  public squash(options?: {
    revision?: string;
    from?: string;
    into?: string;
    message?: string;
    dryRun?: boolean;
  }): Promise<SquashData> {
    const args = ["squash"];
    if (options?.from) {
      args.push("--from", options.from);
    }
    if (options?.into) {
      args.push("--into", options.into);
    }
    if (options?.revision && !options.from && !options.into) {
      args.push("-r", options.revision);
    }
    if (options?.message !== undefined) {
      args.push("-m", options.message);
    }
    if (options?.dryRun) {
      args.push("--dry-run");
    }
    return this.callJson<unknown>(args).then((data) =>
      validateSquashData(data, protocolValidationError)
    );
  }

  public rebase(
    destination: string,
    options?: {
      revision?: string;
      source?: string;
      branch?: string;
      dryRun?: boolean;
    }
  ): Promise<RebaseData> {
    const args = ["rebase"];
    if (options?.source) {
      args.push("-s", options.source);
    } else if (options?.branch) {
      args.push("-b", options.branch);
    } else if (options?.revision) {
      args.push("-r", options.revision);
    }
    args.push("-d", destination);
    if (options?.dryRun) {
      args.push("--dry-run");
    }
    return this.callJson<unknown>(args).then((data) =>
      validateRebaseData(data, protocolValidationError)
    );
  }

  public restore(
    paths?: string[],
    options?: { from?: string; dryRun?: boolean }
  ): Promise<RestoreData> {
    const args = ["restore"];
    if (options?.from) {
      args.push("--from", options.from);
    }
    if (options?.dryRun) {
      args.push("--dry-run");
    }
    if (paths && paths.length > 0) {
      args.push("--", ...paths);
    }
    return this.callJson<RestoreData>(args);
  }

  public undo(options?: { op?: string; dryRun?: boolean }): Promise<UndoOpData> {
    const args = ["undo"];
    if (options?.op) {
      args.push("--op", options.op);
    }
    if (options?.dryRun) {
      args.push("--dry-run");
    }
    return this.callJson<UndoOpData>(args);
  }

  public undoOp(options?: {
    op?: string;
    dryRun?: boolean;
  }): Promise<UndoOpData> {
    return this.undo(options);
  }

  public redo(options?: { dryRun?: boolean }): Promise<RedoData> {
    const args = ["redo"];
    if (options?.dryRun) {
      args.push("--dry-run");
    }
    return this.callJson<RedoData>(args);
  }

  public stashPush(options?: {
    message?: string;
    name?: string;
    paths?: string[];
    dryRun?: boolean;
  }): Promise<StashPushData> {
    const args = ["stash", "push"];
    if (options?.name) {
      args.push("--name", options.name);
    }
    if (options?.message) {
      args.push("-m", options.message);
    }
    if (options?.dryRun) {
      args.push("--dry-run");
    }
    if (options?.paths && options.paths.length > 0) {
      args.push("--", ...options.paths);
    }
    return this.callJson<StashPushData>(args);
  }

  public stashList(): Promise<StashListData> {
    return this.callJson<StashListData>(["stash", "list"]);
  }

  public stashPop(
    selector?: string,
    options?: { dryRun?: boolean }
  ): Promise<StashApplyData> {
    const args = ["stash", "pop"];
    if (options?.dryRun) {
      args.push("--dry-run");
    }
    if (selector) {
      args.push("--", selector);
    }
    return this.callJson<StashApplyData>(args);
  }

  public stashApply(
    selector?: string,
    options?: { dryRun?: boolean }
  ): Promise<StashApplyData> {
    const args = ["stash", "apply"];
    if (options?.dryRun) {
      args.push("--dry-run");
    }
    if (selector) {
      args.push("--", selector);
    }
    return this.callJson<StashApplyData>(args);
  }

  public stashDrop(
    selector?: string,
    options?: { dryRun?: boolean }
  ): Promise<StashDropData> {
    const args = ["stash", "drop"];
    if (options?.dryRun) {
      args.push("--dry-run");
    }
    if (selector) {
      args.push("--", selector);
    }
    return this.callJson<StashDropData>(args);
  }

  public abandon(
    revisions: string[],
    options?: { dryRun?: boolean }
  ): Promise<AbandonData> {
    const args = ["abandon"];
    if (options?.dryRun) {
      args.push("--dry-run");
    }
    if (revisions.length > 0) {
      args.push("--", ...revisions);
    }
    return this.callJson<AbandonData>(args);
  }

  public resolveTake(
    side: string,
    paths: string[],
    options?: { revision?: string; dryRun?: boolean }
  ): Promise<ResolveApplyData>;
  public resolveTake(
    paths: string[],
    side: string,
    options?: { revision?: string; dryRun?: boolean }
  ): Promise<ResolveApplyData>;
  public resolveTake(
    first: string | string[],
    second: string[] | string,
    options?: { revision?: string; dryRun?: boolean }
  ): Promise<ResolveApplyData> {
    const side = Array.isArray(first) ? (second as string) : first;
    const paths = Array.isArray(first) ? first : (second as string[]);
    const args = ["resolve"];
    if (options?.revision) {
      args.push("-r", options.revision);
    }
    args.push("--take", side);
    if (options?.dryRun) {
      args.push("--dry-run");
    }
    args.push("--", ...paths);
    return this.callJson<ResolveApplyData>(args);
  }

  public resolveMarkResolved(
    paths: string[],
    options?: { revision?: string; dryRun?: boolean; allowMarkers?: boolean }
  ): Promise<ResolveApplyData> {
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
    return this.callJson<ResolveApplyData>(args);
  }

  public resolveExtract(
    relPath: string,
    side: string,
    destPath: string,
    options?: { revision?: string }
  ): Promise<ResolveExtractData> {
    const args = ["resolve"];
    if (options?.revision) {
      args.push("-r", options.revision);
    }
    args.push("--extract", destPath, "--side", side, "--", relPath);
    return this.callJson<ResolveExtractData>(args);
  }

  public async resolveExtractContent(
    relPath: string,
    side: string,
    options?: { revision?: string }
  ): Promise<string> {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "ord-conflict-"));
    const destPath = path.join(tmpDir, "side.txt");
    try {
      await this.resolveExtract(relPath, side, destPath, options);
      if (fs.existsSync(destPath) && fs.statSync(destPath).isFile()) {
        return fs.readFileSync(destPath, "utf8");
      }
      return "";
    } catch {
      return "";
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  }

  public show(
    revision: string,
    options?: { stat?: boolean }
  ): Promise<ShowData> {
    const args = ["show"];
    if (options?.stat) {
      args.push("--stat");
    }
    args.push("--", revision);
    return this.callJson<ShowData>(args);
  }

  public opLog(limit = 50): Promise<OpLogData> {
    return this.callJson<OpLogData>(["op", "log", "-n", String(limit)]);
  }

  public opShow(
    op: string,
    options?: { stat?: boolean; patch?: boolean }
  ): Promise<OpShowData> {
    const args = ["op", "show"];
    if (options?.stat) {
      args.push("--stat");
    }
    if (options?.patch) {
      args.push("--patch");
    }
    args.push("--", op);
    return this.callJson<OpShowData>(args);
  }

  public opRestore(
    op: string,
    options?: { dryRun?: boolean }
  ): Promise<OpRestoreData> {
    const args = ["op", "restore"];
    if (options?.dryRun) {
      args.push("--dry-run");
    }
    args.push("--", op);
    return this.callJson<OpRestoreData>(args);
  }

  public gitColocate(): Promise<GitColocateData> {
    return this.callJson<GitColocateData>(["git", "colocate"]);
  }

  public gitSync(options?: {
    allowUnavailable?: boolean;
  }): Promise<GitSyncData> {
    const args = ["git", "sync"];
    if (options?.allowUnavailable) {
      args.push("--allow-unavailable");
    }
    return this.callJson<GitSyncData>(args);
  }

  public gitFetch(options?: {
    prune?: boolean;
    all?: boolean;
    remote?: string;
    refspecs?: string[];
  }): Promise<GitFetchData> {
    const args = ["git", "fetch"];
    if (options?.prune) {
      args.push("--prune");
    }
    if (options?.all) {
      args.push("--all");
    }
    if (options?.remote && !options.all) {
      args.push(options.remote);
    }
    if (options?.refspecs && options.refspecs.length > 0) {
      args.push(...options.refspecs);
    }
    return this.callJson<GitFetchData>(args);
  }

  public gitPull(options?: {
    rebase?: boolean;
    merge?: boolean;
    ffOnly?: boolean;
    stack?: boolean;
    prune?: boolean;
    force?: boolean;
    dryRun?: boolean;
    remote?: string;
    branch?: string;
  }): Promise<GitPullData> {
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
    return this.callJson<GitPullData>(args);
  }

  public gitPush(options?: {
    stack?: boolean;
    tags?: boolean;
    force?: boolean;
    setUpstream?: boolean;
    dryRun?: boolean;
    remote?: string;
    refspecs?: string[];
  }): Promise<GitPushData> {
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
    if (options?.remote) {
      args.push(options.remote);
    }
    if (options?.refspecs && options.refspecs.length > 0) {
      args.push(...options.refspecs);
    }
    return this.callJson<GitPushData>(args);
  }

  public merge(
    revisions: string[],
    options?: {
      message?: string;
      noFf?: boolean;
      force?: boolean;
      dryRun?: boolean;
    }
  ): Promise<MergeData> {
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
    return this.callJson<MergeData>(args);
  }

  public split(options?: {
    revision?: string;
    message?: string;
    force?: boolean;
    dryRun?: boolean;
    paths?: string[];
  }): Promise<SplitData> {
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
    return this.callJson<SplitData>(args);
  }

  public revert(
    revisions: string[],
    options?: {
      parent?: number;
      noCommit?: boolean;
      force?: boolean;
      dryRun?: boolean;
    }
  ): Promise<RevertData> {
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
    return this.callJson<RevertData>(args);
  }

  public clean(options?: {
    dryRun?: boolean;
    force?: boolean;
    ignored?: boolean;
    tooLarge?: boolean;
    paths?: string[];
  }): Promise<CleanData> {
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
    return this.callJson<CleanData>(args);
  }

  public agentReviewDryRun(
    runId: string,
    options?: { paths?: string[]; exclude?: string[] }
  ): Promise<AgentReviewDryRunData> {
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
    return this.callJson<AgentReviewDryRunData>(args);
  }

  public agentCheckpointCreate(
    name: string,
    options?: { message?: string }
  ): Promise<AgentCheckpointCreateData> {
    const args = ["agent", "checkpoint"];
    if (options?.message !== undefined && options.message.length > 0) {
      args.push("-m", options.message);
    }
    args.push("--", name);
    return this.callJson<AgentCheckpointCreateData>(args);
  }

  public agentCheckpointList(runId?: string): Promise<AgentCheckpointListData> {
    const args = ["agent", "checkpoint", "list"];
    if (runId) {
      args.push("--run", runId);
    }
    return this.callJson<AgentCheckpointListData>(args);
  }

  public agentRollback(options: {
    name?: string;
    toStart?: boolean;
    runId?: string;
    dryRun?: boolean;
    force?: boolean;
  }): Promise<AgentRollbackData> {
    const args = ["agent", "rollback"];
    if (options.toStart) {
      args.push("--to-start");
    }
    if (options.runId) {
      args.push("--run", options.runId);
    }
    if (options.dryRun) {
      args.push("--dry-run");
    }
    if (options.force) {
      args.push("--force");
    }
    if (options.name && !options.toStart) {
      args.push("--", options.name);
    }
    return this.callJson<AgentRollbackData>(args);
  }
}
