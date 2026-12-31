import { execFile } from "node:child_process";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { promisify } from "node:util";
import * as opsArgs from "./opsArgs";
export { resolveExecInvocation } from "./opsArgs";
import { buildLogArgs, type LogQueryOptions } from "./logArgs";
export type { LogQueryOptions } from "./logArgs";
import {
  buildGitFetchArgs, buildGitPushArgs, buildPrCheckArgs, buildPrCheckoutArgs,
  buildPrCommentsArgs, buildPrCreateArgs, buildPrListArgs, buildPrReadyArgs,
  buildPrStackStatusArgs, buildPrSyncArgs, buildPrViewArgs, buildPullArgs,
  GitFetchOptions, GitPushOptions, PrCheckOptions, PrCreateOptions,
  PrSyncOptions, PrViewOptions, PullOptions,
} from "./remoteArgs";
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
  PrCheckoutData,
  PrChecksData,
  PrCommentsData,
  PrCreateData,
  PrListData,
  PrReadinessData,
  PrReadyData,
  PrStackStatusData,
  PrStatusData,
  PrSyncData,
  PrViewData,
  ProofShowData,
  PullData,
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

export interface CallJsonOptions {
  timeoutMs?: number;
  signal?: AbortSignal;
}

export const DEFAULT_REMOTE_TIMEOUT_MS = 60_000;

export interface OrdClientOptions {
  executablePath: string;
  repoDir: string;
  lockTimeout?: string;
  env?: NodeJS.ProcessEnv;
}

const PATH_NOT_FOUND_SUMMARY_RE = /^path not found(?::|\b)/i;
const ABSENT_CONFLICT_SIDE_RE = /\bside is absent\b/i;

function isAbsentConflictSideError(err: unknown): boolean {
  return (
    err instanceof OrdClientError &&
    err.kind === "resolve_error" &&
    ABSENT_CONFLICT_SIDE_RE.test(err.message)
  );
}

function inferCliErrorKind(summary: string): string {
  const lower = summary.toLowerCase();
  if (
    lower.includes("lock timeout") ||
    lower.includes("timed out waiting for") ||
    lower.includes("repository lock") ||
    lower.includes("locked by")
  ) {
    return "locked";
  }
  if (lower.includes("unknown revision")) {
    return "unknown_revision";
  }
  if (lower.includes("invalid revset")) {
    return "invalid_revset";
  }
  if (lower.includes("not in an ord repository")) {
    return "no_repository";
  }
  return "cli_error";
}

function parseTerminalDiagnostic(stderr: string): {
  summary: string;
  hint?: string;
} | undefined {
  const lines = stderr
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line.length > 0);
  if (lines.length === 0) {
    return undefined;
  }

  let summary: string | undefined;
  let hint: string | undefined;
  for (const line of lines) {
    if (!summary && /^ord:\s*/i.test(line)) {
      summary = line.replace(/^ord:\s*/i, "").trim();
      continue;
    }
    if (!hint && /^hint:\s*/i.test(line)) {
      hint = line.replace(/^hint:\s*/i, "").trim();
      continue;
    }
  }
  if (!summary) {
    summary = lines[0];
  }
  return { summary, hint };
}

function tryParseJsonErrorEnvelope(
  command: string,
  stdout: string,
  stderr: string
): OrdClientError | undefined {
  for (const stream of [stderr, stdout]) {
    const trimmed = stream.trim();
    if (!trimmed) {
      continue;
    }
    const lines = trimmed.split(/\r?\n/).reverse();
    for (const rawLine of lines) {
      const line = rawLine.trim();
      if (!line.startsWith("{")) {
        continue;
      }
      try {
        const env = JSON.parse(line) as CliEnvelope<unknown>;
        if (env.schema === ENVELOPE_SCHEMA && env.error) {
          const e: EnvelopeError = env.error;
          return new OrdClientError(
            env.command || command,
            e.kind,
            e.message,
            e.hint
          );
        }
      } catch {
        // Ignore non-JSON lines.
      }
    }
  }
  return undefined;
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

  public getExecutablePath(): string { return this.executablePath; }

  public async callJson<T>(args: string[], options?: CallJsonOptions): Promise<T> {
    const label = args.slice(0, 2).join(" ") || "ord";
    if (options?.signal?.aborted) {
      throw new OrdClientError(label, "cancelled", "operation cancelled by user", "retry the command when ready");
    }
    const fullArgs = [
      "-C",
      this.repoDir,
      "--lock-timeout",
      this.lockTimeout,
      "--no-pager",
      "--json",
      ...args,
    ];
    const invocation = opsArgs.resolveExecInvocation(this.executablePath, fullArgs);
    try {
      const { stdout, stderr } = await execFileAsync(
        invocation.command,
        invocation.args,
        {
          maxBuffer: 16 * 1024 * 1024,
          env: this.env ?? process.env,
          timeout: options?.timeoutMs,
          signal: options?.signal,
        }
      );
      return parseEnvelope<T>(label, stdout, stderr, 0);
    } catch (err: unknown) {
      const execErr = err as {
        name?: string;
        code?: string | number;
        killed?: boolean;
        signal?: string | null;
        stdout?: string;
        stderr?: string;
        message?: string;
      };
      if (
        options?.signal?.aborted ||
        execErr.code === "ABORT_ERR" ||
        execErr.name === "AbortError"
      ) {
        throw new OrdClientError(
          label,
          "cancelled",
          "operation cancelled by user",
          "retry the command when ready"
        );
      }
      if (
        options?.timeoutMs !== undefined &&
        execErr.killed === true &&
        (!execErr.stdout || execErr.stdout.trim().length === 0)
      ) {
        throw new OrdClientError(
          label,
          "timeout",
          `command timed out after ${options.timeoutMs}ms`,
          "check network/forge connectivity or retry the command"
        );
      }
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
    const label = "file show";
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
    const invocation = opsArgs.resolveExecInvocation(this.executablePath, fullArgs);
    try {
      const { stdout } = await execFileAsync(invocation.command, invocation.args, {
        maxBuffer: 16 * 1024 * 1024,
        env: this.env ?? process.env,
      });
      return stdout;
    } catch (err: unknown) {
      const execErr = err as {
        name?: string;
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
      if (execErr.code === "ABORT_ERR" || execErr.name === "AbortError") {
        throw new OrdClientError(
          label,
          "cancelled",
          "operation cancelled by user",
          "retry the command when ready"
        );
      }

      const stdout = execErr.stdout ?? "";
      const stderr = execErr.stderr ?? "";
      const jsonErr = tryParseJsonErrorEnvelope(label, stdout, stderr);
      if (jsonErr) {
        if (jsonErr.kind === "path_not_found") {
          return "";
        }
        throw jsonErr;
      }

      const diag = parseTerminalDiagnostic(stderr);
      if (diag) {
        if (PATH_NOT_FOUND_SUMMARY_RE.test(diag.summary)) {
          return "";
        }
        throw new OrdClientError(
          label,
          inferCliErrorKind(diag.summary),
          diag.summary,
          diag.hint
        );
      }

      const exitCode = typeof execErr.code === "number" ? execErr.code : null;
      const detail =
        execErr.message ||
        stdout.trim() ||
        `process exited with code ${String(exitCode ?? "unknown")}`;
      throw new OrdClientError(label, "cli_error", detail);
    }
  }

  public status(options?: CallJsonOptions): Promise<StatusData> {
    return this.callJson<StatusData>(["status", "--no-snapshot"], options);
  }

  public log(
    limitOrOptions: number | LogQueryOptions = 50,
    callOptions?: CallJsonOptions
  ): Promise<LogData> {
    const opts =
      typeof limitOrOptions === "object"
        ? { signal: limitOrOptions.signal ?? callOptions?.signal, timeoutMs: limitOrOptions.timeoutMs ?? callOptions?.timeoutMs }
        : callOptions;
    return this.callJson<LogData>(buildLogArgs(limitOrOptions), opts);
  }

  public blame(relPath: string, options?: CallJsonOptions): Promise<BlameData> {
    return this.callJson<BlameData>(["blame", "--", relPath], options);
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
    options?: { revision?: string; hunk?: number; dryRun?: boolean }
  ): Promise<ResolveApplyData>;
  public resolveTake(
    paths: string[],
    side: string,
    options?: { revision?: string; hunk?: number; dryRun?: boolean }
  ): Promise<ResolveApplyData>;
  public resolveTake(
    first: string | string[],
    second: string[] | string,
    options?: { revision?: string; hunk?: number; dryRun?: boolean }
  ): Promise<ResolveApplyData> {
    const side = Array.isArray(first) ? (second as string) : first;
    const paths = Array.isArray(first) ? first : (second as string[]);
    return this.callJson<ResolveApplyData>(opsArgs.buildResolveTakeArgs(side, paths, options));
  }

  public resolveMarkResolved(
    paths: string[],
    options?: { revision?: string; dryRun?: boolean; allowMarkers?: boolean }
  ): Promise<ResolveApplyData> {
    return this.callJson<ResolveApplyData>(opsArgs.buildResolveMarkResolvedArgs(paths, options));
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
    } catch (err: unknown) {
      if (isAbsentConflictSideError(err)) {
        return "";
      }
      throw err;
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
    return this.callJson<OpShowData>(opsArgs.buildOpShowArgs(op, options));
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

  private remoteOptions(options?: CallJsonOptions): CallJsonOptions {
    return {
      timeoutMs: options?.timeoutMs ?? DEFAULT_REMOTE_TIMEOUT_MS,
      signal: options?.signal,
    };
  }

  public gitColocate(options?: CallJsonOptions): Promise<GitColocateData> {
    return this.callJson<GitColocateData>(["git", "colocate"], this.remoteOptions(options));
  }

  public gitSync(options?: { allowUnavailable?: boolean } & CallJsonOptions): Promise<GitSyncData> {
    return this.callJson<GitSyncData>(opsArgs.buildGitSyncArgs(options), this.remoteOptions(options));
  }

  public gitFetch(options?: GitFetchOptions & CallJsonOptions): Promise<GitFetchData> {
    return this.callJson<GitFetchData>(buildGitFetchArgs(options), this.remoteOptions(options));
  }

  public pull(options?: PullOptions & CallJsonOptions): Promise<PullData> {
    return this.callJson<PullData>(buildPullArgs(options), this.remoteOptions(options));
  }

  public gitPull(options?: opsArgs.GitPullOptions & CallJsonOptions): Promise<GitPullData> {
    return this.callJson<GitPullData>(opsArgs.buildGitPullArgs(options), this.remoteOptions(options));
  }

  public gitPush(options?: GitPushOptions & CallJsonOptions): Promise<GitPushData> {
    return this.callJson<GitPushData>(buildGitPushArgs(options), this.remoteOptions(options));
  }

  public merge(revisions: string[], options?: opsArgs.MergeOptions): Promise<MergeData> {
    return this.callJson<MergeData>(opsArgs.buildMergeArgs(revisions, options));
  }

  public split(options?: opsArgs.SplitOptions): Promise<SplitData> {
    return this.callJson<SplitData>(opsArgs.buildSplitArgs(options));
  }

  public revert(revisions: string[], options?: opsArgs.RevertOptions): Promise<RevertData> {
    return this.callJson<RevertData>(opsArgs.buildRevertArgs(revisions, options));
  }

  public clean(options?: opsArgs.CleanOptions): Promise<CleanData> {
    return this.callJson<CleanData>(opsArgs.buildCleanArgs(options));
  }

  public agentReviewDryRun(runId: string, options?: opsArgs.AgentReviewDryRunOptions): Promise<AgentReviewDryRunData> {
    return this.callJson<AgentReviewDryRunData>(opsArgs.buildAgentReviewDryRunArgs(runId, options));
  }

  public agentCheckpointCreate(name: string, options?: { message?: string }): Promise<AgentCheckpointCreateData> {
    return this.callJson<AgentCheckpointCreateData>(opsArgs.buildAgentCheckpointCreateArgs(name, options));
  }

  public agentCheckpointList(runId?: string): Promise<AgentCheckpointListData> {
    return this.callJson<AgentCheckpointListData>(opsArgs.buildAgentCheckpointListArgs(runId));
  }

  public agentRollback(options: opsArgs.AgentRollbackOptions): Promise<AgentRollbackData> {
    return this.callJson<AgentRollbackData>(opsArgs.buildAgentRollbackArgs(options));
  }

  public prStatus(options?: CallJsonOptions): Promise<PrStatusData> {
    return this.callJson<PrStatusData>(["pr", "status"], this.remoteOptions(options));
  }

  public prStackStatus(options?: { base?: string } & CallJsonOptions): Promise<PrStackStatusData> {
    return this.callJson<PrStackStatusData>(buildPrStackStatusArgs(options?.base), this.remoteOptions(options));
  }

  public prList(options?: { state?: string; limit?: number } & CallJsonOptions): Promise<PrListData> {
    return this.callJson<PrListData>(buildPrListArgs(options?.state, options?.limit), this.remoteOptions(options));
  }

  public prView(number: number, options?: PrViewOptions & CallJsonOptions): Promise<PrViewData> {
    return this.callJson<PrViewData>(buildPrViewArgs(number, options), this.remoteOptions(options));
  }

  public prChecks(number: number, options?: CallJsonOptions): Promise<PrChecksData> {
    return this.callJson<PrChecksData>(["pr", "checks", String(number)], this.remoteOptions(options));
  }

  public prComments(number: number, options?: { unresolved?: boolean } & CallJsonOptions): Promise<PrCommentsData> {
    return this.callJson<PrCommentsData>(buildPrCommentsArgs(number, options?.unresolved), this.remoteOptions(options));
  }

  public prCheck(options?: PrCheckOptions & CallJsonOptions): Promise<PrReadinessData> {
    return this.callJson<PrReadinessData>(buildPrCheckArgs(options), options);
  }

  public prCreate(options?: PrCreateOptions & CallJsonOptions): Promise<PrCreateData> {
    return this.callJson<PrCreateData>(buildPrCreateArgs(options), this.remoteOptions(options));
  }

  public prSync(options?: PrSyncOptions & CallJsonOptions): Promise<PrSyncData> {
    return this.callJson<PrSyncData>(buildPrSyncArgs(options), this.remoteOptions(options));
  }

  public prCheckout(number: number, options?: { dryRun?: boolean } & CallJsonOptions): Promise<PrCheckoutData> {
    return this.callJson<PrCheckoutData>(buildPrCheckoutArgs(number, options?.dryRun), this.remoteOptions(options));
  }

  public prReady(number: number, options?: { undo?: boolean; dryRun?: boolean } & CallJsonOptions): Promise<PrReadyData> {
    return this.callJson<PrReadyData>(buildPrReadyArgs(number, options), this.remoteOptions(options));
  }
}
