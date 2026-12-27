import { execFile } from "node:child_process";
import { promisify } from "node:util";
import {
  AgentListData,
  BlameData,
  CliEnvelope,
  ENVELOPE_SCHEMA,
  EnvelopeError,
  EvologData,
  LogData,
  ProofShowData,
  ResolveListData,
  StatusData,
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
    try {
      const { stdout, stderr } = await execFileAsync(
        this.executablePath,
        fullArgs,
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
    try {
      const { stdout } = await execFileAsync(this.executablePath, fullArgs, {
        maxBuffer: 16 * 1024 * 1024,
        env: this.env ?? process.env,
      });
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
}
