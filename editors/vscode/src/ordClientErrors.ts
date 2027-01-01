import { CliEnvelope, ENVELOPE_SCHEMA, EnvelopeError } from "./types";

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

const PATH_NOT_FOUND_SUMMARY_RE = /^path not found(?::|\b)/i;
const ABSENT_CONFLICT_SIDE_RE = /\bside is absent\b/i;

export function isAbsentConflictSideError(err: unknown): boolean {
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

/**
 * Classifies an exec failure from `ord file show`. Returns `null` when the
 * requested path is legitimately absent (`path_not_found`), or an
 * `OrdClientError` to throw for operational failures.
 */
export function classifyFileShowExecError(
  err: unknown,
  executablePath: string
): OrdClientError | null {
  const label = "file show";
  const execErr = err as {
    name?: string;
    code?: string | number;
    stdout?: string;
    stderr?: string;
    message?: string;
  };
  if (execErr.code === "ENOENT") {
    return new OrdClientError(
      label,
      "spawn_failed",
      `could not find '${executablePath}' executable`,
      "configure 'ordinality.executablePath' or add `ord` to PATH"
    );
  }
  if (execErr.code === "ABORT_ERR" || execErr.name === "AbortError") {
    return new OrdClientError(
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
    return jsonErr.kind === "path_not_found" ? null : jsonErr;
  }

  const diag = parseTerminalDiagnostic(stderr);
  if (diag) {
    if (PATH_NOT_FOUND_SUMMARY_RE.test(diag.summary)) {
      return null;
    }
    return new OrdClientError(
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
  return new OrdClientError(label, "cli_error", detail);
}
