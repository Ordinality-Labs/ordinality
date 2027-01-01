import fs from "node:fs";
import path from "node:path";

export const DEFAULT_CONCURRENCY = 4;
export const DEFAULT_MAX_ATTEMPTS = 3;
export const DEFAULT_INITIAL_BACKOFF_MS = 1000;

const INVALID_ARTIFACT_NAME_RE = /[\\/:*?"<>|\r\n]/;

const TRANSIENT_ERROR_CODES = new Set([
  "ETIMEDOUT",
  "ECONNRESET",
  "ECONNREFUSED",
  "EAI_AGAIN",
  "ENOTFOUND",
  "EPIPE",
  "EHOSTUNREACH",
  "ENETUNREACH",
  "UND_ERR_CONNECT_TIMEOUT",
  "UND_ERR_HEADERS_TIMEOUT",
  "UND_ERR_BODY_TIMEOUT",
  "UND_ERR_SOCKET",
]);

const TRANSIENT_MESSAGE_PATTERNS = [
  /\bETIMEDOUT\b/i,
  /\bECONNRESET\b/i,
  /\bECONNREFUSED\b/i,
  /\bEAI_AGAIN\b/i,
  /\bENOTFOUND\b/i,
  /\bEPIPE\b/i,
  /\bsocket hang up\b/i,
  /\bUnable to make request\b/i,
  /\bnetwork timeout\b/i,
  /\btimed?\s*out\b/i,
  /\bfetch failed\b/i,
  /\bservice unavailable\b/i,
  /\bbad gateway\b/i,
  /\bgateway timeout\b/i,
  /\binternal server error\b/i,
  /\btoo many requests\b/i,
  /\bHTTP\s*(?:408|429|5\d\d)\b/i,
  /\bstatus(?:\s+code)?[:\s]+(?:408|429|5\d\d)\b/i,
];

const NON_TRANSIENT_HTTP_RE = /\b(?:HTTP|status(?:\s+code)?)[:\s]+(4\d\d)\b/i;

export class NonTransientUploadError extends Error {
  constructor(message, options) {
    super(message, options);
    this.name = "NonTransientUploadError";
    this.nonTransient = true;
  }
}

export function validateArtifactName(name) {
  if (typeof name !== "string" || name.trim().length === 0) {
    throw new NonTransientUploadError(
      "Artifact entry must specify a non-empty string 'name'.",
    );
  }
  if (INVALID_ARTIFACT_NAME_RE.test(name)) {
    throw new NonTransientUploadError(
      `Invalid artifact name '${name}': contains disallowed characters (\\ / : * ? " < > | CR LF).`,
    );
  }
}

function parseEnabled(value, name) {
  if (value === undefined) {
    return true;
  }
  if (typeof value === "boolean") {
    return value;
  }
  if (typeof value === "string") {
    const normalized = value.trim().toLowerCase();
    if (normalized === "true") {
      return true;
    }
    if (normalized === "false") {
      return false;
    }
  }
  throw new NonTransientUploadError(
    `Artifact '${name}' has invalid 'enabled' value: ${JSON.stringify(value)}.`,
  );
}

function parseOptionalInt(value, field, name, min, max) {
  if (value === undefined || value === null) {
    return undefined;
  }
  if (typeof value !== "number" || !Number.isInteger(value) || value < min || value > max) {
    throw new NonTransientUploadError(
      `Artifact '${name}' has invalid '${field}' value ${JSON.stringify(value)} (expected integer in [${min}, ${max}]).`,
    );
  }
  return value;
}

export function parseManifest(raw) {
  let parsed;
  if (typeof raw === "string") {
    try {
      parsed = JSON.parse(raw);
    } catch (err) {
      throw new NonTransientUploadError(`Failed to parse artifact manifest JSON: ${err.message}`, {
        cause: err,
      });
    }
  } else {
    parsed = raw;
  }

  if (!Array.isArray(parsed)) {
    throw new NonTransientUploadError("Artifact manifest must be a JSON array.");
  }

  const active = [];
  const seenNames = new Set();

  for (let i = 0; i < parsed.length; i += 1) {
    const item = parsed[i];
    if (!item || typeof item !== "object" || Array.isArray(item)) {
      throw new NonTransientUploadError(`Manifest entry at index ${i} must be an object.`);
    }
    validateArtifactName(item.name);
    const enabled = parseEnabled(item.enabled, item.name);
    if (!enabled) {
      continue;
    }
    if (seenNames.has(item.name)) {
      throw new NonTransientUploadError(`Duplicate active artifact name '${item.name}' in manifest.`);
    }
    seenNames.add(item.name);

    const rawPaths = Array.isArray(item.paths)
      ? item.paths
      : typeof item.path === "string"
        ? [item.path]
        : null;
    if (!rawPaths || rawPaths.length === 0) {
      throw new NonTransientUploadError(
        `Artifact '${item.name}' must provide a non-empty 'paths' array.`,
      );
    }
    const paths = rawPaths.map((p, idx) => {
      if (typeof p !== "string" || p.trim().length === 0) {
        throw new NonTransientUploadError(
          `Artifact '${item.name}' has invalid path at index ${idx}.`,
        );
      }
      return p.trim();
    });

    const compressionLevel = parseOptionalInt(
      item.compressionLevel,
      "compressionLevel",
      item.name,
      0,
      9,
    );
    const retentionDays = parseOptionalInt(
      item.retentionDays,
      "retentionDays",
      item.name,
      0,
      90,
    );

    active.push({
      name: item.name,
      paths,
      ...(compressionLevel !== undefined ? { compressionLevel } : {}),
      ...(retentionDays !== undefined ? { retentionDays } : {}),
    });
  }

  return active;
}

function collectFilesRecursive(dirPath, out) {
  const entries = fs.readdirSync(dirPath, { withFileTypes: true });
  entries.sort((a, b) => a.name.localeCompare(b.name));
  for (const dirent of entries) {
    const full = path.join(dirPath, dirent.name);
    if (dirent.isDirectory()) {
      collectFilesRecursive(full, out);
    } else if (dirent.isFile() || dirent.isSymbolicLink()) {
      out.push(full);
    }
  }
}

export function findRootDirectory(resolvedFiles) {
  if (resolvedFiles.length === 0) {
    throw new NonTransientUploadError("Cannot compute rootDirectory for empty file list.");
  }
  const dirs = resolvedFiles.map((file) => path.dirname(path.resolve(file)));
  if (dirs.length === 1) {
    return dirs[0];
  }

  const parsedDirs = dirs.map((dir) => {
    const parsed = path.parse(dir);
    const rel = dir.slice(parsed.root.length);
    const parts = rel ? rel.split(path.sep).filter(Boolean) : [];
    return { root: parsed.root, parts };
  });

  const firstRoot = parsedDirs[0].root;
  const compareRoot = process.platform === "win32" ? firstRoot.toLowerCase() : firstRoot;
  for (let i = 1; i < parsedDirs.length; i += 1) {
    const otherRoot =
      process.platform === "win32" ? parsedDirs[i].root.toLowerCase() : parsedDirs[i].root;
    if (otherRoot !== compareRoot) {
      throw new NonTransientUploadError(
        `Files in artifact span multiple filesystem roots (${firstRoot} vs ${parsedDirs[i].root}).`,
      );
    }
  }

  let commonParts = parsedDirs[0].parts;
  for (let i = 1; i < parsedDirs.length; i += 1) {
    const nextParts = parsedDirs[i].parts;
    let j = 0;
    while (j < commonParts.length && j < nextParts.length) {
      const a = process.platform === "win32" ? commonParts[j].toLowerCase() : commonParts[j];
      const b = process.platform === "win32" ? nextParts[j].toLowerCase() : nextParts[j];
      if (a !== b) {
        break;
      }
      j += 1;
    }
    commonParts = commonParts.slice(0, j);
  }

  return commonParts.length > 0 ? path.join(firstRoot, ...commonParts) : firstRoot;
}

export function resolveEntryFiles(entry, cwd = process.cwd()) {
  const files = [];
  const seen = new Set();

  for (const rawPath of entry.paths) {
    const resolved = path.resolve(cwd, rawPath);
    if (!fs.existsSync(resolved)) {
      throw new NonTransientUploadError(
        `No files found for artifact '${entry.name}': path does not exist: ${rawPath} (resolved: ${resolved})`,
      );
    }
    const stat = fs.statSync(resolved);
    if (stat.isDirectory()) {
      const dirFiles = [];
      collectFilesRecursive(resolved, dirFiles);
      if (dirFiles.length === 0) {
        throw new NonTransientUploadError(
          `No files found for artifact '${entry.name}': directory is empty: ${rawPath}`,
        );
      }
      for (const file of dirFiles) {
        if (!seen.has(file)) {
          seen.add(file);
          files.push(file);
        }
      }
    } else if (stat.isFile()) {
      if (!seen.has(resolved)) {
        seen.add(resolved);
        files.push(resolved);
      }
    } else {
      throw new NonTransientUploadError(
        `Unsupported file type for artifact '${entry.name}': ${rawPath}`,
      );
    }
  }

  if (files.length === 0) {
    throw new NonTransientUploadError(`No files found for artifact '${entry.name}'.`);
  }

  return {
    files,
    rootDirectory: findRootDirectory(files),
  };
}

function extractStatusCode(err) {
  if (!err || typeof err !== "object") {
    return undefined;
  }
  const candidates = [
    err.statusCode,
    err.status,
    err.response?.statusCode,
    err.response?.status,
    err.cause?.statusCode,
    err.cause?.status,
  ];
  for (const candidate of candidates) {
    if (typeof candidate === "number" && Number.isInteger(candidate)) {
      return candidate;
    }
  }
  return undefined;
}

export function isTransientError(err) {
  if (!err) {
    return false;
  }
  if (err.nonTransient || err instanceof NonTransientUploadError) {
    return false;
  }
  if (err.name === "FilesNotFoundError" || err.name === "UsageError") {
    return false;
  }

  const code = err.code ?? err.cause?.code;
  if (typeof code === "string") {
    if (code === "ENOENT" || code === "ENOTDIR" || code === "EISDIR") {
      return false;
    }
    if (TRANSIENT_ERROR_CODES.has(code)) {
      return true;
    }
  }

  const statusCode = extractStatusCode(err);
  if (statusCode !== undefined) {
    if (statusCode === 408 || statusCode === 429 || (statusCode >= 500 && statusCode <= 599)) {
      return true;
    }
    if (statusCode >= 400 && statusCode <= 499) {
      return false;
    }
  }

  const message = [err.message, err.cause?.message].filter(Boolean).join(" | ");
  const httpMatch = NON_TRANSIENT_HTTP_RE.exec(message);
  if (httpMatch) {
    const parsedStatus = Number.parseInt(httpMatch[1], 10);
    if (parsedStatus !== 408 && parsedStatus !== 429) {
      return false;
    }
    return true;
  }

  return TRANSIENT_MESSAGE_PATTERNS.some((pattern) => pattern.test(message));
}

function defaultSleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

export async function uploadEntryWithRetry(entry, resolved, client, options = {}) {
  const maxAttempts = options.maxAttempts ?? DEFAULT_MAX_ATTEMPTS;
  const initialBackoffMs = options.initialBackoffMs ?? DEFAULT_INITIAL_BACKOFF_MS;
  const sleep = options.sleep ?? defaultSleep;
  const log = options.log ?? ((msg) => process.stdout.write(`${msg}\n`));

  const uploadOptions = {};
  if (entry.retentionDays !== undefined) {
    uploadOptions.retentionDays = entry.retentionDays;
  }
  if (entry.compressionLevel !== undefined) {
    uploadOptions.compressionLevel = entry.compressionLevel;
  }

  let lastError;
  for (let attempt = 1; attempt <= maxAttempts; attempt += 1) {
    const startedAt = Date.now();
    try {
      const response = await client.uploadArtifact(
        entry.name,
        resolved.files,
        resolved.rootDirectory,
        uploadOptions,
      );
      const elapsedMs = Date.now() - startedAt;
      log(
        `[batch-upload-artifacts] uploaded '${entry.name}' (${resolved.files.length} file(s), ` +
          `compressionLevel=${entry.compressionLevel ?? "default"}, retentionDays=${entry.retentionDays ?? "default"}, ` +
          `attempt=${attempt}/${maxAttempts}, ${elapsedMs}ms, id=${response?.id ?? "n/a"}, size=${response?.size ?? "n/a"})`,
      );
      return {
        name: entry.name,
        attempts: attempt,
        response,
      };
    } catch (err) {
      lastError = err;
      const transient = isTransientError(err);
      if (!transient || attempt >= maxAttempts) {
        log(
          `[batch-upload-artifacts] failed '${entry.name}' on attempt ${attempt}/${maxAttempts} ` +
            `(transient=${transient}): ${err?.message ?? String(err)}`,
        );
        throw err;
      }
      const delayMs = initialBackoffMs * 2 ** (attempt - 1);
      log(
        `[batch-upload-artifacts] transient error uploading '${entry.name}' on attempt ${attempt}/${maxAttempts}: ` +
          `${err?.message ?? String(err)}; retrying in ${delayMs}ms`,
      );
      await sleep(delayMs);
    }
  }
  throw lastError;
}

export async function uploadBatch(rawManifest, options = {}) {
  const concurrency = options.concurrency ?? DEFAULT_CONCURRENCY;
  const maxAttempts = options.maxAttempts ?? DEFAULT_MAX_ATTEMPTS;
  const initialBackoffMs = options.initialBackoffMs ?? DEFAULT_INITIAL_BACKOFF_MS;

  if (!Number.isInteger(concurrency) || concurrency < 1) {
    throw new NonTransientUploadError(
      `Invalid concurrency '${concurrency}': expected integer >= 1.`,
    );
  }
  if (!Number.isInteger(maxAttempts) || maxAttempts < 1) {
    throw new NonTransientUploadError(
      `Invalid maxAttempts '${maxAttempts}': expected integer >= 1.`,
    );
  }
  if (!Number.isFinite(initialBackoffMs) || initialBackoffMs < 0) {
    throw new NonTransientUploadError(
      `Invalid initialBackoffMs '${initialBackoffMs}': expected number >= 0.`,
    );
  }

  const client = options.client;
  if (!client || typeof client.uploadArtifact !== "function") {
    throw new NonTransientUploadError("Artifact client with uploadArtifact() is required.");
  }

  const activeEntries = parseManifest(rawManifest);
  const log = options.log ?? ((msg) => process.stdout.write(`${msg}\n`));
  if (activeEntries.length === 0) {
    log("[batch-upload-artifacts] no active artifacts in manifest; nothing to upload.");
    return [];
  }

  const cwd = options.cwd ?? process.cwd();
  const prepared = activeEntries.map((entry) => ({
    entry,
    resolved: resolveEntryFiles(entry, cwd),
  }));

  const workerCount = Math.min(concurrency, prepared.length);
  log(
    `[batch-upload-artifacts] uploading ${prepared.length} artifact(s) with concurrency=${workerCount}, maxAttempts=${maxAttempts}`,
  );

  const results = new Array(prepared.length);
  const errors = [];
  let nextIndex = 0;

  async function worker() {
    while (true) {
      const idx = nextIndex;
      if (idx >= prepared.length) {
        return;
      }
      nextIndex += 1;
      const { entry, resolved } = prepared[idx];
      try {
        results[idx] = await uploadEntryWithRetry(entry, resolved, client, {
          maxAttempts,
          initialBackoffMs,
          sleep: options.sleep,
          log,
        });
      } catch (err) {
        errors.push({ name: entry.name, error: err });
      }
    }
  }

  const workers = Array.from({ length: workerCount }, () => worker());
  await Promise.all(workers);

  if (errors.length === 1) {
    throw errors[0].error;
  }
  if (errors.length > 1) {
    const summary = errors
      .map((item) => `${item.name}: ${item.error?.message ?? String(item.error)}`)
      .join("; ");
    throw new AggregateError(
      errors.map((item) => item.error),
      `${errors.length} artifact uploads failed: ${summary}`,
    );
  }

  return results;
}
