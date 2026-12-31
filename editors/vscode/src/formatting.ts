const SECS_PER_MINUTE = 60;
const SECS_PER_HOUR = 3_600;
const SECS_PER_DAY = 86_400;
const SECS_PER_30_DAYS = 2_592_000;

/**
 * Truncates a revision or change ID to at most `len` characters, stripping any
 * leading scheme/prefix before the first `:` (for example `sha256:abcdef...`).
 */
export function shortId(id: string, len = 8): string {
  const colonIdx = id.indexOf(":");
  const body = colonIdx >= 0 ? id.slice(colonIdx + 1) : id;
  return body.length > len ? body.slice(0, len) : body;
}

/**
 * Normalizes a Unix epoch timestamp (milliseconds, or seconds if in
 * `[1e9, 1e11)`) or an ISO-8601 fallback string to Unix epoch milliseconds.
 * Returns `0` if neither input yields a valid timestamp.
 */
export function normalizeTimestampMs(
  epochTime?: number | null,
  fallbackIso?: string
): number {
  if (typeof epochTime === "number" && Number.isFinite(epochTime) && epochTime > 0) {
    // Ordinality CLI emits Unix epoch milliseconds (e.g. 1700000000000),
    // but handle Unix seconds gracefully if provided.
    return epochTime >= 1_000_000_000 && epochTime < 100_000_000_000
      ? epochTime * 1000
      : epochTime;
  }
  if (fallbackIso) {
    const parsed = Date.parse(fallbackIso);
    if (Number.isFinite(parsed)) {
      return parsed;
    }
  }
  return 0;
}

/**
 * Formats a numeric Unix epoch timestamp (milliseconds, or seconds if in
 * `[1e9, 1e11)`) into a concise relative age string matching Ordinality's CLI
 * conventions (`just now`, `5m ago`, `2h ago`, `3d ago`, or `YYYY-MM-DD`).
 * Falls back to parsing `fallbackIso`, or returns `fallbackIso` as-is if
 * neither value yields a valid timestamp.
 */
export function formatRelativeTime(
  epochTime?: number | null,
  fallbackIso?: string,
  nowMs: number = Date.now()
): string {
  const targetMs = normalizeTimestampMs(epochTime, fallbackIso);

  if (
    !Number.isFinite(targetMs) ||
    (targetMs === 0 && !(fallbackIso && Date.parse(fallbackIso) === 0))
  ) {
    return fallbackIso ?? "";
  }

  const isFuture = targetMs > nowMs;
  const diffMs = isFuture ? targetMs - nowMs : nowMs - targetMs;
  const secs = Math.floor(diffMs / 1000);

  if (secs < SECS_PER_MINUTE) {
    return "just now";
  }
  if (secs < SECS_PER_HOUR) {
    const mins = Math.floor(secs / SECS_PER_MINUTE);
    return isFuture ? `in ${mins}m` : `${mins}m ago`;
  }
  if (secs < SECS_PER_DAY) {
    const hours = Math.floor(secs / SECS_PER_HOUR);
    return isFuture ? `in ${hours}h` : `${hours}h ago`;
  }
  if (secs < SECS_PER_30_DAYS) {
    const days = Math.floor(secs / SECS_PER_DAY);
    return isFuture ? `in ${days}d` : `${days}d ago`;
  }

  const date = new Date(targetMs);
  if (!Number.isFinite(date.getTime())) {
    return fallbackIso ?? "";
  }
  return date.toISOString().slice(0, 10);
}

/**
 * Escapes untrusted text for safe inclusion in a trusted VS Code MarkdownString.
 * Neutralizes Markdown links/formatting, HTML tags, and `command:` URIs.
 */
export function escapeMarkdown(text: string): string {
  return text
    .replace(/\\/g, "\\\\")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/([[\]()*`_~#|!])/g, "\\$1")
    .replace(/(command):/gi, "$1\\:");
}

/**
 * Wraps untrusted text in a CommonMark inline code span using a backtick fence
 * strictly longer than any backtick run in `text`, preventing code-span breakout.
 */
export function formatInlineCode(text: string): string {
  const singleLine = text.replace(/[\r\n]+/g, " ");
  let maxRun = 0;
  for (const match of singleLine.matchAll(/`+/g)) {
    if (match[0].length > maxRun) {
      maxRun = match[0].length;
    }
  }
  const fence = "`".repeat(maxRun + 1);
  const needsPadding =
    singleLine.startsWith("`") ||
    singleLine.endsWith("`") ||
    (singleLine.startsWith(" ") && singleLine.endsWith(" ") && singleLine.trim().length > 0);
  return needsPadding ? `${fence} ${singleLine} ${fence}` : `${fence}${singleLine}${fence}`;
}

/**
 * Builds an encoded VS Code `command:` URI for use in an allowlisted MarkdownString.
 */
export function buildCommandUri(command: string, args?: unknown[]): string {
  if (!args || args.length === 0) {
    return `command:${command}`;
  }
  return `command:${command}?${encodeURIComponent(JSON.stringify(args))}`;
}
