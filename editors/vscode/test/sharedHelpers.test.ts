import * as assert from "node:assert/strict";
import * as path from "node:path";
import test from "node:test";
import {
  formatRelativeTime,
  normalizeTimestampMs,
  shortId,
} from "../src/formatting";
import { toPosixRepoRelative } from "../src/paths";

test("shortId truncates plain and colon-prefixed IDs and respects custom lengths", () => {
  assert.equal(shortId("abcdef0123456789"), "abcdef01");
  assert.equal(shortId("abcdef01"), "abcdef01");
  assert.equal(shortId("abc"), "abc");
  assert.equal(shortId(""), "");

  // Colon-prefixed IDs strip up to and including the first colon.
  assert.equal(shortId("sha256:abcdef0123456789"), "abcdef01");
  assert.equal(shortId("chg:1234567890abcdef"), "12345678");
  assert.equal(shortId("ord:short"), "short");
  assert.equal(shortId("prefix:"), "");
  assert.equal(shortId("a:b:cdefghijkl"), "b:cdefgh");

  // Custom length argument.
  assert.equal(shortId("sha256:abcdef0123456789", 12), "abcdef012345");
  assert.equal(shortId("abcdef0123456789", 4), "abcd");
  assert.equal(shortId("sha256:abc", 12), "abc");
});

test("normalizeTimestampMs handles epoch seconds, milliseconds, ISO fallbacks, and invalid inputs", () => {
  // Unix epoch milliseconds pass through unchanged.
  assert.equal(normalizeTimestampMs(1_700_000_000_000), 1_700_000_000_000);

  // Unix epoch seconds in [1e9, 1e11) are scaled to milliseconds.
  assert.equal(normalizeTimestampMs(1_700_000_000), 1_700_000_000_000);
  assert.equal(normalizeTimestampMs(1_000_000_000), 1_000_000_000_000);
  assert.equal(normalizeTimestampMs(99_999_999_999), 99_999_999_999_000);

  // Values outside [1e9, 1e11) remain unscaled when positive and finite.
  assert.equal(normalizeTimestampMs(100_000_000_000), 100_000_000_000);
  assert.equal(normalizeTimestampMs(12_345), 12_345);

  // Non-positive, nullish, or non-finite epochTime falls back to ISO string.
  const iso = "2026-05-10T11:55:00Z";
  const expectedIsoMs = Date.parse(iso);
  assert.equal(normalizeTimestampMs(0, iso), expectedIsoMs);
  assert.equal(normalizeTimestampMs(-500, iso), expectedIsoMs);
  assert.equal(normalizeTimestampMs(null, iso), expectedIsoMs);
  assert.equal(normalizeTimestampMs(undefined, iso), expectedIsoMs);
  assert.equal(normalizeTimestampMs(Number.NaN, iso), expectedIsoMs);
  assert.equal(normalizeTimestampMs(Number.POSITIVE_INFINITY, iso), expectedIsoMs);

  // Valid epochTime takes precedence over fallbackIso.
  assert.equal(normalizeTimestampMs(1_700_000_000, iso), 1_700_000_000_000);

  // Invalid or missing values return 0.
  assert.equal(normalizeTimestampMs(undefined, undefined), 0);
  assert.equal(normalizeTimestampMs(0, ""), 0);
  assert.equal(normalizeTimestampMs(undefined, "not-a-date"), 0);
  assert.equal(normalizeTimestampMs(Number.NaN, "invalid"), 0);
});

test("formatRelativeTime preserves fallback return values while reusing normalizeTimestampMs", () => {
  const now = Date.parse("2026-05-10T12:00:00Z");
  assert.equal(formatRelativeTime(Math.floor((now - 120_000) / 1000), undefined, now), "2m ago");
  assert.equal(formatRelativeTime(0, "1970-01-01T00:00:00Z", now), "1970-01-01");
  assert.equal(formatRelativeTime(undefined, "not-a-date", now), "not-a-date");
  assert.equal(formatRelativeTime(0, undefined, now), "");
  assert.equal(formatRelativeTime(Number.NaN, undefined, now), "");
});

test("toPosixRepoRelative normalizes nested paths and guards repo root and parent escapes", () => {
  const repoRoot = path.resolve(path.sep, "workspace", "repo");

  // Nested file inside repo -> POSIX forward slashes.
  assert.equal(
    toPosixRepoRelative(repoRoot, path.join(repoRoot, "src", "nested", "file.ts")),
    "src/nested/file.ts"
  );
  assert.equal(
    toPosixRepoRelative(repoRoot, path.join(repoRoot, "README.md")),
    "README.md"
  );

  // Repo root itself returns undefined.
  assert.equal(toPosixRepoRelative(repoRoot, repoRoot), undefined);

  // Parent directory escapes return undefined.
  assert.equal(
    toPosixRepoRelative(repoRoot, path.resolve(repoRoot, "..", "outside.ts")),
    undefined
  );
  assert.equal(
    toPosixRepoRelative(repoRoot, path.resolve(repoRoot, "..", "..", "etc", "passwd")),
    undefined
  );

  // Sibling directory sharing the same path prefix returns undefined.
  assert.equal(
    toPosixRepoRelative(repoRoot, path.resolve(path.sep, "workspace", "repo-other", "file.ts")),
    undefined
  );
});

test("toPosixRepoRelative supports optional .ord and .git metadata exclusion", () => {
  const repoRoot = path.resolve(path.sep, "workspace", "repo");
  const ordDir = path.join(repoRoot, ".ord");
  const ordFile = path.join(repoRoot, ".ord", "state", "head");
  const gitDir = path.join(repoRoot, ".git");
  const gitFile = path.join(repoRoot, ".git", "HEAD");
  const similarDotFile = path.join(repoRoot, ".ordinality");
  const nestedGitkeep = path.join(repoRoot, "src", ".gitkeep");

  // Default behavior allows .ord and .git paths.
  assert.equal(toPosixRepoRelative(repoRoot, ordDir), ".ord");
  assert.equal(toPosixRepoRelative(repoRoot, ordFile), ".ord/state/head");
  assert.equal(toPosixRepoRelative(repoRoot, gitDir), ".git");
  assert.equal(toPosixRepoRelative(repoRoot, gitFile), ".git/HEAD");

  // With excludeVcsMetadata: true, .ord and .git paths are excluded.
  assert.equal(
    toPosixRepoRelative(repoRoot, ordDir, { excludeVcsMetadata: true }),
    undefined
  );
  assert.equal(
    toPosixRepoRelative(repoRoot, ordFile, { excludeVcsMetadata: true }),
    undefined
  );
  assert.equal(
    toPosixRepoRelative(repoRoot, gitDir, { excludeVcsMetadata: true }),
    undefined
  );
  assert.equal(
    toPosixRepoRelative(repoRoot, gitFile, { excludeVcsMetadata: true }),
    undefined
  );

  // Similar names that are not .ord or .git remain allowed.
  assert.equal(
    toPosixRepoRelative(repoRoot, similarDotFile, { excludeVcsMetadata: true }),
    ".ordinality"
  );
  assert.equal(
    toPosixRepoRelative(repoRoot, nestedGitkeep, { excludeVcsMetadata: true }),
    "src/.gitkeep"
  );
});
