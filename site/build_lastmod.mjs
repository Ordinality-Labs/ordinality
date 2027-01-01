import { execFileSync } from 'node:child_process';
import { existsSync, statSync } from 'node:fs';
import { resolve } from 'node:path';

export function formatUtcDate(ms) {
  return new Date(ms).toISOString().slice(0, 10);
}

export function isShallowGitRepository(repoRoot) {
  try {
    const raw = execFileSync(
      'git',
      ['rev-parse', '--is-shallow-repository'],
      { cwd: repoRoot, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }
    ).trim();
    return raw === 'true';
  } catch {
    return false;
  }
}

export function guardShallowGitHistory(repoRoot, env = process.env) {
  const sourceDateEpoch = env.SOURCE_DATE_EPOCH?.trim();
  if (sourceDateEpoch && /^\d+$/.test(sourceDateEpoch)) {
    return;
  }
  if (env.ORD_ALLOW_SHALLOW_LASTMOD?.trim() === '1') {
    return;
  }
  if (!isShallowGitRepository(repoRoot)) {
    return;
  }
  const ciRaw = (env.CI ?? '').trim().toLowerCase();
  const isCi = ciRaw === 'true' || ciRaw === '1';
  if (isCi) {
    console.error(
      'ERROR: Shallow Git clone detected while computing /sitemap.xml <lastmod> dates. ' +
      'Configure actions/checkout with `fetch-depth: 0` and `filter: blob:none` ' +
      '(or set SOURCE_DATE_EPOCH or ORD_ALLOW_SHALLOW_LASTMOD=1 to override).'
    );
    process.exit(1);
  }
  console.error(
    'WARNING: Shallow Git clone detected; /sitemap.xml <lastmod> dates may collapse to HEAD. ' +
    'Use a full-history clone (or `fetch-depth: 0` with `filter: blob:none` in CI), ' +
    'or set SOURCE_DATE_EPOCH or ORD_ALLOW_SHALLOW_LASTMOD=1 to silence this warning.'
  );
}

export function lastModDate(repoRoot, relPaths, env = process.env) {
  const existing = relPaths.filter(rel => existsSync(resolve(repoRoot, rel)));
  const candidates = existing.length > 0 ? existing : relPaths;
  try {
    const raw = execFileSync(
      'git',
      ['log', '-1', '--format=%ct', '--', ...candidates],
      { cwd: repoRoot, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }
    ).trim();
    if (/^\d+$/.test(raw)) {
      return formatUtcDate(Number(raw) * 1000);
    }
  } catch {
    // Fall through to SOURCE_DATE_EPOCH or source file mtime when Git history is unavailable.
  }
  const sourceDateEpoch = env.SOURCE_DATE_EPOCH?.trim();
  if (sourceDateEpoch && /^\d+$/.test(sourceDateEpoch)) {
    return formatUtcDate(Number(sourceDateEpoch) * 1000);
  }
  let latestMs = 0;
  for (const rel of existing) {
    const mtimeMs = statSync(resolve(repoRoot, rel)).mtimeMs;
    if (mtimeMs > latestMs) latestMs = mtimeMs;
  }
  return formatUtcDate(latestMs || Date.now());
}
