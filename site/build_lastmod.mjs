import { execFileSync } from 'node:child_process';
import { existsSync, statSync } from 'node:fs';
import { resolve } from 'node:path';

export const formatUtcDate = ms => new Date(ms).toISOString().slice(0, 10);
const gitOut = (cwd, args) => execFileSync('git', args, { cwd, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }).trim();

export function isShallowGitRepository(repoRoot) {
  try { return gitOut(repoRoot, ['rev-parse', '--is-shallow-repository']) === 'true'; } catch { return false; }
}

export function guardShallowGitHistory(repoRoot, env = process.env) {
  const epoch = env.SOURCE_DATE_EPOCH?.trim();
  if ((epoch && /^\d+$/.test(epoch)) || env.ORD_ALLOW_SHALLOW_LASTMOD?.trim() === '1' || !isShallowGitRepository(repoRoot)) return;
  const ci = (env.CI ?? '').trim().toLowerCase();
  if (ci === 'true' || ci === '1') {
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
  const epoch = env.SOURCE_DATE_EPOCH?.trim();
  if (epoch && /^\d+$/.test(epoch)) return formatUtcDate(Number(epoch) * 1000);
  const existing = relPaths.filter(rel => existsSync(resolve(repoRoot, rel)));
  const candidates = existing.length ? existing : relPaths;
  try {
    const raw = gitOut(repoRoot, ['log', '-1', '--format=%ct', '--', ...candidates]);
    if (/^\d+$/.test(raw)) return formatUtcDate(Number(raw) * 1000);
  } catch {}
  return formatUtcDate(existing.reduce((m, rel) => Math.max(m, statSync(resolve(repoRoot, rel)).mtimeMs), 0) || Date.now());
}
