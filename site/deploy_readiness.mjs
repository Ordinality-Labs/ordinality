#!/usr/bin/env node
/**
 * Pre-deploy readiness check for the ordinality.dev Cloudflare Worker.
 *
 * Validates (read-only; never mutates Cloudflare state):
 *  1. Presence of CLOUDFLARE_API_TOKEN and CLOUDFLARE_ACCOUNT_ID secrets.
 *  2. Built site/dist/worker.mjs, site/dist/public/, and site/dist/wrangler.json
 *     Wrangler 4 Static Assets structure (without embedded account/zone IDs).
 *  3. Optional CLOUDFLARE_ROUTE_PATTERN syntax and target host (ordinality.dev).
 *  4. Token validity, account authorization, and token scopes via `wrangler whoami`.
 *
 * Emits actionable GitHub Actions ::error annotations and $GITHUB_STEP_SUMMARY
 * Markdown diagnostics while strictly redacting all secret values.
 */

import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const SCRIPT_DIR = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(SCRIPT_DIR, '..');
const DEFAULT_WRANGLER_BIN = path.join(REPO_ROOT, '.github', 'npm-tools', 'node_modules', '.bin', 'wrangler');
const DEFAULT_DIST_DIR = path.join(REPO_ROOT, 'site', 'dist');
const DEFAULT_EXPECTED_HOST = 'ordinality.dev';
const DEFAULT_WORKER_NAME = 'ordinality-site';
const DEFAULT_TIMEOUT_MS = 30_000;
const HEX_32_RE = /\b[0-9a-f]{32}\b/gi;
const WORKER_NAME_RE = /^[a-z0-9][a-z0-9-]{0,62}$/;
const COMPAT_DATE_RE = /^\d{4}-\d{2}-\d{2}$/;
const REQUIRED_PUBLIC_FILES = ['index.html', '404.html', 'robots.txt', 'sitemap.xml'];

function parseArgs(argv) {
  const opts = {
    wranglerBin: DEFAULT_WRANGLER_BIN,
    wranglerConfig: '',
    distDir: DEFAULT_DIST_DIR,
    workerName: (process.env.CLOUDFLARE_WORKER_NAME || DEFAULT_WORKER_NAME).trim() || DEFAULT_WORKER_NAME,
    routePattern: (process.env.CLOUDFLARE_ROUTE_PATTERN || '').trim(),
    expectedHost: DEFAULT_EXPECTED_HOST,
    stepSummary: process.env.GITHUB_STEP_SUMMARY || '',
    dryRun: false,
    json: false,
    timeoutMs: DEFAULT_TIMEOUT_MS,
  };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--wrangler-bin' && argv[i + 1]) opts.wranglerBin = argv[++i];
    else if (arg === '--wrangler-config' && argv[i + 1]) opts.wranglerConfig = argv[++i];
    else if (arg === '--dist-dir' && argv[i + 1]) opts.distDir = argv[++i];
    else if (arg === '--worker-name' && argv[i + 1]) opts.workerName = argv[++i].trim();
    else if (arg === '--route-pattern' && argv[i + 1] !== undefined) opts.routePattern = argv[++i].trim();
    else if (arg === '--expected-host' && argv[i + 1]) opts.expectedHost = argv[++i].trim().toLowerCase();
    else if (arg === '--step-summary' && argv[i + 1] !== undefined) opts.stepSummary = argv[++i];
    else if (arg === '--timeout-ms' && argv[i + 1]) opts.timeoutMs = Math.max(1000, Number.parseInt(argv[++i], 10) || DEFAULT_TIMEOUT_MS);
    else if (arg === '--dry-run') opts.dryRun = true;
    else if (arg === '--json') opts.json = true;
    else if (arg === '--help' || arg === '-h') {
      console.log('Usage: node site/deploy_readiness.mjs [--wrangler-bin PATH] [--wrangler-config PATH] [--dist-dir DIR] [--worker-name NAME] [--route-pattern PATTERN] [--expected-host HOST] [--step-summary PATH] [--dry-run] [--json]');
      process.exit(0);
    } else {
      throw new Error(`Unknown argument: ${arg}`);
    }
  }
  if (!opts.wranglerConfig) {
    opts.wranglerConfig = path.join(opts.distDir, 'wrangler.json');
  }
  return opts;
}

function buildRedactor(secrets) {
  const literals = secrets.filter((v) => typeof v === 'string' && v.length >= 4);
  return function redact(text) {
    let out = String(text ?? '');
    for (const secret of literals) {
      out = out.split(secret).join('[REDACTED]');
    }
    out = out.replace(HEX_32_RE, '[REDACTED_ID]');
    out = out.replace(/Bearer\s+[A-Za-z0-9._~+/=-]+/gi, 'Bearer [REDACTED]');
    return out;
  };
}

function escapeAnnotation(text) {
  return String(text ?? '').replace(/%/g, '%25').replace(/\r/g, '%0D').replace(/\n/g, '%0A');
}

function readmeRef() {
  const server = process.env.GITHUB_SERVER_URL || '';
  const repo = process.env.GITHUB_REPOSITORY || '';
  const sha = process.env.GITHUB_SHA || '';
  if (server && repo && sha) {
    return `[\`site/README.md\`](${server}/${repo}/blob/${sha}/site/README.md#production-site-github-environment-setup)`;
  }
  return '`site/README.md`';
}

function checkCredentials(env) {
  const token = (env.CLOUDFLARE_API_TOKEN || '').trim();
  const accountId = (env.CLOUDFLARE_ACCOUNT_ID || '').trim();
  const missing = [];
  if (!token) missing.push('CLOUDFLARE_API_TOKEN');
  if (!accountId) missing.push('CLOUDFLARE_ACCOUNT_ID');
  if (missing.length > 0) {
    const missingList = missing.join(' ');
    return {
      ok: false,
      code: 'missing_secrets',
      missing,
      annotationTitle: 'Missing production-site deployment secret(s)',
      message: `Missing required secret(s) in the production-site environment: ${missingList}. See site/README.md to configure the production-site environment.`,
      remediation: [
        `Configure the \`production-site\` GitHub Environment (restricted to \`main\`) and add the missing secret(s) (\`${missingList}\`) per ${readmeRef()}.`,
        'Scope the Cloudflare API token to Account **Workers Scripts: Edit** and Zone **Workers Routes: Edit** (`Zone Routes: Edit`) for `ordinality.dev`.',
        'Re-run `.github/workflows/site-deploy.yml` via **Actions -> Deploy Site Worker** (`workflow_dispatch` from `main` with `dry_run: true` to verify readiness or `dry_run: false` to deploy).',
      ],
    };
  }
  return {
    ok: true,
    code: 'ok',
    missing: [],
    message: 'Required production-site secrets are set (values redacted).',
    remediation: [],
  };
}

function checkWranglerConfigAndBundle(distDir, configPath, expectedWorkerName) {
  const errors = [];
  const workerPath = path.join(distDir, 'worker.mjs');
  const publicDir = path.join(distDir, 'public');

  if (!fs.existsSync(workerPath) || !fs.statSync(workerPath).isFile() || fs.statSync(workerPath).size === 0) {
    errors.push(`missing or empty Worker bundle at ${workerPath}`);
  }
  if (!fs.existsSync(publicDir) || !fs.statSync(publicDir).isDirectory()) {
    errors.push(`missing static assets directory at ${publicDir}`);
  } else {
    for (const rel of REQUIRED_PUBLIC_FILES) {
      if (!fs.existsSync(path.join(publicDir, rel))) {
        errors.push(`missing built asset ${path.join('public', rel)}`);
      }
    }
  }
  if (!fs.existsSync(configPath) || !fs.statSync(configPath).isFile()) {
    errors.push(`missing generated wrangler.json at ${configPath}`);
  } else {
    let parsed = null;
    try {
      parsed = JSON.parse(fs.readFileSync(configPath, 'utf8'));
    } catch (err) {
      errors.push(`invalid JSON in wrangler.json: ${err.message}`);
    }
    if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
      if (typeof parsed.name !== 'string' || !WORKER_NAME_RE.test(parsed.name)) {
        errors.push(`invalid wrangler.json name (${JSON.stringify(parsed.name)})`);
      } else if (expectedWorkerName && parsed.name !== expectedWorkerName) {
        errors.push(`wrangler.json name "${parsed.name}" != expected "${expectedWorkerName}"`);
      }
      if (parsed.main !== 'worker.mjs') {
        errors.push(`wrangler.json main must be "worker.mjs" (got ${JSON.stringify(parsed.main)})`);
      }
      if (typeof parsed.compatibility_date !== 'string' || !COMPAT_DATE_RE.test(parsed.compatibility_date)) {
        errors.push(`wrangler.json compatibility_date must be YYYY-MM-DD (got ${JSON.stringify(parsed.compatibility_date)})`);
      }
      if ('account_id' in parsed || 'zone_id' in parsed) {
        errors.push('wrangler.json must not embed account_id or zone_id');
      }
      const assets = parsed.assets;
      if (!assets || typeof assets !== 'object' || Array.isArray(assets)) {
        errors.push('wrangler.json missing assets configuration');
      } else {
        if (assets.directory !== 'public') errors.push(`assets.directory must be "public" (got ${JSON.stringify(assets.directory)})`);
        if (assets.binding !== 'ASSETS') errors.push(`assets.binding must be "ASSETS" (got ${JSON.stringify(assets.binding)})`);
        if (assets.run_worker_first !== true) errors.push(`assets.run_worker_first must be true (got ${JSON.stringify(assets.run_worker_first)})`);
        if (assets.html_handling !== 'none') errors.push(`assets.html_handling must be "none" (got ${JSON.stringify(assets.html_handling)})`);
        if (assets.not_found_handling !== 'none') errors.push(`assets.not_found_handling must be "none" (got ${JSON.stringify(assets.not_found_handling)})`);
      }
    } else if (parsed !== null) {
      errors.push('wrangler.json root must be a JSON object');
    }
  }

  if (errors.length > 0) {
    return {
      ok: false,
      code: 'invalid_wrangler_config',
      annotationTitle: 'Invalid Wrangler bundle or configuration',
      message: `Generated site/dist/wrangler.json or Worker bundle failed validation: ${errors.join('; ')}.`,
      remediation: [
        'Run `node site/build.mjs` and ensure `.github/workflows/site-deploy.yml` generates `site/dist/wrangler.json` with Wrangler 4 Static Assets settings (`run_worker_first: true`, `html_handling: "none"`, `not_found_handling: "none"`, `binding: "ASSETS"`).',
      ],
    };
  }
  return {
    ok: true,
    code: 'ok',
    message: `Validated site/dist/worker.mjs, site/dist/public/, and site/dist/wrangler.json (worker="${expectedWorkerName}").`,
    remediation: [],
  };
}

function checkRoutePattern(routePattern, expectedHost) {
  if (!routePattern) {
    return {
      ok: true,
      code: 'ok',
      message: `CLOUDFLARE_ROUTE_PATTERN unset; routes for ${expectedHost} are managed in Cloudflare zone bindings.`,
      remediation: [],
    };
  }
  if (/\s/.test(routePattern)) {
    return {
      ok: false,
      code: 'invalid_route_pattern',
      annotationTitle: 'Invalid Cloudflare route pattern',
      message: `CLOUDFLARE_ROUTE_PATTERN "${routePattern}" must not contain whitespace.`,
      remediation: [
        `Set \`CLOUDFLARE_ROUTE_PATTERN\` in the \`production-site\` environment to a valid route such as \`${expectedHost}/*\` or \`*.${expectedHost}/*\`, or leave it unset when routes are managed in Cloudflare.`,
      ],
    };
  }
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(routePattern)) {
    return {
      ok: false,
      code: 'invalid_route_pattern',
      annotationTitle: 'Invalid Cloudflare route pattern',
      message: `CLOUDFLARE_ROUTE_PATTERN "${routePattern}" must omit the URL scheme (use "${expectedHost}/*" instead of "https://${expectedHost}/*").`,
      remediation: [
        `Remove the scheme prefix from \`CLOUDFLARE_ROUTE_PATTERN\` in \`production-site\` (for example, \`${expectedHost}/*\`).`,
      ],
    };
  }
  const slashIdx = routePattern.indexOf('/');
  const rawHost = (slashIdx === -1 ? routePattern : routePattern.slice(0, slashIdx)).toLowerCase();
  const normalizedHost = rawHost.endsWith('*') ? rawHost.slice(0, -1) : rawHost;
  const hostMatches =
    normalizedHost === expectedHost ||
    normalizedHost === `*.${expectedHost}` ||
    (normalizedHost.endsWith(`.${expectedHost}`) && normalizedHost.length > expectedHost.length + 1);

  if (!hostMatches) {
    return {
      ok: false,
      code: 'route_mismatch',
      annotationTitle: 'Cloudflare route pattern targets unexpected domain',
      message: `CLOUDFLARE_ROUTE_PATTERN "${routePattern}" does not target expected host "${expectedHost}".`,
      remediation: [
        `Update \`CLOUDFLARE_ROUTE_PATTERN\` in the \`production-site\` environment to target \`${expectedHost}\` (e.g. \`${expectedHost}/*\` or \`*.${expectedHost}/*\`), or clear it to use existing Cloudflare zone routes.`,
      ],
    };
  }
  return {
    ok: true,
    code: 'ok',
    message: `CLOUDFLARE_ROUTE_PATTERN "${routePattern}" targets ${expectedHost}.`,
    remediation: [],
  };
}

function parseWhoamiPermissions(output) {
  const permIdx = output.search(/token permissions/i);
  if (permIdx === -1) return null;
  const section = output.slice(permIdx);
  const perms = new Map();
  for (const line of section.split(/\r?\n/)) {
    const match = line.match(/^\s*[-*]\s*([a-z0-9_ -]+?)\s*\(([^)]+)\)\s*$/i);
    if (match) {
      const scope = match[1].trim().toLowerCase().replace(/[\s-]+/g, '_');
      const access = match[2].trim().toLowerCase();
      perms.set(scope, access);
    }
  }
  return perms.size > 0 ? perms : null;
}

function checkWranglerAuth(opts, env, redact) {
  const accountId = (env.CLOUDFLARE_ACCOUNT_ID || '').trim().toLowerCase();
  const proc = spawnSync(opts.wranglerBin, ['whoami'], {
    cwd: REPO_ROOT,
    env: {
      ...env,
      CI: 'true',
      WRANGLER_SEND_METRICS: 'false',
    },
    encoding: 'utf8',
    timeout: opts.timeoutMs,
  });

  if (proc.error) {
    const detail = redact(proc.error.message || String(proc.error));
    return {
      ok: false,
      code: 'wrangler_unavailable',
      annotationTitle: 'Wrangler readiness check failed',
      message: `Unable to execute Wrangler authentication check (${detail}).`,
      remediation: [
        'Ensure `.github/npm-tools/node_modules/.bin/wrangler` is installed and reachable before running pre-deploy readiness checks.',
      ],
    };
  }

  const rawOutput = `${proc.stdout || ''}\n${proc.stderr || ''}`;
  const safeOutput = redact(rawOutput).trim();
  const lower = rawOutput.toLowerCase();

  if (proc.status !== 0) {
    const isUnderscoped =
      /\b403\b|forbidden|insufficient\s+permission|missing\s+permission|not\s+authorized|unauthorized\s+to\s+access/i.test(rawOutput);
    if (isUnderscoped) {
      return {
        ok: false,
        code: 'token_underscoped',
        annotationTitle: 'Cloudflare API token under-scoped',
        message: 'Wrangler authentication check reported insufficient permissions for CLOUDFLARE_API_TOKEN.',
        detail: safeOutput.split(/\r?\n/).slice(0, 6).join(' | '),
        remediation: [
          `Update \`CLOUDFLARE_API_TOKEN\` in \`production-site\` per ${readmeRef()} with Account **Workers Scripts: Edit** and Zone **Workers Routes: Edit** (\`Zone Routes: Edit\`) for \`${opts.expectedHost}\`.`,
        ],
      };
    }
    const isExpiredOrInvalid =
      /\b401\b|expired|invalid\s+(?:access\s+|api\s+)?token|authentication\s+error|unable\s+to\s+authenticate|not\s+authenticated|\b(?:10000|9109|6003)\b/i.test(rawOutput);
    return {
      ok: false,
      code: isExpiredOrInvalid ? 'token_expired_or_invalid' : 'wrangler_auth_failed',
      annotationTitle: isExpiredOrInvalid
        ? 'Cloudflare API token invalid or expired'
        : 'Wrangler authentication check failed',
      message: isExpiredOrInvalid
        ? 'Wrangler rejected CLOUDFLARE_API_TOKEN (expired, revoked, or invalid).'
        : `Wrangler whoami exited with status ${proc.status}.`,
      detail: safeOutput.split(/\r?\n/).slice(0, 6).join(' | '),
      remediation: [
        `Rotate \`CLOUDFLARE_API_TOKEN\` in the \`production-site\` GitHub Environment per ${readmeRef()} with Account **Workers Scripts: Edit** and Zone **Workers Routes: Edit** (\`Zone Routes: Edit\`) for \`${opts.expectedHost}\`.`,
        'Verify with `workflow_dispatch` (`dry_run: true`) before running a production deploy (`dry_run: false`).',
      ],
    };
  }

  const foundAccountIds = Array.from(new Set((rawOutput.match(HEX_32_RE) || []).map((id) => id.toLowerCase())));
  if (foundAccountIds.length > 0 && !foundAccountIds.includes(accountId)) {
    return {
      ok: false,
      code: 'account_mismatch',
      annotationTitle: 'Cloudflare account ID mismatch',
      message: `CLOUDFLARE_ACCOUNT_ID does not match any of the ${foundAccountIds.length} Cloudflare account(s) authorized by CLOUDFLARE_API_TOKEN.`,
      remediation: [
        `Verify \`CLOUDFLARE_ACCOUNT_ID\` in the \`production-site\` GitHub Environment matches the Cloudflare account scoped to \`CLOUDFLARE_API_TOKEN\` (see ${readmeRef()}).`,
      ],
    };
  }

  const permissions = parseWhoamiPermissions(rawOutput);
  if (permissions) {
    const hasScriptsWrite =
      /write|edit/.test(permissions.get('workers_scripts') || '') ||
      /write|edit/.test(permissions.get('workers') || '');
    const hasRoutesWrite =
      /write|edit/.test(permissions.get('workers_routes') || '') ||
      /write|edit/.test(permissions.get('zone_routes') || '');
    const missingScopes = [];
    if (!hasScriptsWrite) missingScopes.push('Account Workers Scripts: Edit');
    if (opts.routePattern && !hasRoutesWrite) missingScopes.push(`Zone Workers Routes: Edit (${opts.expectedHost})`);
    if (missingScopes.length > 0) {
      return {
        ok: false,
        code: 'token_underscoped',
        annotationTitle: 'Cloudflare API token under-scoped',
        message: `CLOUDFLARE_API_TOKEN is missing required permission(s): ${missingScopes.join(', ')}.`,
        remediation: [
          `Regenerate \`CLOUDFLARE_API_TOKEN\` in \`production-site\` with ${missingScopes.join(' and ')} per ${readmeRef()}.`,
        ],
      };
    }
  }

  if (lower.includes('not authenticated') || lower.includes('unable to authenticate')) {
    return {
      ok: false,
      code: 'token_expired_or_invalid',
      annotationTitle: 'Cloudflare API token invalid or expired',
      message: 'Wrangler reported an unauthenticated session for CLOUDFLARE_API_TOKEN.',
      remediation: [
        `Rotate \`CLOUDFLARE_API_TOKEN\` in \`production-site\` per ${readmeRef()}.`,
      ],
    };
  }

  const accountNote =
    foundAccountIds.length > 0
      ? `verified CLOUDFLARE_ACCOUNT_ID against ${foundAccountIds.length} authorized account(s)`
      : 'token accepted by wrangler whoami';
  return {
    ok: true,
    code: 'ok',
    message: `Wrangler authentication succeeded (${accountNote}).`,
    remediation: [],
  };
}

function formatStepSummary(report) {
  const modeLabel = report.dryRun ? ' (dry-run)' : '';
  const statusLabel = report.passed ? 'PASS' : 'FAIL';
  const lines = [
    `## Site Pre-Deploy Readiness Check (${statusLabel})${modeLabel}`,
    '',
    '| Check | Status | Details |',
    '| --- | --- | --- |',
  ];
  for (const check of report.checks) {
    const icon = check.status === 'pass' ? 'PASS' : check.status === 'skipped' ? 'SKIPPED' : 'FAIL';
    lines.push(`| ${check.name} | ${icon} | ${check.message.replace(/\|/g, '\\|')} |`);
  }
  if (!report.passed) {
    const uniqueRemediation = [];
    for (const check of report.checks) {
      for (const item of check.remediation || []) {
        if (!uniqueRemediation.includes(item)) uniqueRemediation.push(item);
      }
    }
    if (uniqueRemediation.length > 0) {
      lines.push('', '### Remediation');
      uniqueRemediation.forEach((step, idx) => {
        lines.push(`${idx + 1}. ${step}`);
      });
    }
  }
  lines.push('');
  return `${lines.join('\n')}\n`;
}

function main() {
  const opts = parseArgs(process.argv.slice(2));
  const redact = buildRedactor([process.env.CLOUDFLARE_API_TOKEN, process.env.CLOUDFLARE_ACCOUNT_ID]);

  const credResult = checkCredentials(process.env);
  const configResult = checkWranglerConfigAndBundle(opts.distDir, opts.wranglerConfig, opts.workerName);
  const routeResult = checkRoutePattern(opts.routePattern, opts.expectedHost);
  const authResult = credResult.ok
    ? checkWranglerAuth(opts, process.env, redact)
    : {
        ok: true,
        skipped: true,
        code: 'skipped_missing_secrets',
        message: 'Skipped Wrangler authentication check because required secret(s) are missing.',
        remediation: [],
      };

  const checks = [
    { name: 'Credentials (`production-site`)', status: credResult.ok ? 'pass' : 'fail', ...credResult },
    { name: 'Worker bundle & `wrangler.json`', status: configResult.ok ? 'pass' : 'fail', ...configResult },
    { name: 'Route configuration', status: routeResult.ok ? 'pass' : 'fail', ...routeResult },
    {
      name: 'Wrangler authentication (`whoami`)',
      status: authResult.skipped ? 'skipped' : authResult.ok ? 'pass' : 'fail',
      ...authResult,
    },
  ].map((entry) => ({
    name: entry.name,
    status: entry.status,
    code: entry.code,
    annotationTitle: entry.annotationTitle || null,
    message: redact(entry.message),
    detail: entry.detail ? redact(entry.detail) : null,
    remediation: (entry.remediation || []).map(redact),
  }));

  const passed = checks.every((c) => c.status !== 'fail');
  const report = {
    passed,
    dryRun: opts.dryRun,
    workerName: opts.workerName,
    expectedHost: opts.expectedHost,
    routePatternConfigured: Boolean(opts.routePattern),
    checks,
  };

  if (opts.stepSummary) {
    fs.mkdirSync(path.dirname(path.resolve(opts.stepSummary)), { recursive: true });
    fs.appendFileSync(opts.stepSummary, formatStepSummary(report), 'utf8');
  }

  for (const check of checks) {
    if (check.status === 'fail') {
      const title = escapeAnnotation(check.annotationTitle || 'Site pre-deploy readiness check failed');
      const msg = escapeAnnotation(check.message);
      if (!opts.json) {
        console.log(`::error title=${title}::${msg}`);
      }
      console.error(`ERROR: ${check.message}`);
    }
  }

  if (opts.json) {
    console.log(JSON.stringify(report, null, 2));
  } else if (passed) {
    const mode = opts.dryRun ? 'dry-run' : 'deploy';
    console.log(`Pre-deploy readiness check passed (${mode}; worker=${opts.workerName}).`);
  }

  process.exit(passed ? 0 : 1);
}

main();
