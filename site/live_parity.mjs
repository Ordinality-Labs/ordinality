#!/usr/bin/env node
/**
 * Live route parity verification script for https://ordinality.dev.
 *
 * Builds `site/dist/worker.mjs` locally (unless `--skip-build` is passed),
 * extracts every packaged route and its expected Content-Type and SHA-256
 * digest, and compares live responses from the target origin:
 *   - All non-404 packaged routes (status 200, Content-Type, SHA-256)
 *   - /sitemap.xml exact 8-URL coverage and digest
 *   - 308 redirect probes (/Home.html, /workbench, /HowItWorks.html, /TryIt.html)
 *   - Styled HTML 404 probe on an unknown route matching packaged /404.html
 *
 * Supports bounded retries for edge propagation and writes a Markdown route
 * parity summary to `GITHUB_STEP_SUMMARY` (or `--step-summary`).
 */

import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { appendFileSync, existsSync, readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { gunzipSync } from 'node:zlib';

const DEFAULT_ORIGIN = 'https://ordinality.dev';
const DEFAULT_RETRIES = 1;
const DEFAULT_RETRY_DELAY_MS = 5000;
const DEFAULT_TIMEOUT_MS = 15000;
const DEFAULT_CONCURRENCY = 6;
const UNKNOWN_PROBE_PATH = '/__live-parity-nonexistent-route__';

const EXPECTED_SITEMAP_PATHS = [
  '/',
  '/how-it-works/',
  '/try/',
  '/pricing/',
  '/portal/',
  '/docs/',
  '/status/',
  '/workbench/',
];

const REDIRECT_PROBES = [
  ['/Home.html', '/workbench/#working-copy'],
  ['/workbench', '/workbench/'],
  ['/HowItWorks.html', '/how-it-works/'],
  ['/TryIt.html', '/try/'],
];

function parseArgs(argv) {
  const opts = {
    origin: DEFAULT_ORIGIN,
    retries: DEFAULT_RETRIES,
    retryDelayMs: DEFAULT_RETRY_DELAY_MS,
    timeoutMs: DEFAULT_TIMEOUT_MS,
    concurrency: DEFAULT_CONCURRENCY,
    stepSummary: process.env.GITHUB_STEP_SUMMARY || '',
    skipBuild: false,
    json: false,
  };

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--origin' && argv[i + 1]) {
      opts.origin = argv[++i].replace(/\/+$/, '');
    } else if (arg === '--retries' && argv[i + 1]) {
      opts.retries = Math.max(1, Number.parseInt(argv[++i], 10));
    } else if (arg === '--retry-delay-ms' && argv[i + 1]) {
      opts.retryDelayMs = Math.max(0, Number.parseInt(argv[++i], 10));
    } else if (arg === '--timeout-ms' && argv[i + 1]) {
      opts.timeoutMs = Math.max(1000, Number.parseInt(argv[++i], 10));
    } else if (arg === '--concurrency' && argv[i + 1]) {
      opts.concurrency = Math.max(1, Number.parseInt(argv[++i], 10));
    } else if (arg === '--step-summary' && argv[i + 1] !== undefined) {
      opts.stepSummary = argv[++i];
    } else if (arg === '--skip-build') {
      opts.skipBuild = true;
    } else if (arg === '--json') {
      opts.json = true;
    } else if (arg === '--help' || arg === '-h') {
      console.log(
        'Usage: node site/live_parity.mjs [--origin URL] [--retries N] [--retry-delay-ms MS] [--timeout-ms MS] [--step-summary PATH] [--skip-build] [--json]'
      );
      process.exit(0);
    } else {
      throw new Error(`Unknown or incomplete argument: ${arg}`);
    }
  }

  return opts;
}

function sha256Hex(buffer) {
  return createHash('sha256').update(buffer).digest('hex');
}

function normalizeContentType(headerValue) {
  if (!headerValue) return '';
  return headerValue
    .split(';')
    .map(part => part.trim().toLowerCase())
    .filter(Boolean)
    .join('; ');
}

function loadPackagedAssets(skipBuild) {
  const buildScriptPath = fileURLToPath(new URL('./build.mjs', import.meta.url));
  const workerPath = fileURLToPath(new URL('./dist/worker.mjs', import.meta.url));

  if (!skipBuild) {
    execFileSync(process.execPath, [buildScriptPath], { stdio: 'pipe' });
  }
  if (!existsSync(workerPath)) {
    throw new Error(`Missing built worker at ${workerPath}; run node site/build.mjs first.`);
  }

  const source = readFileSync(workerPath, 'utf8');
  const marker = '\nconst data=';
  const startIdx = source.indexOf(marker);
  if (startIdx === -1) {
    throw new Error('Could not locate packaged asset map (`const data=`) in site/dist/worker.mjs');
  }
  const jsonStart = startIdx + marker.length;
  const endMarker = ';\nexport ';
  const endIdx = source.indexOf(endMarker, jsonStart);
  if (endIdx === -1) {
    throw new Error('Could not locate end of packaged asset map in site/dist/worker.mjs');
  }

  const rawData = JSON.parse(source.slice(jsonStart, endIdx));
  const assets = new Map();
  if (rawData && typeof rawData === 'object' && 'archive' in rawData && rawData.text) {
    const archiveBuf = rawData.archive
      ? gunzipSync(Buffer.from(rawData.archive, 'base64'))
      : Buffer.alloc(0);
    const inlineStyle = Array.isArray(rawData.inlineStyle) ? rawData.inlineStyle : null;
    for (const [route, entry] of Object.entries(rawData.text)) {
      const [mime, offset, byteLength, , , styleSplit] = entry;
      let body;
      if (styleSplit !== undefined && inlineStyle) {
        const [styleOffset, styleLength] = inlineStyle;
        body = Buffer.concat([
          archiveBuf.subarray(offset, offset + styleSplit),
          archiveBuf.subarray(styleOffset, styleOffset + styleLength),
          archiveBuf.subarray(offset + styleSplit, offset + byteLength - styleLength),
        ]);
      } else {
        body = archiveBuf.subarray(offset, offset + byteLength);
      }
      assets.set(route, {
        route,
        mime,
        bytes: body.byteLength,
        sha256: sha256Hex(body),
        body,
      });
    }
    const decodedBlobs = new Map();
    const binaryBlobs = rawData.blobs ?? {};
    for (const [route, entry] of Object.entries(rawData.binary ?? {})) {
      const [mime, hash] = entry;
      let body = decodedBlobs.get(hash);
      if (!body) {
        const rawB64 = binaryBlobs[hash];
        if (typeof rawB64 !== 'string') {
          throw new Error(`Missing binary blob ${hash} referenced by route ${route}`);
        }
        body = Buffer.from(rawB64, 'base64');
        decodedBlobs.set(hash, body);
      }
      assets.set(route, {
        route,
        mime,
        bytes: body.byteLength,
        sha256: sha256Hex(body),
        body,
      });
    }
  } else if (rawData && typeof rawData === 'object' && rawData.blobs && rawData.routes) {
    const decodedBlobs = new Map();
    const mimes = Array.isArray(rawData.mimes) ? rawData.mimes : null;
    for (const [route, entry] of Object.entries(rawData.routes)) {
      const [mimeRef, hash] = entry;
      const mime = mimes && typeof mimeRef === 'number' ? mimes[mimeRef] : mimeRef;
      let body = decodedBlobs.get(hash);
      if (!body) {
        const blobEntry = rawData.blobs[hash];
        if (!blobEntry) {
          throw new Error(`Missing blob ${hash} referenced by route ${route}`);
        }
        body = gunzipSync(Buffer.from(blobEntry[0], 'base64'));
        decodedBlobs.set(hash, body);
      }
      assets.set(route, {
        route,
        mime,
        bytes: body.byteLength,
        sha256: sha256Hex(body),
        body,
      });
    }
  } else {
    for (const [route, entry] of Object.entries(rawData)) {
      const [mime, b64] = entry;
      const body = gunzipSync(Buffer.from(b64, 'base64'));
      assets.set(route, {
        route,
        mime,
        bytes: body.byteLength,
        sha256: sha256Hex(body),
        body,
      });
    }
  }
  return assets;
}

async function fetchManual(url, timeoutMs) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch(url, {
      method: 'GET',
      redirect: 'manual',
      signal: controller.signal,
      headers: {
        'Cache-Control': 'no-cache',
        'User-Agent': 'ordinality-live-parity/1.0',
      },
    });
    const body = Buffer.from(await res.arrayBuffer());
    return {
      ok: true,
      status: res.status,
      contentType: res.headers.get('content-type') || '',
      location: res.headers.get('location') || '',
      body,
      sha256: sha256Hex(body),
      error: null,
    };
  } catch (err) {
    return {
      ok: false,
      status: null,
      contentType: '',
      location: '',
      body: Buffer.alloc(0),
      sha256: '',
      error: err instanceof Error ? err.message : String(err),
    };
  } finally {
    clearTimeout(timer);
  }
}

async function mapWithConcurrency(items, concurrency, fn) {
  const results = new Array(items.length);
  let nextIdx = 0;

  async function worker() {
    while (nextIdx < items.length) {
      const current = nextIdx++;
      results[current] = await fn(items[current], current);
    }
  }

  const workers = Array.from({ length: Math.min(concurrency, items.length) }, () => worker());
  await Promise.all(workers);
  return results;
}

function extractSitemapLocs(xmlText) {
  const locs = [];
  const pattern = /<loc>([^<]+)<\/loc>/g;
  let match;
  while ((match = pattern.exec(xmlText)) !== null) {
    locs.push(match[1].trim());
  }
  return locs;
}

async function runSingleCheck(origin, assets, timeoutMs, concurrency) {
  const non404Routes = [...assets.keys()].filter(route => route !== '/404.html').sort();
  const failures = [];
  let matchedRoutes = 0;

  const routeResults = await mapWithConcurrency(non404Routes, concurrency, async route => {
    const expected = assets.get(route);
    const live = await fetchManual(`${origin}${route}`, timeoutMs);
    const reasons = [];

    if (!live.ok) {
      reasons.push(`request failed: ${live.error}`);
    } else {
      if (live.status !== 200) {
        reasons.push(`status ${live.status} != 200`);
      }
      if (normalizeContentType(live.contentType) !== normalizeContentType(expected.mime)) {
        reasons.push(`content-type "${live.contentType}" != "${expected.mime}"`);
      }
      if (live.sha256 !== expected.sha256) {
        reasons.push(
          `sha256 ${live.sha256.slice(0, 12)} (${live.body.byteLength}B) != ${expected.sha256.slice(0, 12)} (${expected.bytes}B)`
        );
      }
    }

    return { route, expected, live, reasons };
  });

  for (const item of routeResults) {
    if (item.reasons.length === 0) {
      matchedRoutes += 1;
    } else {
      failures.push({
        kind: 'route',
        path: item.route,
        expected: `200 ${item.expected.mime} sha256:${item.expected.sha256.slice(0, 12)}`,
        actual: item.live.ok
          ? `${item.live.status} ${item.live.contentType || '(none)'} sha256:${item.live.sha256.slice(0, 12)}`
          : `ERROR: ${item.live.error}`,
        detail: item.reasons.join('; '),
      });
    }
  }

  // Sitemap 8-URL check on the fetched /sitemap.xml payload.
  const sitemapResult = routeResults.find(r => r.route === '/sitemap.xml');
  const expectedLocs = EXPECTED_SITEMAP_PATHS.map(p => `${DEFAULT_ORIGIN}${p}`);
  let sitemapOk = false;
  let liveSitemapLocs = [];
  if (sitemapResult && sitemapResult.live.ok && sitemapResult.live.status === 200) {
    liveSitemapLocs = extractSitemapLocs(sitemapResult.live.body.toString('utf8'));
    sitemapOk =
      liveSitemapLocs.length === expectedLocs.length &&
      expectedLocs.every((loc, idx) => liveSitemapLocs[idx] === loc);
    if (!sitemapOk) {
      failures.push({
        kind: 'sitemap',
        path: '/sitemap.xml',
        expected: `${expectedLocs.length} URLs (${EXPECTED_SITEMAP_PATHS.join(', ')})`,
        actual: `${liveSitemapLocs.length} URLs (${liveSitemapLocs.join(', ') || 'none'})`,
        detail: 'sitemap.xml URL set mismatch',
      });
    }
  }

  // Redirect probes.
  const redirectResults = [];
  for (const [fromPath, expectedLocation] of REDIRECT_PROBES) {
    const live = await fetchManual(`${origin}${fromPath}`, timeoutMs);
    const reasons = [];
    if (!live.ok) {
      reasons.push(`request failed: ${live.error}`);
    } else {
      if (live.status !== 308) {
        reasons.push(`status ${live.status} != 308`);
      }
      if (live.location !== expectedLocation) {
        reasons.push(`Location "${live.location}" != "${expectedLocation}"`);
      }
    }
    const passed = reasons.length === 0;
    redirectResults.push({ fromPath, expectedLocation, passed, live, reasons });
    if (!passed) {
      failures.push({
        kind: 'redirect',
        path: fromPath,
        expected: `308 -> ${expectedLocation}`,
        actual: live.ok ? `${live.status} -> ${live.location || '(none)'}` : `ERROR: ${live.error}`,
        detail: reasons.join('; '),
      });
    }
  }

  // Unknown-route styled HTML 404 probe.
  const expected404 = assets.get('/404.html');
  const live404 = await fetchManual(`${origin}${UNKNOWN_PROBE_PATH}`, timeoutMs);
  const notFoundReasons = [];
  if (!expected404) {
    notFoundReasons.push('packaged worker is missing /404.html');
  } else if (!live404.ok) {
    notFoundReasons.push(`request failed: ${live404.error}`);
  } else {
    if (live404.status !== 404) {
      notFoundReasons.push(`status ${live404.status} != 404`);
    }
    if (normalizeContentType(live404.contentType) !== normalizeContentType(expected404.mime)) {
      notFoundReasons.push(`content-type "${live404.contentType}" != "${expected404.mime}"`);
    }
    const html = live404.body.toString('utf8');
    if (!/<!doctype html>/i.test(html)) {
      notFoundReasons.push('response body is not styled HTML (missing <!doctype html>)');
    }
    if (live404.sha256 !== expected404.sha256) {
      notFoundReasons.push(
        `sha256 ${live404.sha256.slice(0, 12)} (${live404.body.byteLength}B) != ${expected404.sha256.slice(0, 12)} (${expected404.bytes}B)`
      );
    }
  }
  const notFoundPassed = notFoundReasons.length === 0;
  if (!notFoundPassed) {
    failures.push({
      kind: 'not-found',
      path: UNKNOWN_PROBE_PATH,
      expected: expected404
        ? `404 ${expected404.mime} sha256:${expected404.sha256.slice(0, 12)}`
        : '404 styled HTML',
      actual: live404.ok
        ? `${live404.status} ${live404.contentType || '(none)'} sha256:${live404.sha256.slice(0, 12)}`
        : `ERROR: ${live404.error}`,
      detail: notFoundReasons.join('; '),
    });
  }

  return {
    passed: failures.length === 0,
    origin,
    totalRoutes: non404Routes.length,
    matchedRoutes,
    sitemapUrls: liveSitemapLocs.length,
    sitemapOk,
    redirectsPassed: redirectResults.filter(r => r.passed).length,
    redirectsTotal: redirectResults.length,
    notFoundPassed,
    failures,
  };
}

function escapeMdCell(value) {
  return String(value).replace(/\|/g, '\\|').replace(/\r?\n/g, ' ');
}

function formatMarkdownSummary(report, attempt, maxAttempts) {
  const statusBadge = report.passed ? 'PASS' : 'FAIL';
  const lines = [
    `## Live Site Route Parity (${statusBadge})`,
    '',
    `- **Origin**: \`${report.origin}\``,
    `- **Packaged routes matched**: ${report.matchedRoutes}/${report.totalRoutes} (exact status, Content-Type, and SHA-256)`,
    `- **Sitemap URLs**: ${report.sitemapUrls}/${EXPECTED_SITEMAP_PATHS.length} (${report.sitemapOk ? 'OK' : 'MISMATCH'})`,
    `- **Redirect probes**: ${report.redirectsPassed}/${report.redirectsTotal}`,
    `- **Styled HTML 404 probe**: ${report.notFoundPassed ? 'PASS' : 'FAIL'}`,
    `- **Attempts**: ${attempt}/${maxAttempts}`,
  ];

  if (report.failures.length > 0) {
    lines.push(
      '',
      '### Mismatches',
      '',
      '| Kind | Path | Expected | Actual | Detail |',
      '| --- | --- | --- | --- | --- |'
    );
    for (const f of report.failures) {
      lines.push(
        `| ${escapeMdCell(f.kind)} | \`${escapeMdCell(f.path)}\` | \`${escapeMdCell(f.expected)}\` | \`${escapeMdCell(f.actual)}\` | ${escapeMdCell(f.detail)} |`
      );
    }
  }
  lines.push('');
  return lines.join('\n');
}

function sleep(ms) {
  return new Promise(resolve => setTimeout(resolve, ms));
}

async function main() {
  const opts = parseArgs(process.argv.slice(2));
  const assets = loadPackagedAssets(opts.skipBuild);

  let report = null;
  let attemptsUsed = 0;

  for (let attempt = 1; attempt <= opts.retries; attempt += 1) {
    attemptsUsed = attempt;
    report = await runSingleCheck(opts.origin, assets, opts.timeoutMs, opts.concurrency);
    if (report.passed) {
      break;
    }
    if (attempt < opts.retries) {
      console.error(
        `Live parity attempt ${attempt}/${opts.retries} failed (${report.matchedRoutes}/${report.totalRoutes} routes matched, ${report.failures.length} failure(s)); retrying in ${opts.retryDelayMs}ms...`
      );
      await sleep(opts.retryDelayMs);
    }
  }

  const summaryMarkdown = formatMarkdownSummary(report, attemptsUsed, opts.retries);
  if (opts.stepSummary) {
    appendFileSync(opts.stepSummary, `${summaryMarkdown}\n`, 'utf8');
  }

  if (opts.json) {
    console.log(JSON.stringify({ ...report, attempts: attemptsUsed, maxAttempts: opts.retries }, null, 2));
  } else {
    console.log(
      `Live parity ${report.passed ? 'PASS' : 'FAIL'} for ${report.origin}: ` +
        `${report.matchedRoutes}/${report.totalRoutes} routes matched, ` +
        `${report.redirectsPassed}/${report.redirectsTotal} redirects, ` +
        `sitemap ${report.sitemapUrls}/${EXPECTED_SITEMAP_PATHS.length}, ` +
        `404=${report.notFoundPassed ? 'ok' : 'fail'} (attempt ${attemptsUsed}/${opts.retries})`
    );
    if (!report.passed) {
      for (const f of report.failures) {
        console.error(`  [${f.kind}] ${f.path}: ${f.detail} (expected: ${f.expected}; actual: ${f.actual})`);
      }
    }
  }

  process.exit(report.passed ? 0 : 1);
}

main().catch(err => {
  console.error(err instanceof Error ? err.message : String(err));
  process.exit(2);
});
