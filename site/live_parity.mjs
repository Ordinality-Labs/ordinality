#!/usr/bin/env node
/**
 * Live route parity verification script for https://ordinality.dev.
 *
 * Builds `site/dist/worker.mjs` locally (unless `--skip-build` is passed),
 * derives every packaged route, sitemap HTML route, path redirect, ETag, and
 * Cache-Control contract directly from the built Worker bundle, and compares
 * live responses from the target origin:
 *   - All non-404 packaged routes (status 200, Content-Type, SHA-256, security
 *     headers, Cache-Control, strong/weak-equivalent ETag)
 *   - Conditional If-None-Match HTTP 304 responses (status 304, empty body,
 *     security headers, matching ETag, Cache-Control)
 *   - /sitemap.xml exact HTML route coverage and digest
 *   - All derived path 308 redirects (legacy .html, /index.html, trailing-slash)
 *   - Cross-origin single-hop 308 redirects on http:// and www. when targeting
 *     https://ordinality.dev
 *   - Styled HTML 404 probe matching /404.html with Cache-Control: no-store
 *     and X-Robots-Tag: noindex
 *
 * Supports bounded retries for edge propagation and writes a Markdown route
 * parity summary to `GITHUB_STEP_SUMMARY` (or `--step-summary`).
 */

import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { lookup as dnsLookup } from 'node:dns/promises';
import { appendFileSync, existsSync, readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { routeToPublicPath } from './assets_shim.mjs';
import { SECURITY_HEADERS, createCspResolver } from './handler.mjs';

const DEFAULT_ORIGIN = 'https://ordinality.dev';
const DEFAULT_RETRIES = 1;
const DEFAULT_RETRY_DELAY_MS = 5000;
const DEFAULT_TIMEOUT_MS = 15000;
const DEFAULT_CONCURRENCY = 6;
const UNKNOWN_PROBE_PATH = '/__live-parity-nonexistent-route__';
const WWW_HOST = 'www.ordinality.dev';

const MANDATORY_NON_CANONICAL_ORIGINS = [
  'http://ordinality.dev',
];

const WWW_NON_CANONICAL_ORIGINS = [
  `http://${WWW_HOST}`,
  `https://${WWW_HOST}`,
];

const EXPECTED_HSTS = SECURITY_HEADERS.strictTransportSecurity;
const EXPECTED_PERMISSIONS_POLICY = SECURITY_HEADERS.permissionsPolicy;
const EXPECTED_X_FRAME_OPTIONS = SECURITY_HEADERS.xFrameOptions;
const EXPECTED_CONTENT_TYPE_OPTIONS = SECURITY_HEADERS.xContentTypeOptions;
const EXPECTED_REFERRER_POLICY = SECURITY_HEADERS.referrerPolicy;
const IMMUTABLE_CACHE_CONTROL = 'public, max-age=31536000, immutable';
const REVALIDATED_CACHE_CONTROL = 'no-cache';
const REDIRECT_CACHE_CONTROL = 'public, max-age=3600';
const NOT_FOUND_CACHE_CONTROL = 'no-store';
const NOT_FOUND_ROBOTS_TAG = 'noindex';

export function parseArgs(argv) {
  const opts = {
    origin: DEFAULT_ORIGIN,
    retries: DEFAULT_RETRIES,
    retryDelayMs: DEFAULT_RETRY_DELAY_MS,
    timeoutMs: DEFAULT_TIMEOUT_MS,
    concurrency: DEFAULT_CONCURRENCY,
    stepSummary: process.env.GITHUB_STEP_SUMMARY || '',
    skipBuild: false,
    checkWww: false,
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
    } else if (arg === '--check-www') {
      opts.checkWww = true;
    } else if (arg === '--json') {
      opts.json = true;
    } else if (arg === '--help' || arg === '-h') {
      console.log(
        'Usage: node site/live_parity.mjs [--origin URL] [--retries N] [--retry-delay-ms MS] [--timeout-ms MS] [--step-summary PATH] [--skip-build] [--check-www] [--json]'
      );
      process.exit(0);
    } else {
      throw new Error(`Unknown or incomplete argument: ${arg}`);
    }
  }

  return opts;
}

export async function resolveNonCanonicalOrigins({ checkWww = false, lookup = dnsLookup } = {}) {
  const origins = [...MANDATORY_NON_CANONICAL_ORIGINS];
  const warnings = [];
  if (checkWww) {
    origins.push(...WWW_NON_CANONICAL_ORIGINS);
    return { origins, warnings };
  }
  try {
    await lookup(WWW_HOST);
    origins.push(...WWW_NON_CANONICAL_ORIGINS);
  } catch (err) {
    const code = err && typeof err === 'object' ? err.code : '';
    if (code === 'ENOTFOUND' || code === 'ENODATA') {
      warnings.push(
        `Skipping ${WWW_HOST} redirect probes (DNS lookup returned ${code}; pass --check-www to require them).`
      );
    } else {
      origins.push(...WWW_NON_CANONICAL_ORIGINS);
    }
  }
  return { origins, warnings };
}

function sha256Hex(buffer) {
  return createHash('sha256').update(buffer).digest('hex');
}

function normalizeHeader(headerValue) {
  if (!headerValue) return '';
  return headerValue.trim().toLowerCase();
}

function normalizeContentType(headerValue) {
  if (!headerValue) return '';
  return headerValue
    .split(';')
    .map(part => part.trim().toLowerCase())
    .filter(Boolean)
    .join('; ');
}

function etagMatches(actual, expected) {
  if (!actual || !expected) return false;
  const trimmed = actual.trim();
  return trimmed === expected || trimmed === `W/${expected}`;
}

function checkSecurityHeaders(live, expectHsts, expectedCsp) {
  const reasons = [];
  if ((live.contentSecurityPolicy || '').trim() !== expectedCsp) {
    reasons.push(`Content-Security-Policy "${live.contentSecurityPolicy || '(none)'}" != "${expectedCsp}"`);
  }
  if (normalizeHeader(live.permissionsPolicy) !== normalizeHeader(EXPECTED_PERMISSIONS_POLICY)) {
    reasons.push(`Permissions-Policy "${live.permissionsPolicy || '(none)'}" != "${EXPECTED_PERMISSIONS_POLICY}"`);
  }
  if (normalizeHeader(live.xFrameOptions) !== normalizeHeader(EXPECTED_X_FRAME_OPTIONS)) {
    reasons.push(`X-Frame-Options "${live.xFrameOptions || '(none)'}" != "${EXPECTED_X_FRAME_OPTIONS}"`);
  }
  if (normalizeHeader(live.xContentTypeOptions) !== normalizeHeader(EXPECTED_CONTENT_TYPE_OPTIONS)) {
    reasons.push(`X-Content-Type-Options "${live.xContentTypeOptions || '(none)'}" != "${EXPECTED_CONTENT_TYPE_OPTIONS}"`);
  }
  if (normalizeHeader(live.referrerPolicy) !== normalizeHeader(EXPECTED_REFERRER_POLICY)) {
    reasons.push(`Referrer-Policy "${live.referrerPolicy || '(none)'}" != "${EXPECTED_REFERRER_POLICY}"`);
  }
  if (expectHsts && normalizeHeader(live.strictTransportSecurity) !== normalizeHeader(EXPECTED_HSTS)) {
    reasons.push(`Strict-Transport-Security "${live.strictTransportSecurity || '(none)'}" != "${EXPECTED_HSTS}"`);
  }
  return reasons;
}

async function loadPackagedWorker(skipBuild) {
  const buildScriptPath = fileURLToPath(new URL('./build.mjs', import.meta.url));
  const workerPath = fileURLToPath(new URL('./dist/worker.mjs', import.meta.url));
  const publicDir = fileURLToPath(new URL('./dist/public', import.meta.url));

  if (!skipBuild) {
    execFileSync(process.execPath, [buildScriptPath], { stdio: 'pipe' });
  }
  if (!existsSync(workerPath)) {
    throw new Error(`Missing built worker at ${workerPath}; run node site/build.mjs first.`);
  }
  if (!existsSync(publicDir)) {
    throw new Error(`Missing static assets directory at ${publicDir}; run node site/build.mjs first.`);
  }

  const workerMod = await import(pathToFileURL(workerPath).href);
  const workerRedirects =
    workerMod.redirects && typeof workerMod.redirects === 'object' ? workerMod.redirects : {};
  const assetRedirects =
    workerMod.assetRedirects && typeof workerMod.assetRedirects === 'object'
      ? workerMod.assetRedirects
      : {};
  if (!workerMod.routes || typeof workerMod.routes !== 'object') {
    throw new Error('Built site/dist/worker.mjs must export a routes manifest.');
  }

  if (!workerMod.manifest || typeof workerMod.manifest !== 'object') {
    throw new Error('Built site/dist/worker.mjs must export a manifest object.');
  }
  const rawManifest = workerMod.manifest;
  const cspHashes = workerMod.cspHashes && typeof workerMod.cspHashes === 'object' ? workerMod.cspHashes : {};
  const billingOrigin = typeof workerMod.billingOrigin === 'string' ? workerMod.billingOrigin : '';
  const resolveCsp = createCspResolver(cspHashes, billingOrigin);

  const assets = new Map();
  for (const [route, entry] of Object.entries(rawManifest)) {
    const [mime, , hash, immutable] = entry;
    const filePath = resolve(publicDir, routeToPublicPath(route));
    if (!existsSync(filePath)) {
      throw new Error(`Missing static asset file ${filePath} for route ${route}`);
    }
    const body = readFileSync(filePath);
    const isImmutable = Boolean(immutable);
    assets.set(route, {
      route,
      mime,
      bytes: body.byteLength,
      sha256: sha256Hex(body),
      etag: hash ? `"${hash}"` : '',
      immutable: isImmutable,
      cacheControl:
        route === '/404.html'
          ? NOT_FOUND_CACHE_CONTROL
          : isImmutable
            ? IMMUTABLE_CACHE_CONTROL
            : REVALIDATED_CACHE_CONTROL,
      body,
    });
  }
  const sitemapPaths = [...assets.values()]
    .filter(asset => asset.route !== '/404.html' && normalizeContentType(asset.mime).startsWith('text/html'))
    .map(asset => asset.route);

  const directoryRoutes = [...assets.keys()].filter(route => route !== '/404.html' && route.endsWith('/'));
  const pathRedirects = [
    ...Object.entries(workerRedirects),
    ...Object.entries(assetRedirects),
    ...directoryRoutes.filter(route => route !== '/').map(route => [route.slice(0, -1), route]),
    ...directoryRoutes.map(route => [`${route}index.html`, route]),
  ];

  return { assets, sitemapPaths, pathRedirects, resolveCsp };
}

async function fetchManual(url, timeoutMs, extraHeaders = {}) {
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
        ...extraHeaders,
      },
    });
    const body = Buffer.from(await res.arrayBuffer());
    return {
      ok: true,
      status: res.status,
      contentType: res.headers.get('content-type') || '',
      location: res.headers.get('location') || '',
      contentSecurityPolicy: res.headers.get('content-security-policy') || '',
      permissionsPolicy: res.headers.get('permissions-policy') || '',
      xFrameOptions: res.headers.get('x-frame-options') || '',
      strictTransportSecurity: res.headers.get('strict-transport-security') || '',
      xContentTypeOptions: res.headers.get('x-content-type-options') || '',
      referrerPolicy: res.headers.get('referrer-policy') || '',
      cacheControl: res.headers.get('cache-control') || '',
      etag: res.headers.get('etag') || '',
      xRobotsTag: res.headers.get('x-robots-tag') || '',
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
      contentSecurityPolicy: '',
      permissionsPolicy: '',
      xFrameOptions: '',
      strictTransportSecurity: '',
      xContentTypeOptions: '',
      referrerPolicy: '',
      cacheControl: '',
      etag: '',
      xRobotsTag: '',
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

async function runSingleCheck(origin, packaged, timeoutMs, concurrency, { checkWww = false, lookup = dnsLookup } = {}) {
  const { assets, sitemapPaths, pathRedirects, resolveCsp } = packaged;
  const non404Routes = [...assets.keys()].filter(route => route !== '/404.html').sort();
  const expectHsts = origin.startsWith('https://');
  const failures = [];
  const warnings = [];
  let matchedRoutes = 0;
  let conditionalPassed = 0;
  let conditionalTotal = 0;
  let headersOk = true;

  const routeResults = await mapWithConcurrency(non404Routes, concurrency, async route => {
    const expected = assets.get(route);
    const live = await fetchManual(`${origin}${route}`, timeoutMs);
    const reasons = [];
    let routeHeadersFailed = false;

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
      const secReasons = checkSecurityHeaders(live, expectHsts, resolveCsp(route));
      if (secReasons.length > 0) {
        routeHeadersFailed = true;
        reasons.push(...secReasons);
      }
      if (normalizeHeader(live.cacheControl) !== normalizeHeader(expected.cacheControl)) {
        routeHeadersFailed = true;
        reasons.push(`Cache-Control "${live.cacheControl || '(none)'}" != "${expected.cacheControl}"`);
      }
      if (expected.etag && !etagMatches(live.etag, expected.etag)) {
        routeHeadersFailed = true;
        reasons.push(`ETag "${live.etag || '(none)'}" != "${expected.etag}"`);
      }
    }

    let cond = null;
    let condReasons = [];
    let condChecked = false;
    if (live.ok && live.status === 200 && expected.etag) {
      condChecked = true;
      const inmValue = etagMatches(live.etag, expected.etag) ? live.etag.trim() : expected.etag;
      cond = await fetchManual(`${origin}${route}`, timeoutMs, { 'If-None-Match': inmValue });
      if (!cond.ok) {
        condReasons.push(`304 probe failed: ${cond.error}`);
      } else {
        if (cond.status !== 304) {
          condReasons.push(`If-None-Match status ${cond.status} != 304`);
        }
        if (cond.body.byteLength !== 0) {
          condReasons.push(`304 response body not empty (${cond.body.byteLength}B)`);
        }
        const condSecReasons = checkSecurityHeaders(cond, expectHsts, resolveCsp(route));
        if (condSecReasons.length > 0) {
          routeHeadersFailed = true;
          condReasons.push(...condSecReasons);
        }
        if (normalizeHeader(cond.cacheControl) !== normalizeHeader(expected.cacheControl)) {
          routeHeadersFailed = true;
          condReasons.push(
            `304 Cache-Control "${cond.cacheControl || '(none)'}" != "${expected.cacheControl}"`
          );
        }
        if (!etagMatches(cond.etag, expected.etag)) {
          routeHeadersFailed = true;
          condReasons.push(`304 ETag "${cond.etag || '(none)'}" != "${expected.etag}"`);
        }
      }
    }

    return { route, expected, live, reasons, routeHeadersFailed, cond, condReasons, condChecked };
  });

  for (const item of routeResults) {
    if (item.routeHeadersFailed) {
      headersOk = false;
    }
    if (item.reasons.length === 0) {
      matchedRoutes += 1;
    } else {
      failures.push({
        kind: 'route',
        path: item.route,
        expected: `200 ${item.expected.mime} sha256:${item.expected.sha256.slice(0, 12)} cc:${item.expected.cacheControl}`,
        actual: item.live.ok
          ? `${item.live.status} ${item.live.contentType || '(none)'} sha256:${item.live.sha256.slice(0, 12)} cc:${item.live.cacheControl || '(none)'}`
          : `ERROR: ${item.live.error}`,
        detail: item.reasons.join('; '),
      });
    }
    if (item.condChecked) {
      conditionalTotal += 1;
      if (item.condReasons.length === 0) {
        conditionalPassed += 1;
      } else {
        failures.push({
          kind: 'conditional',
          path: item.route,
          expected: `304 etag:${item.expected.etag} cc:${item.expected.cacheControl}`,
          actual: item.cond.ok
            ? `${item.cond.status} etag:${item.cond.etag || '(none)'} cc:${item.cond.cacheControl || '(none)'} (${item.cond.body.byteLength}B)`
            : `ERROR: ${item.cond.error}`,
          detail: item.condReasons.join('; '),
        });
      }
    }
  }

  // Sitemap HTML-route coverage check on the fetched /sitemap.xml payload.
  const sitemapResult = routeResults.find(r => r.route === '/sitemap.xml');
  const expectedLocs = sitemapPaths.map(p => `${DEFAULT_ORIGIN}${p}`);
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
        expected: `${expectedLocs.length} URLs (${sitemapPaths.join(', ')})`,
        actual: `${liveSitemapLocs.length} URLs (${liveSitemapLocs.join(', ') || 'none'})`,
        detail: 'sitemap.xml URL set mismatch',
      });
    }
  }

  // All derived path redirect probes.
  const redirectResults = await mapWithConcurrency(pathRedirects, concurrency, async ([fromPath, expectedLocation]) => {
    const live = await fetchManual(`${origin}${fromPath}`, timeoutMs);
    const reasons = [];
    let redirectHeadersFailed = false;
    if (!live.ok) {
      reasons.push(`request failed: ${live.error}`);
    } else {
      if (live.status !== 308) {
        reasons.push(`status ${live.status} != 308`);
      }
      if (live.location !== expectedLocation) {
        reasons.push(`Location "${live.location}" != "${expectedLocation}"`);
      }
      const secReasons = checkSecurityHeaders(live, expectHsts, resolveCsp(fromPath));
      if (secReasons.length > 0) {
        redirectHeadersFailed = true;
        reasons.push(...secReasons);
      }
      if (normalizeHeader(live.cacheControl) !== REDIRECT_CACHE_CONTROL) {
        redirectHeadersFailed = true;
        reasons.push(`Cache-Control "${live.cacheControl || '(none)'}" != "${REDIRECT_CACHE_CONTROL}"`);
      }
    }
    const passed = reasons.length === 0;
    return { fromPath, expectedLocation, passed, live, reasons, redirectHeadersFailed };
  });

  for (const item of redirectResults) {
    if (item.redirectHeadersFailed) {
      headersOk = false;
    }
    if (!item.passed) {
      failures.push({
        kind: 'redirect',
        path: item.fromPath,
        expected: `308 -> ${item.expectedLocation} cc:${REDIRECT_CACHE_CONTROL}`,
        actual: item.live.ok
          ? `${item.live.status} -> ${item.live.location || '(none)'} cc:${item.live.cacheControl || '(none)'}`
          : `ERROR: ${item.live.error}`,
        detail: item.reasons.join('; '),
      });
    }
  }

  // Cross-origin canonical redirect probes (only when targeting https://ordinality.dev).
  let originRedirectResults = [];
  if (origin === DEFAULT_ORIGIN) {
    const { origins: nonCanonicalOrigins, warnings: originWarnings } = await resolveNonCanonicalOrigins({
      checkWww,
      lookup,
    });
    warnings.push(...originWarnings);
    const originProbes = [];
    for (const probeOrigin of nonCanonicalOrigins) {
      originProbes.push([probeOrigin, '/', `${DEFAULT_ORIGIN}/`]);
      for (const [fromPath, toPath] of pathRedirects) {
        originProbes.push([probeOrigin, fromPath, `${DEFAULT_ORIGIN}${toPath}`]);
      }
    }
    originRedirectResults = await mapWithConcurrency(
      originProbes,
      concurrency,
      async ([probeOrigin, fromPath, expectedLocation]) => {
        const probeUrl = `${probeOrigin}${fromPath}`;
        const probeExpectHsts = probeOrigin.startsWith('https://');
        const live = await fetchManual(probeUrl, timeoutMs);
        const reasons = [];
        let originHeadersFailed = false;
        if (!live.ok) {
          reasons.push(`request failed: ${live.error}`);
        } else {
          if (live.status !== 308) {
            reasons.push(`status ${live.status} != 308`);
          }
          if (live.location !== expectedLocation) {
            reasons.push(`Location "${live.location}" != "${expectedLocation}"`);
          }
          const secReasons = checkSecurityHeaders(live, probeExpectHsts, resolveCsp(fromPath));
          if (secReasons.length > 0) {
            originHeadersFailed = true;
            reasons.push(...secReasons);
          }
          if (normalizeHeader(live.cacheControl) !== REDIRECT_CACHE_CONTROL) {
            originHeadersFailed = true;
            reasons.push(`Cache-Control "${live.cacheControl || '(none)'}" != "${REDIRECT_CACHE_CONTROL}"`);
          }
        }
        return {
          probeUrl,
          expectedLocation,
          passed: reasons.length === 0,
          live,
          reasons,
          originHeadersFailed,
        };
      }
    );

    for (const item of originRedirectResults) {
      if (item.originHeadersFailed) {
        headersOk = false;
      }
      if (!item.passed) {
        failures.push({
          kind: 'origin-redirect',
          path: item.probeUrl,
          expected: `308 -> ${item.expectedLocation} cc:${REDIRECT_CACHE_CONTROL}`,
          actual: item.live.ok
            ? `${item.live.status} -> ${item.live.location || '(none)'} cc:${item.live.cacheControl || '(none)'}`
            : `ERROR: ${item.live.error}`,
          detail: item.reasons.join('; '),
        });
      }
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
    const secReasons404 = checkSecurityHeaders(live404, expectHsts, resolveCsp(UNKNOWN_PROBE_PATH));
    if (secReasons404.length > 0) {
      headersOk = false;
      notFoundReasons.push(...secReasons404);
    }
    if (normalizeHeader(live404.cacheControl) !== NOT_FOUND_CACHE_CONTROL) {
      headersOk = false;
      notFoundReasons.push(`Cache-Control "${live404.cacheControl || '(none)'}" != "${NOT_FOUND_CACHE_CONTROL}"`);
    }
    if (normalizeHeader(live404.xRobotsTag) !== NOT_FOUND_ROBOTS_TAG) {
      headersOk = false;
      notFoundReasons.push(`X-Robots-Tag "${live404.xRobotsTag || '(none)'}" != "${NOT_FOUND_ROBOTS_TAG}"`);
    }
    if (live404.etag) {
      headersOk = false;
      notFoundReasons.push(`unexpected ETag "${live404.etag}" on 404`);
    }
  }
  const notFoundPassed = notFoundReasons.length === 0;
  if (!notFoundPassed) {
    failures.push({
      kind: 'not-found',
      path: UNKNOWN_PROBE_PATH,
      expected: expected404
        ? `404 ${expected404.mime} sha256:${expected404.sha256.slice(0, 12)} cc:${NOT_FOUND_CACHE_CONTROL} robots:${NOT_FOUND_ROBOTS_TAG}`
        : '404 styled HTML',
      actual: live404.ok
        ? `${live404.status} ${live404.contentType || '(none)'} sha256:${live404.sha256.slice(0, 12)} cc:${live404.cacheControl || '(none)'} robots:${live404.xRobotsTag || '(none)'}`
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
    expectedSitemapUrls: sitemapPaths.length,
    sitemapOk,
    redirectsPassed: redirectResults.filter(r => r.passed).length,
    redirectsTotal: redirectResults.length,
    originRedirectsPassed: originRedirectResults.filter(r => r.passed).length,
    originRedirectsTotal: originRedirectResults.length,
    conditionalPassed,
    conditionalTotal,
    headersOk,
    notFoundPassed,
    warnings,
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
    `- **Packaged routes matched**: ${report.matchedRoutes}/${report.totalRoutes} (status, Content-Type, SHA-256, headers, Cache-Control, ETag)`,
    `- **Conditional 304 probes**: ${report.conditionalPassed}/${report.conditionalTotal}`,
    `- **Sitemap URLs**: ${report.sitemapUrls}/${report.expectedSitemapUrls} (${report.sitemapOk ? 'OK' : 'MISMATCH'})`,
    `- **Path redirect probes**: ${report.redirectsPassed}/${report.redirectsTotal}`,
  ];
  if (report.originRedirectsTotal > 0) {
    lines.push(
      `- **Canonical origin redirect probes**: ${report.originRedirectsPassed}/${report.originRedirectsTotal}`
    );
  }
  lines.push(
    `- **Security & cache headers**: ${report.headersOk ? 'PASS' : 'FAIL'}`,
    `- **Styled HTML 404 probe**: ${report.notFoundPassed ? 'PASS' : 'FAIL'}`,
    `- **Attempts**: ${attempt}/${maxAttempts}`
  );
  if (Array.isArray(report.warnings) && report.warnings.length > 0) {
    for (const warning of report.warnings) {
      lines.push(`- **Warning**: ${warning}`);
    }
  }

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
  const packaged = await loadPackagedWorker(opts.skipBuild);

  let report = null;
  let attemptsUsed = 0;

  for (let attempt = 1; attempt <= opts.retries; attempt += 1) {
    attemptsUsed = attempt;
    report = await runSingleCheck(opts.origin, packaged, opts.timeoutMs, opts.concurrency, {
      checkWww: opts.checkWww,
    });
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

  for (const warning of report.warnings || []) {
    console.warn(`Warning: ${warning}`);
  }

  const summaryMarkdown = formatMarkdownSummary(report, attemptsUsed, opts.retries);
  if (opts.stepSummary) {
    appendFileSync(opts.stepSummary, `${summaryMarkdown}\n`, 'utf8');
  }

  if (opts.json) {
    console.log(JSON.stringify({ ...report, attempts: attemptsUsed, maxAttempts: opts.retries }, null, 2));
  } else {
    const originPart =
      report.originRedirectsTotal > 0
        ? `, ${report.originRedirectsPassed}/${report.originRedirectsTotal} origin redirects`
        : '';
    console.log(
      `Live parity ${report.passed ? 'PASS' : 'FAIL'} for ${report.origin}: ` +
        `${report.matchedRoutes}/${report.totalRoutes} routes matched, ` +
        `${report.conditionalPassed}/${report.conditionalTotal} 304s, ` +
        `${report.redirectsPassed}/${report.redirectsTotal} redirects${originPart}, ` +
        `sitemap ${report.sitemapUrls}/${report.expectedSitemapUrls}, ` +
        `headers=${report.headersOk ? 'ok' : 'fail'}, ` +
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

const isMain =
  !process.execArgv.includes('-e') &&
  !process.execArgv.includes('--eval') &&
  Boolean(process.argv[1]) &&
  resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  main().catch(err => {
    console.error(err instanceof Error ? err.message : String(err));
    process.exit(2);
  });
}
