import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { gzipSync } from 'node:zlib';
import { createLocalAssetsEnv, routeToPublicPath } from './assets_shim.mjs';
import { runMinifySmoke } from './minify_smoke.mjs';
import { runSandboxSmoke } from './sandbox_smoke.mjs';

let decompressCount = 0;
const NativeDecompressionStream = globalThis.DecompressionStream;
globalThis.DecompressionStream = class CountingDecompressionStream extends NativeDecompressionStream {
  constructor(format) {
    decompressCount += 1;
    super(format);
  }
};

const workerUrl = new URL('./dist/worker.mjs', import.meta.url);
const publicDirUrl = new URL('./dist/public/', import.meta.url);
const publicDir = fileURLToPath(publicDirUrl);
assert.ok(
  existsSync(workerUrl),
  'Missing site/dist/worker.mjs; run `node site/build.mjs` first.'
);
assert.ok(
  existsSync(publicDirUrl),
  'Missing site/dist/public/; run `node site/build.mjs` first.'
);

let assetFetchCount = 0;
const baseAssetsEnv = createLocalAssetsEnv(publicDir);
const assetsEnv = {
  ASSETS: {
    async fetch(requestOrUrl) {
      assetFetchCount += 1;
      return baseAssetsEnv.ASSETS.fetch(requestOrUrl);
    }
  }
};

const { default: worker, routes, redirects, assetRedirects, cspHashes } = await import(workerUrl.href);
assert.equal(typeof worker?.fetch, 'function', 'Worker bundle must export default { fetch }.');
assert.ok(routes && typeof routes === 'object', 'Worker bundle must export routes manifest.');
assert.ok(redirects && typeof redirects === 'object', 'Worker bundle must export redirects map.');
assert.ok(assetRedirects && typeof assetRedirects === 'object', 'Worker bundle must export assetRedirects map.');
assert.ok(cspHashes && typeof cspHashes === 'object', 'Worker bundle must export cspHashes.');
assert.match(cspHashes.styleHash ?? '', /^'sha256-[A-Za-z0-9+/=]+'$/, 'Expected valid CSP styleHash.');
assert.match(cspHashes.scriptHash ?? '', /^'sha256-[A-Za-z0-9+/=]+'$/, 'Expected valid CSP scriptHash.');

const origin = 'https://ordinality.dev';
const IMMUTABLE_CC = 'public, max-age=31536000, immutable';
const STRONG_ETAG_RE = /^"[0-9a-f]{16}"$/;
const FINGERPRINTED_ASSET_RE = /\.[0-9a-f]{16}\.(?:css|js|svg|jpg|png)$/;
const ISO_LASTMOD_RE = /^\d{4}-\d{2}-\d{2}(?:T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2}))?$/;

const EXPECTED_HSTS = 'max-age=31536000; includeSubDomains';
const EXPECTED_PERMISSIONS_POLICY = 'camera=(), microphone=(), geolocation=(), payment=(), usb=()';
const DEFAULT_CSP = `default-src 'self'; script-src 'self' ${cspHashes.scriptHash}; style-src 'self' ${cspHashes.styleHash}; img-src 'self'; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'`;
const WORKBENCH_CSP = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self'; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'";

function isWorkbenchPath(rawPath) {
  const pathname = rawPath.split('?', 1)[0];
  return pathname === '/workbench' || pathname.startsWith('/workbench/');
}

function escapeRegex(text) {
  return text.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function findFingerprintedRoute(unhashedPath) {
  const dot = unhashedPath.lastIndexOf('.');
  const prefix = escapeRegex(unhashedPath.slice(0, dot));
  const ext = escapeRegex(unhashedPath.slice(dot));
  const pattern = new RegExp(`^${prefix}\\.[0-9a-f]{16}${ext}$`);
  return Object.keys(routes).find(route => pattern.test(route)) ?? null;
}

const expectedAssetAliases = [
  '/assets/tokens.css',
  '/assets/control-states.css',
  '/assets/site.css',
  '/assets/site.js',
  '/assets/ordinality-icon.svg',
  '/assets/ordinality-logo.png',
  '/assets/social.jpg',
];

const removedWorkbenchAliases = [
  '/workbench/workbench-core.css',
  '/workbench/workbench-core.js',
  '/workbench/chunks/cli-drawer.css',
  '/workbench/chunks/pr-workbench.css',
  '/workbench/chunks/workbench-views.css',
  '/workbench/chunks/workbench-agent-rehearsal.css',
  '/workbench/chunks/walkthrough-chrome.css',
  '/workbench/chunks/app-view-adapters.js',
  '/workbench/chunks/hunk-patch-engine.js',
  '/workbench/chunks/proof-eval.js',
  '/workbench/chunks/view-conflict-resolver.js',
  '/workbench/chunks/view-git-bridge.js',
  '/workbench/chunks/view-offline-proofs.js',
  '/workbench/chunks/view-action-log.js',
  '/workbench/chunks/view-rehearsal-matrix.js',
  '/workbench/chunks/workbench-extensions.js',
  '/workbench/chunks/pr-workbench.js',
  '/workbench/chunks/view-agent-ops.js',
  '/workbench/chunks/view-trust-hosted.js',
  '/workbench/chunks/cli-drawer.js',
  '/workbench/chunks/workbench-controls-cmds.js',
  '/workbench/chunks/repo-fixtures-auth-v2.js',
  '/workbench/chunks/repo-fixtures-core-sdk.js',
];

assert.equal(Object.keys(routes).length, 43, 'Worker routes manifest must contain 43 routes (13 non-static + 30 fingerprinted static).');
assert.ok(Object.hasOwn(routes, '/'), 'Worker routes manifest must include /.');
assert.ok(Object.hasOwn(routes, '/workbench/'), 'Worker routes manifest must include /workbench/.');
assert.ok(Object.hasOwn(routes, '/404.html'), 'Worker routes manifest must include /404.html.');
assert.ok(Object.hasOwn(routes, '/robots.txt'), 'Worker routes manifest must include /robots.txt.');
assert.ok(Object.hasOwn(routes, '/sitemap.xml'), 'Worker routes manifest must include /sitemap.xml.');
assert.ok(Object.hasOwn(routes, '/llms.txt'), 'Worker routes manifest must include /llms.txt.');
assert.ok(Object.hasOwn(routes, '/llms-full.txt'), 'Worker routes manifest must include /llms-full.txt.');

assert.equal(
  Object.keys(assetRedirects).length,
  expectedAssetAliases.length,
  `Worker assetRedirects must contain exactly ${expectedAssetAliases.length} /assets/* entries.`
);
for (const assetAlias of expectedAssetAliases) {
  assert.ok(
    !Object.hasOwn(routes, assetAlias),
    `Unhashed asset alias must not be registered in routes manifest: ${assetAlias}`
  );
  const target = assetRedirects[assetAlias];
  assert.equal(
    typeof target,
    'string',
    `Worker assetRedirects must map ${assetAlias} to a fingerprinted path.`
  );
  assert.match(target, FINGERPRINTED_ASSET_RE, `assetRedirects[${assetAlias}] must be fingerprinted: ${target}`);
  assert.ok(
    Object.hasOwn(routes, target),
    `assetRedirects[${assetAlias}] target missing from routes manifest: ${target}`
  );
}

const workbenchRouteByAlias = new Map();
for (const bundledWorkbenchPath of removedWorkbenchAliases) {
  assert.ok(
    !Object.hasOwn(routes, bundledWorkbenchPath),
    `Unhashed workbench alias must not be registered in routes manifest: ${bundledWorkbenchPath}`
  );
  assert.ok(
    !Object.hasOwn(redirects, bundledWorkbenchPath) && !Object.hasOwn(assetRedirects, bundledWorkbenchPath),
    `Removed workbench alias must not be present in redirects: ${bundledWorkbenchPath}`
  );
  const fingerprintedPath = findFingerprintedRoute(bundledWorkbenchPath);
  assert.ok(
    fingerprintedPath,
    `Worker routes manifest must include fingerprinted workbench asset for: ${bundledWorkbenchPath}`
  );
  workbenchRouteByAlias.set(bundledWorkbenchPath, fingerprintedPath);
}

for (const legacyWorkbenchPath of [
  '/workbench/Home.html',
  '/workbench/HowItWorks.html',
  '/workbench/TryIt.html',
]) {
  assert.ok(
    !Object.hasOwn(routes, legacyWorkbenchPath),
    `Legacy workbench HTML must not be packaged as an asset: ${legacyWorkbenchPath}`
  );
  assert.ok(
    !existsSync(resolve(publicDir, routeToPublicPath(legacyWorkbenchPath))),
    `Legacy workbench HTML must not be emitted to site/dist/public/: ${legacyWorkbenchPath}`
  );
  assert.ok(
    Object.hasOwn(redirects, legacyWorkbenchPath),
    `Legacy workbench HTML must be present in redirects: ${legacyWorkbenchPath}`
  );
}

const socialFingerprintedPath = assetRedirects['/assets/social.jpg'];
for (const excludedRawPath of ['/workbench/tokens.css', '/workbench/app.js', ...expectedAssetAliases, ...removedWorkbenchAliases]) {
  assert.ok(
    !existsSync(resolve(publicDir, routeToPublicPath(excludedRawPath))),
    `Excluded or unhashed static file must not be emitted to site/dist/public/: ${excludedRawPath}`
  );
}

for (const routePath of Object.keys(routes)) {
  const diskPath = resolve(publicDir, routeToPublicPath(routePath));
  assert.ok(existsSync(diskPath), `Missing static asset in site/dist/public/ for route ${routePath}`);
}
const allRoutes = Object.entries(routes).filter(([path]) => path !== '/404.html');
const nonStaticRoutes = allRoutes.filter(([path]) => !FINGERPRINTED_ASSET_RE.test(path));
const fingerprintedRoutes = allRoutes
  .filter(([path]) => FINGERPRINTED_ASSET_RE.test(path))
  .sort(([a], [b]) => (a === socialFingerprintedPath ? -1 : b === socialFingerprintedPath ? 1 : 0));
const expectedRoutes = [...fingerprintedRoutes, ...nonStaticRoutes];
assert.equal(nonStaticRoutes.length, 12, 'Worker routes manifest must include 12 non-404 non-static routes.');
assert.equal(fingerprintedRoutes.length, 30, 'Worker routes manifest must include 30 fingerprinted static routes.');
for (const [path] of nonStaticRoutes) {
  assert.ok(
    !path.startsWith('/assets/') && !path.startsWith('/workbench/workbench-core') && !path.startsWith('/workbench/chunks/'),
    `Unexpected unhashed static route in routes manifest: ${path}`
  );
}

const interactiveMarketingRoutes = new Set([
  '/',
  '/how-it-works/',
  '/try/',
  '/pricing/',
  '/portal/',
  '/docs/',
  '/status/',
]);

const expectedJsonLdTypes = {
  '/': ['Organization', 'WebSite', 'SoftwareApplication', 'SoftwareSourceCode'],
  '/how-it-works/': ['HowTo', 'BreadcrumbList'],
  '/try/': ['HowTo', 'BreadcrumbList'],
  '/pricing/': ['OfferCatalog', 'BreadcrumbList'],
  '/portal/': ['WebPage', 'BreadcrumbList', 'Organization', 'WebSite', 'SoftwareApplication', 'SoftwareSourceCode'],
  '/docs/': ['TechArticle', 'BreadcrumbList', 'Organization', 'WebSite', 'SoftwareApplication', 'SoftwareSourceCode'],
  '/status/': ['FAQPage', 'BreadcrumbList'],
  '/workbench/': ['WebApplication', 'BreadcrumbList', 'Organization', 'WebSite', 'SoftwareApplication', 'SoftwareSourceCode'],
};

function jsonLdNodeTypes(node) {
  if (!node || typeof node !== 'object') return [];
  const raw = node['@type'];
  if (typeof raw === 'string') return [raw];
  if (Array.isArray(raw)) return raw.filter(t => typeof t === 'string');
  return [];
}

function hasJsonLdType(node, typeName) {
  return jsonLdNodeTypes(node).includes(typeName);
}

function extractJsonLdLogoUrl(logo) {
  if (typeof logo === 'string') return logo;
  if (logo && typeof logo === 'object' && typeof logo.url === 'string') return logo.url;
  return '';
}

function collectJsonLdIdRefs(value, out) {
  if (Array.isArray(value)) {
    for (const item of value) collectJsonLdIdRefs(item, out);
    return;
  }
  if (!value || typeof value !== 'object') return;
  const keys = Object.keys(value);
  if (keys.length === 1 && keys[0] === '@id' && typeof value['@id'] === 'string') {
    out.push(value['@id']);
    return;
  }
  for (const val of Object.values(value)) {
    collectJsonLdIdRefs(val, out);
  }
}

const indexableHtmlPaths = Object.keys(expectedJsonLdTypes);

function extractJsonLdBlocks(html) {
  return [...html.matchAll(/<script\b[^>]*type=["']application\/ld\+json["'][^>]*>([\s\S]*?)<\/script>/gi)].map(
    match => match[1]
  );
}

function assertSecurityHeaders(res, label, { workbench = false, expectHsts = true } = {}) {
  const hsts = res.headers.get('Strict-Transport-Security');
  assert.equal(
    hsts,
    expectHsts ? EXPECTED_HSTS : null,
    expectHsts
      ? `${label}: expected Strict-Transport-Security: ${EXPECTED_HSTS}`
      : `${label}: expected no Strict-Transport-Security header over HTTP`
  );
  if (expectHsts) {
    assert.ok(!hsts.includes('preload'), `${label}: Strict-Transport-Security must not include preload`);
  }

  const csp = res.headers.get('Content-Security-Policy');
  const expectedCsp = workbench ? WORKBENCH_CSP : DEFAULT_CSP;
  assert.equal(
    csp,
    expectedCsp,
    `${label}: expected Content-Security-Policy: ${expectedCsp}`
  );
  assert.ok(csp.includes("script-src 'self'"), `${label}: CSP must enforce script-src 'self'`);
  assert.ok(!csp.includes("'unsafe-eval'"), `${label}: CSP must not allow 'unsafe-eval'`);
  if (!workbench) {
    assert.ok(!csp.includes("'unsafe-inline'"), `${label}: non-workbench CSP must not allow 'unsafe-inline'`);
  }

  assert.equal(
    res.headers.get('Permissions-Policy'),
    EXPECTED_PERMISSIONS_POLICY,
    `${label}: expected Permissions-Policy: ${EXPECTED_PERMISSIONS_POLICY}`
  );
  assert.equal(
    res.headers.get('X-Frame-Options'),
    'DENY',
    `${label}: expected X-Frame-Options: DENY`
  );
  assert.equal(
    res.headers.get('X-Content-Type-Options'),
    'nosniff',
    `${label}: expected X-Content-Type-Options: nosniff`
  );
  assert.equal(
    res.headers.get('Referrer-Policy'),
    'strict-origin-when-cross-origin',
    `${label}: expected Referrer-Policy: strict-origin-when-cross-origin`
  );
}

function assertNoLegacyInternalLinks(html, pagePath) {
  const hrefPattern = /\bhref\s*=\s*(?:"([^"]*)"|'([^']*)')/gi;
  for (const match of html.matchAll(hrefPattern)) {
    const rawHref = (match[1] ?? match[2] ?? '').trim();
    if (!rawHref) continue;
    const isExternal =
      /^(?:https?:|\/\/|mailto:|tel:|javascript:)/i.test(rawHref) &&
      !rawHref.startsWith(origin);
    if (isExternal) continue;
    const normalized = rawHref.startsWith(origin) ? rawHref.slice(origin.length) : rawHref;
    const targetPath = normalized.split('#', 1)[0].split('?', 1)[0];
    assert.ok(
      !/(?:^|\/)index\.html$/i.test(targetPath),
      `GET ${pagePath}: found unrewritten internal index.html link: ${rawHref}`
    );
    assert.ok(
      !/\.html$/i.test(targetPath),
      `GET ${pagePath}: found legacy internal .html link: ${rawHref}`
    );
  }
}

function withExpectedSearch(target, search) {
  if (!search) return target;
  const hash = target.indexOf('#');
  return hash === -1 ? target + search : target.slice(0, hash) + search + target.slice(hash);
}

async function assert304Variants(path, etag, expectedCacheControl, isWorkbench = false) {
  const variants = [
    etag,
    `W/${etag}`,
    `"other-tag", ${etag}, W/"another"`,
    '*',
  ];
  for (const ifNoneMatch of variants) {
    for (const method of ['GET', 'HEAD']) {
      const res = await worker.fetch(
        new Request(`${origin}${path}`, {
          method,
          headers: { 'If-None-Match': ifNoneMatch },
        }),
        assetsEnv
      );
      assert.equal(res.status, 304, `${method} ${path} (If-None-Match: ${ifNoneMatch}): expected 304`);
      assertSecurityHeaders(res, `${method} ${path} 304`, { workbench: isWorkbench });
      assert.equal(res.headers.get('ETag'), etag, `${method} ${path} 304: expected matching ETag`);
      assert.equal(
        res.headers.get('Cache-Control'),
        expectedCacheControl,
        `${method} ${path} 304: unexpected Cache-Control`
      );
      const body = new Uint8Array(await res.arrayBuffer());
      assert.equal(body.byteLength, 0, `${method} ${path} 304: expected empty body`);
    }
  }

  const mismatchRes = await worker.fetch(
    new Request(`${origin}${path}`, {
      method: 'GET',
      headers: { 'If-None-Match': '"0000000000000000"' },
    }),
    assetsEnv
  );
  assert.equal(mismatchRes.status, 200, `GET ${path} (mismatched If-None-Match): expected 200`);
}

const htmlByRoute = new Map();
const bodiesByRoute = new Map();
const etagsByRoute = new Map();
let homeHtml = '';
let workbenchHtml = '';
const expectedSocialBytes = readFileSync(new URL('./social.jpg', import.meta.url));

for (const [path, expectedType] of expectedRoutes) {
  const isHtml = expectedType.startsWith('text/html');
  const isWorkbench = isWorkbenchPath(path);
  const hasSiteJs = interactiveMarketingRoutes.has(path);
  const isFingerprinted = FINGERPRINTED_ASSET_RE.test(path);
  const expectedCacheControl = isFingerprinted ? IMMUTABLE_CC : 'no-cache';
  const getRes = await worker.fetch(new Request(`${origin}${path}`, { method: 'GET' }), assetsEnv);
  assert.equal(getRes.status, 200, `GET ${path}: expected 200`);
  assertSecurityHeaders(getRes, `GET ${path}`, { workbench: isWorkbench });
  assert.equal(
    getRes.headers.get('Content-Type'),
    expectedType,
    `GET ${path}: unexpected Content-Type`
  );
  assert.equal(
    getRes.headers.get('Cache-Control'),
    expectedCacheControl,
    `GET ${path}: expected Cache-Control: ${expectedCacheControl}`
  );
  const etag = getRes.headers.get('ETag');
  assert.match(etag ?? '', STRONG_ETAG_RE, `GET ${path}: expected strong quoted ETag`);
  etagsByRoute.set(path, etag);
  assert.equal(
    getRes.headers.get('X-Robots-Tag'),
    null,
    `GET ${path}: unexpected X-Robots-Tag header`
  );

  const bytes = Buffer.from(await getRes.arrayBuffer());
  assert.ok(bytes.byteLength > 0, `GET ${path}: expected non-empty body`);
  assert.equal(
    getRes.headers.get('Content-Length'),
    String(bytes.byteLength),
    `GET ${path}: expected exact Content-Length`
  );
  bodiesByRoute.set(path, bytes);
  if (isFingerprinted) {
    if (path.startsWith('/workbench/workbench-core.') && path.endsWith('.css')) {
      const cssText = new TextDecoder().decode(bytes);
      assert.ok(
        !/@import\b/i.test(cssText),
        `GET ${path}: unexpected @import rule in bundled core CSS`
      );
      assert.ok(
        cssText.includes('cursor:not-allowed'),
        `GET ${path}: missing disabled cursor:not-allowed rule from control-states.css`
      );
      assert.ok(
        cssText.includes('var(--control-disabled-bg)'),
        `GET ${path}: missing --control-disabled-bg rule from control-states.css`
      );
    }
  }

  if (path === socialFingerprintedPath) {
    assert.ok(
      bytes.equals(expectedSocialBytes),
      `GET ${path}: response bytes must match site/social.jpg`
    );
    assert.equal(
      decompressCount,
      0,
      `GET ${path}: binary asset must not invoke DecompressionStream`
    );
  }

  if (isHtml) {
    const html = new TextDecoder().decode(bytes);
    htmlByRoute.set(path, html);
    assert.match(html, /<!doctype html>/i, `GET ${path}: missing <!doctype html>`);
    assert.ok(!/\{\{\w+\}\}/.test(html), `GET ${path}: unresolved template placeholder found`);
    assertNoLegacyInternalLinks(html, path);
    if (path === '/') homeHtml = html;
    if (path === '/workbench/') workbenchHtml = html;
    assert.ok(
      html.includes(`<link rel="canonical" href="${origin}${path}">`),
      `GET ${path}: missing canonical link`
    );
    assert.ok(
      html.includes(`<meta property="og:url" content="${origin}${path}">`),
      `GET ${path}: missing og:url`
    );
    assert.ok(
      !html.includes('<meta name="robots" content="noindex">'),
      `GET ${path}: unexpected noindex robots meta tag`
    );

    const blocks = extractJsonLdBlocks(html);
    assert.equal(blocks.length, 1, `GET ${path}: expected exactly 1 JSON-LD script block, got ${blocks.length}`);
    assert.ok(!blocks[0].includes('<'), `GET ${path}: JSON-LD payload must escape '<' characters`);
    const doc = JSON.parse(blocks[0]);
    assert.equal(doc['@context'], 'https://schema.org', `GET ${path}: unexpected JSON-LD @context`);
    assert.ok(Array.isArray(doc['@graph']), `GET ${path}: JSON-LD @graph must be an array`);
    const types = new Set(doc['@graph'].flatMap(node => jsonLdNodeTypes(node)));
    for (const expectedNodeType of expectedJsonLdTypes[path]) {
      assert.ok(
        types.has(expectedNodeType),
        `GET ${path}: missing expected JSON-LD @type ${expectedNodeType}`
      );
    }
    const definedIds = new Set(
      doc['@graph']
        .map(node => (node && typeof node['@id'] === 'string' ? node['@id'] : ''))
        .filter(Boolean)
    );
    const idRefs = [];
    collectJsonLdIdRefs(doc['@graph'], idRefs);
    for (const refId of idRefs) {
      assert.ok(
        definedIds.has(refId),
        `GET ${path}: unresolved JSON-LD @id reference ${refId}`
      );
    }
    for (const node of doc['@graph']) {
      if (node && Object.hasOwn(node, 'codeRepository')) {
        assert.ok(
          hasJsonLdType(node, 'SoftwareSourceCode'),
          `GET ${path}: JSON-LD node with codeRepository must include SoftwareSourceCode in @type`
        );
      }
      if (hasJsonLdType(node, 'Organization')) {
        const logoUrl = extractJsonLdLogoUrl(node.logo);
        assert.ok(logoUrl, `GET ${path}: Organization missing logo URL`);
        assert.ok(
          !/\.svg(?:$|[?#])/i.test(logoUrl),
          `GET ${path}: Organization.logo must not use SVG URL (${logoUrl})`
        );
        assert.match(
          logoUrl,
          new RegExp(`^${origin}/assets/ordinality-logo\\.[0-9a-f]{16}\\.png$`),
          `GET ${path}: Organization.logo must use fingerprinted PNG URL`
        );
      }
      if (hasJsonLdType(node, 'WebApplication')) {
        assert.ok(
          node.offers &&
            typeof node.offers === 'object' &&
            node.offers['@type'] === 'Offer' &&
            node.offers.price !== undefined &&
            Boolean(node.offers.priceCurrency),
          `GET ${path}: WebApplication missing valid Offer in offers`
        );
      }
    }
    if (path === '/workbench/') {
      assert.ok(
        !/<title>[^<]*\(1280px\)[^<]*<\/title>/i.test(html),
        'GET /workbench/: title must not include (1280px)'
      );
      for (const expectedTag of [
        '<meta name="description" content="',
        '<meta name="theme-color" content="#F8FAFC">',
        '<meta property="og:type" content="website">',
        '<meta property="og:locale" content="en_US">',
        '<meta property="og:site_name" content="Ordinality">',
        '<meta property="og:title" content="',
        '<meta property="og:description" content="',
        '<meta property="og:image:type" content="image/jpeg">',
        '<meta name="twitter:card" content="summary_large_image">',
        'href="#action-log"',
        'href="#working-copy"',
      ]) {
        assert.ok(html.includes(expectedTag), `GET /workbench/: missing ${expectedTag}`);
      }
      assert.match(html, /<meta name="description" content="[^"]+">/, 'GET /workbench/: missing meta description');
      assert.match(html, /<meta property="og:title" content="[^"]+">/, 'GET /workbench/: missing og:title');
      assert.match(
        html,
        new RegExp(`<meta property="og:image" content="${origin}/assets/social\\.[0-9a-f]{16}\\.jpg">`),
        'GET /workbench/: missing fingerprinted og:image'
      );
      assert.match(
        html,
        new RegExp(`<meta name="twitter:image" content="${origin}/assets/social\\.[0-9a-f]{16}\\.jpg">`),
        'GET /workbench/: missing fingerprinted twitter:image'
      );
      assert.ok(!html.includes('href="index.html"'), 'GET /workbench/: unrewritten href="index.html" found');
      assert.ok(!html.includes('href="index.html#'), 'GET /workbench/: unrewritten href="index.html# found');
    } else {
      const inlineStyleMatch = html.match(/<style>([\s\S]+?)<\/style>/);
      assert.ok(inlineStyleMatch, `GET ${path}: missing inline <style> block`);
      assert.equal(
        `'sha256-${createHash('sha256').update(inlineStyleMatch[1]).digest('base64')}'`,
        cspHashes.styleHash,
        `GET ${path}: inline <style> SHA-256 hash must match CSP styleHash`
      );
      const inlineScriptMatch = html.match(/<script>([\s\S]+?)<\/script>/);
      assert.ok(inlineScriptMatch, `GET ${path}: missing inline <script> block`);
      assert.equal(
        `'sha256-${createHash('sha256').update(inlineScriptMatch[1]).digest('base64')}'`,
        cspHashes.scriptHash,
        `GET ${path}: inline <script> SHA-256 hash must match CSP scriptHash`
      );
      assert.ok(
        !/href="\/assets\/(?:tokens|control-states|site)(?:\.[0-9a-f]{16})?\.css"/.test(html),
        `GET ${path}: unexpected external stylesheet link`
      );
      assert.ok(
        !html.includes('@import "./control-states.css"'),
        `GET ${path}: unexpected @import "./control-states.css" in inline <style>`
      );
      if (hasSiteJs) {
        assert.match(
          html,
          /<script defer src="\/assets\/site\.[0-9a-f]{16}\.js"><\/script>/,
          `GET ${path}: expected fingerprinted /assets/site.<hash>.js script tag`
        );
      } else {
        assert.ok(
          !/\/assets\/site(?:\.[0-9a-f]{16})?\.js/.test(html),
          `GET ${path}: unexpected /assets/site.js reference on static route`
        );
      }
    }
  } else if (path === '/sitemap.xml') {
    const xml = new TextDecoder().decode(bytes);
    for (const route of indexableHtmlPaths) {
      assert.ok(
        xml.includes(`<loc>${origin}${route}</loc>`),
        `GET /sitemap.xml: missing <loc>${origin}${route}</loc>`
      );
    }
    assert.ok(!xml.includes('404'), 'GET /sitemap.xml: must not include 404 route');
    const urls = [...xml.matchAll(/<url>([\s\S]*?)<\/url>/g)];
    assert.ok(urls.length >= 6, `GET /sitemap.xml: expected at least 6 <url> entries, got ${urls.length}`);
    for (const [, entry] of urls) {
      const lastmodMatch = entry.match(/<lastmod>([^<]+)<\/lastmod>/);
      assert.ok(lastmodMatch, `GET /sitemap.xml: missing <lastmod> in ${entry}`);
      assert.match(
        lastmodMatch[1],
        ISO_LASTMOD_RE,
        `GET /sitemap.xml: invalid <lastmod> value ${lastmodMatch[1]}`
      );
    }
  } else if (path === '/llms.txt' || path === '/llms-full.txt') {
    const text = new TextDecoder().decode(bytes);
    assert.match(text, /^# Ordinality\b/, `GET ${path}: missing # Ordinality heading`);
    assert.ok(!text.includes('/404.html'), `GET ${path}: must not include /404.html`);
    assert.ok(!/\{\{\w+\}\}/.test(text), `GET ${path}: unresolved template placeholder found`);
    assert.ok(text.includes(`${origin}/try/`), `GET ${path}: missing /try/ link`);
  }

  const headRes = await worker.fetch(new Request(`${origin}${path}`, { method: 'HEAD' }), assetsEnv);
  assert.equal(headRes.status, 200, `HEAD ${path}: expected 200`);
  assertSecurityHeaders(headRes, `HEAD ${path}`, { workbench: isWorkbench });
  assert.equal(headRes.headers.get('Content-Type'), expectedType, `HEAD ${path}: unexpected Content-Type`);
  assert.equal(
    headRes.headers.get('Cache-Control'),
    expectedCacheControl,
    `HEAD ${path}: expected Cache-Control: ${expectedCacheControl}`
  );
  assert.equal(headRes.headers.get('ETag'), etag, `HEAD ${path}: expected matching ETag`);
  assert.equal(
    headRes.headers.get('Content-Length'),
    String(bytes.byteLength),
    `HEAD ${path}: expected exact Content-Length`
  );
  assert.equal(headRes.headers.get('X-Robots-Tag'), null, `HEAD ${path}: unexpected X-Robots-Tag header`);
  const headBytes = new Uint8Array(await headRes.arrayBuffer());
  assert.equal(headBytes.byteLength, 0, `HEAD ${path}: expected empty body`);

  await assert304Variants(path, etag, expectedCacheControl, isWorkbench);
}

const workbenchCoreJsPath = workbenchRouteByAlias.get('/workbench/workbench-core.js');
const workbenchCoreCssPath = workbenchRouteByAlias.get('/workbench/workbench-core.css');
const workbenchCoreJs = new TextDecoder().decode(bodiesByRoute.get(workbenchCoreJsPath));
const fingerprintedRefs = new Set([
  ...[...homeHtml.matchAll(/\/assets\/[a-z0-9-]+\.[0-9a-f]{16}\.(?:css|js|svg|jpg|png)/g)].map(m => m[0]),
  ...[...workbenchHtml.matchAll(/\/(?:assets|workbench)\/[a-z0-9-]+\.[0-9a-f]{16}\.(?:css|js|svg|jpg|png)/g)].map(m => m[0]),
  ...[...workbenchCoreJs.matchAll(/\/workbench\/chunks\/[a-z0-9-]+\.[0-9a-f]{16}\.(?:js|css)/g)].map(m => m[0]),
]);
assert.ok(fingerprintedRefs.size >= 12, `Expected fingerprinted static URLs in HTML and chunk loader, found ${fingerprintedRefs.size}`);
assert.ok(
  !/(?:href|src)="\.\/[^"]+\.(?:css|js)"/.test(workbenchHtml),
  'Found unhashed CSS/JS asset reference in /workbench/ HTML'
);
for (const fpPath of fingerprintedRefs) {
  assert.ok(Object.hasOwn(routes, fpPath), `Fingerprinted HTML ref missing from routes manifest: ${fpPath}`);
}

const directoryRoutes = expectedRoutes
  .map(([path]) => path)
  .filter(path => path.endsWith('/'));

// Verify static-asset binding behavior: HEAD and 304 must not invoke env.ASSETS.fetch,
// and GET must stream from env.ASSETS without any base64 or gzip decompression.
const origAtob = globalThis.atob;
let atobCalls = 0;
globalThis.atob = function spyAtob(input) {
  atobCalls += 1;
  return origAtob(input);
};

try {
  const fetchesBeforeHead = assetFetchCount;
  const headOnlyRes = await worker.fetch(new Request(`${origin}/how-it-works/`, { method: 'HEAD' }), assetsEnv);
  assert.equal(headOnlyRes.status, 200, 'HEAD /how-it-works/: expected 200');
  assert.ok(Number(headOnlyRes.headers.get('Content-Length')) > 0, 'HEAD: expected positive Content-Length');
  assert.equal((await headOnlyRes.arrayBuffer()).byteLength, 0, 'HEAD: expected empty body');
  assert.equal(assetFetchCount, fetchesBeforeHead, 'HEAD must be answered from manifest without calling env.ASSETS.fetch');

  const homeEtag = etagsByRoute.get('/');
  const notModRes = await worker.fetch(
    new Request(`${origin}/`, { method: 'GET', headers: { 'If-None-Match': homeEtag } }),
    assetsEnv
  );
  assert.equal(notModRes.status, 304, '304 GET /: expected 304');
  assert.equal(assetFetchCount, fetchesBeforeHead, '304 must be answered from manifest without calling env.ASSETS.fetch');

  const getAgainRes = await worker.fetch(new Request(`${origin}/`, { method: 'GET' }), assetsEnv);
  assert.equal(getAgainRes.status, 200, 'Repeat GET /: expected 200');
  assert.equal(await getAgainRes.text(), homeHtml, 'Repeat GET /: body mismatch');
  assert.equal(assetFetchCount, fetchesBeforeHead + 1, 'GET / must fetch body from env.ASSETS');
  assert.equal(atobCalls, 0, 'Static assets Worker must not call atob');
  assert.equal(decompressCount, 0, 'Static assets Worker must not invoke DecompressionStream');
} finally {
  globalThis.atob = origAtob;
}

const expectedRedirects = [
  ...Object.entries(redirects),
  ...Object.entries(redirects).map(([fromPath, toPath]) => [
    `${fromPath}?ref=smoke`,
    withExpectedSearch(toPath, '?ref=smoke'),
  ]),
  ...Object.entries(assetRedirects),
  ...Object.entries(assetRedirects).map(([fromPath, toPath]) => [
    `${fromPath}?ref=smoke`,
    withExpectedSearch(toPath, '?ref=smoke'),
  ]),
  ...directoryRoutes
    .filter(path => path !== '/')
    .flatMap(path => [
      [path.slice(0, -1), path],
      [`${path.slice(0, -1)}?ref=smoke`, `${path}?ref=smoke`],
    ]),
  ...directoryRoutes.flatMap(path => [
    [`${path}index.html`, path],
    [`${path}index.html?ref=smoke`, `${path}?ref=smoke`],
  ]),
];

for (const [fromPath, expectedLocation] of expectedRedirects) {
  const isWorkbench = isWorkbenchPath(fromPath);
  for (const method of ['GET', 'HEAD']) {
    const res = await worker.fetch(new Request(`${origin}${fromPath}`, { method }), assetsEnv);
    assert.equal(res.status, 308, `${method} ${fromPath}: expected 308 redirect`);
    assertSecurityHeaders(res, `${method} ${fromPath}`, { workbench: isWorkbench });
    assert.equal(
      res.headers.get('Location'),
      expectedLocation,
      `${method} ${fromPath}: unexpected Location`
    );
    assert.equal(
      res.headers.get('Cache-Control'),
      'public, max-age=3600',
      `${method} ${fromPath}: expected Cache-Control: public, max-age=3600`
    );
    const bytes = new Uint8Array(await res.arrayBuffer());
    assert.equal(bytes.byteLength, 0, `${method} ${fromPath}: expected empty redirect body`);
  }
}

const packagedHtmlRoutes = [];
for (const [route, mime] of Object.entries(routes)) {
  if (!mime.startsWith('text/html')) continue;
  const res = await worker.fetch(new Request(`${origin}${route}`, { method: 'GET' }), assetsEnv);
  if (res.status === 200) {
    packagedHtmlRoutes.push(route);
  }
}
packagedHtmlRoutes.sort();

const sitemapRes = await worker.fetch(new Request(`${origin}/sitemap.xml`, { method: 'GET' }), assetsEnv);
const sitemapXml = await sitemapRes.text();
const sitemapRoutes = [...sitemapXml.matchAll(/<loc>https:\/\/ordinality\.dev([^<]+)<\/loc>/g)]
  .map(match => match[1])
  .sort();

assert.deepEqual(
  packagedHtmlRoutes,
  sitemapRoutes,
  `Packaged HTTP 200 HTML routes (${packagedHtmlRoutes.join(', ')}) must match /sitemap.xml (${sitemapRoutes.join(', ')})`
);

const wbStylesheets = workbenchHtml.match(/<link\b[^>]*rel="stylesheet"[^>]*>/gi) || [];
assert.equal(wbStylesheets.length, 1, 'GET /workbench/: expected exactly 1 stylesheet link');
assert.match(
  wbStylesheets[0],
  /href="\/workbench\/workbench-core\.[0-9a-f]{16}\.css"/,
  'GET /workbench/: expected fingerprinted core CSS bundle'
);
const wbScripts = workbenchHtml.match(/<script\b[^>]*src="[^"]+"[^>]*>/gi) || [];
assert.equal(wbScripts.length, 1, 'GET /workbench/: expected exactly 1 script tag');
assert.match(
  wbScripts[0],
  /src="\/workbench\/workbench-core\.[0-9a-f]{16}\.js"/,
  'GET /workbench/: expected fingerprinted core JS bundle'
);
assert.match(wbScripts[0], /\bdefer\b/, 'GET /workbench/: expected deferred core JS bundle');
assert.ok(
  !workbenchHtml.includes('./tokens.css') && !workbenchHtml.includes('./app.js'),
  'GET /workbench/: must not reference raw prototype files'
);

for (const excludedPath of ['/workbench/tokens.css', '/workbench/app.js', ...removedWorkbenchAliases]) {
  const excludedRes = await worker.fetch(new Request(`${origin}${excludedPath}`, { method: 'GET' }), assetsEnv);
  assert.equal(excludedRes.status, 404, `GET ${excludedPath}: expected 404 (excluded from Worker asset map)`);
  assertSecurityHeaders(excludedRes, `GET ${excludedPath}`, { workbench: isWorkbenchPath(excludedPath) });
  assert.equal(
    excludedRes.headers.get('Cache-Control'),
    'no-store',
    `GET ${excludedPath}: expected Cache-Control: no-store`
  );
  assert.equal(
    excludedRes.headers.get('X-Robots-Tag'),
    'noindex',
    `GET ${excludedPath}: expected X-Robots-Tag: noindex`
  );
}

for (const notFoundPath of ['/no-such-route', '/404.html', '/missing/index.html']) {
  const notFoundRes = await worker.fetch(new Request(`${origin}${notFoundPath}`, { method: 'GET' }), assetsEnv);
  assert.equal(notFoundRes.status, 404, `GET ${notFoundPath}: expected 404`);
  assertSecurityHeaders(notFoundRes, `GET ${notFoundPath}`);
  assert.equal(notFoundRes.headers.get('ETag'), null, `GET ${notFoundPath}: must not emit ETag on 404`);
  assert.equal(
    notFoundRes.headers.get('Content-Type'),
    'text/html; charset=utf-8',
    `GET ${notFoundPath}: unexpected Content-Type`
  );
  assert.equal(
    notFoundRes.headers.get('Cache-Control'),
    'no-store',
    `GET ${notFoundPath}: expected Cache-Control: no-store`
  );
  assert.equal(
    notFoundRes.headers.get('X-Robots-Tag'),
    'noindex',
    `GET ${notFoundPath}: expected X-Robots-Tag: noindex`
  );
  const notFoundHtml = await notFoundRes.text();
  assert.ok(!/\{\{\w+\}\}/.test(notFoundHtml), `GET ${notFoundPath}: unresolved template placeholder found`);
  assert.ok(
    notFoundHtml.includes('<meta name="robots" content="noindex">'),
    `GET ${notFoundPath}: missing noindex robots meta tag`
  );
  assert.ok(!notFoundHtml.includes('rel="canonical"'), `GET ${notFoundPath}: must not emit rel="canonical"`);
  assert.ok(!notFoundHtml.includes('og:'), `GET ${notFoundPath}: must not emit og: tags`);
  assert.ok(!notFoundHtml.includes('twitter:'), `GET ${notFoundPath}: must not emit twitter: tags`);
  assert.match(notFoundHtml, /<style>[\s\S]+<\/style>/, `GET ${notFoundPath}: missing inline <style> block`);
  assert.ok(
    !/href="\/assets\/(?:tokens|control-states|site)(?:\.[0-9a-f]{16})?\.css"/.test(notFoundHtml),
    `GET ${notFoundPath}: unexpected external stylesheet link`
  );
  assert.ok(
    !notFoundHtml.includes('@import "./control-states.css"'),
    `GET ${notFoundPath}: unexpected @import "./control-states.css" in inline <style>`
  );
  assert.ok(
    !/\/assets\/site(?:\.[0-9a-f]{16})?\.js/.test(notFoundHtml),
    `GET ${notFoundPath}: unexpected /assets/site.js reference`
  );
  for (const recoveryHref of ['/', '/docs/', '/try/', '/workbench/']) {
    assert.ok(
      notFoundHtml.includes(`href="${recoveryHref}"`),
      `GET ${notFoundPath}: expected 404 HTML to contain link to ${recoveryHref}`
    );
  }
  assert.equal(
    extractJsonLdBlocks(notFoundHtml).length,
    0,
    `GET ${notFoundPath}: 404 response must not include JSON-LD script tags`
  );

  const notFoundWithInm = await worker.fetch(
    new Request(`${origin}${notFoundPath}`, { method: 'GET', headers: { 'If-None-Match': '*' } }),
    assetsEnv
  );
  assert.equal(notFoundWithInm.status, 404, `GET ${notFoundPath} with If-None-Match: * should remain 404`);

  const notFoundHeadRes = await worker.fetch(new Request(`${origin}${notFoundPath}`, { method: 'HEAD' }), assetsEnv);
  assert.equal(notFoundHeadRes.status, 404, `HEAD ${notFoundPath}: expected 404`);
  assertSecurityHeaders(notFoundHeadRes, `HEAD ${notFoundPath}`);
  assert.equal(
    notFoundHeadRes.headers.get('Cache-Control'),
    'no-store',
    `HEAD ${notFoundPath}: expected Cache-Control: no-store`
  );
  assert.equal(
    notFoundHeadRes.headers.get('X-Robots-Tag'),
    'noindex',
    `HEAD ${notFoundPath}: expected X-Robots-Tag: noindex`
  );
  const notFoundHeadBytes = new Uint8Array(await notFoundHeadRes.arrayBuffer());
  assert.equal(notFoundHeadBytes.byteLength, 0, `HEAD ${notFoundPath}: expected empty body`);
}

const prefixLookalikeRes = await worker.fetch(new Request(`${origin}/workbench-not-a-route`, { method: 'GET' }), assetsEnv);
assert.equal(prefixLookalikeRes.status, 404, 'GET /workbench-not-a-route: expected 404');
assertSecurityHeaders(prefixLookalikeRes, 'GET /workbench-not-a-route', { workbench: false });

const methodNotAllowedRes = await worker.fetch(new Request(`${origin}/`, { method: 'POST' }), assetsEnv);
assert.equal(methodNotAllowedRes.status, 405, 'POST /: expected 405');
assertSecurityHeaders(methodNotAllowedRes, 'POST /');
assert.equal(methodNotAllowedRes.headers.get('Allow'), 'GET, HEAD', 'POST /: expected Allow: GET, HEAD');
assert.equal(methodNotAllowedRes.headers.get('Cache-Control'), 'no-store', 'POST /: expected Cache-Control: no-store');

const expectedHttpRedirects = [
  ['http://ordinality.dev/', 'https://ordinality.dev/'],
  ['http://ordinality.dev/robots.txt', 'https://ordinality.dev/robots.txt'],
  ['http://ordinality.dev/docs?ref=smoke', 'https://ordinality.dev/docs/?ref=smoke'],
  ['http://www.ordinality.dev/', 'https://ordinality.dev/'],
];

for (const [fromUrl, expectedLocation] of expectedHttpRedirects) {
  const res = await worker.fetch(new Request(fromUrl, { method: 'GET' }), assetsEnv);
  assert.equal(res.status, 308, `GET ${fromUrl}: expected 308 HTTPS redirect`);
  assertSecurityHeaders(res, `GET ${fromUrl}`, { expectHsts: false });
  assert.equal(
    res.headers.get('Cache-Control'),
    'public, max-age=3600',
    `GET ${fromUrl}: expected Cache-Control: public, max-age=3600`
  );
  assert.equal(
    res.headers.get('Location'),
    expectedLocation,
    `GET ${fromUrl}: unexpected Location`
  );
}

const expectedWwwHttpsRedirects = [
  ['https://www.ordinality.dev/', 'https://ordinality.dev/'],
  ['https://www.ordinality.dev/docs?ref=smoke', 'https://ordinality.dev/docs/?ref=smoke'],
];

for (const [fromUrl, expectedLocation] of expectedWwwHttpsRedirects) {
  const res = await worker.fetch(new Request(fromUrl, { method: 'GET' }), assetsEnv);
  assert.equal(res.status, 308, `GET ${fromUrl}: expected 308 canonical host redirect`);
  assertSecurityHeaders(res, `GET ${fromUrl}`, { expectHsts: true });
  assert.equal(
    res.headers.get('Cache-Control'),
    'public, max-age=3600',
    `GET ${fromUrl}: expected Cache-Control: public, max-age=3600`
  );
  assert.equal(
    res.headers.get('Location'),
    expectedLocation,
    `GET ${fromUrl}: unexpected Location`
  );
}

const nonCanonicalOrigins = [
  'http://ordinality.dev',
  'http://www.ordinality.dev',
  'https://www.ordinality.dev',
];
const basePathRedirects = [
  ...Object.entries(redirects),
  ...Object.entries(assetRedirects),
  ...directoryRoutes.filter(path => path !== '/').map(path => [path.slice(0, -1), path]),
  ...directoryRoutes.map(path => [`${path}index.html`, path]),
];
assert.equal(basePathRedirects.length, 28, `Expected 28 non-canonical path redirects, got ${basePathRedirects.length}`);

let collapsedOriginPathRedirects = 0;
for (const nonCanonicalOrigin of nonCanonicalOrigins) {
  const expectHsts = nonCanonicalOrigin.startsWith('https://');
  for (const [fromPath, toPath] of basePathRedirects) {
    for (const search of ['', '?ref=smoke']) {
      const fromUrl = `${nonCanonicalOrigin}${fromPath}${search}`;
      const expectedLocation = `${origin}${withExpectedSearch(toPath, search)}`;
      const res = await worker.fetch(new Request(fromUrl, { method: 'GET' }), assetsEnv);
      assert.equal(res.status, 308, `GET ${fromUrl}: expected single-hop 308 redirect`);
      assertSecurityHeaders(res, `GET ${fromUrl}`, { workbench: isWorkbenchPath(fromPath), expectHsts });
      assert.equal(
        res.headers.get('Cache-Control'),
        'public, max-age=3600',
        `GET ${fromUrl}: expected Cache-Control: public, max-age=3600`
      );
      assert.equal(
        res.headers.get('Location'),
        expectedLocation,
        `GET ${fromUrl}: expected single-hop canonical Location`
      );
      const body = new Uint8Array(await res.arrayBuffer());
      assert.equal(body.byteLength, 0, `GET ${fromUrl}: expected empty redirect body`);
    }
    collapsedOriginPathRedirects += 1;
  }
}
assert.equal(
  collapsedOriginPathRedirects,
  84,
  `Expected 84 non-canonical origin+path combinations, verified ${collapsedOriginPathRedirects}`
);

const localDevUrls = ['http://localhost/', 'http://127.0.0.1/'];

for (const localUrl of localDevUrls) {
  const res = await worker.fetch(new Request(localUrl, { method: 'GET' }), assetsEnv);
  assert.equal(res.status, 200, `GET ${localUrl}: expected 200 for local dev`);
  assertSecurityHeaders(res, `GET ${localUrl}`, { expectHsts: false });
  assert.equal(res.headers.get('Location'), null, `GET ${localUrl}: expected no redirect`);
}

const WORKBENCH_COLD_LOAD_GZIP_BUDGET = 102_400; // 100 KB
const workbenchColdLoadEntries = [
  ['/workbench/', '/workbench/'],
  ['/workbench/workbench-core.css', workbenchCoreCssPath],
  ['/workbench/workbench-core.js', workbenchCoreJsPath],
];
const workbenchColdLoadGzipBreakdown = workbenchColdLoadEntries.map(([label, routePath]) => {
  const bytes = bodiesByRoute.get(routePath);
  assert.ok(bytes, `Missing response body for ${routePath}`);
  const gzipBytes = gzipSync(bytes, { level: 6 }).byteLength;
  return { routePath: label, gzipBytes };
});
const workbenchColdLoadGzipTotal = workbenchColdLoadGzipBreakdown.reduce(
  (sum, item) => sum + item.gzipBytes,
  0
);
const workbenchColdLoadBreakdownStr = workbenchColdLoadGzipBreakdown
  .map(({ routePath, gzipBytes }) => `${routePath}=${gzipBytes}B`)
  .join(', ');
assert.ok(
  workbenchColdLoadGzipTotal <= WORKBENCH_COLD_LOAD_GZIP_BUDGET,
  `/workbench/ cold-load gzip (level 6) transfer size ${workbenchColdLoadGzipTotal}B exceeds ${WORKBENCH_COLD_LOAD_GZIP_BUDGET}B (100 KB) budget (${workbenchColdLoadBreakdownStr})`
);

const workbenchCoreCss = new TextDecoder().decode(bodiesByRoute.get(workbenchCoreCssPath));
runMinifySmoke({ coreCss: workbenchCoreCss, coreJs: workbenchCoreJs });
await runSandboxSmoke(worker, origin, assetsEnv, routes);

assert.equal(
  decompressCount,
  0,
  `Expected zero DecompressionStream calls with Static Assets, got ${decompressCount}`
);

console.log(
  `Verified ${nonStaticRoutes.length} non-static routes, ${fingerprintedRoutes.length} fingerprinted immutable assets, ETag/304, Static Assets env.ASSETS binding, /workbench/ cold-load gzip ${workbenchColdLoadGzipTotal}B/${WORKBENCH_COLD_LOAD_GZIP_BUDGET}B (${workbenchColdLoadBreakdownStr}), ${expectedRedirects.length} path redirects (GET/HEAD), ${packagedHtmlRoutes.length}/${sitemapRoutes.length} sitemap-parity HTML routes, ${expectedHttpRedirects.length} HTTP redirects, ${expectedWwwHttpsRedirects.length} HTTPS www redirects, ${collapsedOriginPathRedirects} single-hop origin+path redirects, ${localDevUrls.length} local dev hosts, 404/405 responses, link hygiene, security headers, and interactive sandbox state machines.`
);
