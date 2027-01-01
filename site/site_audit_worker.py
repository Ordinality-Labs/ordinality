"""Worker bundle and runtime probe audit for site/site_audit.py."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

from site_audit_links import (
    MAX_WORKER_BUNDLE_BYTES,
    _build_worker_bundle,
    _extract_status_limitations_pairs,
    _extract_worker_manifest_keys,
    _resolve_existing_worker_bundle,
)


def audit_build_and_worker(
    site_dir: Path,
    *,
    max_bundle_bytes: int = MAX_WORKER_BUNDLE_BYTES,
    reuse_build: bool = False,
) -> list[str]:
    errors: list[str] = []
    if reuse_build:
        worker_path, build_errors = _resolve_existing_worker_bundle(site_dir)
    else:
        worker_path, _, build_errors = _build_worker_bundle(site_dir)
    if build_errors or worker_path is None:
        return build_errors

    worker_size = worker_path.stat().st_size
    if worker_size > max_bundle_bytes:
        errors.append(
            f"site/dist/worker.mjs: bundle size {worker_size} bytes exceeds budget ceiling "
            f"of {max_bundle_bytes} bytes"
        )

    public_dir = site_dir / "dist" / "public"
    worker_source = worker_path.read_text(encoding="utf-8")
    packaged_assets, manifest_errors = _extract_worker_manifest_keys(worker_path)
    errors.extend(manifest_errors)
    for forbidden in (
        "/workbench/tokens.css", "/workbench/app.js",
        "/workbench/Home.html", "/workbench/HowItWorks.html", "/workbench/TryIt.html",
        "/workbench/workbench-core.css", "/workbench/workbench-core.js",
        "/workbench/chunks/command-router.js", "/workbench/chunks/shell-state-cache.js",
        "/workbench/chunks/focus-manager.js", "/workbench/chunks/pr-workbench.js",
        "/workbench/chunks/view-agent-ops.js", "/workbench/chunks/view-trust-hosted.js",
        "/workbench/chunks/cli-drawer.js", "/workbench/chunks/workbench-controls-cmds.js",
        "/workbench/chunks/repo-fixtures-auth-v2.js", "/workbench/chunks/repo-fixtures-core-sdk.js",
    ):
        if forbidden in packaged_assets or f'"{forbidden}":' in worker_source:
            errors.append(
                f'site/dist/worker.mjs: unexpected packaged asset key "{forbidden}"'
            )
        if (public_dir / forbidden.lstrip("/")).exists():
            errors.append(
                f'site/dist/public: unexpected static asset file "{forbidden}"'
            )
    for unhashed_asset in (
        "/assets/tokens.css", "/assets/control-states.css", "/assets/site.css",
        "/assets/site.js", "/assets/site-workflow.js", "/assets/site-try.js",
        "/assets/site-docs.js", "/assets/site-status.js",
        "/assets/site-cli-fixtures.js", "/assets/site-billing.js",
        "/assets/ordinality-icon.svg", "/assets/ordinality-logo.png", "/assets/social.jpg",
    ):
        if unhashed_asset in packaged_assets:
            errors.append(
                f'site/dist/worker.mjs: unhashed asset "{unhashed_asset}" must not be packaged as a 200 route'
            )
        if (public_dir / unhashed_asset.lstrip("/")).exists():
            errors.append(
                f'site/dist/public: unhashed asset "{unhashed_asset}" must not be emitted as a static file'
            )

    node_probe = """
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';

let decompressCount = 0;
const NativeDecompressionStream = globalThis.DecompressionStream;
globalThis.DecompressionStream = class CountingDecompressionStream extends NativeDecompressionStream {
  constructor(format) {
    decompressCount += 1;
    super(format);
  }
};

const workerMod = await import(pathToFileURL(process.argv[1]).href);
const worker = workerMod.default;
const routes = workerMod.routes || {};
const assetRedirects = workerMod.assetRedirects || {};
const expectedSocialBytes = readFileSync(process.argv[2]);
const { createLocalAssetsEnv } = await import(pathToFileURL(process.argv[3]).href);
const assetsEnv = createLocalAssetsEnv(process.argv[4]);
const { workbenchLazyChunks, workbenchLazyCssChunks } = await import(pathToFileURL(process.argv[5]).href);
const errors = [];
const NO_CACHE = 'no-cache';
const NO_STORE = 'no-store';
const IMMUTABLE_CACHE = 'public, max-age=31536000, immutable';
const EXPECTED_RP = 'strict-origin-when-cross-origin';
const ISO_LASTMOD_RE = /^\\d{4}-\\d{2}-\\d{2}(?:T\\d{2}:\\d{2}:\\d{2}(?:\\.\\d+)?(?:Z|[+-]\\d{2}:\\d{2}))?$/;
let statusFaq = null;
const IMMUTABLE_CC = 'public, max-age=31536000, immutable';
const REDIRECT_CC = 'public, max-age=3600';
const FINGERPRINTED_RE = /\\.[0-9a-f]{16}\\.(?:css|js|svg|jpg|png)$/;

function resolveFingerprinted(unhashedPath) {
  if (Object.hasOwn(assetRedirects, unhashedPath)) {
    return assetRedirects[unhashedPath];
  }
  const dot = unhashedPath.lastIndexOf('.');
  const prefix = unhashedPath.slice(0, dot).replace(/[.*+?^${}()|[\\]\\\\]/g, '\\\\$&');
  const ext = unhashedPath.slice(dot).replace(/[.*+?^${}()|[\\]\\\\]/g, '\\\\$&');
  const re = new RegExp(`^${prefix}\\.[0-9a-f]{16}${ext}$`);
  return Object.keys(routes).find(r => re.test(r)) || null;
}

const routeKeys = Object.keys(routes);
const fingerprintedRouteKeys = routeKeys.filter(r => FINGERPRINTED_RE.test(r));
if (routeKeys.length !== 51 || fingerprintedRouteKeys.length !== 38) {
  errors.push(`routes manifest: expected 51 total routes (38 fingerprinted static), got ${routeKeys.length} total (${fingerprintedRouteKeys.length} fingerprinted)`);
}

const EXPECTED_HSTS = 'max-age=31536000; includeSubDomains';
const EXPECTED_PERMISSIONS_POLICY = 'camera=(), microphone=(), geolocation=(), payment=(), usb=()';
const cspHashes = workerMod.cspHashes || {};
const billingOrigin = workerMod.normalizeBillingOrigin(workerMod.billingOrigin || '');
const defaultScriptSrc = cspHashes.scriptHash ? `'self' ${cspHashes.scriptHash}` : "'self'";
const buildCsp = (styleHash, connectSrc = "'self'") => `default-src 'self'; script-src ${defaultScriptSrc}; style-src ${styleHash ? `'self' ${styleHash}` : "'self'"}; img-src 'self'; font-src 'self'; connect-src ${connectSrc}; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'`;
const DEFAULT_CSP = buildCsp(cspHashes.styleHash);
const BILLING_CSP = buildCsp(cspHashes.billingStyleHash || cspHashes.styleHash, billingOrigin ? `'self' ${billingOrigin}` : "'self'");
const ROUTE_CSPS = new Map(Object.entries(cspHashes.routeStyleHashes || {}).map(([p, h]) => [p, buildCsp(h)]));
const WORKBENCH_CSP = `default-src 'self'; script-src 'self'; style-src ${cspHashes.workbenchStyleHash ? `'self' ${cspHashes.workbenchStyleHash}` : "'self'"}; img-src 'self'; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'`;

const isWorkbenchPath = path => { const p = path.split('?', 1)[0]; return p === '/workbench' || p.startsWith('/workbench/'); };
const isBillingPath = path => { const p = path.split('?', 1)[0]; return p === '/pricing' || p.startsWith('/pricing/') || p === '/portal' || p.startsWith('/portal/'); };

async function check(path, method = 'GET') {
  const res = await worker.fetch(new Request('https://ordinality.dev' + path, { method }), assetsEnv);
  const bytes = Buffer.from(await res.arrayBuffer());
  return {
    status: res.status,
    ct: res.headers.get('content-type') || '',
    cc: res.headers.get('cache-control') || '',
    rp: res.headers.get('referrer-policy') || '',
    allow: res.headers.get('allow') || '',
    location: res.headers.get('location') || '',
    hsts: res.headers.get('strict-transport-security') || '',
    csp: res.headers.get('content-security-policy') || '',
    permissionsPolicy: res.headers.get('permissions-policy') || '',
    xfo: res.headers.get('x-frame-options') || '',
    xcto: res.headers.get('x-content-type-options') || '',
    xRobotsTag: res.headers.get('x-robots-tag') || '',
    bytes,
    text: bytes.toString('utf8')
  };
}

function checkSecurityHeaders(r, label, isWorkbench = false, isBilling = false, route = '') {
  if (r.hsts !== EXPECTED_HSTS) errors.push(`${label}: expected strict-transport-security ${EXPECTED_HSTS}, got ${r.hsts}`);
  const expectedCsp = isWorkbench ? WORKBENCH_CSP : isBilling ? BILLING_CSP : (ROUTE_CSPS.get(route) || DEFAULT_CSP);
  if (r.csp !== expectedCsp) errors.push(`${label}: expected content-security-policy ${expectedCsp}, got ${r.csp}`);
  if (r.permissionsPolicy !== EXPECTED_PERMISSIONS_POLICY) errors.push(`${label}: expected permissions-policy ${EXPECTED_PERMISSIONS_POLICY}, got ${r.permissionsPolicy}`);
  if (r.xfo !== 'DENY') errors.push(`${label}: expected x-frame-options DENY, got ${r.xfo}`);
  if (r.xcto !== 'nosniff') errors.push(`${label}: expected X-Content-Type-Options nosniff, got ${r.xcto}`);
  if (r.rp !== EXPECTED_RP) errors.push(`${label}: expected Referrer-Policy ${EXPECTED_RP}, got ${r.rp}`);
}

let homeHtml = '';

const socialPath = resolveFingerprinted('/assets/social.jpg');
if (!socialPath || !Object.hasOwn(routes, socialPath)) {
  errors.push('missing fingerprinted /assets/social.<hash>.jpg route');
} else {
  const social = await check(socialPath, 'GET');
  if (social.status !== 200 || social.ct !== 'image/jpeg' || social.cc !== IMMUTABLE_CC) {
    errors.push(`GET ${socialPath}: unexpected response ${social.status} ${social.ct} cc=${social.cc}`);
  }
  checkSecurityHeaders(social, `GET ${socialPath}`, false);
  if (!social.bytes.equals(expectedSocialBytes)) {
    errors.push(`GET ${socialPath}: response bytes do not match site/social.jpg`);
  }
  if (decompressCount !== 0) {
    errors.push(`GET ${socialPath}: expected 0 gzip decompressions, got ${decompressCount}`);
  }
}
function extractJsonLd(html) {
  return [...html.matchAll(/<script\\b[^>]*type=["']application\\/ld\\+json["'][^>]*>([\\s\\S]*?)<\\/script>/gi)].map(
    m => m[1]
  );
}

const expectedJsonLdTypes = {
  '/': ['Organization', 'WebSite', 'SoftwareApplication', 'SoftwareSourceCode'],
  '/how-it-works/': ['HowTo', 'BreadcrumbList'],
  '/try/': ['HowTo', 'BreadcrumbList'],
  '/docs/': ['TechArticle', 'BreadcrumbList', 'Organization', 'WebSite', 'SoftwareApplication', 'SoftwareSourceCode'],
  '/status/': ['FAQPage', 'BreadcrumbList'],
  '/workbench/': ['WebApplication', 'BreadcrumbList', 'Organization', 'WebSite', 'SoftwareApplication', 'SoftwareSourceCode']
};

function nodeTypes(node) {
  if (!node || typeof node !== 'object') return [];
  const raw = node['@type'];
  if (typeof raw === 'string') return [raw];
  if (Array.isArray(raw)) return raw.filter(t => typeof t === 'string');
  return [];
}

function hasType(node, typeName) {
  return nodeTypes(node).includes(typeName);
}

function extractLogoUrl(logo) {
  if (typeof logo === 'string') return logo;
  if (logo && typeof logo === 'object' && typeof logo.url === 'string') return logo.url;
  return '';
}

function collectIdRefs(value, out) {
  if (Array.isArray(value)) {
    for (const item of value) collectIdRefs(item, out);
    return;
  }
  if (!value || typeof value !== 'object') return;
  const keys = Object.keys(value);
  if (keys.length === 1 && keys[0] === '@id' && typeof value['@id'] === 'string') {
    out.push(value['@id']);
    return;
  }
  for (const val of Object.values(value)) {
    collectIdRefs(val, out);
  }
}

function validateRouteJsonLd(route, html) {
  const blocks = extractJsonLd(html);
  if (blocks.length !== 1) {
    errors.push(`${route}: expected 1 JSON-LD script block, got ${blocks.length}`);
    return;
  }
  if (blocks[0].includes('<')) {
    errors.push(`${route}: JSON-LD script block contains unescaped '<'`);
  }
  let doc;
  try {
    doc = JSON.parse(blocks[0]);
  } catch (err) {
    errors.push(`${route}: invalid JSON-LD (${err.message})`);
    return;
  }
  if (doc['@context'] !== 'https://schema.org') {
    errors.push(`${route}: unexpected JSON-LD @context ${JSON.stringify(doc['@context'])}`);
  }
  if (!Array.isArray(doc['@graph']) || doc['@graph'].length === 0) {
    errors.push(`${route}: JSON-LD @graph must be a non-empty array`);
    return;
  }
  const types = new Set(doc['@graph'].flatMap(node => nodeTypes(node)));
  for (const expectedType of expectedJsonLdTypes[route]) {
    if (!types.has(expectedType)) {
      errors.push(`${route}: JSON-LD @graph missing @type ${expectedType}`);
    }
  }
  const definedIds = new Set(
    doc['@graph']
      .map(node => (node && typeof node['@id'] === 'string' ? node['@id'] : ''))
      .filter(Boolean)
  );
  const idRefs = [];
  collectIdRefs(doc['@graph'], idRefs);
  for (const refId of idRefs) {
    if (!definedIds.has(refId)) {
      errors.push(`${route}: unresolved JSON-LD @id reference ${refId}`);
    }
  }
  for (const node of doc['@graph']) {
    if (node && Object.hasOwn(node, 'codeRepository') && !hasType(node, 'SoftwareSourceCode')) {
      errors.push(`${route}: JSON-LD node with codeRepository must include SoftwareSourceCode in @type`);
    }
    if (hasType(node, 'Organization')) {
      const logoUrl = extractLogoUrl(node.logo);
      if (!logoUrl) {
        errors.push(`${route}: Organization missing logo URL`);
      } else if (/\\.svg(?:$|[?#])/i.test(logoUrl)) {
        errors.push(`${route}: Organization.logo must not use SVG URL (${logoUrl})`);
      } else if (!/^https:\\/\\/ordinality\\.dev\\/assets\\/ordinality-logo\\.[0-9a-f]{16}\\.png$/.test(logoUrl)) {
        errors.push(`${route}: Organization.logo must use fingerprinted PNG URL, got ${logoUrl}`);
      }
    }
    if (hasType(node, 'WebApplication')) {
      const offers = node.offers;
      if (
        !offers ||
        typeof offers !== 'object' ||
        offers['@type'] !== 'Offer' ||
        offers.price === undefined ||
        !offers.priceCurrency
      ) {
        errors.push(`${route}: WebApplication missing valid Offer in offers`);
      }
    }
  }
  if (route === '/') {
    const sw = doc['@graph'].find(node => hasType(node, 'SoftwareApplication'));
    if (sw) {
      if (sw['@id'] !== 'https://ordinality.dev/#software') {
        errors.push(`/: unexpected SoftwareApplication @id ${sw['@id']}`);
      }
      if (sw.softwareVersion !== '0.1.0') {
        errors.push(`/: unexpected SoftwareApplication softwareVersion ${sw.softwareVersion}`);
      }
      if (sw.operatingSystem !== 'macOS, Linux, Windows') {
        errors.push(`/: unexpected SoftwareApplication operatingSystem ${sw.operatingSystem}`);
      }
      if (sw.codeRepository !== 'https://github.com/Ordinality-Labs/ordinality') {
        errors.push(`/: unexpected SoftwareApplication codeRepository ${sw.codeRepository}`);
      }
      if (!String(sw.license || '').includes('LICENSE')) {
        errors.push(`/: SoftwareApplication missing license URL`);
      }
    }
  }
  if (route === '/status/') {
    const faq = doc['@graph'].find(node => hasType(node, 'FAQPage'));
    if (faq && Array.isArray(faq.mainEntity)) {
      statusFaq = faq.mainEntity.map(item => [
        String(item?.name || ''),
        String(item?.acceptedAnswer?.text || '')
      ]);
    } else {
      errors.push('/status/: FAQPage missing mainEntity array');
    }
  }
}

const expectedSitemapRoutes = Object.keys(expectedJsonLdTypes);
const marketingWeights = [];
for (const route of ['/', '/how-it-works/', '/try/', '/docs/', '/status/']) {
  const r = await check(route, 'GET');
  if (route === '/') homeHtml = r.text;
  if (r.status !== 200) errors.push(`${route}: expected 200, got ${r.status}`);
  if (r.ct !== 'text/html; charset=utf-8') errors.push(`${route}: unexpected content-type ${r.ct}`);
  if (r.cc !== NO_CACHE) errors.push(`${route}: expected cache-control ${NO_CACHE}, got ${r.cc}`);
  checkSecurityHeaders(r, `GET ${route}`, false, false, route);
  const refs = new Set([
    ...[...r.text.matchAll(/<script\\b[^>]*\\bsrc="(\\/assets\\/[^"]+)"/gi)].map(m => m[1]),
    ...[...r.text.matchAll(/<(?:img|link\\b[^>]*rel="icon")[^>]*\\b(?:src|href)="(\\/assets\\/[^"]+)"/gi)].map(m => m[1]),
  ]);
  let assetBytes = 0;
  for (const ref of refs) assetBytes += (await check(ref, 'GET')).bytes.length;
  marketingWeights.push([route, r.bytes.length + assetBytes]);
  if (r.xRobotsTag !== '') errors.push(`${route}: unexpected X-Robots-Tag ${r.xRobotsTag}`);
  if (/\\{\\{\\w+\\}\\}/.test(r.text)) errors.push(`${route}: unexpanded template placeholder`);
  if (!r.text.includes(`<link rel="canonical" href="https://ordinality.dev${route}">`)) errors.push(`${route}: missing canonical link`);
  if (r.text.includes('/404.html')) errors.push(`${route}: nav or page references /404.html`);
  if (r.text.toLowerCase().includes('ordinality-labs.github.io')) errors.push(`${route}: references disabled GitHub Pages host`);
  if (!r.text.includes('href="/workbench/"')) errors.push(`${route}: missing Workbench nav link`);
  if (!r.text.includes('href="/status/"')) errors.push(`${route}: missing Status nav link`);
  if (r.text.includes('https://ordinality-labs.github.io/ordinality/prototypes/')) {
    errors.push(`${route}: contains off-site GitHub Pages walkthrough link`);
  }
  validateRouteJsonLd(route, r.text);
  if (!r.text.includes(`<meta property="og:url" content="https://ordinality.dev${route}">`)) {
    errors.push(`${route}: missing og:url meta tag`);
  }
  if (r.text.includes('name="robots" content="noindex"')) {
    errors.push(`${route}: indexable route must not emit noindex`);
  }
  const inlineStyleMatch = r.text.match(/<style>([\\s\\S]*?)<\\/style>/);
  if (!inlineStyleMatch || !inlineStyleMatch[1].includes('--control-hover-bg')) {
    errors.push(`${route}: expected inline <style> block containing shared control-states.css rules`);
  }
  if (/href="\\/assets\\/control-states(?:\\.[0-9a-f]{16})?\\.css"/.test(r.text)) {
    errors.push(`${route}: must inline control-states.css instead of linking /assets/control-states*.css`);
  }
}
const sortedWeights = marketingWeights.map(([, b]) => b).sort((a, b) => a - b);
const medianMarketingBytes = sortedWeights[Math.floor(sortedWeights.length / 2)] || 0;
if (medianMarketingBytes > 153600) {
  errors.push(`marketing median page weight ${medianMarketingBytes}B exceeds 153600B (150 KiB) budget (${marketingWeights.map(([r, b]) => `${r}=${b}B`).join(', ')})`);
}

for (const billingRoute of ['/pricing/', '/portal/']) {
  for (const method of ['GET', 'HEAD']) {
    const br = await check(billingRoute, method);
    if (br.status !== 200 || br.ct !== 'text/html; charset=utf-8' || br.cc !== NO_CACHE) errors.push(`${method} ${billingRoute}: unexpected ${br.status} ${br.ct} cc=${br.cc}`);
    checkSecurityHeaders(br, `${method} ${billingRoute}`, false, true);
  }
}
for (const lookalike of ['/pricing-not-a-route', '/portal-not-a-route']) {
  const lr = await check(lookalike, 'GET');
  if (lr.status !== 404) errors.push(`GET ${lookalike}: expected 404, got ${lr.status}`);
  checkSecurityHeaders(lr, `GET ${lookalike}`, false, false);
}

const siteCssPath = resolveFingerprinted('/assets/site.css');
const siteCssRes = await check(siteCssPath || '/assets/site.css', 'GET');
if (siteCssRes.status !== 200) {
  errors.push(`GET ${siteCssPath || '/assets/site.css'}: expected 200, got ${siteCssRes.status}`);
} else if (/@import\\s+(?:url\\()?["'][^"']*control-states\\.css["']\\)?/.test(siteCssRes.text)) {
  errors.push(`GET ${siteCssPath || '/assets/site.css'}: must not @import control-states.css`);
}

const wbRoot = await check('/workbench/', 'GET');
if (wbRoot.status !== 200) errors.push(`GET /workbench/: expected 200, got ${wbRoot.status}`);
if (wbRoot.ct !== 'text/html; charset=utf-8') errors.push(`GET /workbench/: unexpected content-type ${wbRoot.ct}`);
if (wbRoot.cc !== NO_CACHE) errors.push(`GET /workbench/: expected cache-control ${NO_CACHE}, got ${wbRoot.cc}`);
checkSecurityHeaders(wbRoot, 'GET /workbench/', true);
if (!/href="\\/assets\\/ordinality-icon(?:\\.[0-9a-f]{16})?\\.svg"/.test(wbRoot.text)) errors.push('GET /workbench/: missing /assets/ordinality-icon.svg favicon');
if (!/class="brand"[^>]*><img[^>]+src="\\/assets\\/ordinality-icon(?:\\.[0-9a-f]{16})?\\.svg"/.test(wbRoot.text)) {
  errors.push('GET /workbench/: missing Ordinality SVG brand mark');
}
if (wbRoot.text.includes('<span class="wordmark-mark" aria-hidden="true">Ø</span>')) errors.push('GET /workbench/: still renders raw Ø text glyph instead of SVG mark');
if (!wbRoot.text.includes('href="/"')) errors.push('GET /workbench/: missing back-to-home / link');
if (!wbRoot.text.includes('href="/how-it-works/"')) errors.push('GET /workbench/: missing rewritten /how-it-works/ link');
if (!wbRoot.text.includes('href="/try/"')) errors.push('GET /workbench/: missing rewritten /try/ link');
if (!wbRoot.text.includes('href="/docs/"')) errors.push('GET /workbench/: missing /docs/ link');
if (!wbRoot.text.includes('href="/status/"')) errors.push('GET /workbench/: missing /status/ link');
if (!wbRoot.text.includes('class="masthead sticky"')) errors.push('GET /workbench/: missing canonical site masthead');
if (wbRoot.text.includes('href="HowItWorks.html"') || wbRoot.text.includes('href="TryIt.html"')) {
  errors.push('GET /workbench/: contains unrewritten HowItWorks.html or TryIt.html link');
}
if (/href="index\\.html(?:#[^"]*)?"/.test(wbRoot.text)) errors.push('GET /workbench/: contains raw index.html href');
if (wbRoot.text.includes('https://ordinality-labs.github.io/ordinality/prototypes/')) {
  errors.push('GET /workbench/: contains off-site GitHub Pages walkthrough link');
}
validateRouteJsonLd('/workbench/', wbRoot.text);
if (/<title>[^<]*\\(1280px\\)[^<]*<\\/title>/i.test(wbRoot.text)) {
  errors.push('GET /workbench/: title still includes (1280px)');
}
if (!wbRoot.text.includes('<title>Ordinality Workbench | Interactive browser walkthrough</title>')) {
  errors.push('GET /workbench/: missing cleaned workbench title');
}
if (!/<meta name="description" content="[^"]+">/.test(wbRoot.text)) {
  errors.push('GET /workbench/: missing meta description');
}
if (!wbRoot.text.includes('<meta name="theme-color" content="#F8FAFC">')) {
  errors.push('GET /workbench/: missing theme-color meta tag');
}
if (!wbRoot.text.includes('<link rel="canonical" href="https://ordinality.dev/workbench/">')) {
  errors.push('GET /workbench/: missing canonical link');
}
for (const tag of [
  '<meta property="og:type" content="website">', '<meta property="og:locale" content="en_US">',
  '<meta property="og:site_name" content="Ordinality">', '<meta property="og:url" content="https://ordinality.dev/workbench/">',
  '<meta property="og:title" content="Ordinality Workbench | Interactive browser walkthrough">', '<meta property="og:description" content="',
  '<meta property="og:image:type" content="image/jpeg">', '<meta property="og:image:width" content="1200">', '<meta property="og:image:height" content="630">',
  '<meta property="og:image:alt" content="Ordinality. Order matters. Verifiable version control for humans and coding agents.">',
  '<meta name="twitter:card" content="summary_large_image">', '<meta name="twitter:title" content="Ordinality Workbench | Interactive browser walkthrough">',
  '<meta name="twitter:description" content="', '<meta name="twitter:image:alt" content="Ordinality. Order matters. Verifiable version control for humans and coding agents.">',
  'href="#action-log"', 'href="#working-copy"',
]) {
  if (!wbRoot.text.includes(tag)) errors.push(`GET /workbench/: missing metadata tag ${tag}`);
}
if (!/<meta property="og:image" content="https:\\/\\/ordinality\\.dev\\/assets\\/social\\.[0-9a-f]{16}\\.jpg">/.test(wbRoot.text)) {
  errors.push('GET /workbench/: missing fingerprinted og:image meta tag');
}
if (!/<meta name="twitter:image" content="https:\\/\\/ordinality\\.dev\\/assets\\/social\\.[0-9a-f]{16}\\.jpg">/.test(wbRoot.text)) {
  errors.push('GET /workbench/: missing fingerprinted twitter:image meta tag');
}
if (/href=["']index\\.html(?:#[^"']*)?["']/.test(wbRoot.text)) {
  errors.push('GET /workbench/: contains non-canonical index.html link');
}

const wbHead = await check('/workbench/', 'HEAD');
if (wbHead.status !== 200) errors.push(`HEAD /workbench/: expected 200, got ${wbHead.status}`);
if (wbHead.ct !== 'text/html; charset=utf-8') errors.push(`HEAD /workbench/: unexpected content-type ${wbHead.ct}`);
if (wbHead.text.length !== 0) errors.push(`HEAD /workbench/: expected empty body, got ${wbHead.text.length} bytes`);
checkSecurityHeaders(wbHead, 'HEAD /workbench/', true);

const expectedRedirects = [
  ['/workbench', '/workbench/'], ['/Home.html', '/workbench/#working-copy'], ['/HowItWorks.html', '/how-it-works/'],
  ['/TryIt.html', '/try/'], ['/workbench/index.html', '/workbench/'], ['/workbench/index.html?ref=audit', '/workbench/?ref=audit'],
  ['/workbench/index.html?foo=bar', '/workbench/?foo=bar'], ['/workbench/Home.html', '/workbench/#working-copy'],
  ['/workbench/Home.html?ref=audit', '/workbench/?ref=audit#working-copy'], ['/workbench/HowItWorks.html', '/how-it-works/'],
  ['/workbench/HowItWorks.html?ref=audit', '/how-it-works/?ref=audit'], ['/workbench/TryIt.html', '/try/'],
  ['/workbench/TryIt.html?ref=audit', '/try/?ref=audit'], ['/pricing', '/pricing/'], ['/portal', '/portal/']
];

for (const [fromPath, expectedLocation] of expectedRedirects) {
  const isWorkbench = isWorkbenchPath(fromPath);
  const isBilling = isBillingPath(fromPath);
  for (const method of ['GET', 'HEAD']) {
    const r = await check(fromPath, method);
    if (r.status !== 308 || r.location !== expectedLocation || r.text.length !== 0) {
      errors.push(`${method} ${fromPath}: expected 308 -> ${expectedLocation} with empty body, got ${r.status} -> ${r.location} (${r.text.length} bytes)`);
    }
    checkSecurityHeaders(r, `${method} ${fromPath}`, isWorkbench, isBilling);
  }
}

const expectedAssetAliases = [
  '/assets/tokens.css', '/assets/control-states.css', '/assets/site.css',
  '/assets/site.js', '/assets/site-workflow.js', '/assets/site-try.js', '/assets/site-docs.js', '/assets/site-status.js',
  '/assets/site-cli-fixtures.js', '/assets/site-billing.js',
  '/assets/ordinality-icon.svg', '/assets/ordinality-logo.png', '/assets/social.jpg',
];
for (const assetAlias of expectedAssetAliases) {
  const fpTarget = assetRedirects[assetAlias];
  if (!fpTarget || !FINGERPRINTED_RE.test(fpTarget) || !Object.hasOwn(routes, fpTarget)) {
    errors.push(`assetRedirects[${assetAlias}]: missing or invalid fingerprinted target ${fpTarget}`);
    continue;
  }
  for (const method of ['GET', 'HEAD']) {
    const redir = await check(assetAlias, method);
    if (redir.status !== 308 || redir.location !== fpTarget || redir.cc !== REDIRECT_CC || redir.xcto !== 'nosniff' || redir.bytes.length !== 0) {
      errors.push(`${method} ${assetAlias}: expected 308 -> ${fpTarget} (${REDIRECT_CC}), got ${redir.status} -> ${redir.location} (${redir.cc})`);
    }
  }
  const queryRedir = await check(`${assetAlias}?v=audit`, 'GET');
  if (queryRedir.status !== 308 || queryRedir.location !== `${fpTarget}?v=audit` || queryRedir.cc !== REDIRECT_CC) {
    errors.push(`GET ${assetAlias}?v=audit: expected 308 -> ${fpTarget}?v=audit, got ${queryRedir.status} -> ${queryRedir.location}`);
  }
}

const tokensCssPath = resolveFingerprinted('/assets/tokens.css');
const assetsCss = await check(tokensCssPath || '/assets/tokens.css', 'GET');
if (assetsCss.status !== 200 || assetsCss.ct !== 'text/css; charset=utf-8' || assetsCss.xcto !== 'nosniff' || assetsCss.cc !== IMMUTABLE_CC) {
  errors.push(`GET ${tokensCssPath}: unexpected response ${assetsCss.status} ${assetsCss.ct} cc=${assetsCss.cc}`);
}
checkSecurityHeaders(assetsCss, 'GET /assets/tokens.css', false);

const wbStylesheets = wbRoot.text.match(/<link\\b[^>]*rel="stylesheet"[^>]*>/gi) || [];
if (wbStylesheets.length !== 0) {
  errors.push(`GET /workbench/: expected 0 external render-blocking stylesheets (core CSS must be inlined), got ${wbStylesheets.length}`);
}
const wbInlineStyle = wbRoot.text.match(/<style>([\\s\\S]*?)<\\/style>/i);
if (!wbInlineStyle || !wbInlineStyle[1] || /@import\\b/i.test(wbInlineStyle[1])) {
  errors.push('GET /workbench/: expected non-empty inline <style> block without @import rules');
}
const wbScripts = wbRoot.text.match(/<script\\b[^>]*src="[^"]+"[^>]*>/gi) || [];
if (wbScripts.length !== 1 || !/src="\\/workbench\\/workbench-core\\.[0-9a-f]{16}\\.js"/.test(wbScripts[0]) || !/\\bdefer\\b/.test(wbScripts[0])) {
  errors.push(`GET /workbench/: expected single deferred script /workbench/workbench-core.<hash>.js, got ${wbScripts.length}`);
}
if (wbRoot.text.includes('./tokens.css') || wbRoot.text.includes('./app.js')) {
  errors.push('GET /workbench/: must not reference unbundled raw prototype assets');
}

const wbCssPath = resolveFingerprinted('/workbench/workbench-core.css');
if (wbCssPath) {
  errors.push(`GET /workbench/: unexpected emitted fingerprinted stylesheet ${wbCssPath} (must be inlined)`);
}

const wbJsPath = resolveFingerprinted('/workbench/workbench-core.js');
const wbJs = await check(wbJsPath || '/workbench/workbench-core.js', 'GET');
if (wbJs.status !== 200 || wbJs.ct !== 'text/javascript; charset=utf-8' || wbJs.cc !== IMMUTABLE_CC) {
  errors.push(`GET ${wbJsPath}: unexpected response ${wbJs.status} ${wbJs.ct} cc=${wbJs.cc}`);
}
checkSecurityHeaders(wbJs, `GET ${wbJsPath}`, true);
const wbJsText = wbJs.text;

const workbenchJsChunkAliases = Object.keys(workbenchLazyChunks).map(name => `/workbench/chunks/${name}.js`);
const workbenchCssChunkAliases = Object.keys(workbenchLazyCssChunks).map(name => `/workbench/chunks/${name}.css`);
const workbenchChunkChecks = [
  ...workbenchJsChunkAliases.map(alias => [alias, 'text/javascript; charset=utf-8']),
  ...workbenchCssChunkAliases.map(alias => [alias, 'text/css; charset=utf-8']),
];
for (const [chunk, expectedCt] of workbenchChunkChecks) {
  const chunkPath = resolveFingerprinted(chunk);
  if (!chunkPath) { errors.push(`missing fingerprinted route for ${chunk}`); continue; }
  const c = await check(chunkPath, 'GET');
  if (c.status !== 200 || c.ct !== expectedCt || c.cc !== IMMUTABLE_CC) errors.push(`GET ${chunkPath}: unexpected response ${c.status} ${c.ct} cc=${c.cc}`);
  checkSecurityHeaders(c, `GET ${chunkPath}`, true);
}

const fingerprintedRefs = new Set([
  ...[...homeHtml.matchAll(/\\/assets\\/[a-z0-9-]+\\.[0-9a-f]{16}\\.(?:css|js|svg|jpg)/g)].map(m => m[0]),
  ...[...wbRoot.text.matchAll(/\\/(?:assets|workbench)\\/[a-z0-9-]+\\.[0-9a-f]{16}\\.(?:css|js|svg|jpg)/g)].map(m => m[0]),
  ...[...wbJsText.matchAll(/\\/workbench\\/chunks\\/[a-z0-9-]+\\.[0-9a-f]{16}\\.(?:js|css)/g)].map(m => m[0]),
]);
if (fingerprintedRefs.size === 0) errors.push('expected fingerprinted static asset references in rendered HTML');
for (const fpPath of fingerprintedRefs) {
  const fpRes = await check(fpPath, 'GET');
  if (fpRes.status !== 200) errors.push(`GET ${fpPath}: expected 200, got ${fpRes.status}`);
  if (fpRes.cc !== IMMUTABLE_CACHE) errors.push(`GET ${fpPath}: expected cache-control ${IMMUTABLE_CACHE}, got ${fpRes.cc}`);
  checkSecurityHeaders(fpRes, `GET ${fpPath}`, isWorkbenchPath(fpPath));
}

for (const excluded of ['/workbench/tokens.css', '/workbench/app.js', '/workbench/workbench-core.css', '/workbench/workbench-core.js', ...workbenchJsChunkAliases, ...workbenchCssChunkAliases]) {
  const ex = await check(excluded, 'GET');
  if (ex.status !== 404 || ex.xRobotsTag !== 'noindex' || ex.cc !== 'no-store') errors.push(`GET ${excluded}: expected 404 (noindex, no-store), got ${ex.status} xRobotsTag=${ex.xRobotsTag} cc=${ex.cc}`);
  checkSecurityHeaders(ex, `GET ${excluded}`, false);
}

for (const scoped404 of ['/pricing/nonexistent', '/portal/nonexistent', '/workbench/nonexistent']) {
  for (const method of ['GET', 'HEAD']) {
    const r = await check(scoped404, method);
    if (r.status !== 404 || r.ct !== 'text/html; charset=utf-8' || r.cc !== NO_STORE || r.xRobotsTag !== 'noindex') errors.push(`${method} ${scoped404}: expected 404 (text/html, no-store, noindex), got ${r.status} ct=${r.ct} cc=${r.cc} xRobotsTag=${r.xRobotsTag}`);
    if (method === 'HEAD' && r.bytes.length !== 0) errors.push(`HEAD ${scoped404}: expected empty body, got ${r.bytes.length} bytes`);
    checkSecurityHeaders(r, `${method} ${scoped404}`, false);
  }
}

const nfGet = await check('/definitely-not-a-route', 'GET');
if (nfGet.status !== 404) errors.push(`GET 404: expected 404, got ${nfGet.status}`);
if (nfGet.ct !== 'text/html; charset=utf-8') errors.push(`GET 404: expected text/html; charset=utf-8, got ${nfGet.ct}`);
if (nfGet.cc !== NO_STORE) errors.push(`GET 404: expected cache-control ${NO_STORE}, got ${nfGet.cc}`);
checkSecurityHeaders(nfGet, 'GET 404', false);
if (nfGet.xRobotsTag !== 'noindex') errors.push(`GET 404: expected X-Robots-Tag: noindex, got ${nfGet.xRobotsTag}`);
if (!nfGet.text.includes('<!doctype html>')) errors.push('GET 404: response does not use site/layout.html');
if (/\\{\\{\\w+\\}\\}/.test(nfGet.text)) errors.push('GET 404: unexpanded template placeholder');
if (!nfGet.text.includes('<meta name="robots" content="noindex">')) errors.push('GET 404: missing noindex robots meta tag');
if (nfGet.text.includes('rel="canonical"')) errors.push('GET 404: must not emit rel="canonical"');
if (nfGet.text.includes('og:')) errors.push('GET 404: must not emit og: tags');
if (nfGet.text.includes('twitter:')) errors.push('GET 404: must not emit twitter: tags');
if (!nfGet.text.includes('href="/"')) errors.push('GET 404: missing link back to /');
if (!nfGet.text.includes('href="/docs/"')) errors.push('GET 404: missing link to /docs/');
if (!nfGet.text.includes('href="/try/"')) errors.push('GET 404: missing link to /try/');
if (!nfGet.text.includes('href="/workbench/"')) errors.push('GET 404: missing link to /workbench/');
if (extractJsonLd(nfGet.text).length !== 0) errors.push('GET 404: must not include JSON-LD script tags');

const nfHead = await check('/definitely-not-a-route', 'HEAD');
if (nfHead.status !== 404) errors.push(`HEAD 404: expected 404, got ${nfHead.status}`);
if (nfHead.ct !== 'text/html; charset=utf-8') errors.push(`HEAD 404: expected text/html; charset=utf-8, got ${nfHead.ct}`);
if (nfHead.cc !== NO_STORE) errors.push(`HEAD 404: expected cache-control ${NO_STORE}, got ${nfHead.cc}`);
checkSecurityHeaders(nfHead, 'HEAD 404', false);
if (nfHead.xRobotsTag !== 'noindex') errors.push(`HEAD 404: expected X-Robots-Tag: noindex, got ${nfHead.xRobotsTag}`);
if (nfHead.bytes.length !== 0) errors.push(`HEAD 404: expected empty body, got ${nfHead.bytes.length} bytes`);

const direct404 = await check('/404.html', 'GET');
if (direct404.status !== 404) errors.push(`GET /404.html: expected 404, got ${direct404.status}`);
if (direct404.cc !== NO_STORE) errors.push(`GET /404.html: expected cache-control ${NO_STORE}, got ${direct404.cc}`);
checkSecurityHeaders(direct404, 'GET /404.html', false);
if (direct404.xRobotsTag !== 'noindex') errors.push(`GET /404.html: expected X-Robots-Tag: noindex, got ${direct404.xRobotsTag}`);
if (!direct404.text.includes('<meta name="robots" content="noindex">')) errors.push('GET /404.html: missing noindex robots meta tag');
if (direct404.text.includes('rel="canonical"')) errors.push('GET /404.html: must not emit rel="canonical"');
if (direct404.text.includes('og:')) errors.push('GET /404.html: must not emit og: tags');
if (direct404.text.includes('twitter:')) errors.push('GET /404.html: must not emit twitter: tags');
if (/\\{\\{\\w+\\}\\}/.test(direct404.text)) errors.push('GET /404.html: unexpanded template placeholder');
if (extractJsonLd(direct404.text).length !== 0) errors.push('GET /404.html: must not include JSON-LD script tags');

const robots = await check('/robots.txt', 'GET');
if (robots.status !== 200 || robots.ct !== 'text/plain; charset=utf-8') {
  errors.push(`GET /robots.txt: unexpected response ${robots.status} ${robots.ct}`);
}
if (robots.cc !== NO_CACHE) errors.push(`GET /robots.txt: expected cache-control ${NO_CACHE}, got ${robots.cc}`);
checkSecurityHeaders(robots, 'GET /robots.txt');

const sitemap = await check('/sitemap.xml', 'GET');
if (sitemap.status !== 200) errors.push(`GET /sitemap.xml: expected 200, got ${sitemap.status}`);
if (sitemap.cc !== NO_CACHE) errors.push(`GET /sitemap.xml: expected cache-control ${NO_CACHE}, got ${sitemap.cc}`);
checkSecurityHeaders(sitemap, 'GET /sitemap.xml', false);
if (sitemap.text.includes('404')) errors.push('GET /sitemap.xml: must not include 404 route');
for (const route of expectedSitemapRoutes) {
  if (!sitemap.text.includes(`<loc>https://ordinality.dev${route}</loc>`)) {
    errors.push(`GET /sitemap.xml: missing expected route https://ordinality.dev${route}`);
  }
}
const sitemapUrls = [...sitemap.text.matchAll(/<url>([\\s\\S]*?)<\\/url>/g)];
if (sitemapUrls.length < 6) {
  errors.push(`GET /sitemap.xml: expected at least 6 <url> entries, got ${sitemapUrls.length}`);
}
for (const [, entry] of sitemapUrls) {
  const lastmod = entry.match(/<lastmod>([^<]+)<\\/lastmod>/);
  if (!lastmod) {
    errors.push(`GET /sitemap.xml: missing <lastmod> in ${entry}`);
  } else if (!ISO_LASTMOD_RE.test(lastmod[1])) {
    errors.push(`GET /sitemap.xml: invalid <lastmod> ${lastmod[1]}`);
  }
}

for (const discoveryPath of ['/llms.txt', '/llms-full.txt']) {
  const dGet = await check(discoveryPath, 'GET');
  if (dGet.status !== 200) errors.push(`GET ${discoveryPath}: expected 200, got ${dGet.status}`);
  if (dGet.ct !== 'text/plain; charset=utf-8') errors.push(`GET ${discoveryPath}: unexpected content-type ${dGet.ct}`);
  if (dGet.cc !== NO_CACHE) errors.push(`GET ${discoveryPath}: expected cache-control ${NO_CACHE}, got ${dGet.cc}`);
  checkSecurityHeaders(dGet, `GET ${discoveryPath}`);
  if (dGet.text.length === 0) errors.push(`GET ${discoveryPath}: expected non-empty body`);
  if (dGet.text.includes('/404.html')) errors.push(`GET ${discoveryPath}: must not include /404.html`);
  if (/\\{\\{\\w+\\}\\}/.test(dGet.text)) errors.push(`GET ${discoveryPath}: unexpanded template placeholder`);

  const dHead = await check(discoveryPath, 'HEAD');
  if (dHead.status !== 200) errors.push(`HEAD ${discoveryPath}: expected 200, got ${dHead.status}`);
  if (dHead.ct !== 'text/plain; charset=utf-8') errors.push(`HEAD ${discoveryPath}: unexpected content-type ${dHead.ct}`);
  if (dHead.cc !== NO_CACHE) errors.push(`HEAD ${discoveryPath}: expected cache-control ${NO_CACHE}, got ${dHead.cc}`);
  checkSecurityHeaders(dHead, `HEAD ${discoveryPath}`);
  if (dHead.text.length !== 0) errors.push(`HEAD ${discoveryPath}: expected empty body, got ${dHead.text.length} bytes`);
}

if (!workerMod.routes || typeof workerMod.routes !== 'object') {
  errors.push('missing packaged routes manifest in site/dist/worker.mjs');
} else {
  const sitemapRoutes = new Set(
    [...sitemap.text.matchAll(/<loc>https:\\/\\/ordinality\\.dev([^<]+)<\\/loc>/g)].map(m => m[1])
  );
  const packagedHtmlRoutes = new Set();
  for (const [route, mime] of Object.entries(workerMod.routes)) {
    if (!mime.startsWith('text/html')) continue;
    const r = await check(route, 'GET');
    if (r.status === 200) {
      packagedHtmlRoutes.add(route);
      if (!sitemapRoutes.has(route)) {
        errors.push(`packaged HTTP 200 HTML route missing from /sitemap.xml: ${route}`);
      }
    }
  }
  for (const route of sitemapRoutes) {
    if (!packagedHtmlRoutes.has(route)) {
      errors.push(`/sitemap.xml route is not a packaged HTTP 200 HTML route: ${route}`);
    }
  }
}

const tryPage = await check('/try/', 'GET');
if (tryPage.text.includes('schema_version')) errors.push('GET /try/: contains legacy schema_version');
if (tryPage.text.includes('"result":')) errors.push('GET /try/: contains legacy top-level "result"');
if (!tryPage.text.includes('"schema": "ordinality.cli.v1"')) errors.push('GET /try/: missing ordinality.cli.v1 initial JSON');

const siteJsPath = resolveFingerprinted('/assets/site.js');
const siteJs = await check(siteJsPath || '/assets/site.js', 'GET');
if (siteJs.status !== 200 || siteJs.cc !== IMMUTABLE_CC) errors.push(`GET ${siteJsPath}: expected 200 immutable, got ${siteJs.status} cc=${siteJs.cc}`);
if (siteJs.text.includes('__TRY_CLI_FIXTURES__')) errors.push(`GET ${siteJsPath}: unexpanded __TRY_CLI_FIXTURES__ placeholder`);
if (siteJs.text.includes('__WORKFLOW_PROOF_FIXTURES__')) errors.push(`GET ${siteJsPath}: unexpanded __WORKFLOW_PROOF_FIXTURES__ placeholder`);
if (siteJs.text.includes('schema_version')) errors.push(`GET ${siteJsPath}: contains legacy schema_version`);
if (siteJs.text.includes('"git mapping"')) errors.push(`GET ${siteJsPath}: must not inline try-fixtures.generated.json payload in global site.js`);
for (const [alias, needle] of [
  ['/assets/site-workflow.js', 'workflow-sandbox'], ['/assets/site-try.js', 'createTrySimulatorEngine'],
  ['/assets/site-docs.js', 'docs-quick-filter'], ['/assets/site-status.js', 'status-profile-controls'],
  ['/assets/site-cli-fixtures.js', '"ordinality.cli.v1"'], ['/assets/site-billing.js', 'pricing-configurator'],
]) {
  const fp = resolveFingerprinted(alias);
  const res = await check(fp || alias, 'GET');
  if (res.status !== 200 || res.cc !== IMMUTABLE_CC) errors.push(`GET ${fp}: expected 200 immutable, got ${res.status} cc=${res.cc}`);
  if (res.text.includes('schema_version')) errors.push(`GET ${fp}: contains legacy schema_version`);
  if (!res.text.includes(needle)) errors.push(`GET ${fp}: missing expected content ${needle}`);
}

const method405 = await check('/', 'POST');
if (method405.status !== 405) errors.push(`POST /: expected 405, got ${method405.status}`);
if (method405.cc !== NO_STORE) errors.push(`POST /: expected cache-control ${NO_STORE}, got ${method405.cc}`);
checkSecurityHeaders(method405, 'POST /', false);

for (const badOrigin of ["https://billing.ordinality.dev; script-src 'unsafe-inline'", 'http://billing.ordinality.dev', 'https://billing.ordinality.dev/path']) {
  let threw = false;
  try { workerMod.createHandler({}, cspHashes, {}, badOrigin); } catch { threw = true; }
  if (!threw) errors.push(`createHandler must reject invalid billingOrigin ${JSON.stringify(badOrigin)}`);
}
const badAssetEnvs = [
  ['missing env.ASSETS', {}, ['GET', 'HEAD']],
  ['rejected fetch', { ASSETS: { fetch: async () => { throw new Error('boom'); } } }, ['GET']],
  ['HTTP 503 asset', { ASSETS: { fetch: async () => new Response('down', { status: 503 }) } }, ['GET']],
];
for (const [label, badEnv, methods] of badAssetEnvs) {
  for (const method of methods) {
    for (const [path, isBilling, route] of [['/', false, '/'], ['/pricing/', true, '/pricing/'], ['/definitely-not-a-route', false, '']]) {
      const res = await worker.fetch(new Request('https://ordinality.dev' + path, { method }), badEnv);
      const body = await res.text();
      if (res.status !== 503) errors.push(`${method} ${path} (${label}): expected 503, got ${res.status}`);
      if (res.headers.get('content-type') !== 'text/plain; charset=utf-8') errors.push(`${method} ${path} (${label}): bad content-type`);
      if (res.headers.get('cache-control') !== NO_STORE || res.headers.get('x-robots-tag') !== 'noindex') errors.push(`${method} ${path} (${label}): missing no-store/noindex`);
      if (res.headers.get('etag') !== null || res.headers.get('content-length') !== null) errors.push(`${method} ${path} (${label}): must omit ETag and Content-Length`);
      if (body !== (method === 'HEAD' ? '' : 'Service Unavailable')) errors.push(`${method} ${path} (${label}): unexpected body ${JSON.stringify(body)}`);
      checkSecurityHeaders({
        hsts: res.headers.get('strict-transport-security') || '', csp: res.headers.get('content-security-policy') || '',
        permissionsPolicy: res.headers.get('permissions-policy') || '', xfo: res.headers.get('x-frame-options') || '',
        xcto: res.headers.get('x-content-type-options') || '', rp: res.headers.get('referrer-policy') || ''
      }, `${method} ${path} (${label})`, false, isBilling, route);
    }
  }
}

if (decompressCount !== 0) {
  errors.push(`static assets runtime: expected 0 gzip decompressions total, got ${decompressCount}`);
}

console.log(JSON.stringify({ errors, statusFaq }));
"""
    probe_proc = subprocess.run(
        [
            "node",
            "--input-type=module",
            "-e",
            node_probe,
            str(worker_path),
            str(site_dir / "social.jpg"),
            str(site_dir / "assets_shim.mjs"),
            str(public_dir),
            str(site_dir / "build_workbench.mjs"),
        ],
        cwd=str(site_dir.parent),
        capture_output=True,
        text=True,
        check=False,
    )
    if probe_proc.returncode != 0:
        detail = (probe_proc.stderr or probe_proc.stdout).strip()
        return [f"worker runtime probe failed (exit {probe_proc.returncode}): {detail}"]

    try:
        payload = json.loads(probe_proc.stdout)
    except json.JSONDecodeError as exc:
        return [f"worker runtime probe emitted invalid JSON: {exc}"]

    for err in payload.get("errors", []):
        errors.append(f"worker runtime: {err}")

    status_path = site_dir / "status.html"
    expected_faq = _extract_status_limitations_pairs(status_path) if status_path.is_file() else []
    actual_faq = [tuple(pair) for pair in (payload.get("statusFaq") or [])]
    if len(expected_faq) != 5:
        errors.append(f"site/status.html: expected 5 limitations entries, found {len(expected_faq)}")
    elif actual_faq != expected_faq:
        errors.append(
            "worker runtime: /status/ FAQPage entries do not match visible limitations in site/status.html"
        )

    return errors
