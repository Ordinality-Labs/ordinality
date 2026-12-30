import assert from 'node:assert/strict';
import { existsSync } from 'node:fs';

const workerUrl = new URL('./dist/worker.mjs', import.meta.url);
assert.ok(
  existsSync(workerUrl),
  'Missing site/dist/worker.mjs; run `node site/build.mjs` first.'
);

const { default: worker } = await import(workerUrl.href);
assert.equal(typeof worker?.fetch, 'function', 'Worker bundle must export default { fetch }.');

const origin = 'https://ordinality.dev';
const NO_CACHE = 'no-cache';
const STATIC_CACHE = 'public, max-age=86400, stale-while-revalidate=604800';
const ISO_LASTMOD_RE = /^\d{4}-\d{2}-\d{2}(?:T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2}))?$/;

const expectedRoutes = [
  ['/', 'text/html; charset=utf-8', true, NO_CACHE],
  ['/how-it-works/', 'text/html; charset=utf-8', true, NO_CACHE],
  ['/try/', 'text/html; charset=utf-8', true, NO_CACHE],
  ['/docs/', 'text/html; charset=utf-8', true, NO_CACHE],
  ['/status/', 'text/html; charset=utf-8', true, NO_CACHE],
  ['/workbench/', 'text/html; charset=utf-8', true, NO_CACHE],
  ['/robots.txt', 'text/plain; charset=utf-8', false, NO_CACHE],
  ['/sitemap.xml', 'application/xml; charset=utf-8', false, NO_CACHE],
  ['/llms.txt', 'text/plain; charset=utf-8', false, NO_CACHE],
  ['/llms-full.txt', 'text/plain; charset=utf-8', false, NO_CACHE],
  ['/assets/tokens.css', 'text/css; charset=utf-8', false, STATIC_CACHE],
  ['/assets/site.css', 'text/css; charset=utf-8', false, STATIC_CACHE],
  ['/assets/site.js', 'text/javascript; charset=utf-8', false, STATIC_CACHE],
  ['/assets/ordinality-icon.svg', 'image/svg+xml; charset=utf-8', false, STATIC_CACHE],
  ['/assets/social.jpg', 'image/jpeg', false, STATIC_CACHE],
  ['/workbench/tokens.css', 'text/css; charset=utf-8', false, STATIC_CACHE],
  ['/workbench/app.js', 'text/javascript; charset=utf-8', false, STATIC_CACHE],
];

function assertSecurityHeaders(res, label) {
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

for (const [path, expectedType, isHtml, expectedCacheControl] of expectedRoutes) {
  const getRes = await worker.fetch(new Request(`${origin}${path}`, { method: 'GET' }));
  assert.equal(getRes.status, 200, `GET ${path}: expected 200`);
  assertSecurityHeaders(getRes, `GET ${path}`);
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

  const bytes = new Uint8Array(await getRes.arrayBuffer());
  assert.ok(bytes.byteLength > 0, `GET ${path}: expected non-empty body`);

  if (isHtml) {
    const html = new TextDecoder().decode(bytes);
    assert.match(html, /<!doctype html>/i, `GET ${path}: missing <!doctype html>`);
    assert.ok(!/\{\{\w+\}\}/.test(html), `GET ${path}: unresolved template placeholder found`);
  } else if (path === '/sitemap.xml') {
    const xml = new TextDecoder().decode(bytes);
    assert.ok(!xml.includes('/404.html'), 'GET /sitemap.xml: must not include /404.html');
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

  const headRes = await worker.fetch(new Request(`${origin}${path}`, { method: 'HEAD' }));
  assert.equal(headRes.status, 200, `HEAD ${path}: expected 200`);
  assertSecurityHeaders(headRes, `HEAD ${path}`);
  assert.equal(headRes.headers.get('Content-Type'), expectedType, `HEAD ${path}: unexpected Content-Type`);
  assert.equal(
    headRes.headers.get('Cache-Control'),
    expectedCacheControl,
    `HEAD ${path}: expected Cache-Control: ${expectedCacheControl}`
  );
  const headBytes = new Uint8Array(await headRes.arrayBuffer());
  assert.equal(headBytes.byteLength, 0, `HEAD ${path}: expected empty body`);
}

const expectedRedirects = [
  ['/Home.html', '/workbench/#working-copy'],
  ['/HowItWorks.html', '/how-it-works/'],
  ['/TryIt.html', '/try/'],
  ['/docs', '/docs/'],
  ['/how-it-works?ref=smoke', '/how-it-works/?ref=smoke'],
];

for (const [fromPath, expectedLocation] of expectedRedirects) {
  const res = await worker.fetch(new Request(`${origin}${fromPath}`, { method: 'GET' }));
  assert.equal(res.status, 308, `GET ${fromPath}: expected 308 redirect`);
  assertSecurityHeaders(res, `GET ${fromPath}`);
  assert.equal(
    res.headers.get('Location'),
    expectedLocation,
    `GET ${fromPath}: unexpected Location`
  );
}

const notFoundRes = await worker.fetch(new Request(`${origin}/no-such-route`, { method: 'GET' }));
assert.equal(notFoundRes.status, 404, 'GET /no-such-route: expected 404');
assertSecurityHeaders(notFoundRes, 'GET /no-such-route');
assert.equal(notFoundRes.headers.get('Cache-Control'), NO_CACHE, 'GET /no-such-route: expected Cache-Control: no-cache');

const methodNotAllowedRes = await worker.fetch(new Request(`${origin}/`, { method: 'POST' }));
assert.equal(methodNotAllowedRes.status, 405, 'POST /: expected 405');
assertSecurityHeaders(methodNotAllowedRes, 'POST /');
assert.equal(methodNotAllowedRes.headers.get('Allow'), 'GET, HEAD', 'POST /: expected Allow: GET, HEAD');

console.log(
  `Verified ${expectedRoutes.length} routes, ${expectedRedirects.length} redirects, 404/405 responses, and security headers.`
);
