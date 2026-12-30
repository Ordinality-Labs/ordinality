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
const IMMUTABLE_CC = 'public, max-age=31536000, immutable';
const STRONG_ETAG_RE = /^"[0-9a-f]{16}"$/;

const expectedRoutes = [
  ['/', 'text/html; charset=utf-8', true],
  ['/how-it-works/', 'text/html; charset=utf-8', true],
  ['/try/', 'text/html; charset=utf-8', true],
  ['/docs/', 'text/html; charset=utf-8', true],
  ['/status/', 'text/html; charset=utf-8', true],
  ['/workbench/', 'text/html; charset=utf-8', true],
  ['/robots.txt', 'text/plain; charset=utf-8', false],
  ['/sitemap.xml', 'application/xml; charset=utf-8', false],
  ['/assets/tokens.css', 'text/css; charset=utf-8', false],
  ['/assets/site.css', 'text/css; charset=utf-8', false],
  ['/assets/site.js', 'text/javascript; charset=utf-8', false],
  ['/assets/ordinality-icon.svg', 'image/svg+xml; charset=utf-8', false],
  ['/assets/social.jpg', 'image/jpeg', false],
  ['/workbench/tokens.css', 'text/css; charset=utf-8', false],
  ['/workbench/app.js', 'text/javascript; charset=utf-8', false],
];

function assertSecurityHeaders(res, label) {
  assert.equal(
    res.headers.get('X-Content-Type-Options'),
    'nosniff',
    `${label}: expected X-Content-Type-Options: nosniff`
  );
  assert.equal(
    res.headers.get('Referrer-Policy'),
    'no-referrer',
    `${label}: expected Referrer-Policy: no-referrer`
  );
}

async function assert304Variants(path, etag, expectedCacheControl) {
  const variants = [
    etag,
    `W/${etag}`,
    `"other-tag", ${etag}, W/"another"`,
    '*',
  ];
  for (const ifNoneMatch of variants) {
    const res = await worker.fetch(
      new Request(`${origin}${path}`, {
        method: 'GET',
        headers: { 'If-None-Match': ifNoneMatch },
      })
    );
    assert.equal(res.status, 304, `GET ${path} (If-None-Match: ${ifNoneMatch}): expected 304`);
    assertSecurityHeaders(res, `GET ${path} 304`);
    assert.equal(res.headers.get('ETag'), etag, `GET ${path} 304: expected matching ETag`);
    assert.equal(
      res.headers.get('Cache-Control'),
      expectedCacheControl,
      `GET ${path} 304: unexpected Cache-Control`
    );
    const body = new Uint8Array(await res.arrayBuffer());
    assert.equal(body.byteLength, 0, `GET ${path} 304: expected empty body`);
  }

  const mismatchRes = await worker.fetch(
    new Request(`${origin}${path}`, {
      method: 'GET',
      headers: { 'If-None-Match': '"0000000000000000"' },
    })
  );
  assert.equal(mismatchRes.status, 200, `GET ${path} (mismatched If-None-Match): expected 200`);
}

let homeHtml = '';
let workbenchHtml = '';
const unhashedEtags = new Map();
const unhashedBodies = new Map();

for (const [path, expectedType, isHtml] of expectedRoutes) {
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
    'no-cache',
    `GET ${path}: expected Cache-Control: no-cache`
  );
  const etag = getRes.headers.get('ETag');
  assert.match(etag ?? '', STRONG_ETAG_RE, `GET ${path}: expected strong quoted ETag`);

  const bytes = new Uint8Array(await getRes.arrayBuffer());
  assert.ok(bytes.byteLength > 0, `GET ${path}: expected non-empty body`);
  assert.equal(
    getRes.headers.get('Content-Length'),
    String(bytes.byteLength),
    `GET ${path}: expected exact Content-Length`
  );
  unhashedEtags.set(path, etag);
  unhashedBodies.set(path, bytes);

  if (isHtml) {
    const html = new TextDecoder().decode(bytes);
    assert.match(html, /<!doctype html>/i, `GET ${path}: missing <!doctype html>`);
    assert.ok(!/\{\{\w+\}\}/.test(html), `GET ${path}: unresolved template placeholder found`);
    if (path === '/') homeHtml = html;
    if (path === '/workbench/') workbenchHtml = html;
  }

  const headRes = await worker.fetch(new Request(`${origin}${path}`, { method: 'HEAD' }));
  assert.equal(headRes.status, 200, `HEAD ${path}: expected 200`);
  assertSecurityHeaders(headRes, `HEAD ${path}`);
  assert.equal(headRes.headers.get('Content-Type'), expectedType, `HEAD ${path}: unexpected Content-Type`);
  assert.equal(headRes.headers.get('Cache-Control'), 'no-cache', `HEAD ${path}: expected Cache-Control: no-cache`);
  assert.equal(headRes.headers.get('ETag'), etag, `HEAD ${path}: expected matching ETag`);
  assert.equal(
    headRes.headers.get('Content-Length'),
    String(bytes.byteLength),
    `HEAD ${path}: expected exact Content-Length`
  );
  const headBytes = new Uint8Array(await headRes.arrayBuffer());
  assert.equal(headBytes.byteLength, 0, `HEAD ${path}: expected empty body`);

  await assert304Variants(path, etag, 'no-cache');
}

const fingerprintedRefs = new Set([
  ...[...homeHtml.matchAll(/\/assets\/[a-z0-9-]+\.[0-9a-f]{16}\.(?:css|js|svg|jpg)/g)].map(m => m[0]),
  ...[...workbenchHtml.matchAll(/\/(?:assets|workbench)\/[a-z0-9-]+\.[0-9a-f]{16}\.(?:css|js|svg|jpg)/g)].map(m => m[0]),
]);
assert.ok(fingerprintedRefs.size >= 40, `Expected fingerprinted static URLs in HTML, found ${fingerprintedRefs.size}`);

const mimeByExt = {
  '.css': 'text/css; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.svg': 'image/svg+xml; charset=utf-8',
  '.jpg': 'image/jpeg',
};

for (const fpPath of fingerprintedRefs) {
  const ext = fpPath.slice(fpPath.lastIndexOf('.'));
  const expectedType = mimeByExt[ext];
  const getRes = await worker.fetch(new Request(`${origin}${fpPath}`, { method: 'GET' }));
  assert.equal(getRes.status, 200, `GET ${fpPath}: expected 200`);
  assertSecurityHeaders(getRes, `GET ${fpPath}`);
  assert.equal(getRes.headers.get('Content-Type'), expectedType, `GET ${fpPath}: unexpected Content-Type`);
  assert.equal(
    getRes.headers.get('Cache-Control'),
    IMMUTABLE_CC,
    `GET ${fpPath}: expected immutable Cache-Control`
  );
  const etag = getRes.headers.get('ETag');
  assert.match(etag ?? '', STRONG_ETAG_RE, `GET ${fpPath}: expected strong quoted ETag`);
  const bytes = new Uint8Array(await getRes.arrayBuffer());
  assert.ok(bytes.byteLength > 0, `GET ${fpPath}: expected non-empty body`);
  assert.equal(
    getRes.headers.get('Content-Length'),
    String(bytes.byteLength),
    `GET ${fpPath}: expected exact Content-Length`
  );

  const unhashedPath = fpPath.replace(/\.[0-9a-f]{16}(\.[^.]+)$/, '$1');
  if (unhashedEtags.has(unhashedPath)) {
    assert.equal(etag, unhashedEtags.get(unhashedPath), `${fpPath}: ETag should match ${unhashedPath}`);
    assert.deepEqual(bytes, unhashedBodies.get(unhashedPath), `${fpPath}: body should match ${unhashedPath}`);
  }

  const headRes = await worker.fetch(new Request(`${origin}${fpPath}`, { method: 'HEAD' }));
  assert.equal(headRes.status, 200, `HEAD ${fpPath}: expected 200`);
  assertSecurityHeaders(headRes, `HEAD ${fpPath}`);
  assert.equal(headRes.headers.get('Cache-Control'), IMMUTABLE_CC, `HEAD ${fpPath}: expected immutable Cache-Control`);
  assert.equal(headRes.headers.get('ETag'), etag, `HEAD ${fpPath}: expected matching ETag`);
  assert.equal(
    headRes.headers.get('Content-Length'),
    String(bytes.byteLength),
    `HEAD ${fpPath}: expected exact Content-Length`
  );
  assert.equal((await headRes.arrayBuffer()).byteLength, 0, `HEAD ${fpPath}: expected empty body`);

  await assert304Variants(fpPath, etag, IMMUTABLE_CC);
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
  assert.equal(
    res.headers.get('Cache-Control'),
    'public, max-age=3600',
    `GET ${fromPath}: expected Cache-Control: public, max-age=3600`
  );
}

const notFoundRes = await worker.fetch(new Request(`${origin}/no-such-route`, { method: 'GET' }));
assert.equal(notFoundRes.status, 404, 'GET /no-such-route: expected 404');
assertSecurityHeaders(notFoundRes, 'GET /no-such-route');
assert.equal(notFoundRes.headers.get('Cache-Control'), 'no-store', 'GET /no-such-route: expected Cache-Control: no-store');

const notFoundWithInm = await worker.fetch(
  new Request(`${origin}/no-such-route`, { method: 'GET', headers: { 'If-None-Match': '*' } })
);
assert.equal(notFoundWithInm.status, 404, 'GET /no-such-route with If-None-Match: * should remain 404');

const methodNotAllowedRes = await worker.fetch(new Request(`${origin}/`, { method: 'POST' }));
assert.equal(methodNotAllowedRes.status, 405, 'POST /: expected 405');
assertSecurityHeaders(methodNotAllowedRes, 'POST /');
assert.equal(methodNotAllowedRes.headers.get('Allow'), 'GET, HEAD', 'POST /: expected Allow: GET, HEAD');
assert.equal(methodNotAllowedRes.headers.get('Cache-Control'), 'no-store', 'POST /: expected Cache-Control: no-store');

console.log(
  `Verified ${expectedRoutes.length} routes, ${fingerprintedRefs.size} fingerprinted immutable assets, ${expectedRedirects.length} redirects, 304 revalidation, 404/405 responses, and security headers.`
);
