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

const EXPECTED_HSTS = 'max-age=31536000; includeSubDomains';
const EXPECTED_PERMISSIONS_POLICY = 'camera=(), microphone=(), geolocation=(), payment=(), usb=()';
const DEFAULT_CSP = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'";
const WORKBENCH_CSP = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self'; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'";

const expectedRoutes = [
  ['/', 'text/html; charset=utf-8', true, false],
  ['/how-it-works/', 'text/html; charset=utf-8', true, false],
  ['/try/', 'text/html; charset=utf-8', true, false],
  ['/docs/', 'text/html; charset=utf-8', true, false],
  ['/status/', 'text/html; charset=utf-8', true, false],
  ['/workbench/', 'text/html; charset=utf-8', true, true],
  ['/workbench/index.html', 'text/html; charset=utf-8', true, true],
  ['/workbench/tokens.css', 'text/css; charset=utf-8', false, true],
  ['/workbench/app.js', 'text/javascript; charset=utf-8', false, true],
  ['/robots.txt', 'text/plain; charset=utf-8', false, false],
  ['/sitemap.xml', 'application/xml; charset=utf-8', false, false],
  ['/assets/tokens.css', 'text/css; charset=utf-8', false, false],
  ['/assets/site.css', 'text/css; charset=utf-8', false, false],
  ['/assets/site.js', 'text/javascript; charset=utf-8', false, false],
  ['/assets/ordinality-icon.svg', 'image/svg+xml; charset=utf-8', false, false],
  ['/assets/social.jpg', 'image/jpeg', false, false],
];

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
    'no-referrer',
    `${label}: expected Referrer-Policy: no-referrer`
  );
}

async function assert304Variants(path, etag, expectedCacheControl, isWorkbench = false) {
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
    assertSecurityHeaders(res, `GET ${path} 304`, { workbench: isWorkbench });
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

for (const [path, expectedType, isHtml, isWorkbench] of expectedRoutes) {
  const getRes = await worker.fetch(new Request(`${origin}${path}`, { method: 'GET' }));
  assert.equal(getRes.status, 200, `GET ${path}: expected 200`);
  assertSecurityHeaders(getRes, `GET ${path}`, { workbench: isWorkbench });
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
  assert.equal(
    getRes.headers.get('X-Robots-Tag'),
    null,
    `GET ${path}: unexpected X-Robots-Tag header`
  );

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
    if (!isWorkbench) {
      assert.ok(
        html.includes(`<link rel="canonical" href="${origin}${path}">`),
        `GET ${path}: missing canonical link`
      );
    }
    assert.ok(
      !html.includes('<meta name="robots" content="noindex">'),
      `GET ${path}: unexpected noindex robots meta tag`
    );
  }

  const headRes = await worker.fetch(new Request(`${origin}${path}`, { method: 'HEAD' }));
  assert.equal(headRes.status, 200, `HEAD ${path}: expected 200`);
  assertSecurityHeaders(headRes, `HEAD ${path}`, { workbench: isWorkbench });
  assert.equal(headRes.headers.get('Content-Type'), expectedType, `HEAD ${path}: unexpected Content-Type`);
  assert.equal(headRes.headers.get('Cache-Control'), 'no-cache', `HEAD ${path}: expected Cache-Control: no-cache`);
  assert.equal(headRes.headers.get('ETag'), etag, `HEAD ${path}: expected matching ETag`);
  assert.equal(
    headRes.headers.get('Content-Length'),
    String(bytes.byteLength),
    `HEAD ${path}: expected exact Content-Length`
  );
  assert.equal(headRes.headers.get('X-Robots-Tag'), null, `HEAD ${path}: unexpected X-Robots-Tag header`);
  const headBytes = new Uint8Array(await headRes.arrayBuffer());
  assert.equal(headBytes.byteLength, 0, `HEAD ${path}: expected empty body`);

  await assert304Variants(path, etag, 'no-cache', isWorkbench);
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
  const isWorkbench = fpPath === '/workbench' || fpPath.startsWith('/workbench/');
  const ext = fpPath.slice(fpPath.lastIndexOf('.'));
  const expectedType = mimeByExt[ext];
  const getRes = await worker.fetch(new Request(`${origin}${fpPath}`, { method: 'GET' }));
  assert.equal(getRes.status, 200, `GET ${fpPath}: expected 200`);
  assertSecurityHeaders(getRes, `GET ${fpPath}`, { workbench: isWorkbench });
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
  assertSecurityHeaders(headRes, `HEAD ${fpPath}`, { workbench: isWorkbench });
  assert.equal(headRes.headers.get('Cache-Control'), IMMUTABLE_CC, `HEAD ${fpPath}: expected immutable Cache-Control`);
  assert.equal(headRes.headers.get('ETag'), etag, `HEAD ${fpPath}: expected matching ETag`);
  assert.equal(
    headRes.headers.get('Content-Length'),
    String(bytes.byteLength),
    `HEAD ${fpPath}: expected exact Content-Length`
  );
  assert.equal((await headRes.arrayBuffer()).byteLength, 0, `HEAD ${fpPath}: expected empty body`);

  await assert304Variants(fpPath, etag, IMMUTABLE_CC, isWorkbench);
}

const expectedRedirects = [
  ['/Home.html', '/workbench/#working-copy', false],
  ['/HowItWorks.html', '/how-it-works/', false],
  ['/TryIt.html', '/try/', false],
  ['/workbench/Home.html', '/workbench/#working-copy', true],
  ['/workbench/Home.html?ref=smoke', '/workbench/?ref=smoke#working-copy', true],
  ['/workbench/HowItWorks.html', '/how-it-works/', true],
  ['/workbench/TryIt.html', '/try/', true],
  ['/docs', '/docs/', false],
  ['/workbench', '/workbench/', true],
  ['/how-it-works?ref=smoke', '/how-it-works/?ref=smoke', false],
];

for (const [fromPath, expectedLocation, isWorkbench] of expectedRedirects) {
  const res = await worker.fetch(new Request(`${origin}${fromPath}`, { method: 'GET' }));
  assert.equal(res.status, 308, `GET ${fromPath}: expected 308 redirect`);
  assertSecurityHeaders(res, `GET ${fromPath}`, { workbench: isWorkbench });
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

  const headRes = await worker.fetch(new Request(`${origin}${fromPath}`, { method: 'HEAD' }));
  assert.equal(headRes.status, 308, `HEAD ${fromPath}: expected 308 redirect`);
  assertSecurityHeaders(headRes, `HEAD ${fromPath}`, { workbench: isWorkbench });
  assert.equal(
    headRes.headers.get('Location'),
    expectedLocation,
    `HEAD ${fromPath}: unexpected Location`
  );
  assert.equal(
    headRes.headers.get('Cache-Control'),
    'public, max-age=3600',
    `HEAD ${fromPath}: expected Cache-Control: public, max-age=3600`
  );
  const headBytes = new Uint8Array(await headRes.arrayBuffer());
  assert.equal(headBytes.byteLength, 0, `HEAD ${fromPath}: expected empty body`);
}

for (const notFoundPath of ['/no-such-route', '/404.html']) {
  const notFoundRes = await worker.fetch(new Request(`${origin}${notFoundPath}`, { method: 'GET' }));
  assert.equal(notFoundRes.status, 404, `GET ${notFoundPath}: expected 404`);
  assertSecurityHeaders(notFoundRes, `GET ${notFoundPath}`);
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
}

const notFoundWithInm = await worker.fetch(
  new Request(`${origin}/no-such-route`, { method: 'GET', headers: { 'If-None-Match': '*' } })
);
assert.equal(notFoundWithInm.status, 404, 'GET /no-such-route with If-None-Match: * should remain 404');

const notFoundHeadRes = await worker.fetch(new Request(`${origin}/no-such-route`, { method: 'HEAD' }));
assert.equal(notFoundHeadRes.status, 404, 'HEAD /no-such-route: expected 404');
assertSecurityHeaders(notFoundHeadRes, 'HEAD /no-such-route');
assert.equal(
  notFoundHeadRes.headers.get('Cache-Control'),
  'no-store',
  'HEAD /no-such-route: expected Cache-Control: no-store'
);
assert.equal(
  notFoundHeadRes.headers.get('X-Robots-Tag'),
  'noindex',
  'HEAD /no-such-route: expected X-Robots-Tag: noindex'
);
const notFoundHeadBytes = new Uint8Array(await notFoundHeadRes.arrayBuffer());
assert.equal(notFoundHeadBytes.byteLength, 0, 'HEAD /no-such-route: expected empty body');

const prefixLookalikeRes = await worker.fetch(new Request(`${origin}/workbench-not-a-route`, { method: 'GET' }));
assert.equal(prefixLookalikeRes.status, 404, 'GET /workbench-not-a-route: expected 404');
assertSecurityHeaders(prefixLookalikeRes, 'GET /workbench-not-a-route', { workbench: false });

const methodNotAllowedRes = await worker.fetch(new Request(`${origin}/`, { method: 'POST' }));
assert.equal(methodNotAllowedRes.status, 405, 'POST /: expected 405');
assertSecurityHeaders(methodNotAllowedRes, 'POST /');
assert.equal(methodNotAllowedRes.headers.get('Allow'), 'GET, HEAD', 'POST /: expected Allow: GET, HEAD');
assert.equal(methodNotAllowedRes.headers.get('Cache-Control'), 'no-store', 'POST /: expected Cache-Control: no-store');

const expectedHttpRedirects = [
  ['http://ordinality.dev/', 'https://ordinality.dev/'],
  ['http://ordinality.dev/robots.txt', 'https://ordinality.dev/robots.txt'],
  ['http://ordinality.dev/docs?ref=smoke', 'https://ordinality.dev/docs?ref=smoke'],
  ['http://www.ordinality.dev/', 'https://ordinality.dev/'],
];

for (const [fromUrl, expectedLocation] of expectedHttpRedirects) {
  const res = await worker.fetch(new Request(fromUrl, { method: 'GET' }));
  assert.equal(res.status, 308, `GET ${fromUrl}: expected 308 HTTPS redirect`);
  assertSecurityHeaders(res, `GET ${fromUrl}`, { expectHsts: false });
  assert.equal(
    res.headers.get('Location'),
    expectedLocation,
    `GET ${fromUrl}: unexpected Location`
  );
}

const expectedWwwHttpsRedirects = [
  ['https://www.ordinality.dev/', 'https://ordinality.dev/'],
  ['https://www.ordinality.dev/docs?ref=smoke', 'https://ordinality.dev/docs?ref=smoke'],
];

for (const [fromUrl, expectedLocation] of expectedWwwHttpsRedirects) {
  const res = await worker.fetch(new Request(fromUrl, { method: 'GET' }));
  assert.equal(res.status, 308, `GET ${fromUrl}: expected 308 canonical host redirect`);
  assertSecurityHeaders(res, `GET ${fromUrl}`, { expectHsts: true });
  assert.equal(
    res.headers.get('Location'),
    expectedLocation,
    `GET ${fromUrl}: unexpected Location`
  );
}

const localDevUrls = ['http://localhost/', 'http://127.0.0.1/'];

for (const localUrl of localDevUrls) {
  const res = await worker.fetch(new Request(localUrl, { method: 'GET' }));
  assert.equal(res.status, 200, `GET ${localUrl}: expected 200 for local dev`);
  assertSecurityHeaders(res, `GET ${localUrl}`, { expectHsts: false });
  assert.equal(res.headers.get('Location'), null, `GET ${localUrl}: expected no redirect`);
}

console.log(
  `Verified ${expectedRoutes.length} routes, ${fingerprintedRefs.size} fingerprinted immutable assets, ${expectedRedirects.length} path redirects, ${expectedHttpRedirects.length} HTTP redirects, ${expectedWwwHttpsRedirects.length} HTTPS www redirects, ${localDevUrls.length} local dev hosts, 304 revalidation, 404/405 responses, and security headers.`
);
