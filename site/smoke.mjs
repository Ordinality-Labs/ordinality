import assert from 'node:assert/strict';
import { existsSync, readFileSync } from 'node:fs';

let decompressCount = 0;
const NativeDecompressionStream = globalThis.DecompressionStream;
globalThis.DecompressionStream = class CountingDecompressionStream extends NativeDecompressionStream {
  constructor(format) {
    decompressCount += 1;
    super(format);
  }
};

const workerUrl = new URL('./dist/worker.mjs', import.meta.url);
assert.ok(
  existsSync(workerUrl),
  'Missing site/dist/worker.mjs; run `node site/build.mjs` first.'
);

const { default: worker } = await import(workerUrl.href);
assert.equal(typeof worker?.fetch, 'function', 'Worker bundle must export default { fetch }.');

const origin = 'https://ordinality.dev';

const expectedRoutes = [
  ['/assets/social.jpg', 'image/jpeg', false],
  ['/', 'text/html; charset=utf-8', true],
  ['/how-it-works/', 'text/html; charset=utf-8', true],
  ['/try/', 'text/html; charset=utf-8', true],
  ['/docs/', 'text/html; charset=utf-8', true],
  ['/status/', 'text/html; charset=utf-8', true],
  ['/workbench/', 'text/html; charset=utf-8', true],
  ['/robots.txt', 'text/plain; charset=utf-8', false],
  ['/sitemap.xml', 'application/xml; charset=utf-8', false],
  ['/assets/tokens.css', 'text/css; charset=utf-8', false],
  ['/workbench/tokens.css', 'text/css; charset=utf-8', false],
  ['/workbench/app.js', 'text/javascript; charset=utf-8', false],
  ['/assets/site.css', 'text/css; charset=utf-8', false],
  ['/assets/site.js', 'text/javascript; charset=utf-8', false],
  ['/assets/ordinality-icon.svg', 'image/svg+xml; charset=utf-8', false],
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

const bodies = new Map();
const expectedSocialBytes = readFileSync(new URL('./social.jpg', import.meta.url));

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

  const bytes = Buffer.from(await getRes.arrayBuffer());
  assert.ok(bytes.byteLength > 0, `GET ${path}: expected non-empty body`);
  bodies.set(path, bytes);

  if (path === '/assets/social.jpg') {
    assert.ok(
      bytes.equals(expectedSocialBytes),
      'GET /assets/social.jpg: response bytes must match site/social.jpg'
    );
    assert.equal(
      decompressCount,
      0,
      'GET /assets/social.jpg: binary asset must not invoke DecompressionStream'
    );
  }

  if (isHtml) {
    const html = new TextDecoder().decode(bytes);
    assert.match(html, /<!doctype html>/i, `GET ${path}: missing <!doctype html>`);
    assert.ok(!/\{\{\w+\}\}/.test(html), `GET ${path}: unresolved template placeholder found`);
  }

  const headRes = await worker.fetch(new Request(`${origin}${path}`, { method: 'HEAD' }));
  assert.equal(headRes.status, 200, `HEAD ${path}: expected 200`);
  assertSecurityHeaders(headRes, `HEAD ${path}`);
  assert.equal(headRes.headers.get('Content-Type'), expectedType, `HEAD ${path}: unexpected Content-Type`);
  const headBytes = new Uint8Array(await headRes.arrayBuffer());
  assert.equal(headBytes.byteLength, 0, `HEAD ${path}: expected empty body`);
}

assert.ok(
  bodies.get('/workbench/tokens.css').equals(bodies.get('/assets/tokens.css')),
  'GET /workbench/tokens.css must return identical bytes to GET /assets/tokens.css'
);

const expectedRedirects = [
  ['/Home.html', '/workbench/#working-copy'],
  ['/HowItWorks.html', '/how-it-works/'],
  ['/TryIt.html', '/try/'],
  ['/docs', '/docs/'],
  ['/workbench', '/workbench/'],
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

for (const deadRoute of [
  '/no-such-route',
  '/workbench/Home.html',
  '/workbench/HowItWorks.html',
  '/workbench/TryIt.html',
]) {
  const notFoundRes = await worker.fetch(new Request(`${origin}${deadRoute}`, { method: 'GET' }));
  assert.equal(notFoundRes.status, 404, `GET ${deadRoute}: expected 404`);
  assertSecurityHeaders(notFoundRes, `GET ${deadRoute}`);
}

const methodNotAllowedRes = await worker.fetch(new Request(`${origin}/`, { method: 'POST' }));
assert.equal(methodNotAllowedRes.status, 405, 'POST /: expected 405');
assertSecurityHeaders(methodNotAllowedRes, 'POST /');
assert.equal(methodNotAllowedRes.headers.get('Allow'), 'GET, HEAD', 'POST /: expected Allow: GET, HEAD');

assert.equal(
  decompressCount,
  1,
  `Expected shared text archive to decompress once per isolate, got ${decompressCount}`
);

console.log(
  `Verified ${expectedRoutes.length} routes, ${expectedRedirects.length} redirects, 404/405 responses, single-pass archive caching, and security headers.`
);
