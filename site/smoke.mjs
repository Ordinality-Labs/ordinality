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

function assertSecurityHeaders(res, label, { workbench = false } = {}) {
  const hsts = res.headers.get('Strict-Transport-Security');
  assert.equal(
    hsts,
    EXPECTED_HSTS,
    `${label}: expected Strict-Transport-Security: ${EXPECTED_HSTS}`
  );
  assert.ok(!hsts.includes('preload'), `${label}: Strict-Transport-Security must not include preload`);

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

  const bytes = new Uint8Array(await getRes.arrayBuffer());
  assert.ok(bytes.byteLength > 0, `GET ${path}: expected non-empty body`);

  if (isHtml) {
    const html = new TextDecoder().decode(bytes);
    assert.match(html, /<!doctype html>/i, `GET ${path}: missing <!doctype html>`);
    assert.ok(!/\{\{\w+\}\}/.test(html), `GET ${path}: unresolved template placeholder found`);
  }

  const headRes = await worker.fetch(new Request(`${origin}${path}`, { method: 'HEAD' }));
  assert.equal(headRes.status, 200, `HEAD ${path}: expected 200`);
  assertSecurityHeaders(headRes, `HEAD ${path}`, { workbench: isWorkbench });
  assert.equal(headRes.headers.get('Content-Type'), expectedType, `HEAD ${path}: unexpected Content-Type`);
  const headBytes = new Uint8Array(await headRes.arrayBuffer());
  assert.equal(headBytes.byteLength, 0, `HEAD ${path}: expected empty body`);
}

const expectedRedirects = [
  ['/Home.html', '/workbench/#working-copy', false],
  ['/HowItWorks.html', '/how-it-works/', false],
  ['/TryIt.html', '/try/', false],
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
}

const notFoundRes = await worker.fetch(new Request(`${origin}/no-such-route`, { method: 'GET' }));
assert.equal(notFoundRes.status, 404, 'GET /no-such-route: expected 404');
assertSecurityHeaders(notFoundRes, 'GET /no-such-route');

const prefixLookalikeRes = await worker.fetch(new Request(`${origin}/workbench-not-a-route`, { method: 'GET' }));
assert.equal(prefixLookalikeRes.status, 404, 'GET /workbench-not-a-route: expected 404');
assertSecurityHeaders(prefixLookalikeRes, 'GET /workbench-not-a-route', { workbench: false });

const methodNotAllowedRes = await worker.fetch(new Request(`${origin}/`, { method: 'POST' }));
assert.equal(methodNotAllowedRes.status, 405, 'POST /: expected 405');
assertSecurityHeaders(methodNotAllowedRes, 'POST /');
assert.equal(methodNotAllowedRes.headers.get('Allow'), 'GET, HEAD', 'POST /: expected Allow: GET, HEAD');

console.log(
  `Verified ${expectedRoutes.length} routes, ${expectedRedirects.length} redirects, 404/405 responses, and security headers.`
);
