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

const expectedRoutes = [
  ['/', 'text/html; charset=utf-8', true],
  ['/how-it-works/', 'text/html; charset=utf-8', true],
  ['/try/', 'text/html; charset=utf-8', true],
  ['/docs/', 'text/html; charset=utf-8', true],
  ['/status/', 'text/html; charset=utf-8', true],
  ['/robots.txt', 'text/plain; charset=utf-8', false],
  ['/sitemap.xml', 'application/xml; charset=utf-8', false],
  ['/assets/tokens.css', 'text/css; charset=utf-8', false],
  ['/assets/site.css', 'text/css; charset=utf-8', false],
  ['/assets/site.js', 'text/javascript; charset=utf-8', false],
  ['/assets/ordinality-icon.svg', 'image/svg+xml; charset=utf-8', false],
  ['/assets/social.jpg', 'image/jpeg', false],
  ['/workbench/', 'text/html; charset=utf-8', true],
  ['/workbench/workbench-core.css', 'text/css; charset=utf-8', false],
  ['/workbench/workbench-core.js', 'text/javascript; charset=utf-8', false],
  ['/workbench/chunks/pr-workbench.js', 'text/javascript; charset=utf-8', false],
  ['/workbench/chunks/view-agent-ops.js', 'text/javascript; charset=utf-8', false],
  ['/workbench/chunks/view-trust-hosted.js', 'text/javascript; charset=utf-8', false],
  ['/workbench/chunks/cli-drawer.js', 'text/javascript; charset=utf-8', false],
  ['/workbench/chunks/workbench-controls-cmds.js', 'text/javascript; charset=utf-8', false],
  ['/workbench/chunks/repo-fixtures-auth-v2.js', 'text/javascript; charset=utf-8', false],
  ['/workbench/chunks/repo-fixtures-core-sdk.js', 'text/javascript; charset=utf-8', false],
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

  const bytes = new Uint8Array(await getRes.arrayBuffer());
  assert.ok(bytes.byteLength > 0, `GET ${path}: expected non-empty body`);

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

const wbRes = await worker.fetch(new Request(`${origin}/workbench/`, { method: 'GET' }));
const wbHtml = await wbRes.text();
const wbStylesheets = wbHtml.match(/<link\b[^>]*rel="stylesheet"[^>]*>/gi) || [];
assert.equal(wbStylesheets.length, 1, 'GET /workbench/: expected exactly 1 stylesheet link');
assert.match(wbStylesheets[0], /href="\/workbench\/workbench-core\.css"/, 'GET /workbench/: expected core CSS bundle');
const wbScripts = wbHtml.match(/<script\b[^>]*src="[^"]+"[^>]*>/gi) || [];
assert.equal(wbScripts.length, 1, 'GET /workbench/: expected exactly 1 script tag');
assert.match(wbScripts[0], /src="\/workbench\/workbench-core\.js"/, 'GET /workbench/: expected core JS bundle');
assert.match(wbScripts[0], /\bdefer\b/, 'GET /workbench/: expected deferred core JS bundle');
assert.ok(!wbHtml.includes('./tokens.css') && !wbHtml.includes('./app.js'), 'GET /workbench/: must not reference raw prototype files');

for (const excludedPath of [
  '/workbench/Home.html',
  '/workbench/HowItWorks.html',
  '/workbench/TryIt.html',
  '/workbench/tokens.css',
  '/workbench/app.js',
]) {
  const excludedRes = await worker.fetch(new Request(`${origin}${excludedPath}`, { method: 'GET' }));
  assert.equal(excludedRes.status, 404, `GET ${excludedPath}: expected 404 (excluded from Worker asset map)`);
  assertSecurityHeaders(excludedRes, `GET ${excludedPath}`);
}

const notFoundRes = await worker.fetch(new Request(`${origin}/no-such-route`, { method: 'GET' }));
assert.equal(notFoundRes.status, 404, 'GET /no-such-route: expected 404');
assertSecurityHeaders(notFoundRes, 'GET /no-such-route');

const methodNotAllowedRes = await worker.fetch(new Request(`${origin}/`, { method: 'POST' }));
assert.equal(methodNotAllowedRes.status, 405, 'POST /: expected 405');
assertSecurityHeaders(methodNotAllowedRes, 'POST /');
assert.equal(methodNotAllowedRes.headers.get('Allow'), 'GET, HEAD', 'POST /: expected Allow: GET, HEAD');

console.log(
  `Verified ${expectedRoutes.length} routes, ${expectedRedirects.length} redirects, 404/405 responses, and security headers.`
);
