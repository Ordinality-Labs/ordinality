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
  ['/', 'text/html; charset=utf-8', true, false],
  ['/how-it-works/', 'text/html; charset=utf-8', true, true],
  ['/try/', 'text/html; charset=utf-8', true, true],
  ['/docs/', 'text/html; charset=utf-8', true, false],
  ['/status/', 'text/html; charset=utf-8', true, false],
  ['/robots.txt', 'text/plain; charset=utf-8', false, false],
  ['/sitemap.xml', 'application/xml; charset=utf-8', false, false],
  ['/assets/tokens.css', 'text/css; charset=utf-8', false, false],
  ['/assets/site.css', 'text/css; charset=utf-8', false, false],
  ['/assets/site.js', 'text/javascript; charset=utf-8', false, false],
  ['/assets/ordinality-icon.svg', 'image/svg+xml; charset=utf-8', false, false],
  ['/assets/social.jpg', 'image/jpeg', false, false],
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

for (const [path, expectedType, isHtml, hasSiteJs] of expectedRoutes) {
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
    assert.match(html, /<style>[\s\S]+<\/style>/, `GET ${path}: missing inline <style> block`);
    assert.ok(
      !html.includes('href="/assets/tokens.css"') && !html.includes('href="/assets/site.css"'),
      `GET ${path}: unexpected external stylesheet link`
    );
    if (hasSiteJs) {
      assert.ok(
        html.includes('<script defer src="/assets/site.js"></script>'),
        `GET ${path}: expected /assets/site.js script tag`
      );
    } else {
      assert.ok(
        !html.includes('/assets/site.js'),
        `GET ${path}: unexpected /assets/site.js reference on static route`
      );
    }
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

const notFoundRes = await worker.fetch(new Request(`${origin}/no-such-route`, { method: 'GET' }));
assert.equal(notFoundRes.status, 404, 'GET /no-such-route: expected 404');
assertSecurityHeaders(notFoundRes, 'GET /no-such-route');
const notFoundHtml = await notFoundRes.text();
assert.match(notFoundHtml, /<style>[\s\S]+<\/style>/, 'GET /no-such-route: missing inline <style> block');
assert.ok(!notFoundHtml.includes('/assets/site.js'), 'GET /no-such-route: unexpected /assets/site.js reference');

const methodNotAllowedRes = await worker.fetch(new Request(`${origin}/`, { method: 'POST' }));
assert.equal(methodNotAllowedRes.status, 405, 'POST /: expected 405');
assertSecurityHeaders(methodNotAllowedRes, 'POST /');
assert.equal(methodNotAllowedRes.headers.get('Allow'), 'GET, HEAD', 'POST /: expected Allow: GET, HEAD');

console.log(
  `Verified ${expectedRoutes.length} routes, ${expectedRedirects.length} redirects, 404/405 responses, and security headers.`
);
