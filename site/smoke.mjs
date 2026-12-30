import assert from 'node:assert/strict';
import { existsSync, readFileSync } from 'node:fs';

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
  ['/workbench/', 'text/html; charset=utf-8', true],
  ['/workbench/tokens.css', 'text/css; charset=utf-8', false],
  ['/workbench/app.js', 'text/javascript; charset=utf-8', false],
  ['/robots.txt', 'text/plain; charset=utf-8', false],
  ['/sitemap.xml', 'application/xml; charset=utf-8', false],
  ['/assets/tokens.css', 'text/css; charset=utf-8', false],
  ['/assets/site.css', 'text/css; charset=utf-8', false],
  ['/assets/site.js', 'text/javascript; charset=utf-8', false],
  ['/assets/ordinality-icon.svg', 'image/svg+xml; charset=utf-8', false],
  ['/assets/social.jpg', 'image/jpeg', false],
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
  ['/workbench', '/workbench/'],
  ['/workbench/index.html', '/workbench/'],
  ['/workbench/index.html?ref=smoke', '/workbench/?ref=smoke'],
  ['/workbench/Home.html', '/workbench/#working-copy'],
  ['/workbench/Home.html?ref=smoke', '/workbench/?ref=smoke#working-copy'],
  ['/workbench/HowItWorks.html', '/how-it-works/'],
  ['/workbench/HowItWorks.html?ref=smoke', '/how-it-works/?ref=smoke'],
  ['/workbench/TryIt.html', '/try/'],
  ['/workbench/TryIt.html?ref=smoke', '/try/?ref=smoke'],
  ['/docs', '/docs/'],
  ['/how-it-works?ref=smoke', '/how-it-works/?ref=smoke'],
];

for (const [fromPath, expectedLocation] of expectedRedirects) {
  for (const method of ['GET', 'HEAD']) {
    const res = await worker.fetch(new Request(`${origin}${fromPath}`, { method }));
    assert.equal(res.status, 308, `${method} ${fromPath}: expected 308 redirect`);
    assertSecurityHeaders(res, `${method} ${fromPath}`);
    assert.equal(
      res.headers.get('Location'),
      expectedLocation,
      `${method} ${fromPath}: unexpected Location`
    );
    const bytes = new Uint8Array(await res.arrayBuffer());
    assert.equal(bytes.byteLength, 0, `${method} ${fromPath}: expected empty redirect body`);
  }
}

const workerSource = readFileSync(workerUrl, 'utf8');
const dataMatch = workerSource.match(/^const data=(\{.*\});$/m);
assert.ok(dataMatch, 'Unable to parse packaged asset map from site/dist/worker.mjs');
const packagedAssets = JSON.parse(dataMatch[1]);

for (const legacyPath of ['/workbench/Home.html', '/workbench/HowItWorks.html', '/workbench/TryIt.html']) {
  assert.ok(
    !Object.hasOwn(packagedAssets, legacyPath),
    `Legacy prototype HTML must not be packaged in worker asset map: ${legacyPath}`
  );
}

const packagedHtmlRoutes = [];
for (const [route, [mime]] of Object.entries(packagedAssets)) {
  if (!mime.startsWith('text/html')) continue;
  const res = await worker.fetch(new Request(`${origin}${route}`, { method: 'GET' }));
  if (res.status === 200) {
    packagedHtmlRoutes.push(route);
  }
}
packagedHtmlRoutes.sort();

const sitemapRes = await worker.fetch(new Request(`${origin}/sitemap.xml`, { method: 'GET' }));
const sitemapXml = await sitemapRes.text();
const sitemapRoutes = [...sitemapXml.matchAll(/<loc>https:\/\/ordinality\.dev([^<]+)<\/loc>/g)]
  .map(match => match[1])
  .sort();

assert.deepEqual(
  packagedHtmlRoutes,
  sitemapRoutes,
  `Packaged HTTP 200 HTML routes (${packagedHtmlRoutes.join(', ')}) must match /sitemap.xml (${sitemapRoutes.join(', ')})`
);

const notFoundRes = await worker.fetch(new Request(`${origin}/no-such-route`, { method: 'GET' }));
assert.equal(notFoundRes.status, 404, 'GET /no-such-route: expected 404');
assertSecurityHeaders(notFoundRes, 'GET /no-such-route');

const methodNotAllowedRes = await worker.fetch(new Request(`${origin}/`, { method: 'POST' }));
assert.equal(methodNotAllowedRes.status, 405, 'POST /: expected 405');
assertSecurityHeaders(methodNotAllowedRes, 'POST /');
assert.equal(methodNotAllowedRes.headers.get('Allow'), 'GET, HEAD', 'POST /: expected Allow: GET, HEAD');

console.log(
  `Verified ${expectedRoutes.length} routes, ${expectedRedirects.length} redirects (GET/HEAD), ${packagedHtmlRoutes.length}/${sitemapRoutes.length} sitemap-parity HTML routes, 404/405 responses, and security headers.`
);
