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

const indexableHtmlPaths = [
  '/',
  '/how-it-works/',
  '/try/',
  '/docs/',
  '/status/',
  '/workbench/',
];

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

function assertSeoMetadata(html, path) {
  const expectedCanonical = `${origin}${path}`;
  assert.ok(
    html.includes(`<link rel="canonical" href="${expectedCanonical}">`),
    `GET ${path}: missing canonical ${expectedCanonical}`
  );
  assert.match(
    html,
    /<meta\s+name="description"\s+content="[^"]+"/i,
    `GET ${path}: missing non-empty meta description`
  );
  for (const prop of ['og:type', 'og:site_name', 'og:url', 'og:title', 'og:description', 'og:image']) {
    assert.match(
      html,
      new RegExp(`<meta\\s+property="${prop}"\\s+content="[^"]+"`, 'i'),
      `GET ${path}: missing OpenGraph ${prop}`
    );
  }
  for (const name of ['twitter:card', 'twitter:title', 'twitter:description', 'twitter:image']) {
    assert.match(
      html,
      new RegExp(`<meta\\s+name="${name}"\\s+content="[^"]+"`, 'i'),
      `GET ${path}: missing Twitter Card ${name}`
    );
  }
  const ldMatches = [...html.matchAll(/<script\s+type="application\/ld\+json">([\s\S]*?)<\/script>/gi)];
  assert.ok(ldMatches.length >= 1, `GET ${path}: missing application/ld+json block`);
  for (const match of ldMatches) {
    const parsed = JSON.parse(match[1]);
    assert.ok(parsed && typeof parsed === 'object', `GET ${path}: JSON-LD must parse to object`);
    assert.ok(parsed['@context'], `GET ${path}: JSON-LD missing @context`);
    assert.ok(parsed['@type'], `GET ${path}: JSON-LD missing @type`);
  }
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
    assertSeoMetadata(html, path);
  } else if (path === '/sitemap.xml') {
    const xml = new TextDecoder().decode(bytes);
    for (const route of indexableHtmlPaths) {
      assert.ok(
        xml.includes(`<loc>${origin}${route}</loc>`),
        `GET /sitemap.xml: missing <loc>${origin}${route}</loc>`
      );
    }
    assert.ok(!xml.includes('404'), 'GET /sitemap.xml: must not include 404 route');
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

for (const notFoundPath of ['/no-such-route', '/404.html']) {
  const notFoundRes = await worker.fetch(new Request(`${origin}${notFoundPath}`, { method: 'GET' }));
  assert.equal(notFoundRes.status, 404, `GET ${notFoundPath}: expected 404`);
  assertSecurityHeaders(notFoundRes, `GET ${notFoundPath}`);
  const notFoundHtml = await notFoundRes.text();
  assert.match(
    notFoundHtml,
    /<meta\s+name="robots"\s+content="[^"]*noindex[^"]*"/i,
    `GET ${notFoundPath}: missing noindex robots meta tag`
  );
  assert.ok(
    !/<link\b[^>]*\brel\s*=\s*["']canonical["']/i.test(notFoundHtml),
    `GET ${notFoundPath}: 404 page must not emit rel=canonical`
  );
}

const methodNotAllowedRes = await worker.fetch(new Request(`${origin}/`, { method: 'POST' }));
assert.equal(methodNotAllowedRes.status, 405, 'POST /: expected 405');
assertSecurityHeaders(methodNotAllowedRes, 'POST /');
assert.equal(methodNotAllowedRes.headers.get('Allow'), 'GET, HEAD', 'POST /: expected Allow: GET, HEAD');

console.log(
  `Verified ${expectedRoutes.length} routes (with SEO/JSON-LD), ${expectedRedirects.length} redirects, 404 noindex, 405, and security headers.`
);
