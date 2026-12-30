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

const expectedHsts = 'max-age=31536000; includeSubDomains';

function assertSecurityHeaders(res, label, { expectHsts = true } = {}) {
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
  assert.equal(
    res.headers.get('Strict-Transport-Security'),
    expectHsts ? expectedHsts : null,
    expectHsts
      ? `${label}: expected Strict-Transport-Security: ${expectedHsts}`
      : `${label}: expected no Strict-Transport-Security header over HTTP`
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
  assert.equal(
    getRes.headers.get('X-Robots-Tag'),
    null,
    `GET ${path}: unexpected X-Robots-Tag header`
  );

  const bytes = new Uint8Array(await getRes.arrayBuffer());
  assert.ok(bytes.byteLength > 0, `GET ${path}: expected non-empty body`);

  if (isHtml) {
    const html = new TextDecoder().decode(bytes);
    assert.match(html, /<!doctype html>/i, `GET ${path}: missing <!doctype html>`);
    assert.ok(!/\{\{\w+\}\}/.test(html), `GET ${path}: unresolved template placeholder found`);
    if (path !== '/workbench/') {
      assert.ok(
        html.includes(`<link rel="canonical" href="${origin}${path}">`),
        `GET ${path}: missing canonical link`
      );
    }
    assert.ok(
      !html.includes('<meta name="robots" content="noindex">'),
      `GET ${path}: unexpected noindex robots meta tag`
    );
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
  assert.equal(headRes.headers.get('X-Robots-Tag'), null, `HEAD ${path}: unexpected X-Robots-Tag header`);
  const headBytes = new Uint8Array(await headRes.arrayBuffer());
  assert.equal(headBytes.byteLength, 0, `HEAD ${path}: expected empty body`);
}

const expectedRedirects = [
  ['/Home.html', '/workbench/#working-copy'],
  ['/HowItWorks.html', '/how-it-works/'],
  ['/TryIt.html', '/try/'],
  ['/workbench/Home.html', '/workbench/#working-copy'],
  ['/workbench/Home.html?ref=smoke', '/workbench/?ref=smoke#working-copy'],
  ['/workbench/HowItWorks.html', '/how-it-works/'],
  ['/workbench/TryIt.html', '/try/'],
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

  const headRes = await worker.fetch(new Request(`${origin}${fromPath}`, { method: 'HEAD' }));
  assert.equal(headRes.status, 308, `HEAD ${fromPath}: expected 308 redirect`);
  assertSecurityHeaders(headRes, `HEAD ${fromPath}`);
  assert.equal(
    headRes.headers.get('Location'),
    expectedLocation,
    `HEAD ${fromPath}: unexpected Location`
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
    NO_CACHE,
    `GET ${notFoundPath}: expected Cache-Control: no-cache`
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

const notFoundHeadRes = await worker.fetch(new Request(`${origin}/no-such-route`, { method: 'HEAD' }));
assert.equal(notFoundHeadRes.status, 404, 'HEAD /no-such-route: expected 404');
assertSecurityHeaders(notFoundHeadRes, 'HEAD /no-such-route');
assert.equal(
  notFoundHeadRes.headers.get('Cache-Control'),
  NO_CACHE,
  'HEAD /no-such-route: expected Cache-Control: no-cache'
);
assert.equal(
  notFoundHeadRes.headers.get('X-Robots-Tag'),
  'noindex',
  'HEAD /no-such-route: expected X-Robots-Tag: noindex'
);
const notFoundHeadBytes = new Uint8Array(await notFoundHeadRes.arrayBuffer());
assert.equal(notFoundHeadBytes.byteLength, 0, 'HEAD /no-such-route: expected empty body');

const methodNotAllowedRes = await worker.fetch(new Request(`${origin}/`, { method: 'POST' }));
assert.equal(methodNotAllowedRes.status, 405, 'POST /: expected 405');
assertSecurityHeaders(methodNotAllowedRes, 'POST /');
assert.equal(methodNotAllowedRes.headers.get('Allow'), 'GET, HEAD', 'POST /: expected Allow: GET, HEAD');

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
  `Verified ${expectedRoutes.length} routes, ${expectedRedirects.length} path redirects, ${expectedHttpRedirects.length} HTTP redirects, ${expectedWwwHttpsRedirects.length} HTTPS www redirects, ${localDevUrls.length} local dev hosts, 404/405 responses, and security headers.`
);
