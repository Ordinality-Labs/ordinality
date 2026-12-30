import assert from 'node:assert/strict';
import { existsSync } from 'node:fs';
import { gunzipSync } from 'node:zlib';

const workerUrl = new URL('./dist/worker.mjs', import.meta.url);
assert.ok(
  existsSync(workerUrl),
  'Missing site/dist/worker.mjs; run `node site/build.mjs` first.'
);

const { default: worker } = await import(workerUrl.href);
assert.equal(typeof worker?.fetch, 'function', 'Worker bundle must export default { fetch }.');

const origin = 'https://ordinality.dev';
const strongEtagPattern = /^"[0-9a-f]{32}"$/;
const immutableCacheControl = 'public, max-age=31536000, immutable';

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

const expectedHsts = 'max-age=31536000; includeSubDomains';

function assertSecurityHeaders(res, label, { expectHsts = true } = {}) {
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
  assert.equal(
    res.headers.get('Strict-Transport-Security'),
    expectHsts ? expectedHsts : null,
    expectHsts
      ? `${label}: expected Strict-Transport-Security: ${expectedHsts}`
      : `${label}: expected no Strict-Transport-Security header over HTTP`
  );
}

const htmlByRoute = new Map();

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
  assert.equal(
    getRes.headers.get('Vary'),
    'Accept-Encoding',
    `GET ${path}: expected Vary: Accept-Encoding`
  );
  assert.equal(
    getRes.headers.get('X-Robots-Tag'),
    null,
    `GET ${path}: unexpected X-Robots-Tag header`
  );
  const etag = getRes.headers.get('ETag');
  assert.match(etag ?? '', strongEtagPattern, `GET ${path}: expected strong ETag`);

  const bytes = new Uint8Array(await getRes.arrayBuffer());
  assert.ok(bytes.byteLength > 0, `GET ${path}: expected non-empty body`);

  if (isHtml) {
    const html = new TextDecoder().decode(bytes);
    htmlByRoute.set(path, html);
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
  }

  const headRes = await worker.fetch(new Request(`${origin}${path}`, { method: 'HEAD' }));
  assert.equal(headRes.status, 200, `HEAD ${path}: expected 200`);
  assertSecurityHeaders(headRes, `HEAD ${path}`);
  assert.equal(headRes.headers.get('Content-Type'), expectedType, `HEAD ${path}: unexpected Content-Type`);
  assert.equal(headRes.headers.get('Cache-Control'), 'no-cache', `HEAD ${path}: expected Cache-Control: no-cache`);
  assert.equal(headRes.headers.get('ETag'), etag, `HEAD ${path}: expected matching ETag`);
  assert.equal(headRes.headers.get('X-Robots-Tag'), null, `HEAD ${path}: unexpected X-Robots-Tag header`);
  const headBytes = new Uint8Array(await headRes.arrayBuffer());
  assert.equal(headBytes.byteLength, 0, `HEAD ${path}: expected empty body`);

  const get304 = await worker.fetch(new Request(`${origin}${path}`, {
    method: 'GET',
    headers: { 'If-None-Match': etag }
  }));
  assert.equal(get304.status, 304, `GET ${path} with If-None-Match: expected 304`);
  assertSecurityHeaders(get304, `GET 304 ${path}`);
  assert.equal(get304.headers.get('ETag'), etag, `GET 304 ${path}: expected ETag`);
  assert.equal(get304.headers.get('Cache-Control'), 'no-cache', `GET 304 ${path}: expected Cache-Control: no-cache`);
  assert.equal((await get304.arrayBuffer()).byteLength, 0, `GET 304 ${path}: expected empty body`);

  const head304 = await worker.fetch(new Request(`${origin}${path}`, {
    method: 'HEAD',
    headers: { 'If-None-Match': `"stale", W/${etag}` }
  }));
  assert.equal(head304.status, 304, `HEAD ${path} with If-None-Match list: expected 304`);
  assertSecurityHeaders(head304, `HEAD 304 ${path}`);
  assert.equal((await head304.arrayBuffer()).byteLength, 0, `HEAD 304 ${path}: expected empty body`);

  const mismatchRes = await worker.fetch(new Request(`${origin}${path}`, {
    method: 'GET',
    headers: { 'If-None-Match': '"00000000000000000000000000000000"' }
  }));
  assert.equal(mismatchRes.status, 200, `GET ${path} with non-matching If-None-Match: expected 200`);
}

// Verify hashed asset references in marketing HTML and /workbench/ HTML.
const homeHtml = htmlByRoute.get('/');
assert.ok(homeHtml, 'Missing rendered / HTML');
const hashedSiteRefs = [...homeHtml.matchAll(/(?:href|src)="(\/assets\/[^"]+\.[0-9a-f]{12}\.(?:css|js|svg))"/g)]
  .map(match => match[1]);
const uniqueHashedSiteRefs = [...new Set(hashedSiteRefs)];
assert.equal(
  uniqueHashedSiteRefs.length,
  4,
  `Expected 4 unique hashed site assets in /, found: ${uniqueHashedSiteRefs.join(', ')}`
);
assert.ok(
  homeHtml.includes('content="https://ordinality.dev/assets/social.jpg"'),
  'Expected canonical /assets/social.jpg social preview URL to remain unhashed'
);

const wbHtml = htmlByRoute.get('/workbench/');
assert.ok(wbHtml, 'Missing rendered /workbench/ HTML');
const hashedWbRefs = [...wbHtml.matchAll(/(?:href|src)="\.\/([^"]+\.[0-9a-f]{12}\.(?:css|js))"/g)]
  .map(match => `/workbench/${match[1]}`);
const uniqueHashedWbRefs = [...new Set(hashedWbRefs)];
assert.ok(
  uniqueHashedWbRefs.length >= 38,
  `Expected at least 38 hashed CSS/JS assets in /workbench/, found ${uniqueHashedWbRefs.length}`
);
assert.ok(
  !/(?:href|src)="\.\/[^"]+(?<!\.[0-9a-f]{12})\.(?:css|js)"/.test(wbHtml),
  'Found unhashed CSS/JS asset reference in /workbench/ HTML'
);

const hashedAssetsToVerify = [...uniqueHashedSiteRefs, ...uniqueHashedWbRefs];
for (const assetPath of hashedAssetsToVerify) {
  const res = await worker.fetch(new Request(`${origin}${assetPath}`, { method: 'GET' }));
  assert.equal(res.status, 200, `GET ${assetPath}: expected 200`);
  assertSecurityHeaders(res, `GET ${assetPath}`);
  assert.equal(
    res.headers.get('Cache-Control'),
    immutableCacheControl,
    `GET ${assetPath}: expected immutable Cache-Control`
  );
  assert.equal(res.headers.get('Vary'), 'Accept-Encoding', `GET ${assetPath}: expected Vary: Accept-Encoding`);
  const etag = res.headers.get('ETag');
  assert.match(etag ?? '', strongEtagPattern, `GET ${assetPath}: expected strong ETag`);
  const body = new Uint8Array(await res.arrayBuffer());
  assert.ok(body.byteLength > 0, `GET ${assetPath}: expected non-empty body`);

  if (assetPath.startsWith('/workbench/styles.')) {
    const cssText = new TextDecoder().decode(body);
    assert.match(
      cssText,
      /@import "\.\/tokens\.[0-9a-f]{12}\.css";/,
      `GET ${assetPath}: expected rewritten hashed @import for tokens.css`
    );
  }

  const reval = await worker.fetch(new Request(`${origin}${assetPath}`, {
    method: 'GET',
    headers: { 'If-None-Match': etag }
  }));
  assert.equal(reval.status, 304, `GET ${assetPath} with If-None-Match: expected 304`);
  assert.equal(reval.headers.get('Cache-Control'), immutableCacheControl, `GET 304 ${assetPath}: expected immutable Cache-Control`);
}

// Verify gzip passthrough without DecompressionStream and isolate buffer cache reuse on repeat plain requests.
const origDecompressionStream = globalThis.DecompressionStream;
const origAtob = globalThis.atob;
let decompressionCalls = 0;
let atobCalls = 0;

globalThis.DecompressionStream = class SpyDecompressionStream extends origDecompressionStream {
  constructor(format) {
    decompressionCalls += 1;
    super(format);
  }
};
globalThis.atob = function spyAtob(input) {
  atobCalls += 1;
  return origAtob(input);
};

try {
  // Test the live bundled worker with gzip & repeat plain requests.
  const gzipRes = await worker.fetch(new Request(`${origin}/`, {
    method: 'GET',
    headers: { 'Accept-Encoding': 'gzip, deflate, br' }
  }));
  assert.equal(gzipRes.status, 200, 'GET / (gzip): expected 200');
  assert.equal(gzipRes.headers.get('Content-Encoding'), 'gzip', 'GET / (gzip): expected Content-Encoding: gzip');
  assert.equal(gzipRes.headers.get('Vary'), 'Accept-Encoding', 'GET / (gzip): expected Vary: Accept-Encoding');
  assert.equal(decompressionCalls, 0, 'GET / (gzip): must not invoke DecompressionStream');
  const gzBytes = new Uint8Array(await gzipRes.arrayBuffer());
  const inflated = new TextDecoder().decode(gunzipSync(gzBytes));
  assert.equal(inflated, homeHtml, 'GET / (gzip): gunzipped body must match plain HTML');

  // Verify gzip;q=0 serves plain bytes instead of gzip.
  const gzipQ0Res = await worker.fetch(new Request(`${origin}/`, {
    method: 'GET',
    headers: { 'Accept-Encoding': 'gzip;q=0' }
  }));
  assert.equal(gzipQ0Res.status, 200, 'GET / (gzip;q=0): expected 200');
  assert.equal(gzipQ0Res.headers.get('Content-Encoding'), null, 'GET / (gzip;q=0): must not set Content-Encoding: gzip');
  assert.equal(await gzipQ0Res.text(), homeHtml, 'GET / (gzip;q=0): body mismatch');

  // Repeat plain request on already-cached route must not call atob or DecompressionStream.
  const cachedPlainRes = await worker.fetch(new Request(`${origin}/`, { method: 'GET' }));
  assert.equal(cachedPlainRes.status, 200, 'Repeat plain GET /: expected 200');
  assert.equal(cachedPlainRes.headers.get('Content-Encoding'), null, 'Repeat plain GET /: unexpected Content-Encoding');
  assert.equal(await cachedPlainRes.text(), homeHtml, 'Repeat plain GET /: body mismatch');
  assert.equal(atobCalls, 0, 'Repeat plain GET /: must reuse isolate cache without calling atob');
  assert.equal(decompressionCalls, 0, 'Repeat plain GET /: must reuse isolate cache without calling DecompressionStream');

  // Cold isolate test: gzip request must never invoke DecompressionStream; second plain request must reuse cache.
  const coldWorker = (await import(`${workerUrl.href}?cold=1`)).default;
  const coldHeadGzip = await coldWorker.fetch(new Request(`${origin}/how-it-works/`, {
    method: 'HEAD',
    headers: { 'Accept-Encoding': 'gzip' }
  }));
  assert.equal(coldHeadGzip.status, 200, 'Cold HEAD gzip: expected 200');
  assert.equal(coldHeadGzip.headers.get('Content-Encoding'), 'gzip', 'Cold HEAD gzip: expected Content-Encoding: gzip');
  assert.equal((await coldHeadGzip.arrayBuffer()).byteLength, 0, 'Cold HEAD gzip: expected empty body');
  assert.equal(atobCalls, 0, 'Cold HEAD gzip: must not decode base64 for HEAD');
  assert.equal(decompressionCalls, 0, 'Cold HEAD gzip: must not invoke DecompressionStream for HEAD');

  const coldGzip = await coldWorker.fetch(new Request(`${origin}/how-it-works/`, {
    method: 'GET',
    headers: { 'Accept-Encoding': 'gzip' }
  }));
  assert.equal(coldGzip.status, 200, 'Cold gzip GET /how-it-works/: expected 200');
  assert.equal(coldGzip.headers.get('Content-Encoding'), 'gzip', 'Cold gzip GET: expected Content-Encoding: gzip');
  assert.equal(decompressionCalls, 0, 'Cold gzip GET: must not invoke DecompressionStream');
  assert.equal(atobCalls, 1, 'Cold gzip GET: expected single atob decode');
  const coldInflated = new TextDecoder().decode(gunzipSync(new Uint8Array(await coldGzip.arrayBuffer())));
  assert.equal(coldInflated, htmlByRoute.get('/how-it-works/'), 'Cold gzip GET: gunzipped body mismatch');

  const coldPlain1 = await coldWorker.fetch(new Request(`${origin}/how-it-works/`, { method: 'GET' }));
  assert.equal(await coldPlain1.text(), htmlByRoute.get('/how-it-works/'), 'Cold plain GET #1: body mismatch');
  assert.equal(atobCalls, 1, 'Cold plain GET #1: should reuse cached gzip bytes without calling atob again');
  assert.equal(decompressionCalls, 1, 'Cold plain GET #1: expected single DecompressionStream call');

  const coldPlain2 = await coldWorker.fetch(new Request(`${origin}/how-it-works/`, { method: 'GET' }));
  assert.equal(await coldPlain2.text(), htmlByRoute.get('/how-it-works/'), 'Cold plain GET #2: body mismatch');
  assert.equal(atobCalls, 1, 'Cold plain GET #2: must reuse isolate cache without calling atob');
  assert.equal(decompressionCalls, 1, 'Cold plain GET #2: must reuse isolate cache without calling DecompressionStream');
} finally {
  globalThis.DecompressionStream = origDecompressionStream;
  globalThis.atob = origAtob;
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
  assert.equal(notFoundRes.headers.get('Cache-Control'), 'no-cache', `GET ${notFoundPath}: expected Cache-Control: no-cache`);
  assert.equal(notFoundRes.headers.get('ETag'), null, `GET ${notFoundPath}: must not emit ETag on 404`);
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
  `Verified ${expectedRoutes.length} routes, ${hashedAssetsToVerify.length} hashed immutable assets, ETag/304, gzip passthrough, isolate caching, ${expectedRedirects.length} path redirects, ${expectedHttpRedirects.length} HTTP redirects, ${expectedWwwHttpsRedirects.length} HTTPS www redirects, ${localDevUrls.length} local dev hosts, 404/405 responses, and security headers.`
);
