import assert from 'node:assert/strict';
import { existsSync } from 'node:fs';

const workerUrl = new URL('./dist/worker.mjs', import.meta.url);
assert.ok(
  existsSync(workerUrl),
  'Missing site/dist/worker.mjs; run `node site/build.mjs` first.'
);

const { default: worker, routes, redirects } = await import(workerUrl.href);
assert.equal(typeof worker?.fetch, 'function', 'Worker bundle must export default { fetch }.');
assert.ok(routes && typeof routes === 'object', 'Worker bundle must export routes manifest.');
assert.ok(redirects && typeof redirects === 'object', 'Worker bundle must export redirects map.');

const origin = 'https://ordinality.dev';

assert.ok(Object.hasOwn(routes, '/'), 'Worker routes manifest must include /.');
assert.ok(Object.hasOwn(routes, '/workbench/'), 'Worker routes manifest must include /workbench/.');
assert.ok(Object.hasOwn(routes, '/404.html'), 'Worker routes manifest must include /404.html.');

for (const legacyWorkbenchPath of [
  '/workbench/Home.html',
  '/workbench/HowItWorks.html',
  '/workbench/TryIt.html',
]) {
  assert.ok(
    !Object.hasOwn(routes, legacyWorkbenchPath),
    `Legacy workbench HTML must not be packaged as an asset: ${legacyWorkbenchPath}`
  );
  assert.ok(
    Object.hasOwn(redirects, legacyWorkbenchPath),
    `Legacy workbench HTML must be present in redirects: ${legacyWorkbenchPath}`
  );
}

const expectedRoutes = Object.entries(routes).filter(([path]) => path !== '/404.html');
assert.ok(expectedRoutes.length > 0, 'Worker routes manifest must include servable routes.');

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

function assertNoLegacyInternalLinks(html, pagePath) {
  const hrefPattern = /\bhref\s*=\s*(?:"([^"]*)"|'([^']*)')/gi;
  for (const match of html.matchAll(hrefPattern)) {
    const rawHref = (match[1] ?? match[2] ?? '').trim();
    if (!rawHref) continue;
    const isExternal =
      /^(?:https?:|\/\/|mailto:|tel:|javascript:)/i.test(rawHref) &&
      !rawHref.startsWith(origin);
    if (isExternal) continue;
    const normalized = rawHref.startsWith(origin) ? rawHref.slice(origin.length) : rawHref;
    const targetPath = normalized.split('#', 1)[0].split('?', 1)[0];
    assert.ok(
      !/(?:^|\/)index\.html$/i.test(targetPath),
      `GET ${pagePath}: found unrewritten internal index.html link: ${rawHref}`
    );
    assert.ok(
      !/\.html$/i.test(targetPath),
      `GET ${pagePath}: found legacy internal .html link: ${rawHref}`
    );
  }
}

function withExpectedSearch(target, search) {
  if (!search) return target;
  const hash = target.indexOf('#');
  return hash === -1 ? target + search : target.slice(0, hash) + search + target.slice(hash);
}

for (const [path, expectedType] of expectedRoutes) {
  const isHtml = expectedType.startsWith('text/html');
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
    assertNoLegacyInternalLinks(html, path);
  }

  const headRes = await worker.fetch(new Request(`${origin}${path}`, { method: 'HEAD' }));
  assert.equal(headRes.status, 200, `HEAD ${path}: expected 200`);
  assertSecurityHeaders(headRes, `HEAD ${path}`);
  assert.equal(headRes.headers.get('Content-Type'), expectedType, `HEAD ${path}: unexpected Content-Type`);
  assert.equal(
    headRes.headers.get('Cache-Control'),
    'no-cache',
    `HEAD ${path}: expected Cache-Control: no-cache`
  );
  const headBytes = new Uint8Array(await headRes.arrayBuffer());
  assert.equal(headBytes.byteLength, 0, `HEAD ${path}: expected empty body`);
}

const directoryRoutes = expectedRoutes
  .map(([path]) => path)
  .filter(path => path.endsWith('/'));

const expectedRedirects = [
  ...Object.entries(redirects),
  ...Object.entries(redirects).map(([fromPath, toPath]) => [
    `${fromPath}?ref=smoke`,
    withExpectedSearch(toPath, '?ref=smoke'),
  ]),
  ...directoryRoutes
    .filter(path => path !== '/')
    .flatMap(path => [
      [path.slice(0, -1), path],
      [`${path.slice(0, -1)}?ref=smoke`, `${path}?ref=smoke`],
    ]),
  ...directoryRoutes.flatMap(path => [
    [`${path}index.html`, path],
    [`${path}index.html?ref=smoke`, `${path}?ref=smoke`],
  ]),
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

for (const missingPath of ['/no-such-route', '/404.html', '/missing/index.html']) {
  const notFoundRes = await worker.fetch(new Request(`${origin}${missingPath}`, { method: 'GET' }));
  assert.equal(notFoundRes.status, 404, `GET ${missingPath}: expected 404`);
  assertSecurityHeaders(notFoundRes, `GET ${missingPath}`);
  assert.equal(
    notFoundRes.headers.get('Content-Type'),
    'text/html; charset=utf-8',
    `GET ${missingPath}: unexpected Content-Type`
  );

  const notFoundHead = await worker.fetch(new Request(`${origin}${missingPath}`, { method: 'HEAD' }));
  assert.equal(notFoundHead.status, 404, `HEAD ${missingPath}: expected 404`);
  assertSecurityHeaders(notFoundHead, `HEAD ${missingPath}`);
  const headBytes = new Uint8Array(await notFoundHead.arrayBuffer());
  assert.equal(headBytes.byteLength, 0, `HEAD ${missingPath}: expected empty body`);
}

const methodNotAllowedRes = await worker.fetch(new Request(`${origin}/`, { method: 'POST' }));
assert.equal(methodNotAllowedRes.status, 405, 'POST /: expected 405');
assertSecurityHeaders(methodNotAllowedRes, 'POST /');
assert.equal(methodNotAllowedRes.headers.get('Allow'), 'GET, HEAD', 'POST /: expected Allow: GET, HEAD');

console.log(
  `Verified ${expectedRoutes.length} routes, ${expectedRedirects.length} redirects, 404/405 responses, link hygiene, and security headers.`
);
