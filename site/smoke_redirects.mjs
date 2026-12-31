import assert from 'node:assert/strict';

const EXPECTED_HSTS = 'max-age=31536000; includeSubDomains';
const EXPECTED_PERMISSIONS_POLICY = 'camera=(), microphone=(), geolocation=(), payment=(), usb=()';
const WORKBENCH_CSP = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self'; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'";

export function isWorkbenchPath(rawPath) {
  const pathname = rawPath.split('?', 1)[0];
  return pathname === '/workbench' || pathname.startsWith('/workbench/');
}

export function createSecurityHeaderAssertions(cspHashes) {
  const defaultCsp = `default-src 'self'; script-src 'self' ${cspHashes.scriptHash}; style-src 'self' ${cspHashes.styleHash}; img-src 'self'; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'`;
  return function assertSecurityHeaders(res, label, { workbench = false, expectHsts = true } = {}) {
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
    const expectedCsp = workbench ? WORKBENCH_CSP : defaultCsp;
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
      'strict-origin-when-cross-origin',
      `${label}: expected Referrer-Policy: strict-origin-when-cross-origin`
    );
  };
}

export async function runOriginRedirectSmoke({
  worker,
  origin,
  assetsEnv,
  redirects,
  directoryRoutes,
  assertSecurityHeaders,
  withExpectedSearch,
  isWorkbenchPath
}) {
  const prefixLookalikeRes = await worker.fetch(new Request(`${origin}/workbench-not-a-route`, { method: 'GET' }), assetsEnv);
  assert.equal(prefixLookalikeRes.status, 404, 'GET /workbench-not-a-route: expected 404');
  assertSecurityHeaders(prefixLookalikeRes, 'GET /workbench-not-a-route', { workbench: false });

  const methodNotAllowedRes = await worker.fetch(new Request(`${origin}/`, { method: 'POST' }), assetsEnv);
  assert.equal(methodNotAllowedRes.status, 405, 'POST /: expected 405');
  assertSecurityHeaders(methodNotAllowedRes, 'POST /');
  assert.equal(methodNotAllowedRes.headers.get('Allow'), 'GET, HEAD', 'POST /: expected Allow: GET, HEAD');
  assert.equal(methodNotAllowedRes.headers.get('Cache-Control'), 'no-store', 'POST /: expected Cache-Control: no-store');

  const expectedHttpRedirects = [
    ['http://ordinality.dev/', 'https://ordinality.dev/'],
    ['http://ordinality.dev/robots.txt', 'https://ordinality.dev/robots.txt'],
    ['http://ordinality.dev/docs?ref=smoke', 'https://ordinality.dev/docs/?ref=smoke'],
    ['http://www.ordinality.dev/', 'https://ordinality.dev/'],
  ];

  for (const [fromUrl, expectedLocation] of expectedHttpRedirects) {
    const res = await worker.fetch(new Request(fromUrl, { method: 'GET' }), assetsEnv);
    assert.equal(res.status, 308, `GET ${fromUrl}: expected 308 HTTPS redirect`);
    assertSecurityHeaders(res, `GET ${fromUrl}`, { expectHsts: false });
    assert.equal(
      res.headers.get('Cache-Control'),
      'public, max-age=3600',
      `GET ${fromUrl}: expected Cache-Control: public, max-age=3600`
    );
    assert.equal(
      res.headers.get('Location'),
      expectedLocation,
      `GET ${fromUrl}: unexpected Location`
    );
  }

  const expectedWwwHttpsRedirects = [
    ['https://www.ordinality.dev/', 'https://ordinality.dev/'],
    ['https://www.ordinality.dev/docs?ref=smoke', 'https://ordinality.dev/docs/?ref=smoke'],
  ];

  for (const [fromUrl, expectedLocation] of expectedWwwHttpsRedirects) {
    const res = await worker.fetch(new Request(fromUrl, { method: 'GET' }), assetsEnv);
    assert.equal(res.status, 308, `GET ${fromUrl}: expected 308 canonical host redirect`);
    assertSecurityHeaders(res, `GET ${fromUrl}`, { expectHsts: true });
    assert.equal(
      res.headers.get('Cache-Control'),
      'public, max-age=3600',
      `GET ${fromUrl}: expected Cache-Control: public, max-age=3600`
    );
    assert.equal(
      res.headers.get('Location'),
      expectedLocation,
      `GET ${fromUrl}: unexpected Location`
    );
  }

  const nonCanonicalOrigins = [
    'http://ordinality.dev',
    'http://www.ordinality.dev',
    'https://www.ordinality.dev',
  ];
  const basePathRedirects = [
    ...Object.entries(redirects),
    ...directoryRoutes.filter(path => path !== '/').map(path => [path.slice(0, -1), path]),
    ...directoryRoutes.map(path => [`${path}index.html`, path]),
  ];
  assert.equal(basePathRedirects.length, 21, `Expected 21 non-canonical path redirects, got ${basePathRedirects.length}`);

  let collapsedOriginPathRedirects = 0;
  for (const nonCanonicalOrigin of nonCanonicalOrigins) {
    const expectHsts = nonCanonicalOrigin.startsWith('https://');
    for (const [fromPath, toPath] of basePathRedirects) {
      for (const search of ['', '?ref=smoke']) {
        const fromUrl = `${nonCanonicalOrigin}${fromPath}${search}`;
        const expectedLocation = `${origin}${withExpectedSearch(toPath, search)}`;
        const res = await worker.fetch(new Request(fromUrl, { method: 'GET' }), assetsEnv);
        assert.equal(res.status, 308, `GET ${fromUrl}: expected single-hop 308 redirect`);
        assertSecurityHeaders(res, `GET ${fromUrl}`, { workbench: isWorkbenchPath(fromPath), expectHsts });
        assert.equal(
          res.headers.get('Cache-Control'),
          'public, max-age=3600',
          `GET ${fromUrl}: expected Cache-Control: public, max-age=3600`
        );
        assert.equal(
          res.headers.get('Location'),
          expectedLocation,
          `GET ${fromUrl}: expected single-hop canonical Location`
        );
        const body = new Uint8Array(await res.arrayBuffer());
        assert.equal(body.byteLength, 0, `GET ${fromUrl}: expected empty redirect body`);
      }
      collapsedOriginPathRedirects += 1;
    }
  }
  assert.equal(
    collapsedOriginPathRedirects,
    63,
    `Expected 63 non-canonical origin+path combinations, verified ${collapsedOriginPathRedirects}`
  );

  const localDevUrls = ['http://localhost/', 'http://127.0.0.1/'];

  for (const localUrl of localDevUrls) {
    const res = await worker.fetch(new Request(localUrl, { method: 'GET' }), assetsEnv);
    assert.equal(res.status, 200, `GET ${localUrl}: expected 200 for local dev`);
    assertSecurityHeaders(res, `GET ${localUrl}`, { expectHsts: false });
    assert.equal(res.headers.get('Location'), null, `GET ${localUrl}: expected no redirect`);
  }

  return {
    httpRedirectCount: expectedHttpRedirects.length,
    wwwHttpsRedirectCount: expectedWwwHttpsRedirects.length,
    collapsedOriginPathRedirects,
    localDevCount: localDevUrls.length
  };
}
