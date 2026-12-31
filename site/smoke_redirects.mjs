import assert from 'node:assert/strict';

export async function runOriginRedirectSmoke({
  worker,
  origin,
  assetsEnv,
  redirects,
  directoryRoutes,
  assertSecurityHeaders,
  withExpectedSearch
}) {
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
        assertSecurityHeaders(res, `GET ${fromUrl}`, { expectHsts });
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
