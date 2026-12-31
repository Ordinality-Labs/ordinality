import assert from 'node:assert/strict';
import { gzipSync } from 'node:zlib';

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
  assetRedirects,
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
    ...Object.entries(assetRedirects),
    ...directoryRoutes.filter(path => path !== '/').map(path => [path.slice(0, -1), path]),
    ...directoryRoutes.map(path => [`${path}index.html`, path]),
  ];
  assert.equal(basePathRedirects.length, 28, `Expected 28 non-canonical path redirects, got ${basePathRedirects.length}`);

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
    84,
    `Expected 84 non-canonical origin+path combinations, verified ${collapsedOriginPathRedirects}`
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

export async function runNotFoundAndExcludedSmoke({
  worker,
  origin,
  assetsEnv,
  removedWorkbenchAliases,
  assertSecurityHeaders,
  extractJsonLdBlocks
}) {
  for (const excludedPath of ['/workbench/tokens.css', '/workbench/app.js', ...removedWorkbenchAliases]) {
    const excludedRes = await worker.fetch(new Request(`${origin}${excludedPath}`, { method: 'GET' }), assetsEnv);
    assert.equal(excludedRes.status, 404, `GET ${excludedPath}: expected 404 (excluded from Worker asset map)`);
    assertSecurityHeaders(excludedRes, `GET ${excludedPath}`, { workbench: isWorkbenchPath(excludedPath) });
    assert.equal(
      excludedRes.headers.get('Cache-Control'),
      'no-store',
      `GET ${excludedPath}: expected Cache-Control: no-store`
    );
    assert.equal(
      excludedRes.headers.get('X-Robots-Tag'),
      'noindex',
      `GET ${excludedPath}: expected X-Robots-Tag: noindex`
    );
  }

  for (const notFoundPath of ['/no-such-route', '/404.html', '/missing/index.html']) {
    const notFoundRes = await worker.fetch(new Request(`${origin}${notFoundPath}`, { method: 'GET' }), assetsEnv);
    assert.equal(notFoundRes.status, 404, `GET ${notFoundPath}: expected 404`);
    assertSecurityHeaders(notFoundRes, `GET ${notFoundPath}`);
    assert.equal(notFoundRes.headers.get('ETag'), null, `GET ${notFoundPath}: must not emit ETag on 404`);
    assert.equal(
      notFoundRes.headers.get('Content-Type'),
      'text/html; charset=utf-8',
      `GET ${notFoundPath}: unexpected Content-Type`
    );
    assert.equal(
      notFoundRes.headers.get('Cache-Control'),
      'no-store',
      `GET ${notFoundPath}: expected Cache-Control: no-store`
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
    assert.match(notFoundHtml, /<style>[\s\S]+<\/style>/, `GET ${notFoundPath}: missing inline <style> block`);
    assert.ok(
      !/href="\/assets\/(?:tokens|control-states|site)(?:\.[0-9a-f]{16})?\.css"/.test(notFoundHtml),
      `GET ${notFoundPath}: unexpected external stylesheet link`
    );
    assert.ok(
      !notFoundHtml.includes('@import "./control-states.css"'),
      `GET ${notFoundPath}: unexpected @import "./control-states.css" in inline <style>`
    );
    assert.ok(
      !/\/assets\/site(?:\.[0-9a-f]{16})?\.js/.test(notFoundHtml),
      `GET ${notFoundPath}: unexpected /assets/site.js reference`
    );
    for (const recoveryHref of ['/', '/docs/', '/try/', '/workbench/']) {
      assert.ok(
        notFoundHtml.includes(`href="${recoveryHref}"`),
        `GET ${notFoundPath}: expected 404 HTML to contain link to ${recoveryHref}`
      );
    }
    assert.equal(
      extractJsonLdBlocks(notFoundHtml).length,
      0,
      `GET ${notFoundPath}: 404 response must not include JSON-LD script tags`
    );

    const notFoundWithInm = await worker.fetch(
      new Request(`${origin}${notFoundPath}`, { method: 'GET', headers: { 'If-None-Match': '*' } }),
      assetsEnv
    );
    assert.equal(notFoundWithInm.status, 404, `GET ${notFoundPath} with If-None-Match: * should remain 404`);

    const notFoundHeadRes = await worker.fetch(new Request(`${origin}${notFoundPath}`, { method: 'HEAD' }), assetsEnv);
    assert.equal(notFoundHeadRes.status, 404, `HEAD ${notFoundPath}: expected 404`);
    assertSecurityHeaders(notFoundHeadRes, `HEAD ${notFoundPath}`);
    assert.equal(
      notFoundHeadRes.headers.get('Cache-Control'),
      'no-store',
      `HEAD ${notFoundPath}: expected Cache-Control: no-store`
    );
    assert.equal(
      notFoundHeadRes.headers.get('X-Robots-Tag'),
      'noindex',
      `HEAD ${notFoundPath}: expected X-Robots-Tag: noindex`
    );
    const notFoundHeadBytes = new Uint8Array(await notFoundHeadRes.arrayBuffer());
    assert.equal(notFoundHeadBytes.byteLength, 0, `HEAD ${notFoundPath}: expected empty body`);
  }
}

export function runStatusSandboxSmoke(doc) {
  const probeBtns = doc.querySelectorAll('.capability-probe[data-probe-cmd]');
  const platformBtns = doc.querySelectorAll('[data-status-platform]');
  const profileBtns = doc.querySelectorAll('[data-status-profile]');
  const caveats = doc.querySelectorAll('.limitations dl div[data-caveat-id]');
  const summary = doc.getElementById('status-readiness-summary');

  assert.equal(probeBtns.length, 5, '/status/ must expose 5 capability probe buttons');
  assert.equal(platformBtns.length, 3, '/status/ must expose 3 platform buttons');
  assert.equal(profileBtns.length, 2, '/status/ must expose 2 signature profile buttons');
  assert.equal(caveats.length, 5, '/status/ must preserve all 5 limitation caveats');

  for (const btn of probeBtns) {
    const panel = doc.getElementById(btn.getAttribute('aria-controls'));
    assert.ok(panel, `Missing probe panel for ${btn.dataset.probeCmd}`);
    assert.equal(panel.hidden, true);
    btn.click();
    assert.equal(panel.hidden, false, `Probe ${btn.dataset.probeCmd} should expand on click`);
    assert.equal(btn.getAttribute('aria-expanded'), 'true');
    assert.ok(panel.querySelector('[data-probe-text]').textContent.length > 0);
    assert.match(panel.querySelector('[data-probe-json]').textContent, /"schema": "ordinality\.cli\.v1"/);
  }

  // Select Strict ML-DSA-87 and verify compliance caveat is highlighted while all 5 stay visible
  const strictBtn = profileBtns.find(b => b.dataset.statusProfile === 'strict');
  strictBtn.click();
  const complianceCaveat = caveats.find(c => c.dataset.caveatId === 'compliance');
  assert.ok(complianceCaveat.classList.contains('is-highlighted'), 'Strict ML-DSA-87 must highlight compliance caveat');
  assert.match(summary.textContent, /Strict ML-DSA-87/);
  for (const item of caveats) {
    assert.equal(item.hidden, false, 'All 5 FAQ limitations must stay visible');
  }
}

export function assertWorkbenchColdLoadBudget({
  bodiesByRoute,
  workbenchCoreCssPath,
  workbenchCoreJsPath,
  budgetBytes = 102_400
}) {
  const entries = [
    ['/workbench/', '/workbench/'],
    ['/workbench/workbench-core.css', workbenchCoreCssPath],
    ['/workbench/workbench-core.js', workbenchCoreJsPath]
  ];
  const breakdown = entries.map(([label, routePath]) => {
    const bytes = bodiesByRoute.get(routePath);
    assert.ok(bytes, `Missing response body for ${routePath}`);
    const gzipBytes = gzipSync(bytes, { level: 6 }).byteLength;
    return { routePath: label, gzipBytes };
  });
  const totalBytes = breakdown.reduce((sum, item) => sum + item.gzipBytes, 0);
  const breakdownStr = breakdown.map(({ routePath, gzipBytes }) => `${routePath}=${gzipBytes}B`).join(', ');
  assert.ok(
    totalBytes <= budgetBytes,
    `/workbench/ cold-load gzip (level 6) transfer size ${totalBytes}B exceeds ${budgetBytes}B (100 KB) budget (${breakdownStr})`
  );
  return { totalBytes, budgetBytes, breakdownStr };
}
