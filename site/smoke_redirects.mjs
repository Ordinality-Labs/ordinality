import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { gzipSync } from 'node:zlib';
import { createCspResolver, createHandler, normalizeBillingOrigin } from './handler.mjs';

const EXPECTED_HSTS = 'max-age=31536000; includeSubDomains';
const EXPECTED_PERMISSIONS_POLICY = 'camera=(), microphone=(), geolocation=(), payment=(), usb=()';

export function isWorkbenchPath(rawPath) {
  const pathname = rawPath.split('?', 1)[0];
  return pathname === '/workbench' || pathname.startsWith('/workbench/');
}

export function isBillingPath(rawPath) {
  const pathname = rawPath.split('?', 1)[0];
  return (
    pathname === '/pricing' ||
    pathname.startsWith('/pricing/') ||
    pathname === '/portal' ||
    pathname.startsWith('/portal/')
  );
}

export function createSecurityHeaderAssertions(cspHashes, billingOrigin = '') {
  const normalizedBillingOrigin = normalizeBillingOrigin(billingOrigin);
  const buildCsp = (styleHash, connectSrc = "'self'") =>
    `default-src 'self'; script-src 'self' ${cspHashes.scriptHash}; style-src 'self' ${styleHash}; img-src 'self'; font-src 'self'; connect-src ${connectSrc}; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'`;
  const workbenchStyleSrc = cspHashes.workbenchStyleHash ? `'self' ${cspHashes.workbenchStyleHash}` : "'self'";
  const workbenchCsp = `default-src 'self'; script-src 'self'; style-src ${workbenchStyleSrc}; img-src 'self'; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'`;
  const defaultCsp = buildCsp(cspHashes.styleHash);
  const billingConnectSrc = normalizedBillingOrigin ? `'self' ${normalizedBillingOrigin}` : "'self'";
  const billingCsp = buildCsp(cspHashes.billingStyleHash || cspHashes.styleHash, billingConnectSrc);
  const routeCsps = new Map(
    Object.entries(cspHashes.routeStyleHashes ?? {}).map(([routePath, hash]) => [routePath, buildCsp(hash)])
  );
  return function assertSecurityHeaders(res, label, { workbench = false, billing = false, route = '', expectHsts = true } = {}) {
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
    const expectedCsp = workbench ? workbenchCsp : billing ? billingCsp : (routeCsps.get(route) ?? defaultCsp);
    assert.equal(
      csp,
      expectedCsp,
      `${label}: expected Content-Security-Policy: ${expectedCsp}`
    );
    assert.ok(csp.includes("script-src 'self'"), `${label}: CSP must enforce script-src 'self'`);
    assert.ok(!csp.includes("'unsafe-eval'"), `${label}: CSP must not allow 'unsafe-eval'`);
    if (billing && !workbench && normalizedBillingOrigin) {
      assert.ok(
        csp.includes(`connect-src 'self' ${normalizedBillingOrigin};`),
        `${label}: billing CSP must allowlist ${normalizedBillingOrigin}`
      );
    } else {
      assert.ok(
        csp.includes("connect-src 'self';"),
        `${label}: CSP must keep connect-src 'self' when live billing is disabled`
      );
    }
    assert.ok(!csp.includes("'unsafe-inline'"), `${label}: CSP must not allow 'unsafe-inline'`);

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
  for (const lookalikePath of ['/workbench-not-a-route', '/pricing-not-a-route', '/portal-not-a-route']) {
    const prefixLookalikeRes = await worker.fetch(new Request(`${origin}${lookalikePath}`, { method: 'GET' }), assetsEnv);
    assert.equal(prefixLookalikeRes.status, 404, `GET ${lookalikePath}: expected 404`);
    assertSecurityHeaders(prefixLookalikeRes, `GET ${lookalikePath}`, { workbench: false, billing: false });
  }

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
  assert.equal(basePathRedirects.length, 41, `Expected 41 non-canonical path redirects, got ${basePathRedirects.length}`);

  let collapsedOriginPathRedirects = 0;
  for (const nonCanonicalOrigin of nonCanonicalOrigins) {
    const expectHsts = nonCanonicalOrigin.startsWith('https://');
    for (const [fromPath, toPath] of basePathRedirects) {
      for (const search of ['', '?ref=smoke']) {
        const fromUrl = `${nonCanonicalOrigin}${fromPath}${search}`;
        const expectedLocation = `${origin}${withExpectedSearch(toPath, search)}`;
        const res = await worker.fetch(new Request(fromUrl, { method: 'GET' }), assetsEnv);
        assert.equal(res.status, 308, `GET ${fromUrl}: expected single-hop 308 redirect`);
        assertSecurityHeaders(res, `GET ${fromUrl}`, {
          workbench: isWorkbenchPath(fromPath),
          billing: isBillingPath(fromPath),
          expectHsts
        });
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
    123,
    `Expected 123 non-canonical origin+path combinations, verified ${collapsedOriginPathRedirects}`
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
    assertSecurityHeaders(excludedRes, `GET ${excludedPath}`, { workbench: false });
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

  for (const notFoundPath of [
    '/no-such-route',
    '/404.html',
    '/missing/index.html',
    '/pricing/nonexistent',
    '/portal/nonexistent',
    '/workbench/nonexistent',
  ]) {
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
  const statusCatBtns = doc.querySelectorAll('#status-capability-filter [data-status-cat]');
  const capabilityRows = doc.querySelectorAll('.availability tbody tr[data-status-category]');
  const statusCountEl = doc.getElementById('status-capability-count');
  const platformBtns = doc.querySelectorAll('[data-status-platform]');
  const profileBtns = doc.querySelectorAll('[data-status-profile]');
  const caveats = doc.querySelectorAll('.limitations dl div[data-caveat-id]');
  const summary = doc.getElementById('status-readiness-summary');

  assert.equal(probeBtns.length, 10, '/status/ must expose 10 capability probe buttons');
  assert.equal(statusCatBtns.length, 4, '/status/ must expose 4 capability category filter buttons');
  assert.equal(capabilityRows.length, 10, '/status/ must expose 10 categorized capability rows');
  assert.equal(platformBtns.length, 3, '/status/ must expose 3 platform buttons');
  assert.equal(profileBtns.length, 2, '/status/ must expose 2 signature profile buttons');
  assert.equal(caveats.length, 6, '/status/ must preserve all 6 limitation caveats');

  // Verify capability category filter strip
  const companionCatBtn = statusCatBtns.find(b => b.dataset.statusCat === 'companion');
  companionCatBtn.click();
  assert.equal(companionCatBtn.getAttribute('aria-pressed'), 'true');
  assert.equal(capabilityRows.filter(r => !r.hidden).length, 5, 'Companion tools filter must show 5 rows');
  assert.match(statusCountEl.textContent, /Showing 5 of 10/);
  statusCatBtns[0].click();
  assert.equal(capabilityRows.filter(r => !r.hidden).length, 10, 'All filter must restore all 10 rows');

  // Verify row 5 is bound to pqvcs-sign (not ord verify)
  assert.equal(probeBtns[4].dataset.probeCmd, 'pqvcs-sign', 'Row 5 must bind to dedicated pqvcs-sign fixture');

  const jsonDefaultCmds = new Set(['git-mapping', 'pqvcs-sign', 'ord-tui', 'ord-mcp', 'editors-vscode', 'editors-neovim']);
  const validCliBinaryRe = /^(?:ord|ord-tui|ord-mcp|pqvcs-sign)\b/;
  for (const btn of probeBtns) {
    const cmdId = btn.dataset.probeCmd;
    const panel = doc.getElementById(btn.getAttribute('aria-controls'));
    assert.ok(panel, `Missing probe panel for ${cmdId}`);
    assert.equal(panel.hidden, true);
    const copyBtn = panel.querySelector('.copy');
    assert.ok(copyBtn && copyBtn.hidden === false, `Probe ${cmdId} must expose a revealed Copy button`);
    const cmdEl = panel.querySelector('.probe-cmd');
    assert.ok(cmdEl, `Probe ${cmdId} must render a .probe-cmd element`);
    const probeCli = (btn.dataset.probeCli || '').trim();
    const renderedCmd = cmdEl.textContent.trim();
    assert.equal(probeCli, renderedCmd, `Probe ${cmdId} data-probe-cli must match rendered .probe-cmd text`);
    if (cmdId === 'docs-prototypes') {
      assert.equal(renderedCmd, '/workbench/#working-copy', 'docs-prototypes probe must render /workbench/#working-copy');
      assert.ok(!renderedCmd.startsWith('open '), 'docs-prototypes probe must not start with open ');
      assert.ok(cmdEl.classList.contains('probe-cmd-route'), 'docs-prototypes probe must carry probe-cmd-route class');
      assert.equal(copyBtn.getAttribute('aria-label'), 'Copy workbench route', 'docs-prototypes Copy button must use workbench route aria-label');
    } else {
      assert.ok(!cmdEl.classList.contains('probe-cmd-route'), `CLI probe ${cmdId} must not carry probe-cmd-route class`);
      assert.match(renderedCmd, validCliBinaryRe, `CLI probe ${cmdId} must start with a valid CLI binary (got: ${renderedCmd})`);
    }
    btn.click();
    assert.equal(panel.hidden, false, `Probe ${cmdId} should expand on click`);
    assert.equal(btn.getAttribute('aria-expanded'), 'true');
    const textPre = panel.querySelector('[data-probe-text]');
    const jsonPre = panel.querySelector('[data-probe-json]');
    const jsonBtn = panel.querySelector('[data-format="json"]');
    const live = panel.querySelector('.probe-live');
    assert.ok(textPre.textContent.length > 0);
    const expectedSchemas = {
      'pqvcs-sign': /"schema": "ordinality\.sign\.v1"/,
      'ord-tui': /"schema": "ordinality\.tui\.v1"/,
      'ord-mcp': /"schema": "ordinality\.mcp\.v1"/,
    };
    const expectedSchemaRe = expectedSchemas[cmdId] || /"schema": "ordinality\.cli\.v1"/;
    assert.match(jsonPre.textContent, expectedSchemaRe);
    if (cmdId === 'ord-tui' || cmdId === 'ord-mcp') {
      assert.match(jsonPre.textContent, /"command": "version"/);
      assert.equal(textPre.textContent.trim(), `${cmdId} 0.1.0`);
    } else if (cmdId === 'editors-vscode' || cmdId === 'editors-neovim') {
      assert.match(jsonPre.textContent, /"command": "status"/);
    }
    const expectJson = jsonDefaultCmds.has(cmdId);
    assert.equal(
      jsonBtn.getAttribute('aria-pressed'),
      String(expectJson),
      `Probe ${cmdId} JSON button should have aria-pressed=${expectJson}`
    );
    assert.equal(jsonPre.hidden, !expectJson, `Probe ${cmdId} JSON pane visibility mismatch`);
    assert.equal(textPre.hidden, expectJson, `Probe ${cmdId} Text pane visibility mismatch`);
    assert.ok(live && live.textContent.length > 0, `Probe ${cmdId} must announce status in .probe-live`);
  }

  // Select Strict ML-DSA-87 and verify compliance and agent-sandbox caveats are highlighted while all 6 stay visible
  const strictBtn = profileBtns.find(b => b.dataset.statusProfile === 'strict');
  strictBtn.click();
  const complianceCaveat = caveats.find(c => c.dataset.caveatId === 'compliance');
  const sandboxCaveat = caveats.find(c => c.dataset.caveatId === 'agent-sandbox');
  assert.ok(complianceCaveat.classList.contains('is-highlighted'), 'Strict ML-DSA-87 must highlight compliance caveat');
  assert.ok(sandboxCaveat.classList.contains('is-highlighted'), 'Platform selection must highlight agent-sandbox caveat');
  assert.match(summary.textContent, /Strict ML-DSA-87/);
  for (const item of caveats) {
    assert.equal(item.hidden, false, 'All 6 FAQ limitations must stay visible');
  }
}

export function assertWorkbenchColdLoadBudget({
  workbenchHtml,
  bodiesByRoute,
  budgetBytes = 102_400
}) {
  assert.ok(typeof workbenchHtml === 'string' && workbenchHtml.length > 0, 'Missing /workbench/ HTML for cold-load budget check');
  const discoveredRefs = new Set([
    ...[...workbenchHtml.matchAll(/<script\b[^>]*\bsrc="(\/(?:assets|workbench)\/[^"]+)"/gi)].map(m => m[1]),
    ...[...workbenchHtml.matchAll(/<link\b[^>]*\brel="stylesheet"[^>]*\bhref="(\/(?:assets|workbench)\/[^"]+)"/gi)].map(m => m[1]),
    ...[...workbenchHtml.matchAll(/<(?:img|link\b[^>]*rel="icon")[^>]*\b(?:src|href)="(\/(?:assets|workbench)\/[^"]+)"/gi)].map(m => m[1])
  ]);
  assert.ok(
    [...discoveredRefs].some(ref => /^\/assets\/ordinality-icon\.[0-9a-f]{16}\.svg$/.test(ref)),
    `Expected /workbench/ cold-load assets to include fingerprinted /assets/ordinality-icon.<hash>.svg (found: ${[...discoveredRefs].join(', ')})`
  );
  const entries = ['/workbench/', ...[...discoveredRefs].sort()];
  const breakdown = entries.map(routePath => {
    const bytes = bodiesByRoute.get(routePath);
    assert.ok(bytes, `Missing response body for ${routePath}`);
    const gzipBytes = gzipSync(bytes, { level: 6 }).byteLength;
    return { routePath, gzipBytes };
  });
  const totalBytes = breakdown.reduce((sum, item) => sum + item.gzipBytes, 0);
  const breakdownStr = breakdown.map(({ routePath, gzipBytes }) => `${routePath}=${gzipBytes}B`).join(', ');
  assert.ok(
    totalBytes <= budgetBytes,
    `/workbench/ cold-load gzip (level 6) transfer size ${totalBytes}B exceeds ${budgetBytes}B (100 KB) budget (${breakdownStr})`
  );
  return { totalBytes, budgetBytes, breakdownStr };
}

export function assertMarketingPageWeightBudget({
  htmlByRoute,
  bodiesByRoute,
  budgetBytes = 153_600
}) {
  const targetRoutes = ['/', '/how-it-works/', '/try/', '/docs/', '/status/'];
  const entries = targetRoutes.map(route => {
    const html = htmlByRoute.get(route);
    const htmlBytes = bodiesByRoute.get(route)?.byteLength ?? 0;
    assert.ok(html && htmlBytes > 0, `Missing HTML body for ${route}`);
    const refs = new Set([
      ...[...html.matchAll(/<script\b[^>]*\bsrc="(\/assets\/[^"]+)"/gi)].map(m => m[1]),
      ...[...html.matchAll(/<(?:img|link\b[^>]*rel="icon")[^>]*\b(?:src|href)="(\/assets\/[^"]+)"/gi)].map(m => m[1])
    ]);
    let assetBytes = 0;
    for (const ref of refs) {
      const buf = bodiesByRoute.get(ref);
      assert.ok(buf, `Missing asset body for ${ref} referenced by ${route}`);
      assetBytes += buf.byteLength;
    }
    return { route, totalBytes: htmlBytes + assetBytes };
  });
  const sorted = [...entries].sort((a, b) => a.totalBytes - b.totalBytes);
  const medianBytes = sorted[Math.floor(sorted.length / 2)].totalBytes;
  const breakdownStr = entries.map(({ route, totalBytes }) => `${route}=${(totalBytes / 1024).toFixed(1)}KiB`).join(', ');
  assert.ok(
    medianBytes <= budgetBytes,
    `Median uncompressed marketing page weight ${medianBytes}B (${(medianBytes / 1024).toFixed(1)}KiB) exceeds ${budgetBytes}B (150 KiB) budget (${breakdownStr})`
  );
  return { medianBytes, budgetBytes, breakdownStr };
}

export function assertMarketingHtmlAssets({ html, path, isBilling, hasSiteJs, hasCliFixtures, cspHashes }) {
  const inlineStyleMatch = html.match(/<style>([\s\S]+?)<\/style>/);
  assert.ok(inlineStyleMatch, `GET ${path}: missing inline <style> block`);
  const expectedStyleHash = isBilling
    ? cspHashes.billingStyleHash
    : (cspHashes.routeStyleHashes?.[path] || cspHashes.styleHash);
  assert.equal(
    `'sha256-${createHash('sha256').update(inlineStyleMatch[1]).digest('base64')}'`,
    expectedStyleHash,
    `GET ${path}: inline <style> SHA-256 hash must match CSP style hash`
  );
  const inlineScriptMatch = html.match(/<script>([\s\S]+?)<\/script>/);
  assert.ok(inlineScriptMatch, `GET ${path}: missing inline <script> block`);
  assert.equal(
    `'sha256-${createHash('sha256').update(inlineScriptMatch[1]).digest('base64')}'`,
    cspHashes.scriptHash,
    `GET ${path}: inline <script> SHA-256 hash must match CSP scriptHash`
  );
  assert.ok(
    !/href="\/assets\/(?:tokens|control-states|site)(?:\.[0-9a-f]{16})?\.css"/.test(html),
    `GET ${path}: unexpected external stylesheet link`
  );
  assert.ok(
    !html.includes('@import "./control-states.css"'),
    `GET ${path}: unexpected @import "./control-states.css" in inline <style>`
  );
  const checks = [
    [hasSiteJs, /<script defer src="\/assets\/site\.[0-9a-f]{16}\.js"><\/script>/, /\/assets\/site(?:\.[0-9a-f]{16})?\.js/, '/assets/site.js'],
    [path === '/how-it-works/', /<script defer src="\/assets\/site-workflow\.[0-9a-f]{16}\.js"><\/script>/, /\/assets\/site-workflow(?:\.[0-9a-f]{16})?\.js/, '/assets/site-workflow.js'],
    [path === '/docs/', /<script defer src="\/assets\/site-docs\.[0-9a-f]{16}\.js"><\/script>/, /\/assets\/site-docs(?:\.[0-9a-f]{16})?\.js/, '/assets/site-docs.js'],
    [path === '/status/', /<script defer src="\/assets\/site-status\.[0-9a-f]{16}\.js"><\/script>/, /\/assets\/site-status(?:\.[0-9a-f]{16})?\.js/, '/assets/site-status.js'],
    [isBilling, /<script defer src="\/assets\/site-billing\.[0-9a-f]{16}\.js"><\/script>/, /\/assets\/site-billing(?:\.[0-9a-f]{16})?\.js/, '/assets/site-billing.js']
  ];
  for (const [expected, presentRe, anyRe, label] of checks) {
    if (expected) {
      assert.match(html, presentRe, `GET ${path}: expected fingerprinted ${label} script tag`);
    } else {
      assert.ok(!anyRe.test(html), `GET ${path}: unexpected ${label} reference`);
    }
  }
  const lazyTryChecks = [
    [hasCliFixtures, /data-fixtures-src="\/assets\/site-cli-fixtures\.[0-9a-f]{16}\.js"/, /<script\b[^>]*src="\/assets\/site-cli-fixtures(?:\.[0-9a-f]{16})?\.js"/, /\/assets\/site-cli-fixtures(?:\.[0-9a-f]{16})?\.js/, '/assets/site-cli-fixtures.js'],
    [path === '/try/', /data-try-src="\/assets\/site-try\.[0-9a-f]{16}\.js"/, /<script\b[^>]*src="\/assets\/site-try(?:\.[0-9a-f]{16})?\.js"/, /\/assets\/site-try(?:\.[0-9a-f]{16})?\.js/, '/assets/site-try.js']
  ];
  for (const [expected, attrRe, eagerScriptRe, anyRe, label] of lazyTryChecks) {
    if (expected) {
      assert.match(html, attrRe, `GET ${path}: expected fingerprinted lazy ${label} data attribute`);
      assert.ok(!eagerScriptRe.test(html), `GET ${path}: must not emit eager <script> tag for ${label}`);
    } else {
      assert.ok(!anyRe.test(html), `GET ${path}: unexpected ${label} reference`);
    }
  }
}

export async function runDocsSandboxSmoke({ loadPageIntoVm, MiniEvent, docsHtml, siteJs }) {
  const doc = loadPageIntoVm(docsHtml, siteJs);
  const filterInput = doc.getElementById('docs-filter-input');
  const catBtns = doc.querySelectorAll('#docs-quick-filter [data-docs-cat]');
  const sections = doc.querySelectorAll('.paper.directory > section[data-docs-category]');
  const cards = doc.querySelectorAll('.fixture-card[data-fixture-cmd]');

  assert.ok(filterInput, '/docs/ must expose #docs-filter-input');
  assert.equal(catBtns.length, 5, '/docs/ must expose 5 category filter buttons');
  assert.equal(sections.length, 7, '/docs/ must expose 7 categorized sections');
  assert.equal(cards.length, 6, '/docs/ must expose 6 runnable fixture cards');

  // Category filter: Workbench Views hides non-workbench sections and surfaces #workbench-views
  const wbBtn = catBtns.find(b => b.dataset.docsCat === 'workbench');
  const cliBtn = catBtns.find(b => b.dataset.docsCat === 'cli');
  const filterStatus = doc.getElementById('docs-filter-status');
  const resetBtn = doc.getElementById('docs-filter-reset');
  const wbJumpLink = doc.querySelector('.docs-workbench-jump');
  assert.ok(wbJumpLink, '/docs/ must expose .docs-workbench-jump');

  wbBtn.click();
  assert.equal(doc.getElementById('history').hidden, true, 'Workbench Views filter should hide #history');
  assert.equal(doc.getElementById('workbench-views').hidden, false, 'Workbench Views filter should show #workbench-views');

  // Filterable 12-view launch grid inside #workbench-views
  const wbViewCatBtns = doc.querySelectorAll('#wb-views-filter [data-wb-cat]');
  const wbViewItems = doc.querySelectorAll('#workbench-views .wb-view-grid li[data-wb-category]');
  const wbViewStatus = doc.getElementById('wb-views-status');
  assert.equal(wbViewCatBtns.length, 4, '#workbench-views must expose 4 category filter buttons');
  assert.equal(wbViewItems.length, 12, '#workbench-views must expose all 12 workbench view cards');
  const proofsCatBtn = wbViewCatBtns.find(b => b.dataset.wbCat === 'proofs');
  const changesCatBtn = wbViewCatBtns.find(b => b.dataset.wbCat === 'changes');
  proofsCatBtn.click();
  assert.equal(proofsCatBtn.getAttribute('aria-pressed'), 'true');
  assert.equal(wbViewItems.filter(item => !item.hidden).length, 3, 'Proofs & Trust filter must show 3 views');
  assert.match(wbViewStatus.textContent, /Showing 3 of 12 views/);
  assert.equal(filterStatus.textContent, 'Showing 3 links across 1 section.', 'Docs status must reflect active Workbench sub-filter');

  // Switching #docs-quick-filter while a Workbench pill is active preserves the pill and syncs counters
  cliBtn.click();
  assert.equal(doc.getElementById('workbench-views').hidden, true, 'CLI filter should hide #workbench-views');
  wbBtn.click();
  assert.equal(doc.getElementById('workbench-views').hidden, false, 'Returning to Workbench should show #workbench-views');
  assert.equal(proofsCatBtn.getAttribute('aria-pressed'), 'true', 'Workbench pill aria-pressed must persist across category switches');
  assert.equal(wbViewItems.filter(item => !item.hidden).length, 3, 'Returning to Workbench must preserve active Proofs & Trust filter');
  assert.equal(wbViewStatus.textContent, 'Showing 3 of 12 views');
  assert.equal(filterStatus.textContent, 'Showing 3 links across 1 section.');

  // Clicking .docs-workbench-jump under cli resets category to all and reveals #workbench-views
  cliBtn.click();
  assert.equal(doc.getElementById('workbench-views').hidden, true);
  wbJumpLink.click();
  assert.equal(doc.getElementById('workbench-views').hidden, false, '.docs-workbench-jump under cli must reveal #workbench-views');
  assert.equal(catBtns[0].getAttribute('aria-pressed'), 'true', '.docs-workbench-jump must reset category pill to All');
  assert.equal(cliBtn.getAttribute('aria-pressed'), 'false');
  assert.equal(wbViewItems.filter(item => !item.hidden).length, 3, '.docs-workbench-jump must preserve active Workbench pill');

  // Combining #docs-filter-input with #wb-views-filter (matching, empty intersection, and intro match)
  filterInput.value = 'key-trust-blame';
  filterInput.dispatchEvent(new MiniEvent('input'));
  assert.equal(doc.getElementById('workbench-views').hidden, false, 'Query key-trust-blame should show #workbench-views');
  assert.equal(doc.getElementById('git').hidden, true, 'Query key-trust-blame should hide unrelated #git section');
  assert.equal(wbViewItems.filter(item => !item.hidden).length, 1, 'Proofs + key-trust-blame must intersect to 1 view');
  assert.equal(wbViewStatus.textContent, 'Showing 1 of 12 views');
  assert.equal(filterStatus.textContent, 'Showing 1 link across 1 section.');

  changesCatBtn.click();
  assert.equal(wbViewItems.filter(item => !item.hidden).length, 0, 'Changes + key-trust-blame must produce empty intersection');
  assert.equal(wbViewStatus.textContent, 'Showing 0 of 12 views', 'Empty intersection must report 0 of 12 views');
  assert.equal(resetBtn.hidden, false, 'Empty intersection must keep #docs-filter-reset visible');
  assert.match(filterStatus.textContent, /No matching links for "key-trust-blame"/);

  // Intro-text query must preserve activeWbCat instead of bypassing the active sub-filter pill
  proofsCatBtn.click();
  filterInput.value = 'no daemon or server';
  filterInput.dispatchEvent(new MiniEvent('input'));
  assert.equal(wbViewItems.filter(item => !item.hidden).length, 3, 'Workbench intro match must preserve active Proofs & Trust pill');
  assert.equal(wbViewStatus.textContent, 'Showing 3 of 12 views');

  // Clicking .docs-workbench-jump when query hides #workbench-views clears query and reveals #workbench-views
  filterInput.value = 'pqvcs-sign';
  filterInput.dispatchEvent(new MiniEvent('input'));
  assert.equal(doc.getElementById('workbench-views').hidden, true, 'Unrelated query should hide #workbench-views');
  wbJumpLink.click();
  assert.equal(filterInput.value, '', '.docs-workbench-jump must clear query when it hides #workbench-views');
  assert.equal(doc.getElementById('workbench-views').hidden, false, '.docs-workbench-jump must reveal #workbench-views after clearing query');

  // Clicking #docs-filter-reset resets activeCat, activeWbCat, query, aria-pressed, and status text
  wbBtn.click();
  resetBtn.click();
  assert.equal(doc.getElementById('history').hidden, false, 'Reset must restore #history');
  assert.equal(catBtns[0].getAttribute('aria-pressed'), 'true', 'Reset must press All docs category');
  assert.equal(wbViewCatBtns[0].getAttribute('aria-pressed'), 'true', 'Reset must press All (12) workbench pill');
  assert.equal(proofsCatBtn.getAttribute('aria-pressed'), 'false', 'Reset must unpress Proofs & Trust pill');
  assert.equal(wbViewItems.filter(item => !item.hidden).length, 12, 'Reset must restore all 12 workbench views');
  assert.equal(wbViewStatus.textContent, '12 views', 'Reset must restore 12 views status text');
  assert.equal(resetBtn.hidden, true, 'Reset must hide #docs-filter-reset when unfiltered');

  // Run all 6 fixture cards and verify default format (--json -> JSON), live status, and format toggling
  for (const [cmdId, expectedDiff, expectedCmd, expectedDefaultFormat] of [
    ['who', /Try line chart/, /"command": "who"/, 'text'],
    ['proof-verify', /proof accepted/, /"command": "proof verify"/, 'text'],
    ['pqvcs-sign', /verified ord-v0\.1\.0/, /"schema": "ordinality\.sign\.v1"/, 'json'],
    ['config', /hash = sha384/, /"command": "config list"/, 'json'],
    ['git-mapping', /sha384:/, /"command": "git mapping"/, 'json'],
    ['ord-mcp', /^ord-mcp 0\.1\.0$/, /"schema": "ordinality\.mcp\.v1"[\s\S]*"command": "version"/, 'json']
  ]) {
    const card = cards.find(c => c.dataset.fixtureCmd === cmdId);
    assert.ok(card, `/docs/ missing fixture card for ${cmdId}`);
    const copyBtn = card.querySelector('.copy');
    const runBtn = card.querySelector('[data-fixture-run]');
    const textBtn = card.querySelector('[data-format="text"]');
    const jsonBtn = card.querySelector('[data-format="json"]');
    const output = card.querySelector('[data-fixture-output]');
    const textPre = card.querySelector('[data-fixture-text]');
    const jsonPre = card.querySelector('[data-fixture-json]');
    const live = card.querySelector('.fixture-live');

    assert.equal(jsonBtn.getAttribute('aria-pressed'), String(expectedDefaultFormat === 'json'), `/docs/ ${cmdId} JSON button should initialize with aria-pressed=${expectedDefaultFormat === 'json'}`);
    assert.equal(textBtn.getAttribute('aria-pressed'), String(expectedDefaultFormat === 'text'), `/docs/ ${cmdId} Text button should initialize with aria-pressed=${expectedDefaultFormat === 'text'}`);

    assert.equal(copyBtn.hidden, false, `/docs/ ${cmdId} Copy button should be revealed`);
    copyBtn.click();
    await new Promise(resolve => setImmediate(resolve));
    assert.equal(live.textContent, 'Copied to clipboard.', `/docs/ ${cmdId} Copy must announce via aria-live`);

    assert.equal(output.hidden, true, `/docs/ ${cmdId} output should start hidden`);
    runBtn.click();
    assert.equal(output.hidden, false, `/docs/ ${cmdId} output should open after Run fixture`);
    assert.equal(textPre.hidden, expectedDefaultFormat !== 'text', `/docs/ ${cmdId} text visibility should match default format ${expectedDefaultFormat}`);
    assert.equal(jsonPre.hidden, expectedDefaultFormat !== 'json', `/docs/ ${cmdId} JSON visibility should match default format ${expectedDefaultFormat}`);
    assert.match(textPre.textContent, expectedDiff);
    assert.match(jsonPre.textContent, expectedCmd);
    assert.match(live.textContent, new RegExp(`Loaded ${expectedDefaultFormat.toUpperCase()} output`), `/docs/ ${cmdId} must announce run status in .fixture-live`);

    const altBtn = expectedDefaultFormat === 'json' ? textBtn : jsonBtn;
    altBtn.click();
    assert.equal(jsonPre.hidden, expectedDefaultFormat === 'json', `/docs/ ${cmdId} toggling format must switch JSON visibility`);
    assert.equal(textPre.hidden, expectedDefaultFormat === 'text', `/docs/ ${cmdId} toggling format must switch Text visibility`);
  }
}

export async function runHandlerHardeningSmoke({ worker, origin, cspHashes, assertSecurityHeaders }) {
  for (const [raw, expected] of [
    ['', ''],
    ['   \t\n ', ''],
    ['https://billing.ordinality.dev', 'https://billing.ordinality.dev'],
    ['https://billing.ordinality.dev/', 'https://billing.ordinality.dev'],
    ['https://billing.ordinality.dev:8443', 'https://billing.ordinality.dev:8443'],
    ['https://billing.ordinality.dev:8443/', 'https://billing.ordinality.dev:8443'],
  ]) {
    assert.equal(normalizeBillingOrigin(raw), expected, `normalizeBillingOrigin(${JSON.stringify(raw)})`);
  }

  const invalidOrigins = [
    "https://billing.ordinality.dev; script-src 'unsafe-inline'",
    "https://billing.ordinality.dev 'unsafe-inline'",
    'https://billing.ordinality.dev\nX-Injected: 1',
    'http://billing.ordinality.dev',
    'javascript:alert(1)',
    'https://user:pass@billing.ordinality.dev',
    'https://billing.ordinality.dev/api',
    'https://billing.ordinality.dev//',
    'https://billing.ordinality.dev?foo=1',
    'https://billing.ordinality.dev#frag',
    'https://billing.ordinality.dev?',
    'https://billing.ordinality.dev#',
    ' https://billing.ordinality.dev',
    'https://billing.ordinality.dev ',
    'https://BILLING.ORDINALITY.DEV',
    'https://billing.ordinality.dev:443',
  ];
  for (const badOrigin of invalidOrigins) {
    assert.throws(
      () => normalizeBillingOrigin(badOrigin),
      Error,
      `normalizeBillingOrigin must reject ${JSON.stringify(badOrigin)}`
    );
    assert.throws(
      () => createCspResolver(cspHashes, badOrigin),
      Error,
      `createCspResolver must reject invalid billingOrigin ${JSON.stringify(badOrigin)}`
    );
    assert.throws(
      () => createHandler({}, cspHashes, {}, badOrigin),
      Error,
      `createHandler must reject invalid billingOrigin ${JSON.stringify(badOrigin)}`
    );
  }

  const liveBillingHandler = createHandler(
    {
      '/': ['text/html; charset=utf-8', 2, '0123456789abcdef', false],
      '/pricing/': ['text/html; charset=utf-8', 2, '0123456789abcdef', false],
      '/portal/': ['text/html; charset=utf-8', 2, '0123456789abcdef', false],
      '/404.html': ['text/html; charset=utf-8', 2, '0123456789abcdef', false],
    },
    cspHashes,
    {},
    'https://billing.ordinality.dev:8443/'
  );
  const assertLiveBillingHeaders = createSecurityHeaderAssertions(cspHashes, 'https://billing.ordinality.dev:8443/');
  const okAssetsEnv = { ASSETS: { fetch: async () => new Response('ok', { status: 200 }) } };
  for (const billingRoute of ['/pricing/', '/portal/']) {
    const res = await liveBillingHandler.fetch(new Request(`${origin}${billingRoute}`, { method: 'GET' }), okAssetsEnv);
    assert.equal(res.status, 200, `GET ${billingRoute} with explicit billingOrigin: expected 200`);
    assertLiveBillingHeaders(res, `GET ${billingRoute} explicit billingOrigin`, { billing: true });
  }

  const assertFailClosed503 = async (res, label, { method, workbench = false, billing = false, route = '', expectHsts = true }) => {
    assert.equal(res.status, 503, `${label}: expected 503`);
    assertSecurityHeaders(res, label, { workbench, billing, route, expectHsts });
    assert.equal(res.headers.get('Content-Type'), 'text/plain; charset=utf-8', `${label}: expected text/plain; charset=utf-8`);
    assert.equal(res.headers.get('Cache-Control'), 'no-store', `${label}: expected Cache-Control: no-store`);
    assert.equal(res.headers.get('X-Robots-Tag'), 'noindex', `${label}: expected X-Robots-Tag: noindex`);
    assert.equal(res.headers.get('ETag'), null, `${label}: must delete ETag on 503`);
    assert.equal(res.headers.get('Content-Length'), null, `${label}: must delete Content-Length on 503`);
    const body = await res.text();
    assert.equal(body, method === 'HEAD' ? '' : 'Service Unavailable', `${label}: unexpected 503 body`);
  };

  const failureCases = [
    ['missing env', undefined, ['GET', 'HEAD']],
    ['missing env.ASSETS', {}, ['GET', 'HEAD']],
    ['invalid env.ASSETS.fetch', { ASSETS: {} }, ['GET', 'HEAD']],
    ['rejected env.ASSETS.fetch', { ASSETS: { fetch: async () => { throw new Error('asset backend down'); } } }, ['GET']],
    ['HTTP 503 env.ASSETS.fetch', { ASSETS: { fetch: async () => new Response('upstream 503', { status: 503 }) } }, ['GET']],
  ];

  const probeRoutes = [
    { path: '/', route: '/', workbench: false, billing: false },
    { path: '/pricing/', route: '/pricing/', workbench: false, billing: true },
    { path: '/workbench/', route: '/workbench/', workbench: true, billing: false },
    { path: '/no-such-route', route: '', workbench: false, billing: false },
    { path: '/pricing/no-such-route', route: '', workbench: false, billing: false },
    { path: '/workbench/no-such-route', route: '', workbench: false, billing: false },
    { path: '/404.html', route: '', workbench: false, billing: false },
  ];

  for (const [caseName, badEnv, methods] of failureCases) {
    for (const method of methods) {
      for (const { path, route, workbench, billing } of probeRoutes) {
        for (const [baseOrigin, expectHsts] of [[origin, true], ['http://localhost', false]]) {
          const res = await worker.fetch(new Request(`${baseOrigin}${path}`, { method }), badEnv);
          await assertFailClosed503(res, `${method} ${baseOrigin}${path} (${caseName})`, {
            method,
            workbench,
            billing,
            route,
            expectHsts
          });
        }
      }
    }
  }
}
