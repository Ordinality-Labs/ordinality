import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { gzipSync } from 'node:zlib';

const EXPECTED_HSTS = 'max-age=31536000; includeSubDomains';
const EXPECTED_PERMISSIONS_POLICY = 'camera=(), microphone=(), geolocation=(), payment=(), usb=()';
const WORKBENCH_CSP = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self'; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'";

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
  const normalizedBillingOrigin =
    typeof billingOrigin === 'string' ? billingOrigin.trim().replace(/\/+$/, '') : '';
  const buildCsp = (styleHash, connectSrc = "'self'") =>
    `default-src 'self'; script-src 'self' ${cspHashes.scriptHash}; style-src 'self' ${styleHash}; img-src 'self'; font-src 'self'; connect-src ${connectSrc}; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'`;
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
    const expectedCsp = workbench ? WORKBENCH_CSP : billing ? billingCsp : (routeCsps.get(route) ?? defaultCsp);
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
  assert.equal(basePathRedirects.length, 34, `Expected 34 non-canonical path redirects, got ${basePathRedirects.length}`);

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
    102,
    `Expected 102 non-canonical origin+path combinations, verified ${collapsedOriginPathRedirects}`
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
  const statusCatBtns = doc.querySelectorAll('#status-capability-filter [data-status-cat]');
  const capabilityRows = doc.querySelectorAll('.availability tbody tr[data-status-category]');
  const statusCountEl = doc.getElementById('status-capability-count');
  const platformBtns = doc.querySelectorAll('[data-status-platform]');
  const profileBtns = doc.querySelectorAll('[data-status-profile]');
  const caveats = doc.querySelectorAll('.limitations dl div[data-caveat-id]');
  const summary = doc.getElementById('status-readiness-summary');

  assert.equal(probeBtns.length, 9, '/status/ must expose 9 capability probe buttons');
  assert.equal(statusCatBtns.length, 4, '/status/ must expose 4 capability category filter buttons');
  assert.equal(capabilityRows.length, 9, '/status/ must expose 9 categorized capability rows');
  assert.equal(platformBtns.length, 3, '/status/ must expose 3 platform buttons');
  assert.equal(profileBtns.length, 2, '/status/ must expose 2 signature profile buttons');
  assert.equal(caveats.length, 5, '/status/ must preserve all 5 limitation caveats');

  // Verify capability category filter strip
  const companionCatBtn = statusCatBtns.find(b => b.dataset.statusCat === 'companion');
  companionCatBtn.click();
  assert.equal(companionCatBtn.getAttribute('aria-pressed'), 'true');
  assert.equal(capabilityRows.filter(r => !r.hidden).length, 4, 'Companion tools filter must show 4 rows');
  assert.match(statusCountEl.textContent, /Showing 4 of 9/);
  statusCatBtns[0].click();
  assert.equal(capabilityRows.filter(r => !r.hidden).length, 9, 'All filter must restore all 9 rows');

  // Verify row 5 is bound to pqvcs-sign (not ord verify)
  assert.equal(probeBtns[4].dataset.probeCmd, 'pqvcs-sign', 'Row 5 must bind to dedicated pqvcs-sign fixture');

  const jsonDefaultCmds = new Set(['git-mapping', 'pqvcs-sign', 'ord-tui', 'ord-mcp', 'editors-vscode']);
  for (const btn of probeBtns) {
    const cmdId = btn.dataset.probeCmd;
    const panel = doc.getElementById(btn.getAttribute('aria-controls'));
    assert.ok(panel, `Missing probe panel for ${cmdId}`);
    assert.equal(panel.hidden, true);
    const copyBtn = panel.querySelector('.copy');
    assert.ok(copyBtn && copyBtn.hidden === false, `Probe ${cmdId} must expose a revealed Copy button`);
    btn.click();
    assert.equal(panel.hidden, false, `Probe ${cmdId} should expand on click`);
    assert.equal(btn.getAttribute('aria-expanded'), 'true');
    const textPre = panel.querySelector('[data-probe-text]');
    const jsonPre = panel.querySelector('[data-probe-json]');
    const jsonBtn = panel.querySelector('[data-format="json"]');
    const live = panel.querySelector('.probe-live');
    assert.ok(textPre.textContent.length > 0);
    const expectedSchemaRe = cmdId === 'pqvcs-sign'
      ? /"schema": "ordinality\.sign\.v1"/
      : /"schema": "ordinality\.cli\.v1"/;
    assert.match(jsonPre.textContent, expectedSchemaRe);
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

export async function runBillingPortalSandboxSmoke({ loadPageIntoVm, MiniEvent, pricingHtml, portalHtml, siteJs }) {
  // 0. Default preview contact mode must never call billing.ordinality.dev
  if (pricingHtml.includes('data-billing-mode="preview"')) {
    const previewFetches = [];
    const previewDoc = loadPageIntoVm(pricingHtml, siteJs, {
      window: {
        getSelection: () => null,
        location: {
          origin: 'https://ordinality.dev',
          hostname: 'ordinality.dev',
          pathname: '/pricing/',
          search: '',
          hash: '',
          assign: () => {}
        },
        history: { replaceState: () => {} }
      },
      fetch: async (url, init) => {
        previewFetches.push({ url, init });
        throw new Error('should not fetch in preview mode');
      }
    });
    assert.equal(previewDoc.getElementById('team-preview-gate').hidden, false, 'Team preview gate must be visible in preview mode');
    assert.equal(previewDoc.getElementById('pilot-preview-gate').hidden, false, 'Pilot preview gate must be visible in preview mode');
    assert.equal(previewDoc.getElementById('team-checkout-form').hidden, true, 'Team checkout form must be hidden in preview mode');
    assert.equal(previewDoc.getElementById('pilot-trial-form').hidden, true, 'Pilot trial form must be hidden in preview mode');

    previewDoc.getElementById('team-checkout-form').dispatchEvent(new MiniEvent('submit'));
    previewDoc.getElementById('pilot-trial-form').dispatchEvent(new MiniEvent('submit'));
    await new Promise(resolve => setImmediate(resolve));
    assert.equal(previewFetches.length, 0, 'Preview mode must not send billing API requests on /pricing/');
    assert.match(previewDoc.getElementById('team-checkout-status').textContent, /enterprise@ordinality\.dev/i);
    assert.match(previewDoc.getElementById('pilot-trial-status').textContent, /local-evaluation-pilot/i);

    const portalPreviewDoc = loadPageIntoVm(portalHtml, siteJs, {
      window: {
        getSelection: () => null,
        location: {
          origin: 'https://ordinality.dev',
          hostname: 'ordinality.dev',
          pathname: '/portal/',
          search: '',
          hash: '',
          href: 'https://ordinality.dev/portal/'
        },
        history: { replaceState: () => {} }
      },
      fetch: async (url, init) => {
        previewFetches.push({ url, init });
        throw new Error('should not fetch in preview mode');
      }
    });
    assert.equal(portalPreviewDoc.getElementById('portal-preview-gate').hidden, false, 'Portal preview gate must be visible in preview mode');
    assert.equal(portalPreviewDoc.getElementById('portal-live-workspace').hidden, true, 'Portal live workspace must be hidden in preview mode');
    portalPreviewDoc.getElementById('portal-auth-form').dispatchEvent(new MiniEvent('submit'));
    await new Promise(resolve => setImmediate(resolve));
    assert.equal(previewFetches.length, 0, 'Preview mode must not send billing API requests on /portal/');
    assert.match(portalPreviewDoc.getElementById('portal-auth-status').textContent, /enterprise@ordinality\.dev/i);
  }

  const livePricingHtml = pricingHtml.replace(
    'data-billing-mode="preview" data-billing-api=""',
    'data-billing-mode="live" data-billing-api="https://billing.ordinality.dev"'
  );
  const livePortalHtml = portalHtml.replace(
    'data-billing-mode="preview" data-billing-api=""',
    'data-billing-mode="live" data-billing-api="https://billing.ordinality.dev"'
  );

  // 1. /pricing/?checkout=cancelled banner, numeric input typing/blur, and form validation (live mode)
  {
    const replacedUrls = [];
    const fetchCalls = [];
    const doc = loadPageIntoVm(livePricingHtml, siteJs, {
      window: {
        getSelection: () => null,
        location: {
          origin: 'https://ordinality.dev',
          hostname: 'ordinality.dev',
          pathname: '/pricing/',
          search: '?checkout=cancelled&ref=stripe',
          hash: '#pricing-configurator',
          assign: () => {}
        },
        history: {
          replaceState: (_state, _title, url) => replacedUrls.push(url)
        }
      },
      fetch: async (url, init) => {
        fetchCalls.push({ url, init });
        throw new Error('network down');
      }
    });

    const banner = doc.getElementById('pricing-checkout-banner');
    assert.equal(banner.hidden, false, '/pricing/?checkout=cancelled must reveal checkout banner');
    assert.ok(banner.classList.contains('is-cancelled'), '/pricing/ cancelled banner must have .is-cancelled');
    assert.match(banner.textContent, /cancelled/i);
    assert.deepEqual(replacedUrls, ['/pricing/?ref=stripe#pricing-configurator']);

    const seatsInput = doc.getElementById('team-seats');
    const reposInput = doc.getElementById('team-repos');
    const totalEl = doc.getElementById('team-annual-total');

    // Backspacing to clear must NOT snap value back to 10 on input
    seatsInput.value = '';
    seatsInput.dispatchEvent(new MiniEvent('input'));
    assert.equal(seatsInput.value, '', '#team-seats must remain empty while user edits');
    seatsInput.value = '5';
    seatsInput.dispatchEvent(new MiniEvent('input'));
    assert.equal(seatsInput.value, '5', 'Typing 5 after clearing #team-seats must produce 5');
    assert.equal(totalEl.textContent, '$2,940 / year');

    // Clearing #team-repos and blurring clamps back to 1..50
    reposInput.value = '';
    reposInput.dispatchEvent(new MiniEvent('input'));
    assert.equal(reposInput.value, '', '#team-repos must remain empty while user edits');
    reposInput.dispatchEvent(new MiniEvent('blur'));
    assert.equal(reposInput.value, '10', 'Blurring empty #team-repos must clamp to 10');

    // Out-of-range #team-seats submitted directly is blocked
    const checkoutForm = doc.getElementById('team-checkout-form');
    const checkoutStatus = doc.getElementById('team-checkout-status');
    doc.getElementById('team-email').value = 'ops@company.com';
    doc.getElementById('team-tenant').value = '00112233445566778899aabbccddeeff';
    seatsInput.value = '99';
    checkoutForm.dispatchEvent(new MiniEvent('submit'));
    await new Promise(resolve => setImmediate(resolve));
    assert.match(checkoutStatus.textContent, /between 1 and 50/i);
    assert.equal(fetchCalls.length, 0, 'Out-of-range Team seats must block fetch');

    // Empty #team-seats clamps to 10 on submit and reaches production catch message without preview wording
    seatsInput.value = '';
    checkoutForm.dispatchEvent(new MiniEvent('submit'));
    await new Promise(resolve => setImmediate(resolve));
    assert.equal(seatsInput.value, '10', 'Empty #team-seats must clamp to 10 on submit');
    assert.equal(fetchCalls.length, 1);
    assert.match(checkoutStatus.textContent, /Ordinality billing service is temporarily unavailable/i);
    assert.match(checkoutStatus.textContent, /enterprise@ordinality\.dev/i);
    assert.ok(!/network connection/i.test(checkoutStatus.textContent), 'Unreachable billing error must not blame user network connection');
    assert.ok(!/preview environment/i.test(checkoutStatus.textContent), 'Production error must not mention preview environment');

    // Pilot validation: empty organization and out-of-range seats/repos must block submission
    const pilotForm = doc.getElementById('pilot-trial-form');
    const pilotStatus = doc.getElementById('pilot-trial-status');
    doc.getElementById('pilot-email').value = 'sec@company.com';
    doc.getElementById('pilot-org').value = '   ';
    doc.getElementById('pilot-tenant').value = '00112233445566778899aabbccddeeff';
    pilotForm.dispatchEvent(new MiniEvent('submit'));
    await new Promise(resolve => setImmediate(resolve));
    assert.match(pilotStatus.textContent, /organization/i);
    assert.equal(fetchCalls.length, 1, 'Empty pilot organization must block fetch');

    doc.getElementById('pilot-org').value = 'Acme Corp';
    doc.getElementById('pilot-seats').value = '26';
    pilotForm.dispatchEvent(new MiniEvent('submit'));
    await new Promise(resolve => setImmediate(resolve));
    assert.match(pilotStatus.textContent, /between 1 and 25/i);
    assert.equal(fetchCalls.length, 1, 'Out-of-range pilot seats must block fetch');

    doc.getElementById('pilot-seats').value = '10';
    doc.getElementById('pilot-repos').value = '0';
    pilotForm.dispatchEvent(new MiniEvent('submit'));
    await new Promise(resolve => setImmediate(resolve));
    assert.match(pilotStatus.textContent, /between 1 and 25/i);
    assert.equal(fetchCalls.length, 1, 'Out-of-range pilot repos must block fetch');
  }

  // 2. /portal/?checkout=success banner & local preview catch message (live mode)
  {
    const replacedUrls = [];
    const doc = loadPageIntoVm(livePortalHtml, siteJs, {
      window: {
        getSelection: () => null,
        location: {
          origin: 'http://localhost:8787',
          hostname: 'localhost',
          pathname: '/portal/',
          search: '?checkout=success',
          hash: '',
          href: 'http://localhost:8787/portal/'
        },
        history: {
          replaceState: (_state, _title, url) => replacedUrls.push(url)
        }
      },
      fetch: async () => {
        throw new Error('offline');
      }
    });

    const banner = doc.getElementById('portal-checkout-banner');
    assert.equal(banner.hidden, false, '/portal/?checkout=success must reveal success banner');
    assert.ok(banner.classList.contains('is-success'), '/portal/ success banner must have .is-success');
    assert.match(banner.textContent, /Payment received/i);
    assert.deepEqual(replacedUrls, ['/portal/']);

    doc.getElementById('portal-email').value = 'ops@company.com';
    doc.getElementById('portal-tenant').value = '00112233445566778899aabbccddeeff';
    doc.getElementById('portal-auth-form').dispatchEvent(new MiniEvent('submit'));
    await new Promise(resolve => setImmediate(resolve));
    assert.match(doc.getElementById('portal-auth-status').textContent, /local preview environment/i);
  }
  {
    const requests = [];
    const doc = loadPageIntoVm(livePortalHtml, siteJs, {
      window: {
        getSelection: () => null,
        location: {
          origin: 'https://ordinality.dev',
          hostname: 'ordinality.dev',
          pathname: '/portal/',
          search: '',
          hash: '',
          href: 'https://ordinality.dev/portal/'
        },
        history: { replaceState: () => {} }
      },
      fetch: async (url, init = {}) => {
        requests.push({ url, method: init.method || 'GET', body: init.body ? JSON.parse(init.body) : null });
        if (url.endsWith('/v1/billing/portal/auth/challenge')) {
          return {
            ok: true,
            status: 202,
            json: async () => ({
              status: 'accepted',
              message: 'If the email and tenant ID match a billing account, a verification code has been sent.'
            })
          };
        }
        if (url.endsWith('/v1/billing/portal/auth')) {
          return {
            ok: true,
            status: 200,
            json: async () => ({
              access_token: 'tok.sig',
              email: 'ops@company.com',
              tenant_id_hex: '00112233445566778899aabbccddeeff'
            })
          };
        }
        return { ok: true, status: 200, json: async () => ({ licenses: [] }) };
      }
    });

    doc.getElementById('portal-email').value = 'ops@company.com';
    doc.getElementById('portal-tenant').value = '00112233445566778899aabbccddeeff';
    doc.getElementById('portal-auth-form').dispatchEvent(new MiniEvent('submit'));
    await new Promise(resolve => setImmediate(resolve));
    assert.equal(requests.length, 1);
    assert.match(requests[0].url, /\/v1\/billing\/portal\/auth\/challenge$/);
    assert.equal(doc.getElementById('portal-code-field').hidden, false);

    doc.getElementById('portal-code').value = 'deadbeef0123456789abcdef01234567';
    doc.getElementById('portal-auth-form').dispatchEvent(new MiniEvent('submit'));
    await new Promise(resolve => setImmediate(resolve));
    assert.equal(requests.length, 3);
    assert.match(requests[1].url, /\/v1\/billing\/portal\/auth$/);
    assert.equal(requests[1].body.challenge_code, 'deadbeef0123456789abcdef01234567');
    assert.match(doc.getElementById('portal-auth-status').textContent, /Signed in as ops@company\.com/);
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
    [hasCliFixtures, /<script defer src="\/assets\/site-cli-fixtures\.[0-9a-f]{16}\.js"><\/script>/, /\/assets\/site-cli-fixtures(?:\.[0-9a-f]{16})?\.js/, '/assets/site-cli-fixtures.js'],
    [path === '/how-it-works/', /<script defer src="\/assets\/site-workflow\.[0-9a-f]{16}\.js"><\/script>/, /\/assets\/site-workflow(?:\.[0-9a-f]{16})?\.js/, '/assets/site-workflow.js'],
    [path === '/try/', /<script defer src="\/assets\/site-try\.[0-9a-f]{16}\.js"><\/script>/, /\/assets\/site-try(?:\.[0-9a-f]{16})?\.js/, '/assets/site-try.js'],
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
  proofsCatBtn.click();
  assert.equal(proofsCatBtn.getAttribute('aria-pressed'), 'true');
  assert.equal(wbViewItems.filter(item => !item.hidden).length, 3, 'Proofs & Trust filter must show 3 views');
  assert.match(wbViewStatus.textContent, /Showing 3 of 12 views/);
  wbViewCatBtns[0].click();
  assert.equal(wbViewItems.filter(item => !item.hidden).length, 12, 'All (12) filter must restore all 12 views');

  // Reset via All chip, then query for key-trust-blame
  catBtns[0].click();
  assert.equal(doc.getElementById('history').hidden, false, 'All filter should restore #history');
  filterInput.value = 'key-trust-blame';
  filterInput.dispatchEvent(new MiniEvent('input'));
  assert.equal(doc.getElementById('workbench-views').hidden, false, 'Query key-trust-blame should show #workbench-views');
  assert.equal(doc.getElementById('git').hidden, true, 'Query key-trust-blame should hide unrelated #git section');

  // Run all 6 fixture cards and verify default format (--json -> JSON), live status, and format toggling
  for (const [cmdId, expectedDiff, expectedCmd, expectedDefaultFormat] of [
    ['who', /Try line chart/, /"command": "who"/, 'text'],
    ['proof-verify', /proof accepted/, /"command": "proof verify"/, 'text'],
    ['pqvcs-sign', /verified ord-v0\.1\.0/, /"schema": "ordinality\.sign\.v1"/, 'json'],
    ['config', /hash = sha384/, /"command": "config list"/, 'json'],
    ['git-mapping', /sha384:/, /"command": "git mapping"/, 'json'],
    ['ord-mcp', /JSON-RPC 2\.0/, /"command": "ord-mcp"/, 'json']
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
