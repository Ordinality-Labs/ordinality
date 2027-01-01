import assert from 'node:assert/strict';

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
