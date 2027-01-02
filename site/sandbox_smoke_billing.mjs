import assert from 'node:assert/strict';

export async function runBillingPortalSandboxSmoke({ loadPageIntoVm, MiniEvent, pricingHtml, portalHtml, siteJs }) {
  // 0. Default preview contact mode must never call billing.ordinality.dev
  if (pricingHtml.includes('data-billing-mode="preview"')) {
    const previewFetches = [];
    const previewPricingReplaced = [];
    const previewDoc = loadPageIntoVm(pricingHtml, siteJs, {
      window: {
        getSelection: () => null,
        location: {
          origin: 'https://ordinality.dev',
          hostname: 'ordinality.dev',
          pathname: '/pricing/',
          search: '?checkout=cancelled&ref=preview',
          hash: '#pricing-configurator',
          assign: () => {}
        },
        history: {
          replaceState: (_state, _title, url) => previewPricingReplaced.push(url)
        }
      },
      fetch: async (url, init) => {
        previewFetches.push({ url, init });
        throw new Error('should not fetch in preview mode');
      }
    });
    assert.deepEqual(
      previewPricingReplaced,
      ['/pricing/?ref=preview#pricing-configurator'],
      'Preview /pricing/?checkout=cancelled must strip checkout query parameter'
    );
    assert.equal(
      previewDoc.getElementById('pricing-checkout-banner').hidden,
      true,
      'Preview /pricing/?checkout=cancelled must keep #pricing-checkout-banner hidden'
    );
    assert.equal(previewDoc.getElementById('team-estimator').hidden, false, 'Team estimator must be visible in preview mode');
    assert.equal(previewDoc.getElementById('team-preview-gate').hidden, false, 'Team preview gate must be visible in preview mode');
    assert.equal(previewDoc.getElementById('pilot-preview-gate').hidden, false, 'Pilot preview gate must be visible in preview mode');
    assert.equal(previewDoc.getElementById('team-checkout-form').hidden, true, 'Team checkout form must be hidden in preview mode');
    assert.equal(previewDoc.getElementById('pilot-trial-form').hidden, true, 'Pilot trial form must be hidden in preview mode');

    // Preview-mode tier cards must not advertise live-only Stripe Checkout or automated online trials
    assert.ok(!/Instant Stripe Checkout/i.test(pricingHtml), 'Preview /pricing/ must not advertise Instant Stripe Checkout');
    assert.ok(!/Self-serve annual/i.test(pricingHtml), 'Preview /pricing/ must not advertise Self-serve annual');
    assert.ok(!/Configure Team plan/i.test(pricingHtml), 'Preview /pricing/ must not use Configure Team plan CTA');
    assert.ok(!/Automated 30-day ML-DSA-87 signed trial license/i.test(pricingHtml), 'Preview /pricing/ must not advertise automated 30-day trial issuance');
    assert.match(pricingHtml, /Local evaluation bootstrap or email-requested ML-DSA-87 signed Pilot license/);
    assert.match(pricingHtml, /Preview contact (?:&middot;|·) annual/);
    assert.match(pricingHtml, /Estimate Team seats/);

    // Preview-mode interactive Team seat estimator and dynamic mailto: CTA
    const previewRange = previewDoc.getElementById('team-seats-range');
    const previewSeats = previewDoc.getElementById('team-seats');
    const previewRepos = previewDoc.getElementById('team-repos');
    const previewTotal = previewDoc.getElementById('team-annual-total');
    const previewBreakdown = previewDoc.getElementById('team-summary-breakdown');
    const previewMailto = previewDoc.getElementById('team-preview-mailto');
    assert.ok(previewMailto, 'Preview /pricing/ must include #team-preview-mailto CTA');

    const parseMailtoParams = href => {
      assert.ok(href.startsWith('mailto:enterprise@ordinality.dev?'), `Unexpected preview mailto href: ${href}`);
      return new URLSearchParams(href.slice('mailto:enterprise@ordinality.dev?'.length));
    };

    assert.equal(previewTotal.textContent, '$5,880 / year');
    assert.equal(previewBreakdown.textContent, '10 seats × $49/mo × 12 months · 10 repos');
    {
      const params = parseMailtoParams(previewMailto.href);
      assert.match(params.get('subject') || '', /10 seats, 10 repos/);
      assert.match(params.get('body') || '', /Seats: 10/);
      assert.match(params.get('body') || '', /Repositories: 10/);
      assert.match(params.get('body') || '', /\$5,880 \/ year/);
    }

    previewRange.value = '25';
    previewRange.dispatchEvent(new MiniEvent('input'));
    assert.equal(previewSeats.value, '25', 'Moving #team-seats-range in preview mode must update #team-seats');
    assert.equal(previewTotal.textContent, '$14,700 / year');
    assert.equal(previewBreakdown.textContent, '25 seats × $49/mo × 12 months · 10 repos');

    previewRepos.value = '18';
    previewRepos.dispatchEvent(new MiniEvent('input'));
    assert.equal(previewBreakdown.textContent, '25 seats × $49/mo × 12 months · 18 repos');
    {
      const params = parseMailtoParams(previewMailto.href);
      assert.match(params.get('subject') || '', /25 seats, 18 repos/);
      assert.match(params.get('body') || '', /Seats: 25/);
      assert.match(params.get('body') || '', /Repositories: 18/);
      assert.match(params.get('body') || '', /\$14,700 \/ year/);
    }

    previewSeats.value = '1';
    previewRepos.value = '1';
    previewSeats.dispatchEvent(new MiniEvent('change'));
    assert.equal(previewRange.value, '1');
    assert.equal(previewTotal.textContent, '$588 / year');
    assert.equal(previewBreakdown.textContent, '1 seat × $49/mo × 12 months · 1 repo');
    {
      const params = parseMailtoParams(previewMailto.href);
      assert.match(params.get('subject') || '', /1 seat, 1 repo/);
      assert.match(params.get('body') || '', /\$588 \/ year/);
    }

    // Tier card selection, >50 seat Enterprise threshold switching, and live license.txt preview
    const licensePreview = previewDoc.getElementById('license-quota-preview');
    assert.ok(licensePreview, 'Preview /pricing/ must include #license-quota-preview');
    const communityBtn = previewDoc.querySelector('[data-select-tier="community"]');
    const pilotBtn = previewDoc.querySelector('[data-select-tier="pilot"]');
    const teamBtn = previewDoc.querySelector('[data-select-tier="team"]');
    const enterpriseBtn = previewDoc.querySelector('[data-select-tier="enterprise"]');
    assert.ok(communityBtn && pilotBtn && teamBtn && enterpriseBtn, 'All four tier select buttons must exist');
    assert.equal(teamBtn.getAttribute('aria-pressed'), 'true');
    assert.match(licensePreview.textContent, /tier: team/);
    assert.match(licensePreview.textContent, /max_seats: 1/);
    assert.match(licensePreview.textContent, /mode: self-hosted-single-tenant/);

    // Dragging #team-seats-range above 50 switches active tier to Enterprise
    previewRange.value = '60';
    previewRange.dispatchEvent(new MiniEvent('input'));
    assert.equal(enterpriseBtn.getAttribute('aria-pressed'), 'true', '60 seats must switch active tier to Enterprise');
    assert.equal(teamBtn.getAttribute('aria-pressed'), 'false');
    assert.equal(previewTotal.textContent, '$71,280 / year');
    assert.match(previewBreakdown.textContent, /60 seats × \$99\/mo × 12 months/);
    assert.match(licensePreview.textContent, /tier: enterprise/);
    assert.match(licensePreview.textContent, /max_seats: 60/);
    assert.match(licensePreview.textContent, /mode: self-hosted-single-tenant/);
    {
      const params = parseMailtoParams(previewMailto.href);
      assert.match(params.get('subject') || '', /Ordinality Enterprise License/);
      assert.match(params.get('body') || '', /Tier: Enterprise/);
      assert.match(params.get('body') || '', /\$71,280 \/ year/);
    }

    // Dragging #team-seats-range back to <=50 switches back to Team
    previewRange.value = '20';
    previewRange.dispatchEvent(new MiniEvent('input'));
    assert.equal(teamBtn.getAttribute('aria-pressed'), 'true', '20 seats must switch active tier back to Team');
    assert.equal(enterpriseBtn.getAttribute('aria-pressed'), 'false');
    assert.equal(previewTotal.textContent, '$11,760 / year');
    assert.match(licensePreview.textContent, /tier: team/);

    // Selecting Pilot clamps to 1..25 and shows $0 / 30 days
    pilotBtn.click();
    assert.equal(pilotBtn.getAttribute('aria-pressed'), 'true');
    assert.equal(previewTotal.textContent, '$0 / 30 days');
    assert.match(licensePreview.textContent, /tier: pilot/);
    assert.match(licensePreview.textContent, /self-hosted-single-tenant/);

    // Selecting Community disables seat/repo inputs and shows $0 / forever
    communityBtn.click();
    assert.equal(communityBtn.getAttribute('aria-pressed'), 'true');
    assert.equal(previewRange.disabled, true);
    assert.equal(previewSeats.disabled, true);
    assert.equal(previewRepos.disabled, true);
    assert.equal(previewTotal.textContent, '$0 / forever');
    assert.match(licensePreview.textContent, /tier: community/);

    // Selecting Enterprise re-enables inputs and defaults to 60 seats
    enterpriseBtn.click();
    assert.equal(enterpriseBtn.getAttribute('aria-pressed'), 'true');
    assert.equal(previewRange.disabled, false);
    assert.equal(previewSeats.value, '60');
    assert.equal(previewTotal.textContent, '$71,280 / year');

    previewDoc.getElementById('team-checkout-form').dispatchEvent(new MiniEvent('submit'));
    previewDoc.getElementById('pilot-trial-form').dispatchEvent(new MiniEvent('submit'));
    await new Promise(resolve => setImmediate(resolve));
    assert.equal(previewFetches.length, 0, 'Preview mode must not send billing API requests on /pricing/');
    assert.match(previewDoc.getElementById('team-checkout-status').textContent, /enterprise@ordinality\.dev/i);
    assert.match(previewDoc.getElementById('pilot-trial-status').textContent, /local-evaluation-pilot/i);

    const previewPortalReplaced = [];
    const downloadedBlobs = [];
    const portalPreviewDoc = loadPageIntoVm(portalHtml, siteJs, {
      window: {
        getSelection: () => null,
        location: {
          origin: 'https://ordinality.dev',
          hostname: 'ordinality.dev',
          pathname: '/portal/',
          search: '?checkout=success&ref=preview',
          hash: '',
          href: 'https://ordinality.dev/portal/'
        },
        history: {
          replaceState: (_state, _title, url) => previewPortalReplaced.push(url)
        }
      },
      URL: { createObjectURL: blob => { downloadedBlobs.push(blob); return 'blob:preview'; }, revokeObjectURL: () => {} },
      Blob: class { constructor(parts, opts) { this.parts = parts; this.opts = opts; } },
      fetch: async (url, init) => {
        previewFetches.push({ url, init });
        throw new Error('should not fetch in preview mode');
      }
    });
    assert.deepEqual(
      previewPortalReplaced,
      ['/portal/?ref=preview'],
      'Preview /portal/?checkout=success must strip checkout query parameter'
    );
    assert.equal(
      portalPreviewDoc.getElementById('portal-checkout-banner').hidden,
      true,
      'Preview /portal/?checkout=success must keep #portal-checkout-banner hidden'
    );
    assert.equal(portalPreviewDoc.getElementById('portal-preview-gate').hidden, false, 'Portal preview gate must be visible in preview mode');
    assert.equal(portalPreviewDoc.getElementById('portal-live-workspace').hidden, true, 'Portal live workspace must be hidden in preview mode');

    // Interactive preview simulator: presets, quota/expiry inputs, mailto CTA, and PREVIEW-UNSIGNED download
    const pilotPreset = portalPreviewDoc.querySelector('[data-preview-preset="pilot-30d"]');
    const expiringPreset = portalPreviewDoc.querySelector('[data-preview-preset="expiring-soon"]');
    const pSeats = portalPreviewDoc.getElementById('portal-preview-seats');
    const pRepos = portalPreviewDoc.getElementById('portal-preview-repos');
    const pExpiry = portalPreviewDoc.getElementById('portal-preview-expiry');
    const pMailto = portalPreviewDoc.getElementById('portal-preview-mailto');
    assert.equal(portalPreviewDoc.getElementById('portal-preview-id').textContent, 'PREVIEW-TEAM-25');
    assert.equal(portalPreviewDoc.getElementById('portal-preview-quotas').textContent, '25 seats / 15 repos');
    assert.match(portalPreviewDoc.getElementById('portal-preview-status').textContent, /PREVIEW-UNSIGNED/);

    pilotPreset.click();
    assert.equal(pilotPreset.getAttribute('aria-pressed'), 'true');
    assert.equal(portalPreviewDoc.getElementById('portal-preview-id').textContent, 'PREVIEW-PILOT-30D');
    assert.equal(portalPreviewDoc.getElementById('portal-preview-tier').textContent, 'Pilot');
    assert.equal(pSeats.value, '5');
    assert.equal(pRepos.value, '3');
    assert.match(parseMailtoParams(pMailto.href).get('subject') || '', /Pilot.*5 seats, 3 repos/);

    pSeats.value = '18';
    pRepos.value = '12';
    pSeats.dispatchEvent(new MiniEvent('input'));
    pRepos.dispatchEvent(new MiniEvent('change'));
    assert.equal(portalPreviewDoc.getElementById('portal-preview-quotas').textContent, '18 seats / 12 repos');
    assert.match(parseMailtoParams(pMailto.href).get('body') || '', /Seats: 18/);
    assert.match(parseMailtoParams(pMailto.href).get('body') || '', /Repositories: 12/);

    expiringPreset.click();
    assert.equal(pExpiry.value, '7');
    assert.match(portalPreviewDoc.getElementById('portal-preview-status').textContent, /Expiring soon/);
    portalPreviewDoc.getElementById('portal-preview-download').click();
    assert.equal(downloadedBlobs.length, 1);
    assert.match(downloadedBlobs[0].parts.join(''), /PREVIEW-UNSIGNED/);

    // Parameterized pqvcs-appliance license-install command builder (local & remote)
    const cmdOut = portalPreviewDoc.getElementById('portal-cmd-output');
    assert.match(cmdOut.textContent, /--license-file \.\/license\.txt/);
    assert.match(cmdOut.textContent, /--appliance-dir \/var\/lib\/ordinality/);
    assert.match(cmdOut.textContent, /--promote-production/);
    portalPreviewDoc.getElementById('portal-cmd-appliance-dir').value = '/srv/ordinality';
    portalPreviewDoc.getElementById('portal-cmd-appliance-dir').dispatchEvent(new MiniEvent('input'));
    portalPreviewDoc.getElementById('portal-cmd-promote').checked = false;
    portalPreviewDoc.getElementById('portal-cmd-promote').dispatchEvent(new MiniEvent('change'));
    assert.match(cmdOut.textContent, /--appliance-dir \/srv\/ordinality/);
    assert.ok(!cmdOut.textContent.includes('--promote-production'));

    portalPreviewDoc.getElementById('portal-cmd-mode-remote').click();
    assert.equal(portalPreviewDoc.getElementById('portal-cmd-mode-remote').getAttribute('aria-pressed'), 'true');
    assert.match(cmdOut.textContent, /--admin-endpoint https:\/\/appliance\.internal:8448/);
    assert.match(cmdOut.textContent, /--ca-cert \/etc\/ordinality\/ca\.der/);
    assert.match(cmdOut.textContent, /--credentials \/etc\/ordinality\/operator-credentials\.conf/);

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
        requests.push({
          url,
          method: init.method || 'GET',
          headers: init.headers || {},
          body: init.body ? JSON.parse(init.body) : null
        });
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
        if (url.endsWith('/v1/billing/portal/logout')) {
          return { ok: true, status: 200, json: async () => ({ status: 'signed_out' }) };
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
    assert.equal(
      doc.activeElement,
      doc.getElementById('portal-code'),
      'Revealing #portal-code-field must move focus to #portal-code'
    );

    doc.getElementById('portal-code').value = 'deadbeef0123456789abcdef01234567';
    doc.getElementById('portal-auth-form').dispatchEvent(new MiniEvent('submit'));
    await new Promise(resolve => setImmediate(resolve));
    assert.equal(requests.length, 3);
    assert.match(requests[1].url, /\/v1\/billing\/portal\/auth$/);
    assert.equal(requests[1].body.challenge_code, 'deadbeef0123456789abcdef01234567');
    assert.match(doc.getElementById('portal-auth-status').textContent, /Signed in as ops@company\.com/);

    doc.getElementById('portal-logout-btn').dispatchEvent(new MiniEvent('click'));
    await new Promise(resolve => setImmediate(resolve));
    assert.equal(requests.length, 4);
    assert.match(requests[3].url, /\/v1\/billing\/portal\/logout$/);
    assert.equal(requests[3].method, 'POST');
    assert.equal(requests[3].headers.Authorization, 'Bearer tok.sig');
    assert.match(doc.getElementById('portal-auth-status').textContent, /Signed out/);
  }

  // 3. /pricing/ two-step Pilot work-email verification flow (live mode)
  {
    const requests = [];
    const doc = loadPageIntoVm(livePricingHtml, siteJs, {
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
      fetch: async (url, init = {}) => {
        requests.push({
          url,
          method: init.method || 'GET',
          body: init.body ? JSON.parse(init.body) : null
        });
        if (url.endsWith('/v1/billing/pilot/challenge')) {
          return {
            ok: true,
            status: 202,
            json: async () => ({
              status: 'accepted',
              message: 'Verification code sent to your work email.'
            })
          };
        }
        if (url.endsWith('/v1/billing/pilot')) {
          return {
            ok: true,
            status: 200,
            json: async () => ({
              license_id: 'LIC-PILOT-001',
              max_seats: 10,
              max_repos: 10,
              license_text: 'ORD-LIC-TEST'
            })
          };
        }
        throw new Error(`unexpected url: ${url}`);
      }
    });

    const pilotForm = doc.getElementById('pilot-trial-form');
    doc.getElementById('pilot-email').value = 'sec@company.com';
    doc.getElementById('pilot-org').value = 'Acme Corp';
    doc.getElementById('pilot-tenant').value = '00112233445566778899aabbccddeeff';
    doc.getElementById('pilot-seats').value = '10';
    doc.getElementById('pilot-repos').value = '10';

    assert.equal(doc.getElementById('pilot-code-field').hidden, true);
    pilotForm.dispatchEvent(new MiniEvent('submit'));
    await new Promise(resolve => setImmediate(resolve));
    assert.equal(requests.length, 1);
    assert.match(requests[0].url, /\/v1\/billing\/pilot\/challenge$/);
    assert.equal(doc.getElementById('pilot-code-field').hidden, false);
    assert.equal(doc.getElementById('pilot-resend-btn').hidden, false);
    assert.equal(
      doc.activeElement,
      doc.getElementById('pilot-code'),
      'Revealing #pilot-code-field must move focus to #pilot-code'
    );

    doc.getElementById('pilot-code').value = 'cafe0123456789abcdef0123456789ab';
    pilotForm.dispatchEvent(new MiniEvent('submit'));
    await new Promise(resolve => setImmediate(resolve));
    assert.equal(requests.length, 2);
    assert.match(requests[1].url, /\/v1\/billing\/pilot$/);
    assert.equal(requests[1].body.challenge_code, 'cafe0123456789abcdef0123456789ab');
    assert.equal(doc.getElementById('pilot-result').hidden, false);
    assert.equal(doc.getElementById('pilot-code-field').hidden, true);
    assert.match(doc.getElementById('pilot-trial-status').textContent, /LIC-PILOT-001/);
  }

  // 4. Concurrent async guards, button locking, aria-busy, redirect locks, and logout state restoration
  const flushMicrotasks = () => new Promise(resolve => setImmediate(resolve));
  const createDeferred = () => {
    let resolve;
    const promise = new Promise(res => { resolve = res; });
    return { promise, resolve };
  };
  const assertLocked = (buttons, locked = true) => {
    for (const btn of buttons) {
      assert.equal(btn.disabled, locked);
      assert.equal(btn.getAttribute('aria-busy'), locked ? 'true' : null);
    }
  };
  const loadDeferredPage = (html, pathname, extraOverrides = {}) => {
    const pendingFetches = [];
    const assignedUrls = [];
    const doc = loadPageIntoVm(html, siteJs, {
      window: {
        getSelection: () => null,
        location: {
          origin: 'https://ordinality.dev',
          hostname: 'ordinality.dev',
          pathname,
          search: '',
          hash: '',
          href: `https://ordinality.dev${pathname}`,
          assign: url => assignedUrls.push(url)
        },
        history: { replaceState: () => {} }
      },
      fetch: (url, init = {}) => {
        const deferred = createDeferred();
        pendingFetches.push({ url, init, deferred });
        return deferred.promise;
      },
      ...extraOverrides
    });
    return { doc, pendingFetches, assignedUrls };
  };

  // 4a. /pricing/ Team checkout and Pilot challenge/resend/verify concurrency
  {
    const { doc, pendingFetches, assignedUrls } = loadDeferredPage(livePricingHtml, '/pricing/');
    const checkoutForm = doc.getElementById('team-checkout-form');
    const checkoutSubmit = doc.getElementById('team-checkout-submit');

    // Client-side validation error must not toggle disabled or aria-busy
    doc.getElementById('team-email').value = 'invalid-email';
    doc.getElementById('team-tenant').value = '00112233445566778899aabbccddeeff';
    checkoutForm.dispatchEvent(new MiniEvent('submit'));
    assertLocked([checkoutSubmit], false);
    assert.equal(pendingFetches.length, 0);

    // Team checkout: double-submit sends 1 fetch, locks button, unlocks on HTTP error
    doc.getElementById('team-email').value = 'ops@company.com';
    checkoutForm.dispatchEvent(new MiniEvent('submit'));
    checkoutForm.dispatchEvent(new MiniEvent('submit'));
    assert.equal(pendingFetches.length, 1, 'Double-submitting #team-checkout-form must send only 1 fetch');
    assertLocked([checkoutSubmit], true);

    pendingFetches[0].deferred.resolve({ ok: false, status: 500, json: async () => ({ error: 'Checkout unavailable' }) });
    await flushMicrotasks();
    assertLocked([checkoutSubmit], false);

    // Team checkout: valid redirect keeps #team-checkout-submit locked after window.location.assign
    checkoutForm.dispatchEvent(new MiniEvent('submit'));
    assert.equal(pendingFetches.length, 2);
    pendingFetches[1].deferred.resolve({ ok: true, status: 200, json: async () => ({ checkout_url: 'https://checkout.stripe.com/c/pay/cs_test_123' }) });
    await flushMicrotasks();
    assert.deepEqual(assignedUrls, ['https://checkout.stripe.com/c/pay/cs_test_123']);
    assert.equal(checkoutSubmit.disabled, true, '#team-checkout-submit must stay locked after valid redirect');
    checkoutForm.dispatchEvent(new MiniEvent('submit'));
    assert.equal(pendingFetches.length, 2, 'Locked redirect button must ignore subsequent submits');

    // Pilot challenge, resend, and verify share one lock across #pilot-trial-submit and #pilot-resend-btn
    const pilotForm = doc.getElementById('pilot-trial-form');
    const pilotSubmit = doc.getElementById('pilot-trial-submit');
    const pilotResend = doc.getElementById('pilot-resend-btn');
    const pilotButtons = [pilotSubmit, pilotResend];
    doc.getElementById('pilot-email').value = 'sec@company.com';
    doc.getElementById('pilot-org').value = 'Acme Corp';
    doc.getElementById('pilot-tenant').value = '00112233445566778899aabbccddeeff';
    doc.getElementById('pilot-seats').value = '10';
    doc.getElementById('pilot-repos').value = '10';

    pilotSubmit.focus();
    pilotForm.dispatchEvent(new MiniEvent('submit'));
    pilotForm.dispatchEvent(new MiniEvent('submit'));
    pilotResend.dispatchEvent(new MiniEvent('click'));
    assert.equal(pendingFetches.length, 3, 'Concurrent Pilot challenge submits/resends must send only 1 fetch');
    assertLocked(pilotButtons, true);

    pendingFetches[2].deferred.resolve({ ok: true, status: 202, json: async () => ({ status: 'accepted', message: 'Code sent.' }) });
    await flushMicrotasks();
    assertLocked(pilotButtons, false);
    assert.equal(doc.activeElement, doc.getElementById('pilot-code'));

    // Pilot resend locks both buttons and ignores concurrent resend or verify submit
    pilotResend.dispatchEvent(new MiniEvent('click'));
    pilotResend.dispatchEvent(new MiniEvent('click'));
    pilotForm.dispatchEvent(new MiniEvent('submit'));
    assert.equal(pendingFetches.length, 4, 'Concurrent Pilot resend + verify must send only 1 fetch');
    assertLocked(pilotButtons, true);

    pendingFetches[3].deferred.resolve({ ok: true, status: 202, json: async () => ({ status: 'accepted', message: 'Code resent.' }) });
    await flushMicrotasks();
    assertLocked(pilotButtons, false);

    // Pilot verify locks both buttons and prevents duplicate single-use verify overwriting #pilot-trial-status
    doc.getElementById('pilot-code').value = 'single-use-code-123';
    pilotForm.dispatchEvent(new MiniEvent('submit'));
    pilotForm.dispatchEvent(new MiniEvent('submit'));
    pilotResend.dispatchEvent(new MiniEvent('click'));
    assert.equal(pendingFetches.length, 5, 'Concurrent Pilot verify submits must send only 1 fetch');
    assertLocked(pilotButtons, true);

    pendingFetches[4].deferred.resolve({
      ok: true,
      status: 200,
      json: async () => ({ license_id: 'LIC-PILOT-GUARD', max_seats: 10, max_repos: 10, license_text: 'ORD-LIC-GUARD' })
    });
    await flushMicrotasks();
    assertLocked(pilotButtons, false);
    assert.equal(doc.getElementById('pilot-result').hidden, false);
    assert.match(doc.getElementById('pilot-trial-status').textContent, /LIC-PILOT-GUARD/);
  }

  // 4b. /portal/ challenge, resend, auth, refresh, download, and Stripe concurrency
  {
    const createdUrls = [];
    const { doc, pendingFetches, assignedUrls } = loadDeferredPage(livePortalHtml, '/portal/', {
      URL: { createObjectURL: () => { createdUrls.push('blob:lic'); return 'blob:lic'; }, revokeObjectURL: () => {} },
      Blob: class { constructor(parts, opts) { this.parts = parts; this.opts = opts; } }
    });
    const authForm = doc.getElementById('portal-auth-form');
    const authSubmit = doc.getElementById('portal-auth-submit');
    const resendBtn = doc.getElementById('portal-resend-btn');
    const stripeBtn = doc.getElementById('portal-stripe-btn');
    const refreshBtn = doc.getElementById('portal-refresh-btn');
    const authButtons = [authSubmit, resendBtn];

    doc.getElementById('portal-email').value = 'ops@company.com';
    doc.getElementById('portal-tenant').value = '00112233445566778899aabbccddeeff';

    authSubmit.focus();
    authForm.dispatchEvent(new MiniEvent('submit'));
    authForm.dispatchEvent(new MiniEvent('submit'));
    resendBtn.dispatchEvent(new MiniEvent('click'));
    assert.equal(pendingFetches.length, 1, 'Concurrent Portal challenge submits must send only 1 fetch');
    assertLocked(authButtons, true);

    pendingFetches[0].deferred.resolve({ ok: true, status: 202, json: async () => ({ status: 'accepted', message: 'Verification code sent.' }) });
    await flushMicrotasks();
    assertLocked(authButtons, false);
    assert.equal(doc.activeElement, doc.getElementById('portal-code'));

    resendBtn.dispatchEvent(new MiniEvent('click'));
    resendBtn.dispatchEvent(new MiniEvent('click'));
    authForm.dispatchEvent(new MiniEvent('submit'));
    assert.equal(pendingFetches.length, 2, 'Concurrent Portal resend clicks must send only 1 fetch');
    assertLocked(authButtons, true);

    pendingFetches[1].deferred.resolve({ ok: true, status: 202, json: async () => ({ status: 'accepted', message: 'Verification code resent.' }) });
    await flushMicrotasks();
    assertLocked(authButtons, false);

    doc.getElementById('portal-code').value = 'portal-code-456';
    authForm.dispatchEvent(new MiniEvent('submit'));
    authForm.dispatchEvent(new MiniEvent('submit'));
    resendBtn.dispatchEvent(new MiniEvent('click'));
    assert.equal(pendingFetches.length, 3, 'Concurrent Portal auth submits must send only 1 fetch');
    assertLocked(authButtons, true);

    pendingFetches[2].deferred.resolve({
      ok: true,
      status: 200,
      json: async () => ({ access_token: 'tok.guard', email: 'ops@company.com', tenant_id_hex: '00112233445566778899aabbccddeeff' })
    });
    await flushMicrotasks();
    assert.equal(pendingFetches.length, 4);
    assert.match(pendingFetches[3].url, /\/v1\/billing\/portal\/licenses$/);
    assertLocked([refreshBtn], true);

    pendingFetches[3].deferred.resolve({
      ok: true,
      status: 200,
      json: async () => ({
        licenses: [{ license_id: 'LIC-TEAM-001', tier: 'team', max_seats: 10, max_repos: 10, expires_at_ms: Date.UTC(2028, 0, 1), source_event: 'checkout.session.completed' }]
      })
    });
    await flushMicrotasks();
    assertLocked([...authButtons, refreshBtn], false);
    assert.equal(stripeBtn.disabled, false);

    const dlBtn = doc.querySelector('.portal-dl-btn');
    assert.ok(dlBtn, 'Signed-in license table must render .portal-dl-btn');
    dlBtn.dispatchEvent(new MiniEvent('click'));
    dlBtn.dispatchEvent(new MiniEvent('click'));
    assert.equal(pendingFetches.length, 5, 'Double-clicking .portal-dl-btn must send only 1 fetch');
    assert.match(pendingFetches[4].url, /\/v1\/billing\/portal\/licenses\/LIC-TEAM-001\/download$/);
    assertLocked([dlBtn], true);

    pendingFetches[4].deferred.resolve({ ok: true, status: 200, text: async () => 'ORD-LIC-TEAM-001' });
    await flushMicrotasks();
    assertLocked([dlBtn], false);
    assert.equal(createdUrls.length, 1);

    refreshBtn.dispatchEvent(new MiniEvent('click'));
    refreshBtn.dispatchEvent(new MiniEvent('click'));
    assert.equal(pendingFetches.length, 6, 'Double-clicking #portal-refresh-btn must send only 1 fetch');
    assertLocked([refreshBtn], true);

    pendingFetches[5].deferred.resolve({ ok: true, status: 200, json: async () => ({ licenses: [] }) });
    await flushMicrotasks();
    assertLocked([refreshBtn], false);

    stripeBtn.dispatchEvent(new MiniEvent('click'));
    stripeBtn.dispatchEvent(new MiniEvent('click'));
    assert.equal(pendingFetches.length, 7, 'Double-clicking #portal-stripe-btn must send only 1 fetch');
    assertLocked([stripeBtn], true);

    pendingFetches[6].deferred.resolve({ ok: true, status: 200, json: async () => ({ portal_url: 'https://billing.stripe.com/p/session/bps_test_123' }) });
    await flushMicrotasks();
    assert.deepEqual(assignedUrls, ['https://billing.stripe.com/p/session/bps_test_123']);
    assert.equal(stripeBtn.disabled, true, '#portal-stripe-btn must stay locked after valid redirect');
    stripeBtn.dispatchEvent(new MiniEvent('click'));
    assert.equal(pendingFetches.length, 7, 'Locked #portal-stripe-btn must ignore subsequent clicks');
  }

  // 4c. Signing out while #portal-refresh-btn and #portal-stripe-btn requests are in flight keeps them disabled on settle
  {
    const { doc, pendingFetches } = loadDeferredPage(livePortalHtml, '/portal/');
    const authForm = doc.getElementById('portal-auth-form');
    const logoutBtn = doc.getElementById('portal-logout-btn');
    const stripeBtn = doc.getElementById('portal-stripe-btn');
    const refreshBtn = doc.getElementById('portal-refresh-btn');

    doc.getElementById('portal-email').value = 'ops@company.com';
    doc.getElementById('portal-tenant').value = '00112233445566778899aabbccddeeff';
    authForm.dispatchEvent(new MiniEvent('submit'));
    pendingFetches[0].deferred.resolve({ ok: true, status: 202, json: async () => ({ status: 'accepted' }) });
    await flushMicrotasks();

    doc.getElementById('portal-code').value = 'code-789';
    authForm.dispatchEvent(new MiniEvent('submit'));
    pendingFetches[1].deferred.resolve({
      ok: true,
      status: 200,
      json: async () => ({ access_token: 'tok.signout', email: 'ops@company.com', tenant_id_hex: '00112233445566778899aabbccddeeff' })
    });
    await flushMicrotasks();
    stripeBtn.dispatchEvent(new MiniEvent('click'));
    assert.equal(pendingFetches.length, 4);
    assertLocked([refreshBtn, stripeBtn], true);

    logoutBtn.dispatchEvent(new MiniEvent('click'));
    assert.equal(pendingFetches.length, 5);
    pendingFetches[4].deferred.resolve({ ok: true, status: 200, json: async () => ({ status: 'signed_out' }) });
    pendingFetches[2].deferred.resolve({ ok: true, status: 200, json: async () => ({ licenses: [] }) });
    pendingFetches[3].deferred.resolve({ ok: false, status: 401, json: async () => ({ error: 'Unauthorized' }) });
    await flushMicrotasks();

    assert.equal(refreshBtn.getAttribute('aria-busy'), null);
    assert.equal(stripeBtn.getAttribute('aria-busy'), null);
    assert.equal(refreshBtn.disabled, true, '#portal-refresh-btn must remain disabled after sign-out');
    assert.equal(stripeBtn.disabled, true, '#portal-stripe-btn must remain disabled after sign-out');
  }
}
