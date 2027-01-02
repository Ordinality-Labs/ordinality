(() => {
  'use strict';

  const byId = id => document.getElementById(id);
  const trimmedVal = id => String(byId(id)?.value || '').trim();

  function triggerLicenseDownload(filename, text) {
    const url = URL.createObjectURL(new Blob([text], { type: 'text/plain;charset=utf-8' }));
    const link = document.createElement('a');
    link.href = url;
    link.download = filename;
    document.body.appendChild(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  function normalizeTenantHex(raw) {
    const hex = String(raw || '').trim().toLowerCase();
    return /^[0-9a-f]{32}$/.test(hex) && !/^0{32}$/.test(hex) ? hex : null;
  }

  function parseClampedInt(raw, min, max, fallback) {
    const parsed = Number.parseInt(String(raw ?? '').trim(), 10);
    return Number.isNaN(parsed) ? fallback : Math.min(max, Math.max(min, parsed));
  }

  function parseStrictIntInRange(raw, min, max) {
    const trimmed = String(raw ?? '').trim();
    if (!/^\d+$/.test(trimmed)) return null;
    const value = Number(trimmed);
    return Number.isSafeInteger(value) && value >= min && value <= max ? value : null;
  }

  function isLocalPreviewHost() {
    const host = String(window.location?.hostname || '').toLowerCase();
    return !host || host === 'localhost' || host === '127.0.0.1' || host === '[::1]' || host.endsWith('.local');
  }

  function billingUnreachableMessage(action) {
    return isLocalPreviewHost()
      ? `Unable to reach the Ordinality billing service (${action}) from this local preview environment. Run pqvcs-billing-service locally or contact enterprise@ordinality.dev.`
      : `The Ordinality billing service is temporarily unavailable (${action}). Please try again later or contact enterprise@ordinality.dev.`;
  }

  const billingPreviewModeMessage = action =>
    `Online self-serve billing (${action}) is disabled during the early developer preview. Run pqvcs-appliance bootstrap --local-evaluation-pilot for local evaluation or contact enterprise@ordinality.dev.`;

  function isBillingLive(root, apiBase) {
    return String(root?.dataset?.billingMode || '').trim().toLowerCase() === 'live' && Boolean(apiBase);
  }

  async function postJson(url, body, extraHeaders) {
    const res = await fetch(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', ...extraHeaders },
      body: JSON.stringify(body)
    });
    return { res, data: await res.json().catch(() => ({})) };
  }

  function createAsyncLock(buttons, options = {}) {
    let locked = false;
    const list = (Array.isArray(buttons) ? buttons : [buttons]).filter(Boolean);
    const shouldDisable = options.shouldDisable || (() => false);

    return {
      isLocked: () => locked,
      async run(task) {
        if (locked) return;
        locked = true;
        let keepLocked = false;
        for (const btn of list) {
          btn.disabled = true;
          btn.setAttribute('aria-busy', 'true');
        }
        try {
          return await task({
            keepLocked: () => {
              keepLocked = true;
            }
          });
        } finally {
          if (!keepLocked) {
            locked = false;
            for (const btn of list) {
              btn.disabled = Boolean(shouldDisable(btn));
              btn.removeAttribute('aria-busy');
            }
          }
        }
      }
    };
  }

  function createChallengeFlow(cfg) {
    let pending = false;
    function setPending(next) {
      pending = next;
      if (cfg.codeField) cfg.codeField.hidden = !next;
      if (cfg.resendBtn) cfg.resendBtn.hidden = !next;
      if (cfg.submitBtn) cfg.submitBtn.textContent = next ? cfg.pendingLabel : 'Send verification code';
      if (next) {
        cfg.codeInput?.focus();
      } else if (cfg.codeInput) {
        cfg.codeInput.value = '';
      }
    }
    for (const id of cfg.resetIds) {
      byId(id)?.addEventListener('input', () => {
        if (pending) setPending(false);
      });
    }
    return { isPending: () => pending, setPending };
  }

  function consumeCheckoutParam() {
    const search = window.location?.search || '';
    if (!search) return null;
    const params = new URLSearchParams(search);
    const state = params.get('checkout');
    if (!state) return null;
    params.delete('checkout');
    const nextSearch = params.toString();
    const nextUrl = `${window.location.pathname || ''}${nextSearch ? `?${nextSearch}` : ''}${window.location.hash || ''}`;
    window.history?.replaceState?.(null, '', nextUrl);
    return state;
  }

  function showCheckoutBanner(bannerId, message, modifierClass) {
    const banner = byId(bannerId);
    if (!banner) return;
    banner.textContent = message;
    banner.classList.remove('is-success', 'is-cancelled');
    if (modifierClass) banner.classList.add(modifierClass);
    banner.hidden = false;
  }

  if (byId('pricing-configurator')) {
    const root = byId('pricing-configurator');
    const apiBase = (root.dataset.billingApi || '').replace(/\/+$/, '');
    const liveBilling = isBillingLive(root, apiBase);
    const seatsRange = byId('team-seats-range');
    const seatsInput = byId('team-seats');
    const reposInput = byId('team-repos');
    const totalEl = byId('team-annual-total');
    const breakdownEl = byId('team-summary-breakdown');
    const previewGate = byId('team-preview-gate');
    const checkoutForm = byId('team-checkout-form');
    const checkoutSubmitBtn = byId('team-checkout-submit');
    const checkoutStatus = byId('team-checkout-status');
    const checkoutLock = createAsyncLock([checkoutSubmitBtn]);

    const checkoutState = consumeCheckoutParam();
    if (liveBilling && checkoutState === 'cancelled') {
      showCheckoutBanner(
        'pricing-checkout-banner',
        'Stripe Checkout was cancelled. No charge was made\u2014adjust your seats or repositories below to try again.',
        'is-cancelled'
      );
    }

    function updateTeamEstimate(commit = false) {
      const seats = parseClampedInt(seatsInput?.value, 1, 50, 10);
      const repos = parseClampedInt(reposInput?.value, 1, 50, 10);
      if (seatsRange) seatsRange.value = String(seats);
      if (commit) {
        if (seatsInput) seatsInput.value = String(seats);
        if (reposInput) reposInput.value = String(repos);
      }
      const annualText = `$${(seats * 49 * 12).toLocaleString('en-US')} / year`;
      const seatLabel = `${seats} seat${seats === 1 ? '' : 's'}`;
      const repoLabel = `${repos} repo${repos === 1 ? '' : 's'}`;
      if (totalEl) totalEl.textContent = annualText;
      if (breakdownEl) breakdownEl.textContent = `${seatLabel} \u00d7 $49/mo \u00d7 12 months \u00b7 ${repoLabel}`;
      if (previewGate) {
        const subject = `Ordinality Team License (${seatLabel}, ${repoLabel})`;
        const body = [
          'Hello Ordinality team,',
          '',
          'I would like to request a signed Team license.txt with the following estimate:',
          `- Seats: ${seats}`,
          `- Repositories: ${repos}`,
          `- Estimated annual total: ${annualText}`,
          '- Organization: ',
          '- Appliance Tenant ID (32-char hex): '
        ].join('\n');
        const mailtoHref = `mailto:enterprise@ordinality.dev?subject=${encodeURIComponent(subject)}&body=${encodeURIComponent(body)}`;
        for (const link of previewGate.querySelectorAll('a')) {
          if (String(link.getAttribute('href') || '').startsWith('mailto:enterprise@ordinality.dev')) {
            link.setAttribute('href', mailtoHref);
          }
        }
      }
    }

    seatsRange?.addEventListener('input', () => {
      if (seatsInput) seatsInput.value = seatsRange.value;
      updateTeamEstimate(false);
    });
    for (const el of [seatsInput, reposInput]) {
      el?.addEventListener('input', () => updateTeamEstimate(false));
      el?.addEventListener('blur', () => updateTeamEstimate(true));
      el?.addEventListener('change', () => updateTeamEstimate(true));
    }
    updateTeamEstimate(true);

    checkoutForm?.addEventListener('submit', async event => {
      event.preventDefault();
      if (checkoutLock.isLocked()) return;
      if (!liveBilling) {
        checkoutStatus.textContent = billingPreviewModeMessage('checkout');
        return;
      }
      if (seatsInput && !trimmedVal('team-seats')) seatsInput.value = '10';
      if (reposInput && !trimmedVal('team-repos')) reposInput.value = '10';
      const email = trimmedVal('team-email');
      const tenant = normalizeTenantHex(byId('team-tenant')?.value);
      const maxSeats = parseStrictIntInRange(seatsInput?.value, 1, 50);
      const maxRepos = parseStrictIntInRange(reposInput?.value, 1, 50);
      if (maxSeats === null) {
        checkoutStatus.textContent = 'Enter a whole number of seats between 1 and 50.';
        return;
      }
      if (maxRepos === null) {
        checkoutStatus.textContent = 'Enter a whole number of repositories between 1 and 50.';
        return;
      }
      updateTeamEstimate(true);
      if (!email || !email.includes('@')) {
        checkoutStatus.textContent = 'Enter a valid billing owner email address.';
        return;
      }
      if (!tenant) {
        checkoutStatus.textContent = 'Enter a valid 32-character non-zero hex Tenant ID.';
        return;
      }
      await checkoutLock.run(async ({ keepLocked }) => {
        checkoutStatus.textContent = 'Creating Stripe Checkout session...';
        try {
          const { res, data } = await postJson(`${apiBase}/v1/billing/checkout`, {
            email,
            tenant_id_hex: tenant,
            max_seats: maxSeats,
            max_repos: maxRepos,
            success_url: `${window.location.origin}/portal/?checkout=success`,
            cancel_url: `${window.location.origin}/pricing/?checkout=cancelled`
          });
          if (!res.ok || !data.checkout_url) {
            checkoutStatus.textContent = data.error || `Checkout request failed (HTTP ${res.status}).`;
            return;
          }
          checkoutStatus.textContent = 'Redirecting to Stripe Checkout...';
          window.location.assign(data.checkout_url);
          keepLocked();
        } catch {
          checkoutStatus.textContent = billingUnreachableMessage('checkout');
        }
      });
    });

    const pilotForm = byId('pilot-trial-form');
    const pilotStatus = byId('pilot-trial-status');
    const pilotCodeInput = byId('pilot-code');
    const pilotSubmitBtn = byId('pilot-trial-submit');
    const pilotResendBtn = byId('pilot-resend-btn');
    const pilotResult = byId('pilot-result');
    const pilotLock = createAsyncLock([pilotSubmitBtn, pilotResendBtn]);
    const pilotChallenge = createChallengeFlow({
      codeField: byId('pilot-code-field'),
      resendBtn: pilotResendBtn,
      submitBtn: pilotSubmitBtn,
      codeInput: pilotCodeInput,
      pendingLabel: 'Verify & issue 30-day Pilot license',
      resetIds: ['pilot-email', 'pilot-tenant']
    });
    let issuedPilotText = '';

    function readPilotIdentity() {
      const workEmail = trimmedVal('pilot-email');
      const organization = trimmedVal('pilot-org');
      const tenant = normalizeTenantHex(byId('pilot-tenant')?.value);
      if (!workEmail || !workEmail.includes('@')) {
        pilotStatus.textContent = 'Enter a valid work email address.';
        return null;
      }
      if (!organization) {
        pilotStatus.textContent = 'Enter your organization name.';
        return null;
      }
      if (!tenant) {
        pilotStatus.textContent = 'Enter a valid 32-character non-zero hex Tenant ID.';
        return null;
      }
      return { workEmail, organization, tenant };
    }

    async function requestPilotChallenge({ workEmail, organization, tenant }) {
      if (!liveBilling) {
        pilotStatus.textContent = billingPreviewModeMessage('pilot issuance');
        return;
      }
      await pilotLock.run(async () => {
        pilotStatus.textContent = 'Sending verification code to your work email...';
        if (pilotResult) pilotResult.hidden = true;
        try {
          const { res, data } = await postJson(`${apiBase}/v1/billing/pilot/challenge`, {
            work_email: workEmail,
            organization,
            tenant_id_hex: tenant
          });
          if (!res.ok) {
            pilotStatus.textContent = data.error || `Unable to send verification code (HTTP ${res.status}).`;
            return;
          }
          pilotChallenge.setPending(true);
          pilotStatus.textContent =
            data.message ||
            'Verification code sent to your work email. Enter the code below to issue your 30-day Pilot license.';
        } catch {
          pilotStatus.textContent = billingUnreachableMessage('pilot verification');
        }
      });
    }

    byId('pilot-download-btn')?.addEventListener('click', () => {
      if (issuedPilotText) triggerLicenseDownload('license.txt', issuedPilotText);
    });

    pilotResendBtn?.addEventListener('click', async () => {
      if (pilotLock.isLocked()) return;
      const identity = readPilotIdentity();
      if (identity) await requestPilotChallenge(identity);
    });

    pilotForm?.addEventListener('submit', async event => {
      event.preventDefault();
      if (pilotLock.isLocked()) return;
      if (!liveBilling) {
        pilotStatus.textContent = billingPreviewModeMessage('pilot issuance');
        return;
      }
      const identity = readPilotIdentity();
      if (!identity) return;
      const maxSeats = parseStrictIntInRange(byId('pilot-seats')?.value, 1, 25);
      const maxRepos = parseStrictIntInRange(byId('pilot-repos')?.value, 1, 25);
      if (maxSeats === null) {
        pilotStatus.textContent = 'Enter a whole number of seats between 1 and 25.';
        return;
      }
      if (maxRepos === null) {
        pilotStatus.textContent = 'Enter a whole number of repositories between 1 and 25.';
        return;
      }
      if (!pilotChallenge.isPending()) {
        await requestPilotChallenge(identity);
        return;
      }
      const challengeCode = trimmedVal('pilot-code');
      if (!challengeCode) {
        pilotStatus.textContent = 'Enter the verification code sent to your work email.';
        return;
      }
      await pilotLock.run(async () => {
        pilotStatus.textContent = 'Verifying code and issuing 30-day ML-DSA-87 Pilot license...';
        if (pilotResult) pilotResult.hidden = true;
        try {
          const { res, data } = await postJson(`${apiBase}/v1/billing/pilot`, {
            work_email: identity.workEmail,
            organization: identity.organization,
            tenant_id_hex: identity.tenant,
            max_seats: maxSeats,
            max_repos: maxRepos,
            challenge_code: challengeCode
          });
          if (!res.ok || !data.license_text) {
            pilotStatus.textContent = data.error || `Pilot issuance failed (HTTP ${res.status}).`;
            return;
          }
          issuedPilotText = data.license_text;
          pilotChallenge.setPending(false);
          pilotStatus.textContent = `Issued 30-day Pilot license ${data.license_id || ''} (${data.max_seats} seats, ${data.max_repos} repos).`;
          if (pilotResult) pilotResult.hidden = false;
        } catch {
          pilotStatus.textContent = billingUnreachableMessage('pilot issuance');
        }
      });
    });
  }

  if (byId('license-portal')) {
    const root = byId('license-portal');
    const apiBase = (root.dataset.billingApi || '').replace(/\/+$/, '');
    const liveBilling = isBillingLive(root, apiBase);
    const authForm = byId('portal-auth-form');
    const authSubmitBtn = byId('portal-auth-submit');
    const authStatus = byId('portal-auth-status');
    const resendBtn = byId('portal-resend-btn');
    const logoutBtn = byId('portal-logout-btn');
    const stripeBtn = byId('portal-stripe-btn');
    const refreshBtn = byId('portal-refresh-btn');
    const sessionStatus = byId('portal-session-status');
    const countPill = byId('portal-license-count');
    const tbody = byId('portal-licenses-tbody');
    const portalChallenge = createChallengeFlow({
      codeField: byId('portal-code-field'),
      resendBtn,
      submitBtn: authSubmitBtn,
      codeInput: byId('portal-code'),
      pendingLabel: 'Verify & sign in',
      resetIds: ['portal-email', 'portal-tenant']
    });
    let portalToken = '';
    const portalAuthLock = createAsyncLock([authSubmitBtn, resendBtn]);
    const portalRefreshLock = createAsyncLock([refreshBtn], { shouldDisable: () => !portalToken });
    const portalStripeLock = createAsyncLock([stripeBtn], { shouldDisable: () => !portalToken });

    const checkoutState = consumeCheckoutParam();
    if (liveBilling && checkoutState === 'success') {
      showCheckoutBanner(
        'portal-checkout-banner',
        'Payment received. Sign in below with your billing owner email and appliance Tenant ID to download your ML-DSA-87 signed license.txt.',
        'is-success'
      );
    }

    function setSignedIn(signedIn) {
      if (stripeBtn) stripeBtn.disabled = !signedIn;
      if (refreshBtn) refreshBtn.disabled = !signedIn;
      if (logoutBtn) logoutBtn.hidden = !signedIn;
    }

    function renderEmptyRow(message) {
      if (!tbody) return;
      tbody.textContent = '';
      const tr = document.createElement('tr');
      const td = document.createElement('td');
      td.colSpan = 6;
      td.className = 'fine';
      td.textContent = message;
      tr.appendChild(td);
      tbody.appendChild(tr);
    }

    function readPortalIdentity() {
      const email = trimmedVal('portal-email');
      const tenant = normalizeTenantHex(byId('portal-tenant')?.value);
      if (!email || !email.includes('@') || !tenant) {
        authStatus.textContent = 'Enter a valid billing owner email and 32-character hex Tenant ID.';
        return null;
      }
      return { email, tenant };
    }

    async function downloadLicense(licenseId) {
      if (!portalToken) return;
      try {
        const res = await fetch(`${apiBase}/v1/billing/portal/licenses/${encodeURIComponent(licenseId)}/download`, {
          headers: { Authorization: `Bearer ${portalToken}` }
        });
        if (!res.ok) {
          sessionStatus.textContent = `Download failed (HTTP ${res.status}).`;
          return;
        }
        triggerLicenseDownload(`license-${licenseId}.txt`, await res.text());
      } catch {
        sessionStatus.textContent = billingUnreachableMessage('license download');
      }
    }

    async function loadPortalLicenses() {
      if (!portalToken) return;
      await portalRefreshLock.run(async () => {
        if (countPill) countPill.textContent = 'Loading...';
        try {
          const res = await fetch(`${apiBase}/v1/billing/portal/licenses`, {
            headers: { Authorization: `Bearer ${portalToken}` }
          });
          const data = await res.json().catch(() => ({}));
          if (!res.ok || !Array.isArray(data.licenses)) {
            if (countPill) countPill.textContent = 'Error';
            renderEmptyRow(data.error || `Failed to load licenses (HTTP ${res.status}).`);
            return;
          }
          const list = data.licenses;
          if (countPill) {
            countPill.textContent = `${list.length} license${list.length === 1 ? '' : 's'}`;
            countPill.classList.toggle('is-ok', list.length > 0);
          }
          if (!list.length) {
            renderEmptyRow('No signed licenses issued yet for this tenant.');
            return;
          }
          tbody.textContent = '';
          for (const rec of list) {
            const tr = document.createElement('tr');
            for (const text of [
              rec.license_id || '',
              rec.tier || '',
              `${rec.max_seats || 0} seats / ${rec.max_repos || 0} repos`,
              rec.expires_at_ms ? new Date(rec.expires_at_ms).toISOString().slice(0, 10) : '',
              rec.source_event || ''
            ]) {
              const td = document.createElement('td');
              td.textContent = text;
              tr.appendChild(td);
            }
            const actionTd = document.createElement('td');
            const btn = document.createElement('button');
            btn.type = 'button';
            btn.className = 'btn outline portal-dl-btn';
            btn.textContent = 'Download license.txt';
            const downloadLock = createAsyncLock([btn]);
            btn.addEventListener('click', () => {
              if (!portalToken) return;
              return downloadLock.run(() => downloadLicense(rec.license_id));
            });
            actionTd.appendChild(btn);
            tr.appendChild(actionTd);
            tbody.appendChild(tr);
          }
        } catch {
          if (countPill) countPill.textContent = 'Offline';
          renderEmptyRow(billingUnreachableMessage('license list'));
        }
      });
    }

    async function requestChallenge({ email, tenant }) {
      if (!liveBilling) {
        authStatus.textContent = billingPreviewModeMessage('portal authentication');
        return;
      }
      await portalAuthLock.run(async () => {
        authStatus.textContent = 'Sending verification code...';
        try {
          const { res, data } = await postJson(`${apiBase}/v1/billing/portal/auth/challenge`, {
            email,
            tenant_id_hex: tenant
          });
          if (!res.ok) {
            authStatus.textContent = data.error || `Unable to send verification code (HTTP ${res.status}).`;
            return;
          }
          portalChallenge.setPending(true);
          authStatus.textContent =
            data.message ||
            'If the email and tenant ID match a billing account, a verification code has been sent.';
        } catch {
          authStatus.textContent = billingUnreachableMessage('authentication');
        }
      });
    }

    authForm?.addEventListener('submit', async event => {
      event.preventDefault();
      if (portalAuthLock.isLocked()) return;
      if (!liveBilling) {
        authStatus.textContent = billingPreviewModeMessage('portal authentication');
        return;
      }
      const identity = readPortalIdentity();
      if (!identity) return;
      if (!portalChallenge.isPending()) {
        await requestChallenge(identity);
        return;
      }
      const challengeCode = trimmedVal('portal-code');
      if (!challengeCode) {
        authStatus.textContent = 'Enter the verification code sent to your billing owner email.';
        return;
      }
      await portalAuthLock.run(async () => {
        authStatus.textContent = 'Verifying code...';
        try {
          const { res, data } = await postJson(`${apiBase}/v1/billing/portal/auth`, {
            email: identity.email,
            tenant_id_hex: identity.tenant,
            challenge_code: challengeCode
          });
          if (!res.ok || !data.access_token) {
            authStatus.textContent = data.error || `Authentication failed (HTTP ${res.status}).`;
            return;
          }
          portalToken = data.access_token;
          portalChallenge.setPending(false);
          setSignedIn(true);
          authStatus.textContent = `Signed in as ${data.email} for tenant ${data.tenant_id_hex}.`;
          await loadPortalLicenses();
        } catch {
          authStatus.textContent = billingUnreachableMessage('authentication');
        }
      });
    });

    resendBtn?.addEventListener('click', async () => {
      if (portalAuthLock.isLocked()) return;
      const identity = readPortalIdentity();
      if (identity) await requestChallenge(identity);
    });

    logoutBtn?.addEventListener('click', async () => {
      const activeToken = portalToken;
      portalToken = '';
      portalChallenge.setPending(false);
      setSignedIn(false);
      authStatus.textContent = 'Signed out.';
      if (sessionStatus) sessionStatus.textContent = '';
      if (countPill) {
        countPill.textContent = 'Sign in to view';
        countPill.classList.remove('is-ok');
      }
      renderEmptyRow('Authenticate above to list and download ML-DSA-87 signed licenses for your tenant.');
      if (activeToken && liveBilling) {
        try {
          await fetch(`${apiBase}/v1/billing/portal/logout`, {
            method: 'POST',
            headers: { Authorization: `Bearer ${activeToken}` }
          });
        } catch {
          // Local session is already cleared; ignore network errors during best-effort revocation.
        }
      }
    });

    refreshBtn?.addEventListener('click', loadPortalLicenses);

    stripeBtn?.addEventListener('click', async () => {
      if (!portalToken) return;
      await portalStripeLock.run(async ({ keepLocked }) => {
        sessionStatus.textContent = 'Opening Stripe Customer Portal...';
        try {
          const { res, data } = await postJson(
            `${apiBase}/v1/billing/portal/session`,
            { return_url: window.location.href },
            { Authorization: `Bearer ${portalToken}` }
          );
          if (!res.ok || !data.portal_url) {
            sessionStatus.textContent = data.error || `Unable to open Stripe Customer Portal (HTTP ${res.status}).`;
            return;
          }
          window.location.assign(data.portal_url);
          keepLocked();
        } catch {
          sessionStatus.textContent = billingUnreachableMessage('Stripe Customer Portal');
        }
      });
    });
  }
})();
