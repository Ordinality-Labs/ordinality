(() => {
  'use strict';

  const byId = id => document.getElementById(id);

  function triggerLicenseDownload(filename, text) {
    const blob = new Blob([text], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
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
    if (!/^[0-9a-f]{32}$/.test(hex) || /^0{32}$/.test(hex)) return null;
    return hex;
  }

  function parseClampedInt(raw, min, max, fallback) {
    const trimmed = String(raw ?? '').trim();
    const parsed = Number.parseInt(trimmed, 10);
    if (Number.isNaN(parsed)) return fallback;
    return Math.min(max, Math.max(min, parsed));
  }

  function parseStrictIntInRange(raw, min, max) {
    const trimmed = String(raw ?? '').trim();
    if (!/^\d+$/.test(trimmed)) return null;
    const value = Number(trimmed);
    if (!Number.isSafeInteger(value) || value < min || value > max) return null;
    return value;
  }

  function isLocalPreviewHost() {
    const host = String(window.location?.hostname || '').toLowerCase();
    return !host || host === 'localhost' || host === '127.0.0.1' || host === '[::1]' || host.endsWith('.local');
  }

  function billingUnreachableMessage(action) {
    if (isLocalPreviewHost()) {
      return `Unable to reach the Ordinality billing service (${action}) from this local preview environment. Run pqvcs-billing-service locally or contact enterprise@ordinality.dev.`;
    }
    return `The Ordinality billing service is temporarily unavailable (${action}). Please try again later or contact enterprise@ordinality.dev.`;
  }

  function billingPreviewModeMessage(action) {
    return `Online self-serve billing (${action}) is disabled during the early developer preview. Run pqvcs-appliance bootstrap --local-evaluation-pilot for local evaluation or contact enterprise@ordinality.dev.`;
  }

  function isBillingLive(root, apiBase) {
    const mode = String(root?.dataset?.billingMode || '').trim().toLowerCase();
    return mode === 'live' && Boolean(apiBase);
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
    if (typeof window.history?.replaceState === 'function') {
      window.history.replaceState(null, '', nextUrl);
    }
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
    const checkoutStatus = byId('team-checkout-status');

    const checkoutReturn = consumeCheckoutParam();
    if (checkoutReturn === 'cancelled') {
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
      const annual = seats * 49 * 12;
      const annualText = `$${annual.toLocaleString('en-US')} / year`;
      const seatLabel = `${seats} seat${seats === 1 ? '' : 's'}`;
      const repoLabel = `${repos} repo${repos === 1 ? '' : 's'}`;
      if (totalEl) totalEl.textContent = annualText;
      if (breakdownEl) {
        breakdownEl.textContent = `${seatLabel} \u00d7 $49/mo \u00d7 12 months \u00b7 ${repoLabel}`;
      }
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
    seatsInput?.addEventListener('input', () => updateTeamEstimate(false));
    reposInput?.addEventListener('input', () => updateTeamEstimate(false));
    seatsInput?.addEventListener('blur', () => updateTeamEstimate(true));
    seatsInput?.addEventListener('change', () => updateTeamEstimate(true));
    reposInput?.addEventListener('blur', () => updateTeamEstimate(true));
    reposInput?.addEventListener('change', () => updateTeamEstimate(true));
    updateTeamEstimate(true);

    checkoutForm?.addEventListener('submit', async event => {
      event.preventDefault();
      if (!liveBilling) {
        checkoutStatus.textContent = billingPreviewModeMessage('checkout');
        return;
      }
      if (seatsInput && !String(seatsInput.value || '').trim()) {
        seatsInput.value = '10';
      }
      if (reposInput && !String(reposInput.value || '').trim()) {
        reposInput.value = '10';
      }
      const email = String(byId('team-email')?.value || '').trim();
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
      checkoutStatus.textContent = 'Creating Stripe Checkout session...';
      try {
        const res = await fetch(`${apiBase}/v1/billing/checkout`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            email,
            tenant_id_hex: tenant,
            max_seats: maxSeats,
            max_repos: maxRepos,
            success_url: `${window.location.origin}/portal/?checkout=success`,
            cancel_url: `${window.location.origin}/pricing/?checkout=cancelled`
          })
        });
        const data = await res.json().catch(() => ({}));
        if (!res.ok || !data.checkout_url) {
          checkoutStatus.textContent = data.error || `Checkout request failed (HTTP ${res.status}).`;
          return;
        }
        checkoutStatus.textContent = 'Redirecting to Stripe Checkout...';
        window.location.assign(data.checkout_url);
      } catch {
        checkoutStatus.textContent = billingUnreachableMessage('checkout');
      }
    });

    const pilotForm = byId('pilot-trial-form');
    const pilotStatus = byId('pilot-trial-status');
    const pilotSubmitBtn = byId('pilot-trial-submit');
    const pilotCodeField = byId('pilot-code-field');
    const pilotCodeInput = byId('pilot-code');
    const pilotResendBtn = byId('pilot-resend-btn');
    const pilotResult = byId('pilot-result');
    const pilotDownloadBtn = byId('pilot-download-btn');
    let issuedPilotText = '';
    let pilotChallengePending = false;

    function setPilotChallengePending(pending) {
      pilotChallengePending = pending;
      if (pilotCodeField) pilotCodeField.hidden = !pending;
      if (pilotResendBtn) pilotResendBtn.hidden = !pending;
      if (pilotSubmitBtn) {
        pilotSubmitBtn.textContent = pending
          ? 'Verify & issue 30-day Pilot license'
          : 'Send verification code';
      }
      if (!pending && pilotCodeInput) pilotCodeInput.value = '';
    }

    async function requestPilotChallenge(workEmail, organization, tenant) {
      if (!liveBilling) {
        pilotStatus.textContent = billingPreviewModeMessage('pilot issuance');
        return;
      }
      pilotStatus.textContent = 'Sending verification code to your work email...';
      if (pilotResult) pilotResult.hidden = true;
      try {
        const res = await fetch(`${apiBase}/v1/billing/pilot/challenge`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            work_email: workEmail,
            organization,
            tenant_id_hex: tenant
          })
        });
        const data = await res.json().catch(() => ({}));
        if (!res.ok) {
          pilotStatus.textContent = data.error || `Unable to send verification code (HTTP ${res.status}).`;
          return;
        }
        setPilotChallengePending(true);
        pilotStatus.textContent =
          data.message ||
          'Verification code sent to your work email. Enter the code below to issue your 30-day Pilot license.';
      } catch {
        pilotStatus.textContent = billingUnreachableMessage('pilot verification');
      }
    }

    pilotDownloadBtn?.addEventListener('click', () => {
      if (issuedPilotText) triggerLicenseDownload('license.txt', issuedPilotText);
    });

    pilotResendBtn?.addEventListener('click', async () => {
      const workEmail = String(byId('pilot-email')?.value || '').trim();
      const organization = String(byId('pilot-org')?.value || '').trim();
      const tenant = normalizeTenantHex(byId('pilot-tenant')?.value);
      if (!workEmail || !workEmail.includes('@')) {
        pilotStatus.textContent = 'Enter a valid work email address.';
        return;
      }
      if (!organization) {
        pilotStatus.textContent = 'Enter your organization name.';
        return;
      }
      if (!tenant) {
        pilotStatus.textContent = 'Enter a valid 32-character non-zero hex Tenant ID.';
        return;
      }
      await requestPilotChallenge(workEmail, organization, tenant);
    });

    byId('pilot-email')?.addEventListener('input', () => {
      if (pilotChallengePending) setPilotChallengePending(false);
    });
    byId('pilot-tenant')?.addEventListener('input', () => {
      if (pilotChallengePending) setPilotChallengePending(false);
    });

    pilotForm?.addEventListener('submit', async event => {
      event.preventDefault();
      if (!liveBilling) {
        pilotStatus.textContent = billingPreviewModeMessage('pilot issuance');
        return;
      }
      const workEmail = String(byId('pilot-email')?.value || '').trim();
      const organization = String(byId('pilot-org')?.value || '').trim();
      const tenant = normalizeTenantHex(byId('pilot-tenant')?.value);
      const maxSeats = parseStrictIntInRange(byId('pilot-seats')?.value, 1, 25);
      const maxRepos = parseStrictIntInRange(byId('pilot-repos')?.value, 1, 25);
      if (!workEmail || !workEmail.includes('@')) {
        pilotStatus.textContent = 'Enter a valid work email address.';
        return;
      }
      if (!organization) {
        pilotStatus.textContent = 'Enter your organization name.';
        return;
      }
      if (!tenant) {
        pilotStatus.textContent = 'Enter a valid 32-character non-zero hex Tenant ID.';
        return;
      }
      if (maxSeats === null) {
        pilotStatus.textContent = 'Enter a whole number of seats between 1 and 25.';
        return;
      }
      if (maxRepos === null) {
        pilotStatus.textContent = 'Enter a whole number of repositories between 1 and 25.';
        return;
      }
      if (!pilotChallengePending) {
        await requestPilotChallenge(workEmail, organization, tenant);
        return;
      }
      const challengeCode = String(pilotCodeInput?.value || '').trim();
      if (!challengeCode) {
        pilotStatus.textContent = 'Enter the verification code sent to your work email.';
        return;
      }
      pilotStatus.textContent = 'Verifying code and issuing 30-day ML-DSA-87 Pilot license...';
      if (pilotResult) pilotResult.hidden = true;
      try {
        const res = await fetch(`${apiBase}/v1/billing/pilot`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            work_email: workEmail,
            organization,
            tenant_id_hex: tenant,
            max_seats: maxSeats,
            max_repos: maxRepos,
            challenge_code: challengeCode
          })
        });
        const data = await res.json().catch(() => ({}));
        if (!res.ok || !data.license_text) {
          pilotStatus.textContent = data.error || `Pilot issuance failed (HTTP ${res.status}).`;
          return;
        }
        issuedPilotText = data.license_text;
        setPilotChallengePending(false);
        pilotStatus.textContent = `Issued 30-day Pilot license ${data.license_id || ''} (${data.max_seats} seats, ${data.max_repos} repos).`;
        if (pilotResult) pilotResult.hidden = false;
      } catch {
        pilotStatus.textContent = billingUnreachableMessage('pilot issuance');
      }
    });
  }

  if (byId('license-portal')) {
    const root = byId('license-portal');
    const apiBase = (root.dataset.billingApi || '').replace(/\/+$/, '');
    const liveBilling = isBillingLive(root, apiBase);
    const authForm = byId('portal-auth-form');
    const authStatus = byId('portal-auth-status');
    const authSubmitBtn = byId('portal-auth-submit');
    const codeField = byId('portal-code-field');
    const codeInput = byId('portal-code');
    const resendBtn = byId('portal-resend-btn');
    const logoutBtn = byId('portal-logout-btn');
    const stripeBtn = byId('portal-stripe-btn');
    const refreshBtn = byId('portal-refresh-btn');
    const sessionStatus = byId('portal-session-status');
    const countPill = byId('portal-license-count');
    const tbody = byId('portal-licenses-tbody');
    let portalToken = '';
    let challengePending = false;

    const checkoutReturn = consumeCheckoutParam();
    if (checkoutReturn === 'success') {
      showCheckoutBanner(
        'portal-checkout-banner',
        'Payment received. Sign in below with your billing owner email and appliance Tenant ID to download your ML-DSA-87 signed license.txt.',
        'is-success'
      );
    }

    function setChallengePending(pending) {
      challengePending = pending;
      if (codeField) codeField.hidden = !pending;
      if (resendBtn) resendBtn.hidden = !pending;
      if (authSubmitBtn) {
        authSubmitBtn.textContent = pending ? 'Verify & sign in' : 'Send verification code';
      }
      if (!pending && codeInput) codeInput.value = '';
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
        const text = await res.text();
        triggerLicenseDownload(`license-${licenseId}.txt`, text);
      } catch {
        sessionStatus.textContent = billingUnreachableMessage('license download');
      }
    }

    async function loadPortalLicenses() {
      if (!portalToken) return;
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
          const cells = [
            rec.license_id || '',
            rec.tier || '',
            `${rec.max_seats || 0} seats / ${rec.max_repos || 0} repos`,
            rec.expires_at_ms ? new Date(rec.expires_at_ms).toISOString().slice(0, 10) : '',
            rec.source_event || ''
          ];
          for (const text of cells) {
            const td = document.createElement('td');
            td.textContent = text;
            tr.appendChild(td);
          }
          const actionTd = document.createElement('td');
          const btn = document.createElement('button');
          btn.type = 'button';
          btn.className = 'btn outline portal-dl-btn';
          btn.textContent = 'Download license.txt';
          btn.addEventListener('click', () => downloadLicense(rec.license_id));
          actionTd.appendChild(btn);
          tr.appendChild(actionTd);
          tbody.appendChild(tr);
        }
      } catch {
        if (countPill) countPill.textContent = 'Offline';
        renderEmptyRow(billingUnreachableMessage('license list'));
      }
    }

    async function requestChallenge(email, tenant) {
      if (!liveBilling) {
        authStatus.textContent = billingPreviewModeMessage('portal authentication');
        return;
      }
      authStatus.textContent = 'Sending verification code...';
      try {
        const res = await fetch(`${apiBase}/v1/billing/portal/auth/challenge`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ email, tenant_id_hex: tenant })
        });
        const data = await res.json().catch(() => ({}));
        if (!res.ok) {
          authStatus.textContent = data.error || `Unable to send verification code (HTTP ${res.status}).`;
          return;
        }
        setChallengePending(true);
        authStatus.textContent =
          data.message ||
          'If the email and tenant ID match a billing account, a verification code has been sent.';
      } catch {
        authStatus.textContent = billingUnreachableMessage('authentication');
      }
    }

    authForm?.addEventListener('submit', async event => {
      event.preventDefault();
      if (!liveBilling) {
        authStatus.textContent = billingPreviewModeMessage('portal authentication');
        return;
      }
      const email = String(byId('portal-email')?.value || '').trim();
      const tenant = normalizeTenantHex(byId('portal-tenant')?.value);
      if (!email || !email.includes('@') || !tenant) {
        authStatus.textContent = 'Enter a valid billing owner email and 32-character hex Tenant ID.';
        return;
      }
      if (!challengePending) {
        await requestChallenge(email, tenant);
        return;
      }
      const challengeCode = String(codeInput?.value || '').trim();
      if (!challengeCode) {
        authStatus.textContent = 'Enter the verification code sent to your billing owner email.';
        return;
      }
      authStatus.textContent = 'Verifying code...';
      try {
        const res = await fetch(`${apiBase}/v1/billing/portal/auth`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            email,
            tenant_id_hex: tenant,
            challenge_code: challengeCode
          })
        });
        const data = await res.json().catch(() => ({}));
        if (!res.ok || !data.access_token) {
          authStatus.textContent = data.error || `Authentication failed (HTTP ${res.status}).`;
          return;
        }
        portalToken = data.access_token;
        setChallengePending(false);
        setSignedIn(true);
        authStatus.textContent = `Signed in as ${data.email} for tenant ${data.tenant_id_hex}.`;
        await loadPortalLicenses();
      } catch {
        authStatus.textContent = billingUnreachableMessage('authentication');
      }
    });

    resendBtn?.addEventListener('click', async () => {
      const email = String(byId('portal-email')?.value || '').trim();
      const tenant = normalizeTenantHex(byId('portal-tenant')?.value);
      if (!email || !email.includes('@') || !tenant) {
        authStatus.textContent = 'Enter a valid billing owner email and 32-character hex Tenant ID.';
        return;
      }
      await requestChallenge(email, tenant);
    });

    byId('portal-email')?.addEventListener('input', () => {
      if (challengePending) setChallengePending(false);
    });
    byId('portal-tenant')?.addEventListener('input', () => {
      if (challengePending) setChallengePending(false);
    });

    logoutBtn?.addEventListener('click', async () => {
      const activeToken = portalToken;
      portalToken = '';
      setChallengePending(false);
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
      sessionStatus.textContent = 'Opening Stripe Customer Portal...';
      try {
        const res = await fetch(`${apiBase}/v1/billing/portal/session`, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            Authorization: `Bearer ${portalToken}`
          },
          body: JSON.stringify({ return_url: window.location.href })
        });
        const data = await res.json().catch(() => ({}));
        if (!res.ok || !data.portal_url) {
          sessionStatus.textContent = data.error || `Unable to open Stripe Customer Portal (HTTP ${res.status}).`;
          return;
        }
        window.location.assign(data.portal_url);
      } catch {
        sessionStatus.textContent = billingUnreachableMessage('Stripe Customer Portal');
      }
    });
  }
})();
