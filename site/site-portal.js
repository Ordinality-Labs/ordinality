if (byId('license-portal')) {
  const root = byId('license-portal');
  const apiBase = (root.dataset.billingApi || '').replace(/\/+$/, '');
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
        btn.className = 'button outline portal-dl-btn';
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

  logoutBtn?.addEventListener('click', () => {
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
