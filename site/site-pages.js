if (byId('docs-quick-filter')) {
  const filterInput = byId('docs-filter-input');
  const catButtons = [...document.querySelectorAll('#docs-quick-filter [data-docs-cat]')];
  const sections = [...document.querySelectorAll('.paper.directory > section[data-docs-category]')];
  const filterMeta = byId('docs-filter-meta');
  const filterStatus = byId('docs-filter-status');
  const resetBtn = byId('docs-filter-reset');
  let activeCat = 'all';

  function applyDocsFilter() {
    const query = (filterInput?.value || '').trim().toLowerCase();
    let visibleLinks = 0;
    let visibleSections = 0;

    for (const section of sections) {
      const cat = section.dataset.docsCategory || '';
      const matchesCat = activeCat === 'all' || cat === activeCat;
      const items = [...section.querySelectorAll('ul li')];
      if (!matchesCat) {
        section.hidden = true;
        continue;
      }
      if (!query) {
        section.hidden = false;
        for (const item of items) item.hidden = false;
        visibleLinks += items.length;
        visibleSections += 1;
        continue;
      }

      const introText = (section.querySelector('div')?.textContent || '').toLowerCase();
      const sectionMatches = introText.includes(query);
      let matchedInSection = 0;
      for (const item of items) {
        const href = (item.querySelector('a')?.getAttribute('href') || '').toLowerCase();
        const text = (item.textContent || '').toLowerCase();
        const match = text.includes(query) || href.includes(query);
        item.hidden = !match;
        if (match) matchedInSection += 1;
      }
      if (matchedInSection === 0 && sectionMatches) {
        for (const item of items) item.hidden = false;
        matchedInSection = items.length;
      }
      const showSection = matchedInSection > 0;
      section.hidden = !showSection;
      if (showSection) {
        visibleLinks += matchedInSection;
        visibleSections += 1;
      }
    }

    const isFiltered = activeCat !== 'all' || Boolean(query);
    if (filterMeta) filterMeta.hidden = !isFiltered;
    if (resetBtn) resetBtn.hidden = !isFiltered;
    if (filterStatus) {
      if (!isFiltered) {
        filterStatus.textContent = '';
      } else if (visibleLinks === 0) {
        filterStatus.textContent = `No matching links for "${(filterInput?.value || '').trim()}".`;
      } else {
        filterStatus.textContent = `Showing ${visibleLinks} link${visibleLinks === 1 ? '' : 's'} across ${visibleSections} section${visibleSections === 1 ? '' : 's'}.`;
      }
    }
  }

  for (const btn of catButtons) {
    btn.addEventListener('click', () => {
      activeCat = btn.dataset.docsCat || 'all';
      for (const b of catButtons) {
        b.setAttribute('aria-pressed', String(b === btn));
      }
      applyDocsFilter();
    });
  }

  if (filterInput) {
    filterInput.addEventListener('input', applyDocsFilter);
  }

  if (resetBtn) {
    resetBtn.addEventListener('click', () => {
      activeCat = 'all';
      if (filterInput) filterInput.value = '';
      for (const b of catButtons) {
        b.setAttribute('aria-pressed', String(b.dataset.docsCat === 'all'));
      }
      applyDocsFilter();
      filterInput?.focus();
    });
  }
}

function resolveDefaultFormat(el, cmdText) {
  const explicit = (el?.dataset?.defaultFormat || '').trim().toLowerCase();
  if (explicit === 'json' || explicit === 'text') return explicit;
  return /(?:^|\s)--json(?:\s|$)/.test(String(cmdText || '')) ? 'json' : 'text';
}

for (const card of document.querySelectorAll('.fixture-card[data-fixture-cmd]')) {
  const cmdId = card.dataset.fixtureCmd;
  const runBtn = card.querySelector('[data-fixture-run]');
  const formatBtns = [...card.querySelectorAll('[data-format]')];
  const outputBox = card.querySelector('[data-fixture-output]');
  const textPre = card.querySelector('[data-fixture-text]');
  const jsonPre = card.querySelector('[data-fixture-json]');
  const statusBadge = card.querySelector('[data-fixture-status]');
  const liveEl = card.querySelector('.fixture-live');
  const cmdText = (card.querySelector('.fixture-cmd')?.textContent || cmdId || '').trim();
  let activeFormat = resolveDefaultFormat(card, cmdText);

  for (const btn of formatBtns) {
    btn.setAttribute('aria-pressed', String(btn.dataset.format === activeFormat));
  }

  function renderFixtureCard() {
    const fx = cliFixtures[cmdId];
    if (!fx) return;
    if (outputBox) outputBox.hidden = false;
    if (textPre) {
      textPre.textContent = fx.diff;
      textPre.hidden = activeFormat !== 'text';
    }
    if (jsonPre) {
      jsonPre.textContent = fx.json != null
        ? JSON.stringify(fx.json, null, 2)
        : (fx.jsonNotice || 'Plain-text output only.');
      jsonPre.hidden = activeFormat !== 'json';
    }
    if (statusBadge) {
      statusBadge.textContent = fx.status;
      statusBadge.classList.add('is-ok');
    }
    if (runBtn) {
      runBtn.setAttribute('aria-expanded', 'true');
      runBtn.textContent = 'Run again';
    }
    for (const btn of formatBtns) {
      btn.setAttribute('aria-pressed', String(btn.dataset.format === activeFormat));
    }
    if (liveEl) {
      liveEl.classList.remove('is-error');
      liveEl.textContent = `Loaded ${activeFormat.toUpperCase()} output for ${cmdText}.`;
    }
  }

  if (runBtn) {
    runBtn.addEventListener('click', renderFixtureCard);
  }
  for (const btn of formatBtns) {
    btn.addEventListener('click', () => {
      activeFormat = btn.dataset.format || 'text';
      renderFixtureCard();
    });
  }
}

if (byId('wb-views-filter')) {
  const wbCatBtns = [...document.querySelectorAll('#wb-views-filter [data-wb-cat]')];
  const wbItems = [...document.querySelectorAll('#workbench-views .wb-view-grid li[data-wb-category]')];
  const wbStatus = byId('wb-views-status');
  const totalViews = wbItems.length;
  let activeWbCat = 'all';

  function applyWbViewsFilter() {
    let visible = 0;
    for (const item of wbItems) {
      const match = activeWbCat === 'all' || item.dataset.wbCategory === activeWbCat;
      item.hidden = !match;
      if (match) visible += 1;
    }
    for (const btn of wbCatBtns) {
      btn.setAttribute('aria-pressed', String(btn.dataset.wbCat === activeWbCat));
    }
    if (wbStatus) {
      wbStatus.textContent = activeWbCat === 'all'
        ? `${totalViews} views`
        : `Showing ${visible} of ${totalViews} views`;
    }
  }

  for (const btn of wbCatBtns) {
    btn.addEventListener('click', () => {
      activeWbCat = btn.dataset.wbCat || 'all';
      applyWbViewsFilter();
    });
  }
}

for (const probeBtn of document.querySelectorAll('.capability-probe[data-probe-cmd]')) {
  const cmdId = probeBtn.dataset.probeCmd;
  const panelId = probeBtn.getAttribute('aria-controls');
  const panel = panelId ? byId(panelId) : null;
  if (!panel) continue;
  const statusEl = panel.querySelector('[data-probe-status]');
  const textPre = panel.querySelector('[data-probe-text]');
  const jsonPre = panel.querySelector('[data-probe-json]');
  const liveEl = panel.querySelector('.probe-live');
  const formatBtns = [...panel.querySelectorAll('[data-format]')];
  const cmdText = (probeBtn.dataset.probeCli || panel.querySelector('.probe-cmd')?.textContent || cmdId || '').trim();
  let activeFormat = resolveDefaultFormat(probeBtn, cmdText);
  let open = false;

  for (const btn of formatBtns) {
    btn.setAttribute('aria-pressed', String(btn.dataset.format === activeFormat));
  }

  function renderProbe() {
    const fx = cliFixtures[cmdId];
    if (!fx) return;
    if (statusEl) {
      statusEl.textContent = fx.status;
      statusEl.classList.add('is-ok');
    }
    if (textPre) {
      textPre.textContent = fx.diff;
      textPre.hidden = activeFormat !== 'text';
    }
    if (jsonPre) {
      jsonPre.textContent = fx.json != null
        ? JSON.stringify(fx.json, null, 2)
        : (fx.jsonNotice || 'Plain-text output only.');
      jsonPre.hidden = activeFormat !== 'json';
    }
    for (const btn of formatBtns) {
      btn.setAttribute('aria-pressed', String(btn.dataset.format === activeFormat));
    }
    if (liveEl) {
      liveEl.classList.remove('is-error');
      liveEl.textContent = `Loaded ${activeFormat.toUpperCase()} output for ${cmdText}.`;
    }
  }

  probeBtn.addEventListener('click', () => {
    open = !open;
    panel.hidden = !open;
    probeBtn.setAttribute('aria-expanded', String(open));
    probeBtn.setAttribute('aria-pressed', String(open));
    probeBtn.textContent = open ? 'Hide probe' : 'Try probe';
    if (open) renderProbe();
  });

  for (const btn of formatBtns) {
    btn.addEventListener('click', () => {
      activeFormat = btn.dataset.format || 'text';
      renderProbe();
    });
  }
}

/* @status-only-start */
if (byId('status-capability-filter')) {
  const statusCatBtns = [...document.querySelectorAll('#status-capability-filter [data-status-cat]')];
  const capabilityRows = [...document.querySelectorAll('.availability tbody tr[data-status-category]')];
  const countEl = byId('status-capability-count');
  const totalRows = capabilityRows.length;
  let activeStatusCat = 'all';

  function applyStatusCategoryFilter() {
    let visible = 0;
    for (const row of capabilityRows) {
      const match = activeStatusCat === 'all' || row.dataset.statusCategory === activeStatusCat;
      row.hidden = !match;
      if (match) visible += 1;
    }
    for (const btn of statusCatBtns) {
      btn.setAttribute('aria-pressed', String(btn.dataset.statusCat === activeStatusCat));
    }
    if (countEl) {
      countEl.textContent = `Showing ${visible} of ${totalRows} local capabilit${totalRows === 1 ? 'y' : 'ies'}`;
    }
  }

  for (const btn of statusCatBtns) {
    btn.addEventListener('click', () => {
      activeStatusCat = btn.dataset.statusCat || 'all';
      applyStatusCategoryFilter();
    });
  }
}

if (byId('status-profile-controls')) {
  const platformBtns = [...document.querySelectorAll('[data-status-platform]')];
  const profileBtns = [...document.querySelectorAll('[data-status-profile]')];
  const summaryEl = byId('status-readiness-summary');
  const caveatItems = [...document.querySelectorAll('.limitations dl div[data-caveat-id]')];

  const platformCaveats = {
    macos: ['preview', 'macos-signing'],
    linux: ['preview', 'draft-formats'],
    windows: ['draft-formats', 'software-keys']
  };
  const profileCaveats = {
    composite: ['software-keys'],
    strict: ['compliance', 'software-keys']
  };
  const summaries = {
    'macos:composite': 'macOS + Composite ML-DSA-87 + P-384: Clear Gatekeeper quarantine for ad-hoc signed archives; device keys are software-only and formats remain unfrozen drafts.',
    'macos:strict': 'macOS + Strict ML-DSA-87: Clear Gatekeeper quarantine for ad-hoc signed archives; strict ML-DSA-87 is not CNSA 2.0 or FIPS compliant and uses software-only keys.',
    'linux:composite': 'Linux + Composite ML-DSA-87 + P-384: Prebuilt archives and GHCR containers are evaluation-only with unfrozen draft formats and software-only device keys.',
    'linux:strict': 'Linux + Strict ML-DSA-87: Prebuilt archives and GHCR containers are evaluation-only; strict ML-DSA-87 is not CNSA 2.0 or FIPS compliant and uses software-only keys.',
    'windows:composite': 'Windows + Composite ML-DSA-87 + P-384: Unfrozen draft file formats may change before 1.0, and device keys are protected by OS filesystem permissions (software-only).',
    'windows:strict': 'Windows + Strict ML-DSA-87: Strict ML-DSA-87 is not CNSA 2.0 or FIPS compliant, device keys are software-only, and file formats remain unfrozen drafts.'
  };

  let activePlatform = 'macos';
  let activeProfile = 'composite';

  function renderStatusProfile() {
    for (const btn of platformBtns) {
      btn.setAttribute('aria-pressed', String(btn.dataset.statusPlatform === activePlatform));
    }
    for (const btn of profileBtns) {
      btn.setAttribute('aria-pressed', String(btn.dataset.statusProfile === activeProfile));
    }
    const highlighted = new Set([
      ...(platformCaveats[activePlatform] || []),
      ...(profileCaveats[activeProfile] || [])
    ]);
    for (const item of caveatItems) {
      item.classList.toggle('is-highlighted', highlighted.has(item.dataset.caveatId));
    }
    if (summaryEl) {
      summaryEl.textContent = summaries[`${activePlatform}:${activeProfile}`] || '';
    }
  }

  for (const btn of platformBtns) {
    btn.addEventListener('click', () => {
      activePlatform = btn.dataset.statusPlatform || 'macos';
      renderStatusProfile();
    });
  }
  for (const btn of profileBtns) {
    btn.addEventListener('click', () => {
      activeProfile = btn.dataset.statusProfile || 'composite';
      renderStatusProfile();
    });
  }
  renderStatusProfile();
}
/* @status-only-end */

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
    return `Unable to reach the billing service (${action}) from this local preview environment. Run pqvcs-billing-service locally or contact enterprise@ordinality.dev.`;
  }
  return `Unable to reach the billing service (${action}). Check your network connection and try again, or contact enterprise@ordinality.dev.`;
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
  const seatsRange = byId('team-seats-range');
  const seatsInput = byId('team-seats');
  const reposInput = byId('team-repos');
  const totalEl = byId('team-annual-total');
  const breakdownEl = byId('team-summary-breakdown');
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
    if (totalEl) totalEl.textContent = `$${annual.toLocaleString('en-US')} / year`;
    if (breakdownEl) {
      breakdownEl.textContent = `${seats} seat${seats === 1 ? '' : 's'} \u00d7 $49/mo \u00d7 12 months \u00b7 ${repos} repo${repos === 1 ? '' : 's'}`;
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
  const pilotResult = byId('pilot-result');
  const pilotDownloadBtn = byId('pilot-download-btn');
  let issuedPilotText = '';

  pilotDownloadBtn?.addEventListener('click', () => {
    if (issuedPilotText) triggerLicenseDownload('license.txt', issuedPilotText);
  });

  pilotForm?.addEventListener('submit', async event => {
    event.preventDefault();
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
    pilotStatus.textContent = 'Issuing 30-day ML-DSA-87 Pilot license...';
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
          max_repos: maxRepos
        })
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok || !data.license_text) {
        pilotStatus.textContent = data.error || `Pilot issuance failed (HTTP ${res.status}).`;
        return;
      }
      issuedPilotText = data.license_text;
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
