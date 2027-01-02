(() => {
  'use strict';

  const SUPPORT = 'enterprise@ordinality.dev';
  const TENANT_ERR = 'Enter a valid 32-character non-zero hex Tenant ID.';
  const byId = id => document.getElementById(id);
  const val = id => String(byId(id)?.value || '').trim();
  const mk = (tag, props) => Object.assign(document.createElement(tag), props);

  function triggerDownload(filename, text) {
    const url = URL.createObjectURL(new Blob([text], { type: 'text/plain;charset=utf-8' }));
    const a = mk('a', { href: url, download: filename });
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  function normalizeTenant(raw) {
    const hex = String(raw || '').trim().toLowerCase();
    return /^[0-9a-f]{32}$/.test(hex) && !/^0{32}$/.test(hex) ? hex : null;
  }

  function clampInt(raw, min, max, fallback) {
    const n = Number.parseInt(String(raw ?? '').trim(), 10);
    return Number.isNaN(n) ? fallback : Math.min(max, Math.max(min, n));
  }

  function strictInt(raw, min, max) {
    const s = String(raw ?? '').trim();
    if (!/^\d+$/.test(s)) return null;
    const n = Number(s);
    return Number.isSafeInteger(n) && n >= min && n <= max ? n : null;
  }

  function isLocalHost() {
    const h = String(window.location?.hostname || '').toLowerCase();
    return !h || h === 'localhost' || h === '127.0.0.1' || h === '[::1]' || h.endsWith('.local');
  }

  const unreachableMsg = action =>
    isLocalHost()
      ? `Unable to reach the Ordinality billing service (${action}) from this local preview environment. Run pqvcs-billing-service locally or contact ${SUPPORT}.`
      : `The Ordinality billing service is temporarily unavailable (${action}). Please try again later or contact ${SUPPORT}.`;

  const previewMsg = action =>
    `Online self-serve billing (${action}) is disabled during the early developer preview. Run pqvcs-appliance bootstrap --local-evaluation-pilot for local evaluation or contact ${SUPPORT}.`;

  function billingConfig(root) {
    const apiBase = (root.dataset.billingApi || '').replace(/\/+$/, '');
    const live = String(root.dataset.billingMode || '').trim().toLowerCase() === 'live' && Boolean(apiBase);
    return { apiBase, live };
  }

  async function postJson(url, body, headers) {
    const res = await fetch(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', ...headers },
      body: JSON.stringify(body)
    });
    return { res, data: await res.json().catch(() => ({})) };
  }

  function createAsyncLock(buttons, shouldDisable = () => false) {
    let locked = false;
    const list = (Array.isArray(buttons) ? buttons : [buttons]).filter(Boolean);
    return {
      isLocked: () => locked,
      async run(task) {
        if (locked) return;
        locked = true;
        let keep = false;
        for (const b of list) {
          b.disabled = true;
          b.setAttribute('aria-busy', 'true');
        }
        try {
          return await task({ keepLocked: () => { keep = true; } });
        } finally {
          if (!keep) {
            locked = false;
            for (const b of list) {
              b.disabled = Boolean(shouldDisable(b));
              b.removeAttribute('aria-busy');
            }
          }
        }
      }
    };
  }

  function createChallengeFlow(cfg) {
    let pending = false;
    const lock = createAsyncLock([cfg.submitBtn, cfg.resendBtn]);
    function setPending(next) {
      pending = next;
      if (cfg.codeField) cfg.codeField.hidden = !next;
      if (cfg.resendBtn) cfg.resendBtn.hidden = !next;
      if (cfg.submitBtn) cfg.submitBtn.textContent = next ? cfg.pendingLabel : 'Send verification code';
      if (next) cfg.codeInput?.focus();
      else if (cfg.codeInput) cfg.codeInput.value = '';
    }
    for (const id of cfg.resetIds) {
      byId(id)?.addEventListener('input', () => { if (pending) setPending(false); });
    }
    async function request(identity) {
      if (!cfg.live) {
        cfg.statusEl.textContent = previewMsg(cfg.previewAction);
        return;
      }
      await lock.run(async () => {
        cfg.statusEl.textContent = cfg.sendingMsg;
        cfg.onStart?.();
        try {
          const { res, data } = await postJson(cfg.challengeUrl, cfg.buildBody(identity));
          if (!res.ok) {
            cfg.statusEl.textContent = data.error || `Unable to send verification code (HTTP ${res.status}).`;
            return;
          }
          setPending(true);
          cfg.statusEl.textContent = data.message || cfg.sentMsg;
        } catch {
          cfg.statusEl.textContent = unreachableMsg(cfg.unreachableAction);
        }
      });
    }
    cfg.resendBtn?.addEventListener('click', async () => {
      if (lock.isLocked()) return;
      const identity = cfg.readIdentity();
      if (identity) await request(identity);
    });
    return { isPending: () => pending, setPending, lock, request };
  }

  function consumeCheckoutParam() {
    const search = window.location?.search || '';
    if (!search) return null;
    const params = new URLSearchParams(search);
    const state = params.get('checkout');
    if (!state) return null;
    params.delete('checkout');
    const qs = params.toString();
    window.history?.replaceState?.(
      null,
      '',
      `${window.location.pathname || ''}${qs ? `?${qs}` : ''}${window.location.hash || ''}`
    );
    return state;
  }

  function showBanner(id, message, cls) {
    const el = byId(id);
    if (!el) return;
    el.textContent = message;
    el.classList.remove('is-success', 'is-cancelled');
    if (cls) el.classList.add(cls);
    el.hidden = false;
  }

  if (byId('pricing-configurator')) {
    const root = byId('pricing-configurator');
    const { apiBase, live } = billingConfig(root);
    const seatsRange = byId('team-seats-range');
    const seatsInput = byId('team-seats');
    const reposInput = byId('team-repos');
    const totalEl = byId('team-annual-total');
    const breakdownEl = byId('team-summary-breakdown');
    const licensePreviewEl = byId('license-quota-preview');
    const previewGate = byId('team-preview-gate');
    const checkoutStatus = byId('team-checkout-status');
    const checkoutLock = createAsyncLock([byId('team-checkout-submit')]);
    const tierCards = Array.from(document.querySelectorAll('.pricing-card[data-pricing-tier]'));
    const tierButtons = Array.from(document.querySelectorAll('[data-select-tier]'));
    const TIER_META = {
      community: { label: 'Community', minSeats: 1, maxSeats: 250, defaultSeats: 10 },
      pilot: { label: 'Pilot', minSeats: 1, maxSeats: 25, defaultSeats: 10 },
      team: { label: 'Team', minSeats: 1, maxSeats: 50, defaultSeats: 10 },
      enterprise: { label: 'Enterprise', minSeats: 51, maxSeats: 250, defaultSeats: 60 }
    };
    let activeTier = 'team';

    if (consumeCheckoutParam() === 'cancelled' && live) {
      showBanner(
        'pricing-checkout-banner',
        'Stripe Checkout was cancelled. No charge was made\u2014adjust your seats or repositories below to try again.',
        'is-cancelled'
      );
    }

    function syncTierCards() {
      for (const card of tierCards) {
        const tier = card.dataset.pricingTier;
        const selected = tier === activeTier;
        card.classList.toggle('is-featured', selected);
        card.setAttribute('data-selected', selected ? 'true' : 'false');
      }
      for (const btn of tierButtons) {
        const tier = btn.dataset.selectTier;
        const meta = TIER_META[tier];
        const selected = tier === activeTier;
        btn.setAttribute('aria-pressed', selected ? 'true' : 'false');
        if (meta) {
          btn.textContent = selected ? `Selected: ${meta.label}` : `Select ${meta.label}`;
        }
      }
    }

    function updatePreviewMailto({ tierLabel, seatsText, reposText, estimateText }) {
      if (!previewGate) return;
      const subject = `Ordinality ${tierLabel} License (${seatsText}, ${reposText})`;
      const body = `Hello Ordinality team,\n\nI would like to request a signed ${tierLabel} license.txt with the following estimate:\n- Tier: ${tierLabel}\n- Seats: ${seatsText}\n- Repositories: ${reposText}\n- Estimated annual total: ${estimateText}\n- Organization: \n- Appliance Tenant ID (32-char hex): `;
      const href = `mailto:${SUPPORT}?subject=${encodeURIComponent(subject)}&body=${encodeURIComponent(body)}`;
      for (const a of previewGate.querySelectorAll('a')) {
        if (String(a.getAttribute('href') || '').startsWith(`mailto:${SUPPORT}`)) a.setAttribute('href', href);
      }
    }

    function updateEstimate(commit = false) {
      const isCommunity = activeTier === 'community';
      for (const ctrl of [seatsRange, seatsInput, reposInput]) {
        if (ctrl) ctrl.disabled = isCommunity;
      }

      if (isCommunity) {
        syncTierCards();
        if (totalEl) totalEl.textContent = '$0 / forever';
        if (breakdownEl) breakdownEl.textContent = 'Apache-2.0 open core \u00b7 Unlimited local repos and contributors';
        if (licensePreviewEl) {
          licensePreviewEl.textContent =
            'tier: community\n' +
            'max_seats: unlimited\n' +
            'max_repos: unlimited\n' +
            'mode: local-cli (Apache-2.0, no license.txt required)\n' +
            'verification: self-hosted-single-tenant appliance requires Pilot, Team, or Enterprise';
        }
        updatePreviewMailto({
          tierLabel: 'Community',
          seatsText: 'unlimited',
          reposText: 'unlimited',
          estimateText: '$0 / forever (Apache-2.0)'
        });
        return;
      }

      const rawSeats = Number.parseInt(String(seatsInput?.value ?? '').trim(), 10);
      if (!Number.isNaN(rawSeats)) {
        if (rawSeats > 50) {
          activeTier = 'enterprise';
        } else if (activeTier === 'enterprise' && rawSeats >= 1) {
          activeTier = 'team';
        } else if (activeTier === 'pilot' && rawSeats > 25) {
          activeTier = 'team';
        }
      }

      const meta = TIER_META[activeTier] || TIER_META.team;
      const seatMin = activeTier === 'enterprise' ? 51 : 1;
      const seatMax = meta.maxSeats;
      const repoMax = activeTier === 'pilot' ? 25 : activeTier === 'team' ? 50 : 250;
      const fallbackSeats = meta.defaultSeats;
      const fallbackRepos = activeTier === 'enterprise' ? 60 : 10;

      const seats = clampInt(seatsInput?.value, seatMin, seatMax, fallbackSeats);
      const repos = clampInt(reposInput?.value, 1, repoMax, fallbackRepos);
      if (seatsRange) seatsRange.value = String(seats);
      if (commit) {
        if (seatsInput) seatsInput.value = String(seats);
        if (reposInput) reposInput.value = String(repos);
      }

      syncTierCards();

      const seatLabel = `${seats} seat${seats === 1 ? '' : 's'}`;
      const repoLabel = `${repos} repo${repos === 1 ? '' : 's'}`;
      let totalText;
      let breakdownText;
      let previewText;

      if (activeTier === 'pilot') {
        totalText = '$0 / 30 days';
        breakdownText = `${seatLabel} \u00b7 ${repoLabel} \u00b7 30-day Pilot evaluation (1\u201325 seats)`;
        previewText =
          `tier: pilot\n` +
          `max_seats: ${seats}\n` +
          `max_repos: ${repos}\n` +
          `duration: 30 days\n` +
          `mode: self-hosted-single-tenant\n` +
          `signature: ML-DSA-87 (offline verified)`;
      } else if (activeTier === 'enterprise') {
        totalText = `$${(seats * 99 * 12).toLocaleString('en-US')} / year`;
        breakdownText = `${seatLabel} \u00d7 $99/mo \u00d7 12 months \u00b7 ${repoLabel} \u00b7 Enterprise custom contract`;
        previewText =
          `tier: enterprise\n` +
          `max_seats: ${seats}\n` +
          `max_repos: ${repos}\n` +
          `mode: self-hosted-single-tenant\n` +
          `signature: ML-DSA-87 (offline verified)`;
      } else {
        totalText = `$${(seats * 49 * 12).toLocaleString('en-US')} / year`;
        breakdownText = `${seatLabel} \u00d7 $49/mo \u00d7 12 months \u00b7 ${repoLabel}`;
        previewText =
          `tier: team\n` +
          `max_seats: ${seats}\n` +
          `max_repos: ${repos}\n` +
          `mode: self-hosted-single-tenant\n` +
          `signature: ML-DSA-87 (offline verified)`;
      }

      if (totalEl) totalEl.textContent = totalText;
      if (breakdownEl) breakdownEl.textContent = breakdownText;
      if (licensePreviewEl) licensePreviewEl.textContent = previewText;

      updatePreviewMailto({
        tierLabel: meta.label,
        seatsText: seatLabel,
        reposText: repoLabel,
        estimateText: totalText
      });
    }

    function selectTier(tier) {
      if (!TIER_META[tier]) return;
      activeTier = tier;
      if (tier === 'pilot') {
        const curSeats = clampInt(seatsInput?.value, 1, 250, 10);
        const curRepos = clampInt(reposInput?.value, 1, 250, 10);
        if (seatsInput) seatsInput.value = String(Math.min(25, Math.max(1, curSeats)));
        if (reposInput) reposInput.value = String(Math.min(25, Math.max(1, curRepos)));
      } else if (tier === 'team') {
        const curSeats = clampInt(seatsInput?.value, 1, 250, 10);
        const curRepos = clampInt(reposInput?.value, 1, 250, 10);
        if (seatsInput) seatsInput.value = String(Math.min(50, Math.max(1, curSeats)));
        if (reposInput) reposInput.value = String(Math.min(50, Math.max(1, curRepos)));
      } else if (tier === 'enterprise') {
        const curSeats = clampInt(seatsInput?.value, 1, 250, 60);
        const curRepos = clampInt(reposInput?.value, 1, 250, 60);
        if (seatsInput) seatsInput.value = String(curSeats < 51 ? 60 : curSeats);
        if (reposInput) reposInput.value = String(curRepos < 51 ? 60 : curRepos);
      }
      updateEstimate(true);
    }

    for (const btn of tierButtons) {
      btn.addEventListener('click', e => {
        e?.stopPropagation?.();
        selectTier(btn.dataset.selectTier);
      });
    }
    for (const card of tierCards) {
      card.addEventListener('click', e => {
        if (e?.target?.closest?.('a, button')) return;
        selectTier(card.dataset.pricingTier);
      });
    }

    seatsRange?.addEventListener('input', () => {
      if (seatsInput) seatsInput.value = seatsRange.value;
      updateEstimate(false);
    });
    for (const el of [seatsInput, reposInput]) {
      el?.addEventListener('input', () => updateEstimate(false));
      el?.addEventListener('blur', () => updateEstimate(true));
      el?.addEventListener('change', () => updateEstimate(true));
    }
    updateEstimate(true);

    byId('team-checkout-form')?.addEventListener('submit', async e => {
      e.preventDefault();
      if (checkoutLock.isLocked()) return;
      if (!live) {
        checkoutStatus.textContent = previewMsg('checkout');
        return;
      }
      if (seatsInput && !val('team-seats')) seatsInput.value = '10';
      if (reposInput && !val('team-repos')) reposInput.value = '10';
      const email = val('team-email');
      const tenant = normalizeTenant(byId('team-tenant')?.value);
      const maxSeats = strictInt(seatsInput?.value, 1, 50);
      const maxRepos = strictInt(reposInput?.value, 1, 50);
      if (maxSeats === null) {
        checkoutStatus.textContent = 'Enter a whole number of seats between 1 and 50.';
        return;
      }
      if (maxRepos === null) {
        checkoutStatus.textContent = 'Enter a whole number of repositories between 1 and 50.';
        return;
      }
      updateEstimate(true);
      if (!email || !email.includes('@')) {
        checkoutStatus.textContent = 'Enter a valid billing owner email address.';
        return;
      }
      if (!tenant) {
        checkoutStatus.textContent = TENANT_ERR;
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
          checkoutStatus.textContent = unreachableMsg('checkout');
        }
      });
    });

    const pilotStatus = byId('pilot-trial-status');
    const pilotResult = byId('pilot-result');
    let issuedPilotText = '';

    function readPilotIdentity() {
      const workEmail = val('pilot-email');
      const organization = val('pilot-org');
      const tenant = normalizeTenant(byId('pilot-tenant')?.value);
      if (!workEmail || !workEmail.includes('@')) {
        pilotStatus.textContent = 'Enter a valid work email address.';
        return null;
      }
      if (!organization) {
        pilotStatus.textContent = 'Enter your organization name.';
        return null;
      }
      if (!tenant) {
        pilotStatus.textContent = TENANT_ERR;
        return null;
      }
      return { workEmail, organization, tenant };
    }

    const pilot = createChallengeFlow({
      live,
      codeField: byId('pilot-code-field'),
      resendBtn: byId('pilot-resend-btn'),
      submitBtn: byId('pilot-trial-submit'),
      codeInput: byId('pilot-code'),
      statusEl: pilotStatus,
      pendingLabel: 'Verify & issue 30-day Pilot license',
      resetIds: ['pilot-email', 'pilot-tenant'],
      previewAction: 'pilot issuance',
      unreachableAction: 'pilot verification',
      sendingMsg: 'Sending verification code to your work email...',
      sentMsg: 'Verification code sent to your work email. Enter the code below to issue your 30-day Pilot license.',
      challengeUrl: `${apiBase}/v1/billing/pilot/challenge`,
      buildBody: id => ({ work_email: id.workEmail, organization: id.organization, tenant_id_hex: id.tenant }),
      readIdentity: readPilotIdentity,
      onStart: () => { if (pilotResult) pilotResult.hidden = true; }
    });

    byId('pilot-download-btn')?.addEventListener('click', () => {
      if (issuedPilotText) triggerDownload('license.txt', issuedPilotText);
    });

    byId('pilot-trial-form')?.addEventListener('submit', async e => {
      e.preventDefault();
      if (pilot.lock.isLocked()) return;
      if (!live) {
        pilotStatus.textContent = previewMsg('pilot issuance');
        return;
      }
      const id = readPilotIdentity();
      if (!id) return;
      const maxSeats = strictInt(byId('pilot-seats')?.value, 1, 25);
      const maxRepos = strictInt(byId('pilot-repos')?.value, 1, 25);
      if (maxSeats === null) {
        pilotStatus.textContent = 'Enter a whole number of seats between 1 and 25.';
        return;
      }
      if (maxRepos === null) {
        pilotStatus.textContent = 'Enter a whole number of repositories between 1 and 25.';
        return;
      }
      if (!pilot.isPending()) {
        await pilot.request(id);
        return;
      }
      const code = val('pilot-code');
      if (!code) {
        pilotStatus.textContent = 'Enter the verification code sent to your work email.';
        return;
      }
      await pilot.lock.run(async () => {
        pilotStatus.textContent = 'Verifying code and issuing 30-day ML-DSA-87 Pilot license...';
        if (pilotResult) pilotResult.hidden = true;
        try {
          const { res, data } = await postJson(`${apiBase}/v1/billing/pilot`, {
            work_email: id.workEmail,
            organization: id.organization,
            tenant_id_hex: id.tenant,
            max_seats: maxSeats,
            max_repos: maxRepos,
            challenge_code: code
          });
          if (!res.ok || !data.license_text) {
            pilotStatus.textContent = data.error || `Pilot issuance failed (HTTP ${res.status}).`;
            return;
          }
          issuedPilotText = data.license_text;
          pilot.setPending(false);
          pilotStatus.textContent = `Issued 30-day Pilot license ${data.license_id || ''} (${data.max_seats} seats, ${data.max_repos} repos).`;
          if (pilotResult) pilotResult.hidden = false;
        } catch {
          pilotStatus.textContent = unreachableMsg('pilot issuance');
        }
      });
    });
  }

  if (byId('license-portal')) {
    const root = byId('license-portal');
    const { apiBase, live } = billingConfig(root);
    const authStatus = byId('portal-auth-status');
    const logoutBtn = byId('portal-logout-btn');
    const stripeBtn = byId('portal-stripe-btn');
    const refreshBtn = byId('portal-refresh-btn');
    const sessionStatus = byId('portal-session-status');
    const countPill = byId('portal-license-count');
    const tbody = byId('portal-licenses-tbody');
    let portalToken = '';
    const notSignedIn = () => !portalToken;
    const refreshLock = createAsyncLock([refreshBtn], notSignedIn);
    const stripeLock = createAsyncLock([stripeBtn], notSignedIn);

    if (consumeCheckoutParam() === 'success' && live) {
      showBanner(
        'portal-checkout-banner',
        'Payment received. Sign in below with your billing owner email and appliance Tenant ID to download your ML-DSA-87 signed license.txt.',
        'is-success'
      );
    }

    function setSignedIn(on) {
      if (stripeBtn) stripeBtn.disabled = !on;
      if (refreshBtn) refreshBtn.disabled = !on;
      if (logoutBtn) logoutBtn.hidden = !on;
    }

    function renderEmpty(msg) {
      if (!tbody) return;
      tbody.textContent = '';
      const tr = document.createElement('tr');
      tr.appendChild(mk('td', { colSpan: 6, className: 'fine', textContent: msg }));
      tbody.appendChild(tr);
    }

    function readPortalIdentity() {
      const email = val('portal-email');
      const tenant = normalizeTenant(byId('portal-tenant')?.value);
      if (!email || !email.includes('@') || !tenant) {
        authStatus.textContent = 'Enter a valid billing owner email and 32-character hex Tenant ID.';
        return null;
      }
      return { email, tenant };
    }

    const portal = createChallengeFlow({
      live,
      codeField: byId('portal-code-field'),
      resendBtn: byId('portal-resend-btn'),
      submitBtn: byId('portal-auth-submit'),
      codeInput: byId('portal-code'),
      statusEl: authStatus,
      pendingLabel: 'Verify & sign in',
      resetIds: ['portal-email', 'portal-tenant'],
      previewAction: 'portal authentication',
      unreachableAction: 'authentication',
      sendingMsg: 'Sending verification code...',
      sentMsg: 'If the email and tenant ID match a billing account, a verification code has been sent.',
      challengeUrl: `${apiBase}/v1/billing/portal/auth/challenge`,
      buildBody: id => ({ email: id.email, tenant_id_hex: id.tenant }),
      readIdentity: readPortalIdentity
    });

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
        triggerDownload(`license-${licenseId}.txt`, await res.text());
      } catch {
        sessionStatus.textContent = unreachableMsg('license download');
      }
    }

    async function loadLicenses() {
      if (!portalToken) return;
      await refreshLock.run(async () => {
        if (countPill) countPill.textContent = 'Loading...';
        try {
          const res = await fetch(`${apiBase}/v1/billing/portal/licenses`, {
            headers: { Authorization: `Bearer ${portalToken}` }
          });
          const data = await res.json().catch(() => ({}));
          if (!res.ok || !Array.isArray(data.licenses)) {
            if (countPill) countPill.textContent = 'Error';
            renderEmpty(data.error || `Failed to load licenses (HTTP ${res.status}).`);
            return;
          }
          const list = data.licenses;
          if (countPill) {
            countPill.textContent = `${list.length} license${list.length === 1 ? '' : 's'}`;
            countPill.classList.toggle('is-ok', list.length > 0);
          }
          if (!list.length) {
            renderEmpty('No signed licenses issued yet for this tenant.');
            return;
          }
          tbody.textContent = '';
          for (const rec of list) {
            const tr = document.createElement('tr');
            for (const textContent of [
              rec.license_id || '',
              rec.tier || '',
              `${rec.max_seats || 0} seats / ${rec.max_repos || 0} repos`,
              rec.expires_at_ms ? new Date(rec.expires_at_ms).toISOString().slice(0, 10) : '',
              rec.source_event || ''
            ]) {
              tr.appendChild(mk('td', { textContent }));
            }
            const td = document.createElement('td');
            const btn = mk('button', { type: 'button', className: 'btn outline portal-dl-btn', textContent: 'Download license.txt' });
            const dlLock = createAsyncLock([btn]);
            btn.addEventListener('click', () => (portalToken ? dlLock.run(() => downloadLicense(rec.license_id)) : undefined));
            td.appendChild(btn);
            tr.appendChild(td);
            tbody.appendChild(tr);
          }
        } catch {
          if (countPill) countPill.textContent = 'Offline';
          renderEmpty(unreachableMsg('license list'));
        }
      });
    }

    byId('portal-auth-form')?.addEventListener('submit', async e => {
      e.preventDefault();
      if (portal.lock.isLocked()) return;
      if (!live) {
        authStatus.textContent = previewMsg('portal authentication');
        return;
      }
      const id = readPortalIdentity();
      if (!id) return;
      if (!portal.isPending()) {
        await portal.request(id);
        return;
      }
      const code = val('portal-code');
      if (!code) {
        authStatus.textContent = 'Enter the verification code sent to your billing owner email.';
        return;
      }
      await portal.lock.run(async () => {
        authStatus.textContent = 'Verifying code...';
        try {
          const { res, data } = await postJson(`${apiBase}/v1/billing/portal/auth`, {
            email: id.email,
            tenant_id_hex: id.tenant,
            challenge_code: code
          });
          if (!res.ok || !data.access_token) {
            authStatus.textContent = data.error || `Authentication failed (HTTP ${res.status}).`;
            return;
          }
          portalToken = data.access_token;
          portal.setPending(false);
          setSignedIn(true);
          authStatus.textContent = `Signed in as ${data.email} for tenant ${data.tenant_id_hex}.`;
          await loadLicenses();
        } catch {
          authStatus.textContent = unreachableMsg('authentication');
        }
      });
    });

    logoutBtn?.addEventListener('click', async () => {
      const token = portalToken;
      portalToken = '';
      portal.setPending(false);
      setSignedIn(false);
      authStatus.textContent = 'Signed out.';
      if (sessionStatus) sessionStatus.textContent = '';
      if (countPill) {
        countPill.textContent = 'Sign in to view';
        countPill.classList.remove('is-ok');
      }
      renderEmpty('Authenticate above to list and download ML-DSA-87 signed licenses for your tenant.');
      if (token && live) {
        try {
          await fetch(`${apiBase}/v1/billing/portal/logout`, {
            method: 'POST',
            headers: { Authorization: `Bearer ${token}` }
          });
        } catch {}
      }
    });

    refreshBtn?.addEventListener('click', loadLicenses);

    stripeBtn?.addEventListener('click', async () => {
      if (!portalToken) return;
      await stripeLock.run(async ({ keepLocked }) => {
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
          sessionStatus.textContent = unreachableMsg('Stripe Customer Portal');
        }
      });
    });
  }
})();
