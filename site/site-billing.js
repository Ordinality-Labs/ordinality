(() => {
  'use strict';

  const SUPPORT = 'enterprise@ordinality.dev';
  const TENANT_ERR = 'Enter a valid 32-character non-zero hex Tenant ID.';
  const $ = id => document.getElementById(id);
  const val = id => String($(id)?.value || '').trim();
  const mk = (tag, props) => Object.assign(document.createElement(tag), props);
  const txt = (el, s) => { if (el) el.textContent = s; };
  const hide = (el, f) => { if (el) el.hidden = f; };
  const on = (el, ev, fn) => el?.addEventListener(ev, fn);
  const plural = (n, w) => `${n} ${w}${n === 1 ? '' : 's'}`;
  const validEmail = s => Boolean(s && s.includes('@'));
  const authHdr = tok => ({ Authorization: `Bearer ${tok}` });
  const rangeErr = (k, max) => `Enter a whole number of ${k} between 1 and ${max}.`;

  function downloadFile(name, text) {
    const url = URL.createObjectURL(new Blob([text], { type: 'text/plain;charset=utf-8' }));
    const a = mk('a', { href: url, download: name });
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  function normTenant(raw) {
    const h = String(raw || '').trim().toLowerCase();
    return /^[0-9a-f]{32}$/.test(h) && !/^0{32}$/.test(h) ? h : null;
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

  function requireLive(live, el, action) {
    if (live) return true;
    el.textContent = previewMsg(action);
    return false;
  }

  function billingCfg(root) {
    const base = (root.dataset.billingApi || '').replace(/\/+$/, '');
    const live = String(root.dataset.billingMode || '').trim().toLowerCase() === 'live' && Boolean(base);
    return { api: p => `${base}/v1/billing${p}`, live };
  }

  async function postJson(url, body, headers) {
    const res = await fetch(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', ...headers },
      body: JSON.stringify(body)
    });
    return { res, data: await res.json().catch(() => ({})) };
  }

  async function runPost(lock, opts) {
    await lock.run(async ctx => {
      opts.el.textContent = opts.pending;
      opts.before?.();
      try {
        const { res, data } = await postJson(opts.url, opts.body, opts.headers);
        if (!res.ok || (opts.ok && !opts.ok(data))) {
          opts.el.textContent = data.error || `${opts.fail} (HTTP ${res.status}).`;
          return;
        }
        await opts.done(data, ctx);
      } catch {
        opts.el.textContent = unreachableMsg(opts.action);
      }
    });
  }

  function createLock(buttons, shouldDisable = () => false) {
    let locked = false;
    const list = (Array.isArray(buttons) ? buttons : [buttons]).filter(Boolean);
    return {
      isLocked: () => locked,
      async run(task) {
        if (locked) return;
        locked = true;
        let keep = false;
        for (const b of list) { b.disabled = true; b.setAttribute('aria-busy', 'true'); }
        try {
          return await task({ keepLocked: () => { keep = true; } });
        } finally {
          if (!keep) {
            locked = false;
            for (const b of list) { b.disabled = Boolean(shouldDisable(b)); b.removeAttribute('aria-busy'); }
          }
        }
      }
    };
  }

  function createChallenge(cfg) {
    const p = cfg.prefix;
    const codeField = $(`${p}-code-field`);
    const resendBtn = $(`${p}-resend-btn`);
    const codeInput = $(`${p}-code`);
    let pending = false;
    const lock = createLock([cfg.submitBtn, resendBtn]);
    function setPending(next) {
      pending = next;
      hide(codeField, !next);
      hide(resendBtn, !next);
      txt(cfg.submitBtn, next ? cfg.pendingLabel : 'Send verification code');
      if (next) codeInput?.focus();
      else if (codeInput) codeInput.value = '';
    }
    for (const id of [`${p}-email`, `${p}-tenant`]) on($(id), 'input', () => { if (pending) setPending(false); });
    async function request(id) {
      if (!requireLive(cfg.live, cfg.el, cfg.previewAction)) return;
      await runPost(lock, {
        url: cfg.url, body: cfg.body(id), el: cfg.el,
        pending: cfg.sending, action: cfg.unreach, fail: 'Unable to send verification code',
        before: cfg.onStart,
        done: d => { setPending(true); cfg.el.textContent = d.message || cfg.sent; }
      });
    }
    on(resendBtn, 'click', async () => {
      if (lock.isLocked()) return;
      const id = cfg.readId();
      if (id) await request(id);
    });
    return { isPending: () => pending, setPending, lock, request };
  }

  function consumeCheckout() {
    const search = window.location?.search || '';
    if (!search) return null;
    const params = new URLSearchParams(search);
    const state = params.get('checkout');
    if (!state) return null;
    params.delete('checkout');
    const qs = params.toString();
    window.history?.replaceState?.(null, '', `${window.location.pathname || ''}${qs ? `?${qs}` : ''}${window.location.hash || ''}`);
    return state;
  }

  function showBanner(id, msg, cls) {
    const el = $(id);
    if (!el) return;
    el.textContent = msg;
    el.classList.remove('is-success', 'is-cancelled');
    if (cls) el.classList.add(cls);
    el.hidden = false;
  }

  if ($('pricing-configurator')) {
    const { api, live } = billingCfg($('pricing-configurator'));
    const sRange = $('team-seats-range');
    const sIn = $('team-seats');
    const rIn = $('team-repos');
    const totalEl = $('team-annual-total');
    const brkEl = $('team-summary-breakdown');
    const licEl = $('license-quota-preview');
    const gate = $('team-preview-gate');
    const coStatus = $('team-checkout-status');
    const coLock = createLock([$('team-checkout-submit')]);
    const cards = Array.from(document.querySelectorAll('.pricing-card[data-pricing-tier]'));
    const btns = Array.from(document.querySelectorAll('[data-select-tier]'));
    const TIERS = {
      community: ['Community', 1, 250, 10],
      pilot: ['Pilot', 1, 25, 10],
      team: ['Team', 1, 50, 10],
      enterprise: ['Enterprise', 51, 250, 60]
    };
    const FOOTER = 'mode: self-hosted-single-tenant\nsignature: ML-DSA-87 (offline verified)';
    let tier = 'team';

    if (consumeCheckout() === 'cancelled' && live) {
      showBanner('pricing-checkout-banner', 'Stripe Checkout was cancelled. No charge was made\u2014adjust your seats or repositories below to try again.', 'is-cancelled');
    }

    function syncCards() {
      for (const c of cards) {
        const sel = c.dataset.pricingTier === tier;
        c.classList.toggle('is-featured', sel);
        c.setAttribute('data-selected', String(sel));
      }
      for (const b of btns) {
        const t = b.dataset.selectTier;
        const sel = t === tier;
        b.setAttribute('aria-pressed', String(sel));
        if (TIERS[t]) b.textContent = `${sel ? 'Selected: ' : 'Select '}${TIERS[t][0]}`;
      }
    }

    function syncMailto(label, seatsTxt, reposTxt, estTxt) {
      if (!gate) return;
      const subj = `Ordinality ${label} License (${seatsTxt}, ${reposTxt})`;
      const body = `Hello Ordinality team,\n\nI would like to request a signed ${label} license.txt with the following estimate:\n- Tier: ${label}\n- Seats: ${seatsTxt}\n- Repositories: ${reposTxt}\n- Estimated annual total: ${estTxt}\n- Organization: \n- Appliance Tenant ID (32-char hex): `;
      const href = `mailto:${SUPPORT}?subject=${encodeURIComponent(subj)}&body=${encodeURIComponent(body)}`;
      for (const a of gate.querySelectorAll('a')) {
        if (String(a.getAttribute('href') || '').startsWith(`mailto:${SUPPORT}`)) a.setAttribute('href', href);
      }
    }

    function updateEstimate(commit = false) {
      const isComm = tier === 'community';
      for (const c of [sRange, sIn, rIn]) if (c) c.disabled = isComm;
      if (isComm) {
        syncCards();
        txt(totalEl, '$0 / forever');
        txt(brkEl, 'Apache-2.0 open core \u00b7 Unlimited local repos and contributors');
        txt(licEl, 'tier: community\nmax_seats: unlimited\nmax_repos: unlimited\nmode: local-cli (Apache-2.0, no license.txt required)\nverification: self-hosted-single-tenant appliance requires Pilot, Team, or Enterprise');
        syncMailto('Community', 'unlimited', 'unlimited', '$0 / forever (Apache-2.0)');
        return;
      }

      const raw = Number.parseInt(String(sIn?.value ?? '').trim(), 10);
      if (!Number.isNaN(raw)) {
        if (raw > 50) tier = 'enterprise';
        else if ((tier === 'enterprise' && raw >= 1) || (tier === 'pilot' && raw > 25)) tier = 'team';
      }

      const [label, minS, maxS, def] = TIERS[tier] || TIERS.team;
      const seats = clampInt(sIn?.value, minS, maxS, def);
      const repos = clampInt(rIn?.value, 1, maxS, def);
      if (sRange) sRange.value = String(seats);
      if (commit) {
        if (sIn) sIn.value = String(seats);
        if (rIn) rIn.value = String(repos);
      }
      syncCards();

      const sLbl = plural(seats, 'seat');
      const rLbl = plural(repos, 'repo');
      const rate = tier === 'enterprise' ? 99 : 49;
      const total = tier === 'pilot' ? '$0 / 30 days' : `$${(seats * rate * 12).toLocaleString('en-US')} / year`;
      const brk = tier === 'pilot'
        ? `${sLbl} \u00b7 ${rLbl} \u00b7 30-day Pilot evaluation (1\u201325 seats)`
        : `${sLbl} \u00d7 $${rate}/mo \u00d7 12 months \u00b7 ${rLbl}${tier === 'enterprise' ? ' \u00b7 Enterprise custom contract' : ''}`;
      txt(totalEl, total);
      txt(brkEl, brk);
      txt(licEl, [`tier: ${tier}`, `max_seats: ${seats}`, `max_repos: ${repos}`, ...(tier === 'pilot' ? ['duration: 30 days'] : []), FOOTER].join('\n'));
      syncMailto(label, sLbl, rLbl, total);
    }

    function selectTier(next) {
      const m = TIERS[next];
      if (!m) return;
      tier = next;
      if (next !== 'community') {
        const [, minS, maxS, def] = m;
        for (const el of [sIn, rIn]) {
          if (!el) continue;
          const cur = clampInt(el.value, 1, 250, def);
          el.value = String(next === 'enterprise' ? (cur < 51 ? 60 : cur) : Math.min(maxS, Math.max(minS, cur)));
        }
      }
      updateEstimate(true);
    }

    for (const b of btns) on(b, 'click', e => { e?.stopPropagation?.(); selectTier(b.dataset.selectTier); });
    for (const c of cards) on(c, 'click', e => { if (!e?.target?.closest?.('a, button')) selectTier(c.dataset.pricingTier); });
    on(sRange, 'input', () => { if (sIn) sIn.value = sRange.value; updateEstimate(false); });
    for (const el of [sIn, rIn]) {
      on(el, 'input', () => updateEstimate(false));
      on(el, 'blur', () => updateEstimate(true));
      on(el, 'change', () => updateEstimate(true));
    }
    updateEstimate(true);

    on($('team-checkout-form'), 'submit', async e => {
      e.preventDefault();
      if (coLock.isLocked() || !requireLive(live, coStatus, 'checkout')) return;
      if (sIn && !val('team-seats')) sIn.value = '10';
      if (rIn && !val('team-repos')) rIn.value = '10';
      const email = val('team-email');
      const tenant = normTenant($('team-tenant')?.value);
      const maxSeats = strictInt(sIn?.value, 1, 50);
      const maxRepos = strictInt(rIn?.value, 1, 50);
      if (maxSeats === null) { coStatus.textContent = rangeErr('seats', 50); return; }
      if (maxRepos === null) { coStatus.textContent = rangeErr('repositories', 50); return; }
      updateEstimate(true);
      if (!validEmail(email)) { coStatus.textContent = 'Enter a valid billing owner email address.'; return; }
      if (!tenant) { coStatus.textContent = TENANT_ERR; return; }
      await runPost(coLock, {
        url: api('/checkout'),
        body: {
          email, tenant_id_hex: tenant, max_seats: maxSeats, max_repos: maxRepos,
          success_url: `${window.location.origin}/portal/?checkout=success`,
          cancel_url: `${window.location.origin}/pricing/?checkout=cancelled`
        },
        el: coStatus, pending: 'Creating Stripe Checkout session...', action: 'checkout',
        ok: d => Boolean(d.checkout_url), fail: 'Checkout request failed',
        done: (d, { keepLocked }) => { coStatus.textContent = 'Redirecting to Stripe Checkout...'; window.location.assign(d.checkout_url); keepLocked(); }
      });
    });

    const pStatus = $('pilot-trial-status');
    const pResult = $('pilot-result');
    let pilotLicense = '';

    function readPilotId() {
      const email = val('pilot-email');
      const org = val('pilot-org');
      const tenant = normTenant($('pilot-tenant')?.value);
      if (!validEmail(email)) { pStatus.textContent = 'Enter a valid work email address.'; return null; }
      if (!org) { pStatus.textContent = 'Enter your organization name.'; return null; }
      if (!tenant) { pStatus.textContent = TENANT_ERR; return null; }
      return { email, org, tenant };
    }

    const pilot = createChallenge({
      prefix: 'pilot', live, submitBtn: $('pilot-trial-submit'), el: pStatus,
      pendingLabel: 'Verify & issue 30-day Pilot license',
      previewAction: 'pilot issuance', unreach: 'pilot verification',
      sending: 'Sending verification code to your work email...',
      sent: 'Verification code sent to your work email. Enter the code below to issue your 30-day Pilot license.',
      url: api('/pilot/challenge'),
      body: id => ({ work_email: id.email, organization: id.org, tenant_id_hex: id.tenant }),
      readId: readPilotId, onStart: () => hide(pResult, true)
    });

    on($('pilot-download-btn'), 'click', () => { if (pilotLicense) downloadFile('license.txt', pilotLicense); });

    on($('pilot-trial-form'), 'submit', async e => {
      e.preventDefault();
      if (pilot.lock.isLocked() || !requireLive(live, pStatus, 'pilot issuance')) return;
      const id = readPilotId();
      if (!id) return;
      const maxSeats = strictInt($('pilot-seats')?.value, 1, 25);
      const maxRepos = strictInt($('pilot-repos')?.value, 1, 25);
      if (maxSeats === null) { pStatus.textContent = rangeErr('seats', 25); return; }
      if (maxRepos === null) { pStatus.textContent = rangeErr('repositories', 25); return; }
      if (!pilot.isPending()) { await pilot.request(id); return; }
      const code = val('pilot-code');
      if (!code) { pStatus.textContent = 'Enter the verification code sent to your work email.'; return; }
      await runPost(pilot.lock, {
        url: api('/pilot'),
        body: {
          work_email: id.email, organization: id.org, tenant_id_hex: id.tenant,
          max_seats: maxSeats, max_repos: maxRepos, challenge_code: code
        },
        el: pStatus, pending: 'Verifying code and issuing 30-day ML-DSA-87 Pilot license...',
        action: 'pilot issuance', ok: d => Boolean(d.license_text), fail: 'Pilot issuance failed',
        before: () => hide(pResult, true),
        done: d => {
          pilotLicense = d.license_text;
          pilot.setPending(false);
          pStatus.textContent = `Issued 30-day Pilot license ${d.license_id || ''} (${d.max_seats} seats, ${d.max_repos} repos).`;
          hide(pResult, false);
        }
      });
    });
  }

  if ($('license-portal')) {
    const { api, live } = billingCfg($('license-portal'));
    const authEl = $('portal-auth-status');
    const logoutBtn = $('portal-logout-btn');
    const stripeBtn = $('portal-stripe-btn');
    const refreshBtn = $('portal-refresh-btn');
    const sessEl = $('portal-session-status');
    const pill = $('portal-license-count');
    const tbody = $('portal-licenses-tbody');
    let token = '';
    const signedOut = () => !token;
    const refreshLock = createLock([refreshBtn], signedOut);
    const stripeLock = createLock([stripeBtn], signedOut);

    const previewGate = $('portal-preview-gate');
    if (previewGate) {
      const presetBtns = [...previewGate.querySelectorAll('[data-preview-preset]')];
      const seatsIn = $('portal-preview-seats');
      const reposIn = $('portal-preview-repos');
      const expSel = $('portal-preview-expiry');
      const mailto = $('portal-preview-mailto');
      const idEl = $('portal-preview-id');
      const tierEl = $('portal-preview-tier');
      const quotasEl = $('portal-preview-quotas');
      const expEl = $('portal-preview-expires');
      const statusEl = $('portal-preview-status');
      const dlBtn = $('portal-preview-download');

      const modeBtns = [...previewGate.querySelectorAll('[data-install-mode]')];
      const localFields = [...previewGate.querySelectorAll('[data-install-local-field]')];
      const remoteFields = [...previewGate.querySelectorAll('[data-install-remote-field]')];
      const licFileIn = $('portal-cmd-license-file');
      const appDirIn = $('portal-cmd-appliance-dir');
      const promoteCb = $('portal-cmd-promote');
      const endpointIn = $('portal-cmd-admin-endpoint');
      const caCertIn = $('portal-cmd-ca-cert');
      const credsIn = $('portal-cmd-credentials');
      const cmdOut = $('portal-cmd-output');

      const st = {
        preset: 'team-25',
        licenseId: 'PREVIEW-TEAM-25',
        tier: 'Team',
        seats: 25,
        repos: 15,
        expiryDays: 365,
        mode: 'local'
      };

      const shellArg = raw => (/[\s"'\\$`]/.test(raw) ? `'${raw.replace(/'/g, `'\\''`)}'` : raw);
      const isChecked = el => Boolean(el && (typeof el.checked === 'boolean' ? el.checked : el.getAttribute('checked') !== null));
      const expiryUtc = days => {
        const d = new Date();
        d.setUTCDate(d.getUTCDate() + days);
        return d.toISOString().slice(0, 10);
      };

      function renderPreview(commit = false) {
        const seats = clampInt(seatsIn?.value, 1, 50, st.seats);
        const repos = clampInt(reposIn?.value, 1, 50, st.repos);
        const days = clampInt(expSel?.value, 1, 365, st.expiryDays);
        st.seats = seats;
        st.repos = repos;
        st.expiryDays = days;
        if (commit) {
          if (seatsIn) seatsIn.value = String(seats);
          if (reposIn) reposIn.value = String(repos);
        }
        if (expSel) expSel.value = String(days);
        const sLbl = plural(seats, 'seat');
        const rLbl = plural(repos, 'repo');
        const exp = expiryUtc(days);
        const soon = days <= 14;

        txt(idEl, st.licenseId);
        txt(tierEl, st.tier);
        txt(quotasEl, `${sLbl} / ${rLbl}`);
        txt(expEl, exp);
        if (statusEl) {
          statusEl.textContent = soon ? `PREVIEW-UNSIGNED \u00b7 Expiring soon (${days}d)` : 'PREVIEW-UNSIGNED \u00b7 Active';
          statusEl.classList.toggle('is-expiring', soon);
        }
        if (mailto) {
          mailto.textContent = `Email ${SUPPORT} (${sLbl}, ${rLbl})`;
          const subj = `Ordinality ${st.tier} License Request (${sLbl}, ${rLbl})`;
          const body = `Hello Ordinality team,\n\nI would like to request a signed ${st.tier} license.txt:\n- Tier: ${st.tier}\n- Seats: ${seats}\n- Repositories: ${repos}\n- Target expiry horizon: ${days} days\n- Organization: \n- Appliance Tenant ID (32-char hex): `;
          mailto.setAttribute('href', `mailto:${SUPPORT}?subject=${encodeURIComponent(subj)}&body=${encodeURIComponent(body)}`);
        }
      }

      function renderCmd() {
        if (!cmdOut) return;
        const licFile = (licFileIn?.value || '').trim() || './license.txt';
        const lines = ['pqvcs-appliance license-install', `  --license-file ${shellArg(licFile)}`];
        if (st.mode === 'remote') {
          const ep = (endpointIn?.value || '').trim() || 'https://appliance.internal:8448';
          const ca = (caCertIn?.value || '').trim() || '/etc/ordinality/ca.der';
          const cr = (credsIn?.value || '').trim() || '/etc/ordinality/operator-credentials.conf';
          lines.push(`  --admin-endpoint ${shellArg(ep)}`);
          if (/\/\/127\.0\.0\.1(?:[:/]|$)/.test(ep)) lines.push('  --server-name appliance.ordinality.local');
          lines.push(`  --ca-cert ${shellArg(ca)}`, `  --credentials ${shellArg(cr)}`);
        } else {
          const dir = (appDirIn?.value || '').trim() || '/var/lib/ordinality';
          lines.push(`  --appliance-dir ${shellArg(dir)}`);
          if (isChecked(promoteCb)) lines.push('  --promote-production');
        }
        cmdOut.textContent = lines.join(' \\\n');
      }

      function setMode(next) {
        st.mode = next === 'remote' ? 'remote' : 'local';
        const remote = st.mode === 'remote';
        for (const b of modeBtns) b.setAttribute('aria-pressed', String(b.dataset.installMode === st.mode));
        for (const el of localFields) el.hidden = remote;
        for (const el of remoteFields) el.hidden = !remote;
        renderCmd();
      }

      for (const b of presetBtns) {
        on(b, 'click', () => {
          st.preset = b.dataset.previewPreset || 'team-25';
          st.licenseId = b.dataset.licenseId || 'PREVIEW-TEAM-25';
          st.tier = b.dataset.tier || 'Team';
          st.seats = clampInt(b.dataset.seats, 1, 50, 25);
          st.repos = clampInt(b.dataset.repos, 1, 50, 15);
          st.expiryDays = clampInt(b.dataset.expiry, 1, 365, 365);
          for (const o of presetBtns) o.setAttribute('aria-pressed', String(o === b));
          if (seatsIn) seatsIn.value = String(st.seats);
          if (reposIn) reposIn.value = String(st.repos);
          if (expSel) expSel.value = String(st.expiryDays);
          renderPreview(true);
        });
      }

      for (const el of [seatsIn, reposIn]) {
        on(el, 'input', () => renderPreview(false));
        on(el, 'blur', () => renderPreview(true));
        on(el, 'change', () => renderPreview(true));
      }
      on(expSel, 'change', () => renderPreview(true));

      on(dlBtn, 'click', () => {
        const sample = [
          '# ORDINALITY PREVIEW-UNSIGNED SAMPLE LICENSE ARTIFACT',
          '# NOT ML-DSA-87 SIGNED - FOR LOCAL FORMAT INSPECTION ONLY',
          'status=PREVIEW-UNSIGNED',
          `license_id=${st.licenseId}`,
          `tier=${st.tier}`,
          `max_seats=${st.seats}`,
          `max_repos=${st.repos}`,
          `expires_utc=${expiryUtc(st.expiryDays)}`,
          'signature=PREVIEW-UNSIGNED-NOT-VALID-FOR-PRODUCTION'
        ].join('\n');
        downloadFile(`license-${st.licenseId}.txt`, sample);
      });

      for (const b of modeBtns) on(b, 'click', () => setMode(b.dataset.installMode));
      for (const el of [licFileIn, appDirIn, endpointIn, caCertIn, credsIn]) on(el, 'input', renderCmd);
      on(promoteCb, 'change', renderCmd);

      renderPreview(true);
      setMode('local');
    }

    if (consumeCheckout() === 'success' && live) {
      showBanner('portal-checkout-banner', 'Payment received. Sign in below with your billing owner email and appliance Tenant ID to download your ML-DSA-87 signed license.txt.', 'is-success');
    }

    function setSignedIn(onState) {
      if (stripeBtn) stripeBtn.disabled = !onState;
      if (refreshBtn) refreshBtn.disabled = !onState;
      hide(logoutBtn, !onState);
    }

    function renderEmpty(msg) {
      if (!tbody) return;
      tbody.textContent = '';
      const tr = document.createElement('tr');
      tr.appendChild(mk('td', { colSpan: 6, className: 'fine', textContent: msg }));
      tbody.appendChild(tr);
    }

    function readPortalId() {
      const email = val('portal-email');
      const tenant = normTenant($('portal-tenant')?.value);
      if (!validEmail(email) || !tenant) {
        authEl.textContent = 'Enter a valid billing owner email and 32-character hex Tenant ID.';
        return null;
      }
      return { email, tenant };
    }

    const portal = createChallenge({
      prefix: 'portal', live, submitBtn: $('portal-auth-submit'), el: authEl,
      pendingLabel: 'Verify & sign in',
      previewAction: 'portal authentication', unreach: 'authentication',
      sending: 'Sending verification code...',
      sent: 'If the email and tenant ID match a billing account, a verification code has been sent.',
      url: api('/portal/auth/challenge'),
      body: id => ({ email: id.email, tenant_id_hex: id.tenant }),
      readId: readPortalId
    });

    async function downloadLicense(id) {
      if (!token) return;
      try {
        const res = await fetch(api(`/portal/licenses/${encodeURIComponent(id)}/download`), { headers: authHdr(token) });
        if (!res.ok) { sessEl.textContent = `Download failed (HTTP ${res.status}).`; return; }
        downloadFile(`license-${id}.txt`, await res.text());
      } catch {
        sessEl.textContent = unreachableMsg('license download');
      }
    }

    async function loadLicenses() {
      if (!token) return;
      await refreshLock.run(async () => {
        txt(pill, 'Loading...');
        try {
          const res = await fetch(api('/portal/licenses'), { headers: authHdr(token) });
          const data = await res.json().catch(() => ({}));
          if (!res.ok || !Array.isArray(data.licenses)) {
            txt(pill, 'Error');
            renderEmpty(data.error || `Failed to load licenses (HTTP ${res.status}).`);
            return;
          }
          const list = data.licenses;
          if (pill) { pill.textContent = plural(list.length, 'license'); pill.classList.toggle('is-ok', list.length > 0); }
          if (!list.length) { renderEmpty('No signed licenses issued yet for this tenant.'); return; }
          tbody.textContent = '';
          for (const rec of list) {
            const tr = document.createElement('tr');
            for (const textContent of [
              rec.license_id || '', rec.tier || '',
              `${rec.max_seats || 0} seats / ${rec.max_repos || 0} repos`,
              rec.expires_at_ms ? new Date(rec.expires_at_ms).toISOString().slice(0, 10) : '',
              rec.source_event || ''
            ]) tr.appendChild(mk('td', { textContent }));
            const td = document.createElement('td');
            const btn = mk('button', { type: 'button', className: 'btn outline portal-dl-btn', textContent: 'Download license.txt' });
            const dlLock = createLock([btn]);
            on(btn, 'click', () => (token ? dlLock.run(() => downloadLicense(rec.license_id)) : undefined));
            td.appendChild(btn);
            tr.appendChild(td);
            tbody.appendChild(tr);
          }
        } catch {
          txt(pill, 'Offline');
          renderEmpty(unreachableMsg('license list'));
        }
      });
    }

    on($('portal-auth-form'), 'submit', async e => {
      e.preventDefault();
      if (portal.lock.isLocked() || !requireLive(live, authEl, 'portal authentication')) return;
      const id = readPortalId();
      if (!id) return;
      if (!portal.isPending()) { await portal.request(id); return; }
      const code = val('portal-code');
      if (!code) { authEl.textContent = 'Enter the verification code sent to your billing owner email.'; return; }
      await runPost(portal.lock, {
        url: api('/portal/auth'),
        body: { email: id.email, tenant_id_hex: id.tenant, challenge_code: code },
        el: authEl, pending: 'Verifying code...', action: 'authentication',
        ok: d => Boolean(d.access_token), fail: 'Authentication failed',
        done: async d => {
          token = d.access_token;
          portal.setPending(false);
          setSignedIn(true);
          authEl.textContent = `Signed in as ${d.email} for tenant ${d.tenant_id_hex}.`;
          await loadLicenses();
        }
      });
    });

    on(logoutBtn, 'click', async () => {
      const prev = token;
      token = '';
      portal.setPending(false);
      setSignedIn(false);
      authEl.textContent = 'Signed out.';
      txt(sessEl, '');
      if (pill) { pill.textContent = 'Sign in to view'; pill.classList.remove('is-ok'); }
      renderEmpty('Authenticate above to list and download ML-DSA-87 signed licenses for your tenant.');
      if (prev && live) {
        try { await fetch(api('/portal/logout'), { method: 'POST', headers: authHdr(prev) }); } catch {}
      }
    });

    on(refreshBtn, 'click', loadLicenses);

    on(stripeBtn, 'click', async () => {
      if (!token) return;
      await runPost(stripeLock, {
        url: api('/portal/session'), body: { return_url: window.location.href }, headers: authHdr(token),
        el: sessEl, pending: 'Opening Stripe Customer Portal...', action: 'Stripe Customer Portal',
        ok: d => Boolean(d.portal_url), fail: 'Unable to open Stripe Customer Portal',
        done: (d, { keepLocked }) => { window.location.assign(d.portal_url); keepLocked(); }
      });
    });
  }
})();
