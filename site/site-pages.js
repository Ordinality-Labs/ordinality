/* @docs-only-start */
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
/* @docs-only-end */

function resolveDefaultFormat(el, cmdText) {
  const explicit = (el?.dataset?.defaultFormat || '').trim().toLowerCase();
  if (explicit === 'json' || explicit === 'text') return explicit;
  return /(?:^|\s)--json(?:\s|$)/.test(String(cmdText || '')) ? 'json' : 'text';
}

/* @docs-only-start */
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
    const fx = getCliFixtures()[cmdId];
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
/* @docs-only-end */

/* @status-only-start */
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
    const fx = getCliFixtures()[cmdId];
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
