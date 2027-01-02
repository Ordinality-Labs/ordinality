/* @docs-only-start */
if (byId('docs-quick-filter')) {
  const filterInput = byId('docs-filter-input');
  const catButtons = [...document.querySelectorAll('#docs-quick-filter [data-docs-cat]')];
  const sections = [...document.querySelectorAll('.paper.directory > section[data-docs-category]')];
  const filterMeta = byId('docs-filter-meta');
  const filterStatus = byId('docs-filter-status');
  const resetBtn = byId('docs-filter-reset');
  const wbSection = byId('workbench-views');
  const wbJumpLink = document.querySelector('.docs-workbench-jump');
  const wbCatBtns = [...document.querySelectorAll('#wb-views-filter [data-wb-cat]')];
  const wbStatus = byId('wb-views-status');
  const wbItems = wbSection ? [...wbSection.querySelectorAll('.wb-view-grid li[data-wb-category]')] : [];
  const totalViews = wbItems.length;
  let activeCat = 'all';
  let activeWbCat = 'all';

  function matchesItemQuery(item, query) {
    if (!query) return true;
    const href = (item.querySelector('a')?.getAttribute('href') || '').toLowerCase();
    const text = (item.textContent || '').toLowerCase();
    return text.includes(query) || href.includes(query);
  }

  function matchesWbCat(item) {
    return activeWbCat === 'all' || item.dataset.wbCategory === activeWbCat;
  }

  function applyDocsFilter() {
    const rawQuery = (filterInput?.value || '').trim();
    const query = rawQuery.toLowerCase();
    let visibleLinks = 0;
    let visibleSections = 0;
    let visibleWbViews = 0;

    for (const btn of catButtons) {
      btn.setAttribute('aria-pressed', String((btn.dataset.docsCat || 'all') === activeCat));
    }
    for (const btn of wbCatBtns) {
      btn.setAttribute('aria-pressed', String((btn.dataset.wbCat || 'all') === activeWbCat));
    }

    for (const section of sections) {
      const cat = section.dataset.docsCategory || '';
      const matchesCat = activeCat === 'all' || cat === activeCat;
      const isWbSection = section === wbSection;
      const items = isWbSection ? wbItems : [...section.querySelectorAll('ul li')];

      if (isWbSection) {
        const introText = (section.querySelector('div')?.textContent || '').toLowerCase();
        const sectionMatches = Boolean(query) && introText.includes(query);
        let matchedInSection = 0;
        let anyQueryMatchInWb = false;

        for (const item of items) {
          const queryMatch = matchesItemQuery(item, query);
          if (query && queryMatch) anyQueryMatchInWb = true;
          const match = matchesWbCat(item) && queryMatch;
          item.hidden = !match;
          if (match) matchedInSection += 1;
        }
        if (query && matchedInSection === 0 && !anyQueryMatchInWb && sectionMatches) {
          for (const item of items) {
            const match = matchesWbCat(item);
            item.hidden = !match;
            if (match) matchedInSection += 1;
          }
        }
        visibleWbViews = matchedInSection;
        if (!matchesCat) {
          section.hidden = true;
          continue;
        }
        const showSection = !query || matchedInSection > 0 || anyQueryMatchInWb;
        section.hidden = !showSection;
        if (matchedInSection > 0) {
          visibleLinks += matchedInSection;
          visibleSections += 1;
        }
        continue;
      }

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
        const match = matchesItemQuery(item, query);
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

    if (wbStatus) {
      wbStatus.textContent = activeWbCat === 'all' && !query
        ? `${totalViews} views`
        : `Showing ${visibleWbViews} of ${totalViews} views`;
    }

    const isFiltered = activeCat !== 'all' || activeWbCat !== 'all' || Boolean(query);
    if (filterMeta) filterMeta.hidden = !isFiltered;
    if (resetBtn) resetBtn.hidden = !isFiltered;
    if (filterStatus) {
      if (!isFiltered) {
        filterStatus.textContent = '';
      } else if (visibleLinks === 0) {
        filterStatus.textContent = rawQuery
          ? `No matching links for "${rawQuery}".`
          : 'No matching links.';
      } else {
        filterStatus.textContent = `Showing ${visibleLinks} link${visibleLinks === 1 ? '' : 's'} across ${visibleSections} section${visibleSections === 1 ? '' : 's'}.`;
      }
    }
  }

  for (const btn of catButtons) {
    btn.addEventListener('click', () => {
      activeCat = btn.dataset.docsCat || 'all';
      applyDocsFilter();
    });
  }

  for (const btn of wbCatBtns) {
    btn.addEventListener('click', () => {
      activeWbCat = btn.dataset.wbCat || 'all';
      applyDocsFilter();
    });
  }

  if (filterInput) {
    filterInput.addEventListener('input', applyDocsFilter);
  }

  if (resetBtn) {
    resetBtn.addEventListener('click', () => {
      activeCat = 'all';
      activeWbCat = 'all';
      if (filterInput) filterInput.value = '';
      applyDocsFilter();
      filterInput?.focus();
    });
  }

  if (wbJumpLink && wbSection) {
    wbJumpLink.addEventListener('click', () => {
      if (!wbSection.hidden) return;
      if (activeCat !== 'all' && activeCat !== 'workbench') {
        activeCat = 'all';
        applyDocsFilter();
      }
      if (wbSection.hidden && filterInput && filterInput.value) {
        filterInput.value = '';
        applyDocsFilter();
      }
      if (typeof wbSection.scrollIntoView === 'function') {
        wbSection.scrollIntoView({ behavior: 'auto', block: 'start' });
      }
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
    macos: ['preview', 'macos-signing', 'agent-sandbox'],
    linux: ['preview', 'draft-formats', 'agent-sandbox'],
    windows: ['draft-formats', 'software-keys', 'agent-sandbox']
  };
  const profileCaveats = {
    composite: ['software-keys'],
    strict: ['compliance', 'software-keys']
  };
  const summaries = {
    'macos:composite': 'macOS + Composite ML-DSA-87 + P-384: Clear Gatekeeper quarantine for ad-hoc signed archives; ord agent uses macOS Seatbelt (sandbox-exec) by default (--sandbox off opts out); device keys are software-only and formats are unfrozen drafts.',
    'macos:strict': 'macOS + Strict ML-DSA-87: Clear Gatekeeper quarantine for ad-hoc signed archives; ord agent uses macOS Seatbelt (sandbox-exec) by default (--sandbox off opts out); strict ML-DSA-87 is not CNSA 2.0 or FIPS compliant and uses software-only keys.',
    'linux:composite': 'Linux + Composite ML-DSA-87 + P-384: ord agent fails closed without unprivileged userns or bwrap (--sandbox off opts out); prebuilt archives and GHCR containers are evaluation-only with draft formats and software-only keys.',
    'linux:strict': 'Linux + Strict ML-DSA-87: ord agent fails closed without unprivileged userns or bwrap (--sandbox off opts out); strict ML-DSA-87 is not CNSA 2.0 or FIPS compliant and uses software-only keys.',
    'windows:composite': 'Windows + Composite ML-DSA-87 + P-384: ord agent uses Windows AppContainer + Job Objects (preview, --sandbox off opts out); file formats are unfrozen drafts and device keys are software-only.',
    'windows:strict': 'Windows + Strict ML-DSA-87: ord agent uses Windows AppContainer + Job Objects (preview, --sandbox off opts out); strict ML-DSA-87 is not CNSA 2.0 or FIPS compliant, device keys are software-only, and formats are drafts.'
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
