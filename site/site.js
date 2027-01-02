const byId = id => document.getElementById(id);
// Loaded via site-cli-fixtures.js (/try/), inlined in site-{docs,status}.js, or by site/build.mjs.
const getCliFixtures = () =>
  (typeof window !== 'undefined' && window.__ORD_CLI_FIXTURES__) ||
  /*__TRY_CLI_FIXTURES__*/ {};
/* @workflow-only-start */
// Populated at build time by site/build.mjs from site/workflow-proof-fixtures.generated.json.
const workflowProofFixtures = /*__WORKFLOW_PROOF_FIXTURES__*/ {};
/* @workflow-only-end */

function selector(container, select) {
  const group = document.querySelector(container);
  const buttons = group.querySelectorAll('button');
  function choose(index, initial = false) {
    buttons.forEach((button, i) => button.setAttribute('aria-pressed', i === index));
    select(index, buttons[index], initial);
  }
  buttons.forEach((button, i) => button.addEventListener('click', () => choose(i)));
  choose(0, true);
  group.hidden = false;
  return choose;
}

for (const tablist of document.querySelectorAll('[role="tablist"]')) {
  const tabs = [...tablist.querySelectorAll('[role="tab"]')];
  if (!tabs.length) continue;
  const panels = tabs.map(t => (t.getAttribute('aria-controls') ? byId(t.getAttribute('aria-controls')) : null));
  const panelRefs = new Map();
  for (const p of panels) if (p) panelRefs.set(p, (panelRefs.get(p) || 0) + 1);
  function activate(index, moveFocus = false) {
    const activeTab = tabs[index], activePanel = panels[index];
    tabs.forEach((t, i) => { const s = i === index; t.setAttribute('aria-selected', String(s)); t.tabIndex = s ? 0 : -1; });
    for (const p of panelRefs.keys()) p.hidden = p !== activePanel;
    if (activePanel && panelRefs.get(activePanel) > 1 && activeTab.id) activePanel.setAttribute('aria-labelledby', activeTab.id);
    if (moveFocus) activeTab.focus();
    tablist.dispatchEvent(new CustomEvent('tabchange', { detail: { index, tab: activeTab } }));
  }
  tabs.forEach((t, i) => {
    t.addEventListener('click', () => activate(i));
    t.addEventListener('keydown', e => {
      const next = e.key === 'ArrowRight' ? (i + 1) % tabs.length : e.key === 'ArrowLeft' ? (i - 1 + tabs.length) % tabs.length : e.key === 'Home' ? 0 : e.key === 'End' ? tabs.length - 1 : null;
      if (next !== null) { e.preventDefault(); activate(next, true); }
    });
  });
  activate(Math.max(0, tabs.findIndex(t => t.getAttribute('aria-selected') === 'true')));
  tablist.hidden = false;
}

/* @workflow-only-start */
if (byId('workflow-sandbox')) {
  const steps = [
    {
      chart: 'bar',
      exportCsv: false,
      cmd: '$ ord save -m "Save dashboard"',
      reverts: 'none (baseline bar chart)',
      preserves: 'charts/Sales.tsx (rev_4091)',
      diff: [
        'diff --ord a/charts/Sales.tsx b/charts/Sales.tsx',
        '+ export const SalesChart = () => <BarChart data={monthlySales} />;'
      ]
    },
    {
      chart: 'line',
      exportCsv: false,
      cmd: '$ ord agent --name agent --scope "charts/**" -- ./update-chart',
      reverts: 'none (agent run 8f2a recorded)',
      preserves: 'signed under run 8f2a (scope: charts/** · warrant allowed.acw -> change.ocp)',
      diff: [
        'diff --ord a/charts/Sales.tsx b/charts/Sales.tsx',
        '- export const SalesChart = () => <BarChart data={monthlySales} />;',
        '+ export const SalesChart = () => <LineChart data={monthlySales} />;'
      ]
    },
    {
      chart: 'line',
      exportCsv: true,
      cmd: '$ ord save -m "Add CSV export"',
      reverts: 'none (human save rev_4093)',
      preserves: 'toolbar/Export.tsx (+24 -0)',
      diff: [
        'diff --ord /dev/null b/toolbar/Export.tsx',
        '+ export function ExportCsvButton() { return <button>Export CSV</button>; }'
      ]
    },
    {
      chart: 'bar',
      exportCsv: true,
      cmd: '$ ord undo --run 8f2a --dry-run',
      reverts: 'charts/Sales.tsx',
      preserves: 'toolbar/Export.tsx',
      diff: [
        'diff --ord a/charts/Sales.tsx b/charts/Sales.tsx (dry-run undo of 8f2a)',
        '- export const SalesChart = () => <LineChart data={monthlySales} />;',
        '+ export const SalesChart = () => <BarChart data={monthlySales} />;',
        '  preserved: toolbar/Export.tsx (human rev_4093)'
      ]
    }
  ];

  const historyButtons = [...document.querySelectorAll('#wf-history-list .history-item')];
  const [
    barsGroup, lineGroup, salesSvg, exportBtn, salesNote, lensPanel, cliOutput, openFullLink,
    applyUndoBtn, verifyProofBtn, resetProofBtn, proofCardVerifyBtn, proofCardResetBtn,
    step4Title, step4Badge, proofCard, proofChanged, proofSig, proofIntact, proofVerdict, proofJson
  ] = 'wf-chart-bars wf-chart-line wf-sales-svg wf-export-btn wf-sales-note wf-lens-panel wf-cli-output wf-open-full wf-apply-undo wf-verify-proof wf-reset-proof wf-proof-verify wf-proof-reset wf-step4-title wf-step4-badge wf-proof-card wf-proof-changed wf-proof-sig wf-proof-intact wf-proof-verdict wf-proof-json'.split(' ').map(byId);
  const verifyProofBtns = [verifyProofBtn, proofCardVerifyBtn].filter(Boolean);
  const resetProofBtns = [resetProofBtn, proofCardResetBtn].filter(Boolean);
  const proofToggles = [...document.querySelectorAll('#wf-proof-card [data-proof-mode]')];
  const proofProfileToggles = [...document.querySelectorAll('#wf-proof-card [data-proof-profile]')];
  const tablist = document.querySelector('[data-sandbox-tabs="workflow"]');

  let currentStep = 3, currentView = 'action-log', undoApplied = false, proofVerified = false, proofMode = 'valid', proofProfile = 'composite';

  const proofProfiles = {
    composite: { label: 'ML-DSA-87 + ECDSA P-384' },
    strict: { label: 'ML-DSA-87 (Strict)' }
  };
  const PENDING_PROOF_JSON_TEXT =
    'Pending offline verification — click "Verify change.ocp" to inspect the ordinality.cli.v1 JSON envelope.';

  const getProofEnvelope = () => (workflowProofFixtures[proofProfile] || workflowProofFixtures.composite)?.[proofMode] || null;

  function getProofState() {
    const profile = proofProfiles[proofProfile] || proofProfiles.composite;
    const changedFiles = proofMode === 'scope' ? 'charts/Sales.tsx, toolbar/Export.tsx' : 'charts/Sales.tsx';
    const base = {
      profile, envelope: proofVerified ? getProofEnvelope() : null,
      isError: false, isPending: !proofVerified, isEvaluated: proofVerified, canReset: proofVerified,
      changedFiles, lensChangedLine: `Changed paths: ${changedFiles} (run 8f2a)`
    };
    if (!proofVerified) return {
      ...base, intactText: 'Pending offline check',
      verdictHtml: '<b>Pending offline verification</b> Click <code>Verify change.ocp</code> to check signatures and permission scope offline.',
      cliClass: 'cli-pending', cliText: 'Pending offline check',
      lensSigLine: `Signature:     ${profile.label} · pending offline check`,
      lensVerdictLine: 'Verdict:       pending — click "Verify change.ocp" to run offline check',
      lensVerdictClass: 'lens-pending'
    };
    if (proofMode === 'tamper') return {
      ...base, isError: true, intactText: '✗ Tampered (SHA-384 MISMATCH)',
      verdictHtml: '<b>&#10007; Rejected (<code>accepted: false</code>, <code>code: "ERR_PCC_DIGEST_MISMATCH"</code>, <code>kind: "proof_refused"</code>)</b> The recorded tree digest does not match the signed proof bundle.',
      cliClass: 'cli-error', cliText: 'Rejected (ERR_PCC_DIGEST_MISMATCH)',
      lensSigLine: `Signature:     ${profile.label} · SHA-384 tree MISMATCH`,
      lensVerdictLine: 'Verdict:       accepted: false · code: "ERR_PCC_DIGEST_MISMATCH"',
      lensVerdictClass: 'diff-del'
    };
    if (proofMode === 'scope') return {
      ...base, isError: true, intactText: '✗ Scope violation (toolbar/Export.tsx outside warrant)',
      verdictHtml: '<b>&#10007; Rejected (<code>accepted: false</code>, <code>code: "ERR_ACW_SCOPE"</code>, <code>kind: "proof_refused"</code>)</b> The recorded edit touched a file outside the granted permission.',
      cliClass: 'cli-error', cliText: 'Rejected (ERR_ACW_SCOPE)',
      lensSigLine: `Signature:     ${profile.label} · SHA-384 tree PASS`,
      lensVerdictLine: 'Verdict:       accepted: false · code: "ERR_ACW_SCOPE"',
      lensVerdictClass: 'diff-del'
    };
    return {
      ...base, intactText: '✓ Intact (SHA-384 PASS)',
      verdictHtml: '<b>&#10003; Verified (<code>accepted: true</code>, <code>code: "OK"</code>)</b> The recorded edit was within the agent&rsquo;s permission.',
      cliClass: 'cli-ok', cliText: 'Verified',
      lensSigLine: `Signature:     ${profile.label} · SHA-384 tree PASS`,
      lensVerdictLine: 'Verdict:       accepted: true · code: "OK" (Verified)',
      lensVerdictClass: 'lens-ok'
    };
  }

  function renderProofCard(state = getProofState()) {
    proofToggles.forEach(b => b.setAttribute('aria-pressed', String(b.dataset.proofMode === proofMode)));
    proofProfileToggles.forEach(b => b.setAttribute('aria-pressed', String(b.dataset.proofProfile === proofProfile)));
    if (proofSig) proofSig.textContent = state.profile.label;
    if (proofCard) {
      proofCard.classList.toggle('is-error', state.isError);
      proofCard.classList.toggle('is-pending', state.isPending);
    }
    if (proofChanged) proofChanged.textContent = state.changedFiles;
    if (proofIntact) proofIntact.textContent = state.intactText;
    if (proofVerdict) proofVerdict.innerHTML = state.verdictHtml;
    if (proofJson) proofJson.textContent = state.envelope ? JSON.stringify(state.envelope, null, 2) : PENDING_PROOF_JSON_TEXT;
    const verifyLabel = !state.isEvaluated ? 'Verify change.ocp' : state.isError ? 'change.ocp Rejected ✗' : 'change.ocp Verified ✓';
    for (const btn of verifyProofBtns) {
      btn.disabled = state.isEvaluated;
      btn.classList.toggle('is-error', state.isEvaluated && state.isError);
      btn.textContent = verifyLabel;
    }
    for (const btn of resetProofBtns) btn.hidden = !state.canReset;
  }

  const isBarChartActive = () => (currentStep === 3 ? undoApplied : steps[currentStep].chart === 'bar');
  const renderChartInspector = createSalesChartInspector({ getStep: () => currentStep, isBarChartActive });
  const divEl = (text, cls) => { const d = document.createElement('div'); if (cls) d.className = cls; d.textContent = text; return d; };

  function renderWorkflow() {
    const step = steps[currentStep], isBars = isBarChartActive(), proofState = getProofState();
    barsGroup.toggleAttribute('hidden', !isBars);
    lineGroup.toggleAttribute('hidden', isBars);
    salesSvg.setAttribute('aria-label', `Monthly sales, January to June, ${isBars ? 'bar' : 'line'} chart`);
    renderChartInspector(isBars);
    exportBtn.hidden = !step.exportCsv;
    if (!step.exportCsv) salesNote.hidden = true;
    historyButtons.forEach((btn, i) => {
      const selected = i === currentStep;
      btn.classList.toggle('is-selected', selected);
      btn.setAttribute('aria-pressed', String(selected));
    });
    if (step4Title) step4Title.textContent = undoApplied ? '4. Undo run 8f2a (applied)' : '4. Undo run 8f2a (dry-run)';
    if (step4Badge) {
      step4Badge.textContent = undoApplied ? 'Applied' : (currentStep === 3 ? 'Selected' : 'Preview');
      step4Badge.classList.toggle('is-selected', currentStep === 3);
      step4Badge.classList.toggle('is-applied', undoApplied && currentStep !== 3);
    }
    const cmdText = currentStep === 3 && undoApplied ? '$ ord undo --run 8f2a --yes  # applied as op_94c1a8' : step.cmd;
    cliOutput.innerHTML = '';
    for (const [cls, value, prefix] of [
      ['cli-cmd', cmdText, ''], ['cli-val', step.reverts, 'Reverts: '],
      ['cli-val', step.preserves, 'Preserves: '], [proofState.cliClass, proofState.cliText, 'Proof change.ocp: ']
    ]) {
      const row = document.createElement('div');
      if (prefix) row.append(prefix);
      const span = document.createElement('span');
      span.className = cls; span.textContent = value;
      row.append(span); cliOutput.append(row);
    }
    const isLens = currentView === 'working-copy' || currentView === 'offline-proofs';
    cliOutput.hidden = isLens;
    lensPanel.hidden = !isLens;
    if (currentView === 'working-copy') {
      lensPanel.innerHTML = '';
      lensPanel.append(divEl('Working Copy Diff Summary', 'lens-head'));
      const diffLines = currentStep === 3 && undoApplied
        ? step.diff.map((l, i) => (i === 0 ? l.replace('(dry-run undo of 8f2a)', '(applied undo of 8f2a)') : l))
        : step.diff;
      for (const l of diffLines) lensPanel.append(divEl(l, l.startsWith('+') ? 'diff-add' : l.startsWith('-') ? 'diff-del' : ''));
    } else if (currentView === 'offline-proofs') {
      lensPanel.innerHTML = '';
      lensPanel.append(divEl('Offline Proof Inspector · change.ocp', 'lens-head'));
      for (const t of [
        'Allowed scope: charts/** (ord proof warrant --run 8f2a --output allowed.acw)',
        'Proof bundle:  change.ocp (ord proof create --warrant allowed.acw --output change.ocp)',
        proofState.lensChangedLine, proofState.lensSigLine, proofState.lensVerdictLine
      ]) lensPanel.append(divEl(t, t.startsWith('Verdict:') ? proofState.lensVerdictClass : ''));
    }
    renderProofCard(proofState);
  }

  historyButtons.forEach(b => b.addEventListener('click', () => { currentStep = Number(b.dataset.step); renderWorkflow(); }));
  tablist?.addEventListener('tabchange', e => {
    const tab = e.detail.tab;
    currentView = tab.dataset.wfView || 'action-log';
    if (openFullLink && tab.dataset.wfHref) openFullLink.href = tab.dataset.wfHref;
    renderWorkflow();
  });
  applyUndoBtn.addEventListener('click', () => {
    undoApplied = !undoApplied; currentStep = 3;
    applyUndoBtn.textContent = undoApplied ? 'Reset Undo Preview' : 'Apply Selective Undo';
    renderWorkflow();
  });

  const focusNoScroll = el => {
    if (!el || el.hidden || el.disabled) return;
    try { el.focus({ preventScroll: true }); } catch { el.focus(); }
  };
  const verifyProof = src => {
    if (proofVerified) return;
    proofVerified = true;
    const proofTab = src === 'sandbox' ? byId('wf-tab-op') : null;
    if (proofTab) proofTab.click(); else renderWorkflow();
    focusNoScroll(src === 'card' ? (proofCardResetBtn || resetProofBtn) : (resetProofBtn || proofCardResetBtn));
  };
  const resetProof = src => {
    proofVerified = false; renderWorkflow();
    focusNoScroll(src === 'card' ? (proofCardVerifyBtn || verifyProofBtn) : (verifyProofBtn || proofCardVerifyBtn));
  };
  verifyProofBtn?.addEventListener('click', () => verifyProof('sandbox'));
  proofCardVerifyBtn?.addEventListener('click', () => verifyProof('card'));
  resetProofBtn?.addEventListener('click', () => resetProof('sandbox'));
  proofCardResetBtn?.addEventListener('click', () => resetProof('card'));
  proofToggles.forEach(b => b.addEventListener('click', () => { proofMode = b.dataset.proofMode || 'valid'; proofVerified = false; renderWorkflow(); }));
  proofProfileToggles.forEach(b => b.addEventListener('click', () => { proofProfile = b.dataset.proofProfile || 'composite'; renderWorkflow(); }));
  exportBtn.addEventListener('click', () => { salesNote.textContent = 'Export CSV ready: human-authored toolbar/Export.tsx stayed intact.'; salesNote.hidden = false; });
  renderWorkflow();
}
/* @workflow-only-end */

if (byId('commands')) {
  const systems = [...document.querySelectorAll('.system-picker button')];
  function selectSystem(system) {
    for (const button of systems) button.setAttribute('aria-pressed', String(button.value === system));
    for (const snippet of document.querySelectorAll('[data-system]')) {
      const targets = snippet.dataset.system.split(',').map(value => value.trim()).filter(Boolean);
      snippet.hidden = !targets.includes(system);
    }
  }
  const avail = new Set(systems.map(b => b.value));
  const ua = (navigator.userAgent || '').toLowerCase();
  const initSys = [['mac', 'macos'], ['win', 'windows'], ['linux', 'linux']].find(([k, v]) => ua.includes(k) && avail.has(v))?.[1] ?? systems[0]?.value;
  if (initSys) selectSystem(initSys);
  for (const b of systems) { b.closest('.system-picker').hidden = false; b.addEventListener('click', () => selectSystem(b.value)); }

  const setupTabs = document.querySelector('#build .setup-tabs'), buildPicker = document.querySelector('#build .system-picker');
  const syncBuildPicker = tab => {
    if (!buildPicker || !tab) return;
    const panel = tab.getAttribute('aria-controls') ? byId(tab.getAttribute('aria-controls')) : null;
    buildPicker.hidden = tab.id === 'tab-source' || !panel?.querySelector('[data-system]');
  };
  if (setupTabs && buildPicker) {
    setupTabs.addEventListener('tabchange', e => syncBuildPicker(e.detail?.tab));
    syncBuildPicker(setupTabs.querySelector('[role="tab"][aria-selected="true"]'));
  }

  const trySandbox = byId('try-sandbox');
  if (trySandbox?.dataset.trySrc && typeof createTrySimulatorEngine === 'undefined') {
    const { fixturesSrc = '', trySrc } = trySandbox.dataset;
    const exIn = byId('example'), statusEl = byId('cmd-run-status');
    const stepBtns = [...document.querySelectorAll('[data-run-step]')];
    const preloadEv = ['pointerenter', 'pointerdown', 'focusin'];
    const isReady = () => trySandbox.dataset.tryReady === 'true';
    let inflight = null, pending = null;
    const loadScript = url => new Promise((ok, err) => {
      const s = Object.assign(document.createElement('script'), { src: url, async: false, onload: ok });
      s.onerror = () => { s.remove?.(); err(new Error(`Failed to load ${url}`)); };
      (document.head || document.body).appendChild(s);
    });
    const replay = () => {
      const a = pending; pending = null;
      if (!a || !isReady()) return;
      if (exIn && a.val !== undefined) exIn.value = a.val;
      if (a.type === 'click') a.el.click();
      else if (a.type === 'input') a.el.dispatchEvent(typeof Event === 'function' ? new Event('input', { bubbles: true }) : new CustomEvent('input'));
      else if (a.type === 'enter') a.el.dispatchEvent(typeof KeyboardEvent === 'function' ? new KeyboardEvent('keydown', { key: 'Enter', bubbles: true, cancelable: true }) : Object.assign(new CustomEvent('keydown'), { key: 'Enter' }));
    };
    const fail = () => {
      inflight = pending = null;
      if (statusEl) statusEl.textContent = 'Could not load the interactive CLI sandbox. Try again to retry.';
    };
    const ensure = () => {
      if (isReady()) { replay(); return Promise.resolve(); }
      if (inflight) return inflight;
      const urls = [...(fixturesSrc && !(typeof window !== 'undefined' && window.__ORD_CLI_FIXTURES__) ? [fixturesSrc] : []), trySrc];
      return (inflight = Promise.all(urls.map(loadScript)).then(() => (!isReady() ? fail() : (unbind(), replay())), fail));
    };
    const onPreload = () => (isReady() ? unbind() : ensure());
    const onClick = e => {
      if (isReady()) return unbind();
      const b = e.target?.closest?.('.families button, .commands button, #run-cmd-btn, #reset-sandbox-btn, #guided-run-step-btn');
      if (b) pending = { type: 'click', el: b, val: b.id === 'run-cmd-btn' && exIn ? exIn.value : undefined };
      ensure();
    };
    const onInput = e => { if (isReady()) return unbind(); if (e.target === exIn) pending = { type: 'input', el: exIn, val: exIn.value }; ensure(); };
    const onKey = e => { if (isReady()) return unbind(); if (e.key === 'Enter' && e.target === exIn) { e.preventDefault?.(); pending = { type: 'enter', el: exIn, val: exIn.value }; } ensure(); };
    const onStep = e => { if (isReady()) return unbind(); const b = e.currentTarget || e.target?.closest?.('[data-run-step]'); if (b) pending = { type: 'click', el: b }; ensure(); };
    const bind = m => {
      for (const ev of preloadEv) trySandbox[m]?.(ev, onPreload);
      for (const [ev, fn] of [['click', onClick], ['input', onInput], ['keydown', onKey]]) trySandbox[m]?.(ev, fn);
      for (const b of stepBtns) { for (const ev of preloadEv) b[m]?.(ev, onPreload); b[m]?.('click', onStep); }
    };
    const unbind = () => bind('removeEventListener');
    bind('addEventListener');
  }
}

for (const button of document.querySelectorAll('.copy')) {
  const block = button.closest('.snippet, .fixture-card, .probe-readout, .reference-example, .try-output-pane, .example, .step-row');
  const code = button.dataset.copyTarget ? byId(button.dataset.copyTarget) : (block?.querySelector('code.step-code, pre > code') || block?.querySelector('code'));
  const note = button.dataset.copyStatus ? byId(button.dataset.copyStatus) : block?.querySelector('[role="status"]');
  if (!code) continue;
  const label = button.getAttribute('aria-label') || 'Copy';
  button.hidden = false;
  let timer;
  button.addEventListener('click', async () => {
    if (button.disabled) return;
    clearTimeout(timer);
    const isField = /^(?:input|textarea)$/i.test(code.tagName || '');
    try {
      await navigator.clipboard.writeText(isField ? code.value : code.textContent);
      button.textContent = 'Copied';
      if (note) { note.classList.remove('is-error'); note.textContent = 'Copied to clipboard.'; }
    } catch {
      if (isField && typeof code.select === 'function') code.select();
      else window.getSelection()?.selectAllChildren(code);
      button.textContent = 'Selected';
      if (note) { note.classList.add('is-error'); note.textContent = 'Clipboard unavailable. Copy the selected text manually.'; }
    }
    button.setAttribute('aria-label', label.replace('Copy', button.textContent));
    timer = setTimeout(() => {
      button.textContent = 'Copy'; button.setAttribute('aria-label', label);
      if (note) { note.classList.remove('is-error'); note.textContent = ''; }
    }, 4000);
  });
}

const masthead = document.querySelector('header.masthead');
if (masthead && typeof window !== 'undefined' && typeof window.getComputedStyle === 'function') {
  const rootStyle = document.documentElement?.style;
  const syncOffset = h => {
    if (!rootStyle) return;
    const pos = window.getComputedStyle(masthead).position;
    if (pos !== 'sticky' && pos !== 'fixed') return rootStyle.removeProperty('--sticky-header-offset');
    const px = Math.ceil(Number.isFinite(h) ? h : masthead.getBoundingClientRect?.()?.height ?? 0);
    if (px > 0) rootStyle.setProperty('--sticky-header-offset', `${px + 15}px`);
  };
  const raf = typeof window.requestAnimationFrame === 'function' ? window.requestAnimationFrame.bind(window) : null;
  let queued = false;
  const scheduleSync = () => { if (raf && !queued) { queued = true; raf(() => { queued = false; syncOffset(); }); } };
  if (typeof ResizeObserver === 'function') {
    new ResizeObserver(es => {
      const e = Array.isArray(es) ? es[es.length - 1] : null;
      const box = Array.isArray(e?.borderBoxSize) ? e.borderBoxSize[0] : e?.borderBoxSize;
      syncOffset(typeof box?.blockSize === 'number' ? box.blockSize : e?.contentRect?.height);
    }).observe(masthead);
  } else {
    scheduleSync();
    window.addEventListener?.('resize', scheduleSync);
  }
}
