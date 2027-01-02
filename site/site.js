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
  const panels = tabs.map(tab => {
    const id = tab.getAttribute('aria-controls');
    return id ? byId(id) : null;
  });
  const panelRefs = new Map();
  for (const panel of panels) {
    if (panel) panelRefs.set(panel, (panelRefs.get(panel) || 0) + 1);
  }
  function activate(index, moveFocus = false) {
    const activeTab = tabs[index];
    const activePanel = panels[index];
    tabs.forEach((tab, i) => {
      const selected = i === index;
      tab.setAttribute('aria-selected', String(selected));
      tab.tabIndex = selected ? 0 : -1;
    });
    for (const panel of panelRefs.keys()) {
      panel.hidden = panel !== activePanel;
    }
    if (activePanel && panelRefs.get(activePanel) > 1 && activeTab.id) {
      activePanel.setAttribute('aria-labelledby', activeTab.id);
    }
    if (moveFocus) activeTab.focus();
    tablist.dispatchEvent(new CustomEvent('tabchange', { detail: { index, tab: activeTab } }));
  }
  tabs.forEach((tab, i) => {
    tab.addEventListener('click', () => activate(i));
    tab.addEventListener('keydown', event => {
      let next = null;
      if (event.key === 'ArrowRight') next = (i + 1) % tabs.length;
      else if (event.key === 'ArrowLeft') next = (i - 1 + tabs.length) % tabs.length;
      else if (event.key === 'Home') next = 0;
      else if (event.key === 'End') next = tabs.length - 1;
      if (next !== null) {
        event.preventDefault();
        activate(next, true);
      }
    });
  });
  const initial = Math.max(0, tabs.findIndex(tab => tab.getAttribute('aria-selected') === 'true'));
  activate(initial);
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
  const barsGroup = byId('wf-chart-bars');
  const lineGroup = byId('wf-chart-line');
  const salesSvg = byId('wf-sales-svg');
  const exportBtn = byId('wf-export-btn');
  const salesNote = byId('wf-sales-note');
  const lensPanel = byId('wf-lens-panel');
  const cliOutput = byId('wf-cli-output');
  const openFullLink = byId('wf-open-full');
  const applyUndoBtn = byId('wf-apply-undo');
  const verifyProofBtn = byId('wf-verify-proof');
  const resetProofBtn = byId('wf-reset-proof');
  const proofCardVerifyBtn = byId('wf-proof-verify');
  const proofCardResetBtn = byId('wf-proof-reset');
  const verifyProofBtns = [verifyProofBtn, proofCardVerifyBtn].filter(Boolean);
  const resetProofBtns = [resetProofBtn, proofCardResetBtn].filter(Boolean);
  const step4Title = byId('wf-step4-title');
  const step4Badge = byId('wf-step4-badge');
  const proofCard = byId('wf-proof-card');
  const proofChanged = byId('wf-proof-changed');
  const proofSig = byId('wf-proof-sig');
  const proofIntact = byId('wf-proof-intact');
  const proofVerdict = byId('wf-proof-verdict');
  const proofJson = byId('wf-proof-json');
  const proofToggles = [...document.querySelectorAll('#wf-proof-card [data-proof-mode]')];
  const proofProfileToggles = [...document.querySelectorAll('#wf-proof-card [data-proof-profile]')];
  const tablist = document.querySelector('[data-sandbox-tabs="workflow"]');


  let currentStep = 3;
  let currentView = 'action-log';
  let undoApplied = false;
  let proofVerified = false;
  let proofMode = 'valid';
  let proofProfile = 'composite';

  const proofProfiles = {
    composite: {
      label: 'ML-DSA-87 + ECDSA P-384'
    },
    strict: {
      label: 'ML-DSA-87 (Strict)'
    }
  };
  const PENDING_PROOF_JSON_TEXT =
    'Pending offline verification — click "Verify change.ocp" to inspect the ordinality.cli.v1 JSON envelope.';

  function getProofEnvelope() {
    const profileSet = workflowProofFixtures[proofProfile] || workflowProofFixtures.composite;
    return profileSet?.[proofMode] || null;
  }

  function getProofState() {
    const profile = proofProfiles[proofProfile] || proofProfiles.composite;
    const changedFiles =
      proofMode === 'scope' ? 'charts/Sales.tsx, toolbar/Export.tsx' : 'charts/Sales.tsx';
    const base = {
      profile,
      envelope: proofVerified ? getProofEnvelope() : null,
      isError: false,
      isPending: !proofVerified,
      isEvaluated: proofVerified,
      canReset: proofVerified,
      changedFiles,
      lensChangedLine: `Changed paths: ${changedFiles} (run 8f2a)`
    };
    if (!proofVerified) {
      return {
        ...base,
        intactText: 'Pending offline check',
        verdictHtml: '<b>Pending offline verification</b> Click <code>Verify change.ocp</code> to check signatures and permission scope offline.',
        cliClass: 'cli-pending',
        cliText: 'Pending offline check',
        lensSigLine: `Signature:     ${profile.label} · pending offline check`,
        lensVerdictLine: 'Verdict:       pending — click "Verify change.ocp" to run offline check',
        lensVerdictClass: 'lens-pending'
      };
    }
    if (proofMode === 'tamper') {
      return {
        ...base,
        isError: true,
        intactText: '✗ Tampered (SHA-384 MISMATCH)',
        verdictHtml: '<b>&#10007; Rejected (<code>accepted: false</code>, <code>code: "ERR_PCC_DIGEST_MISMATCH"</code>, <code>kind: "proof_refused"</code>)</b> The recorded tree digest does not match the signed proof bundle.',
        cliClass: 'cli-error',
        cliText: 'Rejected (ERR_PCC_DIGEST_MISMATCH)',
        lensSigLine: `Signature:     ${profile.label} · SHA-384 tree MISMATCH`,
        lensVerdictLine: 'Verdict:       accepted: false · code: "ERR_PCC_DIGEST_MISMATCH"',
        lensVerdictClass: 'diff-del'
      };
    }
    if (proofMode === 'scope') {
      return {
        ...base,
        isError: true,
        intactText: '✗ Scope violation (toolbar/Export.tsx outside warrant)',
        verdictHtml: '<b>&#10007; Rejected (<code>accepted: false</code>, <code>code: "ERR_ACW_SCOPE"</code>, <code>kind: "proof_refused"</code>)</b> The recorded edit touched a file outside the granted permission.',
        cliClass: 'cli-error',
        cliText: 'Rejected (ERR_ACW_SCOPE)',
        lensSigLine: `Signature:     ${profile.label} · SHA-384 tree PASS`,
        lensVerdictLine: 'Verdict:       accepted: false · code: "ERR_ACW_SCOPE"',
        lensVerdictClass: 'diff-del'
      };
    }
    return {
      ...base,
      intactText: '✓ Intact (SHA-384 PASS)',
      verdictHtml: '<b>&#10003; Verified (<code>accepted: true</code>, <code>code: "OK"</code>)</b> The recorded edit was within the agent&rsquo;s permission.',
      cliClass: 'cli-ok',
      cliText: 'Verified',
      lensSigLine: `Signature:     ${profile.label} · SHA-384 tree PASS`,
      lensVerdictLine: 'Verdict:       accepted: true · code: "OK" (Verified)',
      lensVerdictClass: 'lens-ok'
    };
  }

  function renderProofCard(proofState) {
    const state = proofState || getProofState();
    proofToggles.forEach(btn => {
      btn.setAttribute('aria-pressed', String(btn.dataset.proofMode === proofMode));
    });
    proofProfileToggles.forEach(btn => {
      btn.setAttribute('aria-pressed', String(btn.dataset.proofProfile === proofProfile));
    });
    if (proofSig) {
      proofSig.textContent = state.profile.label;
    }
    if (proofCard) {
      proofCard.classList.toggle('is-error', state.isError);
      proofCard.classList.toggle('is-pending', state.isPending);
    }
    if (proofChanged) proofChanged.textContent = state.changedFiles;
    if (proofIntact) proofIntact.textContent = state.intactText;
    if (proofVerdict) proofVerdict.innerHTML = state.verdictHtml;
    if (proofJson) {
      proofJson.textContent = state.envelope
        ? JSON.stringify(state.envelope, null, 2)
        : PENDING_PROOF_JSON_TEXT;
    }
    const verifyLabel = !state.isEvaluated
      ? 'Verify change.ocp'
      : state.isError
        ? 'change.ocp Rejected ✗'
        : 'change.ocp Verified ✓';
    for (const btn of verifyProofBtns) {
      btn.disabled = state.isEvaluated;
      btn.classList.toggle('is-error', state.isEvaluated && state.isError);
      btn.textContent = verifyLabel;
    }
    for (const btn of resetProofBtns) {
      btn.hidden = !state.canReset;
    }
  }


  function isBarChartActive() {
    const step = steps[currentStep];
    return currentStep === 3 ? undoApplied : step.chart === 'bar';
  }

  const renderChartInspector = createSalesChartInspector({
    getStep: () => currentStep,
    isBarChartActive
  });
  function renderWorkflow() {
    const step = steps[currentStep];
    const isBars = isBarChartActive();
    const proofState = getProofState();
    barsGroup.toggleAttribute('hidden', !isBars);
    lineGroup.toggleAttribute('hidden', isBars);
    salesSvg.setAttribute(
      'aria-label',
      `Monthly sales, January to June, ${isBars ? 'bar' : 'line'} chart`
    );
    renderChartInspector(isBars);
    exportBtn.hidden = !step.exportCsv;
    if (!step.exportCsv) salesNote.hidden = true;

    historyButtons.forEach((btn, i) => {
      const selected = i === currentStep;
      btn.classList.toggle('is-selected', selected);
      btn.setAttribute('aria-pressed', String(selected));
    });

    if (step4Title) {
      step4Title.textContent = undoApplied
        ? '4. Undo run 8f2a (applied)'
        : '4. Undo run 8f2a (dry-run)';
    }

    if (step4Badge) {
      step4Badge.textContent = undoApplied ? 'Applied' : (currentStep === 3 ? 'Selected' : 'Preview');
      step4Badge.classList.toggle('is-selected', currentStep === 3);
      step4Badge.classList.toggle('is-applied', undoApplied && currentStep !== 3);
    }

    const cmdText = currentStep === 3 && undoApplied
      ? '$ ord undo --run 8f2a --yes  # applied as op_94c1a8'
      : step.cmd;

    cliOutput.innerHTML = '';
    const lines = [
      ['cli-cmd', cmdText, ''],
      ['cli-val', step.reverts, 'Reverts: '],
      ['cli-val', step.preserves, 'Preserves: '],
      [proofState.cliClass, proofState.cliText, 'Proof change.ocp: ']
    ];
    for (const [cls, value, prefix] of lines) {
      const row = document.createElement('div');
      if (prefix) row.append(prefix);
      const span = document.createElement('span');
      span.className = cls;
      span.textContent = value;
      row.append(span);
      cliOutput.append(row);
    }

    if (currentView === 'working-copy') {
      cliOutput.hidden = true;
      lensPanel.hidden = false;
      lensPanel.innerHTML = '';
      const head = document.createElement('div');
      head.className = 'lens-head';
      head.textContent = 'Working Copy Diff Summary';
      lensPanel.append(head);
      const diffLines = currentStep === 3 && undoApplied
        ? step.diff.map((line, idx) =>
            idx === 0 ? line.replace('(dry-run undo of 8f2a)', '(applied undo of 8f2a)') : line
          )
        : step.diff;
      for (const line of diffLines) {
        const div = document.createElement('div');
        if (line.startsWith('+')) div.className = 'diff-add';
        else if (line.startsWith('-')) div.className = 'diff-del';
        div.textContent = line;
        lensPanel.append(div);
      }
    } else if (currentView === 'offline-proofs') {
      cliOutput.hidden = true;
      lensPanel.hidden = false;
      lensPanel.innerHTML = '';
      const head = document.createElement('div');
      head.className = 'lens-head';
      head.textContent = 'Offline Proof Inspector · change.ocp';
      lensPanel.append(head);
      const rows = [
        'Allowed scope: charts/** (ord proof warrant --run 8f2a --output allowed.acw)',
        'Proof bundle:  change.ocp (ord proof create --warrant allowed.acw --output change.ocp)',
        proofState.lensChangedLine,
        proofState.lensSigLine,
        proofState.lensVerdictLine
      ];
      for (const text of rows) {
        const div = document.createElement('div');
        if (text.startsWith('Verdict:')) {
          div.className = proofState.lensVerdictClass;
        }
        div.textContent = text;
        lensPanel.append(div);
      }
    } else {
      lensPanel.hidden = true;
      cliOutput.hidden = false;
    }

    renderProofCard(proofState);
  }


  historyButtons.forEach(btn => {
    btn.addEventListener('click', () => {
      currentStep = Number(btn.dataset.step);
      renderWorkflow();
    });
  });

  if (tablist) {
    tablist.addEventListener('tabchange', event => {
      const tab = event.detail.tab;
      currentView = tab.dataset.wfView || 'action-log';
      if (openFullLink && tab.dataset.wfHref) {
        openFullLink.href = tab.dataset.wfHref;
      }
      renderWorkflow();
    });
  }

  applyUndoBtn.addEventListener('click', () => {
    undoApplied = !undoApplied;
    currentStep = 3;
    applyUndoBtn.textContent = undoApplied ? 'Reset Undo Preview' : 'Apply Selective Undo';
    renderWorkflow();
  });

  function focusNoScroll(el) {
    if (!el || el.hidden || el.disabled) return;
    try {
      el.focus({ preventScroll: true });
    } catch {
      el.focus();
    }
  }

  function verifyProof(source) {
    if (proofVerified) return;
    proofVerified = true;
    const proofTab = source === 'sandbox' ? byId('wf-tab-op') : null;
    if (proofTab) {
      proofTab.click();
    } else {
      renderWorkflow();
    }
    const focusTarget = source === 'card'
      ? (proofCardResetBtn || resetProofBtn)
      : (resetProofBtn || proofCardResetBtn);
    focusNoScroll(focusTarget);
  }

  function resetProof(source) {
    proofVerified = false;
    renderWorkflow();
    const focusTarget = source === 'card'
      ? (proofCardVerifyBtn || verifyProofBtn)
      : (verifyProofBtn || proofCardVerifyBtn);
    focusNoScroll(focusTarget);
  }

  if (verifyProofBtn) {
    verifyProofBtn.addEventListener('click', () => verifyProof('sandbox'));
  }
  if (proofCardVerifyBtn) {
    proofCardVerifyBtn.addEventListener('click', () => verifyProof('card'));
  }
  if (resetProofBtn) {
    resetProofBtn.addEventListener('click', () => resetProof('sandbox'));
  }
  if (proofCardResetBtn) {
    proofCardResetBtn.addEventListener('click', () => resetProof('card'));
  }

  proofToggles.forEach(btn => {
    btn.addEventListener('click', () => {
      proofMode = btn.dataset.proofMode || 'valid';
      proofVerified = false;
      renderWorkflow();
    });
  });

  proofProfileToggles.forEach(btn => {
    btn.addEventListener('click', () => {
      proofProfile = btn.dataset.proofProfile || 'composite';
      renderWorkflow();
    });
  });

  exportBtn.addEventListener('click', () => {
    salesNote.textContent = 'Export CSV ready: human-authored toolbar/Export.tsx stayed intact.';
    salesNote.hidden = false;
  });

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
  const availableSystems = new Set(systems.map(button => button.value));
  const ua = (navigator.userAgent || '').toLowerCase();
  let initialSystem = systems[0]?.value;
  if (ua.includes('mac') && availableSystems.has('macos')) initialSystem = 'macos';
  else if (ua.includes('win') && availableSystems.has('windows')) initialSystem = 'windows';
  else if (ua.includes('linux') && availableSystems.has('linux')) initialSystem = 'linux';
  if (initialSystem) selectSystem(initialSystem);
  for (const button of systems) {
    button.closest('.system-picker').hidden = false;
    button.addEventListener('click', () => selectSystem(button.value));
  }

  const setupTabs = document.querySelector('#build .setup-tabs');
  const buildSystemPicker = document.querySelector('#build .system-picker');
  function syncBuildSystemPicker(activeTab) {
    if (!buildSystemPicker || !activeTab) return;
    const panelId = activeTab.getAttribute('aria-controls');
    const activePanel = panelId ? byId(panelId) : null;
    const hasSystemSnippets = Boolean(activePanel && activePanel.querySelector('[data-system]'));
    buildSystemPicker.hidden = activeTab.id === 'tab-source' || !hasSystemSnippets;
  }
  if (setupTabs && buildSystemPicker) {
    setupTabs.addEventListener('tabchange', event => {
      syncBuildSystemPicker(event.detail?.tab);
    });
    syncBuildSystemPicker(setupTabs.querySelector('[role="tab"][aria-selected="true"]'));
  }

  const trySandbox = byId('try-sandbox');
  if (trySandbox?.dataset.trySrc && typeof createTrySimulatorEngine === 'undefined') {
    const { fixturesSrc = '', trySrc } = trySandbox.dataset;
    const exIn = byId('example');
    const statusEl = byId('cmd-run-status');
    const stepBtns = [...document.querySelectorAll('[data-run-step]')];
    const preloadEvents = ['pointerenter', 'pointerdown', 'focusin'];
    const isReady = () => trySandbox.dataset.tryReady === 'true';
    let loadPromise = null;
    let pending = null;

    const loadScript = url => new Promise((resolve, reject) => {
      const s = document.createElement('script');
      s.src = url;
      s.async = false;
      s.onload = () => resolve();
      s.onerror = () => { s.remove?.(); reject(new Error(`Failed to load ${url}`)); };
      (document.head || document.body).appendChild(s);
    });

    const replay = () => {
      const act = pending;
      pending = null;
      if (!act || !isReady()) return;
      if (exIn && act.val !== undefined) exIn.value = act.val;
      if (act.type === 'click') act.el.click();
      else if (act.type === 'input') act.el.dispatchEvent(typeof Event === 'function' ? new Event('input', { bubbles: true }) : new CustomEvent('input'));
      else if (act.type === 'enter') {
        act.el.dispatchEvent(
          typeof KeyboardEvent === 'function'
            ? new KeyboardEvent('keydown', { key: 'Enter', bubbles: true, cancelable: true })
            : Object.assign(new CustomEvent('keydown'), { key: 'Enter' })
        );
      }
    };

    const fail = () => {
      loadPromise = null;
      pending = null;
      if (statusEl) statusEl.textContent = 'Could not load the interactive CLI sandbox. Try again to retry.';
    };

    const ensureLoaded = () => {
      if (isReady()) { replay(); return Promise.resolve(); }
      if (loadPromise) return loadPromise;
      const urls = [];
      if (fixturesSrc && !(typeof window !== 'undefined' && window.__ORD_CLI_FIXTURES__)) urls.push(fixturesSrc);
      urls.push(trySrc);
      loadPromise = Promise.all(urls.map(loadScript)).then(() => {
        if (!isReady()) return fail();
        unbind();
        replay();
      }, fail);
      return loadPromise;
    };

    const onPreload = () => (isReady() ? unbind() : ensureLoaded());
    const onClick = e => {
      if (isReady()) return unbind();
      const btn = e.target?.closest?.('.families button, .commands button, #run-cmd-btn, #reset-sandbox-btn, #guided-run-step-btn');
      if (btn) pending = { type: 'click', el: btn, val: btn.id === 'run-cmd-btn' && exIn ? exIn.value : undefined };
      ensureLoaded();
    };
    const onInput = e => {
      if (isReady()) return unbind();
      if (e.target === exIn) pending = { type: 'input', el: exIn, val: exIn.value };
      ensureLoaded();
    };
    const onKeydown = e => {
      if (isReady()) return unbind();
      if (e.key === 'Enter' && e.target === exIn) {
        e.preventDefault?.();
        pending = { type: 'enter', el: exIn, val: exIn.value };
      }
      ensureLoaded();
    };
    const onStepClick = e => {
      if (isReady()) return unbind();
      const btn = e.currentTarget || e.target?.closest?.('[data-run-step]');
      if (btn) pending = { type: 'click', el: btn };
      ensureLoaded();
    };

    const bind = method => {
      for (const ev of preloadEvents) trySandbox[method]?.(ev, onPreload);
      trySandbox[method]?.('click', onClick);
      trySandbox[method]?.('input', onInput);
      trySandbox[method]?.('keydown', onKeydown);
      for (const btn of stepBtns) {
        for (const ev of preloadEvents) btn[method]?.(ev, onPreload);
        btn[method]?.('click', onStepClick);
      }
    };
    const unbind = () => bind('removeEventListener');
    bind('addEventListener');
  }
}

for (const button of document.querySelectorAll('.copy')) {
  const targetId = button.dataset.copyTarget;
  const block = button.closest('.snippet, .fixture-card, .probe-readout, .reference-example, .try-output-pane, .example, .step-row');
  const code = targetId
    ? byId(targetId)
    : (block?.querySelector('code.step-code, pre > code') || block?.querySelector('code'));
  const statusId = button.dataset.copyStatus;
  const note = statusId ? byId(statusId) : block?.querySelector('[role="status"]');
  if (!code) continue;
  const label = button.getAttribute('aria-label') || 'Copy';
  button.hidden = false;
  let timer;
  button.addEventListener('click', async () => {
    if (button.disabled) return;
    clearTimeout(timer);
    const isField = /^(?:input|textarea)$/i.test(code.tagName || '');
    const copyText = isField ? code.value : code.textContent;
    try {
      await navigator.clipboard.writeText(copyText);
      button.textContent = 'Copied';
      if (note) {
        note.classList.remove('is-error');
        note.textContent = 'Copied to clipboard.';
      }
    } catch {
      if (isField && typeof code.select === 'function') code.select();
      else window.getSelection()?.selectAllChildren(code);
      button.textContent = 'Selected';
      if (note) {
        note.classList.add('is-error');
        note.textContent = 'Clipboard unavailable. Copy the selected text manually.';
      }
    }
    button.setAttribute('aria-label', label.replace('Copy', button.textContent));
    timer = setTimeout(() => {
      button.textContent = 'Copy';
      button.setAttribute('aria-label', label);
      if (note) {
        note.classList.remove('is-error');
        note.textContent = '';
      }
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
  const scheduleSync = () => {
    if (!raf || queued) return;
    queued = true;
    raf(() => { queued = false; syncOffset(); });
  };
  if (typeof ResizeObserver === 'function') {
    new ResizeObserver(entries => {
      const e = Array.isArray(entries) ? entries[entries.length - 1] : null;
      const box = Array.isArray(e?.borderBoxSize) ? e.borderBoxSize[0] : e?.borderBoxSize;
      syncOffset(typeof box?.blockSize === 'number' ? box.blockSize : e?.contentRect?.height);
    }).observe(masthead);
  } else {
    scheduleSync();
  }
  window.addEventListener?.('resize', scheduleSync);
}
