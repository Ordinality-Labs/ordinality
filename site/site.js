const byId = id => document.getElementById(id);
// Populated at build time by site/build.mjs from site/try-fixtures.generated.json.
const cliFixtures = /*__TRY_CLI_FIXTURES__*/ {};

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

if (byId('home-preview')) {
  const homeSteps = [
    {
      cmd: '$ ord save -m "Save dashboard"  # rev_4091',
      line1Label: 'Recorded: ',
      line1Val: 'charts/Sales.tsx (BarChart baseline)',
      line2Label: 'Untouched: ',
      line2Val: 'toolbar/Export.tsx (not yet added)',
      proof: 'Verified (rev_4091)'
    },
    {
      cmd: '$ ord agent --name agent --scope "charts/**" -- ./update-chart  # run 8f2a',
      line1Label: 'Changed: ',
      line1Val: 'charts/Sales.tsx (BarChart -> LineChart)',
      line2Label: 'Preserves: ',
      line2Val: 'toolbar/Export.tsx (human rev_4093)',
      proof: 'Verified (warrant allowed.acw)'
    },
    {
      cmd: '$ ord save -m "Add CSV export"  # rev_4093',
      line1Label: 'Added: ',
      line1Val: 'toolbar/Export.tsx (+24 -0)',
      line2Label: 'Separate from: ',
      line2Val: 'charts/Sales.tsx (agent run 8f2a)',
      proof: 'Verified (rev_4093)'
    }
  ];
  const dryRunState = {
    cmd: '$ ord undo --run 8f2a --dry-run',
    line1Label: 'Reverts: ',
    line1Val: 'charts/Sales.tsx',
    line2Label: 'Preserves: ',
    line2Val: 'toolbar/Export.tsx',
    proof: 'Verified'
  };

  const rows = [...document.querySelectorAll('#home-preview-list .hero-preview-row')];
  const dryRunBtn = byId('home-dry-run-btn');
  const readout = byId('home-preview-readout');
  let selectedHomeStep = 1;
  let dryRunActive = true;

  function renderHomePreview() {
    rows.forEach((row, i) => {
      const active = i === selectedHomeStep;
      row.classList.toggle('is-active', active);
      row.setAttribute('aria-pressed', String(active));
    });
    if (dryRunBtn) {
      dryRunBtn.setAttribute('aria-pressed', String(dryRunActive));
      dryRunBtn.classList.toggle('primary', dryRunActive);
      dryRunBtn.classList.toggle('outline', !dryRunActive);
    }
    if (!readout) return;
    const state = dryRunActive ? dryRunState : homeSteps[selectedHomeStep];
    readout.innerHTML = '';
    const lines = [
      ['cli-cmd', state.cmd, ''],
      ['cli-val', state.line1Val, state.line1Label],
      ['cli-val', state.line2Val, state.line2Label],
      ['cli-ok', state.proof, 'Proof change.ocp: ']
    ];
    for (const [cls, value, prefix] of lines) {
      const div = document.createElement('div');
      if (prefix) div.append(prefix);
      const span = document.createElement('span');
      span.className = cls;
      span.textContent = value;
      div.append(span);
      readout.append(div);
    }
  }

  rows.forEach(row => {
    row.addEventListener('click', () => {
      selectedHomeStep = Number(row.dataset.homeStep);
      dryRunActive = false;
      renderHomePreview();
    });
  });

  if (dryRunBtn) {
    dryRunBtn.addEventListener('click', () => {
      dryRunActive = !dryRunActive;
      if (dryRunActive) selectedHomeStep = 1;
      renderHomePreview();
    });
  }

  renderHomePreview();
}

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
  const chartBars = [...document.querySelectorAll('#wf-chart-bars rect')];
  const chartPoints = [...document.querySelectorAll('#wf-chart-line circle.sales-point')];
  const chartMonths = [...document.querySelectorAll('#wf-sales-svg .sales-months text')];
  const chartGuide = byId('wf-chart-guide');
  const chartRing = byId('wf-chart-ring');
  const salesInspectorSummary = byId('wf-sales-inspector-summary');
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

  const salesMonths = [
    { month: 'Jan', value: '$58k', x: 45, y: 102 },
    { month: 'Feb', value: '$93k', x: 135, y: 67 },
    { month: 'Mar', value: '$70k', x: 225, y: 90 },
    { month: 'Apr', value: '$122k', x: 315, y: 38 },
    { month: 'May', value: '$102k', x: 405, y: 58 },
    { month: 'Jun', value: '$144k', x: 495, y: 16 }
  ];

  let currentStep = 3;
  let currentView = 'action-log';
  let undoApplied = false;
  let proofVerified = false;
  let proofMode = 'valid';
  let proofProfile = 'composite';
  let selectedMonth = 3;

  const proofProfiles = {
    composite: {
      label: 'ML-DSA-87 + ECDSA P-384',
      id: 'composite-mldsa87-p384'
    },
    strict: {
      label: 'ML-DSA-87 (Strict)',
      id: 'mldsa87-strict'
    }
  };

  function buildProofEnvelope() {
    const profile = proofProfiles[proofProfile] || proofProfiles.composite;
    if (proofMode === 'tamper') {
      return {
        schema: 'ordinality.cli.v1',
        command: 'proof verify',
        ok: false,
        error: {
          accepted: false,
          code: 'ERR_PCC_DIGEST_MISMATCH',
          kind: 'DIGEST_MISMATCH',
          message: 'The recorded tree digest does not match the signed proof bundle.',
          bundle: 'change.ocp',
          signature_profile: profile.id,
          verified_offline: false
        }
      };
    }
    if (proofMode === 'scope') {
      return {
        schema: 'ordinality.cli.v1',
        command: 'proof verify',
        ok: false,
        error: {
          accepted: false,
          code: 'ERR_ACW_SCOPE',
          kind: 'SCOPE_VIOLATION',
          message: 'The recorded edit touched toolbar/Export.tsx outside the granted charts/** warrant.',
          bundle: 'change.ocp',
          signature_profile: profile.id,
          expected_scope: 'charts/**',
          verified_offline: false
        }
      };
    }
    if (!proofVerified) {
      return {
        schema: 'ordinality.cli.v1',
        command: 'proof verify',
        ok: false,
        status: 'pending',
        bundle: 'change.ocp',
        signature_profile: profile.id,
        run_id: '8f2a',
        verified_offline: false
      };
    }
    return {
      schema: 'ordinality.cli.v1',
      command: 'proof verify',
      ok: true,
      data: {
        accepted: true,
        code: 'OK',
        bundle: 'change.ocp',
        signature_profile: profile.id,
        run_id: '8f2a',
        scope_match: true,
        verified_offline: true
      }
    };
  }

  function getProofState() {
    const profile = proofProfiles[proofProfile] || proofProfiles.composite;
    const envelope = buildProofEnvelope();
    if (proofMode === 'tamper') {
      return {
        profile,
        envelope,
        isError: true,
        isPending: false,
        verifiedValid: false,
        canReset: true,
        changedFiles: 'charts/Sales.tsx',
        intactText: '✗ Tampered (SHA-384 MISMATCH)',
        verdictHtml: '<b>&#10007; Rejected (<code>accepted: false</code>, <code>code: "ERR_PCC_DIGEST_MISMATCH"</code>, <code>kind: "DIGEST_MISMATCH"</code>)</b> The recorded tree digest does not match the signed proof bundle.',
        cliClass: 'cli-error',
        cliText: 'Rejected (ERR_PCC_DIGEST_MISMATCH)',
        lensChangedLine: 'Changed paths: charts/Sales.tsx (run 8f2a)',
        lensSigLine: `Signature:     ${profile.label} · SHA-384 tree MISMATCH`,
        lensVerdictLine: 'Verdict:       accepted: false · code: "ERR_PCC_DIGEST_MISMATCH"',
        lensVerdictClass: 'diff-del'
      };
    }
    if (proofMode === 'scope') {
      return {
        profile,
        envelope,
        isError: true,
        isPending: false,
        verifiedValid: false,
        canReset: true,
        changedFiles: 'charts/Sales.tsx, toolbar/Export.tsx',
        intactText: '✗ Scope violation (toolbar/Export.tsx outside warrant)',
        verdictHtml: '<b>&#10007; Rejected (<code>accepted: false</code>, <code>code: "ERR_ACW_SCOPE"</code>, <code>kind: "SCOPE_VIOLATION"</code>)</b> The recorded edit touched a file outside the granted permission.',
        cliClass: 'cli-error',
        cliText: 'Rejected (ERR_ACW_SCOPE)',
        lensChangedLine: 'Changed paths: charts/Sales.tsx, toolbar/Export.tsx (run 8f2a)',
        lensSigLine: `Signature:     ${profile.label} · SHA-384 tree PASS`,
        lensVerdictLine: 'Verdict:       accepted: false · code: "ERR_ACW_SCOPE"',
        lensVerdictClass: 'diff-del'
      };
    }
    if (proofVerified) {
      return {
        profile,
        envelope,
        isError: false,
        isPending: false,
        verifiedValid: true,
        canReset: true,
        changedFiles: 'charts/Sales.tsx',
        intactText: '✓ Intact (SHA-384 PASS)',
        verdictHtml: '<b>&#10003; Verified (<code>accepted: true</code>, <code>code: "OK"</code>)</b> The recorded edit was within the agent&rsquo;s permission.',
        cliClass: 'cli-ok',
        cliText: 'Verified',
        lensChangedLine: 'Changed paths: charts/Sales.tsx (run 8f2a)',
        lensSigLine: `Signature:     ${profile.label} · SHA-384 tree PASS`,
        lensVerdictLine: 'Verdict:       accepted: true · code: "OK" (Verified)',
        lensVerdictClass: 'lens-ok'
      };
    }
    return {
      profile,
      envelope,
      isError: false,
      isPending: true,
      verifiedValid: false,
      canReset: false,
      changedFiles: 'charts/Sales.tsx',
      intactText: 'Pending offline check',
      verdictHtml: '<b>Pending offline verification</b> Click <code>Verify change.ocp</code> to check signatures and permission scope offline.',
      cliClass: 'cli-pending',
      cliText: 'Pending offline check',
      lensChangedLine: 'Changed paths: charts/Sales.tsx (run 8f2a)',
      lensSigLine: `Signature:     ${profile.label} · pending offline check`,
      lensVerdictLine: 'Verdict:       pending — click "Verify change.ocp" to run offline check',
      lensVerdictClass: 'lens-pending'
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
      proofJson.textContent = JSON.stringify(state.envelope, null, 2);
    }
    for (const btn of verifyProofBtns) {
      btn.disabled = state.verifiedValid;
      btn.textContent = state.verifiedValid ? 'change.ocp Verified ✓' : 'Verify change.ocp';
    }
    for (const btn of resetProofBtns) {
      btn.hidden = !state.canReset;
    }
  }

  function getChartAttribution(isBars) {
    if (currentStep === 0) {
      return {
        component: 'BarChart',
        source: 'You · charts/Sales.tsx · rev_4091',
        diffNote: 'Baseline snapshot'
      };
    }
    if (currentStep === 1) {
      return {
        component: 'LineChart',
        source: 'Agent run 8f2a · charts/Sales.tsx',
        diffNote: 'Changed from BarChart'
      };
    }
    if (currentStep === 2) {
      return {
        component: 'LineChart',
        source: 'Agent run 8f2a · charts/Sales.tsx',
        diffNote: 'Export CSV added separately'
      };
    }
    if (isBars) {
      return {
        component: 'BarChart',
        source: 'Reverted run 8f2a · charts/Sales.tsx',
        diffNote: 'Export CSV preserved'
      };
    }
    return {
      component: 'LineChart',
      source: 'Agent run 8f2a · charts/Sales.tsx',
      diffNote: 'Undo reverts to BarChart'
    };
  }

  function renderChartInspector(isBars) {
    const datum = salesMonths[selectedMonth] || salesMonths[3];
    if (chartGuide) {
      chartGuide.setAttribute('x1', String(datum.x));
      chartGuide.setAttribute('x2', String(datum.x));
      chartGuide.setAttribute('y1', String(datum.y));
    }
    if (chartRing) {
      chartRing.setAttribute('cx', String(datum.x));
      chartRing.setAttribute('cy', String(datum.y));
    }
    chartBars.forEach((bar, i) => {
      const selected = i === selectedMonth;
      bar.classList.toggle('is-selected', selected);
      bar.setAttribute('aria-pressed', String(selected));
    });
    chartPoints.forEach((pt, i) => {
      const selected = i === selectedMonth;
      pt.classList.toggle('is-selected', selected);
      pt.setAttribute('aria-pressed', String(selected));
    });
    chartMonths.forEach((label, i) => {
      label.classList.toggle('is-selected', i === selectedMonth);
    });
    if (salesInspectorSummary) {
      const attr = getChartAttribution(isBars);
      salesInspectorSummary.innerHTML = '';
      const monthEl = document.createElement('strong');
      monthEl.className = 'sales-inspector-month';
      monthEl.textContent = datum.month;
      const valEl = document.createElement('code');
      valEl.className = 'sales-inspector-val';
      valEl.textContent = datum.value;
      const sourceSpan = document.createElement('span');
      sourceSpan.append(`${attr.component} (`);
      const sourceCode = document.createElement('code');
      sourceCode.textContent = attr.source;
      sourceSpan.append(sourceCode, ')');
      const diffSpan = document.createElement('span');
      diffSpan.textContent = attr.diffNote;
      const makeSep = () => {
        const sep = document.createElement('span');
        sep.className = 'sales-inspector-sep';
        sep.setAttribute('aria-hidden', 'true');
        sep.textContent = '·';
        return sep;
      };
      salesInspectorSummary.append(monthEl, makeSep(), valEl, makeSep(), sourceSpan, makeSep(), diffSpan);
    }
  }

  function isBarChartActive() {
    const step = steps[currentStep];
    return currentStep === 3 ? undoApplied : step.chart === 'bar';
  }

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
        'Proof bundle:  change.ocp (ord proof create --warrant allowed.acw)',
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

  function selectChartMonth(index, moveFocus = false) {
    const count = salesMonths.length;
    selectedMonth = ((index % count) + count) % count;
    const isBars = isBarChartActive();
    renderChartInspector(isBars);
    if (moveFocus) {
      const target = (isBars ? chartBars : chartPoints)[selectedMonth];
      if (target) target.focus();
    }
  }

  function bindChartItems(items) {
    items.forEach((item, index) => {
      item.addEventListener('click', () => selectChartMonth(index));
      item.addEventListener('focus', () => {
        if (selectedMonth !== index) selectChartMonth(index);
      });
      item.addEventListener('keydown', event => {
        if (event.key === 'Enter' || event.key === ' ') {
          event.preventDefault();
          selectChartMonth(index);
        } else if (event.key === 'ArrowRight') {
          event.preventDefault();
          selectChartMonth(index + 1, true);
        } else if (event.key === 'ArrowLeft') {
          event.preventDefault();
          selectChartMonth(index - 1, true);
        } else if (event.key === 'Home') {
          event.preventDefault();
          selectChartMonth(0, true);
        } else if (event.key === 'End') {
          event.preventDefault();
          selectChartMonth(salesMonths.length - 1, true);
        }
      });
    });
  }

  bindChartItems(chartBars);
  bindChartItems(chartPoints);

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
    if (proofVerified && proofMode === 'valid') return;
    proofMode = 'valid';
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
    proofMode = 'valid';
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
  const groups = document.querySelectorAll('.commands > div');
  const commands = [...document.querySelectorAll('.commands button')];
  const outputContainer = byId('try-sandbox-output');
  const diffOutput = byId('cmd-diff-output');
  const jsonOutput = byId('cmd-json-output');
  const statusPill = byId('cmd-status-pill');
  const jsonPill = byId('cmd-json-pill');
  const runStatus = byId('cmd-run-status');
  const familyLink = byId('family-workbench-link');
  const runCmdBtn = byId('run-cmd-btn');
  const resetSandboxBtn = byId('reset-sandbox-btn');
  const outputCopyBtns = [
    document.querySelector('.copy[data-copy-target="cmd-diff-output"]'),
    document.querySelector('.copy[data-copy-target="cmd-json-output"]')
  ].filter(Boolean);
  let activeButton = commands[0];
  const commandState = new Map();

  function renderCommand(button, execute = false) {
    activeButton = button;
    const cmdId = button.dataset.cmd;
    if (execute) {
      const prev = commandState.get(cmdId);
      const runs = (prev?.runs || 0) + 1;
      commandState.set(cmdId, { executed: true, runs });
    }
    const entry = commandState.get(cmdId);
    const hasRun = Boolean(entry && entry.executed);
    byId('example').textContent = button.dataset.example;
    byId('note').textContent = button.dataset.note;
    if (outputContainer) outputContainer.classList.toggle('is-ready', !hasRun);
    for (const copyBtn of outputCopyBtns) {
      copyBtn.disabled = !hasRun;
    }
    if (!hasRun) {
      if (statusPill) {
        statusPill.textContent = 'ready · not run';
        statusPill.classList.remove('is-ok');
      }
      if (diffOutput) {
        diffOutput.textContent = `Ready to run: $ ${button.dataset.example}\nClick "Run command" to simulate local fixture output.`;
      }
      if (jsonOutput) {
        jsonOutput.textContent = '// Ready — click "Run command" to inspect the ordinality.cli.v1 JSON envelope.';
      }
      if (jsonPill) {
        jsonPill.textContent = 'ready';
        jsonPill.classList.remove('is-ok');
      }
      if (runStatus) runStatus.textContent = '';
      if (runCmdBtn) runCmdBtn.textContent = 'Run command';
      return;
    }
    const fx = cliFixtures[cmdId] || cliFixtures.init || cliFixtures.status;
    if (!fx) return;
    if (statusPill) statusPill.textContent = fx.status;
    if (diffOutput) diffOutput.textContent = fx.diff;
    const hasJson = fx.json !== null && fx.json !== undefined;
    if (jsonOutput) {
      jsonOutput.textContent = hasJson
        ? JSON.stringify(fx.json, null, 2)
        : (fx.json_text || fx.jsonNotice || 'Plain-text output (no JSON envelope).');
    }
    if (jsonPill) {
      const ok = hasJson && Boolean(fx.json?.ok);
      jsonPill.textContent = fx.json_pill || (hasJson ? (ok ? 'ok: true' : 'ok: false') : 'plain text');
      jsonPill.classList.toggle('is-ok', ok);
    }
    const runs = entry.runs || 1;
    if (runStatus) runStatus.textContent = `Ran ${button.dataset.example} · run #${runs}`;
    if (runCmdBtn) runCmdBtn.textContent = 'Run again';
  }

  const choose = selector('.commands', (_, button) => {
    renderCommand(button, false);
  });
  selector('.families', (index, button, initial) => {
    groups.forEach((group, i) => group.hidden = i !== index);
    if (familyLink && button.dataset.wbHref) {
      familyLink.href = button.dataset.wbHref;
      familyLink.innerHTML = `${button.dataset.wbLabel} <span aria-hidden="true">&#8599;</span>`;
    }
    if (!initial) choose(commands.indexOf(groups[index].querySelector('button')));
  });

  if (runCmdBtn) {
    runCmdBtn.addEventListener('click', () => {
      renderCommand(activeButton, true);
    });
  }
  if (resetSandboxBtn) {
    resetSandboxBtn.addEventListener('click', () => {
      commandState.clear();
      renderCommand(activeButton, false);
    });
  }
}

for (const button of document.querySelectorAll('.copy')) {
  const targetId = button.dataset.copyTarget;
  const block = button.closest('.snippet, .fixture-card, .reference-example, .try-output-pane, .example');
  const code = targetId ? byId(targetId) : block?.querySelector('code');
  const statusId = button.dataset.copyStatus;
  const note = statusId ? byId(statusId) : block?.querySelector('[role="status"]');
  if (!code) continue;
  const label = button.getAttribute('aria-label') || 'Copy';
  button.hidden = false;
  let timer;
  button.addEventListener('click', async () => {
    if (button.disabled) return;
    clearTimeout(timer);
    try {
      await navigator.clipboard.writeText(code.textContent);
      button.textContent = 'Copied';
      if (note) {
        note.classList.remove('is-error');
        note.textContent = 'Copied to clipboard.';
      }
    } catch {
      window.getSelection()?.selectAllChildren(code);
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
