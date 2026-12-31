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
  const exportBtn = byId('wf-export-btn');
  const salesNote = byId('wf-sales-note');
  const lensPanel = byId('wf-lens-panel');
  const cliOutput = byId('wf-cli-output');
  const openFullLink = byId('wf-open-full');
  const applyUndoBtn = byId('wf-apply-undo');
  const verifyProofBtn = byId('wf-verify-proof');
  const proofCardVerifyBtn = byId('wf-proof-verify');
  const verifyProofBtns = [verifyProofBtn, proofCardVerifyBtn].filter(Boolean);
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
          kind: 'SCOPE_VIOLATION',
          message: 'The recorded edit touched toolbar/Export.tsx outside the granted charts/** warrant.',
          bundle: 'change.ocp',
          signature_profile: profile.id,
          expected_scope: 'charts/**',
          verified_offline: false
        }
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

  function renderProofCard() {
    const profile = proofProfiles[proofProfile] || proofProfiles.composite;
    proofToggles.forEach(btn => {
      btn.setAttribute('aria-pressed', String(btn.dataset.proofMode === proofMode));
    });
    proofProfileToggles.forEach(btn => {
      btn.setAttribute('aria-pressed', String(btn.dataset.proofProfile === proofProfile));
    });
    if (proofSig) {
      proofSig.textContent = profile.label;
    }
    if (proofCard) {
      proofCard.classList.toggle('is-error', proofMode !== 'valid');
      proofCard.classList.toggle('is-pending', proofMode === 'valid' && !proofVerified);
    }
    if (proofMode === 'tamper') {
      if (proofChanged) proofChanged.textContent = 'charts/Sales.tsx';
      if (proofIntact) proofIntact.textContent = '✗ Tampered (SHA-384 MISMATCH)';
      if (proofVerdict) {
        proofVerdict.innerHTML = '<b>&#10007; Rejected (<code>accepted: false</code>, <code>code: "ERR_PCC_DIGEST_MISMATCH"</code>)</b> The recorded tree digest does not match the signed proof bundle.';
      }
    } else if (proofMode === 'scope') {
      if (proofChanged) proofChanged.textContent = 'charts/Sales.tsx, toolbar/Export.tsx';
      if (proofIntact) proofIntact.textContent = '✗ Scope violation (toolbar/Export.tsx outside warrant)';
      if (proofVerdict) {
        proofVerdict.innerHTML = '<b>&#10007; Rejected (<code>accepted: false</code>, <code>code: "ERR_ACW_SCOPE"</code>)</b> The recorded edit touched a file outside the granted permission.';
      }
    } else {
      if (proofChanged) proofChanged.textContent = 'charts/Sales.tsx';
      if (proofIntact) {
        proofIntact.textContent = proofVerified
          ? '✓ Intact (SHA-384 PASS)'
          : 'Pending offline check';
      }
      if (proofVerdict) {
        proofVerdict.innerHTML = proofVerified
          ? '<b>&#10003; Verified (<code>accepted: true</code>, <code>code: "OK"</code>)</b> The recorded edit was within the agent&rsquo;s permission.'
          : '<b>Pending offline verification</b> Click <code>Verify change.ocp</code> to check signatures and permission scope offline.';
      }
    }
    if (proofJson) {
      proofJson.textContent = JSON.stringify(buildProofEnvelope(), null, 2);
    }
    const verifiedValid = proofVerified && proofMode === 'valid';
    for (const btn of verifyProofBtns) {
      btn.disabled = verifiedValid;
      btn.textContent = verifiedValid ? 'change.ocp Verified ✓' : 'Verify change.ocp';
    }
  }

  function renderWorkflow() {
    const step = steps[currentStep];
    const isBars = currentStep === 3 ? undoApplied : step.chart === 'bar';
    barsGroup.toggleAttribute('hidden', !isBars);
    lineGroup.toggleAttribute('hidden', isBars);
    salesSvg.setAttribute(
      'aria-label',
      `Monthly sales, January to June, ${isBars ? 'bar' : 'line'} chart`
    );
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
    const [proofCls, proofText] = proofMode === 'tamper'
      ? ['cli-error', 'Rejected (ERR_PCC_DIGEST_MISMATCH)']
      : proofMode === 'scope'
        ? ['cli-error', 'Rejected (ERR_ACW_SCOPE)']
        : proofVerified
          ? ['cli-ok', 'Verified']
          : ['cli-pending', 'Pending offline check'];

    cliOutput.innerHTML = '';
    const lines = [
      ['cli-cmd', cmdText, ''],
      ['cli-val', step.reverts, 'Reverts: '],
      ['cli-val', step.preserves, 'Preserves: '],
      [proofCls, proofText, 'Proof change.ocp: ']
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
      const profile = proofProfiles[proofProfile] || proofProfiles.composite;
      const changedLine = proofMode === 'scope'
        ? 'Changed paths: charts/Sales.tsx, toolbar/Export.tsx (run 8f2a)'
        : 'Changed paths: charts/Sales.tsx (run 8f2a)';
      const sigLine = proofMode === 'tamper'
        ? `Signature:     ${profile.label} · SHA-384 tree MISMATCH`
        : proofMode === 'valid' && !proofVerified
          ? `Signature:     ${profile.label} · pending offline check`
          : `Signature:     ${profile.label} · SHA-384 tree PASS`;
      const verdictLine = proofMode === 'tamper'
        ? 'Verdict:       accepted: false · code: "ERR_PCC_DIGEST_MISMATCH"'
        : proofMode === 'scope'
          ? 'Verdict:       accepted: false · code: "ERR_ACW_SCOPE"'
          : proofVerified
            ? 'Verdict:       accepted: true · code: "OK" (Verified)'
            : 'Verdict:       pending — click "Verify change.ocp" to run offline check';
      const rows = [
        'Allowed scope: charts/** (ord proof warrant --run 8f2a --output allowed.acw)',
        'Proof bundle:  change.ocp (ord proof create --warrant allowed.acw)',
        changedLine,
        sigLine,
        verdictLine
      ];
      for (const text of rows) {
        const div = document.createElement('div');
        if (text.startsWith('Verdict:')) {
          div.className = proofMode !== 'valid'
            ? 'diff-del'
            : proofVerified ? 'lens-ok' : 'lens-pending';
        }
        div.textContent = text;
        lensPanel.append(div);
      }
    } else {
      lensPanel.hidden = true;
      cliOutput.hidden = false;
    }

    renderProofCard();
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

  function verifyProof() {
    if (proofVerified && proofMode === 'valid') return;
    proofMode = 'valid';
    proofVerified = true;
    const proofTab = byId('wf-tab-op');
    if (proofTab) {
      proofTab.click();
    } else {
      currentView = 'offline-proofs';
      renderWorkflow();
    }
  }

  for (const btn of verifyProofBtns) {
    btn.addEventListener('click', verifyProof);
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

for (const card of document.querySelectorAll('.fixture-card[data-fixture-cmd]')) {
  const cmdId = card.dataset.fixtureCmd;
  const runBtn = card.querySelector('[data-fixture-run]');
  const formatBtns = [...card.querySelectorAll('[data-format]')];
  const outputBox = card.querySelector('[data-fixture-output]');
  const textPre = card.querySelector('[data-fixture-text]');
  const jsonPre = card.querySelector('[data-fixture-json]');
  const statusBadge = card.querySelector('[data-fixture-status]');
  let activeFormat = 'text';
  let hasRun = false;

  function renderFixtureCard() {
    const fx = cliFixtures[cmdId];
    if (!fx) return;
    hasRun = true;
    if (outputBox) outputBox.hidden = false;
    if (textPre) {
      textPre.textContent = fx.diff;
      textPre.hidden = activeFormat !== 'text';
    }
    if (jsonPre) {
      jsonPre.textContent = fx.json != null
        ? JSON.stringify(fx.json, null, 2)
        : (fx.json_text || fx.jsonNotice || 'Plain-text output only.');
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
  }

  if (runBtn) {
    runBtn.addEventListener('click', renderFixtureCard);
  }
  for (const btn of formatBtns) {
    btn.addEventListener('click', () => {
      activeFormat = btn.dataset.format || 'text';
      for (const b of formatBtns) {
        b.setAttribute('aria-pressed', String(b === btn));
      }
      if (hasRun) {
        renderFixtureCard();
      } else {
        renderFixtureCard();
      }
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
  const formatBtns = [...panel.querySelectorAll('[data-format]')];
  let activeFormat = 'text';
  let open = false;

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
        : (fx.json_text || fx.jsonNotice || 'Plain-text output only.');
      jsonPre.hidden = activeFormat !== 'json';
    }
    for (const btn of formatBtns) {
      btn.setAttribute('aria-pressed', String(btn.dataset.format === activeFormat));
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

  function updateTeamEstimate() {
    const seats = Math.min(50, Math.max(1, Number.parseInt(seatsInput?.value || '10', 10) || 10));
    const repos = Math.min(50, Math.max(1, Number.parseInt(reposInput?.value || '10', 10) || 10));
    if (seatsRange) seatsRange.value = String(seats);
    if (seatsInput) seatsInput.value = String(seats);
    if (reposInput) reposInput.value = String(repos);
    const annual = seats * 49 * 12;
    if (totalEl) totalEl.textContent = `$${annual.toLocaleString('en-US')} / year`;
    if (breakdownEl) {
      breakdownEl.textContent = `${seats} seat${seats === 1 ? '' : 's'} \u00d7 $49/mo \u00d7 12 months \u00b7 ${repos} repo${repos === 1 ? '' : 's'}`;
    }
  }

  seatsRange?.addEventListener('input', () => {
    if (seatsInput) seatsInput.value = seatsRange.value;
    updateTeamEstimate();
  });
  seatsInput?.addEventListener('input', updateTeamEstimate);
  reposInput?.addEventListener('input', updateTeamEstimate);
  updateTeamEstimate();

  checkoutForm?.addEventListener('submit', async event => {
    event.preventDefault();
    const email = String(byId('team-email')?.value || '').trim();
    const tenant = normalizeTenantHex(byId('team-tenant')?.value);
    const maxSeats = Number.parseInt(seatsInput?.value || '0', 10);
    const maxRepos = Number.parseInt(reposInput?.value || '0', 10);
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
      checkoutStatus.textContent = 'Billing service unreachable from this preview environment. Run pqvcs-billing-service or contact enterprise@ordinality.dev.';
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
    const maxSeats = Number.parseInt(byId('pilot-seats')?.value || '10', 10);
    const maxRepos = Number.parseInt(byId('pilot-repos')?.value || '10', 10);
    if (!workEmail || !workEmail.includes('@')) {
      pilotStatus.textContent = 'Enter a valid work email address.';
      return;
    }
    if (!tenant) {
      pilotStatus.textContent = 'Enter a valid 32-character non-zero hex Tenant ID.';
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
      pilotStatus.textContent = 'Billing service unreachable from this preview environment. Run pqvcs-billing-service or contact enterprise@ordinality.dev.';
    }
  });
}

if (byId('license-portal')) {
  const root = byId('license-portal');
  const apiBase = (root.dataset.billingApi || '').replace(/\/+$/, '');
  const authForm = byId('portal-auth-form');
  const authStatus = byId('portal-auth-status');
  const logoutBtn = byId('portal-logout-btn');
  const stripeBtn = byId('portal-stripe-btn');
  const refreshBtn = byId('portal-refresh-btn');
  const sessionStatus = byId('portal-session-status');
  const countPill = byId('portal-license-count');
  const tbody = byId('portal-licenses-tbody');
  let portalToken = '';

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
      const res = await fetch(`${apiBase}/v1/portal/licenses/${encodeURIComponent(licenseId)}/download`, {
        headers: { Authorization: `Bearer ${portalToken}` }
      });
      if (!res.ok) {
        sessionStatus.textContent = `Download failed (HTTP ${res.status}).`;
        return;
      }
      const text = await res.text();
      triggerLicenseDownload(`license-${licenseId}.txt`, text);
    } catch {
      sessionStatus.textContent = 'Failed to download signed license from billing service.';
    }
  }

  async function loadPortalLicenses() {
    if (!portalToken) return;
    if (countPill) countPill.textContent = 'Loading...';
    try {
      const res = await fetch(`${apiBase}/v1/portal/licenses`, {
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
      renderEmptyRow('Billing service unreachable from this preview environment.');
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
    authStatus.textContent = 'Authenticating billing owner...';
    try {
      const res = await fetch(`${apiBase}/v1/portal/auth`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email, tenant_id_hex: tenant })
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok || !data.access_token) {
        authStatus.textContent = data.error || `Authentication failed (HTTP ${res.status}).`;
        return;
      }
      portalToken = data.access_token;
      setSignedIn(true);
      authStatus.textContent = `Signed in as ${data.email} for tenant ${data.tenant_id_hex}.`;
      await loadPortalLicenses();
    } catch {
      authStatus.textContent = 'Billing service unreachable from this preview environment.';
    }
  });

  logoutBtn?.addEventListener('click', () => {
    portalToken = '';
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
      const res = await fetch(`${apiBase}/v1/portal/session`, {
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
      sessionStatus.textContent = 'Billing service unreachable from this preview environment.';
    }
  });
}
