const byId = id => document.getElementById(id);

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
  const step4Title = byId('wf-step4-title');
  const step4Badge = byId('wf-step4-badge');
  const proofCard = byId('wf-proof-card');
  const proofChanged = byId('wf-proof-changed');
  const proofIntact = byId('wf-proof-intact');
  const proofVerdict = byId('wf-proof-verdict');
  const proofToggles = [...document.querySelectorAll('#wf-proof-card .proof-toggle')];
  const tablist = document.querySelector('[data-sandbox-tabs="workflow"]');

  let currentStep = 3;
  let currentView = 'action-log';
  let undoApplied = false;
  let proofVerified = false;
  let proofMode = 'valid';

  function renderProofCard() {
    proofToggles.forEach(btn => {
      btn.setAttribute('aria-pressed', String(btn.dataset.proofMode === proofMode));
    });
    if (proofCard) {
      proofCard.classList.toggle('is-error', proofMode !== 'valid');
      proofCard.classList.toggle('is-pending', proofMode === 'valid' && !proofVerified);
    }
    if (proofMode === 'tamper') {
      if (proofChanged) proofChanged.textContent = 'charts/Sales.tsx';
      if (proofIntact) proofIntact.textContent = '✗ Tampered (SHA-384 MISMATCH)';
      if (proofVerdict) {
        proofVerdict.innerHTML = '<b>&#10007; Rejected (<code>accepted: false</code>, <code>code: "DIGEST_MISMATCH"</code>)</b> The recorded tree digest does not match the signed proof bundle.';
      }
    } else if (proofMode === 'scope') {
      if (proofChanged) proofChanged.textContent = 'charts/Sales.tsx, toolbar/Export.tsx';
      if (proofIntact) proofIntact.textContent = '✗ Scope violation (toolbar/Export.tsx outside warrant)';
      if (proofVerdict) {
        proofVerdict.innerHTML = '<b>&#10007; Rejected (<code>accepted: false</code>, <code>code: "SCOPE_VIOLATION"</code>)</b> The recorded edit touched a file outside the granted permission.';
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
    if (verifyProofBtn) {
      const verifiedValid = proofVerified && proofMode === 'valid';
      verifyProofBtn.disabled = verifiedValid;
      verifyProofBtn.textContent = verifiedValid ? 'change.ocp Verified ✓' : 'Verify change.ocp';
    }
  }

  function renderWorkflow() {
    const step = steps[currentStep];
    const isBars = step.chart === 'bar';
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
    const proofText = proofVerified ? 'Verified' : 'Pending offline check';

    cliOutput.innerHTML = '';
    const lines = [
      ['cli-cmd', cmdText, ''],
      ['cli-val', step.reverts, 'Reverts: '],
      ['cli-val', step.preserves, 'Preserves: '],
      [proofVerified ? 'cli-ok' : 'cli-pending', proofText, 'Proof change.ocp: ']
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
      const changedLine = proofMode === 'scope'
        ? 'Changed paths: charts/Sales.tsx, toolbar/Export.tsx (run 8f2a)'
        : 'Changed paths: charts/Sales.tsx (run 8f2a)';
      const sigLine = proofMode === 'tamper'
        ? 'Signature:     ML-DSA-87 + ECDSA P-384 · SHA-384 tree MISMATCH'
        : proofMode === 'valid' && !proofVerified
          ? 'Signature:     ML-DSA-87 + ECDSA P-384 · pending offline check'
          : 'Signature:     ML-DSA-87 + ECDSA P-384 · SHA-384 tree PASS';
      const verdictLine = proofMode === 'tamper'
        ? 'Verdict:       accepted: false · code: "DIGEST_MISMATCH"'
        : proofMode === 'scope'
          ? 'Verdict:       accepted: false · code: "SCOPE_VIOLATION"'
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

  verifyProofBtn.addEventListener('click', () => {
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
  });

  proofToggles.forEach(btn => {
    btn.addEventListener('click', () => {
      proofMode = btn.dataset.proofMode || 'valid';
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
      snippet.hidden = snippet.dataset.system !== system;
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

  const cliFixtures = {
    init: {
      status: 'clean · Git-colocated',
      diff: 'Initialized Git-colocated repository in .ord/ beside .git/\nWorking copy: clean (0 modified, 0 conflicted)\nHEAD: rev_4091 (composite ML-DSA-87 + ECDSA P-384)',
      json: { schema: 'ordinality.cli.v1', command: 'init', ok: true, data: { repo_root: '.ord', colocated_git: true, signature_profile: 'composite-mldsa87-p384' } }
    },
    'init-no-git': {
      status: 'clean · standalone',
      diff: 'Initialized standalone repository in .ord/\nWorking copy: clean (0 modified, 0 conflicted)\nHEAD: rev_4091 (composite ML-DSA-87 + ECDSA P-384)',
      json: { schema: 'ordinality.cli.v1', command: 'init', ok: true, data: { repo_root: '.ord', colocated_git: false, signature_profile: 'composite-mldsa87-p384' } }
    },
    status: {
      status: '2 modified · rev_4092',
      diff: 'On branch main (HEAD rev_4092)\n M charts/Sales.tsx   (+1 -1, run 8f2a)\n A toolbar/Export.tsx (+24 -0, human)\n\n@@ -14,3 +14,3 @@ export function SalesChart()\n-  return <BarChart data={monthlySales} />;\n+  return <LineChart data={monthlySales} />;',
      json: { schema: 'ordinality.cli.v1', command: 'status', ok: true, data: { head: 'rev_4092', modified: ['charts/Sales.tsx'], added: ['toolbar/Export.tsx'], conflicted: [] } }
    },
    save: {
      status: 'saved · rev_4093',
      diff: 'Recorded signed revision rev_4093 ("Add CSV export")\n  A toolbar/Export.tsx (+24 -0)\nSigner: device-key-01 (ML-DSA-87 + ECDSA P-384)',
      json: { schema: 'ordinality.cli.v1', command: 'save', ok: true, data: { revision: 'rev_4093', message: 'Add CSV export', paths: ['toolbar/Export.tsx'], signed: true } }
    },
    restore: {
      status: 'read-only · help',
      diff: 'Usage: ord restore [--from <REV>] [--force] [--dry-run] [--patch] [<PATH>...]\nPreview or restore working-copy files from a signed revision (default --from @-) without losing history.',
      json: { schema: 'ordinality.cli.v1', command: 'restore', ok: true, data: { dry_run_supported: true, default_source: '@-' } }
    },
    log: {
      status: '3 revisions · signed',
      diff: 'rev_4093  You          Add CSV export         (toolbar/Export.tsx)\nrev_4092  Agent [8f2a] Try line chart         (charts/Sales.tsx)\nrev_4091  You          Save dashboard         (charts/Sales.tsx)',
      json: { schema: 'ordinality.cli.v1', command: 'log', ok: true, data: { revisions: ['rev_4093', 'rev_4092', 'rev_4091'], total: 3 } }
    },
    who: {
      status: '2 signers · Sales.tsx',
      diff: 'charts/Sales.tsx\n  rev_4092  agent-runner-04  run 8f2a  ✓ composite sig\n  rev_4091  device-key-01    human     ✓ composite sig',
      json: { schema: 'ordinality.cli.v1', command: 'who', ok: true, data: { path: 'charts/Sales.tsx', signers: [{ rev: 'rev_4092', run: '8f2a', verified: true }, { rev: 'rev_4091', actor: 'human', verified: true }] } }
    },
    verify: {
      status: '3/3 intact · offline',
      diff: 'Checked 3 signed revisions and 3 SHA-384 tree digests offline.\nAll signatures valid under local trust store.',
      json: { schema: 'ordinality.cli.v1', command: 'verify', ok: true, data: { checked_revisions: 3, invalid: 0, mode: 'offline' } }
    },
    agent: {
      status: 'run 8f2a · scoped',
      diff: 'Started delegated run 8f2a (agent-runner-04, scope: charts/**)\nCaptured working-copy edit:\n  M charts/Sales.tsx (+1 -1)',
      json: null,
      jsonNotice: 'Plain-text output only: `ord agent` does not support `--json`.\nUse `ord agent list --json` or `ord agent show <run-id> --json` for machine-readable output.'
    },
    'agent-list': {
      status: '1 recorded run',
      diff: 'RUN ID  STATUS  ACTOR            PATHS\n8f2a    ended   agent-runner-04  charts/Sales.tsx',
      json: { schema: 'ordinality.cli.v1', command: 'agent list', ok: true, data: { runs: [{ id: '8f2a', status: 'ended', paths: ['charts/Sales.tsx'] }] } }
    },
    'agent-show': {
      status: 'run 8f2a · 1 file',
      diff: 'Run 8f2a (agent-runner-04)\n  M charts/Sales.tsx (+1 -1)\nWarrant: allowed.acw (scope: charts/**)',
      json: { schema: 'ordinality.cli.v1', command: 'agent show', ok: true, data: { run_id: '8f2a', scope: ['charts/**'], files_changed: 1 } }
    },
    undo: {
      status: 'dry-run · 1 revert',
      diff: 'Selective undo plan for run 8f2a (dry-run):\n  Reverts:   charts/Sales.tsx (LineChart -> BarChart)\n  Preserves: toolbar/Export.tsx (human rev_4093)',
      json: { schema: 'ordinality.cli.v1', command: 'undo', ok: true, data: { dry_run: true, run_id: '8f2a', reverts: ['charts/Sales.tsx'], preserves: ['toolbar/Export.tsx'] } }
    },
    resolve: {
      status: '1 conflict · token.rs',
      diff: 'Conflicted paths:\n  src/auth/token.rs  (2 hunks: Ours #4092 vs Theirs run 8f2a)\nRun `ord resolve --show src/auth/token.rs` or open Conflict Resolver.',
      json: { schema: 'ordinality.cli.v1', command: 'resolve', ok: true, data: { conflicted_paths: [{ path: 'src/auth/token.rs', hunks: 2 }] } }
    },
    'proof-verify': {
      status: 'accepted · OK',
      diff: 'Offline verification of change.ocp:\n  Allowed: charts/Sales.tsx\n  Changed: charts/Sales.tsx\n  Result:  ✓ Verified (ML-DSA-87 + ECDSA P-384, SHA-384 PASS)',
      json: { schema: 'ordinality.cli.v1', command: 'proof verify', ok: true, data: { accepted: true, code: 'OK', bundle: 'change.ocp', scope_match: true } }
    },
    'proof-warrant': {
      status: 'warrant · allowed.acw',
      diff: 'Usage: ord proof warrant (--run <RUN_ID> | --latest) --output <PATH>\nIssues a device-signed .acw capability warrant authorizing an agent run.',
      json: { schema: 'ordinality.cli.v1', command: 'proof warrant', ok: true, data: { output: 'allowed.acw', run_id: '8f2a', scope_globs: ['charts/**'] } }
    },
    'proof-create': {
      status: 'created · change.ocp',
      diff: 'Composed portable proof bundle change.ocp from run 8f2a + allowed.acw\n  SHA-384 tree digest attached · offline-verifiable',
      json: { schema: 'ordinality.cli.v1', command: 'proof create', ok: true, data: { bundle: 'change.ocp', run_id: '8f2a', warrant: 'allowed.acw' } }
    },
    'proof-show': {
      status: 'bundle · pcc_8f2a9c41',
      diff: 'Bundle: pcc_8f2a9c41 (change.ocp)\n  Signer: agent-runner-04\n  Scope:  charts/**\n  Parent: 4a91e0c..8f2a',
      json: { schema: 'ordinality.cli.v1', command: 'proof show', ok: true, data: { bundle_id: 'pcc_8f2a9c41', signer: 'agent-runner-04', allowed: ['charts/**'] } }
    },
    'proof-protect': {
      status: 'read-only · help',
      diff: 'Usage: ord proof protect <PROOF> --descriptor <PATH> --reconciliation <PATH> --evaluation-time <MS> --trust-anchors <PATH> --output <PATH>\nComposes an offline protected v2 proof from local witness evidence.',
      json: null,
      jsonNotice: 'Plain-text output only: `ord proof protect` does not support `--json`.\nVerify the resulting bundle with `ord proof verify <bundle> --trust-anchors <path> --json`.'
    },
    config: {
      status: 'local · .ord/config',
      diff: 'format                  = 1\nhash                    = sha384\nprofile                 = default\ngit_provenance_trailers = false',
      json: { schema: 'ordinality.cli.v1', command: 'config list', ok: true, data: { format: 1, hash: 'sha384', profile: 'default', git_provenance_trailers: false } }
    },
    version: {
      status: 'ord 0.1.0',
      diff: 'ord 0.1.0 (dev, Ordinality)\nLocal-first CLI · early developer preview · draft unfrozen formats · no daemon',
      json: { schema: 'ordinality.cli.v1', command: 'version', ok: true, data: { product: 'Ordinality', binary: 'ord', version: '0.1.0', package: 'pqvcs-cli', commit: 'dev' } }
    },
    'git-colocate': {
      status: '.ord <-> .git linked',
      diff: 'Colocated .ord/ with existing .git/ repository.\nTracked refs/heads/main (divergent imports park under refs/ord/parked/<branch>/<n>)',
      json: { schema: 'ordinality.cli.v1', command: 'git colocate', ok: true, data: { colocated: true, tracked_refs: ['refs/heads/main'] } }
    },
    'git-sync': {
      status: 'synced · 0 drift',
      diff: 'Synced .ord/ <-> .git/ on local machine.\n  refs/heads/main (fast-forward)\n  Parked refs: 0 · Uncommitted drift: 0 files',
      json: { schema: 'ordinality.cli.v1', command: 'git sync', ok: true, data: { synced_refs: 1, parked_refs: [], uncommitted_drift: 0 } }
    },
    'git-mapping': {
      status: '2 mapped refs',
      diff: 'GIT REF                 ORD REVISION  STATE\nrefs/heads/main         rev_4093      synced\nrefs/ord/parked/main/1  rev_4092      parked',
      json: { schema: 'ordinality.cli.v1', command: 'git mapping', ok: true, data: { mappings: [{ git_ref: 'refs/heads/main', revision: 'rev_4093', state: 'synced' }, { git_ref: 'refs/ord/parked/main/1', revision: 'rev_4092', state: 'parked' }] } }
    }
  };

  function createInitialSandboxState() {
    return {
      colocatedGit: true,
      nextRevNum: 4093,
      nextRunSeq: 1,
      head: 'rev_4092',
      branch: 'main',
      signer: 'device-key-01',
      signatureProfile: 'composite-mldsa87-p384',
      revisions: [
        { id: 'rev_4092', actor: 'Agent [8f2a]', signer: 'agent-runner-04', runId: '8f2a', message: 'Try line chart', paths: ['charts/Sales.tsx'], verified: true },
        { id: 'rev_4091', actor: 'You', signer: 'device-key-01', runId: null, message: 'Save dashboard', paths: ['charts/Sales.tsx'], verified: true }
      ],
      workingCopy: {
        modified: [],
        added: [{ path: 'toolbar/Export.tsx', added: 24, deleted: 0, author: 'human', diff: '+ A toolbar/Export.tsx (+24 -0)' }],
        conflicted: [{ path: 'src/auth/token.rs', hunks: 2, ours: '#4092', theirs: 'run 8f2a' }]
      },
      agentRuns: [
        { id: '8f2a', status: 'ended', actor: 'agent-runner-04', scope: ['charts/**'], paths: ['charts/Sales.tsx'], reverted: false }
      ],
      warrants: [
        { file: 'allowed.acw', runId: '8f2a', scope: ['charts/**'] }
      ],
      proofBundles: [
        { id: 'pcc_8f2a9c41', file: 'change.ocp', runId: '8f2a', warrant: 'allowed.acw', signer: 'agent-runner-04', allowed: ['charts/**'], changed: ['charts/Sales.tsx'], verified: true, protected: false }
      ],
      gitSyncedHead: 'rev_4092',
      gitDrift: 0,
      runCounter: 0
    };
  }

  let state = createInitialSandboxState();
  const agentRunIds = ['9b3c', 'a4d1', 'c7e2', 'd8f5', 'e1a9'];
  const agentEdits = [
    { path: 'charts/Sales.tsx', added: 3, deleted: 1, before: 'return <BarChart data={monthlySales} />;', after: 'return <LineChart data={monthlySales} showTrend />;' },
    { path: 'charts/Revenue.tsx', added: 8, deleted: 2, before: 'export const windowDays = 30;', after: 'export const windowDays = 90;' },
    { path: 'charts/Filters.tsx', added: 5, deleted: 1, before: 'return range.slice(0, 6);', after: 'return range.slice(0, 12);' }
  ];

  function latestActiveRun() {
    return state.agentRuns.find(r => !r.reverted) || state.agentRuns[0];
  }

  function workingCopySummary() {
    const m = state.workingCopy.modified.length;
    const a = state.workingCopy.added.length;
    const c = state.workingCopy.conflicted.length;
    if (m === 0 && a === 0 && c === 0) return 'Working copy: clean (0 modified, 0 conflicted)';
    return `Working copy: ${m} modified, ${a} added, ${c} conflicted`;
  }

  function evaluateCommand(cmd, execute) {
    if (execute) state.runCounter += 1;
    const run = latestActiveRun();
    const latestProof = state.proofBundles[0];

    switch (cmd) {
      case 'init': {
        if (execute) {
          state.colocatedGit = true;
          state.gitSyncedHead = state.head;
          state.gitDrift = 0;
        }
        return {
          status: execute ? 'clean · Git-colocated' : `preview · ${state.colocatedGit ? 'Git-colocated' : 'standalone'}`,
          diff: execute
            ? `Initialized Git-colocated repository in .ord/ beside .git/\n${workingCopySummary()}\nHEAD: ${state.head} (${state.signatureProfile})`
            : `Current repository mode: ${state.colocatedGit ? 'Git-colocated (.ord/ + .git/)' : 'standalone (.ord/)'}\nRun command to ensure Git colocation alongside .git/\nHEAD: ${state.head}`,
          json: {
            schema: 'ordinality.cli.v1',
            command: 'init',
            ok: true,
            data: { repo_root: '.ord', colocated_git: state.colocatedGit, head: state.head, signature_profile: state.signatureProfile }
          }
        };
      }
      case 'init-no-git': {
        if (execute) {
          state.colocatedGit = false;
          state.gitDrift = 0;
          state.workingCopy.modified = [];
          state.workingCopy.added = [];
          state.workingCopy.conflicted = [];
        }
        return {
          status: execute ? `standalone · no .git (${state.head})` : `preview · ${state.colocatedGit ? 'Git-colocated' : 'standalone'}`,
          diff: execute
            ? `Initialized standalone repository in .ord/ (Git colocation disabled)\n${workingCopySummary()}\nHEAD: ${state.head} (${state.signatureProfile})`
            : `Current repository mode: ${state.colocatedGit ? 'Git-colocated' : 'standalone'}\nRun command to initialize standalone .ord/ without .git/ colocation.\nHEAD: ${state.head}`,
          json: {
            schema: 'ordinality.cli.v1',
            command: 'init',
            ok: true,
            data: { repo_root: '.ord', colocated_git: state.colocatedGit, mode: state.colocatedGit ? 'colocated' : 'standalone', head: state.head, signature_profile: state.signatureProfile }
          }
        };
      }
      case 'status': {
        const modLines = state.workingCopy.modified.map(f => ` M ${f.path} (+${f.added} -${f.deleted}, ${f.author})`);
        const addLines = state.workingCopy.added.map(f => ` A ${f.path} (+${f.added} -${f.deleted}, ${f.author})`);
        const totalDirty = modLines.length + addLines.length;
        const diffLines = [...modLines, ...addLines];
        const firstMod = state.workingCopy.modified[0];
        const hunk = firstMod
          ? `\n\n@@ -14,2 +14,2 @@ ${firstMod.path}\n-  ${firstMod.before}\n+  ${firstMod.after}`
          : '';
        return {
          status: totalDirty > 0 ? `${totalDirty} pending · ${state.head}` : `clean · ${state.head}`,
          diff: `On branch ${state.branch} (HEAD ${state.head}, ${state.colocatedGit ? 'Git-colocated' : 'standalone'})\n` +
            (diffLines.length ? diffLines.join('\n') : 'Working copy: clean (0 modified, 0 added)') + hunk,
          json: {
            schema: 'ordinality.cli.v1',
            command: 'status',
            ok: true,
            data: {
              head: state.head,
              colocated_git: state.colocatedGit,
              modified: state.workingCopy.modified.map(f => f.path),
              added: state.workingCopy.added.map(f => f.path),
              conflicted: state.workingCopy.conflicted.map(f => f.path)
            }
          }
        };
      }
      case 'save': {
        const pendingFiles = [
          ...state.workingCopy.added.map(f => ({ kind: 'A', path: f.path, added: f.added, deleted: f.deleted })),
          ...state.workingCopy.modified.map(f => ({ kind: 'M', path: f.path, added: f.added, deleted: f.deleted }))
        ];
        if (execute) {
          const newRev = `rev_${state.nextRevNum++}`;
          const savedPaths = pendingFiles.length ? pendingFiles.map(f => f.path) : ['toolbar/Export.tsx'];
          const savedSummary = pendingFiles.length
            ? pendingFiles.map(f => `+ ${f.kind} ${f.path} (+${f.added} -${f.deleted})`).join('\n')
            : '+ A toolbar/Export.tsx (+24 -0)';
          state.head = newRev;
          state.revisions.unshift({
            id: newRev,
            actor: 'You',
            signer: state.signer,
            runId: null,
            message: 'Add CSV export',
            paths: savedPaths,
            verified: true
          });
          state.workingCopy.modified = [];
          state.workingCopy.added = [];
          if (state.colocatedGit) state.gitDrift += 1;
          return {
            status: `saved · ${newRev}`,
            diff: `Recorded signed revision ${newRev} ("Add CSV export")\n${savedSummary}\n${workingCopySummary()}\nSigner: ${state.signer} (ML-DSA-87 + ECDSA P-384)`,
            json: {
              schema: 'ordinality.cli.v1',
              command: 'save',
              ok: true,
              data: {
                revision: newRev,
                head: state.head,
                message: 'Add CSV export',
                paths: savedPaths,
                working_copy_clean: state.workingCopy.modified.length === 0 && state.workingCopy.added.length === 0,
                signed: true
              }
            }
          };
        }
        const previewLines = pendingFiles.length
          ? pendingFiles.map(f => `  ${f.kind} ${f.path} (+${f.added} -${f.deleted})`).join('\n')
          : '  (working copy clean — click Run command to record a signed checkpoint)';
        return {
          status: `ready · ${pendingFiles.length} pending (HEAD ${state.head})`,
          diff: `Ready to record signed revision rev_${state.nextRevNum} ("Add CSV export")\n${previewLines}\n${workingCopySummary()}\nSigner: ${state.signer} (ML-DSA-87 + ECDSA P-384)`,
          json: {
            schema: 'ordinality.cli.v1',
            command: 'save',
            ok: true,
            data: {
              head: state.head,
              next_revision: `rev_${state.nextRevNum}`,
              pending_paths: pendingFiles.map(f => f.path),
              signed: true
            }
          }
        };
      }
      case 'restore': {
        const cleared = state.workingCopy.modified.length + state.workingCopy.added.length;
        if (execute) {
          state.workingCopy.modified = [];
          state.workingCopy.added = [];
        }
        return {
          status: execute ? `restored · ${state.head}` : `read-only · ${cleared} pending`,
          diff: execute
            ? `Restored working copy to ${state.head} (cleared ${cleared} uncommitted file(s))\n${workingCopySummary()}`
            : `Usage: ord restore [--from <REV>] [--force] [--dry-run] [--patch] [<PATH>...]\nRun command to restore ${cleared} pending working-copy file(s) back to ${state.head} (default --from @-).`,
          json: {
            schema: 'ordinality.cli.v1',
            command: 'restore',
            ok: true,
            data: { head: state.head, restored_count: execute ? cleared : 0, dry_run_supported: true, default_source: '@-' }
          }
        };
      }
      case 'log': {
        const rows = state.revisions.slice(0, 5).map(r =>
          `${r.id}  ${r.actor.padEnd(12)} ${r.message.padEnd(20)} (${r.paths.join(', ')})`
        );
        return {
          status: `${state.revisions.length} revisions · HEAD ${state.head}`,
          diff: rows.join('\n'),
          json: {
            schema: 'ordinality.cli.v1',
            command: 'log',
            ok: true,
            data: { head: state.head, revisions: state.revisions.map(r => r.id), total: state.revisions.length }
          }
        };
      }
      case 'who': {
        const matching = state.revisions.filter(r => r.paths.includes('charts/Sales.tsx'));
        const rows = matching.map(r =>
          `  ${r.id}  ${r.signer.padEnd(15)} ${(r.runId ? `run ${r.runId}` : 'human').padEnd(9)} ✓ composite sig`
        );
        return {
          status: `${matching.length} signers · Sales.tsx`,
          diff: `charts/Sales.tsx\n${rows.join('\n')}`,
          json: {
            schema: 'ordinality.cli.v1',
            command: 'who',
            ok: true,
            data: {
              path: 'charts/Sales.tsx',
              signers: matching.map(r => ({ rev: r.id, signer: r.signer, run: r.runId, verified: r.verified }))
            }
          }
        };
      }
      case 'verify': {
        const total = state.revisions.length;
        return {
          status: `${total}/${total} intact · offline`,
          diff: `Checked ${total} signed revisions and ${total} SHA-384 tree digests offline (HEAD ${state.head}).\nAll signatures valid under local trust store.`,
          json: {
            schema: 'ordinality.cli.v1',
            command: 'verify',
            ok: true,
            data: { head: state.head, checked_revisions: total, invalid: 0, mode: 'offline' }
          }
        };
      }
      case 'agent': {
        if (execute) {
          const edit = agentEdits[(state.nextRunSeq - 1) % agentEdits.length];
          const newRunId = agentRunIds[(state.nextRunSeq - 1) % agentRunIds.length] || `r${state.nextRunSeq}f2`;
          state.nextRunSeq += 1;
          state.agentRuns.unshift({
            id: newRunId,
            status: 'ended',
            actor: 'agent-runner-04',
            scope: ['charts/**'],
            paths: [edit.path],
            reverted: false
          });
          const existing = state.workingCopy.modified.find(f => f.path === edit.path);
          if (existing) {
            existing.added += edit.added;
            existing.deleted += edit.deleted;
            existing.author = `run ${newRunId}`;
          } else {
            state.workingCopy.modified.push({
              path: edit.path,
              added: edit.added,
              deleted: edit.deleted,
              author: `run ${newRunId}`,
              before: edit.before,
              after: edit.after
            });
          }
          return {
            status: `run ${newRunId} · ${state.workingCopy.modified.length} modified`,
            diff: `Started delegated run ${newRunId} (agent-runner-04, scope: charts/**)\nCaptured working-copy edit:\n  M ${edit.path} (+${edit.added} -${edit.deleted})\n- ${edit.before}\n+ ${edit.after}`,
            json: null,
            jsonNotice: cliFixtures.agent.jsonNotice
          };
        }
        return {
          status: `ready · ${state.agentRuns.length} recorded run(s)`,
          diff: `Ready to launch delegated agent run under scope "charts/**"\nCurrent recorded runs: ${state.agentRuns.map(r => r.id).join(', ')}\n${workingCopySummary()}`,
          json: null,
          jsonNotice: cliFixtures.agent.jsonNotice
        };
      }
      case 'agent-list': {
        const rows = state.agentRuns.map(r =>
          `${r.id.padEnd(7)} ${(r.reverted ? 'undone' : r.status).padEnd(7)} ${r.actor.padEnd(16)} ${r.paths.join(', ')}`
        );
        return {
          status: `${state.agentRuns.length} recorded run(s)`,
          diff: `RUN ID  STATUS  ACTOR            PATHS\n${rows.join('\n')}`,
          json: {
            schema: 'ordinality.cli.v1',
            command: 'agent list',
            ok: true,
            data: { runs: state.agentRuns.map(r => ({ id: r.id, status: r.reverted ? 'undone' : r.status, paths: r.paths })) }
          }
        };
      }
      case 'agent-show': {
        return {
          status: `run ${run.id} · ${run.paths.length} file(s)`,
          diff: `Run ${run.id} (${run.actor}, ${run.reverted ? 'undone' : run.status})\n  M ${run.paths.join(', ')}\nScope: ${run.scope.join(', ')}`,
          json: {
            schema: 'ordinality.cli.v1',
            command: 'agent show',
            ok: true,
            data: { run_id: run.id, status: run.reverted ? 'undone' : run.status, scope: run.scope, files_changed: run.paths.length }
          }
        };
      }
      case 'undo': {
        const preservedPaths = state.workingCopy.added.map(f => f.path);
        const preservedLabel = preservedPaths.length ? preservedPaths.join(', ') : 'toolbar/Export.tsx (human save)';
        if (execute) {
          const targetRun = latestActiveRun();
          targetRun.reverted = true;
          state.workingCopy.modified = state.workingCopy.modified.filter(f => !targetRun.paths.includes(f.path));
          const undoRev = `rev_${state.nextRevNum++}`;
          state.head = undoRev;
          state.revisions.unshift({
            id: undoRev,
            actor: 'You',
            signer: state.signer,
            runId: null,
            message: `Selective undo run ${targetRun.id}`,
            paths: targetRun.paths,
            verified: true
          });
          if (state.colocatedGit) state.gitDrift += 1;
          return {
            status: 'dry-run · 1 revert',
            diff: `Selective undo plan for run ${targetRun.id} (dry-run -> applied ${undoRev}):\n  Reverts:   ${targetRun.paths.join(', ')}\n  Preserves: ${preservedLabel}\n${workingCopySummary()}`,
            json: {
              schema: 'ordinality.cli.v1',
              command: 'undo',
              ok: true,
              data: { dry_run: false, applied: true, head: state.head, run_id: targetRun.id, reverts: targetRun.paths, preserves: preservedPaths.length ? preservedPaths : ['toolbar/Export.tsx'] }
            }
          };
        }
        return {
          status: `dry-run · run ${run.id}`,
          diff: `Selective undo plan for run ${run.id} (dry-run):\n  Reverts:   ${run.paths.join(', ')}\n  Preserves: ${preservedLabel}\nClick Run command to apply selective undo.`,
          json: {
            schema: 'ordinality.cli.v1',
            command: 'undo',
            ok: true,
            data: { dry_run: true, applied: false, head: state.head, run_id: run.id, reverts: run.paths, preserves: preservedPaths.length ? preservedPaths : ['toolbar/Export.tsx'] }
          }
        };
      }
      case 'resolve': {
        const countBefore = state.workingCopy.conflicted.length;
        if (execute) {
          state.workingCopy.conflicted = [];
        }
        const remaining = state.workingCopy.conflicted;
        return {
          status: remaining.length ? `${remaining.length} conflict · ${remaining[0].path}` : '0 conflicts · resolved',
          diff: remaining.length
            ? `Conflicted paths:\n  ${remaining[0].path} (${remaining[0].hunks} hunks: Ours ${remaining[0].ours} vs Theirs ${remaining[0].theirs})\nClick Run command to mark resolved in sandbox.`
            : `Resolved ${countBefore} conflicted path(s).\n${workingCopySummary()}`,
          json: {
            schema: 'ordinality.cli.v1',
            command: 'resolve',
            ok: true,
            data: { conflicted_paths: remaining.map(c => ({ path: c.path, hunks: c.hunks })), remaining: remaining.length }
          }
        };
      }
      case 'proof-verify': {
        return {
          status: `accepted · OK (${latestProof.file})`,
          diff: `Offline verification of ${latestProof.file} (${latestProof.id}):\n  Allowed: ${latestProof.allowed.join(', ')}\n  Changed: ${latestProof.changed.join(', ')}\n  Result:  ✓ Verified (ML-DSA-87 + ECDSA P-384, SHA-384 PASS)`,
          json: {
            schema: 'ordinality.cli.v1',
            command: 'proof verify',
            ok: true,
            data: { accepted: true, code: 'OK', bundle: latestProof.file, bundle_id: latestProof.id, scope_match: true }
          }
        };
      }
      case 'proof-warrant': {
        if (execute) {
          const warrantFile = `allowed-${state.warrants.length + 1}.acw`;
          state.warrants.unshift({ file: warrantFile, runId: run.id, scope: run.paths });
        }
        const activeWarrant = state.warrants[0];
        return {
          status: `warrant · ${activeWarrant.file}`,
          diff: execute
            ? `ord proof warrant --run ${activeWarrant.runId} --output ${activeWarrant.file}\nIssued device-signed warrant ${activeWarrant.file} for run ${activeWarrant.runId}\n  Allowed scope: ${activeWarrant.scope.join(', ')}\n  Total warrants: ${state.warrants.length}`
            : `Usage: ord proof warrant (--run <RUN_ID> | --latest) --output <PATH>\nActive warrant: ${activeWarrant.file} (run ${activeWarrant.runId})`,
          json: {
            schema: 'ordinality.cli.v1',
            command: 'proof warrant',
            ok: true,
            data: { output: activeWarrant.file, run_id: activeWarrant.runId, scope_globs: activeWarrant.scope, total_warrants: state.warrants.length }
          }
        };
      }
      case 'proof-create': {
        if (execute) {
          const num = state.proofBundles.length + 1;
          const file = `change-${num}.ocp`;
          const id = `pcc_${run.id}0${num}e4`;
          const warrant = state.warrants[0];
          const bundle = {
            id,
            file,
            runId: run.id,
            warrant: warrant.file,
            signer: run.actor,
            allowed: run.paths,
            changed: run.paths,
            verified: true,
            protected: false
          };
          state.proofBundles.unshift(bundle);
          return {
            status: `created · ${file}`,
            diff: `Composed portable proof bundle ${file} (${id}) from run ${run.id} + ${warrant.file}\n  SHA-384 tree digest attached · offline-verifiable\n  Total proof bundles: ${state.proofBundles.length}`,
            json: {
              schema: 'ordinality.cli.v1',
              command: 'proof create',
              ok: true,
              data: { bundle: file, bundle_id: id, run_id: run.id, warrant: warrant.file, total_bundles: state.proofBundles.length, head: state.head }
            }
          };
        }
        return {
          status: `ready · ${state.proofBundles.length} bundle(s)`,
          diff: `Ready to compose portable proof bundle from run ${run.id} + ${state.warrants[0].file}\nLatest bundle: ${latestProof.file} (${latestProof.id})\nClick Run command to generate a new .ocp bundle.`,
          json: {
            schema: 'ordinality.cli.v1',
            command: 'proof create',
            ok: true,
            data: { latest_bundle: latestProof.file, run_id: run.id, warrant: state.warrants[0].file, total_bundles: state.proofBundles.length }
          }
        };
      }
      case 'proof-show': {
        return {
          status: `bundle · ${latestProof.id}`,
          diff: `Bundle: ${latestProof.id} (${latestProof.file})\n  Signer:    ${latestProof.signer}\n  Scope:     ${latestProof.allowed.join(', ')}\n  Protected: ${latestProof.protected ? 'yes' : 'no'}`,
          json: {
            schema: 'ordinality.cli.v1',
            command: 'proof show',
            ok: true,
            data: { bundle_id: latestProof.id, file: latestProof.file, signer: latestProof.signer, allowed: latestProof.allowed, protected: latestProof.protected }
          }
        };
      }
      case 'proof-protect': {
        if (execute) latestProof.protected = true;
        return {
          status: latestProof.protected ? `protected · ${latestProof.file}` : 'read-only · help',
          diff: execute
            ? `ord proof protect ${latestProof.file} --output ${latestProof.file}.protected\nWrapped ${latestProof.file} (${latestProof.id}) as policy-checked protected v2 proof.\nLocal-only composition complete (0 network calls).`
            : cliFixtures['proof-protect'].diff,
          json: null,
          jsonNotice: cliFixtures['proof-protect'].jsonNotice
        };
      }
      case 'config': {
        return cliFixtures.config;
      }
      case 'version': {
        return cliFixtures.version;
      }
      case 'git-colocate': {
        if (execute) {
          state.colocatedGit = true;
        }
        return {
          status: state.colocatedGit ? '.ord <-> .git linked' : 'standalone · unlinked',
          diff: state.colocatedGit
            ? `Colocated .ord/ with existing .git/ repository.\nTracked refs/heads/${state.branch} (divergent imports park under refs/ord/parked/<branch>/<n>)`
            : 'Repository is currently standalone (.ord/ only).\nClick Run command to colocate with .git/.',
          json: {
            schema: 'ordinality.cli.v1',
            command: 'git colocate',
            ok: true,
            data: { colocated: state.colocatedGit, tracked_refs: state.colocatedGit ? [`refs/heads/${state.branch}`] : [] }
          }
        };
      }
      case 'git-sync': {
        if (execute && state.colocatedGit) {
          state.gitSyncedHead = state.head;
          state.gitDrift = 0;
        }
        return {
          status: state.colocatedGit ? `synced · ${state.gitDrift} drift` : 'standalone · git disabled',
          diff: state.colocatedGit
            ? `Synced .ord/ <-> .git/ on local machine.\n  refs/heads/${state.branch} (${state.gitSyncedHead})\n  Parked refs: 0 · Uncommitted drift: ${state.gitDrift} revision(s)`
            : 'Git colocation is disabled (standalone mode). Run `ord git colocate` first.',
          json: {
            schema: 'ordinality.cli.v1',
            command: 'git sync',
            ok: true,
            data: { colocated_git: state.colocatedGit, synced_refs: state.colocatedGit ? 1 : 0, parked_refs: [], synced_head: state.gitSyncedHead, uncommitted_drift: state.gitDrift }
          }
        };
      }
      case 'git-mapping': {
        const syncState = !state.colocatedGit ? 'standalone' : (state.gitDrift === 0 ? 'synced' : `${state.gitDrift} ahead`);
        return {
          status: `2 mapped refs · ${syncState}`,
          diff: `GIT REF                 ORD REVISION  STATE\nrefs/heads/${state.branch.padEnd(11)} ${state.head.padEnd(13)} ${syncState}\nrefs/ord/parked/${state.branch}/1  rev_4092      parked`,
          json: {
            schema: 'ordinality.cli.v1',
            command: 'git mapping',
            ok: true,
            data: {
              colocated_git: state.colocatedGit,
              mappings: [
                { git_ref: `refs/heads/${state.branch}`, revision: state.head, state: syncState },
                { git_ref: `refs/ord/parked/${state.branch}/1`, revision: 'rev_4092', state: 'parked' }
              ]
            }
          }
        };
      }
      default:
        return evaluateCommand('status', execute);
    }
  }

  const groups = document.querySelectorAll('.commands > div');
  const commands = [...document.querySelectorAll('.commands button')];
  const outputContainer = byId('try-sandbox-output');
  const diffOutput = byId('cmd-diff-output');
  const jsonOutput = byId('cmd-json-output');
  const statusPill = byId('cmd-status-pill');
  const jsonPill = byId('cmd-json-pill');
  const familyLink = byId('family-workbench-link');
  const runCmdBtn = byId('run-cmd-btn');
  const resetSandboxBtn = byId('reset-sandbox-btn');
  let activeButton = commands[0];
  const commandState = new Map();

  function renderCommand(button, execute = false) {
    activeButton = button;
    const cmdId = button.dataset.cmd;
    if (execute) {
      commandState.set(cmdId, { executed: true, output: evaluateCommand(cmdId, true) });
    }
    const entry = commandState.get(cmdId);
    const hasRun = Boolean(entry && entry.executed);
    byId('example').textContent = button.dataset.example;
    byId('note').textContent = button.dataset.note;
    if (outputContainer) outputContainer.classList.toggle('is-ready', !hasRun);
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
      if (runCmdBtn) runCmdBtn.textContent = 'Run command';
      return;
    }
    const out = entry.output;
    if (statusPill) statusPill.textContent = out.status;
    if (diffOutput) diffOutput.textContent = out.diff;
    if (out.json != null) {
      if (jsonOutput) jsonOutput.textContent = JSON.stringify(out.json, null, 2);
      if (jsonPill) {
        jsonPill.textContent = 'ok: true';
        jsonPill.classList.add('is-ok');
      }
    } else {
      if (jsonOutput) jsonOutput.textContent = out.jsonNotice || 'Plain-text output only: `--json` is not supported for this command.';
      if (jsonPill) {
        jsonPill.textContent = 'no --json';
        jsonPill.classList.remove('is-ok');
      }
    }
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
      state = createInitialSandboxState();
      commandState.clear();
      renderCommand(activeButton, false);
    });
  }
}

for (const button of document.querySelectorAll('.copy')) {
  const block = button.closest('.snippet');
  const code = block.querySelector('code');
  const note = block.querySelector('[role="status"]');
  const label = button.getAttribute('aria-label');
  button.hidden = false;
  let timer;
  button.addEventListener('click', async () => {
    clearTimeout(timer);
    try {
      await navigator.clipboard.writeText(code.textContent);
      button.textContent = 'Copied';
      note.textContent = 'Copied to clipboard.';
    } catch {
      window.getSelection()?.selectAllChildren(code);
      button.textContent = 'Selected';
      note.textContent = 'Clipboard unavailable. Copy the selected text manually.';
    }
    button.setAttribute('aria-label', label.replace('Copy', button.textContent));
    timer = setTimeout(() => {
      button.textContent = 'Copy';
      button.setAttribute('aria-label', label);
      note.textContent = '';
    }, 4000);
  });
}
