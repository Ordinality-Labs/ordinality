if (byId('try-sandbox')) {
  const groups = document.querySelectorAll('.commands > div');
  const commandButtons = [...document.querySelectorAll('.commands button')];
  const familyButtons = [...document.querySelectorAll('.families button')];
  const exampleInput = byId('example');
  const noteEl = byId('note');
  const outputContainer = byId('try-sandbox-output');
  const diffOutput = byId('cmd-diff-output');
  const jsonOutput = byId('cmd-json-output');
  const statusPill = byId('cmd-status-pill');
  const jsonPill = byId('cmd-json-pill');
  const runStatus = byId('cmd-run-status');
  const repoStateBar = byId('try-repo-state');
  const familyLink = byId('family-workbench-link');
  const runCmdBtn = byId('run-cmd-btn');
  const resetSandboxBtn = byId('reset-sandbox-btn');
  const guidedStrip = byId('try-guided-steps');
  const guidedRunBtn = byId('guided-run-step-btn');
  const outputCopyBtns = [
    document.querySelector('.copy[data-copy-target="cmd-diff-output"]'),
    document.querySelector('.copy[data-copy-target="cmd-json-output"]')
  ].filter(Boolean);

  const GUIDED_SEQUENCE = [
    { key: 'init', cmd: 'ord init' },
    { key: 'status', cmd: 'ord status' },
    { key: 'save', cmd: 'ord save -m "Add CSV export"' },
    { key: 'verify', cmd: 'ord verify' }
  ];

  const cliFixtures = getCliFixtures();
  const engine = createTrySimulatorEngine(cliFixtures);

  function renderRepoStateBar() {
    if (!repoStateBar) return;
    const repo = engine.getState();
    const head = repo.revisions[0]?.rev || 'rev_4091';
    const pendingCount = repo.workingCopyChanges.length;
    const wcText = pendingCount === 0
      ? 'working copy clean'
      : `${pendingCount} pending ${pendingCount === 1 ? 'change' : 'changes'}`;
    const revCount = repo.revisions.length;
    const mode = repo.colocated ? `branch ${repo.branch}` : 'standalone (--no-git)';
    repoStateBar.textContent = `HEAD ${head} · ${mode} · ${wcText} · ${revCount} signed ${revCount === 1 ? 'revision' : 'revisions'}`;
  }

  function renderGuidedSteps() {
    if (!guidedStrip) return;
    const repo = engine.getState();
    const items = [...guidedStrip.querySelectorAll('[data-guided-step]')];
    let nextStep = null;
    for (const item of items) {
      const key = item.dataset.guidedStep;
      const done = repo.guidedDone.has(key);
      if (!done && !nextStep) nextStep = GUIDED_SEQUENCE.find(s => s.key === key) || null;
      item.classList.toggle('is-done', done);
      item.classList.toggle('is-next', Boolean(nextStep && nextStep.key === key));
      const mark = item.querySelector('.try-guided-mark');
      if (mark) mark.textContent = done ? '\u2713' : '\u2022';
    }
    if (guidedRunBtn) {
      if (nextStep) {
        guidedRunBtn.disabled = false;
        guidedRunBtn.textContent = 'Run step';
        guidedRunBtn.dataset.nextCmd = nextStep.cmd;
      } else {
        guidedRunBtn.disabled = true;
        guidedRunBtn.textContent = 'All 4 steps done';
        guidedRunBtn.dataset.nextCmd = '';
      }
    }
  }

  function renderStepLists() {
    const repo = engine.getState();
    for (const panel of document.querySelectorAll('[data-step-group]')) {
      const rows = [...panel.querySelectorAll('.step-row[data-step-id]')];
      let doneCount = 0;
      for (const row of rows) {
        const done = repo.stepDone.has(row.dataset.stepId);
        if (done) doneCount += 1;
        row.classList.toggle('is-done', done);
        const btn = row.querySelector('[data-run-step]');
        if (btn) {
          btn.textContent = done ? 'Run again' : 'Run step';
          btn.classList.toggle('primary', !done);
          btn.classList.toggle('outline', done);
        }
      }
      const progress = panel.querySelector('[data-step-progress]');
      if (progress) {
        progress.textContent = `${doneCount} of ${rows.length} steps run`;
      }
    }
  }

  function applyResult(result, commandText, announce = true) {
    const repo = engine.getState();
    if (outputContainer) outputContainer.classList.remove('is-ready');
    for (const copyBtn of outputCopyBtns) {
      copyBtn.disabled = false;
    }
    if (statusPill) {
      statusPill.textContent = result.status;
      statusPill.classList.toggle('is-ok', Boolean(result.statusOk));
    }
    if (diffOutput) diffOutput.textContent = result.diff;
    const hasJson = result.json !== null && result.json !== undefined;
    if (jsonOutput) {
      jsonOutput.textContent = hasJson
        ? JSON.stringify(result.json, null, 2)
        : (result.json_text || 'Plain-text output (no JSON envelope).');
    }
    if (jsonPill) {
      const ok = hasJson && Boolean(result.json.ok);
      jsonPill.textContent = result.json_pill || (hasJson ? (ok ? 'ok: true' : 'ok: false') : 'plain text');
      jsonPill.classList.toggle('is-ok', ok);
    }
    if (runStatus) {
      runStatus.textContent = announce ? `Ran ${commandText} · command #${repo.runCount}` : '';
    }
    renderRepoStateBar();
    renderGuidedSteps();
    renderStepLists();
  }

  function syncActivePillForCommand(cmdText) {
    const parsed = engine.parseCommand(cmdText);
    if (parsed.error) return;
    const keyCandidates = [
      parsed.sub === 'init' && parsed.flags['no-git'] ? 'init-no-git' : '',
      parsed.sub2 ? `${parsed.sub}-${parsed.sub2}` : '',
      parsed.sub
    ].filter(Boolean);
    const matchBtn = commandButtons.find(btn => keyCandidates.includes(btn.dataset.cmd));
    if (!matchBtn) return;
    const groupDiv = matchBtn.parentNode;
    const familyIdx = [...groups].indexOf(groupDiv);
    if (familyIdx !== -1) {
      groups.forEach((g, i) => { g.hidden = i !== familyIdx; });
      familyButtons.forEach((b, i) => b.setAttribute('aria-pressed', String(i === familyIdx)));
      const famBtn = familyButtons[familyIdx];
      if (familyLink && famBtn?.dataset.wbHref) {
        familyLink.href = famBtn.dataset.wbHref;
        familyLink.innerHTML = `${famBtn.dataset.wbLabel} <span aria-hidden="true">&#8599;</span>`;
      }
    }
    commandButtons.forEach(btn => btn.setAttribute('aria-pressed', String(btn === matchBtn)));
    if (noteEl && matchBtn.dataset.note) noteEl.textContent = matchBtn.dataset.note;
  }

  function runCurrentInput(commandOverride = null, stepId = null) {
    const cmdText = commandOverride !== null ? commandOverride : (exampleInput?.value || '');
    if (exampleInput && commandOverride !== null) exampleInput.value = commandOverride;
    syncActivePillForCommand(cmdText);
    if (stepId) engine.getState().stepDone.add(stepId);
    const result = engine.executeCommand(cmdText);
    applyResult(result, cmdText.trim(), true);
  }

  function selectCommandPill(button, initial = false) {
    if (exampleInput) exampleInput.value = button.dataset.example || '';
    if (noteEl) noteEl.textContent = button.dataset.note || '';
    if (initial) {
      // Preserve SSR ord init output & keep both Copy buttons enabled on load.
      if (outputContainer) outputContainer.classList.remove('is-ready');
      for (const copyBtn of outputCopyBtns) copyBtn.disabled = false;
      if (statusPill) statusPill.classList.add('is-ok');
      renderRepoStateBar();
      renderGuidedSteps();
      renderStepLists();
    }
  }

  const choose = selector('.commands', (_, button, initial) => {
    selectCommandPill(button, initial);
  });

  selector('.families', (index, button, initial) => {
    groups.forEach((group, i) => { group.hidden = i !== index; });
    if (familyLink && button.dataset.wbHref) {
      familyLink.href = button.dataset.wbHref;
      familyLink.innerHTML = `${button.dataset.wbLabel} <span aria-hidden="true">&#8599;</span>`;
    }
    if (!initial) choose(commandButtons.indexOf(groups[index].querySelector('button')));
  });

  if (exampleInput) {
    exampleInput.addEventListener('keydown', event => {
      if (event.key === 'Enter') {
        event.preventDefault();
        runCurrentInput();
      }
    });
  }

  if (runCmdBtn) {
    runCmdBtn.addEventListener('click', () => {
      runCurrentInput();
    });
  }

  if (resetSandboxBtn) {
    resetSandboxBtn.addEventListener('click', () => {
      engine.reset();
      groups.forEach((group, i) => { group.hidden = i !== 0; });
      familyButtons.forEach((btn, i) => btn.setAttribute('aria-pressed', String(i === 0)));
      if (familyLink && familyButtons[0]?.dataset.wbHref) {
        familyLink.href = familyButtons[0].dataset.wbHref;
        familyLink.innerHTML = `${familyButtons[0].dataset.wbLabel} <span aria-hidden="true">&#8599;</span>`;
      }
      choose(0, true);
      const initFx = cliFixtures.init;
      if (initFx) {
        applyResult({ ...initFx, statusOk: true }, 'ord init', false);
      }
      if (runStatus) runStatus.textContent = 'Sandbox reset to initial ord init snapshot.';
    });
  }

  if (guidedRunBtn) {
    guidedRunBtn.addEventListener('click', () => {
      const nextCmd = guidedRunBtn.dataset.nextCmd;
      if (nextCmd) runCurrentInput(nextCmd);
    });
  }

  for (const stepBtn of document.querySelectorAll('[data-run-step]')) {
    stepBtn.addEventListener('click', () => {
      const cmd = stepBtn.dataset.runStep;
      const row = stepBtn.closest('.step-row');
      const stepId = row?.dataset.stepId || null;
      if (cmd) {
        runCurrentInput(cmd, stepId);
        const sandbox = byId('commands');
        if (sandbox && typeof sandbox.scrollIntoView === 'function') {
          sandbox.scrollIntoView({ behavior: 'auto', block: 'nearest' });
        }
      }
    });
  }
}
