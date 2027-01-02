const trySandboxEl = byId('try-sandbox');
if (
  trySandboxEl &&
  trySandboxEl.dataset.tryReady !== 'true' &&
  (!trySandboxEl.dataset.fixturesSrc || (typeof window !== 'undefined' && window.__ORD_CLI_FIXTURES__))
) {
  trySandboxEl.dataset.tryReady = 'true';
  const q = s => document.querySelector(s);
  const qa = s => [...document.querySelectorAll(s)];
  const groups = qa('.commands > div');
  const cmdBtns = qa('.commands button');
  const famBtns = qa('.families button');
  const [exIn, noteEl, outEl, diffOut, jsonOut, statusPill, jsonPill, runStatus, repoBar, famLink, runBtn, resetBtn, guidedEl, guidedBtn] =
    ['example', 'note', 'try-sandbox-output', 'cmd-diff-output', 'cmd-json-output', 'cmd-status-pill', 'cmd-json-pill', 'cmd-run-status', 'try-repo-state', 'family-workbench-link', 'run-cmd-btn', 'reset-sandbox-btn', 'try-guided-steps', 'guided-run-step-btn'].map(byId);
  const copyBtns = ['.copy[data-copy-target="cmd-diff-output"]', '.copy[data-copy-target="cmd-json-output"]'].map(q).filter(Boolean);
  const cmdLabels = qa('[data-output-cmd]');
  const setPill = (el, text, ok, pending = false) => {
    if (!el) return;
    el.textContent = text;
    el.classList.toggle('is-pending', pending);
    el.classList.toggle('is-ok', !pending && ok);
  };
  const setCopyDisabled = disabled => copyBtns.forEach(b => { b.disabled = disabled; });
  const setOutputSource = cmd => {
    const label = `Output from: ${cmd || 'ord init'}`;
    cmdLabels.forEach(el => { el.textContent = label; });
  };
  const captureState = () => ({
    statusText: statusPill?.textContent || '',
    statusOk: statusPill ? statusPill.classList.contains('is-ok') : true,
    jsonPillText: jsonPill?.textContent || '',
    jsonPillOk: jsonPill ? jsonPill.classList.contains('is-ok') : true,
    runStatusText: runStatus?.textContent || ''
  });
  const setFamily = idx => {
    groups.forEach((g, i) => { g.hidden = i !== idx; });
    famBtns.forEach((b, i) => b.setAttribute('aria-pressed', String(i === idx)));
    const b = famBtns[idx];
    if (famLink && b?.dataset.wbHref) {
      famLink.href = b.dataset.wbHref;
      famLink.innerHTML = `${b.dataset.wbLabel} <span aria-hidden="true">&#8599;</span>`;
    }
  };

  let lastCmd = 'ord init';
  let lastState = captureState();

  function syncPendingState() {
    const cur = (exIn?.value || '').trim();
    const pending = cur !== lastCmd;
    outEl?.classList.toggle('is-ready', pending);
    setCopyDisabled(pending);
    if (pending) {
      setPill(statusPill, 'pending run', false, true);
      setPill(jsonPill, 'pending run', false, true);
      if (runStatus) {
        runStatus.textContent = cur
          ? `Selected ${cur}. Click Run command or press Enter to update output.`
          : 'Enter a command and click Run command or press Enter to update output.';
      }
    } else {
      setPill(statusPill, lastState.statusText, lastState.statusOk);
      setPill(jsonPill, lastState.jsonPillText, lastState.jsonPillOk);
      if (runStatus) runStatus.textContent = lastState.runStatusText;
    }
  }

  const GUIDED = [
    ['init', 'ord init'],
    ['status', 'ord status'],
    ['save', 'ord save -m "Add CSV export"'],
    ['verify', 'ord verify']
  ];
  const cliFixtures = getCliFixtures();
  const engine = createTrySimulatorEngine(cliFixtures);

  function renderAll() {
    const repo = engine.getState();
    if (repoBar) {
      const head = repo.revisions[0]?.rev || 'rev_4091';
      const n = repo.workingCopyChanges.length;
      const wc = n === 0 ? 'working copy clean' : `${n} pending ${n === 1 ? 'change' : 'changes'}`;
      const r = repo.revisions.length;
      const mode = repo.colocated ? `branch ${repo.branch}` : 'standalone (--no-git)';
      repoBar.textContent = `HEAD ${head} · ${mode} · ${wc} · ${r} signed ${r === 1 ? 'revision' : 'revisions'}`;
    }
    if (guidedEl) {
      let next = null;
      for (const item of guidedEl.querySelectorAll('[data-guided-step]')) {
        const key = item.dataset.guidedStep;
        const done = repo.guidedDone.has(key);
        if (!done && !next) next = GUIDED.find(([k]) => k === key) || null;
        item.classList.toggle('is-done', done);
        item.classList.toggle('is-next', Boolean(next && next[0] === key));
        const mark = item.querySelector('.try-guided-mark');
        if (mark) mark.textContent = done ? '\u2713' : '\u2022';
      }
      if (guidedBtn) {
        guidedBtn.disabled = !next;
        guidedBtn.textContent = next ? 'Run step' : 'All 4 steps done';
        guidedBtn.dataset.nextCmd = next ? next[1] : '';
      }
    }
    for (const panel of qa('[data-step-group]')) {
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
      const prog = panel.querySelector('[data-step-progress]');
      if (prog) prog.textContent = `${doneCount} of ${rows.length} steps run`;
    }
  }

  function applyResult(result, commandText, announce = true) {
    const repo = engine.getState();
    lastCmd = (commandText || '').trim();
    setOutputSource(lastCmd);
    outEl?.classList.remove('is-ready');
    setCopyDisabled(false);
    const statusOk = Boolean(result.statusOk);
    setPill(statusPill, result.status, statusOk);
    if (diffOut) diffOut.textContent = result.diff;
    const hasJson = result.json !== null && result.json !== undefined;
    if (jsonOut) {
      jsonOut.textContent = hasJson
        ? JSON.stringify(result.json, null, 2)
        : (result.json_text || 'Plain-text output (no JSON envelope).');
    }
    const jsonOk = hasJson && Boolean(result.json.ok);
    const jsonPillText = result.json_pill || (hasJson ? (jsonOk ? 'ok: true' : 'ok: false') : 'plain text');
    setPill(jsonPill, jsonPillText, jsonOk);
    const runStatusText = announce ? `Ran ${lastCmd} · command #${repo.runCount}` : '';
    if (runStatus) runStatus.textContent = runStatusText;
    lastState = { statusText: result.status, statusOk, jsonPillText, jsonPillOk: jsonOk, runStatusText };
    renderAll();
  }

  function syncActivePillForCommand(cmdText) {
    const p = engine.parseCommand(cmdText);
    if (p.error) return;
    const keys = [
      p.sub === 'init' && p.flags['no-git'] ? 'init-no-git' : '',
      p.sub2 ? `${p.sub}-${p.sub2}` : '',
      p.sub
    ].filter(Boolean);
    const matchBtn = cmdBtns.find(b => keys.includes(b.dataset.cmd));
    if (!matchBtn) return;
    const idx = groups.indexOf(matchBtn.parentNode);
    if (idx !== -1) setFamily(idx);
    cmdBtns.forEach(b => b.setAttribute('aria-pressed', String(b === matchBtn)));
    if (noteEl && matchBtn.dataset.note) noteEl.textContent = matchBtn.dataset.note;
  }

  function runCurrentInput(commandOverride = null, stepId = null) {
    const cmdText = commandOverride !== null ? commandOverride : (exIn?.value || '');
    if (exIn && commandOverride !== null) exIn.value = commandOverride;
    syncActivePillForCommand(cmdText);
    if (stepId) engine.getState().stepDone.add(stepId);
    applyResult(engine.executeCommand(cmdText), cmdText.trim(), true);
  }

  const choose = selector('.commands', (_, button, initial) => {
    if (exIn) exIn.value = button.dataset.example || '';
    if (noteEl) noteEl.textContent = button.dataset.note || '';
    if (initial) {
      lastCmd = (button.dataset.example || 'ord init').trim();
      setOutputSource(lastCmd);
      outEl?.classList.remove('is-ready');
      setCopyDisabled(false);
      statusPill?.classList.remove('is-pending');
      statusPill?.classList.add('is-ok');
      jsonPill?.classList.remove('is-pending');
      lastState = captureState();
      renderAll();
    } else {
      syncPendingState();
    }
  });

  selector('.families', (index, _, initial) => {
    setFamily(index);
    if (!initial) choose(cmdBtns.indexOf(groups[index].querySelector('button')));
  });

  if (exIn) {
    exIn.addEventListener('input', syncPendingState);
    exIn.addEventListener('keydown', e => {
      if (e.key === 'Enter') {
        e.preventDefault();
        runCurrentInput();
      }
    });
  }
  runBtn?.addEventListener('click', () => runCurrentInput());
  resetBtn?.addEventListener('click', () => {
    engine.reset();
    setFamily(0);
    choose(0, true);
    if (cliFixtures.init) applyResult({ ...cliFixtures.init, statusOk: true }, 'ord init', false);
    if (runStatus) {
      runStatus.textContent = 'Sandbox reset to initial ord init snapshot.';
      lastState.runStatusText = runStatus.textContent;
    }
  });
  guidedBtn?.addEventListener('click', () => {
    const nextCmd = guidedBtn.dataset.nextCmd;
    if (nextCmd) runCurrentInput(nextCmd);
  });
  for (const stepBtn of qa('[data-run-step]')) {
    stepBtn.addEventListener('click', () => {
      const cmd = stepBtn.dataset.runStep;
      const stepId = stepBtn.closest('.step-row')?.dataset.stepId || null;
      if (cmd) {
        runCurrentInput(cmd, stepId);
        byId('commands')?.scrollIntoView?.({ behavior: 'auto', block: 'nearest' });
      }
    });
  }
}
