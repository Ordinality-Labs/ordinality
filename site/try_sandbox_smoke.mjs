import assert from 'node:assert/strict';

export function runTrySandboxSmoke({ loadPageIntoVm, MiniEvent, tryHtml, siteJs }) {
  const doc = loadPageIntoVm(tryHtml, siteJs);
  const familyBtns = doc.querySelectorAll('.families button');
  const cmdBtns = doc.querySelectorAll('.commands button');
  const byCmd = name => cmdBtns.find(b => b.dataset.cmd === name);
  const example = doc.querySelector('.example');
  const exampleInput = doc.getElementById('example');
  const repoState = doc.getElementById('try-repo-state');
  const outputContainer = doc.getElementById('try-sandbox-output');
  const statusPill = doc.getElementById('cmd-status-pill');
  const diffOutput = doc.getElementById('cmd-diff-output');
  const jsonPill = doc.getElementById('cmd-json-pill');
  const jsonOutput = doc.getElementById('cmd-json-output');
  const runStatus = doc.getElementById('cmd-run-status');
  const runCmdBtn = doc.getElementById('run-cmd-btn');
  const resetSandboxBtn = doc.getElementById('reset-sandbox-btn');
  const guidedRunBtn = doc.getElementById('guided-run-step-btn');
  const exampleCopyBtn = doc.querySelector('.copy[data-copy-target="example"]');
  const diffCopyBtn = doc.querySelector('.copy[data-copy-target="cmd-diff-output"]');
  const jsonCopyBtn = doc.querySelector('.copy[data-copy-target="cmd-json-output"]');

  // .example must not wrap outputs in an outer live region; run feedback uses dedicated role="status"
  assert.equal(example.getAttribute('aria-live'), null, '.example must not set aria-live');
  assert.equal(example.getAttribute('aria-atomic'), null, '.example must not set aria-atomic');
  assert.ok(runStatus, 'Missing dedicated #cmd-run-status element');
  assert.equal(runStatus.getAttribute('role'), 'status', '#cmd-run-status must have role="status"');
  assert.equal(exampleInput.tagName, 'input', '#example must be an editable <input>');
  assert.equal(exampleInput.value, 'ord init', '#example must initialize to ord init');

  // 1. Initial load preserves SSR ord init output & keeps all Copy buttons enabled
  assert.equal(statusPill.textContent, 'clean · Git-colocated');
  assert.equal(jsonPill.textContent, 'ok: true');
  assert.ok(jsonPill.classList.contains('is-ok'));
  assert.ok(!outputContainer.classList.contains('is-ready'));
  assert.match(diffOutput.textContent, /initialized ord repository[\s\S]*git colocation: active/);
  assert.match(jsonOutput.textContent, /"command": "init"/);
  assert.equal(exampleCopyBtn.disabled, false, 'Example Copy button must start enabled');
  assert.equal(diffCopyBtn.disabled, false, 'Diff output Copy button must start enabled');
  assert.equal(jsonCopyBtn.disabled, false, 'JSON output Copy button must start enabled');
  assert.match(repoState.textContent, /HEAD rev_4092.*branch main.*1 pending change.*2 signed revisions/);

  // 2. Running status before save reports pending toolbar/Export.tsx
  byCmd('status').click();
  assert.equal(exampleInput.value, 'ord status');
  runCmdBtn.click();
  assert.match(statusPill.textContent, /1 added · main/);
  assert.match(diffOutput.textContent, /added toolbar\/Export\.tsx/);
  const preSaveStatus = JSON.parse(jsonOutput.textContent);
  assert.equal(preSaveStatus.data.changes.length, 1);

  // 3. Editing #example to custom save message and pressing Enter mutates state
  exampleInput.value = 'ord save -m "Add billing export"';
  exampleInput.dispatchEvent(new MiniEvent('keydown', { key: 'Enter' }));
  assert.match(statusPill.textContent, /saved · rev_4093/);
  assert.match(diffOutput.textContent, /Add billing export/);
  assert.match(repoState.textContent, /HEAD rev_4093.*working copy clean.*3 signed revisions/);
  const saveEnv = JSON.parse(jsonOutput.textContent);
  assert.equal(saveEnv.command, 'save');
  assert.equal(saveEnv.data.description, 'Add billing export');

  // 4. Subsequent ord status reports clean working copy
  byCmd('status').click();
  runCmdBtn.click();
  assert.equal(statusPill.textContent, 'clean · main');
  assert.match(diffOutput.textContent, /working copy clean/);
  const postSaveStatus = JSON.parse(jsonOutput.textContent);
  assert.equal(postSaveStatus.data.changes.length, 0);

  // 5. Subsequent ord log includes the custom saved revision message
  byCmd('log').click();
  runCmdBtn.click();
  assert.match(statusPill.textContent, /3 revisions · signed/);
  assert.match(diffOutput.textContent, /Add billing export/);
  const logEnv = JSON.parse(jsonOutput.textContent);
  assert.equal(logEnv.data.revisions[0].description, 'Add billing export');

  // 6. ord diff reflects clean working copy after save
  exampleInput.value = 'ord diff';
  runCmdBtn.click();
  assert.equal(statusPill.textContent, 'clean · 0 changes');

  // 7. Reset sandbox restores initial repository state and hydrated ord init output
  resetSandboxBtn.click();
  assert.equal(exampleInput.value, 'ord init');
  assert.equal(statusPill.textContent, 'clean · Git-colocated');
  assert.match(diffOutput.textContent, /initialized ord repository/);
  assert.equal(diffCopyBtn.disabled, false);
  assert.equal(jsonCopyBtn.disabled, false);
  assert.match(repoState.textContent, /HEAD rev_4092.*1 pending change.*2 signed revisions/);

  // 8. ord restore clears pending working-copy modification; ord restore --help emits plain-text help
  exampleInput.value = 'ord restore';
  runCmdBtn.click();
  assert.match(statusPill.textContent, /restored · 1 path/);
  assert.match(repoState.textContent, /working copy clean/);
  byCmd('restore').click();
  runCmdBtn.click();
  assert.equal(jsonPill.textContent, 'plain text');
  assert.ok(!jsonPill.classList.contains('is-ok'));
  assert.match(jsonOutput.textContent, /Plain-text usage output/);

  // 9. Guided quickstart strip advances through ord status -> ord save -> ord verify
  resetSandboxBtn.click();
  guidedRunBtn.click();
  assert.equal(exampleInput.value, 'ord status');
  guidedRunBtn.click();
  assert.match(exampleInput.value, /^ord save /);
  guidedRunBtn.click();
  assert.equal(exampleInput.value, 'ord verify');
  assert.equal(guidedRunBtn.disabled, true);

  // 10. #quickstart and #verify interactive steps update shared sandbox and progress
  resetSandboxBtn.click();
  const qsSteps = doc.querySelectorAll('#quickstart [data-run-step]');
  const qsProgress = doc.querySelector('#quickstart [data-step-progress]');
  assert.equal(qsSteps.length, 5, '#quickstart must expose 5 runnable steps');
  assert.equal(qsProgress.textContent, '0 of 5 steps run');
  qsSteps[2].click(); // ord save -m "first signed change"
  assert.equal(qsProgress.textContent, '1 of 5 steps run');
  assert.match(diffOutput.textContent, /first signed change/);
  assert.match(repoState.textContent, /working copy clean/);

  const vfSteps = doc.querySelectorAll('#verify [data-run-step]');
  const vfProgress = doc.querySelector('#verify [data-step-progress]');
  assert.equal(vfSteps.length, 4, '#verify must expose 4 runnable steps');
  vfSteps[0].click(); // ord init --no-git
  assert.match(repoState.textContent, /standalone \(--no-git\)/);
  vfSteps[1].click(); // ord proof create -m "signed change" --output change.ocp
  assert.match(statusPill.textContent, /created · change\.ocp/);
  vfSteps[3].click(); // ord proof verify change.ocp --trust-anchors signers --json
  assert.equal(statusPill.textContent, 'accepted · OK');
  assert.equal(vfProgress.textContent, '3 of 4 steps run');

  // 11. Setup platform picker hides on #tab-source and restores on OS-specific tabs; #quickstart/#verify stay visible
  const tabPrebuilt = doc.getElementById('tab-prebuilt');
  const tabContainer = doc.getElementById('tab-container');
  const tabSource = doc.getElementById('tab-source');
  const buildPicker = doc.querySelector('#build .system-picker');
  const quickstartPicker = doc.querySelector('#quickstart .system-picker');
  const verifyPicker = doc.querySelector('#verify .system-picker');
  assert.equal(buildPicker.hidden, false);
  tabSource.click();
  assert.equal(buildPicker.hidden, true);
  assert.equal(quickstartPicker.hidden, false);
  assert.equal(verifyPicker.hidden, false);
  tabContainer.click();
  assert.equal(buildPicker.hidden, false);
  tabPrebuilt.click();
  assert.equal(buildPicker.hidden, false);

  // 12. Agent and proof non-JSON flag contracts preserved
  familyBtns[1].click();
  byCmd('agent').click();
  runCmdBtn.click();
  assert.equal(statusPill.textContent, 'run 8f2a · scoped');
  assert.equal(jsonPill.textContent, '--json unsupported');
  assert.ok(!jsonPill.classList.contains('is-ok'));
  assert.match(jsonOutput.textContent, /do not support --json output/);

  familyBtns[2].click();
  for (const cmdName of ['proof-warrant', 'proof-protect']) {
    byCmd(cmdName).click();
    runCmdBtn.click();
    assert.match(diffOutput.textContent, /--output\s+/);
    assert.ok(!/--out\s+/.test(diffOutput.textContent));
    assert.equal(jsonPill.textContent, 'plain text');
    assert.ok(!jsonPill.classList.contains('is-ok'));
  }
}
