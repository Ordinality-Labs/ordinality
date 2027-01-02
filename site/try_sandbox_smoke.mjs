import assert from 'node:assert/strict';
import vm from 'node:vm';

export function runTrySandboxSmoke({ loadPageIntoVm, MiniEvent, tryHtml, siteJs }) {
  const copiedTexts = [];
  const doc = loadPageIntoVm(tryHtml, siteJs, {
    navigator: {
      userAgent: 'Linux',
      clipboard: {
        writeText: async text => {
          copiedTexts.push(text);
        }
      }
    }
  });
  const familyBtns = doc.querySelectorAll('.families button');
  const cmdBtns = doc.querySelectorAll('.commands button');
  const byCmd = name => cmdBtns.find(b => b.dataset.cmd === name);
  const example = doc.querySelector('.example');
  const exampleInput = doc.getElementById('example');
  const repoState = doc.getElementById('try-repo-state');
  const outputContainer = doc.getElementById('try-sandbox-output');
  const diffSource = doc.getElementById('cmd-diff-source');
  const jsonSource = doc.getElementById('cmd-json-source');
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
  assert.ok(statusPill.classList.contains('is-ok'));
  assert.ok(!statusPill.classList.contains('is-pending'));
  assert.equal(jsonPill.textContent, 'ok: true');
  assert.ok(jsonPill.classList.contains('is-ok'));
  assert.ok(!jsonPill.classList.contains('is-pending'));
  assert.ok(!outputContainer.classList.contains('is-ready'));
  assert.equal(diffSource.textContent, 'Output from: ord init');
  assert.equal(jsonSource.textContent, 'Output from: ord init');
  assert.match(diffOutput.textContent, /initialized ord repository[\s\S]*git colocation: active/);
  assert.match(jsonOutput.textContent, /"command": "init"/);
  assert.equal(exampleCopyBtn.disabled, false, 'Example Copy button must start enabled');
  assert.equal(diffCopyBtn.disabled, false, 'Diff output Copy button must start enabled');
  assert.equal(jsonCopyBtn.disabled, false, 'JSON output Copy button must start enabled');
  assert.match(repoState.textContent, /HEAD rev_4092.*branch main.*1 pending change.*2 signed revisions/);

  // 1b. Clicking a command pill enters pending state without mutating repo state
  byCmd('status').click();
  assert.equal(exampleInput.value, 'ord status');
  assert.ok(outputContainer.classList.contains('is-ready'), 'Selecting a different command pill must add is-ready');
  assert.ok(!statusPill.classList.contains('is-ok'), 'Pending state must remove is-ok from status pill');
  assert.ok(statusPill.classList.contains('is-pending'), 'Pending state must add is-pending to status pill');
  assert.ok(!jsonPill.classList.contains('is-ok'), 'Pending state must remove is-ok from JSON pill');
  assert.ok(jsonPill.classList.contains('is-pending'), 'Pending state must add is-pending to JSON pill');
  assert.equal(exampleCopyBtn.disabled, false, 'Example Copy button must remain enabled in pending state');
  assert.equal(diffCopyBtn.disabled, true, 'Diff Copy button must be disabled in pending state');
  assert.equal(jsonCopyBtn.disabled, true, 'JSON Copy button must be disabled in pending state');
  assert.match(runStatus.textContent, /Selected ord status\. Click Run command or press Enter to update output\./);
  assert.equal(diffSource.textContent, 'Output from: ord init', 'Diff pane must attribute dimmed output to ord init');
  assert.equal(jsonSource.textContent, 'Output from: ord init', 'JSON pane must attribute dimmed output to ord init');

  // 1c. Switching to Setup family (first pill ord init --no-git) stays pending and never mutates repo state
  familyBtns[3].click();
  assert.equal(exampleInput.value, 'ord init --no-git');
  assert.ok(outputContainer.classList.contains('is-ready'), 'Switching family tab must keep pending state');
  assert.ok(!statusPill.classList.contains('is-ok'));
  assert.ok(!jsonPill.classList.contains('is-ok'));
  assert.equal(diffCopyBtn.disabled, true);
  assert.equal(jsonCopyBtn.disabled, true);
  assert.match(runStatus.textContent, /Selected ord init --no-git\./);
  assert.match(repoState.textContent, /branch main/, 'Browsing Setup family must not execute ord init --no-git');
  assert.equal(guidedRunBtn.dataset.nextCmd, 'ord status', 'Browsing families must not advance guided quickstart');

  // 1d. Switching back to History (ord init) restores active output without re-running
  familyBtns[0].click();
  assert.equal(exampleInput.value, 'ord init');
  assert.ok(!outputContainer.classList.contains('is-ready'), 'Returning to last executed command must clear is-ready');
  assert.equal(statusPill.textContent, 'clean · Git-colocated');
  assert.ok(statusPill.classList.contains('is-ok'));
  assert.ok(!statusPill.classList.contains('is-pending'));
  assert.equal(jsonPill.textContent, 'ok: true');
  assert.ok(jsonPill.classList.contains('is-ok'));
  assert.ok(!jsonPill.classList.contains('is-pending'));
  assert.equal(diffCopyBtn.disabled, false);
  assert.equal(jsonCopyBtn.disabled, false);

  // 1e. Editing #example manually transitions to pending state and reverting restores active state
  exampleInput.value = 'ord log --ops';
  exampleInput.dispatchEvent(new MiniEvent('input'));
  assert.ok(outputContainer.classList.contains('is-ready'), 'Manual input edit must add is-ready');
  assert.ok(!statusPill.classList.contains('is-ok'));
  assert.ok(!jsonPill.classList.contains('is-ok'));
  assert.equal(exampleCopyBtn.disabled, false);
  assert.equal(diffCopyBtn.disabled, true);
  assert.equal(jsonCopyBtn.disabled, true);
  assert.match(runStatus.textContent, /Selected ord log --ops\./);

  exampleInput.value = '  ord init  ';
  exampleInput.dispatchEvent(new MiniEvent('input'));
  assert.ok(!outputContainer.classList.contains('is-ready'), 'Reverting trimmed input to last executed command must restore active state');
  assert.ok(statusPill.classList.contains('is-ok'));
  assert.ok(jsonPill.classList.contains('is-ok'));
  assert.equal(diffCopyBtn.disabled, false);
  assert.equal(jsonCopyBtn.disabled, false);

  // 2. Running status before save reports pending toolbar/Export.tsx
  byCmd('status').click();
  assert.equal(exampleInput.value, 'ord status');
  assert.ok(outputContainer.classList.contains('is-ready'));
  runCmdBtn.click();
  assert.ok(!outputContainer.classList.contains('is-ready'), 'Running command must clear is-ready');
  assert.ok(!statusPill.classList.contains('is-pending'));
  assert.ok(jsonPill.classList.contains('is-ok'));
  assert.ok(!jsonPill.classList.contains('is-pending'));
  assert.equal(diffCopyBtn.disabled, false);
  assert.equal(jsonCopyBtn.disabled, false);
  assert.equal(diffSource.textContent, 'Output from: ord status');
  assert.equal(jsonSource.textContent, 'Output from: ord status');
  assert.match(statusPill.textContent, /1 added · main/);
  assert.match(diffOutput.textContent, /added toolbar\/Export\.tsx/);
  const preSaveStatus = JSON.parse(jsonOutput.textContent);
  assert.equal(preSaveStatus.data.changes.length, 1);

  // 2b. ord diff --json before save emits canonical diff fields without revision
  exampleInput.value = 'ord diff --json';
  runCmdBtn.click();
  assert.equal(statusPill.textContent, '1 file · diff');
  const dirtyDiffEnv = JSON.parse(jsonOutput.textContent);
  assert.equal(dirtyDiffEnv.schema, 'ordinality.cli.v1');
  assert.equal(dirtyDiffEnv.command, 'diff');
  assert.equal(dirtyDiffEnv.ok, true);
  assert.equal(Object.hasOwn(dirtyDiffEnv.data, 'revision'), false, 'diff payload must not emit revision');
  assert.equal(typeof dirtyDiffEnv.data.from, 'string');
  assert.equal(typeof dirtyDiffEnv.data.to, 'string');
  assert.equal(typeof dirtyDiffEnv.data.to_tree, 'string');
  assert.deepEqual(dirtyDiffEnv.data.summary, { files: 1, insertions: 24, deletions: 0 });
  assert.equal(dirtyDiffEnv.data.files.length, 1);
  assert.deepEqual(dirtyDiffEnv.data.files[0], {
    path: 'toolbar/Export.tsx',
    change: 'added',
    before_kind: null,
    after_kind: 'file',
    binary: false,
    insertions: 24,
    deletions: 0,
    patch: '+ export function ExportCsvButton() { return <button>Export CSV</button>; }'
  });

  exampleInput.value = 'ord diff --stat --json';
  runCmdBtn.click();
  const statDiffEnv = JSON.parse(jsonOutput.textContent);
  assert.equal(Object.hasOwn(statDiffEnv.data.files[0], 'patch'), false, 'diff --stat --json must omit patch');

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
  assert.equal(logEnv.data.schema, 'pqvcs/log/v1');
  assert.equal(logEnv.data.mode, 'revisions');
  assert.equal(logEnv.data.revisions[0].description, 'Add billing export');
  for (const rev of logEnv.data.revisions) {
    assert.ok(Array.isArray(rev.parents), 'log revision must include parents array');
    assert.ok(Array.isArray(rev.effective_parents), 'log revision must include effective_parents array');
    assert.equal(typeof rev.time, 'number');
    assert.equal(typeof rev.trust?.status, 'string');
    assert.equal(Object.hasOwn(rev.trust, 'revocation_reason'), true);
    assert.equal(rev.tag, null);
    assert.equal(rev.has_conflict, false);
    assert.ok(Array.isArray(rev.remotes));
    assert.ok(Array.isArray(rev.tags));
    assert.equal(rev.files, null);
    assert.equal(rev.stat, null);
  }
  const oldestRev = logEnv.data.revisions.at(-1);
  assert.deepEqual(oldestRev.parents, []);
  assert.deepEqual(oldestRev.effective_parents, []);

  // 5b. ord log --ops --json emits operations array instead of revisions
  exampleInput.value = 'ord log --ops --json';
  runCmdBtn.click();
  assert.match(statusPill.textContent, /3 operations · signed/);
  const logOpsEnv = JSON.parse(jsonOutput.textContent);
  assert.equal(logOpsEnv.schema, 'ordinality.cli.v1');
  assert.equal(logOpsEnv.command, 'log');
  assert.equal(logOpsEnv.ok, true);
  assert.equal(logOpsEnv.data.schema, 'pqvcs/log/v1');
  assert.equal(logOpsEnv.data.mode, 'operations');
  assert.equal(Object.hasOwn(logOpsEnv.data, 'revisions'), false, 'log --ops must not emit revisions');
  assert.ok(Array.isArray(logOpsEnv.data.operations) && logOpsEnv.data.operations.length === 3);
  assert.equal(typeof logOpsEnv.data.operations[0].op_id, 'string');
  assert.equal(typeof logOpsEnv.data.operations[0].position, 'number');
  assert.equal(typeof logOpsEnv.data.operations[0].op_type, 'string');
  assert.equal(typeof logOpsEnv.data.operations[0].output_view, 'string');
  assert.ok(Array.isArray(logOpsEnv.data.operations[0].created));

  // 6. ord diff reflects clean working copy after save with canonical diff fields
  exampleInput.value = 'ord diff --json';
  runCmdBtn.click();
  assert.equal(statusPill.textContent, 'clean · 0 changes');
  const cleanDiffEnv = JSON.parse(jsonOutput.textContent);
  assert.equal(cleanDiffEnv.command, 'diff');
  assert.equal(cleanDiffEnv.ok, true);
  assert.equal(Object.hasOwn(cleanDiffEnv.data, 'revision'), false, 'clean diff must not emit revision');
  assert.equal(typeof cleanDiffEnv.data.from, 'string');
  assert.equal(typeof cleanDiffEnv.data.to, 'string');
  assert.equal(typeof cleanDiffEnv.data.to_tree, 'string');
  assert.deepEqual(cleanDiffEnv.data.files, []);
  assert.deepEqual(cleanDiffEnv.data.summary, { files: 0, insertions: 0, deletions: 0 });

  // 7. Reset sandbox from pending state restores initial repository state and hydrated ord init output
  familyBtns[2].click(); // Proofs family -> pending state
  assert.ok(outputContainer.classList.contains('is-ready'));
  assert.equal(diffCopyBtn.disabled, true);
  assert.equal(jsonCopyBtn.disabled, true);
  resetSandboxBtn.click();
  assert.equal(exampleInput.value, 'ord init');
  assert.ok(!outputContainer.classList.contains('is-ready'), 'Reset sandbox must clear is-ready');
  assert.equal(statusPill.textContent, 'clean · Git-colocated');
  assert.ok(statusPill.classList.contains('is-ok'));
  assert.ok(!statusPill.classList.contains('is-pending'));
  assert.equal(jsonPill.textContent, 'ok: true');
  assert.ok(jsonPill.classList.contains('is-ok'));
  assert.ok(!jsonPill.classList.contains('is-pending'));
  assert.equal(diffSource.textContent, 'Output from: ord init');
  assert.equal(jsonSource.textContent, 'Output from: ord init');
  assert.match(diffOutput.textContent, /initialized ord repository/);
  assert.equal(diffCopyBtn.disabled, false);
  assert.equal(jsonCopyBtn.disabled, false);
  assert.match(repoState.textContent, /HEAD rev_4092.*1 pending change.*2 signed revisions/);

  // 8. ord restore --dry-run and ord restore emit canonical pqvcs/restore/v1; ord restore --help emits plain-text help
  exampleInput.value = 'ord restore --dry-run --json';
  runCmdBtn.click();
  assert.match(statusPill.textContent, /dry-run · 1 restore/);
  assert.match(repoState.textContent, /1 pending change/);
  const restoreDryEnv = JSON.parse(jsonOutput.textContent);
  assert.equal(restoreDryEnv.schema, 'ordinality.cli.v1');
  assert.equal(restoreDryEnv.command, 'restore');
  assert.equal(restoreDryEnv.ok, true);
  assert.equal(restoreDryEnv.data.schema, 'pqvcs/restore/v1');
  assert.equal(restoreDryEnv.data.dry_run, true);
  assert.equal(restoreDryEnv.data.from, '@-');
  assert.deepEqual(restoreDryEnv.data.paths, ['toolbar/Export.tsx']);
  assert.equal(Object.hasOwn(restoreDryEnv.data, 'restored_paths'), false, 'restore dry-run must not emit restored_paths');
  assert.deepEqual(restoreDryEnv.data.working_copy_changes, [{ action: 'remove', path: 'toolbar/Export.tsx' }]);
  assert.deepEqual(restoreDryEnv.data.working_copy_summary, { total: 1, revert: 0, remove: 1, restore: 0 });

  exampleInput.value = 'ord restore --json';
  runCmdBtn.click();
  assert.match(statusPill.textContent, /restored · 1 path/);
  assert.match(repoState.textContent, /working copy clean/);
  const restoreEnv = JSON.parse(jsonOutput.textContent);
  assert.equal(restoreEnv.schema, 'ordinality.cli.v1');
  assert.equal(restoreEnv.command, 'restore');
  assert.equal(restoreEnv.ok, true);
  assert.equal(restoreEnv.data.schema, 'pqvcs/restore/v1');
  assert.equal(restoreEnv.data.dry_run, false);
  assert.equal(typeof restoreEnv.data.op_id, 'string');
  assert.equal(restoreEnv.data.from, '@-');
  assert.equal(typeof restoreEnv.data.working_copy, 'string');
  assert.deepEqual(restoreEnv.data.paths, ['toolbar/Export.tsx']);
  assert.equal(Object.hasOwn(restoreEnv.data, 'restored_paths'), false, 'restore must not emit restored_paths');
  assert.deepEqual(restoreEnv.data.checkout, {
    written: 0,
    removed: 1,
    rescued: 0,
    unmaterialized: 0,
    pending: 0
  });

  byCmd('restore').click();
  runCmdBtn.click();
  assert.equal(jsonPill.textContent, 'plain text');
  assert.ok(!jsonPill.classList.contains('is-ok'));
  assert.match(jsonOutput.textContent, /Plain-text usage output/);

  // 8b. Error envelopes emit lowercase snake_case error.kind values
  const SNAKE_CASE_RE = /^[a-z][a-z0-9_]*$/;
  const errorCases = [
    ['ord undo --run deadbeef --json', 'undo', 'unknown_run'],
    ['ord undo --run 8f2a --json', 'undo', 'confirmation_required'],
    ['ord proof verify missing.ocp --json', 'proof verify', 'path_not_found'],
    ['ord proof bogus --json', 'proof', 'invalid_usage'],
    ['git status', 'cli', 'invalid_usage'],
    ['ord bisect --json', 'bisect', 'unsupported_in_sandbox']
  ];
  for (const [cmd, expectedCommand, expectedKind] of errorCases) {
    exampleInput.value = cmd;
    runCmdBtn.click();
    assert.equal(jsonPill.textContent, 'ok: false');
    assert.ok(!jsonPill.classList.contains('is-ok'));
    const errEnv = JSON.parse(jsonOutput.textContent);
    assert.equal(errEnv.schema, 'ordinality.cli.v1');
    assert.equal(errEnv.command, expectedCommand);
    assert.equal(errEnv.ok, false);
    assert.equal(errEnv.error.kind, expectedKind);
    assert.match(errEnv.error.kind, SNAKE_CASE_RE, `error.kind for "${cmd}" must be lowercase snake_case`);
    assert.ok(typeof errEnv.error.message === 'string' && errEnv.error.message.length > 0);
    if (expectedKind === 'confirmation_required') {
      assert.equal(errEnv.error.message, 'refusing to apply without confirmation: pass --yes');
    }
  }

  // 8c. Non-JSON undo preserves preview fallback; --yes applies with op_id/working_copy/checkout; repeat is noop
  exampleInput.value = 'ord undo --run 8f2a';
  runCmdBtn.click();
  const undoPreviewEnv = JSON.parse(jsonOutput.textContent);
  assert.equal(undoPreviewEnv.ok, true);
  assert.equal(undoPreviewEnv.data.dry_run, true);
  assert.equal(undoPreviewEnv.data.op_id, null);

  exampleInput.value = 'ord undo --run 8f2a --yes --json';
  runCmdBtn.click();
  const undoApplyEnv = JSON.parse(jsonOutput.textContent);
  assert.equal(undoApplyEnv.ok, true);
  assert.equal(undoApplyEnv.data.dry_run, false);
  assert.equal(undoApplyEnv.data.noop, false);
  assert.equal(typeof undoApplyEnv.data.op_id, 'string');
  assert.equal(typeof undoApplyEnv.data.working_copy, 'string');
  assert.deepEqual(undoApplyEnv.data.checkout, {
    written: 1,
    removed: 0,
    rescued: 0,
    unmaterialized: 0,
    pending: 0
  });

  exampleInput.value = 'ord undo --run 8f2a --yes --json';
  runCmdBtn.click();
  const undoNoopEnv = JSON.parse(jsonOutput.textContent);
  assert.equal(undoNoopEnv.ok, true);
  assert.equal(undoNoopEnv.data.noop, true);
  assert.deepEqual(undoNoopEnv.data.plans, []);
  assert.equal(undoNoopEnv.data.op_id, null);
  assert.equal(Object.hasOwn(undoNoopEnv.data, 'working_copy'), false);
  assert.equal(Object.hasOwn(undoNoopEnv.data, 'checkout'), false);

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

  const qsInitCopyBtn = doc.querySelector('[data-step-id="qs-init"] .copy');
  assert.ok(qsInitCopyBtn, 'Missing .copy button on [data-step-id="qs-init"]');
  qsInitCopyBtn.click();
  assert.equal(copiedTexts.at(-1), 'ord init', '[data-step-id="qs-init"] .copy must copy ord init');

  const macosDemoCopyBtn = doc.querySelector('#panel-container [data-system="macos"] .copy');
  assert.ok(macosDemoCopyBtn, 'Missing .copy button on macOS five-minute demo in #panel-container');
  macosDemoCopyBtn.click();
  assert.match(
    copiedTexts.at(-1) || '',
    /^docker run --rm --network=none ghcr\.io\/ordinality-labs\/ordinality:preview ord-demo\b/,
    'macOS five-minute demo .copy must copy the docker run command'
  );
  assert.notEqual(copiedTexts.at(-1), 'ord-demo', 'macOS five-minute demo .copy must not copy inline header token');

  const vfSteps = doc.querySelectorAll('#verify [data-run-step]');
  const vfProgress = doc.querySelector('#verify [data-step-progress]');
  assert.equal(vfSteps.length, 4, '#verify must expose 4 runnable steps');
  vfSteps[0].click(); // ord init --no-git
  assert.match(repoState.textContent, /standalone \(--no-git\)/);
  exampleInput.value = 'ord status --json';
  runCmdBtn.click();
  const standaloneStatus = JSON.parse(jsonOutput.textContent);
  assert.equal(standaloneStatus.ok, true);
  assert.equal(standaloneStatus.data.git, null, 'standalone ord status --json must emit git: null');
  vfSteps[1].click(); // ord proof create -m "signed change" --output change.ocp
  assert.match(statusPill.textContent, /created · change\.ocp/);
  vfSteps[3].click(); // ord proof verify change.ocp --trust-anchors signers --json
  assert.equal(statusPill.textContent, 'accepted · OK');
  assert.equal(vfProgress.textContent, '3 of 4 steps run');
  exampleInput.value = 'ord proof verify change.ocp --trust-anchors signers --evaluation-time 1768478400000 --json';
  runCmdBtn.click();
  assert.equal(statusPill.textContent, 'accepted · OK');
  const proofEvalEnv = JSON.parse(jsonOutput.textContent);
  assert.equal(proofEvalEnv.ok, true);
  assert.equal(proofEvalEnv.data.accepted, true);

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

  // 12. Agent JSON and proof plain-text flag contracts preserved
  familyBtns[1].click();
  byCmd('agent').click();
  runCmdBtn.click();
  assert.equal(statusPill.textContent, 'run 8f2a · scoped');
  assert.equal(jsonPill.textContent, 'ok: true');
  assert.ok(jsonPill.classList.contains('is-ok'));
  assert.match(jsonOutput.textContent, /"command":\s*"agent"/);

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

export async function runTryLazyLoadSmoke({
  loadPageIntoVm,
  MiniEvent,
  tryHtml,
  siteJs,
  siteCliFixturesJs,
  siteTryJs,
  fixturesAssetPath,
  tryAssetPath
}) {
  const scriptsByUrl = new Map([
    [fixturesAssetPath, siteCliFixturesJs],
    [tryAssetPath, siteTryJs]
  ]);
  const setupLazyTryVm = () => {
    let vmCtx = null;
    const appendedScripts = [];
    const doc = loadPageIntoVm(tryHtml, [siteJs], {
      beforeRun: (d, ctx) => {
        const origAppendChild = d.head.appendChild.bind(d.head);
        d.head.appendChild = node => {
          if (node.tagName === 'script') appendedScripts.push(node);
          return origAppendChild(node);
        };
        vmCtx = ctx;
      }
    });
    const flushScripts = ({ failUrl = null } = {}) => {
      const pending = appendedScripts.splice(0, appendedScripts.length);
      for (const s of pending) {
        assert.equal(s.async, false, `Lazy script ${s.src} must set async = false`);
        if (failUrl && s.src === failUrl) {
          s.onerror?.();
          continue;
        }
        const code = scriptsByUrl.get(s.src);
        assert.ok(code, `Unexpected lazy script src: ${s.src}`);
        vm.runInContext(code, vmCtx, { filename: s.src });
        s.onload?.();
      }
    };
    return { doc, appendedScripts, flushScripts };
  };

  // Cold load appends 0 scripts, copy/tabs work immediately, command pill click loads & replays
  {
    const { doc, appendedScripts, flushScripts } = setupLazyTryVm();
    assert.equal(appendedScripts.length, 0, '/try/ cold load must not eagerly append sandbox scripts');
    const tabSource = doc.getElementById('tab-source');
    const buildPicker = doc.querySelector('#build .system-picker');
    tabSource.click();
    assert.equal(buildPicker.hidden, true, 'Setup tabs must work before sandbox scripts load');
    assert.equal(appendedScripts.length, 0, 'Setup tab click must not trigger sandbox script load');

    const statusBtn = doc.querySelectorAll('.commands button').find(b => b.dataset.cmd === 'status');
    statusBtn.click();
    // Duplicate trigger while in-flight must reuse single Promise and not append duplicate scripts
    doc.getElementById('try-sandbox').dispatchEvent(new MiniEvent('pointerenter'));
    assert.deepEqual(
      appendedScripts.map(s => s.src),
      [fixturesAssetPath, tryAssetPath],
      'First interaction must append fingerprinted fixtures and try scripts once'
    );
    flushScripts();
    await new Promise(resolve => setImmediate(resolve));
    assert.equal(doc.getElementById('try-sandbox').dataset.tryReady, 'true');
    assert.equal(doc.getElementById('example').value, 'ord status', 'Triggering command click must replay after load');
    assert.ok(doc.getElementById('try-sandbox-output').classList.contains('is-ready'));
  }

  // [data-run-step] click outside #try-sandbox loads & replays step execution
  {
    const { doc, appendedScripts, flushScripts } = setupLazyTryVm();
    const qsStep = doc.querySelector('#quickstart [data-run-step]');
    qsStep.click();
    assert.equal(appendedScripts.length, 2, '[data-run-step] click must trigger sandbox script load');
    flushScripts();
    await new Promise(resolve => setImmediate(resolve));
    assert.equal(doc.querySelector('#quickstart [data-step-progress]').textContent, '1 of 5 steps run');
  }

  // Typing custom command + Enter before load replays Enter with typed value
  {
    const { doc, appendedScripts, flushScripts } = setupLazyTryVm();
    const exampleInput = doc.getElementById('example');
    exampleInput.value = 'ord save -m "Lazy replay"';
    exampleInput.dispatchEvent(new MiniEvent('keydown', { key: 'Enter', bubbles: true }));
    assert.equal(appendedScripts.length, 2);
    flushScripts();
    await new Promise(resolve => setImmediate(resolve));
    assert.match(doc.getElementById('cmd-diff-output').textContent, /Lazy replay/);
    assert.match(doc.getElementById('cmd-status-pill').textContent, /saved · rev_4093/);
  }

  // Network error writes plain-text status to #cmd-run-status and clears Promise so retry succeeds
  {
    const { doc, appendedScripts, flushScripts } = setupLazyTryVm();
    const statusBtn = doc.querySelectorAll('.commands button').find(b => b.dataset.cmd === 'status');
    statusBtn.click();
    assert.equal(appendedScripts.length, 2);
    flushScripts({ failUrl: tryAssetPath });
    await new Promise(resolve => setImmediate(resolve));
    assert.match(
      doc.getElementById('cmd-run-status').textContent,
      /Could not load the interactive CLI sandbox/i,
      'Network failure must write plain-text status message to #cmd-run-status'
    );
    assert.notEqual(doc.getElementById('try-sandbox').dataset.tryReady, 'true');

    // Retry click only needs to re-fetch the failed script (fixtures already loaded)
    statusBtn.click();
    assert.deepEqual(appendedScripts.map(s => s.src), [tryAssetPath], 'Retry must re-append only the unloaded try script');
    flushScripts();
    await new Promise(resolve => setImmediate(resolve));
    assert.equal(doc.getElementById('try-sandbox').dataset.tryReady, 'true');
    assert.equal(doc.getElementById('example').value, 'ord status');
  }
}
