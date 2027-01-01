import assert from 'node:assert/strict';

export function runWorkflowSandboxSmoke({ loadPageIntoVm, MiniElement, MiniEvent, workflowHtml, siteJs }) {
  const doc = loadPageIntoVm(workflowHtml, siteJs);
  const historyBtns = doc.querySelectorAll('#wf-history-list .history-item');
  const step4Title = doc.getElementById('wf-step4-title');
  const step4Badge = doc.getElementById('wf-step4-badge');
  const applyUndoBtn = doc.getElementById('wf-apply-undo');
  const verifyProofBtn = doc.getElementById('wf-verify-proof');
  const resetProofBtn = doc.getElementById('wf-reset-proof');
  const proofCardVerifyBtn = doc.getElementById('wf-proof-verify');
  const proofCardResetBtn = doc.getElementById('wf-proof-reset');
  const barsGroup = doc.getElementById('wf-chart-bars');
  const lineGroup = doc.getElementById('wf-chart-line');
  const salesSvg = doc.getElementById('wf-sales-svg');
  const chartBars = doc.querySelectorAll('#wf-chart-bars rect');
  const chartPoints = doc.querySelectorAll('#wf-chart-line circle.sales-point');
  const salesInspector = doc.getElementById('wf-sales-inspector');
  const exportBtn = doc.getElementById('wf-export-btn');
  const proofTab = doc.getElementById('wf-tab-op');
  const lensPanel = doc.getElementById('wf-lens-panel');
  const cliOutput = doc.getElementById('wf-cli-output');
  const proofCard = doc.getElementById('wf-proof-card');
  const proofIntact = doc.getElementById('wf-proof-intact');
  const proofVerdict = doc.getElementById('wf-proof-verdict');
  const proofJson = doc.getElementById('wf-proof-json');
  const proofSig = doc.getElementById('wf-proof-sig');
  const strictBtn = doc.getElementById('wf-profile-strict');
  const proofTamperBtn = doc.getElementById('wf-proof-tamper');
  const proofScopeBtn = doc.getElementById('wf-proof-scope');

  assert.equal(historyBtns.length, 4, 'workflow sandbox should have 4 history steps');
  assert.equal(step4Title.textContent, '4. Undo run 8f2a (dry-run)');
  assert.equal(step4Badge.textContent, 'Selected');
  assert.ok(step4Badge.classList.contains('is-selected'));
  assert.ok(!step4Badge.classList.contains('is-applied'));

  // Initial Step 4 dry-run renders line chart with Export CSV visible and interactive SVG points/bars
  assert.equal(lineGroup.hidden, false, 'Initial dry-run must show line chart');
  assert.equal(barsGroup.hidden, true, 'Initial dry-run must hide bar chart');
  assert.match(salesSvg.getAttribute('aria-label'), /line chart$/);
  assert.equal(exportBtn.hidden, false, 'Initial dry-run must keep Export CSV visible');
  assert.equal(chartBars.length, 6, 'Expected 6 interactive bar elements in #wf-chart-bars');
  assert.equal(chartPoints.length, 6, 'Expected 6 interactive point elements in #wf-chart-line');
  for (const el of [...chartBars, ...chartPoints]) {
    assert.equal(el.getAttribute('tabindex'), '0', 'Chart elements must be keyboard-focusable');
    assert.equal(el.getAttribute('role'), 'button', 'Chart elements must expose role="button"');
    assert.ok(el.getAttribute('aria-label'), 'Chart elements must expose descriptive aria-label');
  }
  assert.ok(salesInspector, 'Missing #wf-sales-inspector live strip');
  assert.match(salesInspector.textContent, /Apr[\s\S]*\$122k[\s\S]*LineChart/);

  // Clicking and arrow-key navigating line points updates the live inspector strip and moves focus
  chartPoints[0].click();
  assert.match(salesInspector.textContent, /Jan[\s\S]*\$58k[\s\S]*LineChart/);
  assert.equal(chartPoints[0].getAttribute('aria-pressed'), 'true');
  chartPoints[0].dispatchEvent(new MiniEvent('keydown', { key: 'ArrowRight' }));
  assert.equal(doc.activeElement, chartPoints[1], 'ArrowRight must focus next chart point');
  assert.match(salesInspector.textContent, /Feb[\s\S]*\$93k[\s\S]*LineChart/);
  chartPoints[1].dispatchEvent(new MiniEvent('keydown', { key: 'ArrowLeft' }));
  assert.equal(doc.activeElement, chartPoints[0], 'ArrowLeft must focus previous chart point');
  assert.match(salesInspector.textContent, /Jan[\s\S]*\$58k/);
  chartPoints[3].dispatchEvent(new MiniEvent('keydown', { key: 'Enter' }));
  assert.match(salesInspector.textContent, /Apr[\s\S]*\$122k/);

  // Proof starts pending, not pre-verified; both verify buttons enabled, Reset buttons hidden, pending JSON matches
  assert.ok(proofCardVerifyBtn, '#wf-proof-card must include inline Verify change.ocp button');
  assert.ok(resetProofBtn, '.sandbox-actions must include Reset button');
  assert.ok(proofCardResetBtn, '#wf-proof-card must include inline Reset button');
  assert.equal(verifyProofBtn.disabled, false, 'Verify change.ocp must start enabled');
  assert.equal(proofCardVerifyBtn.disabled, false, 'Card Verify change.ocp must start enabled');
  assert.equal(resetProofBtn.hidden, true, 'Sandbox Reset button must start hidden');
  assert.equal(proofCardResetBtn.hidden, true, 'Card Reset button must start hidden');
  assert.equal(verifyProofBtn.textContent, 'Verify change.ocp');
  assert.equal(proofCardVerifyBtn.textContent, 'Verify change.ocp');
  assert.match(proofIntact.textContent, /Pending offline check/);
  assert.match(proofVerdict.textContent, /Pending offline verification/);
  assert.ok(proofCard.classList.contains('is-pending'));
  assert.match(cliOutput.textContent, /Proof change\.ocp: Pending offline check/);
  assert.ok(cliOutput.querySelector('.cli-pending'), 'Initial Action Log proof status must use .cli-pending');
  assert.ok(proofJson, 'Missing #wf-proof-json readout');
  assert.match(proofJson.textContent, /Pending offline verification/);
  assert.doesNotMatch(proofJson.textContent, /"ok"\s*:\s*true|"accepted"\s*:\s*true/);

  // Apply selective undo -> updates Step 4 title, badge, and switches SVG to bar chart
  applyUndoBtn.click();
  assert.equal(step4Title.textContent, '4. Undo run 8f2a (applied)');
  assert.equal(step4Badge.textContent, 'Applied');
  assert.ok(step4Badge.classList.contains('is-selected'));
  assert.ok(!step4Badge.classList.contains('is-applied'));
  assert.equal(applyUndoBtn.textContent, 'Reset Undo Preview');
  assert.equal(barsGroup.hidden, false, 'Apply Selective Undo must reveal bar chart');
  assert.equal(lineGroup.hidden, true, 'Apply Selective Undo must hide line chart');
  assert.match(salesSvg.getAttribute('aria-label'), /bar chart$/);
  assert.equal(exportBtn.hidden, false, 'Apply Selective Undo must keep Export CSV visible');
  assert.match(salesInspector.textContent, /Apr[\s\S]*\$122k[\s\S]*BarChart[\s\S]*Reverted run 8f2a/);
  chartBars[5].click();
  assert.match(salesInspector.textContent, /Jun[\s\S]*\$144k[\s\S]*BarChart/);
  chartBars[5].dispatchEvent(new MiniEvent('keydown', { key: 'ArrowLeft' }));
  assert.equal(doc.activeElement, chartBars[4], 'ArrowLeft on bar chart must focus previous bar');
  assert.match(salesInspector.textContent, /May[\s\S]*\$102k[\s\S]*BarChart/);

  // Selecting Steps 1, 2, 3 while undo is applied keeps single is-selected highlight
  for (const idx of [0, 1, 2]) {
    historyBtns[idx].click();
    const selectedItems = historyBtns.filter(btn => btn.classList.contains('is-selected'));
    assert.equal(selectedItems.length, 1, `Step ${idx + 1}: expected exactly one is-selected history item`);
    assert.equal(selectedItems[0], historyBtns[idx]);
    assert.equal(historyBtns[idx].getAttribute('aria-pressed'), 'true');
    assert.equal(step4Title.textContent, '4. Undo run 8f2a (applied)');
    assert.equal(step4Badge.textContent, 'Applied');
    assert.ok(!step4Badge.classList.contains('is-selected'), `Step ${idx + 1}: #wf-step4-badge must not keep is-selected`);
    assert.ok(step4Badge.classList.contains('is-applied'), `Step ${idx + 1}: #wf-step4-badge should show muted is-applied`);
  }

  // Resetting undo returns Step 4 to dry-run and restores line chart
  applyUndoBtn.click();
  assert.equal(step4Title.textContent, '4. Undo run 8f2a (dry-run)');
  assert.equal(step4Badge.textContent, 'Selected');
  assert.ok(step4Badge.classList.contains('is-selected'));
  assert.ok(!step4Badge.classList.contains('is-applied'));
  assert.equal(lineGroup.hidden, false, 'Reset Undo Preview must restore line chart');
  assert.equal(barsGroup.hidden, true, 'Reset Undo Preview must hide bar chart');
  assert.match(salesSvg.getAttribute('aria-label'), /line chart$/);
  assert.equal(exportBtn.hidden, false, 'Reset Undo Preview must keep Export CSV visible');

  // Verify change.ocp transitions pending -> verified with a single renderWorkflow() call and moves focus to Reset
  let renderCount = 0;
  const origDesc = Object.getOwnPropertyDescriptor(MiniElement.prototype, 'innerHTML');
  Object.defineProperty(cliOutput, 'innerHTML', {
    get: () => origDesc.get.call(cliOutput),
    set: v => {
      if (v === '') renderCount += 1;
      origDesc.set.call(cliOutput, v);
    }
  });

  verifyProofBtn.click();
  assert.equal(renderCount, 1, 'Verify change.ocp must trigger renderWorkflow() exactly once');
  assert.equal(proofTab.getAttribute('aria-selected'), 'true', 'Offline Proofs tab should be active');
  assert.equal(lensPanel.hidden, false, 'Offline Proofs lens panel should be visible');
  assert.match(lensPanel.textContent, /accepted: true/);
  assert.match(lensPanel.textContent, /code: "OK"/);
  assert.match(cliOutput.textContent, /Proof change\.ocp: Verified/);
  assert.ok(cliOutput.querySelector('.cli-ok'), 'Verified Action Log proof status must use .cli-ok');
  assert.equal(proofIntact.textContent, '✓ Intact (SHA-384 PASS)');
  assert.match(proofVerdict.textContent, /Verified/);
  assert.ok(!proofCard.classList.contains('is-pending'));
  assert.equal(verifyProofBtn.disabled, true, 'Verify change.ocp must be disabled after verification');
  assert.equal(proofCardVerifyBtn.disabled, true, 'Card Verify change.ocp must be disabled after verification');
  assert.equal(resetProofBtn.hidden, false, 'Sandbox Reset button must reveal after verification');
  assert.equal(proofCardResetBtn.hidden, false, 'Card Reset button must reveal after verification');
  assert.equal(doc.activeElement, resetProofBtn, 'Verify change.ocp must move focus to Reset button');
  assert.equal(verifyProofBtn.textContent, 'change.ocp Verified ✓');
  assert.equal(proofCardVerifyBtn.textContent, 'change.ocp Verified ✓');

  // Repeated clicks on either verify button must not re-render
  verifyProofBtn.click();
  proofCardVerifyBtn.click();
  assert.equal(renderCount, 1, 'Disabled Verify change.ocp buttons must not re-render on repeated clicks');

  // Clicking Reset restores pending state, re-enables Verify change.ocp, and returns focus to Verify change.ocp
  resetProofBtn.click();
  assert.equal(verifyProofBtn.disabled, false, 'Reset must re-enable Verify change.ocp');
  assert.equal(proofCardVerifyBtn.disabled, false, 'Reset must re-enable Card Verify change.ocp');
  assert.equal(resetProofBtn.hidden, true, 'Reset must hide itself once pending');
  assert.equal(proofCardResetBtn.hidden, true, 'Card Reset must hide itself once pending');
  assert.equal(doc.activeElement, verifyProofBtn, 'Reset must return focus to Verify change.ocp');
  assert.match(proofJson.textContent, /Pending offline verification/);
  assert.doesNotMatch(proofJson.textContent, /"ok"\s*:\s*true|"accepted"\s*:\s*true/);

  // Re-verify to check real CLI ordinality.cli.v1 JSON preview & signature profile selector
  verifyProofBtn.click();
  const verifiedEnv = JSON.parse(proofJson.textContent);
  assert.equal(verifiedEnv.schema, 'ordinality.cli.v1');
  assert.equal(verifiedEnv.command, 'proof verify');
  assert.equal(verifiedEnv.ok, true);
  assert.equal(verifiedEnv.data.contract, 'pqvcs/read-only-verifier-contract/v1');
  assert.equal(verifiedEnv.data.accepted, true);
  assert.equal(verifiedEnv.data.status, 'accepted');
  assert.equal(verifiedEnv.data.code, 'OK');
  assert.ok(verifiedEnv.data.evidence && verifiedEnv.data.verifier_status && verifiedEnv.data.resource_budget && verifiedEnv.data.input);
  for (const badKey of ['bundle', 'signature_profile', 'run_id', 'scope_match', 'verified_offline']) {
    assert.equal(badKey in verifiedEnv.data, false, `Must not fabricate ${badKey} key`);
  }

  strictBtn.click();
  assert.equal(strictBtn.getAttribute('aria-pressed'), 'true');
  assert.equal(proofSig.textContent, 'ML-DSA-87 (Strict)');
  const strictEnv = JSON.parse(proofJson.textContent);
  assert.equal(strictEnv.schema, 'ordinality.cli.v1');
  assert.equal(strictEnv.ok, true);
  assert.equal(strictEnv.data.contract, 'pqvcs/read-only-verifier-contract/v1');
  assert.notEqual(strictEnv.data.proof_digest, verifiedEnv.data.proof_digest);
  assert.equal('signature_profile' in strictEnv.data, false);

  const proofChanged = doc.getElementById('wf-proof-changed');
  const proofValidBtn = doc.getElementById('wf-proof-valid');
  const compositeBtn = doc.getElementById('wf-profile-composite');

  // Switching to Tamper digest enters pending state and clears prior verdict/JSON
  proofTamperBtn.click();
  assert.equal(proofTamperBtn.getAttribute('aria-pressed'), 'true');
  assert.equal(proofValidBtn.getAttribute('aria-pressed'), 'false');
  assert.equal(proofScopeBtn.getAttribute('aria-pressed'), 'false');
  assert.ok(proofCard.classList.contains('is-pending'), 'Tamper mode must start pending');
  assert.ok(!proofCard.classList.contains('is-error'), 'Pending tamper mode must not show error state');
  assert.equal(proofChanged.textContent, 'charts/Sales.tsx');
  assert.match(cliOutput.textContent, /Proof change\.ocp: Pending offline check/);
  assert.ok(cliOutput.querySelector('.cli-pending'), 'Pending tamper Action Log status must use .cli-pending');
  assert.match(lensPanel.textContent, /pending/);
  assert.match(proofIntact.textContent, /Pending offline check/);
  assert.match(proofVerdict.textContent, /Pending offline verification/);
  assert.match(proofJson.textContent, /Pending offline verification/);
  assert.doesNotMatch(proofJson.textContent, /ERR_PCC_DIGEST_MISMATCH|"ok"\s*:/);
  assert.equal(verifyProofBtn.disabled, false, 'Verify button must re-enable in pending tamper mode');
  assert.equal(proofCardVerifyBtn.disabled, false, 'Card verify button must re-enable in pending tamper mode');
  assert.equal(resetProofBtn.hidden, true, 'Sandbox Reset button must hide in pending tamper mode');
  assert.equal(proofCardResetBtn.hidden, true, 'Card Reset button must hide in pending tamper mode');
  assert.equal(verifyProofBtn.textContent, 'Verify change.ocp');
  assert.equal(proofCardVerifyBtn.textContent, 'Verify change.ocp');

  // Switching signature profile while pending updates label only and keeps JSON pending
  compositeBtn.click();
  assert.equal(proofSig.textContent, 'ML-DSA-87 + ECDSA P-384');
  assert.match(proofJson.textContent, /Pending offline verification/);
  strictBtn.click();
  assert.equal(proofSig.textContent, 'ML-DSA-87 (Strict)');
  assert.match(proofJson.textContent, /Pending offline verification/);

  // Clicking #wf-proof-verify in tamper mode preserves tamper, evaluates in one pass, and focuses card Reset
  const beforeTamperVerifyCount = renderCount;
  proofCardVerifyBtn.click();
  assert.equal(renderCount, beforeTamperVerifyCount + 1, 'Card Verify in tamper mode must trigger renderWorkflow() once');
  assert.equal(proofTamperBtn.getAttribute('aria-pressed'), 'true', 'Verify must preserve Tamper digest toggle');
  assert.equal(proofValidBtn.getAttribute('aria-pressed'), 'false', 'Verify must not reset to Valid bundle');
  assert.ok(proofCard.classList.contains('is-error'));
  assert.ok(!proofCard.classList.contains('is-pending'));
  assert.match(cliOutput.textContent, /Proof change\.ocp: Rejected \(ERR_PCC_DIGEST_MISMATCH\)/);
  assert.ok(cliOutput.querySelector('.cli-error'), 'Tamper Action Log proof status must use .cli-error');
  assert.match(lensPanel.textContent, /code: "ERR_PCC_DIGEST_MISMATCH"/);
  assert.equal(proofIntact.textContent, '✗ Tampered (SHA-384 MISMATCH)');
  assert.match(proofVerdict.textContent, /ERR_PCC_DIGEST_MISMATCH/);
  assert.match(proofVerdict.textContent, /proof_refused/);
  assert.equal(verifyProofBtn.disabled, true, 'Verify button must disable after tamper evaluation');
  assert.equal(proofCardVerifyBtn.disabled, true, 'Card verify button must disable after tamper evaluation');
  assert.ok(verifyProofBtn.classList.contains('is-error'));
  assert.ok(proofCardVerifyBtn.classList.contains('is-error'));
  assert.equal(verifyProofBtn.textContent, 'change.ocp Rejected ✗');
  assert.equal(proofCardVerifyBtn.textContent, 'change.ocp Rejected ✗');
  assert.equal(resetProofBtn.hidden, false, 'Sandbox Reset button must reveal after tamper evaluation');
  assert.equal(proofCardResetBtn.hidden, false, 'Card Reset button must reveal after tamper evaluation');
  assert.equal(doc.activeElement, proofCardResetBtn, 'Card Verify in tamper mode must focus Card Reset button');
  const tamperEnv = JSON.parse(proofJson.textContent);
  assert.equal(tamperEnv.schema, 'ordinality.cli.v1');
  assert.equal(tamperEnv.ok, false);
  assert.equal(tamperEnv.error.accepted, false);
  assert.equal(tamperEnv.error.code, 'ERR_PCC_DIGEST_MISMATCH');
  assert.equal(tamperEnv.error.kind, 'proof_refused');
  assert.equal(tamperEnv.error.next_action, 'supply-matching-bytes');

  // Repeated clicks on disabled verify buttons in tamper mode must not re-render
  verifyProofBtn.click();
  proofCardVerifyBtn.click();
  assert.equal(renderCount, beforeTamperVerifyCount + 1, 'Disabled rejected verify buttons must not re-render');

  // Clicking card Reset in tamper mode restores pending state and focuses card Verify button
  proofCardResetBtn.click();
  assert.equal(proofTamperBtn.getAttribute('aria-pressed'), 'true', 'Reset must keep active tamper mode');
  assert.ok(proofCard.classList.contains('is-pending'));
  assert.equal(verifyProofBtn.disabled, false);
  assert.equal(proofCardVerifyBtn.disabled, false);
  assert.ok(!verifyProofBtn.classList.contains('is-error'));
  assert.ok(!proofCardVerifyBtn.classList.contains('is-error'));
  assert.equal(resetProofBtn.hidden, true);
  assert.equal(proofCardResetBtn.hidden, true);
  assert.match(proofJson.textContent, /Pending offline verification/);
  assert.equal(doc.activeElement, proofCardVerifyBtn, 'Card Reset must return focus to Card Verify change.ocp');

  // Switching to Scope mismatch enters pending state with updated Changed file
  proofScopeBtn.click();
  assert.equal(proofScopeBtn.getAttribute('aria-pressed'), 'true');
  assert.ok(proofCard.classList.contains('is-pending'), 'Scope mode must start pending');
  assert.ok(!proofCard.classList.contains('is-error'));
  assert.equal(proofChanged.textContent, 'charts/Sales.tsx, toolbar/Export.tsx');
  assert.match(lensPanel.textContent, /charts\/Sales\.tsx, toolbar\/Export\.tsx/);
  assert.match(proofJson.textContent, /Pending offline verification/);
  assert.equal(verifyProofBtn.disabled, false);
  assert.equal(proofCardVerifyBtn.disabled, false);
  assert.equal(resetProofBtn.hidden, true);
  assert.equal(proofCardResetBtn.hidden, true);

  // Clicking #wf-verify-proof in #demo activates Offline Proofs tab and evaluates Scope mismatch in one pass
  const actionLogTab = doc.getElementById('wf-tab-al');
  actionLogTab.click();
  assert.equal(proofTab.getAttribute('aria-selected'), 'false');
  const beforeScopeVerifyCount = renderCount;
  verifyProofBtn.click();
  assert.equal(renderCount, beforeScopeVerifyCount + 1, 'Sandbox Verify in scope mode must trigger renderWorkflow() once');
  assert.equal(proofTab.getAttribute('aria-selected'), 'true', 'Sandbox Verify must activate Offline Proofs tab');
  assert.equal(lensPanel.hidden, false);
  assert.equal(proofScopeBtn.getAttribute('aria-pressed'), 'true', 'Verify must preserve Scope mismatch toggle');
  assert.ok(proofCard.classList.contains('is-error'));
  assert.match(cliOutput.textContent, /Proof change\.ocp: Rejected \(ERR_ACW_SCOPE\)/);
  assert.ok(cliOutput.querySelector('.cli-error'), 'Scope Action Log proof status must use .cli-error');
  assert.match(lensPanel.textContent, /code: "ERR_ACW_SCOPE"/);
  assert.match(proofVerdict.textContent, /ERR_ACW_SCOPE/);
  assert.match(proofVerdict.textContent, /proof_refused/);
  assert.equal(verifyProofBtn.disabled, true);
  assert.equal(proofCardVerifyBtn.disabled, true);
  assert.equal(verifyProofBtn.textContent, 'change.ocp Rejected ✗');
  assert.equal(proofCardVerifyBtn.textContent, 'change.ocp Rejected ✗');
  assert.equal(resetProofBtn.hidden, false);
  assert.equal(proofCardResetBtn.hidden, false);
  assert.equal(doc.activeElement, resetProofBtn, 'Sandbox Verify in scope mode must focus Sandbox Reset button');
  const scopeEnv = JSON.parse(proofJson.textContent);
  assert.equal(scopeEnv.schema, 'ordinality.cli.v1');
  assert.equal(scopeEnv.ok, false);
  assert.equal(scopeEnv.error.accepted, false);
  assert.equal(scopeEnv.error.code, 'ERR_ACW_SCOPE');
  assert.equal(scopeEnv.error.kind, 'proof_refused');
  assert.equal(scopeEnv.error.rule, 'canonical-path-coverage');
  assert.ok(Array.isArray(scopeEnv.error.expected_scope));
  assert.equal(scopeEnv.error.path, 'toolbar/Export.tsx');
  assert.equal(scopeEnv.error.next_action, 'narrow-change-or-reissue');

  // Clicking sandbox Reset restores pending state in scope mode and returns focus to sandbox Verify
  resetProofBtn.click();
  assert.equal(proofScopeBtn.getAttribute('aria-pressed'), 'true');
  assert.equal(verifyProofBtn.disabled, false);
  assert.equal(proofCardVerifyBtn.disabled, false);
  assert.equal(resetProofBtn.hidden, true);
  assert.equal(proofCardResetBtn.hidden, true);
  assert.equal(doc.activeElement, verifyProofBtn, 'Sandbox Reset must return focus to Sandbox Verify change.ocp');

  // Switching back to Valid bundle and clicking #wf-proof-verify verifies in one pass and focuses card Reset
  proofValidBtn.click();
  assert.equal(proofValidBtn.getAttribute('aria-pressed'), 'true');
  assert.ok(proofCard.classList.contains('is-pending'));
  const beforeCardVerifyCount = renderCount;
  proofCardVerifyBtn.click();
  assert.equal(renderCount, beforeCardVerifyCount + 1, 'Card Verify change.ocp must trigger renderWorkflow() exactly once');
  assert.match(cliOutput.textContent, /Proof change\.ocp: Verified/);
  assert.ok(cliOutput.querySelector('.cli-ok'));
  assert.match(lensPanel.textContent, /code: "OK"/);
  assert.equal(proofIntact.textContent, '✓ Intact (SHA-384 PASS)');
  assert.match(proofVerdict.textContent, /Verified/);
  assert.equal(verifyProofBtn.disabled, true);
  assert.equal(proofCardVerifyBtn.disabled, true);
  assert.equal(doc.activeElement, proofCardResetBtn, 'Card Verify change.ocp must focus Card Reset button');
  assert.equal(verifyProofBtn.textContent, 'change.ocp Verified ✓');
  assert.equal(proofCardVerifyBtn.textContent, 'change.ocp Verified ✓');

  // Clicking card Reset restores pending state and focuses card Verify button
  proofCardResetBtn.click();
  assert.equal(proofCardVerifyBtn.disabled, false);
  assert.equal(proofCardResetBtn.hidden, true);
  assert.equal(doc.activeElement, proofCardVerifyBtn, 'Card Reset must return focus to Card Verify change.ocp');
}
