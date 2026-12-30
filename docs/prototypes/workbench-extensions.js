/* Interactive CLI workflow extensions across Rehearsal Matrix, Offline Proofs,
 * Git Bridge, and Settings Popover:
 * - `ord rehearse plan` in #view-rehearsal-matrix
 * - `ord proof create` in #view-offline-proofs
 * - `ord git colocate` in #view-git-bridge
 * - `ord who`, `ord version`, and `ord init` in #settings-popover
 */
(function (global) {
  'use strict';

  function escapeHtml(str) {
    return String(str)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }

  function escapeAttrValue(value) {
    return String(value).replace(/\\/g, '\\\\').replace(/"/g, '\\"');
  }

  function moveFocusSafely(candidates, options) {
    if (global.OrdFocusManager && typeof global.OrdFocusManager.moveFocusSafely === 'function') {
      return global.OrdFocusManager.moveFocusSafely(candidates, options);
    }
    var list = Array.isArray(candidates) ? candidates : [candidates];
    for (var i = 0; i < list.length; i += 1) {
      var target = list[i];
      if (target && typeof target.focus === 'function') {
        target.focus();
        return target;
      }
    }
    return null;
  }

  function syncOverlay(id, isOpen, entry) {
    if (!global.OrdAriaState) return;
    if (typeof global.OrdAriaState.syncOverlay === 'function') {
      global.OrdAriaState.syncOverlay(id, isOpen, entry);
    } else if (isOpen && typeof global.OrdAriaState.pushOverlay === 'function') {
      global.OrdAriaState.pushOverlay(Object.assign({ id: id }, entry || {}));
    } else if (!isOpen && typeof global.OrdAriaState.removeOverlay === 'function') {
      global.OrdAriaState.removeOverlay(id);
    }
  }

  function bridge() {
    return global.OrdAppBridge || {};
  }

  function logCli(cmd, payload) {
    var b = bridge();
    if (typeof b.appendCliLog === 'function') {
      var out = typeof payload === 'string' ? payload : JSON.stringify(payload, null, 2);
      b.appendCliLog(cmd, out);
    }
  }

  function announce(msg) {
    var b = bridge();
    if (typeof b.announceStatus === 'function') b.announceStatus(msg);
  }

  /* 1. Rehearsal Matrix: Synthesize Plan (`ord rehearse plan`) */
  function initRehearsalPlan() {
    var copyBtn = document.getElementById('rehearsal-copy-cmd-btn');
    var feedbackEl = document.getElementById('rehearsal-feedback');
    if (!copyBtn || document.getElementById('rehearsal-synthesize-plan-btn')) return;

    var planBtn = document.createElement('button');
    planBtn.type = 'button';
    planBtn.className = 'btn btn-sm';
    planBtn.id = 'rehearsal-synthesize-plan-btn';
    planBtn.textContent = 'Synthesize Plan';
    copyBtn.parentNode.insertBefore(planBtn, copyBtn);

    var planBox = document.createElement('div');
    planBox.className = 'rehearsal-plan-box';
    planBox.id = 'rehearsal-plan-preview';
    planBox.hidden = true;
    planBox.setAttribute('role', 'region');
    planBox.setAttribute('aria-label', 'Synthesized merge plan');
    feedbackEl.parentNode.insertBefore(planBox, feedbackEl);

    planBtn.addEventListener('click', function () {
      var b = bridge();
      var st = typeof b.getState === 'function' ? b.getState() : null;
      var reh = st && st.data && st.data.rehearsal;
      if (!reh) return;
      var active = reh.candidates.filter(function (c) {
        return c.availability === 'available' && c.selected;
      });
      var base = reh.base || 'main';
      var ordered = active.slice().sort(function (a, c) {
        return (a.overlayMib || 0) - (c.overlayMib || 0);
      });
      var steps = ordered.map(function (c, idx) {
        var conflicts = 0;
        if (idx > 0 && reh.pairMatrix) {
          var prev = ordered[idx - 1];
          var k1 = prev.id + '|' + c.id;
          var k2 = c.id + '|' + prev.id;
          var pair = reh.pairMatrix[k1] || reh.pairMatrix[k2];
          if (pair && pair.class === 'conflict') {
            conflicts = (pair.conflicts && pair.conflicts.length) || 1;
          }
        }
        return {
          step: idx + 1,
          candidate: c.id,
          name: c.name,
          status: conflicts > 0 ? 'resolve-required' : 'clean',
          conflicts: conflicts
        };
      });

      var cmd = ['$ ord rehearse plan', '--base', base, '--json'].join(' ');
      var basePin = (reh.bases && (reh.bases[base] || reh.bases.main)) || { head: 'sha384:0123456789abcdef', tree: 'sha384:fedcba9876543210' };
      var payload = global.OrdCliEnvelope.buildRehearsePlan({
        base: basePin,
        overlay_cap_bytes: Math.round((reh.overlayCapMib || 64) * 1024 * 1024),
        candidates: ordered.map(function (c, idx) {
          return { index: idx, source: c.source, name: c.id + ' ' + c.name, head: c.head, availability: c.availability, state: 'rehearsed' };
        }),
        pairs: [],
        waves: steps
      });

      st.rehearsalLastCmd = cmd;
      st.rehearsalLastJson = payload;

      planBox.hidden = false;
      planBox.innerHTML =
        '<div class="card-header" style="padding: 0; border-bottom: none;">' +
          '<h3 class="section-label">MERGE PLAN (' + steps.length + ' steps)</h3>' +
          '<span class="code-chip">' + escapeHtml(['ord rehearse plan', '--base', base].join(' ')) + '</span>' +
        '</div>' +
        '<ol class="rehearsal-plan-steps">' +
          steps.map(function (s) {
            var badge = s.conflicts > 0
              ? '<span class="badge badge-danger">' + s.conflicts + ' conflict</span>'
              : '<span class="badge badge-ok">clean</span>';
            return '<li><span class="mono">' + escapeHtml(s.candidate + ' ' + s.name) + '</span> ' + badge + '</li>';
          }).join('') +
        '</ol>';

      var msg = 'Synthesized ' + steps.length + '-step merge plan onto ' + base + ' via ord rehearse plan.';
      feedbackEl.textContent = msg;
      logCli(cmd, payload);
      announce(msg);
      if (typeof b.renderRehearsalMatrix === 'function') b.renderRehearsalMatrix();
    });
  }

  /* 2. Offline Proofs: Create Proof Bundle (`ord proof create`) */
  function initProofCreate() {
    var listEl = document.getElementById('proof-bundles-list');
    if (!listEl || document.getElementById('proof-create-toggle-btn')) return;
    var leftCard = listEl.closest('aside.card');
    var header = leftCard ? leftCard.querySelector('.card-header') : null;
    if (!header) return;

    var btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'btn btn-sm';
    btn.id = 'proof-create-toggle-btn';
    btn.setAttribute('aria-expanded', 'false');
    btn.setAttribute('aria-controls', 'proof-create-form');
    btn.textContent = '+ Create';
    header.appendChild(btn);

    var form = document.createElement('form');
    form.className = 'proof-create-form';
    form.id = 'proof-create-form';
    form.hidden = true;
    form.setAttribute('autocomplete', 'off');
    form.innerHTML =
      '<label class="sr-only" for="proof-create-msg-input">Proof checkpoint message</label>' +
      '<input type="text" class="wc-ref-input" id="proof-create-msg-input" value="checkpoint verified snapshot" placeholder="Proof message">' +
      '<div class="action-row-end" style="margin-top: 0;">' +
        '<button type="button" class="btn btn-xs" id="proof-create-cancel-btn">Cancel</button>' +
        '<button type="submit" class="btn btn-xs btn-primary" id="proof-create-submit-btn">Create .ocp</button>' +
      '</div>';
    listEl.parentNode.insertBefore(form, listEl);

    function setProofFormOpen(isOpen, opts) {
      var shouldOpen = Boolean(isOpen);
      if (!shouldOpen) {
        if (opts && opts.focusTarget) {
          moveFocusSafely(opts.focusTarget);
        } else if ((opts && opts.restoreFocus) || form.contains(document.activeElement)) {
          moveFocusSafely([btn]);
        }
      }
      form.hidden = !shouldOpen;
      btn.setAttribute('aria-expanded', String(shouldOpen));
      syncOverlay('proof-create-form', shouldOpen, {
        panel: form,
        returnFocusEl: btn,
        isOpen: function () {
          return !form.hidden;
        },
        close: function (info) {
          setProofFormOpen(false, {
            restoreFocus: !info || info.restoreFocus !== false,
          });
        },
      });
      if (shouldOpen) {
        var inp = document.getElementById('proof-create-msg-input');
        moveFocusSafely([inp]);
      }
    }

    btn.addEventListener('click', function () {
      setProofFormOpen(form.hidden);
    });

    document.getElementById('proof-create-cancel-btn').addEventListener('click', function () {
      setProofFormOpen(false, { restoreFocus: true });
    });

    form.addEventListener('submit', function (e) {
      e.preventDefault();
      var b = bridge();
      var st = typeof b.getState === 'function' ? b.getState() : null;
      if (!st || !st.data || !Array.isArray(st.data.proofBundles)) return;
      var msgInput = document.getElementById('proof-create-msg-input');
      var msgText = (msgInput && msgInput.value.trim()) || 'checkpoint verified snapshot';
      var seq = st.data.proofBundles.length + 1;
      var bundleId = 'pcc_local_' + String(seq).padStart(2, '0');
      var filePath = '.ord/proofs/' + bundleId + '.ocp';
      var template = st.data.proofBundles[0] || {};
      var newBundle = JSON.parse(JSON.stringify(template));
      newBundle.bundleId = bundleId;
      newBundle.filePath = filePath;
      newBundle.changeId = 'ord-change-409' + seq;
      newBundle.signer = template.signer || 'agent-runner-04';
      newBundle.warrantScope = template.warrantScope || 'src/auth/**';
      newBundle.treeDigest = 'sha384:7a91c4e0b82d...f40' + seq;
      newBundle.parentHash = template.parentHash || '4a91e0c..8f2a';
      newBundle.envelopeBytes = template.envelopeBytes || 4218;
      newBundle.verdict = 'accepted';
      newBundle.message = msgText;
      if (!Array.isArray(newBundle.checks)) newBundle.checks = [];
      st.data.proofBundles.unshift(newBundle);
      st.selectedProofId = bundleId;
      st.proofFaults[bundleId] = { digest: false, signer: false, scope: false, parent: false };
      st.proofScopeInputs[bundleId] = '';
      st.proofDirty[bundleId] = false;

      var cmd = ['$ ord proof create', '-m', '"' + msgText + '"', '--output', filePath, '--json'].join(' ');
      var payload = global.OrdCliEnvelope.buildProofCreate({
        proof_path: filePath,
        proof_digest: newBundle.treeDigest,
        warrant_id: newBundle.acwId || 'acw_4092_8f2a',
        branch: (st.data.repo && st.data.repo.branch) || 'main'
      });
      logCli(cmd, payload);
      var fb = document.getElementById('proof-verify-feedback');
      if (fb) fb.textContent = 'Created offline proof bundle ' + filePath + ' via ord proof create.';
      announce('Created proof bundle ' + bundleId + '.');
      if (typeof b.renderOfflineProofs === 'function') b.renderOfflineProofs();

      var createdProofBtn = listEl.querySelector('[data-proof-id="' + escapeAttrValue(bundleId) + '"]');
      setProofFormOpen(false, { focusTarget: [createdProofBtn, btn] });
    });
  }

  /* 3. Git Bridge: Toggle/Verify Colocation (`ord git colocate`) */
  function initGitColocate() {
    var row = document.querySelector('#view-git-bridge .bridge-clone-pull-row');
    if (!row || document.getElementById('bridge-colocate-btn')) return;

    var btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'btn btn-sm';
    btn.id = 'bridge-colocate-btn';
    btn.textContent = 'ord git colocate';
    row.appendChild(btn);

    btn.addEventListener('click', function () {
      var b = bridge();
      var st = typeof b.getState === 'function' ? b.getState() : null;
      var repoName = (st && st.data && st.data.repo && st.data.repo.name) || 'my-team/app-repo';
      var cmd = '$ ord git colocate --json';
      var out =
        'Colocated .ord/ alongside .git/ in ' + repoName + '.\n' +
        '~ HEAD mapped -> refs/ord/heads/main (0 conflicts, local-first)';
      var dryCmd = document.getElementById('dry-run-cmd');
      var dryOut = document.getElementById('dry-run-output');
      var fb = document.getElementById('sync-rail-feedback');
      var badge = document.getElementById('bridge-colocation-badge');
      if (dryCmd) dryCmd.textContent = cmd;
      if (dryOut) dryOut.textContent = out;
      if (badge) badge.textContent = 'colocated';
      if (fb) fb.innerHTML = 'Verified colocation for <code class="mono">' + escapeHtml(repoName) + '</code> via <code class="mono">ord git colocate</code>';
      logCli(cmd, global.OrdCliEnvelope.buildGitColocate({ already_colocated: true, colocated: true }));
      announce('Verified Git colocation for ' + repoName + ' via ord git colocate.');
    });
  }

  /* 4. Settings Popover: `ord who`, `ord version`, `ord init` */
  function initSettingsCliControls() {
    var popover = document.getElementById('settings-popover');
    if (!popover || document.getElementById('settings-cli-section')) return;
    var actionRow = popover.querySelector('.action-row-end');
    if (!actionRow) return;

    var sec = document.createElement('div');
    sec.className = 'settings-cli-section';
    sec.id = 'settings-cli-section';
    sec.innerHTML =
      '<h3 class="section-label">LOCAL ENVIRONMENT</h3>' +
      '<div class="settings-cli-actions" role="group" aria-label="Local CLI identity and version controls">' +
        '<button type="button" class="btn btn-sm" id="settings-who-btn">Identity (ord who)</button>' +
        '<button type="button" class="btn btn-sm" id="settings-version-btn">Version (ord version)</button>' +
        '<button type="button" class="btn btn-sm" id="settings-init-btn">Init (ord init)</button>' +
      '</div>' +
      '<pre class="settings-cli-output" id="settings-cli-output" hidden></pre>';
    popover.insertBefore(sec, actionRow);

    var outEl = document.getElementById('settings-cli-output');
    function showOut(cmd, payload, msg) {
      var text = typeof payload === 'string' ? payload : JSON.stringify(payload, null, 2);
      if (outEl) {
        outEl.hidden = false;
        outEl.textContent = cmd + '\n' + text;
      }
      logCli(cmd, text);
      announce(msg);
    }

    document.getElementById('settings-who-btn').addEventListener('click', function () {
      showOut(
        '$ ord who --json',
        global.OrdCliEnvelope.buildWho(
          {
            mode: 'key',
            key_id: '7f05f2e8812c4a91d0e8f3b2',
            label: 'dan@local-workstation',
            profile: 'default',
            algorithm: 'id-MLDSA87-ECDSA-P384-SHA512',
            key_store: 'local-keyring',
            agent_run_id: null
          },
          { pretty: true }
        ),
        'Loaded local signer identity via ord who.'
      );
    });

    document.getElementById('settings-version-btn').addEventListener('click', function () {
      showOut(
        '$ ord version --json',
        global.OrdCliEnvelope.buildVersion({ version: '0.1.0-preview', commit: 'local-preview' }, { pretty: true }),
        'Displayed local CLI version via ord version.'
      );
    });

    document.getElementById('settings-init-btn').addEventListener('click', function () {
      showOut(
        '$ ord init --strict --json',
        global.OrdCliEnvelope.buildInit(
          {
            root: '.',
            op_id: 'op_0001_init',
            colocated: true,
            git_colocation: 'active',
            signing_profile: 'strict',
            hash: 'sha384',
            device_key_id: '7f05f2e8812c4a91d0e8f3b2',
            tracked_files: 42
          },
          { pretty: true }
        ),
        'Previewed strict repository initialization via ord init --strict.'
      );
    });
  }

  function initAll() {
    initRehearsalPlan();
    initProofCreate();
    initGitColocate();
    initSettingsCliControls();
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', initAll);
  } else {
    initAll();
  }

  global.OrdWorkbenchExtensions = { initAll: initAll };
})(window);
