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

  function dispatchWaveLandMutation(waveNum, candidateIds, base) {
    var mutation =
      global.OrdShellBus &&
      global.OrdShellBus.store &&
      typeof global.OrdShellBus.store.dispatchWorkspaceMutation === 'function'
        ? global.OrdShellBus.store.dispatchWorkspaceMutation({
            sourceView: 'rehearsal-matrix',
            sourceLabel: 'Rehearsal Matrix',
            bumpRev: true,
            opType: 'wave_merge',
            title: 'Wave ' + waveNum + ' Landed',
            paths: ['.ord/rehearsal-plan.json', 'src/auth/token.rs'],
            summary: function (rev) {
              return 'Landed Wave ' + waveNum + ' (' + candidateIds.join(', ') + ') onto ' + base + ' (' + rev + ').';
            },
            summaryHtml: function (rev) {
              return (
                '<span class="actor-human">Rehearsal Matrix</span> landed Wave ' +
                waveNum +
                ' (<span class="summary-mono">' +
                escapeHtml(candidateIds.join(', ')) +
                '</span>) onto <span class="summary-mono">' +
                escapeHtml(base) +
                '</span> (<span class="summary-mono">' +
                escapeHtml(rev) +
                '</span>)'
              );
            },
            opDescription: 'merge wave ' + waveNum + ' (' + candidateIds.join(', ') + ') onto ' + base
          })
        : null;
    return (mutation && mutation.revId) || '#4092';
  }

  function executeWaveMerge(reh, targetWave, waveNum, base, isDryRun, strictDrift) {
    var candidateIds = targetWave.candidates.map(function (c) { return c.id; });
    var newRev = null;
    if (!isDryRun) {
      targetWave.status = 'landed';
      targetWave.candidates.forEach(function (wc) {
        wc.state = 'landed';
        var cand = reh.candidates.find(function (c) { return c.id === wc.id; });
        if (cand) cand.state = 'landed';
      });
      newRev = dispatchWaveLandMutation(waveNum, candidateIds, base);
    }
    var candidateSet = {};
    candidateIds.forEach(function (id) { candidateSet[id] = true; });
    var conflictPaths = [];
    var autoResolvedPaths = [];
    Object.keys(reh.pairMatrix || {}).forEach(function (key) {
      var pair = reh.pairMatrix[key];
      if (!pair || (!candidateSet[pair.a] && !candidateSet[pair.b])) return;
      if (pair.class === 'conflict' && targetWave.conflicts > 0) {
        var paths = Array.isArray(pair.conflicts) && pair.conflicts.length > 0
          ? pair.conflicts.map(function (c) { return c.path; }).filter(Boolean)
          : (pair.shared_paths || []);
        paths.forEach(function (p) { if (conflictPaths.indexOf(p) === -1) conflictPaths.push(p); });
      } else if (pair.class === 'clean_overlap') {
        (pair.shared_paths || []).forEach(function (p) { if (autoResolvedPaths.indexOf(p) === -1) autoResolvedPaths.push(p); });
      }
    });
    var conflictsArr = targetWave.conflicts > 0
      ? [{ revision: candidateIds[0] || ('wave-' + waveNum), paths: conflictPaths.length > 0 ? conflictPaths : ['src/auth/token.rs'] }]
      : [];
    var mergeInput = {
      dry_run: Boolean(isDryRun),
      up_to_date: false,
      summary: (isDryRun ? 'would merge' : 'merged') + ' wave ' + waveNum + ' (' + candidateIds.join(', ') + ') onto ' + base,
      conflicts: conflictsArr,
      auto_resolved: autoResolvedPaths
    };
    if (isDryRun) {
      mergeInput.working_copy_changes = autoResolvedPaths.map(function (p) { return { action: 'restore', path: p }; });
    } else {
      mergeInput.op_id = 'op_merge_wave_' + waveNum;
      mergeInput.working_copy = newRev || ('ord-change-wave-' + waveNum);
      mergeInput.created_revisions = [mergeInput.working_copy];
    }
    var msg = isDryRun
      ? 'Dry-run checked Wave ' + waveNum + ' (' + candidateIds.join(', ') + ')' +
        (strictDrift ? ' with strict drift check' : '') + ' — 0 objects written.'
      : 'Landed Wave ' + waveNum + ' (' + candidateIds.join(', ') + ') onto ' + base + ' (' + newRev + ').';
    return { payload: global.OrdCliEnvelope.buildMerge(mergeInput), msg: msg };
  }

  /* 1. Rehearsal Matrix: Synthesize Plan (`ord rehearse plan`) & Wave Landing (`ord merge --from-rehearsal plan.json --wave 1`) */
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

    function pairStatus(reh, idA, idB) {
      if (!reh || !reh.pairMatrix) return null;
      return reh.pairMatrix[idA + '|' + idB] || reh.pairMatrix[idB + '|' + idA] || null;
    }

    function buildWaves(reh) {
      var active = reh.candidates.filter(function (c) {
        return c.availability === 'available' && c.selected;
      });
      var ordered = active.slice().sort(function (a, c) {
        return (a.overlayMib || 0) - (c.overlayMib || 0);
      });
      var cleanMembers = [];
      var blockedMembers = [];
      ordered.forEach(function (cand) {
        var conflictCount = 0;
        cleanMembers.forEach(function (member) {
          var pair = pairStatus(reh, member.id, cand.id);
          if (pair && pair.class === 'conflict') {
            conflictCount += (pair.conflicts && pair.conflicts.length) || 1;
          }
        });
        if (conflictCount > 0) {
          blockedMembers.push({ candidate: cand, conflicts: conflictCount });
        } else {
          cleanMembers.push(cand);
        }
      });

      var waves = [];
      if (cleanMembers.length > 0) {
        waves.push({
          wave: 1,
          candidates: cleanMembers.map(function (c) {
            return { id: c.id, name: c.name, state: c.state };
          }),
          conflicts: 0,
          status: cleanMembers.every(function (c) { return c.state === 'landed'; }) ? 'landed' : 'clean'
        });
      }
      blockedMembers.forEach(function (entry) {
        waves.push({
          wave: waves.length + 1,
          candidates: [{ id: entry.candidate.id, name: entry.candidate.name, state: entry.candidate.state }],
          conflicts: entry.conflicts,
          status: 'blocked'
        });
      });
      return waves;
    }

    function renderPlanPreview(st) {
      var b = bridge();
      var reh = st && st.data && st.data.rehearsal;
      var waves = st && st.rehearsalWaves;
      if (!reh || !Array.isArray(waves) || waves.length === 0) return;
      var base = reh.base || 'main';
      var strictDrift = Boolean(st.rehearsalStrictDrift);
      var planPath = '.ord/rehearsal-plan.json';

      var preserve = function (fn) {
        if (global.OrdFocusManager && typeof global.OrdFocusManager.preserveFocus === 'function') {
          global.OrdFocusManager.preserveFocus(planBox, fn, {
            getKey: function (el) {
              if (!el || !el.getAttribute) return null;
              return el.id ||
                el.getAttribute('data-rehearsal-wave-dry-run') ||
                el.getAttribute('data-rehearsal-wave-land') ||
                el.getAttribute('data-rehearsal-wave-resolve');
            }
          });
        } else {
          fn();
        }
      };

      planBox.hidden = false;
      preserve(function () {
        planBox.innerHTML =
          '<div class="card-header p-0 border-b-0">' +
            '<h3 class="section-label">MERGE PLAN (' + waves.length + (waves.length === 1 ? ' wave' : ' waves') + ')</h3>' +
            '<span class="code-chip">' + escapeHtml(['ord rehearse plan', '--base', base].join(' ')) + '</span>' +
          '</div>' +
          '<div class="rehearsal-plan-toolbar">' +
            '<label class="rehearsal-strict-label">' +
              '<input type="checkbox" id="rehearsal-strict-drift-toggle"' + (strictDrift ? ' checked' : '') + '>' +
              '<span>Strict Drift (<code class="mono">--strict-all-candidates</code>)</span>' +
            '</label>' +
            '<span class="code-chip">' + escapeHtml(planPath) + '</span>' +
          '</div>' +
          '<ol class="rehearsal-plan-steps">' +
            waves.map(function (w) {
              var members = w.candidates.map(function (c) { return c.id + ' ' + c.name; }).join(', ');
              var isBlocked = w.conflicts > 0;
              var isLanded = w.status === 'landed';
              var badge = isBlocked
                ? '<span class="badge badge-danger">Blocked · ' + w.conflicts + (w.conflicts === 1 ? ' conflict' : ' conflicts') + '</span>'
                : isLanded
                  ? '<span class="badge badge-accent">landed</span>'
                  : '<span class="badge badge-ok">clean</span>';
              var landLabel = isLanded ? 'Wave ' + w.wave + ' Landed' : 'Land Wave ' + w.wave;
              var resolveBtnHtml = isBlocked
                ? '<button type="button" class="btn btn-xs" data-rehearsal-wave-resolve="' + w.wave + '">Open in Conflict Resolver</button>'
                : '';
              return (
                '<li class="rehearsal-wave-row" data-rehearsal-wave="' + w.wave + '">' +
                  '<div class="rehearsal-wave-meta">' +
                    '<span class="mono"><strong>Wave ' + w.wave + ':</strong> ' + escapeHtml(members) + '</span>' +
                    badge +
                  '</div>' +
                  '<div class="rehearsal-wave-actions">' +
                    '<button type="button" class="btn btn-xs" data-rehearsal-wave-dry-run="' + w.wave + '">Dry Run</button>' +
                    '<button type="button" class="btn btn-xs btn-primary" data-rehearsal-wave-land="' + w.wave + '"' +
                      (isBlocked || isLanded ? ' disabled' : '') +
                      (isBlocked ? ' title="Resolve wave conflicts before landing"' : '') +
                    '>' + escapeHtml(landLabel) + '</button>' +
                    resolveBtnHtml +
                  '</div>' +
                '</li>'
              );
            }).join('') +
          '</ol>';

        var strictCb = document.getElementById('rehearsal-strict-drift-toggle');
        if (strictCb) {
          strictCb.addEventListener('change', function () {
            st.rehearsalStrictDrift = Boolean(strictCb.checked);
            announce(
              st.rehearsalStrictDrift
                ? 'Enabled Strict Drift verification (--strict-all-candidates).'
                : 'Disabled Strict Drift verification.'
            );
          });
        }

        function runWaveMerge(waveNum, isDryRun) {
          var targetWave = waves.find(function (w) { return w.wave === waveNum; });
          if (!targetWave) return;
          if (!isDryRun && (targetWave.conflicts > 0 || targetWave.status === 'landed')) return;
          var parts = ['$ ord merge', '--from-rehearsal', planPath, '--wave', String(waveNum)];
          if (st.rehearsalStrictDrift) parts.push('--strict-all-candidates');
          if (isDryRun) parts.push('--dry-run');
          parts.push('--json');
          var cmd = parts.join(' ');
          var result = executeWaveMerge(reh, targetWave, waveNum, base, isDryRun, st.rehearsalStrictDrift);
          st.rehearsalLastCmd = cmd;
          st.rehearsalLastJson = result.payload;
          feedbackEl.textContent = result.msg;
          logCli(cmd, result.payload);
          announce(result.msg);
          if (typeof b.renderRehearsalMatrix === 'function') b.renderRehearsalMatrix();
          renderPlanPreview(st);
        }

        planBox.querySelectorAll('[data-rehearsal-wave-dry-run]').forEach(function (btn) {
          btn.addEventListener('click', function () {
            runWaveMerge(parseInt(btn.getAttribute('data-rehearsal-wave-dry-run'), 10), true);
          });
        });

        planBox.querySelectorAll('[data-rehearsal-wave-land]').forEach(function (btn) {
          btn.addEventListener('click', function () {
            runWaveMerge(parseInt(btn.getAttribute('data-rehearsal-wave-land'), 10), false);
          });
        });

        planBox.querySelectorAll('[data-rehearsal-wave-resolve]').forEach(function (btn) {
          btn.addEventListener('click', function () {
            var resolverBtn = document.getElementById('rehearsal-open-resolver-btn');
            if (resolverBtn) resolverBtn.click();
          });
        });
      });
    }

    planBtn.addEventListener('click', function () {
      var b = bridge();
      var st = typeof b.getState === 'function' ? b.getState() : null;
      var reh = st && st.data && st.data.rehearsal;
      if (!reh) return;
      var base = reh.base || 'main';
      var waves = buildWaves(reh);
      st.rehearsalWaves = waves;
      var cmd = ['$ ord rehearse plan', '--base', base, '--json'].join(' ');
      var basePin = (reh.bases && (reh.bases[base] || reh.bases.main)) || { head: 'sha384:0123456789abcdef', tree: 'sha384:fedcba9876543210' };
      var ordered = reh.candidates.filter(function (c) { return c.availability === 'available' && c.selected && c.state !== 'conflicts-with-base'; }).slice().sort(function (a, c) { return (a.overlayMib || 0) - (c.overlayMib || 0); });
      var indexById = {};
      var planCandidates = ordered.map(function (c, idx) {
        indexById[c.id] = idx;
        return { index: idx, source: c.source, name: c.id + ' ' + c.name, head: c.head, availability: c.availability, state: 'rehearsed', reason: null, conflicts: [] };
      });
      var excluded = reh.candidates.filter(function (c) { return c.availability !== 'available' || c.state === 'conflicts-with-base'; }).map(function (c) {
        var idx = planCandidates.length;
        var stLabel = c.state === 'conflicts-with-base' ? 'conflicts-with-base' : 'unavailable';
        planCandidates.push({ index: idx, source: c.source, name: c.id + ' ' + c.name, head: c.head || null, availability: c.availability || 'unavailable', state: stLabel, reason: c.reason || null, conflicts: [] });
        return { index: idx, state: stLabel, reason: c.reason || null };
      });
      var planPairs = [];
      for (var pi = 0; pi < ordered.length; pi++) {
        for (var pj = pi + 1; pj < ordered.length; pj++) {
          var pe = pairStatus(reh, ordered[pi].id, ordered[pj].id) || { class: 'clean-disjoint', shared_paths: [], conflicts: [], error: null };
          planPairs.push({ a: pi, b: pj, class: String(pe.class || 'clean-disjoint').replace(/_/g, '-'), shared_paths: pe.shared_paths || [], conflicts: (pe.conflicts || []).map(function (x) { return { path: x.path, kind: x.kind }; }), error: pe.error || null });
        }
      }
      var waveRows = waves.map(function (w) {
        return { wave: w.wave, members: w.candidates.map(function (c) { return { index: indexById[c.id] !== undefined ? indexById[c.id] : 0, explanation: w.wave === 1 ? 'wave 1: no real conflicts' : 'wave ' + w.wave + ': conflicts with earlier wave' }; }), verified: w.conflicts === 0, tree: w.conflicts === 0 ? basePin.tree : null };
      });
      var hasOverlap = planPairs.some(function (p) { return p.shared_paths.length > 0; });
      var payload = global.OrdCliEnvelope.buildRehearsePlan({
        base: basePin, overlay_cap_bytes: Math.round((reh.overlayCapMib || 64) * 1024 * 1024), candidates: planCandidates, pairs: planPairs,
        waves: { rule: 'deterministic-greedy', note: 'The greedy wave rule is deterministic, not globally optimal.', real_conflict_waves: waveRows.length, file_overlap_waves: hasOverlap ? Math.max(waveRows.length, 2) : waveRows.length, waves: waveRows, splits: [], excluded: excluded }
      });

      st.rehearsalLastCmd = cmd;
      st.rehearsalLastJson = payload;

      renderPlanPreview(st);

      var msg = 'Synthesized ' + waves.length + '-wave merge plan onto ' + base + ' via ord rehearse plan.';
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
      '<div class="action-row-end mt-0">' +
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

  function buildRehearsalWavesFromData(reh) {
    if (!reh || !Array.isArray(reh.candidates)) return [];
    var pairStatus = function (idA, idB) {
      if (!reh.pairMatrix) return null;
      return reh.pairMatrix[idA + '|' + idB] || reh.pairMatrix[idB + '|' + idA] || null;
    };
    var active = reh.candidates.filter(function (c) {
      return c.availability === 'available' && c.selected;
    });
    var ordered = active.slice().sort(function (a, c) {
      return (a.overlayMib || 0) - (c.overlayMib || 0);
    });
    var cleanMembers = [];
    var blockedMembers = [];
    ordered.forEach(function (cand) {
      var conflictCount = 0;
      cleanMembers.forEach(function (member) {
        var pair = pairStatus(member.id, cand.id);
        if (pair && pair.class === 'conflict') {
          conflictCount += (pair.conflicts && pair.conflicts.length) || 1;
        }
      });
      if (conflictCount > 0) {
        blockedMembers.push({ candidate: cand, conflicts: conflictCount });
      } else {
        cleanMembers.push(cand);
      }
    });
    var waves = [];
    if (cleanMembers.length > 0) {
      waves.push({
        wave: 1,
        candidates: cleanMembers.map(function (c) {
          return { id: c.id, name: c.name, state: c.state };
        }),
        conflicts: 0,
        status: cleanMembers.every(function (c) { return c.state === 'landed'; }) ? 'landed' : 'clean'
      });
    }
    blockedMembers.forEach(function (entry) {
      waves.push({
        wave: waves.length + 1,
        candidates: [{ id: entry.candidate.id, name: entry.candidate.name, state: entry.candidate.state }],
        conflicts: entry.conflicts,
        status: 'blocked'
      });
    });
    return waves;
  }

  function registerExtensionAdapters() {
    if (!global.OrdCommandRouter || typeof global.OrdCommandRouter.registerAdapter !== 'function') return;

    function readFlag(args, flag) {
      for (var i = 0; i < args.length; i += 1) {
        if (args[i] === flag && i + 1 < args.length) return args[i + 1];
        if (args[i].indexOf(flag + '=') === 0) return args[i].slice(flag.length + 1);
      }
      return null;
    }

    global.OrdCommandRouter.registerAdapter('rehearsal-merge', {
      label: 'Rehearsal Matrix',
      view: 'rehearsal-matrix',
      verbs: ['merge'],
      help: [
        'ord merge --from-rehearsal .ord/rehearsal-plan.json --wave 1 [--dry-run] [--strict-all-candidates]'
      ],
      suggestions: [
        { cmd: 'ord merge --from-rehearsal .ord/rehearsal-plan.json --wave 1', label: 'Rehearsal Matrix', view: 'rehearsal-matrix' },
        { cmd: 'ord merge --from-rehearsal .ord/rehearsal-plan.json --wave 1 --dry-run', label: 'Rehearsal Matrix', view: 'rehearsal-matrix' }
      ],
      execute: function (parsed) {
        var b = bridge();
        var st = typeof b.getState === 'function' ? b.getState() : null;
        var reh = st && st.data && st.data.rehearsal;
        var args = parsed.args || [];
        var planPath = readFlag(args, '--from-rehearsal') || '.ord/rehearsal-plan.json';
        var waveArg = readFlag(args, '--wave');
        var waveNum = waveArg ? parseInt(waveArg, 10) : 1;
        var isDryRun = args.indexOf('--dry-run') !== -1;
        var strictDrift = args.indexOf('--strict-all-candidates') !== -1 || Boolean(st && st.rehearsalStrictDrift);

        if (!reh) {
          return { output: 'error: rehearsal fixture unavailable.', exitCode: 1, isError: true };
        }
        if (isNaN(waveNum) || waveNum < 1) {
          var badWave = 'error: invalid --wave value "' + waveArg + '".';
          return { output: badWave, exitCode: 1, announcement: badWave, isError: true };
        }
        if (!Array.isArray(st.rehearsalWaves) || st.rehearsalWaves.length === 0) {
          st.rehearsalWaves = buildRehearsalWavesFromData(reh);
        }
        var targetWave = st.rehearsalWaves.find(function (w) { return w.wave === waveNum; });
        if (!targetWave) {
          var noWave = 'error: wave ' + waveNum + ' not found in ' + planPath + '.';
          return { output: noWave, exitCode: 1, announcement: noWave, isError: true };
        }
        if (!isDryRun && targetWave.conflicts > 0) {
          var blockedMsg = 'error: Wave ' + waveNum + ' has ' + targetWave.conflicts + ' unresolved conflict(s); resolve before landing.';
          return { output: blockedMsg, exitCode: 1, announcement: blockedMsg, isError: true };
        }

        var base = reh.base || 'main';
        var result = executeWaveMerge(reh, targetWave, waveNum, base, isDryRun, strictDrift);
        st.rehearsalLastCmd = parsed.displayCmd;
        st.rehearsalLastJson = result.payload;

        var feedbackEl = document.getElementById('rehearsal-feedback');
        if (feedbackEl) feedbackEl.textContent = result.msg;
        if (typeof b.renderRehearsalMatrix === 'function') b.renderRehearsalMatrix();
        return {
          output: result.payload,
          exitCode: 0,
          announcement: result.msg,
          isError: false
        };
      }
    });

    global.OrdCommandRouter.registerAdapter('git-colocate', {
      label: 'Git Bridge',
      view: 'git-bridge',
      routes: [{ verb: 'git', subcommand: 'colocate' }],
      help: ['ord git colocate --json'],
      suggestions: [
        { cmd: 'ord git colocate --json', label: 'Git Bridge', view: 'git-bridge' }
      ],
      execute: function (parsed) {
        var b = bridge();
        var st = typeof b.getState === 'function' ? b.getState() : null;
        var repoName = (st && st.data && st.data.repo && st.data.repo.name) || 'my-team/app-repo';
        var out =
          'Colocated .ord/ alongside .git/ in ' + repoName + '.\n' +
          '~ HEAD mapped -> refs/ord/heads/main (0 conflicts, local-first)';
        var dryCmd = document.getElementById('dry-run-cmd');
        var dryOut = document.getElementById('dry-run-output');
        var fb = document.getElementById('sync-rail-feedback');
        var badge = document.getElementById('bridge-colocation-badge');
        if (dryCmd) dryCmd.textContent = parsed.displayCmd;
        if (dryOut) dryOut.textContent = out;
        if (badge) badge.textContent = 'colocated';
        if (fb) fb.innerHTML = 'Verified colocation for <code class="mono">' + escapeHtml(repoName) + '</code> via <code class="mono">ord git colocate</code>';
        var payload =
          global.OrdCliEnvelope && typeof global.OrdCliEnvelope.buildGitColocate === 'function'
            ? global.OrdCliEnvelope.buildGitColocate({ already_colocated: true, colocated: true })
            : out;
        return {
          output: payload,
          exitCode: 0,
          announcement: 'Verified Git colocation for ' + repoName + ' via ord git colocate.',
          isError: false
        };
      }
    });
  }

  function initAll() {
    initRehearsalPlan();
    initProofCreate();
    initGitColocate();
    initSettingsCliControls();
    registerExtensionAdapters();
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', initAll);
  } else {
    initAll();
  }

  global.OrdWorkbenchExtensions = { initAll: initAll };
})(window);
