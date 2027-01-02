/* View 3: Offline Proofs — Air-gapped .ordb History Bundles event bindings */
(function () {
  'use strict';

  function bind(ctx, api) {
    var appendCliLog = ctx.appendCliLog;
    var announceStatus = ctx.announceStatus;
    var copyValueText = ctx.copyValueText;
    var ev = api.ev;
    var renderOrdbMode = api.renderOrdbMode;
    var syncOfflineProofsModeDom = api.syncOfflineProofsModeDom;
    var updateOrdbCreatePreview = api.updateOrdbCreatePreview;
    var renderOfflineProofs = api.renderOfflineProofs;

    ['proof-mode-ocp-btn', 'proof-mode-ordb-btn'].forEach(function (id) {
      var btn = document.getElementById(id);
      if (!btn) return;
      btn.addEventListener('click', function () {
        var state = ctx.getState();
        var nextMode = btn.getAttribute('data-proof-mode') === 'ordb' ? 'ordb' : 'ocp';
        state.offlineProofsMode = nextMode;
        syncOfflineProofsModeDom();
        if (nextMode === 'ordb') {
          renderOrdbMode();
          announceStatus('Switched Offline Proofs to History Bundles (.ordb) mode.');
        } else {
          renderOfflineProofs();
          announceStatus('Switched Offline Proofs to Change Proofs (.ocp) mode.');
        }
      });
    });

    var ordbCreateToggle = document.getElementById('ordb-create-toggle-btn');
    if (ordbCreateToggle) {
      ordbCreateToggle.addEventListener('click', function () {
        var state = ctx.getState();
        state.ordbCreateOpen = !state.ordbCreateOpen;
        renderOrdbMode();
        if (state.ordbCreateOpen) {
          var revInput = document.getElementById('ordb-create-revset');
          if (revInput) revInput.focus();
        }
      });
    }

    var ordbCreateCancel = document.getElementById('ordb-create-cancel-btn');
    if (ordbCreateCancel) {
      ordbCreateCancel.addEventListener('click', function () {
        var state = ctx.getState();
        state.ordbCreateOpen = false;
        renderOrdbMode();
      });
    }

    ['ordb-create-revset', 'ordb-create-output', 'ordb-create-no-refs', 'ordb-create-no-tags'].forEach(function (id) {
      var el = document.getElementById(id);
      if (!el) return;
      el.addEventListener(el.type === 'checkbox' ? 'change' : 'input', function () {
        updateOrdbCreatePreview();
      });
    });

    var ordbCreateForm = document.getElementById('ordb-create-panel');
    if (ordbCreateForm) {
      ordbCreateForm.addEventListener('submit', function (e) {
        e.preventDefault();
        var state = ctx.getState();
        var revsetEl = document.getElementById('ordb-create-revset');
        var outputEl = document.getElementById('ordb-create-output');
        var noRefsEl = document.getElementById('ordb-create-no-refs');
        var noTagsEl = document.getElementById('ordb-create-no-tags');
        var revset = String((revsetEl && revsetEl.value) || 'main..feature').trim() || 'main..feature';
        var rawOut = String((outputEl && outputEl.value) || 'handoff-v2.5.ordb').trim() || 'handoff-v2.5.ordb';
        var outputName = rawOut.endsWith('.ordb') ? rawOut : rawOut + '.ordb';
        var noRefs = Boolean(noRefsEl && noRefsEl.checked);
        var noTags = Boolean(noTagsEl && noTagsEl.checked);
        var cmd = ev.buildOrdbCreateCommand({ revset: revset, output: outputName, noRefs: noRefs, noTags: noTags });
        var tipBranch = revset.indexOf('..') !== -1 ? revset.split('..').pop() || 'feature' : 'feature';
        var newTip = 'ord-chg-' + Math.random().toString(16).slice(2, 8);
        var newBundle = {
          bundleId: outputName,
          filePath: outputName,
          version: 'ordinality-bundle/v2',
          hash: 'sha384',
          profile: 'mldsa87-strict',
          sourceRepository: '9a40f1c8e2b74d3a1c92f8015a3b6e2d',
          revset: revset,
          digest: 'sha384:' + Math.random().toString(16).slice(2, 10) + 'c0f8a3d4e177c20b9f4e1a8d',
          exporterKeyId: '8a1f4c09e2d3b7714c90a1e2f3045b6c',
          exporterLabel: 'dev-laptop-01',
          signingTime: Math.floor(Date.now() / 1000),
          revisions: 2,
          objects: 8,
          operations: 2,
          bases: ['ord-chg-8e10c7'],
          tips: [newTip],
          branches: noRefs ? [] : [{ name: tipBranch, target: newTip }],
          tags: noRefs || noTags
            ? []
            : [
                {
                  name: 'handoff-' + tipBranch.replace(/[^a-zA-Z0-9._-]/g, '-'),
                  target: newTip,
                  kind: 'signed',
                  tagObject: 'ord-tag-77a1b2',
                  signerKeyId: '8a1f4c09e2d3b7714c90a1e2f3045b6c',
                  signerLabel: 'dev-laptop-01'
                }
              ],
          signers: [
            {
              keyId: '8a1f4c09e2d3b7714c90a1e2f3045b6c',
              role: 'exporter',
              agentRun: null,
              delegator: null,
              label: 'dev-laptop-01',
              trusted: true,
              revoked: false,
              revocationReason: null
            },
            {
              keyId: '8a1f4c09e2d3b7714c90a1e2f3045b6c',
              role: 'device',
              agentRun: null,
              delegator: null,
              label: 'dev-laptop-01',
              trusted: true,
              revoked: false,
              revocationReason: null
            }
          ],
          defaultPrefix: 'incoming/',
          defaultBranch: ''
        };
        var list = ev.getHistoryBundles();
        var existingIdx = list.findIndex(function (b) { return b.bundleId === outputName; });
        if (existingIdx !== -1) {
          list[existingIdx] = newBundle;
        } else {
          list.unshift(newBundle);
        }
        state.selectedOrdbId = outputName;
        state.ordbCreateOpen = false;
        var outMsg = 'Created signed bundle ' + outputName + ' from revset ' + revset + ' (ordinality-bundle/v2).';
        appendCliLog('$ ' + cmd, outMsg, 0);
        announceStatus(outMsg);
        var fb = document.getElementById('ordb-action-feedback');
        if (fb) fb.textContent = outMsg;
        renderOrdbMode();
      });
    }

    document.querySelectorAll('#proof-ordb-center .ordb-flag-btn').forEach(function (btn) {
      btn.addEventListener('click', function () {
        var bundle = ev.getSelectedOrdbBundle();
        if (!bundle) return;
        var opts = ev.getOrdbOptions(bundle);
        var flagKey = btn.getAttribute('data-ordb-flag');
        var evalBefore = ev.evaluateOrdbBundle(bundle, opts);
        if (flagKey === 'allowUntrusted' && evalBefore.hasRevoked) {
          return;
        }
        opts[flagKey] = !opts[flagKey];
        renderOrdbMode();
      });
    });

    var ordbPrefixInput = document.getElementById('ordb-prefix-input');
    if (ordbPrefixInput) {
      ordbPrefixInput.addEventListener('input', function () {
        var bundle = ev.getSelectedOrdbBundle();
        if (!bundle) return;
        ev.getOrdbOptions(bundle).prefix = ordbPrefixInput.value;
        renderOrdbMode();
      });
    }

    var ordbBranchInput = document.getElementById('ordb-branch-input');
    if (ordbBranchInput) {
      ordbBranchInput.addEventListener('input', function () {
        var bundle = ev.getSelectedOrdbBundle();
        if (!bundle) return;
        ev.getOrdbOptions(bundle).branch = ordbBranchInput.value;
        renderOrdbMode();
      });
    }

    var ordbRevSelect = document.getElementById('ordb-revision-select');
    if (ordbRevSelect) {
      ordbRevSelect.addEventListener('change', function () {
        var bundle = ev.getSelectedOrdbBundle();
        if (!bundle) return;
        ev.getOrdbOptions(bundle).revision = ordbRevSelect.value;
        renderOrdbMode();
      });
    }

    var ordbNoTagsCb = document.getElementById('ordb-import-no-tags');
    if (ordbNoTagsCb) {
      ordbNoTagsCb.addEventListener('change', function () {
        var bundle = ev.getSelectedOrdbBundle();
        if (!bundle) return;
        ev.getOrdbOptions(bundle).noTags = Boolean(ordbNoTagsCb.checked);
        renderOrdbMode();
      });
    }

    var ordbForceCb = document.getElementById('ordb-import-force');
    if (ordbForceCb) {
      ordbForceCb.addEventListener('change', function () {
        var bundle = ev.getSelectedOrdbBundle();
        if (!bundle) return;
        ev.getOrdbOptions(bundle).force = Boolean(ordbForceCb.checked);
        renderOrdbMode();
      });
    }

    var ordbCopyCmdBtn = document.getElementById('ordb-copy-cmd-btn');
    if (ordbCopyCmdBtn) {
      ordbCopyCmdBtn.addEventListener('click', function () {
        var cmdEl = document.getElementById('ordb-detail-cmd');
        var cmdText = (cmdEl && (cmdEl.title || cmdEl.textContent) || '').trim();
        copyValueText('bundle command', cmdText, document.getElementById('ordb-action-feedback'), ordbCopyCmdBtn);
      });
    }

    var ordbReverifyBtn = document.getElementById('ordb-reverify-btn');
    if (ordbReverifyBtn) {
      ordbReverifyBtn.addEventListener('click', function () {
        var state = ctx.getState();
        var bundle = ev.getSelectedOrdbBundle();
        if (!bundle) return;
        var opts = ev.getOrdbOptions(bundle);
        var evalRes = ev.evaluateOrdbBundle(bundle, opts);
        var verifyCmd = ev.buildOrdbVerifyCommand(bundle, opts);
        state.ordbJsonMode = 'verify';
        var outMsg = evalRes.verifyOk
          ? 'VERIFIED (exit 0) for ' + bundle.filePath + ' (' + bundle.revisions + ' revisions, ' + bundle.digest.slice(0, 22) + '...).'
          : 'REFUSED (exit 1) for ' + bundle.filePath + ': ' + (evalRes.hasRevoked ? 'revoked signer (fail closed)' : 'untrusted signer under --trusted-only') + '.';
        appendCliLog('$ ' + verifyCmd, outMsg, evalRes.verifyExitCode);
        announceStatus(outMsg);
        var fb = document.getElementById('ordb-action-feedback');
        if (fb) fb.textContent = outMsg;
        renderOrdbMode();
      });
    }

    var ordbImportBtn = document.getElementById('ordb-simulate-import-btn');
    if (ordbImportBtn) {
      ordbImportBtn.addEventListener('click', function () {
        var bundle = ev.getSelectedOrdbBundle();
        if (!bundle) return;
        var opts = ev.getOrdbOptions(bundle);
        var evalRes = ev.evaluateOrdbBundle(bundle, opts);
        var importCmd = ev.buildOrdbImportCommand(bundle, opts, evalRes);
        var outMsg = '';
        if (!evalRes.importOk) {
          outMsg = 'IMPORT REFUSED (exit 1) for ' + bundle.filePath + ': ' + evalRes.importError;
        } else {
          var refsSummary = evalRes.branchOverride
            ? evalRes.branchOverride + (evalRes.selectedRevision ? ' @ ' + evalRes.selectedRevision : '')
            : evalRes.mappedBranches.map(function (b) { return b.mappedRef; }).join(', ') || 'objects only';
          var tagNote = opts.noTags ? ' (tags skipped via --no-tags)' : evalRes.mappedTags.length ? ' + ' + evalRes.mappedTags.length + ' tag(s)' : '';
          outMsg = 'IMPORTED (exit 0) ' + bundle.filePath + ' -> ' + refsSummary + tagNote + '.';
        }
        appendCliLog('$ ' + importCmd, outMsg, evalRes.importExitCode);
        announceStatus(outMsg);
        var fb = document.getElementById('ordb-action-feedback');
        if (fb) fb.textContent = outMsg;
        renderOrdbMode();
      });
    }

    ['ordb-json-tab-list-refs', 'ordb-json-tab-verify'].forEach(function (id) {
      var tab = document.getElementById(id);
      if (!tab) return;
      tab.addEventListener('click', function () {
        var state = ctx.getState();
        var bundle = ev.getSelectedOrdbBundle();
        var nextJsonMode = tab.getAttribute('data-ordb-json') === 'verify' ? 'verify' : 'list-refs';
        state.ordbJsonMode = nextJsonMode;
        if (bundle) {
          var opts = ev.getOrdbOptions(bundle);
          var evalRes = ev.evaluateOrdbBundle(bundle, opts);
          if (nextJsonMode === 'list-refs') {
            var listCmd = ev.buildOrdbListRefsCommand(bundle, opts);
            var listOut = evalRes.hasRevoked
              ? 'REFUSED (exit 1): revoked signer fails closed in bundle list-refs.'
              : 'Listed ' + (bundle.branches || []).length + ' branch(es), ' + (bundle.tags || []).length + ' tag(s), ' + (bundle.tips || []).length + ' tip(s) for ' + bundle.filePath + '.';
            appendCliLog('$ ' + listCmd, listOut, evalRes.hasRevoked ? 1 : 0);
          }
        }
        renderOrdbMode();
      });
    });
  }

  window.OrdOfflineProofsOrdbEvents = { bind: bind };
})();
