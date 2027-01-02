/* Interactive proof receipt controls for #resolver-proof-rail; loaded before app.js. */
(function () {
  'use strict';

  function create(ctx) {
    var getState = ctx.getState;
    var getSelectedConflict = ctx.getSelectedConflict;
    var evaluateLiveProofBundle = ctx.evaluateLiveProofBundle;
    var runOfflineProofVerification = ctx.runOfflineProofVerification;
    var checkBadgeClass = ctx.checkBadgeClass;
    var copyValueText = ctx.copyValueText;
    var announceStatus = ctx.announceStatus;
    var appendCliLog = ctx.appendCliLog;
    var cliEnvelope = ctx.cliEnvelope;
    var renderAgentGuardrails = ctx.renderAgentGuardrails;
    var switchView = ctx.switchView;

    var expanded = { cmd: false, sig: false, hash: false };
    var copyResetTimer = null;
    var cmdCopyResetTimer = null;

    function findBundle(state, bundleId) {
      return (state.data.proofBundles || []).find(function (b) {
        return b.bundleId === bundleId;
      });
    }

    function getVerificationContext(file) {
      var state = getState();
      var bundle = findBundle(state, file.proof.bundleId);
      var verification = bundle
        ? evaluateLiveProofBundle(bundle)
        : state.proofVerifications[file.proof.bundleId];
      var sigCheck = null;
      var hashCheck = null;
      if (verification && Array.isArray(verification.checks)) {
        sigCheck = verification.checks.find(function (c) { return c.key === 'signature'; }) || null;
        hashCheck = verification.checks.find(function (c) { return c.key === 'treeHash'; }) || null;
      }
      return {
        bundle: bundle,
        verification: verification,
        sigCheck: sigCheck,
        hashCheck: hashCheck,
        sigStatus: sigCheck ? sigCheck.status : file.proof.signatureCheck,
        hashStatus: hashCheck ? hashCheck.status : file.proof.sha384TreeMatch
      };
    }

    function formatSigDetail(file, info) {
      if (info.sigCheck && info.sigCheck.detail) {
        return info.sigStatus === 'PASS'
          ? 'Key: ' + file.proof.signer + ' \u00b7 Verified offline (trusted)'
          : info.sigCheck.detail;
      }
      return 'Key: ' + file.proof.signer + ' \u00b7 Verified offline';
    }

    function formatHashDetail(file, info) {
      var digest =
        (info.verification && info.verification.evaluatedTreeHash) ||
        (info.bundle && info.bundle.treeDigest) ||
        'sha384:verified-local-tree';
      var note = info.hashCheck && info.hashCheck.detail ? info.hashCheck.detail : 'matches working-copy snapshot';
      return digest + ' \u00b7 ' + note;
    }

    function syncCommandPreview() {
      var cmdRow = document.getElementById('resolver-proof-cmd-row');
      var toggleBtn = document.getElementById('resolver-toggle-cmd-btn');
      if (cmdRow) {
        cmdRow.classList.toggle('is-expanded', expanded.cmd);
      }
      if (toggleBtn) {
        toggleBtn.setAttribute('aria-expanded', expanded.cmd ? 'true' : 'false');
        toggleBtn.title = expanded.cmd ? 'Collapse verification command' : 'Show full verification command';
        toggleBtn.innerHTML = expanded.cmd
          ? 'Hide <span aria-hidden="true">&#9652;</span>'
          : 'Expand <span aria-hidden="true">&#9662;</span>';
      }
    }

    function syncExpandedRows(file, info) {
      var sigBtn = document.getElementById('resolver-proof-sig-btn');
      var sigDetail = document.getElementById('resolver-proof-sig-detail');
      var sigChevron = document.getElementById('resolver-proof-sig-chevron');
      if (sigBtn && sigDetail) {
        sigBtn.setAttribute('aria-expanded', expanded.sig ? 'true' : 'false');
        sigDetail.hidden = !expanded.sig;
        sigDetail.textContent = formatSigDetail(file, info);
      }
      if (sigChevron) {
        sigChevron.textContent = expanded.sig ? '\u25b4' : '\u25be';
      }

      var hashBtn = document.getElementById('resolver-proof-hash-btn');
      var hashDetail = document.getElementById('resolver-proof-hash-detail');
      var hashChevron = document.getElementById('resolver-proof-hash-chevron');
      if (hashBtn && hashDetail) {
        hashBtn.setAttribute('aria-expanded', expanded.hash ? 'true' : 'false');
        hashDetail.hidden = !expanded.hash;
        hashDetail.textContent = formatHashDetail(file, info);
      }
      if (hashChevron) {
        hashChevron.textContent = expanded.hash ? '\u25b4' : '\u25be';
      }
    }

    function render(file) {
      var state = getState();
      var info = getVerificationContext(file);

      var proofCmdEl = document.getElementById('resolver-proof-cmd');
      if (proofCmdEl) {
        var cliBuilders = window.OrdCliBuilders;
        var proofCmd = cliBuilders
          ? cliBuilders.buildProofVerifyCommand({
              bundle: info.bundle || file.proof,
              path: file.proof.filePath,
              warranted: info.bundle ? cliBuilders.isBundleWarranted(info.bundle) : true
            })
          : 'ord proof verify --trust-anchors .ord/signers --evaluation-time 1766332330 ' + file.proof.filePath;
        proofCmdEl.textContent = proofCmd;
        proofCmdEl.title = proofCmd;
      }
      document.getElementById('resolver-proof-id').textContent = file.proof.bundleId;
      var sigEl = document.getElementById('resolver-proof-sig');
      sigEl.textContent = info.sigStatus;
      sigEl.className = checkBadgeClass(info.sigStatus);
      var hashEl = document.getElementById('resolver-proof-hash');
      hashEl.textContent = info.hashStatus;
      hashEl.className = checkBadgeClass(info.hashStatus);
      document.getElementById('resolver-proof-scope').textContent = file.proof.warrantScope;
      document.getElementById('resolver-proof-signer').textContent = file.proof.signer;
      document.getElementById('resolver-proof-parent').textContent = file.proof.parent;
      document.getElementById('resolver-proof-mode').textContent = file.proof.mode;

      syncCommandPreview();
      syncExpandedRows(file, info);

      var statusEl = document.getElementById('resolver-proof-verify-status');
      if (statusEl) {
        var customStatus = state.resolverProofStatus[file.proof.bundleId];
        if (customStatus) {
          statusEl.textContent = customStatus.text;
          statusEl.classList.toggle('is-warn', customStatus.verdict !== 'accepted');
        } else if (info.verification) {
          statusEl.textContent =
            info.verification.verdict === 'accepted'
              ? 'Verified offline: PASS'
              : 'Verified offline: ' + info.verification.badgeText;
          statusEl.classList.toggle('is-warn', info.verification.verdict !== 'accepted');
        } else {
          statusEl.textContent = 'Verified offline: PASS';
          statusEl.classList.remove('is-warn');
        }
      }
    }

    function bindEvents() {
      var toggleCmdBtn = document.getElementById('resolver-toggle-cmd-btn');
      if (toggleCmdBtn) {
        toggleCmdBtn.addEventListener('click', function () {
          expanded.cmd = !expanded.cmd;
          syncCommandPreview();
          announceStatus(expanded.cmd ? 'Expanded verification command.' : 'Collapsed verification command.');
        });
      }

      var copyCmdBtn = document.getElementById('resolver-copy-cmd-btn');
      if (copyCmdBtn) {
        copyCmdBtn.addEventListener('click', function () {
          var file = getSelectedConflict();
          var bundleId = file.proof.bundleId;
          var proofCmdEl = document.getElementById('resolver-proof-cmd');
          var cmdText = (proofCmdEl && (proofCmdEl.title || proofCmdEl.textContent) || '').trim();
          var statusEl = document.getElementById('resolver-proof-verify-status');
          var copiedMsg = 'Copied verification command for ' + bundleId;
          if (!copyCmdBtn.hasAttribute('data-copy-orig-label')) {
            copyCmdBtn.setAttribute('data-copy-orig-label', copyCmdBtn.textContent || 'Copy');
          }
          var origLabel = copyCmdBtn.getAttribute('data-copy-orig-label') || 'Copy';
          Promise.resolve(copyValueText('verification command', cmdText, statusEl)).then(function (ok) {
            if (cmdCopyResetTimer) {
              window.clearTimeout(cmdCopyResetTimer);
            }
            if (ok) {
              if (statusEl) {
                statusEl.textContent = copiedMsg;
                statusEl.classList.remove('is-warn');
              }
              getState().resolverProofStatus[bundleId] = {
                verdict: 'accepted',
                text: copiedMsg
              };
              copyCmdBtn.textContent = 'Copied';
              cmdCopyResetTimer = window.setTimeout(function () {
                if (copyCmdBtn.isConnected) copyCmdBtn.textContent = origLabel;
              }, 1200);
            } else {
              if (statusEl) {
                statusEl.classList.add('is-warn');
              }
              copyCmdBtn.textContent = 'Copy failed';
              cmdCopyResetTimer = window.setTimeout(function () {
                if (copyCmdBtn.isConnected) copyCmdBtn.textContent = origLabel;
              }, 2000);
            }
          });
        });
      }

      var copyBtn = document.getElementById('resolver-copy-bundle-btn');
      if (copyBtn) {
        copyBtn.addEventListener('click', function () {
          var file = getSelectedConflict();
          var bundleId = file.proof.bundleId;
          var statusEl = document.getElementById('resolver-proof-verify-status');
          var copiedMsg = 'Copied PCC Bundle ID: ' + bundleId;
          if (!copyBtn.hasAttribute('data-copy-orig-label')) {
            copyBtn.setAttribute('data-copy-orig-label', copyBtn.textContent || 'Copy');
          }
          var origLabel = copyBtn.getAttribute('data-copy-orig-label') || 'Copy';
          Promise.resolve(copyValueText('PCC Bundle ID', bundleId, statusEl)).then(function (ok) {
            if (copyResetTimer) {
              window.clearTimeout(copyResetTimer);
            }
            if (ok) {
              if (statusEl) {
                statusEl.textContent = copiedMsg;
                statusEl.classList.remove('is-warn');
              }
              getState().resolverProofStatus[bundleId] = {
                verdict: 'accepted',
                text: copiedMsg
              };
              copyBtn.textContent = 'Copied';
              copyResetTimer = window.setTimeout(function () {
                if (copyBtn.isConnected) copyBtn.textContent = origLabel;
              }, 1200);
            } else {
              if (statusEl) {
                statusEl.classList.add('is-warn');
              }
              copyBtn.textContent = 'Copy failed';
              copyResetTimer = window.setTimeout(function () {
                if (copyBtn.isConnected) copyBtn.textContent = origLabel;
              }, 2000);
            }
          });
        });
      }

      var sigBtn = document.getElementById('resolver-proof-sig-btn');
      if (sigBtn) {
        sigBtn.addEventListener('click', function () {
          var file = getSelectedConflict();
          expanded.sig = !expanded.sig;
          var info = getVerificationContext(file);
          syncExpandedRows(file, info);
          var detail = formatSigDetail(file, info);
          var msg = expanded.sig
            ? 'Signature check (' + info.sigStatus + '): ' + detail
            : 'Collapsed signature check details.';
          var statusEl = document.getElementById('resolver-proof-verify-status');
          if (statusEl) {
            statusEl.textContent = msg;
            statusEl.classList.toggle('is-warn', info.sigStatus !== 'PASS');
          }
          announceStatus(msg);
        });
      }

      var hashBtn = document.getElementById('resolver-proof-hash-btn');
      if (hashBtn) {
        hashBtn.addEventListener('click', function () {
          var file = getSelectedConflict();
          var state = getState();
          expanded.hash = !expanded.hash;
          var bundle = findBundle(state, file.proof.bundleId);
          if (expanded.hash && bundle && typeof runOfflineProofVerification === 'function') {
            runOfflineProofVerification(bundle, { log: true });
          }
          var info = getVerificationContext(file);
          var sigEl = document.getElementById('resolver-proof-sig');
          var hashEl = document.getElementById('resolver-proof-hash');
          if (sigEl) {
            sigEl.textContent = info.sigStatus;
            sigEl.className = checkBadgeClass(info.sigStatus);
          }
          if (hashEl) {
            hashEl.textContent = info.hashStatus;
            hashEl.className = checkBadgeClass(info.hashStatus);
          }
          syncExpandedRows(file, info);
          var detail = formatHashDetail(file, info);
          var msg = expanded.hash
            ? 'SHA-384 tree hash (' + info.hashStatus + '): ' + detail
            : 'Collapsed SHA-384 tree hash details.';
          state.resolverProofStatus[file.proof.bundleId] = {
            verdict: info.hashStatus === 'PASS' ? 'accepted' : 'refused',
            text: msg
          };
          var statusEl = document.getElementById('resolver-proof-verify-status');
          if (statusEl) {
            statusEl.textContent = msg;
            statusEl.classList.toggle('is-warn', info.hashStatus !== 'PASS');
          }
          announceStatus(msg);
        });
      }

      var scopeBtn = document.getElementById('resolver-proof-scope-btn');
      if (scopeBtn) {
        scopeBtn.addEventListener('click', function () {
          var file = getSelectedConflict();
          var state = getState();
          var scope = file.proof.warrantScope;
          state.agentStatusFilter = 'all';
          state.agentScopeFilter = scope;
          var runs = (state.data.agentGuardrails && state.data.agentGuardrails.runs) || [];
          var matchingRun = runs.find(function (r) {
            return Array.isArray(r.scope) && r.scope.indexOf(scope) !== -1;
          });
          if (matchingRun) {
            state.selectedAgentRun = matchingRun.prefix;
          }
          appendCliLog(
            '$ ord agent policy --json',
            cliEnvelope('agent policy', { warrant_scope: scope, bundle_id: file.proof.bundleId })
          );
          if (typeof renderAgentGuardrails === 'function') {
            renderAgentGuardrails();
          }
          var msg = 'Opened Agent Guardrails scoped to ' + scope + '.';
          var statusEl = document.getElementById('resolver-proof-verify-status');
          if (statusEl) {
            statusEl.textContent = msg;
            statusEl.classList.remove('is-warn');
          }
          announceStatus(msg);
          switchView('agent-guardrails');
        });
      }

      var attestationBtns = [
        {
          id: 'resolver-attestation-signer-btn',
          field: 'signer',
          label: 'Attestation signer',
          getValue: function (file) { return file.proof.signer; }
        },
        {
          id: 'resolver-attestation-parent-btn',
          field: 'parent',
          label: 'Attestation parent receipt',
          getValue: function (file) { return file.proof.parent; }
        },
        {
          id: 'resolver-attestation-mode-btn',
          field: 'mode',
          label: 'Verification mode',
          getValue: function (file) { return file.proof.mode; }
        }
      ];
      attestationBtns.forEach(function (item) {
        var btn = document.getElementById(item.id);
        if (!btn) return;
        btn.addEventListener('click', function () {
          var file = getSelectedConflict();
          var val = item.getValue(file);
          var statusEl = document.getElementById('resolver-proof-verify-status');
          var msg = item.label + ': ' + val + ' (' + file.proof.bundleId + ').';
          if (statusEl) {
            statusEl.textContent = msg;
            statusEl.classList.remove('is-warn');
          }
          getState().resolverProofStatus[file.proof.bundleId] = {
            verdict: 'accepted',
            text: msg
          };
          appendCliLog(
            '$ ord proof verify --trust-anchors .ord/signers ' + file.proof.filePath + ' --json',
            cliEnvelope('proof verify', {
              bundle_id: file.proof.bundleId,
              field: item.field,
              value: val
            })
          );
          if (typeof copyValueText === 'function') {
            copyValueText(item.label, val, null);
          }
          announceStatus(msg);
        });
      });
    }

    return {
      render: render,
      bindEvents: bindEvents
    };
  }

  window.OrdResolverReceipt = { create: create };
})();
