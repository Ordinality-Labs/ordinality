/* Extracted from app.js; Offline Proofs view rendering & event wiring. */
(function () {
  'use strict';

  function create(ctx) {
    var state = ctx.getState();
    var bound = false;
    var announceStatus = ctx.announceStatus;
    var appendCliLog = ctx.appendCliLog;
    var copyCliText = ctx.copyCliText;
    var copyValueText = ctx.copyValueText;
    var escapeHtml = ctx.escapeHtml;
    var findActionLogEntryById = ctx.findActionLogEntryById;
    var formatCliJson = ctx.formatCliJson;
    var getChangeToActionId = ctx.getChangeToActionId;
    var mapRevToActionId = ctx.mapRevToActionId;
    var preserveFocus = ctx.preserveFocus;
    var renderActionLog = ctx.renderActionLog;
    var renderConflictResolver = ctx.renderConflictResolver;
    var renderGitBridge = ctx.renderGitBridge;
    var renderKeyTrustBlame = ctx.renderKeyTrustBlame;
    var shellBus = ctx.shellBus;
    var switchView = ctx.switchView;
    var syncSharedRevisionContext = ctx.syncSharedRevisionContext;
    var ev = ctx.proofEval;
    var getSelectedProofBundle = ev.getSelectedProofBundle;
    var getBundleFaults = ev.getBundleFaults;
    var getSignerTrustStatus = ev.getSignerTrustStatus;
    var isSignerTrusted = ev.isSignerTrusted;
    var normalizeRepoPath = ev.normalizeRepoPath;
    var matchesWarrantScope = ev.matchesWarrantScope;
    var evaluateProofBundle = ev.evaluateProofBundle;
    var getBundleVerification = ev.getBundleVerification;
    var verdictBadgeClass = ev.verdictBadgeClass;
    var checkBadgeClass = ev.checkBadgeClass;
    var runOfflineProofVerification = ev.runOfflineProofVerification;
    var ordbView = window.OrdOfflineProofsOrdb
      ? window.OrdOfflineProofsOrdb.create(ctx, ev, function () { renderOfflineProofs(); })
      : null;

    function buildDiagnosticProjectionEntries(bundle, verification, isDirty) {
      var scopePatterns = bundle.warrantScopePaths || [bundle.warrantScope];
      var baseShow = bundle.showJson || {};
      var proofData = window.OrdCliEnvelope.buildProofShowData({
        ids: Object.assign(
          {
            bundle_id: bundle.bundleId,
            proof_digest: verification.evaluatedTreeHash || bundle.treeDigest,
            change_id: bundle.changeId,
            proposal_digest: bundle.treeDigest,
            warrant_id: bundle.acwId === 'human-direct-sign' ? null : bundle.acwId
          },
          baseShow.ids || {}
        ),
        producer_status_claim: isDirty ? 'unverified' : verification.verdict,
        warrant_paths: scopePatterns,
        publication: Object.assign({}, baseShow.publication || {}, {
          git_tree: verification.evaluatedTreeHash || bundle.treeDigest,
          ordinal_head: bundle.parentObjectId || bundle.parent
        }),
        first_refusal: isDirty ? null : verification.firstRefusal
      });
      var entries = [
        { key: 'diagnostic_only', checkKey: 'envelope', value: proofData.diagnostic_only },
        { key: 'schema', checkKey: 'envelope', value: proofData.schema },
        { key: 'ids', checkKey: 'signature', value: proofData.ids },
        { key: 'evidence_statuses', checkKey: 'envelope', value: proofData.evidence_statuses },
        { key: 'producer_status_claim', checkKey: verification.failingKey || 'envelope', value: proofData.producer_status_claim },
        { key: 'warrant_scope', checkKey: 'warrantScope', value: proofData.warrant_scope },
        { key: 'publication', checkKey: 'treeHash', value: proofData.publication },
        { key: 'first_refusal', checkKey: verification.failingKey || 'warrantScope', value: proofData.first_refusal }
      ];
      if (!isDirty && verification.missingObjects && verification.missingObjects.length > 0) {
        entries.push({ key: 'missing_dependencies', checkKey: 'parentChain', value: verification.missingObjects });
      }
      return entries;
    }

    function formatJsonEntry(key, value, isLast) {
      var serialized = JSON.stringify(value);
      return '    ' + JSON.stringify(key) + ': ' + serialized + (isLast ? '' : ',');
    }

    function isJsonFieldHighlighted(entry, highlightKey, verification) {
      if (!highlightKey) return false;
      if (highlightKey === entry.key) return true;
      if (highlightKey === 'envelope' && (entry.key === 'evidence_statuses' || entry.key === 'diagnostic_only')) {
        return true;
      }
      if (highlightKey === 'signature' && entry.key === 'ids') {
        return true;
      }
      if (highlightKey === 'treeHash' && entry.key === 'publication') {
        return true;
      }
      if (highlightKey === 'warrantScope' && entry.key === 'warrant_scope') {
        return true;
      }
      if (
        highlightKey === 'parentChain' &&
        (entry.key === 'publication' || entry.key === 'missing_dependencies')
      ) {
        return true;
      }
      if (
        entry.key === 'first_refusal' &&
        verification.firstRefusal &&
        highlightKey === verification.failingKey
      ) {
        return true;
      }
      return false;
    }

    function scrollHighlightedJsonIntoView() {
      var viewer = document.getElementById('proof-json-viewer');
      if (!viewer) return;
      var highlighted = viewer.querySelector(
        '.json-field-btn.is-highlighted, .json-field-btn.is-highlighted-refused, .json-field-btn.is-highlighted-incomplete'
      );
      if (highlighted && typeof highlighted.scrollIntoView === 'function') {
        highlighted.scrollIntoView({ block: 'nearest' });
      }
    }

    function updateWarrantTesterFeedback(bundle, shouldHighlight) {
      var input = document.getElementById('scope-path-input');
      var resultEl = document.getElementById('scope-test-result');
      if (!input || !resultEl) return;

      var raw = input.value;
      var norm = normalizeRepoPath(raw);
      state.proofScopeInputs[bundle.bundleId] = raw;

      if (!norm) {
        resultEl.textContent = 'Enter a repository path to test against ' + bundle.warrantScope;
        resultEl.className = 'warrant-result';
        return;
      }

      var patterns = bundle.warrantScopePaths || [bundle.warrantScope];
      var allowed = matchesWarrantScope(norm, patterns);
      if (allowed) {
        resultEl.textContent = 'IN SCOPE (matches ' + bundle.warrantScope + ')';
        resultEl.className = 'warrant-result is-in-scope';
      } else {
        resultEl.textContent =
          'OUT OF SCOPE (expected ' + bundle.warrantScope + ') — ERR_ACW_SCOPE';
        resultEl.className = 'warrant-result is-out-of-scope';
      }

      if (shouldHighlight) {
        announceStatus(resultEl.textContent);
        state.proofHighlightKey = 'warrantScope';
        renderProofDiagnosticJson(bundle, getBundleVerification(bundle));
        renderProofChecks(bundle, getBundleVerification(bundle));
        scrollHighlightedJsonIntoView();
      }
    }

    function renderProofChecks(bundle, verification) {
      var listEl = document.getElementById('proof-checks-list');
      if (!listEl) return;
      preserveFocus(listEl, function () {
        listEl.innerHTML = verification.checks
          .map(function (chk) {
            var isSelected = state.proofHighlightKey === chk.key;
            var rowCls = 'proof-check-row';
            if (chk.status === 'REFUSED') {
              rowCls += ' is-refused';
            } else if (chk.status === 'INCOMPLETE') {
              rowCls += ' is-incomplete';
            } else if (isSelected) {
              rowCls += ' is-selected';
            }
            return (
              '<button type="button" class="' +
              rowCls +
              '" data-check-key="' +
              escapeHtml(chk.key) +
              '" aria-pressed="' +
              String(isSelected) +
              '">' +
              '<div>' +
              '<div class="proof-check-title">' +
              escapeHtml(chk.name) +
              '</div>' +
              '<div class="proof-check-detail">' +
              escapeHtml(chk.detail) +
              '</div>' +
              '</div>' +
              '<span class="' +
              checkBadgeClass(chk.status) +
              '">' +
              escapeHtml(chk.status) +
              '</span>' +
              '</button>'
            );
          })
          .join('');

        listEl.querySelectorAll('.proof-check-row').forEach(function (btn) {
          btn.addEventListener('click', function () {
            var key = btn.getAttribute('data-check-key');
            state.proofHighlightKey = key;
            renderProofChecks(bundle, verification);
            renderProofDiagnosticJson(bundle, verification);
            scrollHighlightedJsonIntoView();
          });
        });
      });
    }

    function renderProofDiagnosticJson(bundle, verification) {
      var viewer = document.getElementById('proof-json-viewer');
      if (!viewer) return;
      var isDirty = Boolean(state.proofDirty[bundle.bundleId]);
      var entries = buildDiagnosticProjectionEntries(bundle, verification, isDirty);
      var highlightKey = state.proofHighlightKey;

      var banner = document.getElementById('proof-diagnostic-banner');
      if (banner) {
        if (isDirty) {
          banner.innerHTML =
            '<span class="mono">diagnostic_only: true</span>' +
            '<span>Pending re-verification — run <code class="mono">ord proof verify ' + escapeHtml(bundle.filePath) + ' --trust-anchors .ord/signers</code></span>';
        } else {
          banner.innerHTML =
            '<span class="mono">diagnostic_only: true</span>' +
            '<span>Evidence stays <code class="mono">present_unverified</code> in <code class="mono">proof show</code></span>';
        }
      }

      var html =
        '<span class="json-brace">{\n  "schema": "ordinality.cli.v1",\n  "command": "proof show",\n  "ok": true,\n  "data": {</span>';
      html += entries
        .map(function (entry, idx) {
          var isLast = idx === entries.length - 1;
          var highlighted = isJsonFieldHighlighted(entry, highlightKey, verification);
          var cls = 'json-field-btn';
          if (highlighted) {
            if (
              !isDirty &&
              verification.verdict === 'refused' &&
              (entry.key === 'first_refusal' || entry.checkKey === verification.failingKey)
            ) {
              cls += ' is-highlighted-refused';
            } else if (
              !isDirty &&
              verification.verdict === 'incomplete' &&
              entry.checkKey === 'parentChain'
            ) {
              cls += ' is-highlighted-incomplete';
            } else {
              cls += ' is-highlighted';
            }
          }
          return (
            '<button type="button" class="' +
            cls +
            '" data-json-key="' +
            escapeHtml(entry.key) +
            '" data-check-key="' +
            escapeHtml(entry.checkKey) +
            '" aria-pressed="' +
            (highlighted ? 'true' : 'false') +
            '">' +
            escapeHtml(formatJsonEntry(entry.key, entry.value, isLast)) +
            '</button>'
          );
        })
        .join('');
      html += '<span class="json-brace">  }\n}</span>';

      preserveFocus(viewer, function () {
        viewer.innerHTML = html;

        var jsonFieldBtns = viewer.querySelectorAll('.json-field-btn');
        if (window.OrdAriaState && typeof window.OrdAriaState.syncPressedGroup === 'function') {
          window.OrdAriaState.syncPressedGroup(jsonFieldBtns, function (btn) {
            return (
              btn.classList.contains('is-highlighted') ||
              btn.classList.contains('is-highlighted-refused') ||
              btn.classList.contains('is-highlighted-incomplete')
            );
          });
        }
        jsonFieldBtns.forEach(function (btn) {
          btn.addEventListener('click', function () {
            var checkKey = btn.getAttribute('data-check-key');
            state.proofHighlightKey = checkKey;
            renderProofChecks(bundle, verification);
            renderProofDiagnosticJson(bundle, verification);
          });
        });
      });
    }

    function navigateToActionLogByChangeId(changeId) {
      state.actionLogFilter = 'all';
      state.actionLogNode = 'all';
      var actionId = mapRevToActionId(changeId);
      syncSharedRevisionContext(actionId, {});
      renderActionLog();
      switchView('action-log');
    }

    function navigateToGitBridgeByChangeId(changeId) {
      var match = state.data.bridgeRevisions.find(function (rev) {
        return rev.changeId === changeId;
      });
      if (match) {
        state.selectedBridgeId = match.changeId;
        state.bridgeInspectorMode = 'dry-run';
      }
      renderGitBridge();
      switchView('git-bridge');
    }


    function renderOfflineProofs() {
      var bundles = state.data.proofBundles;
      document.getElementById('proof-bundles-count').textContent = String(bundles.length);
      var selected = getSelectedProofBundle();
      var verification = getBundleVerification(selected);
      var faults = getBundleFaults(selected.bundleId);
      var trusted = isSignerTrusted(selected.signer);
      var isDirty = Boolean(state.proofDirty[selected.bundleId]);

      var list = document.getElementById('proof-bundles-list');
      preserveFocus(list, function () {
        list.innerHTML = bundles
          .map(function (b) {
            var isSelected = b.bundleId === selected.bundleId;
            var bVer = getBundleVerification(b);
            var verdictCls =
              bVer.verdict === 'refused'
                ? 'queue-verdict-refused'
                : bVer.verdict === 'incomplete'
                  ? 'queue-verdict-incomplete'
                  : 'queue-verdict-accepted';
            return (
              '<li>' +
              '<button type="button" class="queue-item-btn' +
              (isSelected ? ' is-selected' : '') +
              '" data-proof-id="' +
              escapeHtml(b.bundleId) +
              '">' +
              '<div class="queue-path">' +
              escapeHtml(b.bundleId) +
              '</div>' +
              '<div class="queue-meta">' +
              '<span class="' +
              (isSelected ? 'queue-hunks-active' : 'queue-hunks-muted') +
              '">' +
              escapeHtml(b.warrantScope) +
              (shellBus.store && shellBus.store.isBundleImpacted(b.bundleId) ? '<span class="impact-row-tag">Updated</span>' : '') +
              '</span>' +
              '<span class="mono ' +
              verdictCls +
              '">' +
              escapeHtml(bVer.shortLabel) +
              '</span>' +
              '</div>' +
              '</button>' +
              '</li>'
            );
          })
          .join('');

        var proofQueueButtons = list.querySelectorAll('.queue-item-btn');
        if (window.OrdAriaState && typeof window.OrdAriaState.syncCurrentGroup === 'function') {
          window.OrdAriaState.syncCurrentGroup(
            proofQueueButtons,
            function (btn) {
              return btn.getAttribute('data-proof-id') === selected.bundleId;
            },
            { activeClass: 'is-selected', token: 'true' }
          );
        }
        proofQueueButtons.forEach(function (btn) {
          btn.addEventListener('click', function () {
            state.selectedProofId = btn.getAttribute('data-proof-id');
            state.proofHighlightKey = null;
            document.getElementById('proof-verify-feedback').textContent = '';
            renderOfflineProofs();
          });
        });
      });

      document.getElementById('proof-detail-title').textContent = selected.bundleId;
      var proofDetailCmdEl = document.getElementById('proof-detail-cmd'); proofDetailCmdEl.textContent = proofDetailCmdEl.title = window.OrdCliBuilders ? window.OrdCliBuilders.buildProofVerifyCommand({ bundle: selected, json: true }) : 'ord proof verify --trust-anchors .ord/signers ' + selected.filePath + ' --json';
      var verdictEl = document.getElementById('proof-detail-verdict');
      if (isDirty) {
        verdictEl.textContent = 'RE-VERIFY REQUIRED';
        verdictEl.className = 'badge badge-incomplete badge-mono';
      } else {
        verdictEl.textContent = verification.badgeText;
        verdictEl.className = verdictBadgeClass(verification.verdict);
      }

      var signerStatus = getSignerTrustStatus(selected.signer);
      var trustBadgeCls = trusted ? 'badge badge-ok' : 'badge badge-refused';
      var trustBadgeText = signerStatus.revoked ? 'Revoked' : trusted ? 'Trusted' : 'Untrusted';
      var trustBtnHtml = signerStatus.revoked
        ? '<button type="button" class="btn btn-sm" id="inspect-signer-key-btn">Inspect Key</button>'
        : '<button type="button" class="btn btn-sm" id="toggle-signer-trust-btn">' + (trusted ? 'Untrust Key' : 'Trust Key') + '</button>';
      var activeTreeHash = verification.evaluatedTreeHash || selected.treeDigest;
      if (shellBus.renderOfflineProofSyncBanner) shellBus.renderOfflineProofSyncBanner(selected, switchView);

      var metaEl = document.getElementById('proof-detail-meta');
      preserveFocus(metaEl, function () {
        metaEl.innerHTML =
          '<div class="kv-row">' +
          '<span class="kv-label">Bundle file</span>' +
          '<button type="button" class="meta-value-btn" id="proof-meta-file-btn" title="Highlight bundleId in Diagnostic Projection">' +
          escapeHtml(selected.filePath) +
          '</button>' +
          '</div>' +
          '<div class="kv-row">' +
          '<span class="kv-label">Change ID</span>' +
          '<div class="meta-inline-actions">' +
          '<a href="#action-log" class="meta-link mono" id="proof-link-change-id">' +
          escapeHtml(selected.changeId) +
          '</a>' +
          '<span class="meta-sep" aria-hidden="true">|</span>' +
          '<a href="#action-log" class="meta-link meta-link-secondary" id="proof-link-action-log">Action Log</a>' +
          '<a href="#git-bridge" class="meta-link meta-link-secondary" id="proof-link-git-bridge">Git Bridge</a>' +
          '</div>' +
          '</div>' +
          '<div class="kv-row">' +
          '<span class="kv-label">Signer device</span>' +
          '<div class="meta-inline-actions">' +
          '<span class="kv-val">' +
          escapeHtml(selected.signer) +
          '</span>' +
          '<span class="' + trustBadgeCls + '" id="proof-signer-trust-badge">' + trustBadgeText + '</span>' +
          trustBtnHtml +
          '</div>' +
          '</div>' +
          '<div class="kv-row">' +
          '<span class="kv-label">Local warrant scope</span>' +
          '<button type="button" class="meta-value-btn" id="proof-meta-scope-btn" title="Focus Warrant Scope Tester and highlight warrantScope">' +
          escapeHtml(selected.warrantScope) +
          '</button>' +
          '</div>' +
          '<div class="kv-row">' +
          '<span class="kv-label">Tree hash</span>' +
          '<button type="button" class="meta-value-btn" id="proof-meta-hash-btn" title="Highlight treeHash in Diagnostic Projection">' +
          escapeHtml(activeTreeHash) +
          '</button>' +
          '</div>';

        document.getElementById('proof-meta-file-btn').addEventListener('click', function () {
          state.proofHighlightKey = 'bundleId';
          renderProofChecks(selected, verification);
          renderProofDiagnosticJson(selected, verification);
          scrollHighlightedJsonIntoView();
        });

        document.getElementById('proof-link-change-id').addEventListener('click', function (e) {
          e.preventDefault();
          navigateToActionLogByChangeId(selected.changeId);
        });

        document.getElementById('proof-link-action-log').addEventListener('click', function (e) {
          e.preventDefault();
          navigateToActionLogByChangeId(selected.changeId);
        });

        document.getElementById('proof-link-git-bridge').addEventListener('click', function (e) {
          e.preventDefault();
          navigateToGitBridgeByChangeId(selected.changeId);
        });

        var inspectKeyBtn = document.getElementById('inspect-signer-key-btn');
        if (inspectKeyBtn) {
          inspectKeyBtn.addEventListener('click', function () {
            if (signerStatus.keyShortId) state.selectedKeyShortId = signerStatus.keyShortId;
            renderKeyTrustBlame();
            switchView('key-trust-blame');
          });
        }
        var toggleTrustBtn = document.getElementById('toggle-signer-trust-btn');
        if (toggleTrustBtn) {
          toggleTrustBtn.addEventListener('click', function () {
            var nextTrusted = !isSignerTrusted(selected.signer);
            if (shellBus.store) {
              shellBus.store.mutateSignerKey(nextTrusted ? 'trust' : 'untrust', { signerId: selected.signer, sourceView: 'offline-proofs' });
            } else {
              state.trustedSigners[selected.signer] = nextTrusted;
              state.data.proofBundles.forEach(function (b) { if (b.signer === selected.signer) { state.proofDirty[b.bundleId] = true; delete state.resolverProofStatus[b.bundleId]; } });
            }
            var cmd = nextTrusted ? '$ ord key trust ' + selected.signer : '$ ord key untrust ' + selected.signer;
            var out = nextTrusted ? 'Marked signer ' + selected.signer + ' as locally trusted in .ord/trust.' : 'Cleared local trust for signer ' + selected.signer + ' (subsequent verification will refuse).';
            appendCliLog(cmd, out);
            if (window.OrdLiveAnnouncer && typeof window.OrdLiveAnnouncer.announceStatus === 'function') window.OrdLiveAnnouncer.announceStatus(out);
            var feedbackEl = document.getElementById('proof-verify-feedback');
            if (feedbackEl) feedbackEl.textContent = out + ' Click Re-verify Offline to evaluate.';
            renderOfflineProofs();
          });
        }

        document.getElementById('proof-meta-scope-btn').addEventListener('click', function () {
          var input = document.getElementById('scope-path-input');
          if (input) {
            input.focus();
          }
          state.proofHighlightKey = 'warrantScope';
          renderProofChecks(selected, verification);
          renderProofDiagnosticJson(selected, verification);
          scrollHighlightedJsonIntoView();
        });

        document.getElementById('proof-meta-hash-btn').addEventListener('click', function () {
          state.proofHighlightKey = 'treeHash';
          renderProofChecks(selected, verification);
          renderProofDiagnosticJson(selected, verification);
          scrollHighlightedJsonIntoView();
        });
      });

      /* Sync Fault Simulator toggle chips */
      document.querySelectorAll('#proof-fault-simulator .fault-chip').forEach(function (chip) {
        var faultKey = chip.getAttribute('data-fault');
        var active = Boolean(faults[faultKey]);
        chip.classList.toggle('is-active', active);
        chip.setAttribute('aria-pressed', String(active));
      });

      /* Sync Warrant Scope Tester input & feedback */
      var scopeInput = document.getElementById('scope-path-input');
      if (scopeInput) {
        var desiredVal = state.proofScopeInputs[selected.bundleId] || '';
        if (scopeInput.value !== desiredVal) {
          scopeInput.value = desiredVal;
        }
        scopeInput.placeholder =
          'e.g. ' + ((selected.touchedPaths && selected.touchedPaths[0]) || selected.warrantScope);
        updateWarrantTesterFeedback(selected, false);
      }

      renderProofChecks(selected, verification);
      renderProofDiagnosticJson(selected, verification);
      if (ordbView) {
        ordbView.syncOfflineProofsModeDom();
        if (state.offlineProofsMode === 'ordb') {
          ordbView.renderOrdbMode();
        }
      }
    }

    function bindEvents() {
      if (bound) return;
      bound = true;

      if (ordbView) {
        ordbView.bindEvents();
      }
      document.getElementById('rerun-proof-verify-btn').addEventListener('click', function () {
        state = ctx.getState();
        var bundle = getSelectedProofBundle();
        runOfflineProofVerification(bundle, { log: true });
      });

      document.querySelectorAll('#proof-fault-simulator .fault-chip').forEach(function (chip) {
        chip.addEventListener('click', function () {
        state = ctx.getState();
          var bundle = getSelectedProofBundle();
          var faults = getBundleFaults(bundle.bundleId);
          var faultKey = chip.getAttribute('data-fault');
          faults[faultKey] = !faults[faultKey];

          if (faultKey === 'scope' && faults.scope) {
            var currentPath = normalizeRepoPath(state.proofScopeInputs[bundle.bundleId] || '');
            var patterns = bundle.warrantScopePaths || [bundle.warrantScope];
            if (!currentPath || matchesWarrantScope(currentPath, patterns)) {
              state.proofScopeInputs[bundle.bundleId] =
                bundle.defaultOutOfScopePath || 'src/billing/charge.rs';
            }
          }

          state.proofDirty[bundle.bundleId] = true;
          delete state.resolverProofStatus[bundle.bundleId];
          var faultMsg =
            'Fault configuration updated for ' +
            bundle.bundleId +
            '. Click Re-verify Offline to evaluate.';
          var feedbackEl = document.getElementById('proof-verify-feedback');
          if (feedbackEl) {
            feedbackEl.textContent = faultMsg;
          }
          announceStatus(faultMsg);
          renderOfflineProofs();
        });
      });

      var copyProofCmdBtn = document.getElementById('proof-copy-cmd-btn');
      if (copyProofCmdBtn) {
        copyProofCmdBtn.addEventListener('click', function () {
          state = ctx.getState();
          var cmdEl = document.getElementById('proof-detail-cmd');
          var cmdText = (cmdEl && (cmdEl.title || cmdEl.textContent) || '').trim();
          copyValueText('verification command', cmdText, document.getElementById('proof-verify-feedback'), copyProofCmdBtn);
        });
      }

      document.getElementById('reset-faults-btn').addEventListener('click', function () {
        state = ctx.getState();
        var bundle = getSelectedProofBundle();
        state.proofFaults[bundle.bundleId] = {
          digest: false,
          signer: false,
          scope: false,
          parent: false
        };
        state.proofScopeInputs[bundle.bundleId] = '';
        state.proofHighlightKey = null;
        runOfflineProofVerification(bundle, { log: true });
      });

      var scopePathInput = document.getElementById('scope-path-input');
      if (scopePathInput) {
        scopePathInput.addEventListener('input', function () {
        state = ctx.getState();
          var bundle = getSelectedProofBundle();
          updateWarrantTesterFeedback(bundle, true);
        });
        scopePathInput.addEventListener('keydown', function (e) {
        state = ctx.getState();
          if (e.key === 'Enter') {
            e.preventDefault();
            var bundle = getSelectedProofBundle();
            updateWarrantTesterFeedback(bundle, true);
          }
        });
      }

      var testPathBtn = document.getElementById('test-path-btn');
      if (testPathBtn) {
        testPathBtn.addEventListener('click', function () {
        state = ctx.getState();
          var bundle = getSelectedProofBundle();
          updateWarrantTesterFeedback(bundle, true);
        });
      }
    }

    function bind(fn) {
      return function () {
        state = ctx.getState();
        return fn.apply(null, arguments);
      };
    }

    return {
      bindEvents: bind(bindEvents),
      renderOfflineProofs: bind(renderOfflineProofs)
    };
  }

  window.OrdOfflineProofsView = { create: create };
})();
