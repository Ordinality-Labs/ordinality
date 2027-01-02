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
    var getHistoryBundles = ev.getHistoryBundles;
    var getSelectedOrdbBundle = ev.getSelectedOrdbBundle;
    var getOrdbOptions = ev.getOrdbOptions;
    var evaluateOrdbBundle = ev.evaluateOrdbBundle;
    var buildOrdbCreateCommand = ev.buildOrdbCreateCommand;
    var buildOrdbVerifyCommand = ev.buildOrdbVerifyCommand;
    var buildOrdbListRefsCommand = ev.buildOrdbListRefsCommand;
    var buildOrdbImportCommand = ev.buildOrdbImportCommand;
    var buildOrdbListRefsJson = ev.buildOrdbListRefsJson;
    var buildOrdbVerifyJson = ev.buildOrdbVerifyJson;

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
      syncOfflineProofsModeDom();
      if (state.offlineProofsMode === 'ordb') {
        renderOrdbMode();
      }
    }

    function getOfflineProofsMode() {
      return state.offlineProofsMode === 'ordb' ? 'ordb' : 'ocp';
    }

    function syncOfflineProofsModeDom() {
      var mode = getOfflineProofsMode();
      var isOrdb = mode === 'ordb';
      var ocpBtn = document.getElementById('proof-mode-ocp-btn');
      var ordbBtn = document.getElementById('proof-mode-ordb-btn');
      if (ocpBtn) {
        ocpBtn.classList.toggle('is-active', !isOrdb);
        ocpBtn.setAttribute('aria-pressed', String(!isOrdb));
      }
      if (ordbBtn) {
        ordbBtn.classList.toggle('is-active', isOrdb);
        ordbBtn.setAttribute('aria-pressed', String(isOrdb));
      }
      ['proof-ocp-rail', 'proof-ocp-center', 'proof-ocp-right'].forEach(function (id) {
        var el = document.getElementById(id);
        if (el) el.classList.toggle('is-hidden', isOrdb);
      });
      ['proof-ordb-rail', 'proof-ordb-center', 'proof-ordb-right'].forEach(function (id) {
        var el = document.getElementById(id);
        if (el) el.classList.toggle('is-hidden', !isOrdb);
      });
    }

    function formatRoleLabel(role) {
      if (role === 'exporter') return 'Exporter';
      if (role === 'device') return 'Device';
      if (role === 'agent') return 'Agent';
      if (role === 'tag') return 'Tag';
      return String(role || 'Signer');
    }

    function updateOrdbCreatePreview() {
      var revsetEl = document.getElementById('ordb-create-revset');
      var outputEl = document.getElementById('ordb-create-output');
      var noRefsEl = document.getElementById('ordb-create-no-refs');
      var noTagsEl = document.getElementById('ordb-create-no-tags');
      var previewEl = document.getElementById('ordb-create-cmd-preview');
      if (!previewEl) return;
      var cmd = buildOrdbCreateCommand({
        revset: revsetEl ? revsetEl.value : 'main..feature',
        output: outputEl ? outputEl.value : 'handoff-v2.5.ordb',
        noRefs: Boolean(noRefsEl && noRefsEl.checked),
        noTags: Boolean(noTagsEl && noTagsEl.checked)
      });
      previewEl.textContent = cmd;
      return cmd;
    }

    function renderOrdbMode() {
      var bundles = getHistoryBundles();
      var countEl = document.getElementById('ordb-bundles-count');
      if (countEl) countEl.textContent = String(bundles.length);

      var createPanel = document.getElementById('ordb-create-panel');
      var createToggleBtn = document.getElementById('ordb-create-toggle-btn');
      var createOpen = Boolean(state.ordbCreateOpen);
      if (createPanel) createPanel.classList.toggle('is-hidden', !createOpen);
      if (createToggleBtn) createToggleBtn.setAttribute('aria-expanded', String(createOpen));
      if (createOpen) updateOrdbCreatePreview();

      var selected = getSelectedOrdbBundle();
      if (!selected) return;
      state.selectedOrdbId = selected.bundleId;
      var opts = getOrdbOptions(selected);
      var evalRes = evaluateOrdbBundle(selected, opts);

      var listEl = document.getElementById('ordb-bundles-list');
      if (listEl) {
        preserveFocus(listEl, function () {
          listEl.innerHTML = bundles
            .map(function (b) {
              var isSel = b.bundleId === selected.bundleId;
              var bEval = evaluateOrdbBundle(b, getOrdbOptions(b));
              var statusCls =
                bEval.queueStatus === 'REVOKED'
                  ? 'queue-verdict-revoked'
                  : bEval.queueStatus === 'UNTRUSTED'
                    ? 'queue-verdict-untrusted'
                    : 'queue-verdict-verified';
              var branchCount = (b.branches || []).length;
              var tagCount = (b.tags || []).length;
              var metaText =
                branchCount +
                (branchCount === 1 ? ' branch' : ' branches') +
                ' · ' +
                tagCount +
                (tagCount === 1 ? ' tag' : ' tags');
              return (
                '<li>' +
                '<button type="button" class="queue-item-btn' +
                (isSel ? ' is-selected' : '') +
                '" data-ordb-id="' +
                escapeHtml(b.bundleId) +
                '">' +
                '<div class="queue-path">' +
                escapeHtml(b.bundleId) +
                '</div>' +
                '<div class="queue-meta">' +
                '<span class="' +
                (isSel ? 'queue-hunks-active' : 'queue-hunks-muted') +
                '">' +
                escapeHtml(metaText) +
                '</span>' +
                '<span class="mono ' +
                statusCls +
                '">' +
                escapeHtml(bEval.queueStatus) +
                '</span>' +
                '</div>' +
                '</button>' +
                '</li>'
              );
            })
            .join('');

          var ordbQueueBtns = listEl.querySelectorAll('.queue-item-btn');
          if (window.OrdAriaState && typeof window.OrdAriaState.syncCurrentGroup === 'function') {
            window.OrdAriaState.syncCurrentGroup(
              ordbQueueBtns,
              function (btn) {
                return btn.getAttribute('data-ordb-id') === selected.bundleId;
              },
              { activeClass: 'is-selected', token: 'true' }
            );
          }
          ordbQueueBtns.forEach(function (btn) {
            btn.addEventListener('click', function () {
              state.selectedOrdbId = btn.getAttribute('data-ordb-id');
              var fb = document.getElementById('ordb-action-feedback');
              if (fb) fb.textContent = '';
              renderOrdbMode();
            });
          });
        });
      }

      var titleEl = document.getElementById('ordb-detail-title');
      if (titleEl) titleEl.textContent = selected.bundleId;

      var verifyCmd = buildOrdbVerifyCommand(selected, opts);
      var cmdEl = document.getElementById('ordb-detail-cmd');
      if (cmdEl) {
        cmdEl.textContent = verifyCmd;
        cmdEl.title = verifyCmd;
      }

      var verdictEl = document.getElementById('ordb-detail-verdict');
      if (verdictEl) {
        verdictEl.textContent = evalRes.badgeText;
        verdictEl.className = evalRes.badgeClass;
      }

      var exporterSigner = evalRes.signers.find(function (s) { return s.role === 'exporter'; }) || evalRes.signers[0];
      var expBadgeCls = exporterSigner && exporterSigner.revoked
        ? 'badge badge-refused'
        : exporterSigner && exporterSigner.trusted
          ? 'badge badge-ok'
          : 'badge badge-incomplete';
      var expBadgeText = exporterSigner && exporterSigner.revoked
        ? 'Revoked'
        : exporterSigner && exporterSigner.trusted
          ? 'Trusted'
          : 'Untrusted';
      var roleNames = [];
      evalRes.signers.forEach(function (s) {
        var lbl = formatRoleLabel(s.role);
        if (roleNames.indexOf(lbl) === -1) roleNames.push(lbl);
      });
      var rolesSummarySuffix = evalRes.hasRevoked
        ? ' (revoked signer — fail closed)'
        : evalRes.hasUntrusted
          ? ' (untrusted signer)'
          : ' (all trusted)';
      var digestShort = selected.digest && selected.digest.length > 28
        ? selected.digest.slice(0, 28) + '...'
        : selected.digest || '';

      var metaEl = document.getElementById('ordb-detail-meta');
      if (metaEl) {
        metaEl.innerHTML =
          '<div class="kv-row">' +
          '<span class="kv-label">Bundle format</span>' +
          '<span class="kv-val mono">' + escapeHtml(selected.version || 'ordinality-bundle/v2') + '</span>' +
          '</div>' +
          '<div class="kv-row">' +
          '<span class="kv-label">Exporter key</span>' +
          '<div class="meta-inline-actions">' +
          '<span class="kv-val mono">' + escapeHtml(selected.exporterLabel || selected.exporterKeyId.slice(0, 12)) + '</span>' +
          '<span class="' + expBadgeCls + '">' + expBadgeText + '</span>' +
          '</div>' +
          '</div>' +
          '<div class="kv-row">' +
          '<span class="kv-label">Payload digest</span>' +
          '<span class="kv-val mono" title="' + escapeHtml(selected.digest || '') + '">' + escapeHtml(digestShort) + '</span>' +
          '</div>' +
          '<div class="kv-row">' +
          '<span class="kv-label">Signer roles</span>' +
          '<span class="kv-val mono">' + escapeHtml(roleNames.join(' · ') + rolesSummarySuffix) + '</span>' +
          '</div>';
      }

      var signersListEl = document.getElementById('ordb-signers-list');
      if (signersListEl) {
        preserveFocus(signersListEl, function () {
          signersListEl.innerHTML = evalRes.signers
            .map(function (s) {
              var rowCls = 'ordb-signer-row';
              var badgeCls = 'badge badge-ok';
              var badgeTxt = 'Trusted';
              if (s.revoked) {
                rowCls += ' is-revoked';
                badgeCls = 'badge badge-refused';
                badgeTxt = 'Revoked';
              } else if (!s.trusted) {
                rowCls += ' is-untrusted';
                badgeCls = 'badge badge-incomplete';
                badgeTxt = 'Untrusted';
              }
              var subParts = [s.keyId.slice(0, 16) + '...'];
              if (s.delegator) {
                subParts.push('delegator: ' + (s.delegatorLabel || s.delegator.slice(0, 12)));
              }
              if (s.agentRun) {
                subParts.push('run: ' + s.agentRun.slice(0, 8));
              }
              if (s.revoked && s.revocationReason) {
                subParts.push('reason: ' + s.revocationReason);
              }
              var actionHtml = !s.revoked && !s.trusted
                ? '<button type="button" class="btn btn-sm ordb-trust-key-btn" data-trust-key="' +
                  escapeHtml(s.trustKey) +
                  '" data-trust-label="' +
                  escapeHtml(s.delegatorLabel || s.label || s.trustKey.slice(0, 12)) +
                  '">Trust Key</button>'
                : '';
              return (
                '<div class="' + rowCls + '" data-signer-role="' + escapeHtml(s.role) + '">' +
                '<div class="ordb-signer-main">' +
                '<div class="ordb-signer-title">' +
                '<span class="code-chip">' + escapeHtml(formatRoleLabel(s.role)) + '</span>' +
                '<span class="mono">' + escapeHtml(s.label || s.keyId.slice(0, 12)) + '</span>' +
                '</div>' +
                '<div class="ordb-signer-sub">' + escapeHtml(subParts.join(' · ')) + '</div>' +
                '</div>' +
                '<div class="ordb-signer-actions">' +
                '<span class="' + badgeCls + '">' + badgeTxt + '</span>' +
                actionHtml +
                '</div>' +
                '</div>'
              );
            })
            .join('');

          signersListEl.querySelectorAll('.ordb-trust-key-btn').forEach(function (btn) {
            btn.addEventListener('click', function () {
              var keyId = btn.getAttribute('data-trust-key');
              var keyLabel = btn.getAttribute('data-trust-label') || 'signer';
              if (!state.ordbTrustedKeys) state.ordbTrustedKeys = {};
              state.ordbTrustedKeys[keyId] = true;
              var safeFile = keyLabel.replace(/[^a-zA-Z0-9._-]/g, '-') + '.pub';
              var cmd = 'ord key import .ord/signers/' + safeFile + ' --local --yes';
              var out = 'Imported and locally trusted signer key ' + keyLabel + ' (' + keyId.slice(0, 12) + '...) in .ord/key-trust.';
              appendCliLog('$ ' + cmd, out, 0);
              announceStatus(out);
              var fb = document.getElementById('ordb-action-feedback');
              if (fb) fb.textContent = out;
              renderOrdbMode();
            });
          });
        });
      }

      var trustedOnlyBtn = document.getElementById('ordb-flag-trusted-only');
      if (trustedOnlyBtn) {
        trustedOnlyBtn.classList.toggle('is-active', Boolean(opts.trustedOnly));
        trustedOnlyBtn.setAttribute('aria-pressed', String(Boolean(opts.trustedOnly)));
      }
      var localTrustBtn = document.getElementById('ordb-flag-local-trust-only');
      if (localTrustBtn) {
        localTrustBtn.classList.toggle('is-active', Boolean(opts.localTrustOnly));
        localTrustBtn.setAttribute('aria-pressed', String(Boolean(opts.localTrustOnly)));
      }
      var allowUntrustedBtn = document.getElementById('ordb-flag-allow-untrusted');
      if (allowUntrustedBtn) {
        if (evalRes.hasRevoked) {
          opts.allowUntrusted = false;
        }
        allowUntrustedBtn.disabled = evalRes.hasRevoked;
        allowUntrustedBtn.classList.toggle('is-active', evalRes.allowUntrustedEffective);
        allowUntrustedBtn.setAttribute('aria-pressed', String(evalRes.allowUntrustedEffective));
      }

      var policyNoteEl = document.getElementById('ordb-policy-note');
      if (policyNoteEl) {
        policyNoteEl.classList.toggle('is-revoked', evalRes.hasRevoked);
        if (evalRes.hasRevoked) {
          policyNoteEl.textContent =
            'Fail-closed policy: revoked signers are unconditionally refused and --allow-untrusted is disabled.';
        } else if (evalRes.hasUntrusted) {
          policyNoteEl.textContent =
            'Untrusted signer detected: toggle --allow-untrusted to permit import or click Trust Key above to import into .ord/key-trust.';
        } else {
          policyNoteEl.textContent =
            'All exporter, device, agent delegator, and tag signers are trusted locally.';
        }
      }

      var prefixInput = document.getElementById('ordb-prefix-input');
      if (prefixInput && prefixInput.value !== opts.prefix) {
        prefixInput.value = opts.prefix;
      }
      var branchInput = document.getElementById('ordb-branch-input');
      if (branchInput && branchInput.value !== opts.branch) {
        branchInput.value = opts.branch;
      }
      var revSelect = document.getElementById('ordb-revision-select');
      if (revSelect) {
        var tips = Array.isArray(selected.tips) ? selected.tips : [];
        var tipOptions = tips.map(function (t) {
          var br = (selected.branches || []).find(function (b) { return b.target === t; });
          return '<option value="' + escapeHtml(t) + '">' + escapeHtml(br ? t + ' (' + br.name + ')' : t) + '</option>';
        }).join('');
        if (revSelect.innerHTML !== tipOptions) {
          revSelect.innerHTML = tipOptions;
        }
        revSelect.disabled = !evalRes.revisionEnabled;
        if (evalRes.selectedRevision) {
          revSelect.value = evalRes.selectedRevision;
        } else if (tips.length > 0) {
          revSelect.value = tips[0];
        }
      }
      var noTagsCb = document.getElementById('ordb-import-no-tags');
      if (noTagsCb) noTagsCb.checked = Boolean(opts.noTags);
      var forceCb = document.getElementById('ordb-import-force');
      if (forceCb) forceCb.checked = Boolean(opts.force);

      var importCmd = buildOrdbImportCommand(selected, opts, evalRes);
      var importPreviewEl = document.getElementById('ordb-import-cmd-preview');
      if (importPreviewEl) {
        importPreviewEl.textContent = importCmd;
      }

      /* Right card: Packaged Refs table + JSON viewer */
      var jsonMode = state.ordbJsonMode === 'verify' ? 'verify' : 'list-refs';
      var listRefsTab = document.getElementById('ordb-json-tab-list-refs');
      var verifyTab = document.getElementById('ordb-json-tab-verify');
      if (listRefsTab) {
        listRefsTab.classList.toggle('is-active', jsonMode === 'list-refs');
        listRefsTab.setAttribute('aria-pressed', String(jsonMode === 'list-refs'));
      }
      if (verifyTab) {
        verifyTab.classList.toggle('is-active', jsonMode === 'verify');
        verifyTab.setAttribute('aria-pressed', String(jsonMode === 'verify'));
      }

      var rightCmdEl = document.getElementById('ordb-right-cmd');
      if (rightCmdEl) {
        rightCmdEl.textContent =
          jsonMode === 'verify'
            ? buildOrdbVerifyCommand(selected, opts)
            : buildOrdbListRefsCommand(selected, opts);
      }

      var refsTbody = document.getElementById('ordb-refs-tbody');
      if (refsTbody) {
        var rows = [];
        if (evalRes.branchOverride) {
          var targetTip = evalRes.selectedRevision || (selected.tips && selected.tips[0]) || 'tip';
          rows.push(
            '<tr><th scope="row">branch</th><td>' +
            escapeHtml(targetTip + ' -> ' + evalRes.branchOverride) +
            '</td></tr>'
          );
        } else if (evalRes.mappedBranches.length > 0) {
          evalRes.mappedBranches.forEach(function (br) {
            rows.push(
              '<tr><th scope="row">branch</th><td>' +
              escapeHtml(br.name + ' -> ' + br.mappedRef) +
              '</td></tr>'
            );
          });
        } else {
          rows.push('<tr><th scope="row">branches</th><td>(none — --no-refs)</td></tr>');
        }

        evalRes.mappedTags.forEach(function (tag) {
          var kindLabel = tag.kind === 'signed' ? 'signed tag' : tag.kind + ' tag';
          var trustSpan = '';
          if (tag.kind === 'signed') {
            var tCls = tag.trustStatus === 'revoked'
              ? 'ordb-tag-trust-revoked'
              : tag.trustStatus === 'untrusted'
                ? 'ordb-tag-trust-untrusted'
                : 'ordb-tag-trust-ok';
            var tTxt = tag.trustStatus === 'revoked'
              ? '(Revoked)'
              : tag.trustStatus === 'untrusted'
                ? '(Untrusted)'
                : '(Trusted)';
            trustSpan = ' <span class="' + tCls + '">' + tTxt + '</span>';
          }
          var skipCls = tag.skipped ? ' class="ordb-ref-skipped"' : '';
          var skipNote = tag.skipped ? ' (skipped)' : '';
          rows.push(
            '<tr><th scope="row">' +
            escapeHtml(kindLabel) +
            '</th><td' +
            skipCls +
            '>' +
            escapeHtml(tag.name) +
            trustSpan +
            escapeHtml(skipNote) +
            '</td></tr>'
          );
        });

        rows.push(
          '<tr><th scope="row">tips</th><td>' +
          escapeHtml((selected.tips || []).join(', ')) +
          '</td></tr>'
        );
        refsTbody.innerHTML = rows.join('');
      }

      var jsonViewer = document.getElementById('ordb-json-viewer');
      if (jsonViewer) {
        jsonViewer.textContent =
          jsonMode === 'verify'
            ? buildOrdbVerifyJson(selected, evalRes)
            : buildOrdbListRefsJson(selected, evalRes);
      }

      var footerVersion = document.getElementById('ordb-footer-version');
      if (footerVersion) {
        footerVersion.textContent = selected.version || 'ordinality-bundle/v2';
      }
    }


    function bindEvents() {
      if (bound) return;
      bound = true;

      ['proof-mode-ocp-btn', 'proof-mode-ordb-btn'].forEach(function (id) {
        var btn = document.getElementById(id);
        if (!btn) return;
        btn.addEventListener('click', function () {
          state = ctx.getState();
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
          state = ctx.getState();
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
          state = ctx.getState();
          state.ordbCreateOpen = false;
          renderOrdbMode();
        });
      }

      ['ordb-create-revset', 'ordb-create-output', 'ordb-create-no-refs', 'ordb-create-no-tags'].forEach(function (id) {
        var el = document.getElementById(id);
        if (!el) return;
        el.addEventListener(el.type === 'checkbox' ? 'change' : 'input', function () {
          state = ctx.getState();
          updateOrdbCreatePreview();
        });
      });

      var ordbCreateForm = document.getElementById('ordb-create-panel');
      if (ordbCreateForm) {
        ordbCreateForm.addEventListener('submit', function (e) {
          e.preventDefault();
          state = ctx.getState();
          var revsetEl = document.getElementById('ordb-create-revset');
          var outputEl = document.getElementById('ordb-create-output');
          var noRefsEl = document.getElementById('ordb-create-no-refs');
          var noTagsEl = document.getElementById('ordb-create-no-tags');
          var revset = String((revsetEl && revsetEl.value) || 'main..feature').trim() || 'main..feature';
          var rawOut = String((outputEl && outputEl.value) || 'handoff-v2.5.ordb').trim() || 'handoff-v2.5.ordb';
          var outputName = rawOut.endsWith('.ordb') ? rawOut : rawOut + '.ordb';
          var noRefs = Boolean(noRefsEl && noRefsEl.checked);
          var noTags = Boolean(noTagsEl && noTagsEl.checked);
          var cmd = buildOrdbCreateCommand({ revset: revset, output: outputName, noRefs: noRefs, noTags: noTags });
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
          var list = getHistoryBundles();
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
          state = ctx.getState();
          var bundle = getSelectedOrdbBundle();
          if (!bundle) return;
          var opts = getOrdbOptions(bundle);
          var flagKey = btn.getAttribute('data-ordb-flag');
          var evalBefore = evaluateOrdbBundle(bundle, opts);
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
          state = ctx.getState();
          var bundle = getSelectedOrdbBundle();
          if (!bundle) return;
          getOrdbOptions(bundle).prefix = ordbPrefixInput.value;
          renderOrdbMode();
        });
      }

      var ordbBranchInput = document.getElementById('ordb-branch-input');
      if (ordbBranchInput) {
        ordbBranchInput.addEventListener('input', function () {
          state = ctx.getState();
          var bundle = getSelectedOrdbBundle();
          if (!bundle) return;
          getOrdbOptions(bundle).branch = ordbBranchInput.value;
          renderOrdbMode();
        });
      }

      var ordbRevSelect = document.getElementById('ordb-revision-select');
      if (ordbRevSelect) {
        ordbRevSelect.addEventListener('change', function () {
          state = ctx.getState();
          var bundle = getSelectedOrdbBundle();
          if (!bundle) return;
          getOrdbOptions(bundle).revision = ordbRevSelect.value;
          renderOrdbMode();
        });
      }

      var ordbNoTagsCb = document.getElementById('ordb-import-no-tags');
      if (ordbNoTagsCb) {
        ordbNoTagsCb.addEventListener('change', function () {
          state = ctx.getState();
          var bundle = getSelectedOrdbBundle();
          if (!bundle) return;
          getOrdbOptions(bundle).noTags = Boolean(ordbNoTagsCb.checked);
          renderOrdbMode();
        });
      }

      var ordbForceCb = document.getElementById('ordb-import-force');
      if (ordbForceCb) {
        ordbForceCb.addEventListener('change', function () {
          state = ctx.getState();
          var bundle = getSelectedOrdbBundle();
          if (!bundle) return;
          getOrdbOptions(bundle).force = Boolean(ordbForceCb.checked);
          renderOrdbMode();
        });
      }

      var ordbCopyCmdBtn = document.getElementById('ordb-copy-cmd-btn');
      if (ordbCopyCmdBtn) {
        ordbCopyCmdBtn.addEventListener('click', function () {
          state = ctx.getState();
          var cmdEl = document.getElementById('ordb-detail-cmd');
          var cmdText = (cmdEl && (cmdEl.title || cmdEl.textContent) || '').trim();
          copyValueText('bundle command', cmdText, document.getElementById('ordb-action-feedback'), ordbCopyCmdBtn);
        });
      }

      var ordbReverifyBtn = document.getElementById('ordb-reverify-btn');
      if (ordbReverifyBtn) {
        ordbReverifyBtn.addEventListener('click', function () {
          state = ctx.getState();
          var bundle = getSelectedOrdbBundle();
          if (!bundle) return;
          var opts = getOrdbOptions(bundle);
          var evalRes = evaluateOrdbBundle(bundle, opts);
          var verifyCmd = buildOrdbVerifyCommand(bundle, opts);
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
          state = ctx.getState();
          var bundle = getSelectedOrdbBundle();
          if (!bundle) return;
          var opts = getOrdbOptions(bundle);
          var evalRes = evaluateOrdbBundle(bundle, opts);
          var importCmd = buildOrdbImportCommand(bundle, opts, evalRes);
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
          state = ctx.getState();
          var bundle = getSelectedOrdbBundle();
          var nextJsonMode = tab.getAttribute('data-ordb-json') === 'verify' ? 'verify' : 'list-refs';
          state.ordbJsonMode = nextJsonMode;
          if (bundle) {
            var opts = getOrdbOptions(bundle);
            var evalRes = evaluateOrdbBundle(bundle, opts);
            if (nextJsonMode === 'list-refs') {
              var listCmd = buildOrdbListRefsCommand(bundle, opts);
              var listOut = evalRes.hasRevoked
                ? 'REFUSED (exit 1): revoked signer fails closed in bundle list-refs.'
                : 'Listed ' + (bundle.branches || []).length + ' branch(es), ' + (bundle.tags || []).length + ' tag(s), ' + (bundle.tips || []).length + ' tip(s) for ' + bundle.filePath + '.';
              appendCliLog('$ ' + listCmd, listOut, evalRes.hasRevoked ? 1 : 0);
            }
          }
          renderOrdbMode();
        });
      });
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
