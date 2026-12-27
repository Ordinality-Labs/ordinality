/* Shared shell state bus, repository selection builder, Action Log renderer,
 * and CLI output formatting helpers for the 10-view Ordinality desktop workbench.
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

  function cloneRepoFixtures(repoId) {
    var byRepo = global.ORD_FIXTURES_BY_REPO || {};
    var source = byRepo[repoId] || global.ORD_FIXTURES;
    return JSON.parse(JSON.stringify(source));
  }

  function syncSelectOptions(selectEl, options, selectedVal) {
    if (!selectEl) return;
    var keyStr = options
      .map(function (o) {
        return o.value + ':' + o.label;
      })
      .join('|');
    if (selectEl.dataset.optionsKey !== keyStr) {
      selectEl.innerHTML = options
        .map(function (o) {
          return (
            '<option value="' +
            escapeHtml(o.value) +
            '">' +
            escapeHtml(o.label) +
            '</option>'
          );
        })
        .join('');
      selectEl.dataset.optionsKey = keyStr;
    }
    if (selectedVal !== undefined && selectedVal !== null) {
      selectEl.value = selectedVal;
    }
  }

  function buildRepoSelections(data, proofState) {
    var firstBridge = data.bridgeRevisions[0];
    var pairKeys = Object.keys(data.rehearsal.pairMatrix || {});
    var diffKeys = Object.keys(data.opDiffEvolog.diffs || {});
    var blameKeys = Object.keys(data.keyTrustBlame.blameFiles || {});
    var provKeys = Object.keys(data.keyTrustBlame.provenanceByRevset || {});
    var defaultRev = data.defaultRevId || (data.actionLogOrder && data.actionLogOrder[0]) || '4091';
    var nextRelease =
      data.hostedPolicy.policyReleases.find(function (r) {
        return !r.activated;
      }) || data.hostedPolicy.policyReleases[0];
    return {
      activeRevId: defaultRev,
      data: data,
      selectedConflictId: data.conflicts[0] ? data.conflicts[0].id : '',
      selectedHunkIndex: 0,
      resolverProofStatus: {},
      selectedBridgeId: firstBridge ? firstBridge.changeId : '',
      selectedBridgeRefFilter: null,
      selectedBridgeFilePath: firstBridge && firstBridge.files[0] ? firstBridge.files[0].path : '',
      selectedTreeSide: 'ord',
      bridgeInspectorMode: 'dry-run',
      selectedProofId: data.proofBundles[0] ? data.proofBundles[0].bundleId : '',
      trustedSigners: proofState.trustedSigners,
      proofFaults: proofState.proofFaults,
      proofScopeInputs: proofState.proofScopeInputs,
      proofDirty: proofState.proofDirty,
      proofVerifications: proofState.proofVerifications,
      proofHighlightKey: proofState.proofHighlightKey,
      selectedLogActor: 'all',
      selectedDelegationNode: 'all',
      selectedOpId: data.actionLog[0] ? data.actionLog[0].opId : '',
      actionLogFilter: 'all',
      actionLogNode: 'all',
      actionLogSelectedId: defaultRev,
      actionLogFileIndex: 0,
      actionLogDryRunOpen: false,
      actionLogUndoConfirmed: false,
      actionLogVerifyCount: 0,
      rehearsalSelectedPair: pairKeys[0] || '',
      rehearsalLastCmd: '$ ord rehearse pairs --base ' + data.rehearsal.base + ' --json',
      rehearsalLastJson: '',
      rehearsalJsonExpanded: false,
      revealedFields: {},
      agentStatusFilter: 'all',
      selectedAgentRun: data.agentGuardrails.runs[0] ? data.agentGuardrails.runs[0].prefix : '',
      agentPaneMode: 'diff',
      agentScopeFilter: '',
      selectedAgentProfile: data.agentGuardrails.activeProfile || 'default',
      selectedOpLogId: data.opDiffEvolog.operations[0] ? data.opDiffEvolog.operations[0].op_id : '',
      selectedOpDiffRange: diffKeys[0] || '',
      opDiffReversed: false,
      opDiffBranchFilter: '',
      selectedEvologRev: '@',
      evologWcFilter: '',
      focusedEvologRev: '',
      selectedBlameFile: blameKeys[0] || '',
      selectedBlameRev: '',
      blameSignerFilter: '',
      selectedProvenanceRevset: provKeys[0] || 'main..@',
      selectedHostedPreset: 'strict-evidence',
      selectedHostedRelease: nextRelease ? nextRelease.id : '',
      hostedDisabledItems: { grants: {}, transfers: {}, evidence: {} }
    };
  }

  function renderActionLogRepoStructure(state) {
    var treeEl = document.getElementById('delegation-tree');
    var cardsEl = document.getElementById('action-cards');
    if (!treeEl || !cardsEl || treeEl.dataset.repoId === state.repoId) return;
    treeEl.dataset.repoId = state.repoId;

    var treeNodes = (state.data && state.data.actionLogTree) || [];
    treeEl.innerHTML = treeNodes
      .map(function (node) {
        var liCls =
          node.indent === 1
            ? ' class="tree-indent-1"'
            : node.indent === 2
              ? ' class="tree-indent-2"'
              : '';
        if (node.kind === 'agent') {
          return (
            '<li' +
            liCls +
            '><button class="tree-node tree-node-agent" data-node="' +
            escapeHtml(node.id) +
            '" aria-pressed="false" type="button">' +
            '<span class="tree-agent-header"><span class="tree-agent-name">' +
            escapeHtml(node.label) +
            '</span></span>' +
            '<span class="tree-agent-meta">' +
            escapeHtml(node.meta || '') +
            '</span>' +
            '<span class="tree-agent-scope" id="warrant-scope-chip">' +
            escapeHtml(node.scope || '') +
            '</span></button></li>'
          );
        }
        var inner =
          node.kind === 'root'
            ? '<span class="tree-node-root">' + escapeHtml(node.label) + '</span>'
            : '<span>' + escapeHtml(node.label) + '</span>';
        return (
          '<li' +
          liCls +
          '><button class="tree-node" data-node="' +
          escapeHtml(node.id) +
          '" aria-pressed="false" type="button">' +
          inner +
          '</button></li>'
        );
      })
      .join('');

    var items = (state.data && state.data.actionLogItems) || {};
    var order = (state.data && state.data.actionLogOrder) || Object.keys(items);
    var undoCfg = (state.data && state.data.actionLogUndo) || null;
    cardsEl.innerHTML = order
      .map(function (id) {
        var item = items[id];
        if (!item) return '';
        var isUndoTarget = undoCfg && undoCfg.targetRevId === id;
        var badgeCls =
          item.actor === 'agent' ? 'card-kind-badge card-kind-agent' : 'card-kind-badge';
        var badgeIdAttr = isUndoTarget ? ' id="' + escapeHtml(undoCfg.badgeId) + '"' : '';
        var summaryHtml = item.cardSummaryMuted
          ? '<span class="card-summary card-summary-muted">' +
            escapeHtml(item.cardSummaryPrefix || '') +
            ' <span class="summary-mono-ink">' +
            escapeHtml(item.cardSummaryTarget || '') +
            '</span></span>'
          : '<span class="card-summary"><span class="' +
            (item.actor === 'agent' ? 'actor-agent' : 'actor-human') +
            '">' +
            escapeHtml(item.cardActorLabel || '') +
            '</span> ' +
            escapeHtml(item.cardVerb || '') +
            ' <span class="' +
            (item.cardSummaryStyle === 'mono' ? 'summary-mono' : 'summary-strong') +
            '">' +
            escapeHtml(item.cardSummaryTarget || '') +
            '</span></span>';
        var undoHtml = '';
        if (isUndoTarget) {
          undoHtml =
            '<div class="card-actions"><div class="card-actions-row">' +
            '<button class="al-btn-primary" id="preview-undo-btn" type="button" aria-expanded="false" aria-controls="dry-run-panel">Preview Undo Run #' +
            escapeHtml(undoCfg.runId) +
            '</button><span class="warrant-tag">' +
            escapeHtml(undoCfg.warrantTag) +
            '</span></div><div class="dry-run-panel is-hidden" id="dry-run-panel" role="region" aria-label="Undo dry-run preview">' +
            '<div class="dry-run-header"><span class="dry-run-status" id="dry-run-status">Dry-run ready</span><span class="dry-run-impact">' +
            escapeHtml(undoCfg.impactSummary) +
            '</span></div><ul class="dry-run-files" aria-label="Planned file operations">' +
            undoCfg.files
              .map(function (f) {
                return (
                  '<li><span class="dry-run-op' +
                  (f.keep ? ' dry-run-op-keep' : '') +
                  '">' +
                  escapeHtml(f.op) +
                  '</span><span>' +
                  escapeHtml(f.label) +
                  '</span></li>'
                );
              })
              .join('') +
            '</ul><div class="dry-run-controls">' +
            '<button class="btn-confirm" id="confirm-undo-btn" type="button">' +
            escapeHtml(undoCfg.confirmButtonLabel) +
            '</button><button class="btn-ghost" id="cancel-undo-btn" type="button">Dismiss</button></div>' +
            '<div class="undo-feedback is-hidden" id="undo-feedback">' +
            escapeHtml(undoCfg.feedbackMessage) +
            '</div></div></div>';
        }
        return (
          '<article class="action-card" data-id="' +
          escapeHtml(item.id) +
          '" data-actor="' +
          escapeHtml(item.actor) +
          '" data-node="' +
          escapeHtml(item.node) +
          '"><button class="action-card-select" type="button" aria-pressed="false">' +
          '<span class="card-top"><span class="card-badges"><span class="card-id">#' +
          escapeHtml(item.id) +
          '</span><span class="' +
          badgeCls +
          '"' +
          badgeIdAttr +
          '>' +
          escapeHtml(item.title) +
          '</span></span><span class="card-time tabular-nums">' +
          escapeHtml(item.cardTime || '') +
          '</span></span>' +
          summaryHtml +
          '</button>' +
          undoHtml +
          '</article>'
        );
      })
      .join('');
  }

  function formatCliLogOutput(state, repoLabel, hasExplicitFilter) {
    if (state.activeView === 'rehearsal-matrix' && !hasExplicitFilter) {
      var cands = (state.data.rehearsal && state.data.rehearsal.candidates) || [];
      return (
        'repo: ' +
        repoLabel +
        '\n' +
        cands
          .map(function (c) {
            return c.id + ' ' + c.name;
          })
          .join('\n')
      );
    }
    var items = (state.data && state.data.actionLogItems) || {};
    var order = (state.data && state.data.actionLogOrder) || Object.keys(items);
    var matchingItems = order
      .map(function (k) {
        return items[k];
      })
      .filter(function (item) {
        if (!item) return false;
        var actorMatch = state.actionLogFilter === 'all' || item.actor === state.actionLogFilter;
        var nodeMatch =
          state.actionLogNode === 'all' ||
          state.actionLogNode === 'root' ||
          item.node === state.actionLogNode;
        return actorMatch && nodeMatch;
      });
    return (
      'repo: ' +
      repoLabel +
      '\n' +
      (matchingItems.length === 0
        ? '0 matching action log events.'
        : matchingItems
            .map(function (item) {
              return '#' + item.id + '  ' + item.node + '  ' + item.title;
            })
            .join('\n'))
    );
  }

  global.OrdShellBus = {
    cloneRepoFixtures: cloneRepoFixtures,
    syncSelectOptions: syncSelectOptions,
    buildRepoSelections: buildRepoSelections,
    renderActionLogRepoStructure: renderActionLogRepoStructure,
    formatCliLogOutput: formatCliLogOutput
  };
})(window);
