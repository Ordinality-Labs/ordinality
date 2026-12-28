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

  function normalizeActionLog(data) {
    var items = (data && data.actionLogItems) || {};
    var order = (data && data.actionLogOrder) || Object.keys(items);
    if (!order.length) return data;
    var legacy = Array.isArray(data.actionLog) ? data.actionLog : [];
    var undoCfg = data.actionLogUndo || null;
    data.actionLog = order
      .map(function (id) {
        var item = items[id];
        if (!item) return null;
        var match = legacy.find(function (e) {
          return (
            (e.id && e.id === id) ||
            (item.proofId && e.proofId === item.proofId) ||
            (item.bridgeId && e.changeId === item.bridgeId)
          );
        });
        var actor =
          item.actor === 'bridge' ||
          (item.node === 'root' && String(item.title || '').indexOf('Bridge') !== -1)
            ? 'bridge'
            : item.actor || (match && match.actorType) || 'human';
        var summaryHtml = item.cardSummaryMuted
          ? escapeHtml(item.cardSummaryPrefix || '') +
            ' <span class="summary-mono-ink">' +
            escapeHtml(item.cardSummaryTarget || '') +
            '</span>'
          : '<span class="' +
            (actor === 'agent' ? 'actor-agent' : 'actor-human') +
            '">' +
            escapeHtml(item.cardActorLabel || '') +
            '</span> ' +
            escapeHtml(item.cardVerb || '') +
            ' <span class="' +
            (item.cardSummaryStyle === 'mono' ? 'summary-mono' : 'summary-strong') +
            '">' +
            escapeHtml(item.cardSummaryTarget || '') +
            '</span>';
        var paths =
          item.paths ||
          (match && match.paths) ||
          (item.files || []).map(function (f) {
            return f.path;
          });
        var isUndoTarget = undoCfg && undoCfg.targetRevId === id;
        return Object.assign({}, item, {
          id: id,
          opId: item.opId || (match && match.opId) || 'op_' + id,
          runId:
            item.runId !== undefined
              ? item.runId
              : match && match.runId !== undefined
                ? match.runId
                : isUndoTarget
                  ? undoCfg.runId
                  : null,
          changeId: item.changeId || (match && match.changeId) || item.bridgeId || 'ord-change-' + id,
          actor: actor,
          actorType: actor,
          node: item.node || (match && match.delegationNode) || 'root',
          delegationNode: item.node || (match && match.delegationNode) || 'root',
          timeLabel: item.timeLabel || item.cardTime || 'just now',
          summaryHtml: item.summaryHtml || summaryHtml,
          summaryMuted: Boolean(item.cardSummaryMuted || item.summaryMuted),
          summary:
            item.summary ||
            (match && match.summary) ||
            (item.cardSummaryMuted
              ? (item.cardSummaryPrefix || '') + ' ' + (item.cardSummaryTarget || '')
              : (item.cardActorLabel || '') +
                ' ' +
                (item.cardVerb || '') +
                ' ' +
                (item.cardSummaryTarget || '')),
          warrantTag: item.warrantTag || (isUndoTarget ? undoCfg.warrantTag : null),
          reversible: item.reversible !== false,
          reverted: Boolean(item.reverted),
          preservedLabel:
            item.preservedLabel || (match && match.preservedLabel) || 'prior checkpoints',
          paths: paths
        });
      })
      .filter(Boolean);
    return data;
  }

  function cloneRepoFixtures(repoId) {
    var byRepo = global.ORD_FIXTURES_BY_REPO || {};
    var source = byRepo[repoId] || global.ORD_FIXTURES;
    return normalizeActionLog(JSON.parse(JSON.stringify(source)));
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
    var maxActionId = (data.actionLog || []).reduce(function (acc, entry) {
      var num = parseInt(entry.id, 10);
      return !isNaN(num) && num > acc ? num : acc;
    }, 4092);
    return {
      activeRevId: defaultRev,
      data: data,
      nextActionLogId: maxActionId + 1,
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
      selectedKeyShortId:
        data.keyTrustBlame && data.keyTrustBlame.keys && data.keyTrustBlame.keys[0]
          ? data.keyTrustBlame.keys[0].short_id
          : '',
      keyLabelDraft: '',
      keyRevokeReasonDraft: '',
      keyManifestDryRun: false,
      keyRotateCounter: 1,
      selectedHostedPreset: 'strict-evidence',
      selectedHostedRelease: nextRelease ? nextRelease.id : '',
      hostedDisabledItems: { grants: {}, transfers: {}, evidence: {} },
      hostedClientMode: false,
      hostedApproveDigestInput: '',
      activeWorkspaceName: 'default',
      sparsePatterns: ['src/auth/**'],
      bisectActive: false
    };
  }

  function renderActionLogRepoStructure(state) {
    var treeEl = document.getElementById('delegation-tree');
    if (!treeEl || treeEl.dataset.repoId === state.repoId) return;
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
  }

  function formatCliLogOutput(state, repoLabel, hasExplicitFilter, matchesFilterFn) {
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
    var entries = (state.data && state.data.actionLog) || [];
    var matchingItems = entries.filter(function (item) {
      if (!item) return false;
      if (typeof matchesFilterFn === 'function') return matchesFilterFn(item);
      var actor = item.actor || item.actorType || 'human';
      var node = item.node || item.delegationNode || 'root';
      var actorMatch = state.actionLogFilter === 'all' || actor === state.actionLogFilter;
      var nodeMatch =
        state.actionLogNode === 'all' || state.actionLogNode === 'root' || node === state.actionLogNode;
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
              return (
                '#' +
                item.id +
                '  ' +
                (item.node || item.delegationNode) +
                '  ' +
                item.title +
                (item.reverted ? ' (Reverted)' : '')
              );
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
