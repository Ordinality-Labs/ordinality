(function () {
  'use strict';

  function cloneFixtures() {
    return JSON.parse(JSON.stringify(window.ORD_FIXTURES));
  }

  var ALL_VIEWS = [
    'action-log',
    'conflict-resolver',
    'offline-proofs',
    'git-bridge',
    'rehearsal-matrix',
    'agent-guardrails',
    'op-diff-evolog',
    'key-trust-blame',
    'hosted-policy-gates'
  ];

  function createInitialState() {
    return {
      activeView: 'conflict-resolver',
      data: cloneFixtures(),
      selectedConflictId: 'token-rs',
      selectedHunkIndex: 0,
      selectedBridgeId: 'ord-change-7c1b',
      bridgeInspectorMode: 'dry-run',
      selectedProofId: 'pcc_8f2a9c41',
      selectedLogActor: 'all',
      selectedOpId: 'op_91f4c2',
      rehearsalSelectedPair: '#4091|#4093',
      rehearsalLastCmd: '$ ord rehearse pairs --base main --json',
      rehearsalLastJson: '',
      agentStatusFilter: 'all',
      selectedAgentRun: 'dc1b867b',
      agentPaneMode: 'diff',
      selectedAgentProfile: 'default',
      selectedOpLogId: 'op_91f4c2',
      selectedOpDiffRange: 'op_91f1d0..op_91f4c2',
      selectedEvologRev: '@',
      selectedBlameFile: 'src/auth/token.rs',
      selectedProvenanceRevset: 'main..@',
      selectedHostedPreset: 'strict-evidence',
      selectedHostedRelease: 'policy-release-v4-draft.rec',
      cliLog: [
        {
          cmd: '$ ord status',
          out: 'colocated .ord <-> .git (synced) | 2 conflicted files | 1 parked revision | 0 uncommitted drift'
        }
      ]
    };
  }

  let state = createInitialState();

  function cliEnvelope(command, data) {
    return JSON.stringify({
      schema: 'ordinality.cli.v1',
      command: command,
      ok: true,
      data: data
    });
  }

  function escapeHtml(str) {
    return String(str)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }

  function appendCliLog(cmd, out) {
    state.cliLog.unshift({ cmd: cmd, out: out });
    renderCliDrawer();
  }

  function getParkedCount() {
    return state.data.bridgeRevisions.filter(function (r) {
      return r.status === 'Parked';
    }).length;
  }

  function switchView(viewName, updateHash) {
    if (ALL_VIEWS.indexOf(viewName) === -1) {
      viewName = 'conflict-resolver';
    }
    state.activeView = viewName;
    document.querySelectorAll('.nav-tab').forEach(function (tab) {
      if (tab.getAttribute('data-view') === viewName) {
        tab.setAttribute('aria-current', 'page');
      } else {
        tab.removeAttribute('aria-current');
      }
    });
    document.querySelectorAll('.view-panel').forEach(function (panel) {
      if (panel.getAttribute('data-view-panel') === viewName) {
        panel.classList.add('is-active');
      } else {
        panel.classList.remove('is-active');
      }
    });
    if (updateHash !== false) {
      window.history.replaceState(null, '', '#' + viewName);
    }
  }

  /* ── Conflict Resolver Rendering ──────────────────────────────────────── */

  function getSelectedConflict() {
    return (
      state.data.conflicts.find(function (c) {
        return c.id === state.selectedConflictId;
      }) || state.data.conflicts[0]
    );
  }

  function renderConflictQueue() {
    var list = document.getElementById('conflict-queue-list');
    var unresolvedCount = state.data.conflicts.filter(function (c) {
      return !c.saved;
    }).length;
    document.getElementById('conflict-queue-count').textContent = String(unresolvedCount);

    list.innerHTML = state.data.conflicts
      .map(function (file) {
        var resolved = file.hunks.filter(function (h) {
          return h.status === 'resolved';
        }).length;
        var total = file.hunks.length;
        var isSelected = file.id === state.selectedConflictId;
        var hunkLabel = total === 1 ? '1 hunk' : total + ' hunks';
        var metaClass = isSelected ? 'queue-hunks-active' : 'queue-hunks-muted';
        var rightLabel = file.saved ? 'saved' : resolved + '/' + total;
        return (
          '<li>' +
          '<button type="button" class="queue-item-btn' +
          (isSelected ? ' is-selected' : '') +
          '" data-conflict-id="' +
          escapeHtml(file.id) +
          '">' +
          '<div class="queue-path">' +
          escapeHtml(file.path) +
          '</div>' +
          '<div class="queue-meta">' +
          '<span class="' +
          metaClass +
          '">' +
          escapeHtml(hunkLabel) +
          '</span>' +
          '<span class="mono text-muted">' +
          escapeHtml(rightLabel) +
          '</span>' +
          '</div>' +
          '</button>' +
          '</li>'
        );
      })
      .join('');

    list.querySelectorAll('.queue-item-btn').forEach(function (btn) {
      btn.addEventListener('click', function () {
        state.selectedConflictId = btn.getAttribute('data-conflict-id');
        state.selectedHunkIndex = 0;
        document.getElementById('resolver-save-feedback').textContent = '';
        renderConflictResolver();
      });
    });

    var parked = getParkedCount();
    document.getElementById('resolver-bridge-status').textContent =
      parked === 0 ? '0 parked, .git synced' : parked + ' parked, .git synced';
  }

  function renderDiffColumn(title, badge, headClass, lines, sideType) {
    var linesHtml = lines
      .map(function (line) {
        var rowClass = 'code-line';
        var prefix = '';
        if (line.diff) {
          if (sideType === 'base') {
            rowClass += ' is-base-diff';
          } else if (sideType === 'ours') {
            rowClass += ' is-ours-diff';
            prefix = '<span class="diff-marker-ours">+</span>   ';
          } else if (sideType === 'theirs') {
            rowClass += ' is-theirs-diff';
            prefix = '<span class="diff-marker-theirs">+</span>   ';
          }
        }
        return (
          '<div class="' +
          rowClass +
          '">' +
          '<span class="code-line-num">' +
          escapeHtml(line.num) +
          '</span>' +
          '<span class="code-line-text">' +
          prefix +
          escapeHtml(line.text) +
          '</span>' +
          '</div>'
        );
      })
      .join('');

    return (
      '<div class="diff-col">' +
      '<div class="diff-col-head ' +
      headClass +
      '">' +
      '<span>' +
      escapeHtml(title) +
      '</span>' +
      '<span class="mono">' +
      escapeHtml(badge) +
      '</span>' +
      '</div>' +
      '<div class="diff-code" tabindex="0" role="region" aria-label="' +
      escapeHtml(title + ' diff code') +
      '">' +
      linesHtml +
      '</div>' +
      '</div>'
    );
  }

  function renderConflictResolver() {
    renderConflictQueue();
    var file = getSelectedConflict();
    if (state.selectedHunkIndex >= file.hunks.length) {
      state.selectedHunkIndex = 0;
    }
    var activeHunk = file.hunks[state.selectedHunkIndex];

    document.getElementById('resolver-file-path').textContent = file.path;
    document.getElementById('resolver-hunk-indicator').textContent =
      'Hunk ' + (state.selectedHunkIndex + 1) + ' of ' + file.hunks.length;
    document.getElementById('resolver-hunk-lines').textContent = activeHunk.range;
    document.getElementById('hunk-toolbar-label').textContent =
      'Hunk ' + activeHunk.index + ' Resolution:';

    var diffGrid = document.getElementById('resolver-diff-grid');
    diffGrid.innerHTML =
      renderDiffColumn('Base', activeHunk.baseVersion, 'diff-head-base', activeHunk.baseLines, 'base') +
      renderDiffColumn(activeHunk.oursLabel, activeHunk.oursStats, 'diff-head-ours', activeHunk.oursLines, 'ours') +
      renderDiffColumn(activeHunk.theirsLabel, activeHunk.theirsStats, 'diff-head-theirs', activeHunk.theirsLines, 'theirs');

    document.querySelectorAll('#hunk-actions button').forEach(function (btn) {
      var choice = btn.getAttribute('data-choice');
      if (activeHunk.choice === choice) {
        btn.className = 'btn btn-primary';
      } else {
        btn.className = 'btn';
      }
    });

    var badgesEl = document.getElementById('resolved-status-badges');
    badgesEl.innerHTML = file.hunks
      .map(function (h) {
        var cls = h.status === 'resolved' ? 'badge badge-accent' : 'badge badge-warn';
        var label = 'Hunk ' + h.index + ': ' + (h.status === 'resolved' ? 'Resolved' : 'Pending');
        return '<span class="' + cls + '">' + escapeHtml(label) + '</span>';
      })
      .join('');

    var hunksContainer = document.getElementById('resolved-hunks-container');
    hunksContainer.innerHTML = file.hunks
      .map(function (h, idx) {
        var isResolved = h.status === 'resolved';
        var cardCls = isResolved ? 'hunk-card is-resolved' : 'hunk-card is-pending';
        var choiceTitle = 'Pending Selection';
        if (h.choice === 'ours') {
          choiceTitle = h.oursLabel;
        } else if (h.choice === 'theirs') {
          choiceTitle = h.theirsLabel;
        } else if (h.choice === 'both') {
          choiceTitle = 'Combined (Ours + Theirs)';
        } else if (h.choice === 'manual') {
          choiceTitle = 'Manual Edit';
        }
        return (
          '<div class="' +
          cardCls +
          '" data-hunk-card-index="' +
          idx +
          '">' +
          '<div class="hunk-card-head">' +
          '<span>Hunk ' +
          h.index +
          ' — ' +
          escapeHtml(choiceTitle) +
          '</span>' +
          '<span class="mono">' +
          escapeHtml(h.previewRange) +
          '</span>' +
          '</div>' +
          '<pre class="hunk-card-editor" contenteditable="true" data-hunk-editor="' +
          idx +
          '">' +
          escapeHtml(h.resolvedText) +
          '</pre>' +
          '</div>'
        );
      })
      .join('');

    hunksContainer.querySelectorAll('.hunk-card').forEach(function (card) {
      card.addEventListener('click', function () {
        var idx = Number(card.getAttribute('data-hunk-card-index'));
        if (idx !== state.selectedHunkIndex) {
          state.selectedHunkIndex = idx;
          renderConflictResolver();
        }
      });
    });

    hunksContainer.querySelectorAll('[data-hunk-editor]').forEach(function (editor) {
      editor.addEventListener('input', function () {
        var idx = Number(editor.getAttribute('data-hunk-editor'));
        var targetHunk = file.hunks[idx];
        targetHunk.resolvedText = editor.textContent || '';
        if (targetHunk.resolvedText.indexOf('<<<<<<<') === -1) {
          targetHunk.status = 'resolved';
          if (!targetHunk.choice) {
            targetHunk.choice = 'manual';
          }
          renderConflictQueue();
        }
      });
    });

    /* Right Offline Proof & Receipt Pane */
    document.getElementById('resolver-proof-id').textContent = file.proof.bundleId;
    document.getElementById('resolver-proof-sig').textContent = file.proof.ed25519Check;
    document.getElementById('resolver-proof-hash').textContent = file.proof.blake3TreeMatch;
    document.getElementById('resolver-proof-scope').textContent = file.proof.warrantScope;
    document.getElementById('resolver-proof-signer').textContent = file.proof.signer;
    document.getElementById('resolver-proof-parent').textContent = file.proof.parent;
    document.getElementById('resolver-proof-mode').textContent = file.proof.mode;
  }

  /* ── Git Bridge Rendering ─────────────────────────────────────────────── */

  function getSelectedBridgeRevision() {
    return (
      state.data.bridgeRevisions.find(function (r) {
        return r.changeId === state.selectedBridgeId;
      }) || state.data.bridgeRevisions[0]
    );
  }

  function statusBadgeClass(status) {
    if (status === 'Parked') return 'badge badge-warn';
    if (status === 'Ahead by 1') return 'badge badge-accent';
    return 'badge';
  }

  function renderGitBridge() {
    var parkedCount = getParkedCount();
    document.getElementById('bridge-parked-count').textContent =
      parkedCount === 1 ? '1 revision' : parkedCount + ' revisions';
    document.getElementById('bridge-drift-count').textContent =
      state.data.repo.uncommittedDrift + ' drift';

    var refList = document.getElementById('bridge-ref-list');
    document.getElementById('bridge-ref-count').textContent =
      state.data.repo.refMappings.length + ' active';
    refList.innerHTML = state.data.repo.refMappings
      .map(function (ref) {
        if (ref.kind === 'branch') {
          return (
            '<div class="ref-card">' +
            '<div class="ref-name">' +
            escapeHtml(ref.ordRef) +
            '</div>' +
            '<div class="ref-target">' +
            '<span class="text-accent">-&gt; ' +
            escapeHtml(ref.gitRef) +
            '</span>' +
            '</div>' +
            '</div>'
          );
        }
        return (
          '<div class="ref-card">' +
          '<div class="ref-name">' +
          escapeHtml(ref.ordRef) +
          '</div>' +
          '<div class="ref-target">' +
          '<span>' +
          escapeHtml(ref.detail) +
          '</span>' +
          '<span>' +
          escapeHtml(ref.gitRef) +
          '</span>' +
          '</div>' +
          '</div>'
        );
      })
      .join('');

    var tbody = document.getElementById('bridge-revisions-tbody');
    document.getElementById('bridge-revisions-count').textContent =
      state.data.bridgeRevisions.length + ' revisions';
    document.getElementById('bridge-table-summary').textContent =
      'Showing ' +
      state.data.bridgeRevisions.length +
      ' of ' +
      state.data.bridgeRevisions.length +
      ' tracked bridge revisions';

    tbody.innerHTML = state.data.bridgeRevisions
      .map(function (rev) {
        var isSelected = rev.changeId === state.selectedBridgeId;
        var primaryAction = '';
        if (rev.status === 'Parked') {
          primaryAction =
            '<button type="button" class="btn btn-sm" data-row-action="preview-import" data-change-id="' +
            escapeHtml(rev.changeId) +
            '">Preview Import</button>';
        } else if (rev.status === 'Ahead by 1') {
          primaryAction =
            '<button type="button" class="btn btn-sm" data-row-action="re-park" data-change-id="' +
            escapeHtml(rev.changeId) +
            '">Re-park</button>';
        }
        return (
          '<tr class="' +
          (isSelected ? 'is-selected' : '') +
          '" data-change-id="' +
          escapeHtml(rev.changeId) +
          '">' +
          '<td class="mono" style="font-size: 12px; font-weight: ' +
          (isSelected ? '600' : '400') +
          ';">' +
          escapeHtml(rev.changeId) +
          '</td>' +
          '<td class="mono text-muted" style="font-size: 12px;">' +
          escapeHtml(rev.gitSha) +
          '</td>' +
          '<td><span class="' +
          statusBadgeClass(rev.status) +
          '">' +
          escapeHtml(rev.status) +
          '</span></td>' +
          '<td class="text-right"><div class="table-actions">' +
          primaryAction +
          '<button type="button" class="btn btn-sm" data-row-action="inspect-diff" data-change-id="' +
          escapeHtml(rev.changeId) +
          '">Inspect Diff</button>' +
          '</div></td>' +
          '</tr>'
        );
      })
      .join('');

    tbody.querySelectorAll('tr').forEach(function (row) {
      row.addEventListener('click', function (e) {
        if (e.target.closest('button')) return;
        state.selectedBridgeId = row.getAttribute('data-change-id');
        state.bridgeInspectorMode = 'dry-run';
        renderGitBridge();
      });
    });

    tbody.querySelectorAll('[data-row-action]').forEach(function (btn) {
      btn.addEventListener('click', function (e) {
        e.stopPropagation();
        var action = btn.getAttribute('data-row-action');
        var changeId = btn.getAttribute('data-change-id');
        var rev = state.data.bridgeRevisions.find(function (r) {
          return r.changeId === changeId;
        });
        if (!rev) return;
        state.selectedBridgeId = changeId;

        if (action === 'preview-import') {
          state.bridgeInspectorMode = 'dry-run';
          appendCliLog('$ ord git sync --dry-run ' + rev.changeId, rev.dryRunOutput);
        } else if (action === 're-park') {
          rev.status = 'Parked';
          rev.dryRunOutput =
            '+ re-parked ' +
            rev.changeId +
            ' (' +
            rev.gitSha +
            ')\n~ awaiting explicit ord git sync to export refs/ord/heads/main -> refs/heads/main';
          state.bridgeInspectorMode = 'dry-run';
          appendCliLog('$ ord git park ' + rev.changeId, 'Parked ' + rev.changeId + ' (' + rev.gitSha + ')');
        } else if (action === 'inspect-diff') {
          state.bridgeInspectorMode = 'diff';
          appendCliLog('$ ord diff --bridge ' + rev.changeId, rev.diffSummary);
        }
        renderGitBridge();
        renderConflictQueue();
      });
    });

    /* Right Ref & Tree Inspector */
    var selected = getSelectedBridgeRevision();
    document.getElementById('inspector-subtitle').textContent =
      selected.changeId + ' (' + selected.gitSha + ')';
    var badgeEl = document.getElementById('inspector-badge');
    badgeEl.textContent = selected.status;
    badgeEl.className = statusBadgeClass(selected.status);

    document.getElementById('git-tree-hash').textContent = selected.gitTree;
    document.getElementById('git-tree-ref').textContent = selected.gitRef;
    document.getElementById('ord-tree-hash').textContent = selected.ordTree;
    document.getElementById('ord-tree-ref').textContent = selected.ordRef;

    document.getElementById('affected-files-count').textContent =
      selected.files.length + (selected.files.length === 1 ? ' file' : ' files');
    document.getElementById('affected-files-list').innerHTML = selected.files
      .map(function (f) {
        return (
          '<div class="affected-file-row">' +
          '<div class="file-header-left" style="gap: 6px;">' +
          '<span class="mono text-accent" style="font-size: 11px; font-weight: 600;">' +
          escapeHtml(f.status) +
          '</span>' +
          '<span class="mono" style="font-size: 12px;">' +
          escapeHtml(f.path) +
          '</span>' +
          '</div>' +
          '<span class="mono text-muted" style="font-size: 11px;">' +
          escapeHtml(f.delta) +
          '</span>' +
          '</div>'
        );
      })
      .join('');

    if (state.bridgeInspectorMode === 'diff') {
      document.getElementById('inspector-preview-label').textContent = 'TREE DIFF INSPECTOR';
      document.getElementById('dry-run-cmd').textContent = '$ ord diff --bridge ' + selected.changeId;
      document.getElementById('dry-run-output').textContent = selected.diffSummary;
    } else {
      document.getElementById('inspector-preview-label').textContent = 'DRY-RUN PREVIEW';
      document.getElementById('dry-run-cmd').textContent = '$ ord git sync --dry-run';
      document.getElementById('dry-run-output').textContent = selected.dryRunOutput;
    }
  }

  /* ── Offline Proofs Rendering ─────────────────────────────────────────── */

  function renderOfflineProofs() {
    var bundles = state.data.proofBundles;
    document.getElementById('proof-bundles-count').textContent = String(bundles.length);
    var selected =
      bundles.find(function (b) {
        return b.bundleId === state.selectedProofId;
      }) || bundles[0];

    var list = document.getElementById('proof-bundles-list');
    list.innerHTML = bundles
      .map(function (b) {
        var isSelected = b.bundleId === selected.bundleId;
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
          '</span>' +
          '<span class="mono text-muted">' +
          escapeHtml(b.ed25519Check) +
          '</span>' +
          '</div>' +
          '</button>' +
          '</li>'
        );
      })
      .join('');

    list.querySelectorAll('.queue-item-btn').forEach(function (btn) {
      btn.addEventListener('click', function () {
        state.selectedProofId = btn.getAttribute('data-proof-id');
        document.getElementById('proof-verify-feedback').textContent = '';
        renderOfflineProofs();
      });
    });

    document.getElementById('proof-detail-title').textContent = selected.bundleId;
    document.getElementById('proof-detail-verdict').textContent = selected.verdict;
    document.getElementById('proof-detail-meta').innerHTML =
      '<div class="kv-row"><span class="kv-label">Bundle file</span><span class="kv-val">' +
      escapeHtml(selected.filePath) +
      '</span></div>' +
      '<div class="kv-row"><span class="kv-label">Change ID</span><span class="kv-val">' +
      escapeHtml(selected.changeId) +
      '</span></div>' +
      '<div class="kv-row"><span class="kv-label">Signer device</span><span class="kv-val">' +
      escapeHtml(selected.signer) +
      '</span></div>' +
      '<div class="kv-row"><span class="kv-label">Local warrant scope</span><span class="kv-val">' +
      escapeHtml(selected.warrantScope) +
      '</span></div>' +
      '<div class="kv-row"><span class="kv-label">Tree hash</span><span class="kv-val">' +
      escapeHtml(selected.treeDigest) +
      '</span></div>';

    document.getElementById('proof-checks-list').innerHTML = selected.checks
      .map(function (chk) {
        return (
          '<div class="affected-file-row">' +
          '<div>' +
          '<div style="font-size: 12px; font-weight: 500;">' +
          escapeHtml(chk.name) +
          '</div>' +
          '<div class="mono text-muted" style="font-size: 11px;">' +
          escapeHtml(chk.detail) +
          '</div>' +
          '</div>' +
          '<span class="badge badge-accent badge-mono">' +
          escapeHtml(chk.status) +
          '</span>' +
          '</div>'
        );
      })
      .join('');

    document.getElementById('proof-json-viewer').textContent = JSON.stringify(
      selected.showJson,
      null,
      2
    );
  }

  /* ── Action Log Rendering ─────────────────────────────────────────────── */

  function renderActionLog() {
    var allOps = state.data.actionLog;
    document.getElementById('count-actor-all').textContent = String(allOps.length);
    document.getElementById('count-actor-human').textContent = String(
      allOps.filter(function (o) {
        return o.actorType === 'human';
      }).length
    );
    document.getElementById('count-actor-agent').textContent = String(
      allOps.filter(function (o) {
        return o.actorType === 'agent';
      }).length
    );
    document.getElementById('count-actor-bridge').textContent = String(
      allOps.filter(function (o) {
        return o.actorType === 'bridge';
      }).length
    );

    var filtered =
      state.selectedLogActor === 'all'
        ? allOps
        : allOps.filter(function (o) {
            return o.actorType === state.selectedLogActor;
          });

    document.getElementById('log-visible-count').textContent =
      filtered.length + (filtered.length === 1 ? ' operation' : ' operations');

    var selected =
      filtered.find(function (o) {
        return o.opId === state.selectedOpId;
      }) || filtered[0];

    var tbody = document.getElementById('action-log-tbody');
    tbody.innerHTML = filtered
      .map(function (op) {
        var isSelected = selected && op.opId === selected.opId;
        var badgeCls = op.status.indexOf('conflict') !== -1 || op.status.indexOf('parked') !== -1
          ? 'badge badge-warn'
          : 'badge badge-accent';
        return (
          '<tr class="' +
          (isSelected ? 'is-selected' : '') +
          '" data-op-id="' +
          escapeHtml(op.opId) +
          '">' +
          '<td class="mono" style="font-size: 12px; font-weight: ' +
          (isSelected ? '600' : '400') +
          ';">' +
          escapeHtml(op.opId) +
          '</td>' +
          '<td class="mono text-muted" style="font-size: 12px;">' +
          escapeHtml(op.changeId) +
          '</td>' +
          '<td>' +
          escapeHtml(op.actorLabel) +
          '</td>' +
          '<td><span class="' +
          badgeCls +
          '">' +
          escapeHtml(op.status) +
          '</span></td>' +
          '<td class="mono text-muted text-right" style="font-size: 11px;">' +
          escapeHtml(op.timestamp) +
          '</td>' +
          '</tr>'
        );
      })
      .join('');

    tbody.querySelectorAll('tr').forEach(function (row) {
      row.addEventListener('click', function () {
        state.selectedOpId = row.getAttribute('data-op-id');
        document.getElementById('log-undo-feedback').textContent = '';
        renderActionLog();
      });
    });

    if (selected) {
      document.getElementById('log-detail-op').textContent = selected.opId;
      document.getElementById('log-detail-change').textContent = selected.changeId;
      document.getElementById('log-detail-status').textContent = selected.status;
      document.getElementById('log-detail-cmd').textContent = '$ ' + selected.command;
      document.getElementById('log-detail-summary').textContent = selected.summary;
      document.getElementById('log-detail-paths').innerHTML = selected.paths
        .map(function (p) {
          return (
            '<div class="affected-file-row"><span class="mono" style="font-size: 12px;">' +
            escapeHtml(p) +
            '</span><span class="mono text-muted" style="font-size: 11px;">tracked</span></div>'
          );
        })
        .join('');
    }
  }

  /* ── View 5: Rehearsal Matrix Rendering ───────────────────────────────── */

  function pairKey(aId, bId) {
    return aId < bId ? aId + '|' + bId : bId + '|' + aId;
  }

  function buildRehearsalPairsPayload() {
    var reh = state.data.rehearsal;
    var active = reh.candidates.filter(function (c) {
      return c.availability === 'available' && c.selected;
    });
    var pairs = [];
    for (var i = 0; i < active.length; i++) {
      for (var j = i + 1; j < active.length; j++) {
        var key = pairKey(active[i].id, active[j].id);
        var entry = reh.pairMatrix[key] || {
          a: active[i].id,
          b: active[j].id,
          class: 'clean_disjoint',
          shared_paths: [],
          conflicts: [],
          error: null
        };
        pairs.push({
          a: i,
          b: j,
          pair_ids: [active[i].id, active[j].id],
          class: entry.class,
          shared_paths: entry.shared_paths,
          conflicts: entry.conflicts.map(function (c) {
            return { path: c.path, kind: c.kind };
          }),
          error: entry.error
        });
      }
    }
    return {
      schema: 'pqvcs/rehearsal/v1',
      stage: 'pairs',
      base: Object.assign({ name: reh.base }, reh.bases[reh.base] || reh.bases.main),
      complete: true,
      overlay_cap_mib: reh.overlayCapMib,
      overlay_used_mib: active.reduce(function (acc, c) {
        return acc + c.overlayMib;
      }, 0),
      candidates: active.map(function (c, idx) {
        return {
          index: idx,
          source: c.source,
          name: c.id + ' ' + c.name,
          head: c.head,
          availability: c.availability,
          state: 'rehearsed'
        };
      }),
      pairs: pairs
    };
  }

  function buildRehearsalInventoryPayload() {
    var reh = state.data.rehearsal;
    return {
      schema: 'pqvcs/rehearsal-inventory/v1',
      limit: 256,
      total: reh.candidates.length,
      truncated: false,
      omitted: 0,
      candidates: reh.candidates.map(function (c) {
        return {
          source: c.source,
          name: c.id + ' ' + c.name,
          head: c.head,
          base: reh.base,
          state: c.state,
          reason: c.reason,
          next_step: c.next_step
        };
      })
    };
  }

  function renderRehearsalMatrix() {
    var reh = state.data.rehearsal;
    var active = reh.candidates.filter(function (c) {
      return c.availability === 'available' && c.selected;
    });
    var usedMib = active.reduce(function (acc, c) {
      return acc + c.overlayMib;
    }, 0);

    document.getElementById('rehearsal-candidates-heading').textContent =
      'CANDIDATES \u00b7 ' + reh.candidates.length + ' local';
    document.getElementById('rehearsal-base-select').value = reh.base;
    document.getElementById('rehearsal-cap-summary').textContent =
      'Base: ' + reh.base + ' \u00b7 Cap: ' + usedMib + ' / ' + reh.overlayCapMib + ' MiB';
    document.getElementById('rehearsal-matrix-dims').textContent =
      active.length + ' \u00d7 ' + active.length + ' active';

    var listEl = document.getElementById('rehearsal-candidate-list');
    listEl.innerHTML = reh.candidates
      .map(function (c) {
        var isAvail = c.availability === 'available';
        var rowCls = 'candidate-row' + (isAvail && c.selected ? ' is-checked' : '') + (!isAvail ? ' is-disabled' : '');
        return (
          '<li class="' +
          rowCls +
          '">' +
          '<label class="candidate-label">' +
          '<input type="checkbox" data-rehearse-candidate="' +
          escapeHtml(c.id) +
          '"' +
          (c.selected ? ' checked' : '') +
          (!isAvail ? ' disabled' : '') +
          '>' +
          '<span>' +
          escapeHtml(c.id + ' ' + c.name) +
          '</span>' +
          '</label>' +
          '<span class="code-chip">(' +
          escapeHtml(c.state) +
          ')</span>' +
          '</li>'
        );
      })
      .join('');

    listEl.querySelectorAll('[data-rehearse-candidate]').forEach(function (cb) {
      cb.addEventListener('change', function () {
        var cid = cb.getAttribute('data-rehearse-candidate');
        var target = reh.candidates.find(function (item) {
          return item.id === cid;
        });
        if (!target || target.availability !== 'available') return;
        target.selected = cb.checked;
        var nextActive = reh.candidates.filter(function (item) {
          return item.availability === 'available' && item.selected;
        });
        if (nextActive.length >= 2) {
          state.rehearsalSelectedPair = pairKey(nextActive[0].id, nextActive[1].id);
        } else {
          state.rehearsalSelectedPair = '';
        }
        var cmd = '$ ord rehearse pairs --base ' + reh.base + ' --json';
        var jsonOut = cliEnvelope('rehearse pairs', buildRehearsalPairsPayload());
        state.rehearsalLastCmd = cmd;
        state.rehearsalLastJson = jsonOut;
        appendCliLog(cmd, jsonOut);
        renderRehearsalMatrix();
      });
    });

    /* Matrix Table */
    var tableEl = document.getElementById('rehearsal-matrix-table');
    if (active.length < 2) {
      tableEl.innerHTML =
        '<tbody><tr><td style="padding: 20px;" class="text-muted">Select at least two ready candidates to rehearse pairwise merges.</td></tr></tbody>';
    } else {
      var headRow =
        '<thead><tr><th>Pair</th>' +
        active
          .map(function (c) {
            return '<th>' + escapeHtml(c.id) + '</th>';
          })
          .join('') +
        '</tr></thead>';
      var bodyRows = active
        .map(function (rowCand) {
          var cells = active
            .map(function (colCand) {
              if (rowCand.id === colCand.id) {
                return '<td class="matrix-cell-diag">\u2014</td>';
              }
              var k = pairKey(rowCand.id, colCand.id);
              var pair = reh.pairMatrix[k] || {
                class: 'clean_disjoint',
                conflicts: [],
                shared_paths: []
              };
              var isSel = state.rehearsalSelectedPair === k;
              var btnCls = 'matrix-cell-btn';
              var label = 'Clean';
              if (pair.class === 'conflict') {
                btnCls += ' is-conflict';
                label = 'Conflict (' + pair.conflicts.length + ')';
              } else if (pair.class === 'clean_overlap') {
                btnCls += ' is-overlap';
                label = 'Clean (overlap)';
              } else {
                btnCls += ' is-clean';
              }
              if (isSel) {
                btnCls += ' is-selected';
              }
              return (
                '<td><button type="button" class="' +
                btnCls +
                '" data-rehearse-pair="' +
                escapeHtml(k) +
                '" aria-pressed="' +
                String(isSel) +
                '">' +
                escapeHtml(label) +
                '</button></td>'
              );
            })
            .join('');
          return '<tr><th>' + escapeHtml(rowCand.id) + '</th>' + cells + '</tr>';
        })
        .join('');
      tableEl.innerHTML = headRow + '<tbody>' + bodyRows + '</tbody>';

      tableEl.querySelectorAll('[data-rehearse-pair]').forEach(function (btn) {
        btn.addEventListener('click', function () {
          state.rehearsalSelectedPair = btn.getAttribute('data-rehearse-pair');
          var parts = state.rehearsalSelectedPair.split('|');
          var cmd =
            '$ ord rehearse pairs --base ' +
            reh.base +
            ' --candidate ' +
            parts[0] +
            ' --candidate ' +
            parts[1] +
            ' --json';
          var jsonOut = cliEnvelope('rehearse pairs', buildRehearsalPairsPayload());
          state.rehearsalLastCmd = cmd;
          state.rehearsalLastJson = jsonOut;
          document.getElementById('rehearsal-feedback').textContent = '';
          appendCliLog(cmd, jsonOut);
          renderRehearsalMatrix();
        });
      });
    }

    /* Right Pair Inspector */
    var inspectorTitle = document.getElementById('rehearsal-inspector-title');
    var inspectorBadge = document.getElementById('rehearsal-inspector-badge');
    var inspectorBody = document.getElementById('rehearsal-inspector-body');
    var selectedPair = reh.pairMatrix[state.rehearsalSelectedPair];
    if (!selectedPair && active.length >= 2) {
      state.rehearsalSelectedPair = pairKey(active[0].id, active[1].id);
      selectedPair = reh.pairMatrix[state.rehearsalSelectedPair];
    }

    if (!selectedPair) {
      inspectorTitle.textContent = 'PAIR INSPECTOR';
      inspectorBadge.textContent = 'no pair';
      inspectorBadge.className = 'badge';
      inspectorBody.innerHTML =
        '<div class="notice-bar">Select two ready candidates in the left rail to inspect pairwise merge conflicts.</div>';
    } else {
      inspectorTitle.textContent =
        'PAIR INSPECTOR \u00b7 ' + selectedPair.a + ' \u00d7 ' + selectedPair.b;
      if (selectedPair.class === 'conflict') {
        var c0 = selectedPair.conflicts[0];
        inspectorBadge.textContent = selectedPair.conflicts.length + ' conflict';
        inspectorBadge.className = 'badge badge-danger';
        inspectorBody.innerHTML =
          '<div class="affected-file-row mb-2">' +
          '<span class="mono" style="font-size: 12px; font-weight: 600;">' +
          escapeHtml(c0.path) +
          '</span>' +
          '<span class="mono text-muted" style="font-size: 11px;">line ' +
          escapeHtml(c0.line) +
          '</span>' +
          '</div>' +
          '<div class="conflict-preview-box" tabindex="0" role="region" aria-label="Conflict preview">' +
          '<div class="conflict-marker-row">&lt;&lt;&lt;&lt;&lt;&lt;&lt; ' +
          escapeHtml(c0.leftLabel) +
          '</div>' +
          '<div class="conflict-del-row">' +
          escapeHtml(c0.leftCode) +
          '</div>' +
          '<div class="conflict-marker-row">=======</div>' +
          '<div class="conflict-add-row">' +
          escapeHtml(c0.rightCode) +
          '</div>' +
          '<div class="conflict-marker-row">&gt;&gt;&gt;&gt;&gt;&gt;&gt; ' +
          escapeHtml(c0.rightLabel) +
          '</div>' +
          '</div>';
      } else if (selectedPair.class === 'clean_overlap') {
        inspectorBadge.textContent = 'clean overlap';
        inspectorBadge.className = 'badge badge-accent';
        inspectorBody.innerHTML =
          '<div class="notice-bar mb-2">Same file touched without conflicting hunks.</div>' +
          selectedPair.shared_paths
            .map(function (p) {
              return (
                '<div class="affected-file-row"><span class="mono" style="font-size: 12px;">' +
                escapeHtml(p) +
                '</span><span class="badge badge-ok">clean</span></div>'
              );
            })
            .join('');
      } else {
        inspectorBadge.textContent = 'clean disjoint';
        inspectorBadge.className = 'badge badge-ok';
        inspectorBody.innerHTML =
          '<div class="notice-bar">Disjoint file sets; merges cleanly onto <code class="mono">' +
          escapeHtml(reh.base) +
          '</code> with zero conflicts.</div>';
      }
    }

    document.getElementById('rehearsal-overlay-stats').innerHTML =
      '<div class="kv-row"><span class="kv-label">Base revision</span><span class="kv-val">' +
      escapeHtml(reh.base) +
      '</span></div>' +
      '<div class="kv-row"><span class="kv-label">Overlay cap usage</span><span class="kv-val">' +
      usedMib +
      ' / ' +
      reh.overlayCapMib +
      ' MiB</span></div>' +
      '<div class="kv-row"><span class="kv-label">Mutations written</span><span class="kv-val">0 (read-only)</span></div>';

    if (!state.rehearsalLastJson) {
      state.rehearsalLastJson = cliEnvelope('rehearse pairs', buildRehearsalPairsPayload());
    }
    document.getElementById('rehearsal-cli-cmd').textContent = state.rehearsalLastCmd;
    document.getElementById('rehearsal-cli-json').textContent = state.rehearsalLastJson;
  }

  /* ── View 6: Agent Guardrails Rendering ───────────────────────────────── */

  function runStatusBadgeClass(status) {
    if (status === 'active') return 'badge badge-accent';
    if (status === 'ended') return 'badge badge-ok';
    if (status === 'dead') return 'badge badge-danger';
    return 'badge badge-warn';
  }

  function renderAgentGuardrails() {
    var ag = state.data.agentGuardrails;
    var filtered =
      state.agentStatusFilter === 'all'
        ? ag.runs
        : ag.runs.filter(function (r) {
            return r.status === state.agentStatusFilter;
          });

    document.querySelectorAll('#agent-status-filters .status-chip-btn').forEach(function (btn) {
      btn.classList.toggle(
        'is-active',
        btn.getAttribute('data-run-status') === state.agentStatusFilter
      );
    });

    document.getElementById('agent-run-count').textContent =
      filtered.length + (filtered.length === 1 ? ' run' : ' runs');

    var selected =
      filtered.find(function (r) {
        return r.prefix === state.selectedAgentRun;
      }) || filtered[0] || ag.runs[0];
    if (selected) {
      state.selectedAgentRun = selected.prefix;
    }

    var listEl = document.getElementById('agent-run-list');
    listEl.innerHTML = filtered
      .map(function (r) {
        var isSel = selected && r.prefix === selected.prefix;
        return (
          '<li><button type="button" class="queue-item-btn' +
          (isSel ? ' is-selected' : '') +
          '" data-agent-run="' +
          escapeHtml(r.prefix) +
          '">' +
          '<div class="queue-meta">' +
          '<span class="queue-path">' +
          escapeHtml(r.prefix) +
          '</span>' +
          '<span class="' +
          runStatusBadgeClass(r.status) +
          '">' +
          escapeHtml(r.status) +
          '</span>' +
          '</div>' +
          '<div class="queue-meta">' +
          '<span class="mono text-muted">' +
          escapeHtml(r.workload) +
          '</span>' +
          '<span class="mono text-muted">' +
          r.ops +
          ' ops</span>' +
          '</div>' +
          '</button></li>'
        );
      })
      .join('');

    listEl.querySelectorAll('[data-agent-run]').forEach(function (btn) {
      btn.addEventListener('click', function () {
        state.selectedAgentRun = btn.getAttribute('data-agent-run');
        var run = ag.runs.find(function (item) {
          return item.prefix === state.selectedAgentRun;
        });
        document.getElementById('agent-action-feedback').textContent = '';
        if (run) {
          appendCliLog(
            '$ ord agent show ' + run.prefix + ' --stat --json',
            cliEnvelope('agent show', {
              run_id: run.run_id,
              workload: run.workload,
              status: run.status,
              ops: run.ops,
              files: run.files
            })
          );
        }
        renderAgentGuardrails();
      });
    });

    if (selected) {
      document.getElementById('agent-detail-heading').textContent =
        selected.prefix + ' \u00b7 ' + selected.workload;
      var statusBadge = document.getElementById('agent-detail-status');
      statusBadge.textContent = selected.status;
      statusBadge.className = runStatusBadgeClass(selected.status);

      document.getElementById('agent-detail-meta').innerHTML =
        '<div class="kv-row"><span class="kv-label">Run ID</span><span class="kv-val">' +
        escapeHtml(selected.run_id.slice(0, 16)) +
        '...</span></div>' +
        '<div class="kv-row"><span class="kv-label">Message</span><span class="kv-val">' +
        escapeHtml(selected.message) +
        '</span></div>' +
        '<div class="kv-row"><span class="kv-label">Scope</span><span class="kv-val">' +
        escapeHtml(selected.scope.join(', ')) +
        '</span></div>';

      var isDiff = state.agentPaneMode === 'diff';
      document.getElementById('agent-mode-diff-btn').className = isDiff
        ? 'btn btn-sm btn-primary'
        : 'btn btn-sm';
      document.getElementById('agent-mode-stat-btn').className = !isDiff
        ? 'btn btn-sm btn-primary'
        : 'btn btn-sm';
      document.getElementById('agent-pane-label').textContent = isDiff
        ? 'UNIFIED DIFF'
        : 'FILE STAT';
      document.getElementById('agent-pane-cmd').textContent = isDiff
        ? 'ord agent diff ' + selected.prefix + ' --json'
        : 'ord agent diff ' + selected.prefix + ' --stat --json';

      var bodyEl = document.getElementById('agent-pane-body');
      if (isDiff) {
        bodyEl.innerHTML =
          '<div class="unified-diff-box" tabindex="0" role="region" aria-label="Agent run unified diff">' +
          selected.diff
            .map(function (line) {
              var cls = 'udiff-line';
              if (line.type === 'meta') cls += ' udiff-meta';
              else if (line.type === 'hunk') cls += ' udiff-hunk';
              else if (line.type === 'add') cls += ' udiff-add';
              else if (line.type === 'del') cls += ' udiff-del';
              return '<div class="' + cls + '">' + escapeHtml(line.text) + '</div>';
            })
            .join('') +
          '</div>';
      } else {
        bodyEl.innerHTML = selected.files
          .map(function (f) {
            return (
              '<div class="affected-file-row">' +
              '<span class="mono" style="font-size: 12px;">' +
              escapeHtml(f.path) +
              '</span>' +
              '<span class="mono text-muted" style="font-size: 11px;">' +
              escapeHtml(f.kind + ' (+' + f.added + ' -' + f.removed + ')') +
              '</span>' +
              '</div>'
            );
          })
          .join('');
      }

      var closeBtn = document.getElementById('agent-close-dead-btn');
      closeBtn.disabled = selected.status !== 'dead';
      closeBtn.textContent =
        selected.status === 'dead'
          ? 'Close Dead Run (ord agent close ' + selected.prefix + ')'
          : 'Run "' + selected.prefix + '" is ' + selected.status + ' (close dead only)';
    }

    /* Layered Policy Inspector */
    var policy = ag.policies[state.selectedAgentProfile] || ag.policies.default;
    document.getElementById('agent-profile-select').value = state.selectedAgentProfile;
    document.getElementById('agent-policy-meta').innerHTML =
      '<div class="kv-row"><span class="kv-label">Workload name</span><span class="kv-val">' +
      escapeHtml(policy.name) +
      ' <span class="code-chip">' +
      escapeHtml(policy.name_source) +
      '</span></span></div>' +
      '<div class="kv-row"><span class="kv-label">Delegation TTL</span><span class="kv-val">' +
      policy.hours +
      'h <span class="code-chip">' +
      escapeHtml(policy.hours_source) +
      '</span></span></div>' +
      '<div class="kv-row"><span class="kv-label">Allowed scope</span><span class="kv-val">' +
      escapeHtml(policy.scope.join(', ')) +
      '</span></div>';

    document.getElementById('agent-policy-denies').innerHTML = policy.deny_rules
      .map(function (rule) {
        return (
          '<div class="affected-file-row">' +
          '<span class="mono" style="font-size: 12px;">' +
          escapeHtml(rule.pattern) +
          '</span>' +
          '<span class="code-chip">' +
          escapeHtml(rule.source) +
          '</span>' +
          '</div>'
        );
      })
      .join('');
  }

  /* ── View 7: Op Diff & Evolog Rendering ───────────────────────────────── */

  function renderOpDiffEvolog() {
    var data = state.data.opDiffEvolog;
    var opList = document.getElementById('opdiff-op-list');
    opList.innerHTML = data.operations
      .map(function (op) {
        var isSel = op.op_id === state.selectedOpLogId;
        return (
          '<li><button type="button" class="queue-item-btn' +
          (isSel ? ' is-selected' : '') +
          '" data-oplog-id="' +
          escapeHtml(op.op_id) +
          '">' +
          '<div class="queue-meta">' +
          '<span class="queue-path">' +
          escapeHtml(op.op_id) +
          '</span>' +
          '<span class="code-chip">' +
          escapeHtml(op.op_type) +
          '</span>' +
          '</div>' +
          '<div class="queue-meta">' +
          '<span class="mono text-muted">' +
          escapeHtml(op.working_copy) +
          '</span>' +
          '<span class="mono text-muted">' +
          escapeHtml(op.signer) +
          '</span>' +
          '</div>' +
          '</button></li>'
        );
      })
      .join('');

    opList.querySelectorAll('[data-oplog-id]').forEach(function (btn) {
      btn.addEventListener('click', function () {
        state.selectedOpLogId = btn.getAttribute('data-oplog-id');
        var op = data.operations.find(function (item) {
          return item.op_id === state.selectedOpLogId;
        });
        if (op) {
          appendCliLog(
            '$ ord op show ' + op.op_id + ' --stat --json',
            cliEnvelope('op show', op)
          );
        }
        renderOpDiffEvolog();
      });
    });

    /* Center Op Diff */
    var diff = data.diffs[state.selectedOpDiffRange] || data.diffs['op_91f1d0..op_91f4c2'];
    document.getElementById('opdiff-range-select').value = state.selectedOpDiffRange;
    document.getElementById('opdiff-summary-meta').innerHTML =
      '<div class="kv-row"><span class="kv-label">From -> To</span><span class="kv-val">' +
      escapeHtml(diff.from + ' -> ' + diff.to) +
      '</span></div>' +
      '<div class="kv-row"><span class="kv-label">Working copy</span><span class="kv-val">' +
      escapeHtml(diff.before_wc + ' -> ' + diff.after_wc) +
      '</span></div>';

    document.getElementById('opdiff-branch-deltas').innerHTML = diff.branches
      .map(function (b) {
        return (
          '<div class="affected-file-row">' +
          '<span class="mono" style="font-size: 12px;">' +
          escapeHtml(b.name) +
          '</span>' +
          '<span class="badge badge-accent">' +
          escapeHtml(b.kind) +
          '</span>' +
          '</div>'
        );
      })
      .join('');

    document.getElementById('opdiff-path-stats').innerHTML = diff.stat
      .map(function (s) {
        return (
          '<div class="affected-file-row">' +
          '<span class="mono" style="font-size: 12px;"><strong class="text-accent">' +
          escapeHtml(s.code) +
          '</strong> ' +
          escapeHtml(s.path) +
          '</span>' +
          '<span class="mono text-muted" style="font-size: 11px;">' +
          escapeHtml(s.status) +
          '</span>' +
          '</div>'
        );
      })
      .join('');

    /* Right Evolog */
    var evo = data.evologByRev[state.selectedEvologRev] || data.evologByRev['@'];
    document.getElementById('evolog-rev-select').value = state.selectedEvologRev;
    document.getElementById('evolog-count-label').textContent =
      evo.entries.length + ' predecessor snapshots';
    document.getElementById('evolog-timeline-list').innerHTML = evo.entries
      .map(function (entry) {
        return (
          '<div class="evolog-item">' +
          '<div class="evolog-head">' +
          '<span class="mono" style="font-size: 11px; font-weight: 600;">' +
          escapeHtml(entry.revision) +
          '</span>' +
          '<span class="code-chip">' +
          escapeHtml(entry.op_type) +
          '</span>' +
          '</div>' +
          '<div style="font-size: 12px; margin-bottom: 4px;">' +
          escapeHtml(entry.description) +
          '</div>' +
          '<div class="mono text-muted" style="font-size: 11px; margin-bottom: 4px;">' +
          escapeHtml(entry.signer + ' \u00b7 ' + entry.op_id) +
          '</div>' +
          '<div class="tag-list">' +
          entry.stat
            .map(function (st) {
              return (
                '<span class="code-chip">' +
                escapeHtml(st.status + ': ' + st.path) +
                '</span>'
              );
            })
            .join('') +
          '</div>' +
          '</div>'
        );
      })
      .join('');
  }

  /* ── View 8: Key Trust & Blame Rendering ──────────────────────────────── */

  function renderKeyTrustBlame() {
    var kt = state.data.keyTrustBlame;
    var keyListEl = document.getElementById('key-trust-list');
    keyListEl.innerHTML = kt.keys
      .map(function (k) {
        var trustBadge = k.trusted
          ? '<span class="badge badge-ok">trusted (' + escapeHtml(k.scope) + ')</span>'
          : '<span class="badge badge-warn">untrusted</span>';
        var actionBtn = k.active_device
          ? '<span class="code-chip">active device</span>'
          : '<button type="button" class="btn btn-sm" data-toggle-key-trust="' +
            escapeHtml(k.short_id) +
            '">' +
            (k.trusted ? 'Untrust' : 'Trust') +
            '</button>';
        return (
          '<div class="evolog-item">' +
          '<div class="evolog-head">' +
          '<strong style="font-size: 12px;">' +
          escapeHtml(k.label) +
          '</strong>' +
          trustBadge +
          '</div>' +
          '<div class="evolog-head" style="margin-bottom: 0;">' +
          '<span class="mono text-muted" style="font-size: 11px;">' +
          escapeHtml(k.short_id) +
          '...</span>' +
          actionBtn +
          '</div>' +
          '</div>'
        );
      })
      .join('');

    keyListEl.querySelectorAll('[data-toggle-key-trust]').forEach(function (btn) {
      btn.addEventListener('click', function () {
        var shortId = btn.getAttribute('data-toggle-key-trust');
        var target = kt.keys.find(function (item) {
          return item.short_id === shortId;
        });
        if (!target || target.active_device) return;
        var useLocal = document.getElementById('key-local-scope-checkbox').checked;
        var scopeFlag = useLocal ? ' --local' : '';
        if (target.trusted) {
          target.trusted = false;
          target.scope = 'none';
          appendCliLog(
            '$ ord key untrust ' + target.short_id + scopeFlag,
            cliEnvelope('key list', {
              updated: target.short_id,
              trusted: false,
              scope: 'none'
            })
          );
          document.getElementById('key-trust-feedback').textContent =
            'Cleared local trust for ' + target.label + ' (' + target.short_id + ').';
        } else {
          target.trusted = true;
          target.scope = useLocal ? 'local' : 'global';
          appendCliLog(
            '$ ord key trust ' + target.short_id + ' --label ' + target.label + scopeFlag,
            cliEnvelope('key list', {
              updated: target.short_id,
              trusted: true,
              scope: target.scope
            })
          );
          document.getElementById('key-trust-feedback').textContent =
            'Trusted ' + target.label + ' in ' + target.scope + ' trust store.';
        }
        renderKeyTrustBlame();
      });
    });

    /* Blame Table */
    var lines = kt.blameFiles[state.selectedBlameFile] || kt.blameFiles['src/auth/token.rs'];
    document.getElementById('blame-file-select').value = state.selectedBlameFile;
    document.getElementById('blame-file-summary').textContent =
      state.selectedBlameFile + ' \u00b7 ' + lines.length + ' annotated lines';
    document.getElementById('blame-tbody').innerHTML = lines
      .map(function (row) {
        return (
          '<tr>' +
          '<td class="text-muted">' +
          row.line +
          '</td>' +
          '<td class="text-accent">' +
          escapeHtml(row.rev) +
          '</td>' +
          '<td>' +
          escapeHtml(row.signer) +
          '</td>' +
          '<td class="blame-code">' +
          escapeHtml(row.code) +
          '</td>' +
          '</tr>'
        );
      })
      .join('');

    /* Provenance Summary */
    var prov =
      kt.provenanceByRevset[state.selectedProvenanceRevset] ||
      kt.provenanceByRevset['main..@'];
    document.getElementById('provenance-revset-select').value = state.selectedProvenanceRevset;
    document.getElementById('provenance-summary-body').innerHTML =
      '<div class="section-label mb-2">VERIFIED HUMAN SIGNERS</div>' +
      prov.human_signers
        .map(function (h) {
          return (
            '<div class="affected-file-row">' +
            '<span class="mono" style="font-size: 12px;">' +
            escapeHtml(h.label) +
            '</span>' +
            '<span class="badge badge-ok">' +
            h.revisions +
            ' rev</span>' +
            '</div>'
          );
        })
        .join('') +
      '<div class="section-label mt-2 mb-2">VERIFIED AGENT RUNS</div>' +
      prov.agent_runs
        .map(function (a) {
          return (
            '<div class="affected-file-row">' +
            '<span class="mono" style="font-size: 12px;">' +
            escapeHtml(a.run_prefix + ' (' + a.workload + ')') +
            '</span>' +
            '<span class="badge badge-accent">' +
            a.revisions +
            ' rev</span>' +
            '</div>'
          );
        })
        .join('');
    document.getElementById('provenance-advisory-note').textContent = prov.advisory_note;
  }

  /* ── View 9: Hosted Policy Gates Rendering ────────────────────────────── */

  function renderHostedPolicy() {
    var hp = state.data.hostedPolicy;
    var st = hp.status;
    var syncBadge = document.getElementById('hosted-sync-badge');
    syncBadge.textContent = st.sync_enabled ? 'sync enabled' : 'sync disabled';
    syncBadge.className = st.sync_enabled ? 'badge badge-ok' : 'badge badge-warn';

    document.getElementById('hosted-status-meta').innerHTML =
      '<div class="kv-row"><span class="kv-label">Target ref</span><span class="kv-val">' +
      escapeHtml(st.target) +
      '</span></div>' +
      '<div class="kv-row"><span class="kv-label">Team ID</span><span class="kv-val">' +
      escapeHtml(st.team.slice(0, 12)) +
      '...</span></div>' +
      '<div class="kv-row"><span class="kv-label">Publisher key</span><span class="kv-val">' +
      escapeHtml(st.trusted_policy_publisher.slice(0, 12)) +
      '...</span></div>' +
      '<div class="kv-row"><span class="kv-label">Active policy</span><span class="kv-val">v' +
      st.active_policy_version +
      '</span></div>';

    var toggleBtn = document.getElementById('hosted-toggle-sync-btn');
    toggleBtn.textContent = st.sync_enabled
      ? 'Disable Sync (disable-sync)'
      : 'Enable Sync (enable-sync)';

    /* Preview Pane */
    var preset = hp.previewPresets[state.selectedHostedPreset] || hp.previewPresets['strict-evidence'];
    document.getElementById('hosted-preset-select').value = state.selectedHostedPreset;
    document.getElementById('hosted-preview-meta').innerHTML =
      '<div class="kv-row"><span class="kv-label">Target</span><span class="kv-val">' +
      escapeHtml(preset.target) +
      '</span></div>' +
      '<div class="kv-row"><span class="kv-label">Retention</span><span class="kv-val">' +
      preset.retention_days +
      'd (export ' +
      preset.cancellation_export_days +
      'd)</span></div>' +
      '<div class="kv-row"><span class="kv-label">Preview digest</span><span class="kv-val">' +
      escapeHtml(preset.preview_digest.slice(0, 16)) +
      '...</span></div>';

    document.getElementById('hosted-preview-lists').innerHTML =
      '<div class="section-label mb-2">GRANTS</div>' +
      '<div class="tag-list mb-2">' +
      preset.grants
        .map(function (g) {
          return '<span class="code-chip">' + escapeHtml(g) + '</span>';
        })
        .join('') +
      '</div>' +
      '<div class="section-label mb-2">TRANSFERS</div>' +
      '<div class="tag-list mb-2">' +
      preset.transfers
        .map(function (t) {
          return '<span class="badge badge-accent">' + escapeHtml(t) + '</span>';
        })
        .join('') +
      '</div>' +
      '<div class="section-label mb-2">APPROVED EVIDENCE CLASSES</div>' +
      '<div class="tag-list">' +
      preset.evidence
        .map(function (e) {
          return '<span class="code-chip">' + escapeHtml(e) + '</span>';
        })
        .join('') +
      '</div>';

    /* Policy Release Import Pane */
    var release =
      hp.policyReleases.find(function (r) {
        return r.id === state.selectedHostedRelease;
      }) || hp.policyReleases[0];
    document.getElementById('hosted-release-select').value = release.id;
    document.getElementById('hosted-release-meta').innerHTML =
      '<div class="kv-row"><span class="kv-label">Release version</span><span class="kv-val">v' +
      release.version +
      '</span></div>' +
      '<div class="kv-row"><span class="kv-label">Publisher signature</span><span class="badge badge-ok badge-mono">PASS</span></div>' +
      '<div class="kv-row"><span class="kv-label">Activation state</span><span class="badge ' +
      (release.activated ? 'badge-ok' : 'badge-warn') +
      '">' +
      (release.activated ? 'active' : 'staged') +
      '</span></div>';
    document.getElementById('hosted-release-cmd').textContent =
      '$ ord hosted policy-import ' + release.id + ' --dry-run --json';
    document.getElementById('hosted-release-deltas').textContent = release.rule_deltas.join('\n');
    document.getElementById('hosted-activate-policy-btn').disabled = release.activated;
  }

  /* ── CLI Drawer Rendering ─────────────────────────────────────────────── */

  function renderCliDrawer() {
    var container = document.getElementById('cli-log-entries');
    container.innerHTML = state.cliLog
      .map(function (entry) {
        return (
          '<div class="cli-entry">' +
          '<div class="cli-entry-cmd">' +
          escapeHtml(entry.cmd) +
          '</div>' +
          '<div class="cli-entry-out">' +
          escapeHtml(entry.out) +
          '</div>' +
          '</div>'
        );
      })
      .join('');
  }

  /* ── Event Wiring ─────────────────────────────────────────────────────── */

  function wireEvents() {
    var navTabs = Array.prototype.slice.call(document.querySelectorAll('.nav-tab'));
    navTabs.forEach(function (tab, idx) {
      tab.addEventListener('click', function () {
        switchView(tab.getAttribute('data-view'));
      });
      tab.addEventListener('keydown', function (e) {
        if (e.key === 'ArrowRight' || e.key === 'ArrowLeft') {
          e.preventDefault();
          var dir = e.key === 'ArrowRight' ? 1 : -1;
          var next = navTabs[(idx + dir + navTabs.length) % navTabs.length];
          next.focus();
          switchView(next.getAttribute('data-view'));
        }
      });
    });

    document.querySelector('.brand').addEventListener('click', function (e) {
      e.preventDefault();
      switchView('conflict-resolver');
    });

    document.getElementById('prev-hunk-btn').addEventListener('click', function () {
      var file = getSelectedConflict();
      state.selectedHunkIndex =
        (state.selectedHunkIndex - 1 + file.hunks.length) % file.hunks.length;
      renderConflictResolver();
    });

    document.getElementById('next-hunk-btn').addEventListener('click', function () {
      var file = getSelectedConflict();
      state.selectedHunkIndex = (state.selectedHunkIndex + 1) % file.hunks.length;
      renderConflictResolver();
    });

    document.querySelectorAll('#hunk-actions button').forEach(function (btn) {
      btn.addEventListener('click', function () {
        var file = getSelectedConflict();
        var hunk = file.hunks[state.selectedHunkIndex];
        var choice = btn.getAttribute('data-choice');
        hunk.choice = choice;
        hunk.status = 'resolved';
        hunk.resolvedText = hunk.snippets[choice];
        appendCliLog(
          '$ ord resolve --take ' + choice + ' ' + file.path + ' # hunk ' + hunk.index,
          'Applied ' + choice + ' to ' + file.path + ' (Hunk ' + hunk.index + ')'
        );
        renderConflictResolver();
      });
    });

    document.getElementById('mark-resolved-save-btn').addEventListener('click', function () {
      var file = getSelectedConflict();
      var pending = file.hunks.filter(function (h) {
        return h.status !== 'resolved';
      });
      var feedback = document.getElementById('resolver-save-feedback');
      if (pending.length > 0) {
        feedback.textContent =
          'Refused: ' + pending.length + ' pending hunk(s) still contain conflict markers.';
        appendCliLog(
          '$ ord resolve --mark-resolved ' + file.path,
          'error: unresolved conflict markers remain in ' + file.path
        );
        return;
      }
      file.saved = true;
      var opId = 'op_91f' + Math.floor(100 + Math.random() * 899);
      feedback.textContent = 'Saved ' + file.path + ' via ord save (' + opId + ').';
      state.data.actionLog.unshift({
        opId: opId,
        command: 'ord resolve --mark-resolved ' + file.path + ' && ord save',
        changeId: 'ord-change-4093',
        actorType: 'human',
        actorLabel: 'Human #4092',
        timestamp: 'just now',
        status: 'Signed',
        paths: [file.path],
        summary: 'Resolved all hunks in ' + file.path + ' and saved signed snapshot to .ord/objects.',
        proofId: file.proof.bundleId
      });
      appendCliLog(
        '$ ord resolve --mark-resolved ' + file.path + ' && ord save',
        'Marked ' + file.path + ' resolved and recorded signed operation ' + opId
      );
      renderConflictResolver();
      renderActionLog();
    });

    function announceSyncFeedback(spokenMessage) {
      var feedback = document.getElementById('sync-rail-feedback');
      var nextHtml = 'Synced just now via <code class="mono">ord git sync</code>';
      var alreadySynced = feedback && feedback.innerHTML === nextHtml;
      if (feedback && !alreadySynced) {
        feedback.innerHTML = nextHtml;
        return;
      }
      if (window.OrdLiveAnnouncer && typeof window.OrdLiveAnnouncer.announceStatus === 'function') {
        window.OrdLiveAnnouncer.announceStatus(spokenMessage);
      }
    }

    document.getElementById('apply-sync-btn').addEventListener('click', function () {
      var selected = getSelectedBridgeRevision();
      selected.status = 'Synced';
      selected.ordTree = selected.gitTree;
      selected.dryRunOutput =
        'Applied: ord git sync completed (0 errors).\n= ' +
        selected.changeId +
        ' (' +
        selected.gitSha +
        ') synced\n~ refs/ord/heads/main == refs/heads/main';
      state.bridgeInspectorMode = 'dry-run';
      announceSyncFeedback('Synced ' + selected.changeId + ' via ord git sync.');
      appendCliLog(
        '$ ord git sync ' + selected.changeId,
        'Imported ' + selected.changeId + ' and updated refs/ord/heads/main -> refs/heads/main (0 conflicts)'
      );
      renderGitBridge();
      renderConflictQueue();
    });

    document.getElementById('refresh-dry-run-btn').addEventListener('click', function () {
      var selected = getSelectedBridgeRevision();
      state.bridgeInspectorMode = 'dry-run';
      appendCliLog('$ ord git sync --dry-run', selected.dryRunOutput);
      renderGitBridge();
    });

    document.getElementById('run-sync-btn').addEventListener('click', function () {
      state.data.bridgeRevisions.forEach(function (rev) {
        rev.status = 'Synced';
        rev.ordTree = rev.gitTree;
        rev.dryRunOutput =
          '= ' +
          rev.changeId +
          ' (' +
          rev.gitSha +
          ') synced\n~ refs/ord/heads/main == refs/heads/main\nNo changes required.';
      });
      state.bridgeInspectorMode = 'dry-run';
      announceSyncFeedback('Synced just now via ord git sync.');
      appendCliLog(
        '$ ord git sync',
        'Synchronized all colocated revisions; 0 parked, 0 drift.'
      );
      renderGitBridge();
      renderConflictQueue();
    });

    document.getElementById('rerun-proof-verify-btn').addEventListener('click', function () {
      var bundle =
        state.data.proofBundles.find(function (b) {
          return b.bundleId === state.selectedProofId;
        }) || state.data.proofBundles[0];
      var msg =
        'Offline verification PASS for ' +
        bundle.bundleId +
        ' (Ed25519 + BLAKE3 + ACW ' +
        bundle.warrantScope +
        ').';
      document.getElementById('proof-verify-feedback').textContent = msg;
      appendCliLog('$ ord proof verify --offline ' + bundle.filePath, msg);
    });

    document.querySelectorAll('#log-filter-list .filter-btn').forEach(function (btn) {
      btn.addEventListener('click', function () {
        state.selectedLogActor = btn.getAttribute('data-actor');
        document.querySelectorAll('#log-filter-list .filter-btn').forEach(function (b) {
          b.classList.toggle('is-active', b === btn);
        });
        renderActionLog();
      });
    });

    document.getElementById('log-inspect-proof-btn').addEventListener('click', function () {
      var op = state.data.actionLog.find(function (o) {
        return o.opId === state.selectedOpId;
      });
      if (op && op.proofId) {
        state.selectedProofId = op.proofId;
        renderOfflineProofs();
      }
      switchView('offline-proofs');
    });

    document.getElementById('log-undo-preview-btn').addEventListener('click', function () {
      var op = state.data.actionLog.find(function (o) {
        return o.opId === state.selectedOpId;
      });
      if (!op) return;
      var msg =
        'Dry-run: ord undo ' +
        op.opId +
        ' would restore ' +
        op.paths.join(', ') +
        ' without rewriting history.';
      document.getElementById('log-undo-feedback').textContent = msg;
      appendCliLog('$ ord undo --dry-run ' + op.opId, msg);
    });

    /* View 5: Rehearsal Matrix Events */
    document.getElementById('rehearsal-refresh-inventory-btn').addEventListener('click', function () {
      var cmd = '$ ord rehearse inventory --json';
      var jsonOut = cliEnvelope('rehearse inventory', buildRehearsalInventoryPayload());
      state.rehearsalLastCmd = cmd;
      state.rehearsalLastJson = jsonOut;
      document.getElementById('rehearsal-feedback').textContent =
        'Refreshed candidate inventory (4 listed, 3 ready, 1 missing head).';
      appendCliLog(cmd, jsonOut);
      renderRehearsalMatrix();
    });

    document.getElementById('rehearsal-base-select').addEventListener('change', function (e) {
      state.data.rehearsal.base = e.target.value;
      var cmd = '$ ord rehearse pairs --base ' + state.data.rehearsal.base + ' --json';
      var jsonOut = cliEnvelope('rehearse pairs', buildRehearsalPairsPayload());
      state.rehearsalLastCmd = cmd;
      state.rehearsalLastJson = jsonOut;
      appendCliLog(cmd, jsonOut);
      renderRehearsalMatrix();
    });

    document.getElementById('rehearsal-open-resolver-btn').addEventListener('click', function () {
      state.selectedConflictId = 'token-rs';
      renderConflictResolver();
      switchView('conflict-resolver');
    });

    document.getElementById('rehearsal-copy-cmd-btn').addEventListener('click', function () {
      var cmd = '$ ord rehearse pairs --base ' + state.data.rehearsal.base + ' --json';
      var jsonOut = cliEnvelope('rehearse pairs', buildRehearsalPairsPayload());
      state.rehearsalLastCmd = cmd;
      state.rehearsalLastJson = jsonOut;
      document.getElementById('rehearsal-feedback').textContent = 'Logged command: ' + cmd;
      appendCliLog(cmd, jsonOut);
      renderRehearsalMatrix();
    });

    /* View 6: Agent Guardrails Events */
    document.querySelectorAll('#agent-status-filters .status-chip-btn').forEach(function (btn) {
      btn.addEventListener('click', function () {
        state.agentStatusFilter = btn.getAttribute('data-run-status');
        var flag =
          state.agentStatusFilter === 'all' ? '' : ' --status ' + state.agentStatusFilter;
        var matching =
          state.agentStatusFilter === 'all'
            ? state.data.agentGuardrails.runs
            : state.data.agentGuardrails.runs.filter(function (r) {
                return r.status === state.agentStatusFilter;
              });
        appendCliLog(
          '$ ord agent list' + flag + ' --json',
          cliEnvelope('agent list', {
            status_filter: state.agentStatusFilter,
            runs: matching.map(function (r) {
              return { prefix: r.prefix, status: r.status, workload: r.workload, ops: r.ops };
            })
          })
        );
        renderAgentGuardrails();
      });
    });

    document.getElementById('agent-mode-diff-btn').addEventListener('click', function () {
      state.agentPaneMode = 'diff';
      var run = state.data.agentGuardrails.runs.find(function (r) {
        return r.prefix === state.selectedAgentRun;
      });
      if (run) {
        appendCliLog(
          '$ ord agent diff ' + run.prefix + ' --json',
          cliEnvelope('agent diff', { run_id: run.run_id, files: run.files.length })
        );
      }
      renderAgentGuardrails();
    });

    document.getElementById('agent-mode-stat-btn').addEventListener('click', function () {
      state.agentPaneMode = 'stat';
      var run = state.data.agentGuardrails.runs.find(function (r) {
        return r.prefix === state.selectedAgentRun;
      });
      if (run) {
        appendCliLog(
          '$ ord agent diff ' + run.prefix + ' --stat --json',
          cliEnvelope('agent diff', { run_id: run.run_id, stat: run.files })
        );
      }
      renderAgentGuardrails();
    });

    document.getElementById('agent-profile-select').addEventListener('change', function (e) {
      state.selectedAgentProfile = e.target.value;
      var policy =
        state.data.agentGuardrails.policies[state.selectedAgentProfile] ||
        state.data.agentGuardrails.policies.default;
      var flag =
        state.selectedAgentProfile === 'default' ? '' : ' --profile ' + state.selectedAgentProfile;
      appendCliLog('$ ord agent policy' + flag + ' --json', cliEnvelope('agent policy', policy));
      renderAgentGuardrails();
    });

    document.getElementById('agent-close-dead-btn').addEventListener('click', function () {
      var run = state.data.agentGuardrails.runs.find(function (r) {
        return r.prefix === state.selectedAgentRun;
      });
      if (!run || run.status !== 'dead') return;
      run.status = 'closed';
      run.ended_at = '2026-12-23T16:00:00Z';
      document.getElementById('agent-action-feedback').textContent =
        'Closed dead run ' + run.prefix + ' via Device-signed RUN_CLOSED operation.';
      appendCliLog(
        '$ ord agent close ' + run.prefix + ' --json',
        cliEnvelope('agent close', {
          closed_runs: [run.run_id],
          status: 'closed'
        })
      );
      renderAgentGuardrails();
    });

    /* View 7: Op Diff & Evolog Events */
    document.getElementById('opdiff-range-select').addEventListener('change', function (e) {
      state.selectedOpDiffRange = e.target.value;
      var diff = state.data.opDiffEvolog.diffs[state.selectedOpDiffRange];
      if (diff) {
        appendCliLog(
          '$ ord op diff --from ' + diff.from + ' --to ' + diff.to + ' --stat --json',
          cliEnvelope('op diff', diff)
        );
      }
      renderOpDiffEvolog();
    });

    document.getElementById('opdiff-redo-btn').addEventListener('click', function () {
      var redo = state.data.opDiffEvolog.redoResult;
      var exists = state.data.opDiffEvolog.operations.some(function (op) {
        return op.op_id === redo.new_op_id;
      });
      if (!exists) {
        state.data.opDiffEvolog.operations.unshift({
          op_id: redo.new_op_id,
          op_type: 'redo',
          timestamp: '2026-12-23T16:02:00Z',
          signer: 'human-local-4092',
          working_copy: redo.restored_working_copy,
          description: 'redo ' + redo.redone_op
        });
      }
      state.selectedOpLogId = redo.new_op_id;
      document.getElementById('opdiff-feedback').textContent =
        'Redone ' + redo.redone_op + ' as ' + redo.new_op_id + '.';
      appendCliLog('$ ord redo --json', cliEnvelope('redo', redo));
      renderOpDiffEvolog();
    });

    document.getElementById('evolog-rev-select').addEventListener('change', function (e) {
      state.selectedEvologRev = e.target.value;
      var evo = state.data.opDiffEvolog.evologByRev[state.selectedEvologRev];
      if (evo) {
        appendCliLog(
          '$ ord evolog -r ' + state.selectedEvologRev + ' --stat --json',
          cliEnvelope('evolog', evo)
        );
      }
      renderOpDiffEvolog();
    });

    /* View 8: Key Trust & Blame Events */
    document.getElementById('blame-file-select').addEventListener('change', function (e) {
      state.selectedBlameFile = e.target.value;
      var lines = state.data.keyTrustBlame.blameFiles[state.selectedBlameFile] || [];
      appendCliLog(
        '$ ord blame ' + state.selectedBlameFile + ' --json',
        cliEnvelope('blame', { path: state.selectedBlameFile, lines: lines })
      );
      renderKeyTrustBlame();
    });

    document.getElementById('provenance-revset-select').addEventListener('change', function (e) {
      state.selectedProvenanceRevset = e.target.value;
      var prov = state.data.keyTrustBlame.provenanceByRevset[state.selectedProvenanceRevset];
      if (prov) {
        appendCliLog(
          '$ ord provenance ' + state.selectedProvenanceRevset + ' --format json',
          cliEnvelope('provenance', prov)
        );
      }
      renderKeyTrustBlame();
    });

    /* View 9: Hosted Policy Gates Events */
    document.getElementById('hosted-toggle-sync-btn').addEventListener('click', function () {
      var st = state.data.hostedPolicy.status;
      st.sync_enabled = !st.sync_enabled;
      var subcmd = st.sync_enabled ? 'enable-sync' : 'disable-sync';
      document.getElementById('hosted-sync-feedback').textContent = st.sync_enabled
        ? 'Local transfer gate enabled (offline pin unchanged).'
        : 'Local transfer gate disabled; proofs and active policy unchanged.';
      appendCliLog(
        '$ ord hosted ' + subcmd + ' && ord hosted status --json',
        cliEnvelope('hosted status', st)
      );
      renderHostedPolicy();
    });

    document.getElementById('hosted-preset-select').addEventListener('change', function (e) {
      state.selectedHostedPreset = e.target.value;
      var preset = state.data.hostedPolicy.previewPresets[state.selectedHostedPreset];
      if (preset) {
        appendCliLog(
          '$ ord hosted preview --target ' + preset.target + ' --json',
          cliEnvelope('hosted preview', preset)
        );
      }
      renderHostedPolicy();
    });

    document.getElementById('hosted-release-select').addEventListener('change', function (e) {
      state.selectedHostedRelease = e.target.value;
      document.getElementById('hosted-policy-feedback').textContent = '';
      renderHostedPolicy();
    });

    document.getElementById('hosted-dry-run-btn').addEventListener('click', function () {
      var rel = state.data.hostedPolicy.policyReleases.find(function (r) {
        return r.id === state.selectedHostedRelease;
      });
      if (!rel) return;
      document.getElementById('hosted-policy-feedback').textContent =
        'Dry-run PASS for ' + rel.id + ' (signature & chain verified; not activated).';
      appendCliLog(
        '$ ord hosted policy-import ' + rel.id + ' --dry-run --json',
        cliEnvelope('hosted policy-import', Object.assign({ dry_run: true }, rel))
      );
    });

    document.getElementById('hosted-activate-policy-btn').addEventListener('click', function () {
      var rel = state.data.hostedPolicy.policyReleases.find(function (r) {
        return r.id === state.selectedHostedRelease;
      });
      if (!rel || rel.activated) return;
      rel.activated = true;
      state.data.hostedPolicy.status.active_policy_version = rel.version;
      document.getElementById('hosted-policy-feedback').textContent =
        'Activated signed policy v' + rel.version + ' from ' + rel.id + '.';
      appendCliLog(
        '$ ord hosted policy-import ' + rel.id + ' --json',
        cliEnvelope('hosted policy-import', Object.assign({ dry_run: false }, rel))
      );
      renderHostedPolicy();
    });

    /* CLI Drawer & Settings Popover */
    var cliDrawer = document.getElementById('cli-drawer');
    var toggleCliBtn = document.getElementById('toggle-cli-btn');
    toggleCliBtn.addEventListener('click', function () {
      var open = cliDrawer.classList.toggle('is-open');
      toggleCliBtn.setAttribute('aria-expanded', String(open));
    });
    document.getElementById('close-cli-btn').addEventListener('click', function () {
      cliDrawer.classList.remove('is-open');
      toggleCliBtn.setAttribute('aria-expanded', 'false');
    });

    var settingsPopover = document.getElementById('settings-popover');
    var toggleSettingsBtn = document.getElementById('toggle-settings-btn');
    toggleSettingsBtn.addEventListener('click', function () {
      var open = settingsPopover.classList.toggle('is-open');
      toggleSettingsBtn.setAttribute('aria-expanded', String(open));
    });
    document.getElementById('close-settings-btn').addEventListener('click', function () {
      settingsPopover.classList.remove('is-open');
      toggleSettingsBtn.setAttribute('aria-expanded', 'false');
    });
    document.getElementById('reset-fixtures-btn').addEventListener('click', function () {
      var currentView = state.activeView;
      state = createInitialState();
      state.activeView = currentView;
      [
        'resolver-save-feedback',
        'proof-verify-feedback',
        'log-undo-feedback',
        'rehearsal-feedback',
        'agent-action-feedback',
        'opdiff-feedback',
        'key-trust-feedback',
        'hosted-sync-feedback',
        'hosted-policy-feedback'
      ].forEach(function (id) {
        var el = document.getElementById(id);
        if (el) el.textContent = '';
      });
      renderAll();
      settingsPopover.classList.remove('is-open');
      toggleSettingsBtn.setAttribute('aria-expanded', 'false');
    });

    window.addEventListener('hashchange', function () {
      var hashView = window.location.hash.replace(/^#/, '');
      if (hashView) {
        switchView(hashView, false);
      }
    });
  }

  function renderAll() {
    renderConflictResolver();
    renderGitBridge();
    renderOfflineProofs();
    renderActionLog();
    renderRehearsalMatrix();
    renderAgentGuardrails();
    renderOpDiffEvolog();
    renderKeyTrustBlame();
    renderHostedPolicy();
    renderCliDrawer();
  }

  wireEvents();
  renderAll();

  var initialHash = window.location.hash.replace(/^#/, '');
  if (initialHash) {
    switchView(initialHash, false);
  }
})();
