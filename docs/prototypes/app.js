(function () {
  'use strict';

  function cloneFixtures() {
    return JSON.parse(JSON.stringify(window.ORD_FIXTURES));
  }

  let state = {
    activeView: 'conflict-resolver',
    data: cloneFixtures(),
    selectedConflictId: 'token-rs',
    selectedHunkIndex: 0,
    selectedBridgeId: 'ord-change-7c1b',
    selectedBridgeRefFilter: null,
    selectedBridgeFilePath: 'src/git/bridge.rs',
    selectedTreeSide: 'ord',
    selectedProofId: 'pcc_8f2a9c41',
    selectedLogActor: 'all',
    selectedOpId: 'op_91f4c2',
    cliLog: [
      {
        cmd: '$ ord status',
        out: 'colocated .ord <-> .git (synced) | 2 conflicted files | 1 parked revision | 0 uncommitted drift'
      }
    ]
  };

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
    var valid = ['action-log', 'conflict-resolver', 'offline-proofs', 'git-bridge'];
    if (valid.indexOf(viewName) === -1) {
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

  function getFilteredBridgeRevisions() {
    if (!state.selectedBridgeRefFilter) {
      return state.data.bridgeRevisions;
    }
    return state.data.bridgeRevisions.filter(function (r) {
      return r.ordRef === state.selectedBridgeRefFilter;
    });
  }

  function getSelectedBridgeRevision() {
    var visible = getFilteredBridgeRevisions();
    var match = visible.find(function (r) {
      return r.changeId === state.selectedBridgeId;
    });
    if (match) {
      return match;
    }
    if (visible.length > 0) {
      state.selectedBridgeId = visible[0].changeId;
      return visible[0];
    }
    return (
      state.data.bridgeRevisions.find(function (r) {
        return r.changeId === state.selectedBridgeId;
      }) || state.data.bridgeRevisions[0]
    );
  }

  function formatMappingJsonOutput() {
    var entries = state.data.bridgeRevisions
      .filter(function (r) {
        return !state.selectedBridgeRefFilter || r.ordRef === state.selectedBridgeRefFilter;
      })
      .map(function (r) {
        return { git: r.gitSha, revision: r.changeId, ref: r.ordRef };
      });
    return JSON.stringify({
      ok: true,
      command: 'git mapping',
      data: { entries: entries }
    });
  }

  function statusBadgeClass(status) {
    if (status === 'Parked') return 'badge badge-warn';
    if (status === 'Ahead by 1') return 'badge badge-accent';
    return 'badge';
  }

  function renderUnifiedDiffLines(hunks) {
    return hunks
      .map(function (hunk) {
        var linesHtml = hunk.lines
          .map(function (line) {
            var rowCls = 'udiff-line udiff-line-ctx';
            var sign = ' ';
            var num = line.newNum !== null && line.newNum !== undefined ? line.newNum : line.oldNum;
            if (line.type === 'del') {
              rowCls = 'udiff-line udiff-line-del';
              sign = '-';
              num = line.oldNum;
            } else if (line.type === 'add') {
              rowCls = 'udiff-line udiff-line-add';
              sign = '+';
              num = line.newNum;
            }
            return (
              '<div class="' +
              rowCls +
              '">' +
              '<span class="udiff-num">' +
              escapeHtml(num !== null && num !== undefined ? num : '') +
              '</span>' +
              '<span class="udiff-sign" aria-hidden="true">' +
              escapeHtml(sign) +
              '</span>' +
              '<span class="udiff-text">' +
              escapeHtml(line.text) +
              '</span>' +
              '</div>'
            );
          })
          .join('');
        return (
          '<div class="udiff-hunk-head">' +
          escapeHtml(hunk.header) +
          '</div>' +
          linesHtml
        );
      })
      .join('');
  }

  function renderBridgeUnifiedDiff(selected) {
    var activeFile =
      selected.files.find(function (f) {
        return f.path === state.selectedBridgeFilePath;
      }) || selected.files[0];
    if (activeFile) {
      state.selectedBridgeFilePath = activeFile.path;
    }

    document.getElementById('bridge-diff-meta').textContent =
      'ord diff \u00b7 ' + selected.changeId;

    var tabsEl = document.getElementById('bridge-diff-tabs');
    tabsEl.innerHTML = selected.files
      .map(function (f) {
        var isSelected = activeFile && f.path === activeFile.path;
        return (
          '<button type="button" class="bridge-diff-tab" role="tab" aria-selected="' +
          String(isSelected) +
          '" data-diff-file-path="' +
          escapeHtml(f.path) +
          '">' +
          '<span class="text-accent">' +
          escapeHtml(f.status) +
          '</span>' +
          '<span>' +
          escapeHtml(f.path) +
          '</span>' +
          '<span class="text-muted">(' +
          escapeHtml(f.delta) +
          ')</span>' +
          '</button>'
        );
      })
      .join('');

    tabsEl.querySelectorAll('[data-diff-file-path]').forEach(function (tab) {
      tab.addEventListener('click', function () {
        state.selectedBridgeFilePath = tab.getAttribute('data-diff-file-path');
        appendCliLog(
          '$ ord diff',
          'Showing unified diff for ' +
            state.selectedBridgeFilePath +
            ' in ' +
            selected.changeId
        );
        renderGitBridge();
      });
    });

    var driftCount = state.data.repo.uncommittedDrift;
    var driftBanner = document.getElementById('bridge-diff-drift-banner');
    var driftedFile =
      driftCount > 0 && activeFile && state.data.repo.driftedFiles
        ? state.data.repo.driftedFiles.find(function (df) {
            return df.path === activeFile.path;
          })
        : null;

    if (driftCount > 0) {
      driftBanner.hidden = false;
      driftBanner.textContent = driftedFile
        ? 'Uncommitted working-copy drift active (' +
          driftCount +
          ' drifted files) \u2014 showing uncommitted hunk for ' +
          driftedFile.path +
          ' (' +
          driftedFile.delta +
          ')'
        : 'Uncommitted working-copy drift active (' +
          driftCount +
          ' drifted files) \u2014 run ord git sync or Resolve Drift to clear.';
    } else {
      driftBanner.hidden = true;
      driftBanner.textContent = '';
    }

    var gitLabel = document.getElementById('bridge-diff-git-label');
    var ordLabel = document.getElementById('bridge-diff-ord-label');
    gitLabel.textContent = '--- .git ' + selected.gitTree;
    ordLabel.textContent = '+++ .ord ' + selected.ordTree;
    gitLabel.classList.toggle('is-focused-tree', state.selectedTreeSide === 'git');
    ordLabel.classList.toggle('is-focused-tree', state.selectedTreeSide === 'ord');

    var diffBody = document.getElementById('bridge-diff-body');
    diffBody.setAttribute('data-focus-side', state.selectedTreeSide);
    var hunksToRender = activeFile && activeFile.hunks ? activeFile.hunks.slice() : [];
    if (driftedFile && driftedFile.hunk) {
      hunksToRender.push(driftedFile.hunk);
    }
    diffBody.innerHTML = renderUnifiedDiffLines(hunksToRender);
  }

  function renderGitBridge() {
    var parkedCount = getParkedCount();
    var driftCount = state.data.repo.uncommittedDrift;
    var isDrifted = driftCount > 0;

    document.getElementById('bridge-parked-count').textContent =
      parkedCount === 1 ? '1 revision' : parkedCount + ' revisions';

    var driftValEl = document.getElementById('bridge-drift-count');
    driftValEl.textContent = isDrifted
      ? driftCount + (driftCount === 1 ? ' drifted file' : ' drifted files')
      : '0 drift';
    driftValEl.classList.toggle('is-warn', isDrifted);

    var colocationBadge = document.getElementById('bridge-colocation-badge');
    if (isDrifted) {
      colocationBadge.textContent = 'drift detected';
      colocationBadge.className = 'badge badge-warn';
    } else {
      colocationBadge.textContent = 'synced';
      colocationBadge.className = 'badge badge-accent';
    }

    var simDriftBtn = document.getElementById('simulate-drift-btn');
    if (simDriftBtn) {
      simDriftBtn.setAttribute('aria-pressed', String(isDrifted));
      simDriftBtn.classList.toggle('is-active', isDrifted);
    }

    var refList = document.getElementById('bridge-ref-list');
    document.getElementById('bridge-ref-count').textContent =
      state.data.repo.refMappings.length + ' active';
    refList.innerHTML = state.data.repo.refMappings
      .map(function (ref) {
        var isFiltered = state.selectedBridgeRefFilter === ref.ordRef;
        var filteredTag = isFiltered
          ? '<span class="ref-filtered-tag">Filtered</span>'
          : '';
        if (ref.kind === 'branch') {
          return (
            '<button type="button" class="ref-card' +
            (isFiltered ? ' is-active' : '') +
            '" data-ord-ref="' +
            escapeHtml(ref.ordRef) +
            '" aria-pressed="' +
            String(isFiltered) +
            '">' +
            '<div class="ref-card-head">' +
            '<span class="ref-name">' +
            escapeHtml(ref.ordRef) +
            '</span>' +
            filteredTag +
            '</div>' +
            '<div class="ref-target">' +
            '<span class="text-accent">-&gt; ' +
            escapeHtml(ref.gitRef) +
            '</span>' +
            '</div>' +
            '</button>'
          );
        }
        return (
          '<button type="button" class="ref-card' +
          (isFiltered ? ' is-active' : '') +
          '" data-ord-ref="' +
          escapeHtml(ref.ordRef) +
          '" aria-pressed="' +
          String(isFiltered) +
          '">' +
          '<div class="ref-card-head">' +
          '<span class="ref-name">' +
          escapeHtml(ref.ordRef) +
          '</span>' +
          filteredTag +
          '</div>' +
          '<div class="ref-target">' +
          '<span>' +
          escapeHtml(ref.detail) +
          '</span>' +
          '<span>' +
          escapeHtml(ref.gitRef) +
          '</span>' +
          '</div>' +
          '</button>'
        );
      })
      .join('');

    refList.querySelectorAll('.ref-card').forEach(function (btn) {
      btn.addEventListener('click', function () {
        var ordRef = btn.getAttribute('data-ord-ref');
        state.selectedBridgeRefFilter =
          state.selectedBridgeRefFilter === ordRef ? null : ordRef;
        appendCliLog('$ ord git mapping --json', formatMappingJsonOutput());
        renderGitBridge();
      });
    });

    var filteredRevisions = getFilteredBridgeRevisions();
    var totalRevisions = state.data.bridgeRevisions.length;
    var selected = getSelectedBridgeRevision();

    document.getElementById('bridge-revisions-count').textContent =
      filteredRevisions.length +
      (filteredRevisions.length === 1 ? ' revision' : ' revisions');
    document.getElementById('bridge-table-summary').textContent =
      'Showing ' +
      filteredRevisions.length +
      ' of ' +
      totalRevisions +
      ' tracked bridge revisions';

    var filterSlot = document.getElementById('bridge-filter-slot');
    if (state.selectedBridgeRefFilter) {
      filterSlot.innerHTML =
        '<button type="button" class="filter-chip-btn" id="bridge-clear-filter-btn" aria-label="Clear ref filter ' +
        escapeHtml(state.selectedBridgeRefFilter) +
        '">Filter: ' +
        escapeHtml(state.selectedBridgeRefFilter) +
        ' &times;</button>';
      document
        .getElementById('bridge-clear-filter-btn')
        .addEventListener('click', function () {
          state.selectedBridgeRefFilter = null;
          appendCliLog('$ ord git mapping --json', formatMappingJsonOutput());
          renderGitBridge();
        });
    } else {
      filterSlot.innerHTML =
        '<span class="mono text-muted" style="font-size: 11px;">ord git mapping</span>';
    }

    var tbody = document.getElementById('bridge-revisions-tbody');
    tbody.innerHTML = filteredRevisions
      .map(function (rev) {
        var isSelected = selected && rev.changeId === selected.changeId;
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
          appendCliLog('$ ord git push --dry-run origin main', rev.dryRunOutput);
        } else if (action === 're-park') {
          rev.status = 'Parked';
          rev.dryRunOutput =
            '+ parked ' +
            rev.changeId +
            ' (' +
            rev.gitSha +
            ') in local preview\n~ awaiting explicit ord git sync to align ' +
            rev.ordRef +
            ' -> ' +
            rev.gitRef;
          appendCliLog('$ ord git mapping --json', formatMappingJsonOutput());
        } else if (action === 'inspect-diff') {
          if (rev.files && rev.files.length > 0) {
            state.selectedBridgeFilePath = rev.files[0].path;
          }
          appendCliLog(
            '$ ord diff',
            'Inspecting ' +
              rev.changeId +
              ' (' +
              rev.files.length +
              (rev.files.length === 1 ? ' file' : ' files') +
              ') in Unified Tree Diff'
          );
          renderGitBridge();
          renderConflictQueue();
          var diffBody = document.getElementById('bridge-diff-body');
          if (diffBody) {
            diffBody.focus({ preventScroll: false });
          }
          return;
        }
        renderGitBridge();
        renderConflictQueue();
      });
    });

    /* Center Unified Tree Diff Panel */
    renderBridgeUnifiedDiff(selected);

    /* Right Ref & Tree Inspector */
    document.getElementById('inspector-subtitle').textContent =
      selected.changeId + ' (' + selected.gitSha + ')';
    var badgeEl = document.getElementById('inspector-badge');
    badgeEl.textContent = selected.status;
    badgeEl.className = statusBadgeClass(selected.status);

    document.getElementById('git-tree-hash').textContent = selected.gitTree;
    document.getElementById('git-tree-ref').textContent = selected.gitRef;
    document.getElementById('ord-tree-hash').textContent = selected.ordTree;
    document.getElementById('ord-tree-ref').textContent = selected.ordRef;

    var gitTreeBtn = document.getElementById('tree-card-git');
    var ordTreeBtn = document.getElementById('tree-card-ord');
    if (gitTreeBtn && ordTreeBtn) {
      gitTreeBtn.classList.toggle('is-active', state.selectedTreeSide === 'git');
      gitTreeBtn.setAttribute('aria-pressed', String(state.selectedTreeSide === 'git'));
      ordTreeBtn.classList.toggle('is-active', state.selectedTreeSide === 'ord');
      ordTreeBtn.setAttribute('aria-pressed', String(state.selectedTreeSide === 'ord'));
    }

    document.getElementById('affected-files-count').textContent =
      selected.files.length + (selected.files.length === 1 ? ' file' : ' files');
    var affectedFilesEl = document.getElementById('affected-files-list');
    affectedFilesEl.innerHTML = selected.files
      .map(function (f) {
        var isActive = f.path === state.selectedBridgeFilePath;
        return (
          '<button type="button" class="affected-file-row affected-file-btn' +
          (isActive ? ' is-active' : '') +
          '" data-file-path="' +
          escapeHtml(f.path) +
          '" aria-pressed="' +
          String(isActive) +
          '">' +
          '<span class="file-header-left" style="gap: 6px;">' +
          '<span class="mono text-accent" style="font-size: 11px; font-weight: 600;">' +
          escapeHtml(f.status) +
          '</span>' +
          '<span class="mono" style="font-size: 12px;">' +
          escapeHtml(f.path) +
          '</span>' +
          '</span>' +
          '<span class="mono text-muted" style="font-size: 11px;">' +
          escapeHtml(f.delta) +
          '</span>' +
          '</button>'
        );
      })
      .join('');

    affectedFilesEl.querySelectorAll('.affected-file-btn').forEach(function (btn) {
      btn.addEventListener('click', function () {
        state.selectedBridgeFilePath = btn.getAttribute('data-file-path');
        appendCliLog(
          '$ ord diff',
          'Opened unified diff for ' +
            state.selectedBridgeFilePath +
            ' (' +
            selected.changeId +
            ')'
        );
        renderGitBridge();
      });
    });

    /* Dedicated CLI Sync Preview (never overwritten by Inspect Diff) */
    document.getElementById('inspector-preview-label').textContent = 'CLI SYNC PREVIEW';
    document.getElementById('dry-run-cmd').textContent = '$ ord git push --dry-run origin main';
    document.getElementById('dry-run-output').textContent = selected.dryRunOutput;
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
    document.querySelectorAll('.nav-tab').forEach(function (tab) {
      tab.addEventListener('click', function () {
        switchView(tab.getAttribute('data-view'));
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

    document.querySelectorAll('.tree-card-btn').forEach(function (btn) {
      btn.addEventListener('click', function () {
        var side = btn.getAttribute('data-tree-side');
        state.selectedTreeSide = side === 'git' ? 'git' : 'ord';
        var selected = getSelectedBridgeRevision();
        appendCliLog(
          '$ ord diff',
          'Focused ' +
            (state.selectedTreeSide === 'git' ? '.git tree (' + selected.gitTree + ')' : '.ord tree (' + selected.ordTree + ')') +
            ' in Unified Tree Diff'
        );
        renderGitBridge();
        var diffBody = document.getElementById('bridge-diff-body');
        if (diffBody) {
          diffBody.focus({ preventScroll: false });
        }
      });
    });

    document.getElementById('simulate-drift-btn').addEventListener('click', function () {
      if (state.data.repo.uncommittedDrift > 0) {
        state.data.repo.uncommittedDrift = 0;
        var clearFeedback = document.getElementById('sync-rail-feedback');
        if (clearFeedback) {
          clearFeedback.innerHTML = 'Working copy clean via <code class="mono">ord status</code>';
        }
        appendCliLog(
          '$ ord status',
          'colocated .ord <-> .git (synced) | 0 uncommitted drift'
        );
      } else {
        state.data.repo.uncommittedDrift = state.data.repo.driftedFiles
          ? state.data.repo.driftedFiles.length
          : 2;
        var driftFeedback = document.getElementById('sync-rail-feedback');
        if (driftFeedback) {
          driftFeedback.innerHTML =
            'Detected ' +
            state.data.repo.uncommittedDrift +
            ' drifted files via <code class="mono">ord status</code>';
        }
        appendCliLog(
          '$ ord status',
          'colocated .ord <-> .git (drift detected) | ' +
            state.data.repo.uncommittedDrift +
            ' drifted files (src/git/bridge.rs, Cargo.toml)'
        );
      }
      renderGitBridge();
      renderConflictQueue();
    });

    document.getElementById('resolve-drift-btn').addEventListener('click', function () {
      var hadDrift = state.data.repo.uncommittedDrift > 0;
      state.data.repo.uncommittedDrift = 0;
      announceSyncFeedback(
        hadDrift
          ? 'Resolved uncommitted drift via ord git sync.'
          : 'Working copy already clean via ord git sync.'
      );
      appendCliLog(
        '$ ord git sync',
        hadDrift
          ? 'Resolved uncommitted working-copy drift; colocated .ord <-> .git synced (0 drift).'
          : 'No uncommitted drift detected; colocated .ord <-> .git synced (0 drift).'
      );
      renderGitBridge();
      renderConflictQueue();
    });

    document.getElementById('apply-sync-btn').addEventListener('click', function () {
      var selected = getSelectedBridgeRevision();
      selected.status = 'Synced';
      selected.ordTree = selected.gitTree;
      state.data.repo.uncommittedDrift = 0;
      selected.dryRunOutput =
        'Applied: ord git sync completed (0 errors).\n= ' +
        selected.changeId +
        ' (' +
        selected.gitSha +
        ') synced\n~ ' +
        selected.ordRef +
        ' == ' +
        selected.gitRef;
      announceSyncFeedback('Synced ' + selected.changeId + ' via ord git sync.');
      appendCliLog(
        '$ ord git sync',
        'Synchronized ' +
          selected.changeId +
          ' and aligned ' +
          selected.ordRef +
          ' -> ' +
          selected.gitRef +
          ' (0 conflicts, 0 drift)'
      );
      renderGitBridge();
      renderConflictQueue();
    });

    document.getElementById('refresh-dry-run-btn').addEventListener('click', function () {
      var selected = getSelectedBridgeRevision();
      appendCliLog('$ ord git push --dry-run origin main', selected.dryRunOutput);
      renderGitBridge();
    });

    document.getElementById('run-sync-btn').addEventListener('click', function () {
      state.data.repo.uncommittedDrift = 0;
      state.data.bridgeRevisions.forEach(function (rev) {
        rev.status = 'Synced';
        rev.ordTree = rev.gitTree;
        rev.dryRunOutput =
          '= ' +
          rev.changeId +
          ' (' +
          rev.gitSha +
          ') synced\n~ ' +
          rev.ordRef +
          ' == ' +
          rev.gitRef +
          '\nNo changes required.';
      });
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
      state.data = cloneFixtures();
      state.selectedConflictId = 'token-rs';
      state.selectedHunkIndex = 0;
      state.selectedBridgeId = 'ord-change-7c1b';
      state.selectedBridgeRefFilter = null;
      state.selectedBridgeFilePath = 'src/git/bridge.rs';
      state.selectedTreeSide = 'ord';
      state.selectedProofId = 'pcc_8f2a9c41';
      state.selectedLogActor = 'all';
      state.selectedOpId = 'op_91f4c2';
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
    renderCliDrawer();
  }

  wireEvents();
  renderAll();

  var initialHash = window.location.hash.replace(/^#/, '');
  if (initialHash) {
    switchView(initialHash, false);
  }
})();
