/* Extracted from app.js; Git Bridge view rendering & event wiring. */
(function () {
  'use strict';
  function create(ctx) {
    var state = ctx.getState();
    var bound = false;
    var announceStatus = ctx.announceStatus, appendCliLog = ctx.appendCliLog, cliEnvelope = ctx.cliEnvelope, copyCliText = ctx.copyCliText, copyValueText = ctx.copyValueText;
    var escapeHtml = ctx.escapeHtml, getParkedCount = ctx.getParkedCount, preserveFocus = ctx.preserveFocus, recordActionLogEntry = ctx.recordActionLogEntry;
    var renderConflictQueue = ctx.renderConflictQueue, renderOfflineProofs = ctx.renderOfflineProofs, switchView = ctx.switchView, syncSharedRevisionContext = ctx.syncSharedRevisionContext;
    function getFilteredBridgeRevisions() {
      var list = state.data.bridgeRevisions;
      if (state.selectedBridgeRefFilter) {
        list = list.filter(function (r) {
          return r.ordRef === state.selectedBridgeRefFilter;
        });
      }
      if (state.selectedBridgeStatusFilter === 'parked') {
        list = list.filter(function (r) {
          return r.status === 'Parked';
        });
      }
      return list;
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
      return window.OrdCliEnvelope.buildGitMapping({ entries: entries });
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
              var statusLabel =
                window.OrdAriaState && typeof window.OrdAriaState.diffLineStatusLabel === 'function'
                  ? window.OrdAriaState.diffLineStatusLabel(line.type)
                  : (line.type === 'add' ? 'Added line ' : line.type === 'del' ? 'Removed line ' : '');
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
              var srLabelHtml = statusLabel ? '<span class="sr-only">' + escapeHtml(statusLabel) + '</span>' : '';
              return (
                '<div class="' + rowCls + '">' +
                '<span class="udiff-num">' +
                escapeHtml(num !== null && num !== undefined ? num : '') +
                '</span>' +
                srLabelHtml +
                '<span class="udiff-sign" aria-hidden="true">' + escapeHtml(sign) + '</span>' +
                '<span class="udiff-text">' + escapeHtml(line.text) + '</span>' +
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
      var activeTabId = null;
      var tabsEl = document.getElementById('bridge-diff-tabs');
      preserveFocus(tabsEl, function () {
        tabsEl.innerHTML = selected.files
          .map(function (f, idx) {
            var isSelected = Boolean(activeFile && f.path === activeFile.path);
            var tabId = 'bridge-diff-tab-' + idx;
            if (isSelected) {
              activeTabId = tabId;
            }
            return (
              '<button type="button" class="bridge-diff-tab" id="' +
              tabId +
              '" role="tab" aria-selected="' +
              String(isSelected) +
              '" aria-controls="bridge-diff-body" tabindex="' +
              (isSelected ? '0' : '-1') +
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
        function selectDiffFile(filePath) {
          if (!filePath) return;
          state.selectedBridgeFilePath = filePath;
          appendCliLog(
            '$ ord diff',
            'Showing unified diff for ' +
              state.selectedBridgeFilePath +
              ' in ' +
              selected.changeId
          );
          renderGitBridge();
        }
        if (
          window.OrdKeyboardWidgets &&
          typeof window.OrdKeyboardWidgets.bindTablist === 'function'
        ) {
          window.OrdKeyboardWidgets.bindTablist(tabsEl, {
            activeId: activeFile ? activeFile.path : null,
            getTabId: function (tab) {
              return tab.getAttribute('data-diff-file-path');
            },
            onSelect: function (filePath) {
              selectDiffFile(filePath);
            },
          });
        } else {
          tabsEl.querySelectorAll('[data-diff-file-path]').forEach(function (tab) {
            tab.addEventListener('click', function () {
              selectDiffFile(tab.getAttribute('data-diff-file-path'));
            });
          });
        }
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
      if (activeTabId) {
        diffBody.setAttribute('aria-labelledby', activeTabId);
        diffBody.removeAttribute('aria-label');
      } else {
        diffBody.removeAttribute('aria-labelledby');
        diffBody.setAttribute('aria-label', 'Unified tree diff');
      }
      var hunksToRender = activeFile && activeFile.hunks ? activeFile.hunks.slice() : [];
      if (driftedFile && driftedFile.hunk) {
        hunksToRender.push(driftedFile.hunk);
      }
      var activePath = activeFile ? activeFile.path : 'bridge.diff';
      if (!state.bridgeHunkSelection) {
        state.bridgeHunkSelection = {};
      }
      var normalizedHunks = hunksToRender.map(function (h, idx) {
        return {
          id: selected.changeId + ':' + activePath + ':' + idx,
          header: h.header,
          filePath: activePath,
          lines: h.lines || []
        };
      });
      function syncBridgeHunks(targetHunks, label) {
        if (!targetHunks || targetHunks.length === 0) return;
        var summaryCount = targetHunks.length + (targetHunks.length === 1 ? ' hunk' : ' hunks');
        selected.dryRunOutput =
          'Synced ' + summaryCount + ' in ' + activePath + ' (' + selected.changeId + ').\n' +
          targetHunks.map(function (h) { return '+ apply ' + h.header; }).join('\n') +
          '\n0 conflicts detected.';
        var feedback = document.getElementById('sync-rail-feedback');
        if (feedback) {
          feedback.innerHTML = 'Synced ' + escapeHtml(summaryCount) + ' via <code class="mono">ord git sync</code>';
        }
        appendCliLog(
          '$ ord git sync',
          'Synced ' + summaryCount + ' for ' + activePath + ' in ' + selected.changeId + ' (' + label + ').'
        );
        announceStatus('Synced ' + summaryCount + ' in ' + activePath + ' via ord git sync.');
        renderGitBridge();
      }
      if (window.OrdInteractiveDiffSurface && typeof window.OrdInteractiveDiffSurface.render === 'function') {
        window.OrdInteractiveDiffSurface.render(diffBody, {
          hunks: normalizedHunks,
          selectionMap: state.bridgeHunkSelection,
          selectable: true,
          lineClassPrefix: 'udiff',
          showLineNumbers: true,
          escapeHtml: escapeHtml,
          preserveFocus: preserveFocus,
          announceStatus: announceStatus,
          summaryBar: {
            idPrefix: 'bridge-diff',
            actions: [
              {
                id: 'copy-patch',
                domId: 'bridge-copy-patch-btn',
                label: 'Copy Patch',
                disabledWhenEmpty: true,
                onClick: function (selectedHunks, _all, btn) {
                  var patchText = selectedHunks
                    .map(function (h) {
                      return window.OrdInteractiveDiffSurface.formatHunkPatch(h, activePath);
                    })
                    .join('\n\n');
                  if (typeof copyValueText === 'function') {
                    copyValueText('selected patch for ' + activePath, patchText, null, btn);
                  } else if (typeof copyCliText === 'function') {
                    copyCliText(patchText);
                  }
                  appendCliLog('$ ord diff', 'Copied ' + selectedHunks.length + ' selected hunk(s) from ' + activePath + '.');
                }
              },
              {
                id: 'sync-selected',
                domId: 'bridge-sync-selected-btn',
                label: 'Sync Selected Hunks',
                variant: 'primary',
                disabledWhenEmpty: true,
                onClick: function (selectedHunks) {
                  syncBridgeHunks(selectedHunks, 'selective sync');
                }
              }
            ]
          },
          hunkActions: [
            {
              id: 'sync-hunk',
              label: 'Sync Hunk',
              ariaLabel: function (h) { return 'Sync hunk ' + h.header; },
              onClick: function (hunk) {
                syncBridgeHunks([hunk], hunk.header);
              }
            },
            {
              id: 'copy-hunk',
              label: 'Copy Hunk',
              ariaLabel: function (h) { return 'Copy hunk ' + h.header; },
              onClick: function (hunk, btn) {
                var patchText = window.OrdInteractiveDiffSurface.formatHunkPatch(hunk, activePath);
                if (typeof copyValueText === 'function') {
                  copyValueText('hunk ' + hunk.header, patchText, null, btn);
                } else if (typeof copyCliText === 'function') {
                  copyCliText(patchText);
                }
                appendCliLog('$ ord diff', 'Copied hunk ' + hunk.header + ' from ' + activePath + '.');
              }
            }
          ]
        });
      } else {
        diffBody.innerHTML = renderUnifiedDiffLines(hunksToRender);
      }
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
      var parkedStatBtn = document.getElementById('bridge-stat-parked-btn');
      var driftStatBtn = document.getElementById('bridge-stat-drift-btn');
      if (parkedStatBtn) {
        var parkedActive = state.selectedBridgeStatusFilter === 'parked';
        parkedStatBtn.setAttribute('aria-pressed', String(parkedActive));
        parkedStatBtn.classList.toggle('is-active', parkedActive);
      }
      if (driftStatBtn) {
        var driftActive = state.selectedBridgeStatusFilter === 'drift';
        driftStatBtn.setAttribute('aria-pressed', String(driftActive));
        driftStatBtn.classList.toggle('is-active', driftActive);
      }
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
      preserveFocus(refList, function () {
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
            var count = getFilteredBridgeRevisions().length;
            announceStatus(
              state.selectedBridgeRefFilter
                ? 'Filtered Git Bridge to ' +
                    state.selectedBridgeRefFilter +
                    ': showing ' +
                    count +
                    (count === 1 ? ' revision.' : ' revisions.')
                : 'Cleared ref filter: showing ' + count + (count === 1 ? ' revision.' : ' revisions.')
            );
          });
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
      var activeFilterLabel = state.selectedBridgeRefFilter || (state.selectedBridgeStatusFilter === 'parked' ? 'Parked' : null);
      if (activeFilterLabel) {
        filterSlot.innerHTML =
          '<button type="button" class="filter-chip-btn" id="bridge-clear-filter-btn" aria-label="Clear filter ' +
          escapeHtml(activeFilterLabel) +
          '">Filter: ' +
          escapeHtml(activeFilterLabel) +
          ' &times;</button>';
        document
          .getElementById('bridge-clear-filter-btn')
          .addEventListener('click', function () {
            state.selectedBridgeRefFilter = null;
            state.selectedBridgeStatusFilter = null;
            appendCliLog('$ ord git mapping --json', formatMappingJsonOutput());
            renderGitBridge();
            var count = getFilteredBridgeRevisions().length;
            announceStatus(
              'Cleared bridge filter: showing ' + count + (count === 1 ? ' revision.' : ' revisions.')
            );
          });
      } else {
        filterSlot.innerHTML =
          '<span class="mono text-muted text-xs">ord git mapping</span>';
      }
      var tbody = document.getElementById('bridge-revisions-tbody');
      preserveFocus(
        tbody,
        function () {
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
                '<td class="mono text-xs' +
                (isSelected ? ' font-semibold' : '') +
                '">' +
                escapeHtml(rev.changeId) +
                '</td>' +
                '<td class="mono text-muted text-xs">' +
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
          if (window.OrdKeyboardWidgets && typeof window.OrdKeyboardWidgets.bindSelectableTable === 'function') {
            window.OrdKeyboardWidgets.bindSelectableTable(tbody, {
              rowIdAttr: 'data-change-id',
              selectedId: selected ? selected.changeId : null,
              onSelect: function (changeId) {
                state.selectedBridgeId = changeId;
                renderGitBridge();
              },
              getAnnouncement: function (changeId) {
                var rev = state.data.bridgeRevisions.find(function (r) {
                  return r.changeId === changeId;
                });
                return rev
                  ? 'Selected bridge revision ' + rev.changeId + ', status ' + rev.status + '.'
                  : 'Selected bridge revision ' + changeId + '.';
              }
            });
          } else {
            tbody.querySelectorAll('tr').forEach(function (row) {
              row.addEventListener('click', function (e) {
                if (e.target.closest('button')) return;
                state.selectedBridgeId = row.getAttribute('data-change-id');
                renderGitBridge();
              });
            });
          }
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
                announceStatus('Loaded import dry-run preview for ' + rev.changeId + '.');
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
                recordActionLogEntry({
                  title: '.git Bridge Re-parked',
                  actor: 'bridge',
                  node: 'root',
                  changeId: rev.changeId,
                  bridgeId: rev.changeId,
                  proofId: 'pcc_7c1b02e8',
                  paths: (rev.files || []).map(function (f) { return f.path; }),
                  summaryHtml:
                    'Re-parked <span class="summary-mono-ink">' +
                    escapeHtml(rev.changeId) +
                    '</span> (' +
                    escapeHtml(rev.gitSha) +
                    ') in local preview',
                  summaryMuted: true,
                  summary: 'Re-parked ' + rev.changeId + ' (' + rev.gitSha + ') in local preview'
                });
                appendCliLog('$ ord git mapping --json', formatMappingJsonOutput());
                announceStatus('Re-parked ' + rev.changeId + ' in local preview.');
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
                announceStatus(
                  'Inspecting unified diff for ' +
                    rev.changeId +
                    ' (' +
                    rev.files.length +
                    (rev.files.length === 1 ? ' file' : ' files') +
                    ').'
                );
              }
              renderGitBridge();
              renderConflictQueue();
            });
          });
        },
        {
          resolveFallback: function (container, snapshot) {
            var changeId = snapshot.attrs['data-change-id'];
            if (!changeId) {
              return container.querySelector('button[data-row-action]');
            }
            var escapedId = String(changeId).replace(/\\/g, '\\\\').replace(/"/g, '\\"');
            var row = container.querySelector('tr[data-change-id="' + escapedId + '"]');
            if (!row) {
              return container.querySelector('button[data-row-action]');
            }
            return [
              row.querySelector('button[data-row-action="preview-import"]'),
              row.querySelector('button[data-row-action="re-park"]'),
              row.querySelector('button[data-row-action]'),
            ];
          },
        }
      );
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
      preserveFocus(affectedFilesEl, function () {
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
              '<span class="file-header-left gap-1-5">' +
              '<span class="mono text-accent text-xs font-semibold">' +
              escapeHtml(f.status) +
              '</span>' +
              '<span class="mono text-xs">' +
              escapeHtml(f.path) +
              '</span>' +
              '</span>' +
              '<span class="mono text-muted text-xs">' +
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
      });
      /* Dedicated CLI Sync Preview (never overwritten by Inspect Diff) */
      document.getElementById('inspector-preview-label').textContent = 'CLI SYNC PREVIEW';
      document.getElementById('dry-run-cmd').textContent = '$ ord git push --dry-run origin main';
      document.getElementById('dry-run-output').textContent = selected.dryRunOutput;
    }
    function bindEvents() {
      if (bound) return;
      bound = true;
      function announceSyncFeedback(spokenMessage) {
        var feedback = document.getElementById('sync-rail-feedback');
        if (feedback) {
          feedback.innerHTML = 'Synced just now via <code class="mono">ord git sync</code>';
        }
        announceStatus(spokenMessage);
      }
      document.querySelectorAll('.tree-card-btn').forEach(function (btn) {
        btn.addEventListener('click', function () {
        state = ctx.getState();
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
      var parkedStatBtn = document.getElementById('bridge-stat-parked-btn');
      if (parkedStatBtn) {
        parkedStatBtn.addEventListener('click', function () {
          state = ctx.getState();
          state.selectedBridgeStatusFilter = state.selectedBridgeStatusFilter === 'parked' ? null : 'parked';
          appendCliLog('$ ord git mapping --json', formatMappingJsonOutput());
          renderGitBridge();
          var count = getFilteredBridgeRevisions().length;
          announceStatus(
            state.selectedBridgeStatusFilter === 'parked'
              ? 'Filtered revisions to Parked status: showing ' + count + (count === 1 ? ' revision.' : ' revisions.')
              : 'Cleared Parked status filter: showing ' + count + (count === 1 ? ' revision.' : ' revisions.')
          );
        });
      }
      var driftStatBtn = document.getElementById('bridge-stat-drift-btn');
      if (driftStatBtn) {
        driftStatBtn.addEventListener('click', function () {
          state = ctx.getState();
          state.selectedBridgeStatusFilter = state.selectedBridgeStatusFilter === 'drift' ? null : 'drift';
          var driftCount = state.data.repo.uncommittedDrift;
          if (state.selectedBridgeStatusFilter === 'drift' && driftCount > 0 && state.data.repo.driftedFiles && state.data.repo.driftedFiles[0]) {
            state.selectedBridgeFilePath = state.data.repo.driftedFiles[0].path;
          }
          appendCliLog(
            '$ ord status',
            driftCount > 0
              ? 'colocated .ord <-> .git (drift detected) | ' + driftCount + ' uncommitted drifted files'
              : 'colocated .ord <-> .git (synced) | 0 uncommitted drift'
          );
          renderGitBridge();
          announceStatus(
            driftCount > 0
              ? 'Inspecting ' + driftCount + ' uncommitted drifted files in Unified Tree Diff.'
              : '0 uncommitted drift files in colocated working copy.'
          );
        });
      }
      document.getElementById('simulate-drift-btn').addEventListener('click', function () {
        state = ctx.getState();
        if (state.data.repo.uncommittedDrift > 0) {
          state.data.repo.uncommittedDrift = 0;
          var clearFeedback = document.getElementById('sync-rail-feedback');
          if (clearFeedback) {
            clearFeedback.innerHTML = 'Working copy clean via <code class="mono">ord status</code>';
          }
          announceStatus('Working copy clean via ord status. 0 drift.');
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
          announceStatus(
            'Detected ' + state.data.repo.uncommittedDrift + ' drifted files via ord status.'
          );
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
        state = ctx.getState();
        var hadDrift = state.data.repo.uncommittedDrift > 0;
        state.data.repo.uncommittedDrift = 0;
        recordActionLogEntry({
          title: '.git Drift Resolved',
          actor: 'bridge',
          node: 'root',
          changeId: 'ord-change-7c1b',
          bridgeId: 'ord-change-7c1b',
          proofId: 'pcc_7c1b02e8',
          paths: ['src/git/bridge.rs', 'Cargo.toml'],
          summaryHtml: hadDrift
            ? 'Resolved working-copy drift via <span class="summary-mono-ink">ord git sync</span>'
            : 'Verified clean colocated working copy via <span class="summary-mono-ink">ord git sync</span>',
          summaryMuted: true,
          summary: hadDrift
            ? 'Resolved uncommitted working-copy drift via ord git sync'
            : 'Verified clean colocated working copy via ord git sync'
        });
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
        state = ctx.getState();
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
        recordActionLogEntry({
          title: '.git Bridge Synced',
          actor: 'bridge',
          node: 'root',
          changeId: selected.changeId,
          bridgeId: selected.changeId,
          proofId: 'pcc_7c1b02e8',
          paths: (selected.files || []).map(function (f) { return f.path; }),
          summaryHtml:
            'Synchronized <span class="summary-mono-ink">' +
            escapeHtml(selected.changeId) +
            '</span> (' +
            escapeHtml(selected.ordRef) +
            ' → ' +
            escapeHtml(selected.gitRef) +
            ')',
          summaryMuted: true,
          summary: 'Synchronized ' + selected.changeId + ' via ord git sync'
        });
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
        state = ctx.getState();
        var selected = getSelectedBridgeRevision();
        appendCliLog('$ ord git push --dry-run origin main', selected.dryRunOutput);
        renderGitBridge();
        announceStatus('Refreshed dry-run preview for ' + selected.changeId + '.');
      });
      document.getElementById('run-sync-btn').addEventListener('click', function () {
        state = ctx.getState();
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
        recordActionLogEntry({
          title: '.git Bridge Synced',
          actor: 'bridge',
          node: 'root',
          changeId: 'ord-change-7c1b',
          bridgeId: 'ord-change-7c1b',
          proofId: 'pcc_7c1b02e8',
          paths: ['.ord/bridge/refs.json'],
          summaryHtml: 'Synchronized all colocated revisions alongside <span class="summary-mono-ink">.git</span>',
          summaryMuted: true,
          summary: 'Synchronized all colocated revisions via ord git sync'
        });
        announceSyncFeedback('Synced just now via ord git sync.');
        appendCliLog(
          '$ ord git sync',
          'Synchronized all colocated revisions; 0 parked, 0 drift.'
        );
        renderGitBridge();
        renderConflictQueue();
      });
    }
    function bind(fn) {
      return function () {
        state = ctx.getState();
        return fn.apply(null, arguments);
      };
    }
    return {
      bindEvents: bind(bindEvents),
      renderGitBridge: bind(renderGitBridge)
    };
  }
  window.OrdGitBridgeView = { create: create };
})();
