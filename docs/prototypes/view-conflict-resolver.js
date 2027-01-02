/* Extracted from app.js; Conflict Resolver view rendering & event wiring. */
(function () {
  'use strict';
  function create(ctx) {
    var state = ctx.getState();
    var bound = false;
    var announceAlert = ctx.announceAlert;
    var announceStatus = ctx.announceStatus;
    var appendCliLog = ctx.appendCliLog;
    var cliEnvelope = ctx.cliEnvelope;
    var copyValueText = ctx.copyValueText;
    var escapeHtml = ctx.escapeHtml;
    var getParkedCount = ctx.getParkedCount;
    var moveFocusSafely = ctx.moveFocusSafely;
    var preserveFocus = ctx.preserveFocus;
    var recordActionLogEntry = ctx.recordActionLogEntry;
    var renderAgentGuardrails = ctx.renderAgentGuardrails;
    var renderOfflineProofs = ctx.renderOfflineProofs;
    var renderRehearsalMatrix = ctx.renderRehearsalMatrix;
    var shellBus = ctx.shellBus;
    var switchView = ctx.switchView;
    var ev = ctx.proofEval;
    var evaluateLiveProofBundle = ev.evaluateLiveProofBundle;
    var runOfflineProofVerification = ev.runOfflineProofVerification;
    var checkBadgeClass = ev.checkBadgeClass;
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
      preserveFocus(list, function () {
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
        var queueButtons = list.querySelectorAll('.queue-item-btn');
        if (window.OrdAriaState && typeof window.OrdAriaState.syncCurrentGroup === 'function') {
          window.OrdAriaState.syncCurrentGroup(
            queueButtons,
            function (btn) {
              return btn.getAttribute('data-conflict-id') === state.selectedConflictId;
            },
            { activeClass: 'is-selected', token: 'true' }
          );
        }
        queueButtons.forEach(function (btn) {
          btn.addEventListener('click', function () {
            state.selectedConflictId = btn.getAttribute('data-conflict-id');
            state.selectedHunkIndex = 0;
            document.getElementById('resolver-save-feedback').textContent = '';
            renderConflictResolver();
          });
        });
      });
      var parked = getParkedCount();
      document.getElementById('resolver-bridge-status').textContent =
        parked === 0 ? '0 parked, .git synced' : parked + ' parked, .git synced';
    }
    function ensureHunkLineSelections(hunk) {
      if (typeof hunk.initialResolvedText !== 'string') {
        hunk.initialResolvedText = String(hunk.resolvedText || '');
      }
      if (hunk.selectedLines && hunk.selectedLines.ours && hunk.selectedLines.theirs) {
        if (!hunk.selectedLines.base) {
          hunk.selectedLines.base = {};
        }
        return hunk.selectedLines;
      }
      var selected = { base: {}, ours: {}, theirs: {} };
      if (hunk.choice === 'ours' || hunk.choice === 'both') {
        (hunk.oursLines || []).forEach(function (line, idx) {
          if (line.diff) {
            selected.ours[idx] = true;
          }
        });
      }
      if (hunk.choice === 'theirs' || hunk.choice === 'both') {
        (hunk.theirsLines || []).forEach(function (line, idx) {
          if (line.diff) {
            selected.theirs[idx] = true;
          }
        });
      }
      hunk.selectedLines = selected;
      return selected;
    }
    function syncHunkLineSelectionsFromChoice(hunk, choice) {
      var selected = { base: {}, ours: {}, theirs: {} };
      if (choice === 'base') {
        (hunk.baseLines || []).forEach(function (line, idx) {
          if (line.diff) {
            selected.base[idx] = true;
          }
        });
      }
      if (choice === 'ours' || choice === 'both') {
        (hunk.oursLines || []).forEach(function (line, idx) {
          if (line.diff) {
            selected.ours[idx] = true;
          }
        });
      }
      if (choice === 'theirs' || choice === 'both') {
        (hunk.theirsLines || []).forEach(function (line, idx) {
          if (line.diff) {
            selected.theirs[idx] = true;
          }
        });
      }
      hunk.selectedLines = selected;
    }
    function applyLinePickerSelection(hunk) {
      var selected = ensureHunkLineSelections(hunk);
      var baseDiffIndices = [];
      var oursDiffIndices = [];
      var theirsDiffIndices = [];
      var pickedBase = [];
      var pickedOurs = [];
      var pickedTheirs = [];
      (hunk.baseLines || []).forEach(function (line, idx) {
        if (line.diff) {
          baseDiffIndices.push(idx);
          if (selected.base && selected.base[idx]) {
            pickedBase.push(line.text);
          }
        }
      });
      (hunk.oursLines || []).forEach(function (line, idx) {
        if (line.diff) {
          oursDiffIndices.push(idx);
          if (selected.ours[idx]) {
            pickedOurs.push(line.text);
          }
        }
      });
      (hunk.theirsLines || []).forEach(function (line, idx) {
        if (line.diff) {
          theirsDiffIndices.push(idx);
          if (selected.theirs[idx]) {
            pickedTheirs.push(line.text);
          }
        }
      });
      var pickedLines = pickedBase.concat(pickedOurs, pickedTheirs);
      if (pickedLines.length === 0) {
        if (hunk.initialResolvedText && hunk.initialResolvedText.indexOf('<<<<<<<') !== -1) {
          hunk.resolvedText = hunk.initialResolvedText;
          hunk.status = 'pending';
          hunk.choice = null;
        } else {
          hunk.resolvedText = '';
          hunk.status = 'pending';
          hunk.choice = null;
        }
        return;
      }
      var allBase = baseDiffIndices.length > 0 && pickedBase.length === baseDiffIndices.length;
      var noneBase = pickedBase.length === 0;
      var allOurs = oursDiffIndices.length > 0 && pickedOurs.length === oursDiffIndices.length;
      var noneOurs = pickedOurs.length === 0;
      var allTheirs = theirsDiffIndices.length > 0 && pickedTheirs.length === theirsDiffIndices.length;
      var noneTheirs = pickedTheirs.length === 0;
      var baseLines = hunk.baseLines || [];
      var firstDiffIdx = baseLines.findIndex(function (l) {
        return Boolean(l.diff);
      });
      var lastDiffIdx = -1;
      baseLines.forEach(function (l, idx) {
        if (l.diff) {
          lastDiffIdx = idx;
        }
      });
      var leadingContext = firstDiffIdx > 0 ? baseLines.slice(0, firstDiffIdx).map(function (l) { return l.text; }) : [];
      var trailingContext =
        lastDiffIdx !== -1 && lastDiffIdx < baseLines.length - 1
          ? baseLines.slice(lastDiffIdx + 1).map(function (l) { return l.text; })
          : [];
      var wrapsContext =
        leadingContext.length > 0 &&
        hunk.snippets &&
        typeof hunk.snippets.ours === 'string' &&
        hunk.snippets.ours.indexOf(leadingContext[0]) === 0;
      var formattedPicked = pickedLines.map(function (text) {
        return text.charAt(0) === ' ' ? text : '    ' + text;
      });
      var combined = wrapsContext
        ? leadingContext.concat(formattedPicked, trailingContext)
        : formattedPicked;
      hunk.resolvedText = combined.join('\n');
      hunk.status = hunk.resolvedText.indexOf('<<<<<<<') === -1 ? 'resolved' : 'pending';
      if (allBase && noneOurs && noneTheirs) {
        hunk.choice = 'base';
      } else if (noneBase && allOurs && noneTheirs) {
        hunk.choice = 'ours';
      } else if (noneBase && noneOurs && allTheirs) {
        hunk.choice = 'theirs';
      } else if (noneBase && allOurs && allTheirs) {
        hunk.choice = 'both';
      } else {
        hunk.choice = 'custom';
      }
    }
    function renderDiffColumn(title, badge, headClass, lines, sideType, hunk) {
      var selectedLines = hunk ? ensureHunkLineSelections(hunk) : { base: {}, ours: {}, theirs: {} };
      var hasPickerCol = sideType === 'base' || sideType === 'ours' || sideType === 'theirs';
      var sideLabel = sideType === 'base' ? 'Base' : sideType === 'ours' ? 'Ours' : 'Theirs';
      var linesHtml = lines
        .map(function (line, idx) {
          var rowClass = 'code-line';
          var prefix = '';
          var pickerHtml = '';
          var displayText = line.text;
          if (hasPickerCol) {
            if (line.diff) {
              var isChecked = Boolean(selectedLines[sideType] && selectedLines[sideType][idx]);
              pickerHtml =
                '<label class="code-line-picker">' +
                '<input type="checkbox" class="diff-line-checkbox" data-picker-side="' +
                sideType +
                '" data-picker-index="' +
                idx +
                '" aria-label="Select ' +
                sideLabel +
                ' line ' +
                escapeHtml(line.num) +
                '"' +
                (isChecked ? ' checked' : '') +
                '>' +
                '</label>';
            } else {
              pickerHtml = '<span class="code-line-picker" aria-hidden="true"></span>';
            }
          }
          if (line.diff) {
            if (sideType === 'base') {
              rowClass += ' is-base-diff';
              prefix =
                '<span class="diff-marker-base"><span class="sr-only">Changed base line </span><span aria-hidden="true">~</span></span>';
              if (displayText.charAt(0) === ' ') {
                displayText = displayText.slice(1);
              } else {
                prefix += ' ';
              }
            } else if (sideType === 'ours') {
              rowClass += ' is-ours-diff';
              prefix = '<span class="diff-marker-ours">+</span> ';
            } else if (sideType === 'theirs') {
              rowClass += ' is-theirs-diff';
              prefix = '<span class="diff-marker-theirs">+</span> ';
            }
          }
          return (
            '<div class="' +
            rowClass +
            '">' +
            '<span class="code-line-num">' +
            escapeHtml(line.num) +
            '</span>' +
            pickerHtml +
            '<span class="code-line-text">' +
            prefix +
            escapeHtml(displayText) +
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
    function bindDiffScrollSync(diffGrid) {
      var panes = Array.prototype.slice.call(diffGrid.querySelectorAll('.diff-code'));
      var isSyncing = false;
      var rafId = null;
      panes.forEach(function (pane) {
        pane.addEventListener('scroll', function () {
          if (!state.diffSyncScroll || isSyncing) return;
          isSyncing = true;
          var left = pane.scrollLeft;
          panes.forEach(function (other) {
            if (other !== pane && other.scrollLeft !== left) {
              other.scrollLeft = left;
            }
          });
          if (rafId !== null && typeof window.cancelAnimationFrame === 'function') {
            window.cancelAnimationFrame(rafId);
          }
          if (typeof window.requestAnimationFrame === 'function') {
            rafId = window.requestAnimationFrame(function () {
              isSyncing = false;
              rafId = null;
            });
          } else {
            isSyncing = false;
          }
        });
      });
    }
    function renderConflictResolver() {
      renderConflictQueue();
      var file = getSelectedConflict();
      if (state.selectedHunkIndex >= file.hunks.length) {
        state.selectedHunkIndex = 0;
      }
      var activeHunk = file.hunks[state.selectedHunkIndex];
      ensureHunkLineSelections(activeHunk);
      var workbenchEl = document.getElementById('resolver-workbench');
      if (workbenchEl) {
        workbenchEl.classList.toggle('is-proof-collapsed', Boolean(state.proofRailCollapsed));
      }
      var collapseBtn = document.getElementById('collapse-proof-rail-btn');
      var expandBtn = document.getElementById('expand-proof-rail-btn');
      if (collapseBtn) {
        collapseBtn.setAttribute('aria-expanded', String(!state.proofRailCollapsed));
      }
      if (expandBtn) {
        expandBtn.hidden = !state.proofRailCollapsed;
        expandBtn.setAttribute('aria-expanded', String(!state.proofRailCollapsed));
      }
      var syncScrollBtn = document.getElementById('diff-sync-scroll-btn');
      if (syncScrollBtn) {
        syncScrollBtn.classList.toggle('is-active', Boolean(state.diffSyncScroll));
        syncScrollBtn.setAttribute('aria-pressed', String(Boolean(state.diffSyncScroll)));
      }
      var wrapBtn = document.getElementById('diff-wrap-btn');
      if (wrapBtn) {
        wrapBtn.classList.toggle('is-active', Boolean(state.diffWrap));
        wrapBtn.setAttribute('aria-pressed', String(Boolean(state.diffWrap)));
      }
      document.getElementById('resolver-file-path').textContent = file.path;
      document.getElementById('resolver-hunk-indicator').textContent =
        'Hunk ' + (state.selectedHunkIndex + 1) + ' of ' + file.hunks.length;
      document.getElementById('resolver-hunk-lines').textContent = activeHunk.range;
      document.getElementById('hunk-toolbar-label').textContent =
        'Hunk ' + activeHunk.index + ' Resolution:';
      var diffGrid = document.getElementById('resolver-diff-grid');
      diffGrid.classList.toggle('is-wrapped', Boolean(state.diffWrap));
      preserveFocus(diffGrid, function () {
        diffGrid.innerHTML =
          renderDiffColumn('Base', activeHunk.baseVersion, 'diff-head-base', activeHunk.baseLines, 'base', activeHunk) +
          renderDiffColumn(activeHunk.oursLabel, activeHunk.oursStats, 'diff-head-ours', activeHunk.oursLines, 'ours', activeHunk) +
          renderDiffColumn(activeHunk.theirsLabel, activeHunk.theirsStats, 'diff-head-theirs', activeHunk.theirsLines, 'theirs', activeHunk);
        bindDiffScrollSync(diffGrid);
        diffGrid.querySelectorAll('.diff-line-checkbox').forEach(function (cb) {
          cb.addEventListener('change', function () {
            var side = cb.getAttribute('data-picker-side');
            var lineIdx = Number(cb.getAttribute('data-picker-index'));
            var selected = ensureHunkLineSelections(activeHunk);
            selected[side][lineIdx] = cb.checked;
            applyLinePickerSelection(activeHunk);
            renderConflictResolver();
            var targetSelector =
              '.diff-line-checkbox[data-picker-side="' + side + '"][data-picker-index="' + lineIdx + '"]';
            var nextCb = diffGrid.querySelector(targetSelector);
            if (nextCb) {
              nextCb.focus();
            }
            announceStatus(
              (cb.checked ? 'Selected ' : 'Unselected ') +
                (cb.getAttribute('aria-label') || side + ' line') +
                ' in ' +
                file.path +
                '.'
            );
          });
        });
      });
      var hunkActionBtns = document.querySelectorAll('#hunk-actions button');
      if (window.OrdAriaState && typeof window.OrdAriaState.syncPressedGroup === 'function') {
        window.OrdAriaState.syncPressedGroup(
          hunkActionBtns,
          function (btn) {
            return btn.getAttribute('data-choice') === activeHunk.choice;
          },
          { activeClassName: 'btn btn-primary', inactiveClassName: 'btn' }
        );
      } else {
        hunkActionBtns.forEach(function (btn) {
          var isActive = activeHunk.choice === btn.getAttribute('data-choice');
          btn.className = isActive ? 'btn btn-primary' : 'btn';
          btn.setAttribute('aria-pressed', isActive ? 'true' : 'false');
        });
      }
      var badgesEl = document.getElementById('resolved-status-badges');
      badgesEl.innerHTML = file.hunks
        .map(function (h) {
          var cls = h.status === 'resolved' ? 'badge badge-accent' : 'badge badge-warn';
          var label = 'Hunk ' + h.index + ': ' + (h.status === 'resolved' ? 'Resolved' : 'Pending');
          return '<span class="' + cls + '">' + escapeHtml(label) + '</span>';
        })
        .join('');
      var hunksContainer = document.getElementById('resolved-hunks-container');
      preserveFocus(hunksContainer, function () {
        hunksContainer.innerHTML = file.hunks
          .map(function (h, idx) {
            var isResolved = h.status === 'resolved';
            var cardCls = isResolved ? 'hunk-card is-resolved' : 'hunk-card is-pending';
            var choiceTitle = 'Pending Selection';
            if (h.choice === 'base') {
              choiceTitle = 'Base (' + h.baseVersion + ')';
            } else if (h.choice === 'ours') {
              choiceTitle = h.oursLabel;
            } else if (h.choice === 'theirs') {
              choiceTitle = h.theirsLabel;
            } else if (h.choice === 'both') {
              choiceTitle = 'Combined (Ours + Theirs)';
            } else if (h.choice === 'custom') {
              choiceTitle = 'Custom Line Selection';
            } else if (h.choice === 'manual') {
              choiceTitle = 'Manual Edit';
            }
            var headId = 'hunk-card-head-' + idx;
            var resolvedStr = String(h.resolvedText || '');
            var rows = Math.max(3, resolvedStr.split('\n').length);
            return (
              '<div class="' +
              cardCls +
              '" data-hunk-card-index="' +
              idx +
              '">' +
              '<div class="hunk-card-head" id="' +
              headId +
              '">' +
              '<span>Hunk ' +
              h.index +
              ' — ' +
              escapeHtml(choiceTitle) +
              '</span>' +
              '<span class="mono">' +
              escapeHtml(h.previewRange) +
              '</span>' +
              '</div>' +
              '<textarea class="hunk-card-editor" data-hunk-editor="' +
              idx +
              '" aria-labelledby="' +
              headId +
              '" rows="' +
              rows +
              '" spellcheck="false">' +
              escapeHtml(resolvedStr) +
              '</textarea>' +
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
              var nextHunk = file.hunks[state.selectedHunkIndex];
              announceStatus(
                'Selected Hunk ' +
                  (state.selectedHunkIndex + 1) +
                  ' of ' +
                  file.hunks.length +
                  ' in ' +
                  file.path +
                  ' (' +
                  nextHunk.range +
                  ').'
              );
            }
          });
        });
        hunksContainer.querySelectorAll('[data-hunk-editor]').forEach(function (editor) {
          editor.addEventListener('click', function (e) {
            e.stopPropagation();
          });
          editor.addEventListener('input', function () {
            var idx = Number(editor.getAttribute('data-hunk-editor'));
            var targetHunk = file.hunks[idx];
            var nextValue = editor.value || '';
            editor.rows = Math.max(3, nextValue.split('\n').length);
            targetHunk.resolvedText = nextValue;
            if (targetHunk.resolvedText.indexOf('<<<<<<<') === -1) {
              targetHunk.status = 'resolved';
              targetHunk.choice = 'manual';
              renderConflictQueue();
            }
          });
        });
      });
      /* Right Offline Proof & Receipt Pane */
      resolverReceipt.render(file);
    }
    var resolverReceipt = window.OrdResolverReceipt.create({
      getState: ctx.getState,
      getSelectedConflict: function () { state = ctx.getState(); return getSelectedConflict(); },
      evaluateLiveProofBundle: evaluateLiveProofBundle,
      runOfflineProofVerification: runOfflineProofVerification,
      checkBadgeClass: checkBadgeClass,
      copyValueText: copyValueText,
      announceStatus: announceStatus,
      appendCliLog: appendCliLog,
      cliEnvelope: cliEnvelope,
      renderAgentGuardrails: renderAgentGuardrails,
      switchView: switchView
    });
    function bindEvents() {
      if (bound) return;
      bound = true;
      document.getElementById('prev-hunk-btn').addEventListener('click', function () {
        state = ctx.getState();
        var file = getSelectedConflict();
        state.selectedHunkIndex =
          (state.selectedHunkIndex - 1 + file.hunks.length) % file.hunks.length;
        renderConflictResolver();
        var hunk = file.hunks[state.selectedHunkIndex];
        announceStatus(
          'Selected Hunk ' +
            (state.selectedHunkIndex + 1) +
            ' of ' +
            file.hunks.length +
            ' in ' +
            file.path +
            ' (' +
            hunk.range +
            ').'
        );
      });
      document.getElementById('next-hunk-btn').addEventListener('click', function () {
        state = ctx.getState();
        var file = getSelectedConflict();
        state.selectedHunkIndex = (state.selectedHunkIndex + 1) % file.hunks.length;
        renderConflictResolver();
        var hunk = file.hunks[state.selectedHunkIndex];
        announceStatus(
          'Selected Hunk ' +
            (state.selectedHunkIndex + 1) +
            ' of ' +
            file.hunks.length +
            ' in ' +
            file.path +
            ' (' +
            hunk.range +
            ').'
        );
      });
      document.querySelectorAll('#hunk-actions button').forEach(function (btn) {
        btn.addEventListener('click', function () {
        state = ctx.getState();
          var file = getSelectedConflict();
          var hunk = file.hunks[state.selectedHunkIndex];
          var choice = btn.getAttribute('data-choice');
          hunk.choice = choice;
          hunk.status = 'resolved';
          hunk.resolvedText = hunk.snippets[choice];
          syncHunkLineSelectionsFromChoice(hunk, choice);
          var resolveCmd =
            choice === 'both'
              ? '$ ord resolve --mark-resolved ' + file.path
              : '$ ord resolve --take ' + choice + ' --hunk ' + hunk.index + ' ' + file.path;
          appendCliLog(
            resolveCmd,
            'Applied ' + choice + ' to ' + file.path + ' (Hunk ' + hunk.index + ')'
          );
          renderConflictResolver();
          var choiceLabel =
            choice === 'ours' ? 'Keep Ours' : choice === 'theirs' ? 'Keep Theirs' : 'Combine Both';
          announceStatus('Resolved Hunk ' + hunk.index + ' in ' + file.path + ' using ' + choiceLabel + '.');
        });
      });
      var diffSyncScrollBtn = document.getElementById('diff-sync-scroll-btn');
      if (diffSyncScrollBtn) {
        diffSyncScrollBtn.addEventListener('click', function () {
        state = ctx.getState();
          state.diffSyncScroll = !state.diffSyncScroll;
          diffSyncScrollBtn.classList.toggle('is-active', state.diffSyncScroll);
          diffSyncScrollBtn.setAttribute('aria-pressed', String(state.diffSyncScroll));
          announceStatus(
            state.diffSyncScroll
              ? 'Synchronized horizontal scroll enabled across all three diff columns.'
              : 'Synchronized horizontal scroll disabled.'
          );
        });
      }
      var diffWrapBtn = document.getElementById('diff-wrap-btn');
      if (diffWrapBtn) {
        diffWrapBtn.addEventListener('click', function () {
        state = ctx.getState();
          state.diffWrap = !state.diffWrap;
          diffWrapBtn.classList.toggle('is-active', state.diffWrap);
          diffWrapBtn.setAttribute('aria-pressed', String(state.diffWrap));
          var diffGrid = document.getElementById('resolver-diff-grid');
          if (diffGrid) {
            diffGrid.classList.toggle('is-wrapped', state.diffWrap);
          }
          announceStatus(
            state.diffWrap ? 'Soft line wrap enabled for 3-way diff.' : 'Soft line wrap disabled.'
          );
        });
      }
      var collapseProofRailBtn = document.getElementById('collapse-proof-rail-btn');
      var expandProofRailBtn = document.getElementById('expand-proof-rail-btn');
      if (collapseProofRailBtn) {
        collapseProofRailBtn.addEventListener('click', function () {
        state = ctx.getState();
          state.proofRailCollapsed = true;
          renderConflictResolver();
          if (expandProofRailBtn && !moveFocusSafely([expandProofRailBtn])) {
            expandProofRailBtn.focus();
          }
          announceStatus('Collapsed Offline Proof rail to widen the 3-way diff.');
        });
      }
      if (expandProofRailBtn) {
        expandProofRailBtn.addEventListener('click', function () {
        state = ctx.getState();
          state.proofRailCollapsed = false;
          renderConflictResolver();
          if (collapseProofRailBtn && !moveFocusSafely([collapseProofRailBtn])) {
            collapseProofRailBtn.focus();
          }
          announceStatus('Expanded Offline Proof rail.');
        });
      }
      var resolverReverifyBtn = document.getElementById('resolver-reverify-proof-btn');
      if (resolverReverifyBtn) {
        resolverReverifyBtn.addEventListener('click', function () {
        state = ctx.getState();
          var file = getSelectedConflict();
          var bundleId = file.proof.bundleId;
          var bundle = (state.data.proofBundles || []).find(function (b) {
            return b.bundleId === bundleId;
          });
          if (bundle) {
            runOfflineProofVerification(bundle, { log: true });
            var verification = state.proofVerifications[bundleId];
            state.resolverProofStatus[bundleId] = {
              verdict: verification ? verification.verdict : 'accepted',
              text:
                verification && verification.verdict !== 'accepted'
                  ? 'Re-verified offline: ' + verification.badgeText
                  : 'Re-verified offline: PASS (' + bundleId + ')'
            };
          } else {
            var fallbackOut =
              'ACCEPTED (exit 0) for ' +
              bundleId +
              ' (ML-DSA-87 + ECDSA P-384 + SHA-384 + ACW ' +
              file.proof.warrantScope +
              ').';
            appendCliLog('$ ' + (window.OrdCliBuilders ? window.OrdCliBuilders.buildProofVerifyCommand({ path: '.ord/proofs/' + bundleId + '.ocp', warranted: true }) : 'ord proof verify --trust-anchors .ord/signers --evaluation-time 1766332330 .ord/proofs/' + bundleId + '.ocp'), fallbackOut);
            announceStatus(fallbackOut);
            state.resolverProofStatus[bundleId] = {
              verdict: 'accepted',
              text: 'Re-verified offline: PASS (' + bundleId + ')'
            };
          }
          renderConflictResolver();
        });
      }
      var resolverOpenProofsBtn = document.getElementById('resolver-open-proofs-btn');
      if (resolverOpenProofsBtn) {
        resolverOpenProofsBtn.addEventListener('click', function () {
        state = ctx.getState();
          var file = getSelectedConflict();
          if (file && file.proof && file.proof.bundleId) {
            state.selectedProofId = file.proof.bundleId;
            renderOfflineProofs();
            announceStatus('Opened Offline Proofs for ' + file.proof.bundleId + '.');
          }
          switchView('offline-proofs');
        });
      }
      resolverReceipt.bindEvents();
      document.getElementById('mark-resolved-save-btn').addEventListener('click', function () {
        state = ctx.getState();
        var file = getSelectedConflict();
        var pending = file.hunks.filter(function (h) {
          return h.status !== 'resolved';
        });
        var feedback = document.getElementById('resolver-save-feedback');
        if (pending.length > 0) {
          var refusalMsg =
            'Refused: ' + pending.length + ' pending hunk(s) still contain conflict markers.';
          feedback.textContent = refusalMsg;
          announceAlert(refusalMsg);
          appendCliLog(
            '$ ord resolve --mark-resolved ' + file.path,
            'error: unresolved conflict markers remain in ' + file.path
          );
          return;
        }
        file.saved = true;
        var opId = 'op_91f' + Math.floor(100 + Math.random() * 899);
        var savedMsg = 'Saved ' + file.path + ' via ord save (' + opId + ').';
        feedback.textContent = savedMsg;
        announceStatus(savedMsg);
        var resolvedDiffLines = [], lineCursor = 1;
        (file.hunks || []).forEach(function (h) {
          String(h.resolvedText || '').split('\n').forEach(function (ln) {
            resolvedDiffLines.push({ kind: 'add', oldNo: '', newNo: String(lineCursor++), code: '+ ' + ln });
          });
        });
        recordActionLogEntry({
          opId: opId,
          title: 'Conflict Resolved',
          actor: 'human',
          node: 'human:dan',
          changeId: 'ord-change-4093',
          conflictId: file.id,
          proofId: file.proof.bundleId, paths: [file.path],
          summaryHtml: '<span class="actor-human">dan</span> resolved and saved <span class="summary-mono-ink">' + escapeHtml(file.path) + '</span>',
          summary: 'Resolved all hunks in ' + file.path + ' and saved signed snapshot to .ord/objects.',
          files: [{ path: file.path, stats: '+' + resolvedDiffLines.length + ' -0', lines: resolvedDiffLines }]
        });
        var clearedPairs = [];
        var pairMatrix = state.data && state.data.rehearsal && state.data.rehearsal.pairMatrix;
        if (pairMatrix) {
          Object.keys(pairMatrix).forEach(function (pk) {
            var entry = pairMatrix[pk];
            if (!entry || !Array.isArray(entry.conflicts)) return;
            var beforeLen = entry.conflicts.length;
            entry.conflicts = entry.conflicts.filter(function (c) { return c.path !== file.path; });
            if (entry.conflicts.length !== beforeLen) {
              if (entry.conflicts.length === 0 && entry.class === 'conflict') {
                entry.class = entry.shared_paths && entry.shared_paths.length > 0 ? 'clean_overlap' : 'clean_disjoint';
              }
              clearedPairs.push(pk);
            }
          });
          if (clearedPairs.length > 0) renderRehearsalMatrix();
        }
        if (shellBus.store) {
          if (clearedPairs.length > 0) shellBus.store.markViewImpact('rehearsal-matrix', 'info');
          shellBus.store.emit('conflict:resolved', { fileId: file.id, path: file.path, opId: opId, clearedPairs: clearedPairs });
        }
        appendCliLog('$ ord resolve --mark-resolved ' + file.path + ' && ord save', 'Marked ' + file.path + ' resolved and recorded signed operation ' + opId);
        renderConflictResolver();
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
      getSelectedConflict: bind(getSelectedConflict),
      renderConflictQueue: bind(renderConflictQueue),
      renderConflictResolver: bind(renderConflictResolver)
    };
  }
  window.OrdConflictResolverView = { create: create };
})();
