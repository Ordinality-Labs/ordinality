/* Extracted from app.js; Action Log view rendering & event wiring. */
(function () {
  'use strict';

  function create(ctx) {
    var state = ctx.getState();
    var bound = false;
    var actionLogTablist = null;
    var announceStatus = ctx.announceStatus;
    var appendCliLog = ctx.appendCliLog;
    var copyValueText = ctx.copyValueText;
    var escapeHtml = ctx.escapeHtml;
    var findActionLogEntryById = ctx.findActionLogEntryById;
    var getActionLogUndo = ctx.getActionLogUndo;
    var getSelectedActionLogEntry = ctx.getSelectedActionLogEntry;
    var moveFocusSafely = ctx.moveFocusSafely;
    var preserveFocus = ctx.preserveFocus;
    var renderConflictResolver = ctx.renderConflictResolver;
    var renderGitBridge = ctx.renderGitBridge;
    var renderOfflineProofs = ctx.renderOfflineProofs;
    var serializeHashRoute = ctx.serializeHashRoute;
    var shellBus = ctx.shellBus;
    var switchView = ctx.switchView;
    var syncSharedRevisionContext = ctx.syncSharedRevisionContext;
    var ev = ctx.proofEval;
    var evaluateProofBundle = ev.evaluateProofBundle;
    var getProofContextForAction = ev.getProofContextForAction;

    function formatActionStreamAnnouncement(visibleCount) {
      if (visibleCount === 0) {
        return 'No action log events match the current filter.';
      }
      return 'Showing ' + visibleCount + ' action log event' + (visibleCount === 1 ? '' : 's') + '.';
    }

    function renderActionLogFilters() {
      var panel = document.getElementById('view-action-log');
      if (!panel) return;
      panel.querySelectorAll('.filter-pill').forEach(function (pill) {
        var active = pill.dataset.filter === state.actionLogFilter;
        pill.classList.toggle('is-active', active);
        pill.setAttribute('aria-pressed', String(active));
      });
      panel.querySelectorAll('.tree-node').forEach(function (nodeBtn) {
        var active = state.actionLogNode !== 'all' && nodeBtn.dataset.node === state.actionLogNode;
        nodeBtn.classList.toggle('is-active', active);
        nodeBtn.setAttribute('aria-pressed', String(active));
      });
    }

    function matchesAuthorFilterFallback(entry, actor, node, rawFilter) {
      var filter = String(rawFilter || 'all').toLowerCase();
      if (filter === 'all') return true;
      if (filter === 'human' || filter === 'agent' || filter === 'bridge') {
        return actor === filter;
      }
      var authorHaystack = [
        actor,
        node,
        entry.author,
        entry.signer,
        entry.cardActorLabel,
        entry.warrant && entry.warrant.assignee,
        entry.subtitle
      ]
        .filter(Boolean)
        .join(' ')
        .toLowerCase();
      return authorHaystack.indexOf(filter) !== -1;
    }

    function matchesActionLogFilters(entry) {
      var actor = entry.actor || entry.actorType || 'human';
      var node = entry.node || entry.delegationNode || 'root';
      var matchesActor =
        window.OrdWorkbenchCoreHelpers && typeof window.OrdWorkbenchCoreHelpers.matchesAuthorFilter === 'function'
          ? window.OrdWorkbenchCoreHelpers.matchesAuthorFilter(entry, actor, node, state.actionLogFilter)
          : window.OrdCliDrawer && typeof window.OrdCliDrawer.matchesAuthorFilter === 'function'
            ? window.OrdCliDrawer.matchesAuthorFilter(entry, actor, node, state.actionLogFilter)
            : matchesAuthorFilterFallback(entry, actor, node, state.actionLogFilter);
      var matchesNode =
        state.actionLogNode === 'all' ||
        state.actionLogNode === 'root' ||
        node === state.actionLogNode;
      return matchesActor && matchesNode;
    }

    function renderActionLogStream() {
      var panel = document.getElementById('view-action-log');
      var cardsContainer = document.getElementById('action-cards');
      if (!panel || !cardsContainer) return 0;
      var streamCount = document.getElementById('stream-count');
      var emptyStream = document.getElementById('empty-stream');
      var entries = state.data.actionLog || [];
      var visibleIds = [];

      entries.forEach(function (entry) {
        if (matchesActionLogFilters(entry)) {
          visibleIds.push(entry.id);
        }
      });

      if (visibleIds.length > 0 && visibleIds.indexOf(state.actionLogSelectedId) === -1) {
        state.actionLogSelectedId = visibleIds[0];
        var selectedEntry = findActionLogEntryById(state.actionLogSelectedId);
        if (selectedEntry) {
          state.selectedOpId = selectedEntry.opId;
        }
        state.actionLogFileIndex = 0;
      }

      preserveFocus(cardsContainer, function () {
        cardsContainer.innerHTML = entries
          .map(function (entry) {
            var actor = entry.actor || entry.actorType || 'human';
            var node = entry.node || entry.delegationNode || 'root';
            var visible = matchesActionLogFilters(entry);
            var selected = entry.id === state.actionLogSelectedId;
            var isAgent = actor === 'agent';
            var isReverted = Boolean(entry.reverted);
            var badgeTitle = entry.title + (isReverted ? ' (Reverted)' : '');
            var kindBadgeCls =
              'card-kind-badge' +
              (isAgent ? ' card-kind-agent' : '') +
              (isReverted ? ' card-kind-reverted' : '');
            var undoCfg = getActionLogUndo();
            var isUndoTarget = undoCfg ? entry.id === undoCfg.targetRevId : entry.id === '4091';
            var badgeIdAttr =
              isUndoTarget && undoCfg
                ? ' id="' + escapeHtml(undoCfg.badgeId) + '"'
                : entry.id === '4091'
                  ? ' id="card-4091-badge"'
                  : '';

            var proofCtx = getProofContextForAction(entry);
            var proofBadgeHtml = '';
            if (proofCtx && proofCtx.verification && proofCtx.verification.verdict === 'refused') {
              proofBadgeHtml =
                '<span class="badge badge-refused badge-mono card-proof-badge">REFUSED</span>';
            } else if (
              proofCtx &&
              proofCtx.verification &&
              proofCtx.verification.verdict === 'incomplete'
            ) {
              proofBadgeHtml =
                '<span class="badge badge-incomplete badge-mono card-proof-badge">INCOMPLETE</span>';
            }

            var cardActionsHtml = '';
            if (isUndoTarget && undoCfg) {
              cardActionsHtml =
                '<div class="card-actions">' +
                '<div class="card-actions-row">' +
                '<button class="al-btn-primary" id="preview-undo-btn" type="button" aria-expanded="' +
                String(state.actionLogDryRunOpen) +
                '" aria-controls="dry-run-panel">Preview Undo Run #' +
                escapeHtml(undoCfg.runId) +
                '</button>' +
                '<span class="warrant-tag">' +
                escapeHtml(entry.warrantTag || undoCfg.warrantTag) +
                '</span>' +
                '</div>' +
                '<div class="dry-run-panel' +
                (state.actionLogDryRunOpen ? '' : ' is-hidden') +
                '" id="dry-run-panel" role="region" aria-label="Undo dry-run preview">' +
                '<div class="dry-run-header">' +
                '<span class="dry-run-status" id="dry-run-status">' +
                (isReverted ? 'Undo applied' : 'Dry-run ready') +
                '</span>' +
                '<span class="dry-run-impact">' +
                escapeHtml(undoCfg.impactSummary) +
                '</span>' +
                '</div>' +
                '<ul class="dry-run-files" aria-label="Planned file operations">' +
                (window.OrdActionLogControls
                  ? window.OrdActionLogControls.renderDryRunFilesHtml({
                      undoCfg: undoCfg, state: state, escapeHtml: escapeHtml, activeAction: getSelectedActionLogEntry()
                    })
                  : undoCfg.files.map(function (f) {
                      return '<li><span class="dry-run-op' + (f.keep ? ' dry-run-op-keep' : '') + '">' + escapeHtml(f.op) + '</span><span>' + escapeHtml(f.label) + '</span></li>';
                    }).join('')) +
                '</ul>' +
                '<div class="dry-run-controls">' +
                '<button class="btn-confirm" id="confirm-undo-btn" type="button"' +
                (isReverted ? ' disabled' : '') +
                '>' +
                (isReverted ? 'Undo Confirmed' : escapeHtml(undoCfg.confirmButtonLabel)) +
                '</button>' +
                '<button class="btn-ghost" id="cancel-undo-btn" type="button">Dismiss</button>' +
                '</div>' +
                '<div class="undo-feedback' +
                (isReverted ? '' : ' is-hidden') +
                '" id="undo-feedback">' +
                escapeHtml(undoCfg.feedbackMessage) +
                '</div>' +
                '</div>' +
                '</div>';
            }

            return (
              '<article class="action-card' +
              (selected ? ' is-selected' : '') +
              (visible ? '' : ' is-hidden') +
              '" data-id="' +
              escapeHtml(entry.id) +
              '" data-op-id="' +
              escapeHtml(entry.opId) +
              '" data-actor="' +
              escapeHtml(actor) +
              '" data-node="' +
              escapeHtml(node) +
              '">' +
              '<button class="action-card-select" type="button" data-oplog-id="' + escapeHtml(entry.opId) + '" aria-pressed="' +
              String(selected) +
              '">' +
              '<span class="card-top">' +
              '<span class="card-badges">' +
              '<span class="card-id">#' +
              escapeHtml(entry.id) +
              '</span>' +
              '<span class="' + kindBadgeCls + '"' + badgeIdAttr + '>' + escapeHtml(badgeTitle) + '</span>' +
              (entry.impacted ? '<span class="impact-row-tag">Updated</span>' : '') +
              '</span>' +
              '<span class="card-top-meta">' +
              proofBadgeHtml +
              '<span class="card-time tabular-nums">' +
              escapeHtml(entry.timeLabel || 'just now') +
              '</span>' +
              '</span>' +
              '</span>' +
              '<span class="card-summary' +
              (entry.summaryMuted ? ' card-summary-muted' : '') +
              '">' +
              (entry.summaryHtml || escapeHtml(entry.summary || entry.title)) +
              '</span>' +
              '</button>' +
              cardActionsHtml +
              '</article>'
            );
          })
          .join('');
      }, { resolveTarget: function (c, snap) { return snap.id === 'confirm-undo-btn' ? c.querySelector('#cancel-undo-btn') : null; } });

      if (streamCount) {
        streamCount.textContent =
          visibleIds.length + ' event' + (visibleIds.length === 1 ? '' : 's');
      }
      if (emptyStream) {
        if (visibleIds.length > 0 && emptyStream.contains(document.activeElement)) {
          moveFocusSafely(function () {
            return panel.querySelectorAll('.action-card:not(.is-hidden) .action-card-select');
          });
        }
        emptyStream.classList.toggle('is-hidden', visibleIds.length > 0);
      }

      return visibleIds.length;
    }

    function renderActionLogRepoStructure() {
      if (shellBus.renderActionLogRepoStructure) shellBus.renderActionLogRepoStructure(state);
    }

    function renderActionLogUndoPanel() {
      var undoCfg = getActionLogUndo();
      var previewUndoBtn = document.getElementById('preview-undo-btn');
      var dryRunPanel = document.getElementById('dry-run-panel');
      var dryRunStatus = document.getElementById('dry-run-status');
      var confirmUndoBtn = document.getElementById('confirm-undo-btn');
      var cancelUndoBtn = document.getElementById('cancel-undo-btn');
      var undoFeedback = document.getElementById('undo-feedback');
      var targetBadge = undoCfg ? document.getElementById(undoCfg.badgeId) : null;
      if (!previewUndoBtn || !dryRunPanel || !undoCfg) return;

      var targetOp = findActionLogEntryById(undoCfg.targetRevId);
      var undoConfirmed = Boolean(state.actionLogUndoConfirmed || (targetOp && targetOp.reverted));

      if (!state.actionLogDryRunOpen && dryRunPanel.contains(document.activeElement)) {
        moveFocusSafely([previewUndoBtn]);
      }
      dryRunPanel.classList.toggle('is-hidden', !state.actionLogDryRunOpen);
      previewUndoBtn.setAttribute('aria-expanded', String(state.actionLogDryRunOpen));
      if (undoFeedback) {
        undoFeedback.classList.toggle('is-hidden', !undoConfirmed);
      }

      if (undoConfirmed) {
        if (dryRunStatus) dryRunStatus.textContent = 'Undo applied';
        if (confirmUndoBtn && document.activeElement === confirmUndoBtn) {
          moveFocusSafely([cancelUndoBtn, previewUndoBtn]);
        }
        if (confirmUndoBtn) {
          confirmUndoBtn.disabled = true;
          confirmUndoBtn.textContent = 'Undo Confirmed';
        }
        if (targetBadge) {
          targetBadge.textContent = undoCfg.badgeLabel + ' (Reverted)';
          targetBadge.classList.add('card-kind-reverted');
        }
      } else {
        if (dryRunStatus) dryRunStatus.textContent = 'Dry-run ready';
        if (confirmUndoBtn) {
          confirmUndoBtn.disabled = false;
          confirmUndoBtn.textContent = undoCfg.confirmButtonLabel;
        }
        if (targetBadge) {
          targetBadge.textContent = undoCfg.badgeLabel;
          targetBadge.classList.remove('card-kind-reverted');
        }
      }
    }

    function renderActionLogInspector() {
      var panel = document.getElementById('view-action-log');
      var action = getSelectedActionLogEntry();
      if (!panel || !action) return;

      var titleSuffix = action.reverted ? ' (Reverted)' : '';
      var inspectorId = document.getElementById('inspector-action-id');
      var inspectorTitle = document.getElementById('inspector-action-title');
      var inspectorSubtitle = document.getElementById('inspector-action-subtitle');
      var tabBtnDiffs = document.getElementById('tab-btn-diffs');
      if (inspectorId) inspectorId.textContent = '#' + action.id;
      if (inspectorTitle) inspectorTitle.textContent = action.title + titleSuffix;
      if (inspectorSubtitle) inspectorSubtitle.textContent = action.subtitle;
      if (tabBtnDiffs) tabBtnDiffs.textContent = 'File Diffs (' + action.files.length + ')';

      var diffFileSwitcher = document.getElementById('diff-file-switcher');
      if (diffFileSwitcher) {
        preserveFocus(diffFileSwitcher, function () {
          diffFileSwitcher.innerHTML = '';
          action.files.forEach(function (file, idx) {
            var btn = document.createElement('button');
            btn.type = 'button';
            btn.className = 'diff-file-btn' + (idx === state.actionLogFileIndex ? ' is-active' : '');
            btn.dataset.filePath = file.path;
            btn.textContent = file.path;
            btn.setAttribute('aria-pressed', String(idx === state.actionLogFileIndex));
            btn.addEventListener('click', function () {
              state.actionLogFileIndex = idx;
              renderActionLogStream();
              renderActionLogInspector();
            });
            diffFileSwitcher.appendChild(btn);
          });
        });
      }

      var activeFile = action.files[state.actionLogFileIndex] || action.files[0];
      var diffFilename = panel.querySelector('#diff-filename');
      var diffStats = panel.querySelector('#diff-stats');
      var diffLines = panel.querySelector('#diff-lines');
      var changedBtn = document.getElementById('al-diff-changed-only-btn');
      if (changedBtn) { changedBtn.setAttribute('aria-pressed', String(Boolean(state.actionLogChangedOnly))); changedBtn.classList.toggle('is-active', Boolean(state.actionLogChangedOnly)); }
      if (diffFilename && activeFile) diffFilename.textContent = activeFile.path;
      if (diffStats && activeFile) diffStats.textContent = activeFile.stats;
      if (diffLines && activeFile) {
        diffLines.setAttribute('aria-label', 'File diff code for ' + activeFile.path);
        var visibleLines = state.actionLogChangedOnly
          ? activeFile.lines.filter(function (l) { return l.kind !== 'ctx'; })
          : activeFile.lines;
        if (window.OrdInteractiveDiffSurface && typeof window.OrdInteractiveDiffSurface.render === 'function') {
          if (!state.actionLogHunkSelection) {
            state.actionLogHunkSelection = {};
          }
          var firstOld = visibleLines.find(function (l) { return l.oldNo; });
          var firstNew = visibleLines.find(function (l) { return l.newNo; });
          var rangeHeader =
            '@@ -' + (firstOld ? firstOld.oldNo : '1') + ',' + visibleLines.length +
            ' +' + (firstNew ? firstNew.newNo : '1') + ',' + visibleLines.length +
            ' @@ ' + activeFile.path;
          var actionHunks = [
            {
              id: 'al:' + action.id + ':' + activeFile.path + ':0',
              header: rangeHeader,
              filePath: activeFile.path,
              lines: visibleLines.map(function (l) {
                return {
                  type: l.kind,
                  oldNo: l.oldNo,
                  newNo: l.newNo,
                  rawCode: l.code,
                  text: l.code
                };
              })
            }
          ];
          window.OrdInteractiveDiffSurface.render(diffLines, {
            hunks: actionHunks,
            selectionMap: state.actionLogHunkSelection,
            selectable: true,
            lineClassPrefix: 'diff',
            escapeHtml: escapeHtml,
            preserveFocus: preserveFocus,
            announceStatus: announceStatus,
            hunkActions: [
              {
                id: 'copy-hunk',
                label: 'Copy Hunk',
                ariaLabel: function () { return 'Copy hunk for ' + activeFile.path; },
                onClick: function (hunk, btn) {
                  var patchText = window.OrdInteractiveDiffSurface.formatHunkPatch(hunk, activeFile.path);
                  copyValueText('hunk for ' + activeFile.path, patchText, null, btn);
                  appendCliLog('$ ord diff', 'Copied hunk for ' + activeFile.path + ' (#' + action.id + ').');
                }
              },
              {
                id: 'open-wc',
                label: 'Open in Working Copy',
                ariaLabel: function () { return 'Open ' + activeFile.path + ' in Working Copy'; },
                onClick: function () {
                  if (state.data && Array.isArray(state.data.workingCopyFiles)) {
                    var wcMatch = state.data.workingCopyFiles.find(function (wf) { return wf.path === activeFile.path; });
                    if (wcMatch) state.selectedFileId = wcMatch.id;
                  }
                  appendCliLog('$ ord diff', 'Opened ' + activeFile.path + ' in Working Copy from Action Log #' + action.id + '.');
                  switchView('working-copy');
                  announceStatus('Opened ' + activeFile.path + ' in Working Copy.');
                }
              }
            ]
          });
        } else {
          diffLines.innerHTML = '';
          visibleLines.forEach(function (line) {
            var row = document.createElement('div');
            row.className = 'diff-line diff-line-' + line.kind;
            var oldSpan = document.createElement('span');
            oldSpan.className = 'diff-ln';
            oldSpan.textContent = line.oldNo;
            var newSpan = document.createElement('span');
            newSpan.className = 'diff-ln';
            newSpan.textContent = line.newNo;
            var codeSpan = document.createElement('span');
            codeSpan.className = 'diff-code';
            codeSpan.textContent = line.code;
            row.append(oldSpan, newSpan, codeSpan);
            diffLines.appendChild(row);
          });
        }
      }

      var proofCtx = getProofContextForAction(action);
      var liveVer = proofCtx ? proofCtx.verification : null;
      var liveBundle = proofCtx ? proofCtx.bundle : null;
      var pccHashText =
        (liveVer && liveVer.evaluatedTreeHash) || (action.proof && action.proof.pccHash) || '';
      var sigStatusText = (action.proof && action.proof.sigStatus) || 'Valid (Local Keyring)';
      var sigVerdict = 'accepted';
      if (liveVer && liveVer.verdict === 'refused') {
        sigVerdict = 'refused';
        var refusalCode =
          liveVer.firstRefusal && liveVer.firstRefusal.code
            ? liveVer.firstRefusal.code
            : 'PROOF_REFUSED';
        sigStatusText = liveVer.badgeText + ' · ' + refusalCode;
      } else if (liveVer && liveVer.verdict === 'incomplete') {
        sigVerdict = 'incomplete';
        sigStatusText = liveVer.badgeText + ' · MISSING_PARENT_OBJECT';
      }
      var proofCliCmd = liveBundle ? (window.OrdCliBuilders ? window.OrdCliBuilders.buildProofVerifyCommand({ bundle: liveBundle, json: true }) : 'ord proof verify --trust-anchors .ord/signers ' + liveBundle.filePath + ' --json') : action.proof.cliCmd;

      var setText = function (id, val) {
        var node = document.getElementById(id);
        if (node) node.textContent = val;
      };
      var applySigStatusStyle = function (id) {
        var node = document.getElementById(id);
        if (!node) return;
        node.textContent = sigStatusText;
        node.classList.toggle('text-cobalt', sigVerdict === 'accepted');
        node.classList.toggle('text-refused', sigVerdict === 'refused');
        node.classList.toggle('text-incomplete', sigVerdict === 'incomplete');
        var row = node.closest('.checklist-row');
        if (row) {
          row.classList.toggle('is-refused', sigVerdict === 'refused');
          row.classList.toggle('is-incomplete', sigVerdict === 'incomplete');
        }
      };

      setText('summary-pcc-hash', pccHashText);
      applySigStatusStyle('summary-sig-status');
      setText('summary-verified-at', action.proof.verifiedAt);
      if (window.OrdActionLogControls) window.OrdActionLogControls.syncVerifiedBanner(sigVerdict, sigStatusText);
      setText('proof-title', 'Cryptographic Receipt (#' + action.id + ')');
      setText('proof-pcc-hash', pccHashText);
      applySigStatusStyle('proof-sig-status');
      setText('proof-verified-at', action.proof.verifiedAt);
      setText('proof-cli-cmd', proofCliCmd);
      setText('proof-root-hash', action.proof.rootHash);
      setText('proof-parent', action.proof.parent);
      setText('warrant-title', action.warrant.title);
      setText('warrant-desc', action.warrant.desc);
      setText('warrant-delegated-by', action.warrant.delegatedBy);
      setText('warrant-assignee', action.warrant.assignee);
      setText('warrant-paths', action.warrant.paths);
      setText('warrant-ttl', action.warrant.ttl);

      if (actionLogTablist) {
        actionLogTablist.sync(state.actionLogTab);
      }
      panel.querySelectorAll('.inspector-tab').forEach(function (tab) {
        var active = tab.dataset.tab === state.actionLogTab;
        tab.classList.toggle('is-active', active);
        tab.setAttribute('aria-selected', String(active));
        tab.setAttribute('tabindex', active ? '0' : '-1');
      });
      panel.querySelectorAll('.tab-panel').forEach(function (tabPanel) {
        tabPanel.classList.toggle('is-hidden', tabPanel.id !== 'tab-' + state.actionLogTab);
      });
    }

    function renderActionLog() {
      renderActionLogRepoStructure();
      renderActionLogFilters();
      var visibleCount = renderActionLogStream();
      renderActionLogUndoPanel();
      renderActionLogInspector();
      return visibleCount;
    }


    function bindEvents() {
      if (bound) return;
      bound = true;
      /* Action Log Workbench Events */
      var actionLogPanel = document.getElementById('view-action-log');
      if (actionLogPanel) {
        actionLogPanel.querySelectorAll('.filter-pill').forEach(function (pill) {
          pill.addEventListener('click', function () {
        state = ctx.getState();
            state.actionLogFilter = pill.dataset.filter;
            var visibleCount = renderActionLog();
            announceStatus(formatActionStreamAnnouncement(visibleCount));
          });
        });

        var delegationTreeEl = document.getElementById('delegation-tree');
        if (delegationTreeEl) {
          delegationTreeEl.addEventListener('click', function (event) {
        state = ctx.getState();
            var nodeBtn = event.target.closest('.tree-node');
            if (!nodeBtn) return;
            var targetNode = nodeBtn.dataset.node;
            state.actionLogNode = state.actionLogNode === targetNode ? 'all' : targetNode;
            var visibleCount = renderActionLog();
            announceStatus(formatActionStreamAnnouncement(visibleCount));
          });
        }

        var actionCardsEl = document.getElementById('action-cards');
        if (actionCardsEl) {
          actionCardsEl.addEventListener('click', function (event) {
        state = ctx.getState();
            var target = event.target;
            if (window.OrdActionLogControls && window.OrdActionLogControls.handleDryRunClick(target, { state: state, getActionLogUndo: getActionLogUndo, getSelectedActionLogEntry: getSelectedActionLogEntry, findActionLogEntryById: findActionLogEntryById, syncSharedRevisionContext: syncSharedRevisionContext, renderActionLog: renderActionLog, renderConflictResolver: renderConflictResolver, renderAll: function () { renderActionLog(); renderConflictResolver(); renderGitBridge(); renderOfflineProofs(); }, switchView: switchView, announceStatus: announceStatus })) return;
            if (target.closest('#preview-undo-btn')) {
              var undoCfg = getActionLogUndo();
              if (undoCfg) syncSharedRevisionContext(undoCfg.targetRevId, {});
              state.actionLogDryRunOpen = !state.actionLogDryRunOpen;
              renderActionLog();
              if (undoCfg) {
                appendCliLog('$ ' + (window.OrdCliBuilders ? window.OrdCliBuilders.buildUndoRunCommand({ runId: undoCfg.runId, dryRun: true }) : 'ord undo --run ' + undoCfg.runId + ' --dry-run'), undoCfg.dryRunMessage);
              }
              return;
            }
            if (target.closest('#cancel-undo-btn')) {
              state.actionLogDryRunOpen = false;
              renderActionLogUndoPanel();
              return;
            }
            if (target.closest('#confirm-undo-btn')) {
              var undoCfgConfirm = getActionLogUndo();
              var targetOp = findActionLogEntryById(undoCfgConfirm ? undoCfgConfirm.targetRevId : '4091');
              if (targetOp) {
                targetOp.reverted = true;
              }
              state.actionLogUndoConfirmed = true;
              state.actionLogDryRunOpen = true;
              renderActionLog();
              var feedbackEl = document.getElementById('undo-feedback');
              var msg = feedbackEl
                ? feedbackEl.textContent.trim()
                : (undoCfgConfirm ? undoCfgConfirm.confirmMessage : 'Executed ord undo');
              announceStatus(msg);
              appendCliLog('$ ' + (window.OrdCliBuilders ? window.OrdCliBuilders.buildUndoRunCommand({ runId: undoCfgConfirm ? undoCfgConfirm.runId : '8f2a', yes: true }) : 'ord undo --run ' + (undoCfgConfirm ? undoCfgConfirm.runId : '8f2a') + ' --yes'), msg);
              return;
            }
            var card = target.closest('.action-card');
            if (!card) return;
            if (target.closest('button') && !target.closest('.action-card-select')) return;
            var cardId = card.dataset.id;
            syncSharedRevisionContext(cardId, {});
            var proofRunStatus = document.getElementById('proof-run-status');
            if (proofRunStatus) proofRunStatus.classList.add('is-hidden');
            renderActionLog();
            renderConflictResolver();
            renderGitBridge();
            renderOfflineProofs();
            window.history.replaceState(null, '', serializeHashRoute(state.activeView));
          });
        }

        var tablistEl = actionLogPanel.querySelector('.inspector-tabs');
        if (
          window.OrdKeyboardWidgets &&
          typeof window.OrdKeyboardWidgets.bindTablist === 'function' &&
          tablistEl
        ) {
          actionLogTablist = window.OrdKeyboardWidgets.bindTablist(tablistEl, {
            activeId: state.actionLogTab,
            onSelect: function (tabId) {
              if (!tabId) return;
              state.actionLogTab = tabId;
              renderActionLogInspector();
            }
          });
        } else {
          actionLogPanel.querySelectorAll('.inspector-tab').forEach(function (tab) {
            tab.addEventListener('click', function () {
        state = ctx.getState();
              state.actionLogTab = tab.dataset.tab;
              renderActionLogInspector();
            });
          });
        }

        if (window.OrdActionLogControls) window.OrdActionLogControls.bindInspectorUtilities({ state: state, getSelectedActionLogEntry: getSelectedActionLogEntry, renderActionLogInspector: renderActionLogInspector, copyValueText: copyValueText, appendCliLog: appendCliLog, announceStatus: announceStatus });
        var reverifyProofBtn = document.getElementById('reverify-proof-btn');
        if (reverifyProofBtn) {
          reverifyProofBtn.addEventListener('click', function () {
        state = ctx.getState();
            state.actionLogVerifyCount += 1;
            var action = getSelectedActionLogEntry();
            if (!action) return;
            var proofCtx = getProofContextForAction(action);
            var bundle = proofCtx ? proofCtx.bundle : null;
            var cliCmd = bundle ? (window.OrdCliBuilders ? window.OrdCliBuilders.buildProofVerifyCommand({ bundle: bundle, json: true }) : 'ord proof verify --trust-anchors .ord/signers ' + bundle.filePath + ' --json') : action.proof.cliCmd;
            var verification = bundle ? evaluateProofBundle(bundle) : null;
            if (bundle && verification) {
              state.proofVerifications[bundle.bundleId] = verification;
              state.proofDirty[bundle.bundleId] = false;
              delete state.resolverProofStatus[bundle.bundleId];
            }
            var msg = '';
            var verdictKind = verification ? verification.verdict : 'accepted';
            if (verdictKind === 'refused') {
              var code =
                verification.firstRefusal && verification.firstRefusal.code
                  ? verification.firstRefusal.code
                  : 'PROOF_REFUSED';
              msg =
                'REFUSED (EXIT 1): Local check #' +
                state.actionLogVerifyCount +
                ' failed: ' +
                cliCmd +
                ' -> ' +
                code +
                ' (0 network calls)';
            } else if (verdictKind === 'incomplete') {
              msg =
                'INCOMPLETE (EXIT 3): Local check #' +
                state.actionLogVerifyCount +
                ': ' +
                cliCmd +
                ' -> missing [' +
                verification.missingObjects.join(', ') +
                '] (0 network calls)';
            } else {
              msg =
                'OK: Local check #' +
                state.actionLogVerifyCount +
                ' passed: ' +
                cliCmd +
                ' -> ACCEPTED (EXIT 0) (0 network calls)';
            }
            renderActionLog();
            renderConflictResolver();
            renderOfflineProofs();
            var proofRunStatus = document.getElementById('proof-run-status');
            if (proofRunStatus) {
              proofRunStatus.textContent = msg;
              proofRunStatus.classList.remove('is-hidden');
              proofRunStatus.classList.toggle('is-refused', verdictKind === 'refused');
              proofRunStatus.classList.toggle('is-incomplete', verdictKind === 'incomplete');
            }
            announceStatus(msg);
            appendCliLog('$ ' + cliCmd, msg);
          });
        }

        var openOfflineProofsBtn = document.getElementById('al-open-offline-proofs-btn');
        if (openOfflineProofsBtn) {
          openOfflineProofsBtn.addEventListener('click', function () {
        state = ctx.getState();
            var action = getSelectedActionLogEntry();
            if (action && action.proofId) {
              state.selectedProofId = action.proofId;
              renderOfflineProofs();
            }
            switchView('offline-proofs');
          });
        }

        var filterByWarrantBtn = document.getElementById('filter-by-warrant-btn');
        if (filterByWarrantBtn) {
          filterByWarrantBtn.addEventListener('click', function () {
        state = ctx.getState();
            var action = getSelectedActionLogEntry();
            if (!action) return;
            state.actionLogNode = action.node || action.delegationNode || 'all';
            state.actionLogFilter = 'all';
            var visibleCount = renderActionLog();
            announceStatus(formatActionStreamAnnouncement(visibleCount));
          });
        }

        var resetFiltersBtn = document.getElementById('reset-filters-btn');
        if (resetFiltersBtn) {
          resetFiltersBtn.addEventListener('click', function () {
        state = ctx.getState();
            state.actionLogFilter = 'all';
            state.actionLogNode = 'all';
            var visibleCount = renderActionLog();
            announceStatus('Filters reset. ' + formatActionStreamAnnouncement(visibleCount));
          });
        }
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
      formatActionStreamAnnouncement: bind(formatActionStreamAnnouncement),
      matchesActionLogFilters: bind(matchesActionLogFilters),
      renderActionLog: bind(renderActionLog)
    };
  }

  window.OrdActionLogView = { create: create };
})();
