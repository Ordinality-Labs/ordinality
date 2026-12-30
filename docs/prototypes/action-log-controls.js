/* Interactive Action Log dry-run file rows and inspector diff/signature utilities.
 * Loaded before app.js and invoked from renderActionLogStream / renderActionLogInspector.
 */
(function (global) {
  'use strict';

  function resolveJumpTarget(state, filePath, idx) {
    var conflicts = (state.data && state.data.conflicts) || [];
    var inConflict = conflicts.some(function (c) { return c.path === filePath; });
    if (idx > 0 && inConflict) return { view: 'conflict-resolver', label: 'Conflict Resolver' };
    return { view: 'working-copy', label: 'Working Copy' };
  }

  function renderDryRunFilesHtml(ctx) {
    var undoCfg = ctx.undoCfg;
    var state = ctx.state;
    var escapeHtml = ctx.escapeHtml;
    var activeAction = ctx.activeAction;
    var activeDiffFile =
      activeAction &&
      activeAction.id === undoCfg.targetRevId &&
      activeAction.files &&
      activeAction.files[state.actionLogFileIndex]
        ? activeAction.files[state.actionLogFileIndex].path
        : null;

    return undoCfg.files
      .map(function (f, idx) {
        if (f.keep) {
          var cpMatch = String(f.label || '').match(/#(\d+)/);
          var cpId = cpMatch ? cpMatch[1] : '';
          var isCpActive = Boolean(cpId && state.selectedActionId === cpId);
          return (
            '<li class="dry-run-file-row' + (isCpActive ? ' is-active' : '') + '">' +
            '<button type="button" class="dry-run-file-btn' + (isCpActive ? ' is-active' : '') +
            '" data-dry-run-action="checkpoint" data-checkpoint-id="' + escapeHtml(cpId) +
            '" aria-pressed="' + String(isCpActive) + '">' +
            '<span class="dry-run-file-main">' +
            '<span class="dry-run-op dry-run-op-keep">' + escapeHtml(f.op) + '</span>' +
            '<span class="dry-run-file-label">' + escapeHtml(f.label) + '</span>' +
            '</span>' +
            '<span class="dry-run-row-hint">' + (cpId ? 'View #' + escapeHtml(cpId) : 'Inspect') + '</span>' +
            '</button></li>'
          );
        }
        var isFileActive = Boolean(activeDiffFile && activeDiffFile === f.label);
        var jump = resolveJumpTarget(state, f.label, idx);
        return (
          '<li class="dry-run-file-row' + (isFileActive ? ' is-active' : '') + '">' +
          '<button type="button" class="dry-run-file-btn' + (isFileActive ? ' is-active' : '') +
          '" data-dry-run-action="diff" data-file-path="' + escapeHtml(f.label) +
          '" aria-pressed="' + String(isFileActive) + '">' +
          '<span class="dry-run-file-main">' +
          '<span class="dry-run-op">' + escapeHtml(f.op) + '</span>' +
          '<span class="dry-run-file-label">' + escapeHtml(f.label) + '</span>' +
          (isFileActive ? '<span class="dry-run-active-tag">· Viewing diff</span>' : '') +
          '</span>' +
          (isFileActive ? '' : '<span class="dry-run-row-hint">Inspect diff</span>') +
          '</button>' +
          (isFileActive
            ? '<button type="button" class="dry-run-jump-btn" data-dry-run-jump="' +
              jump.view + '" data-file-path="' + escapeHtml(f.label) + '">' + jump.label + '</button>'
            : '') +
          '</li>'
        );
      })
      .join('');
  }

  function handleDryRunClick(target, ctx) {
    var state = ctx.state;
    var dryRunJumpBtn = target.closest('.dry-run-jump-btn');
    if (dryRunJumpBtn) {
      var jumpView = dryRunJumpBtn.dataset.dryRunJump || 'working-copy';
      var jumpFilePath = dryRunJumpBtn.dataset.filePath || '';
      if (jumpView === 'conflict-resolver' && state.data && Array.isArray(state.data.conflicts)) {
        var matchConflict = state.data.conflicts.find(function (c) { return c.path === jumpFilePath; });
        if (matchConflict) state.selectedConflictId = matchConflict.id;
        ctx.renderConflictResolver();
        ctx.switchView('conflict-resolver');
        ctx.announceStatus('Opened ' + jumpFilePath + ' in Conflict Resolver.');
      } else {
        if (state.data && Array.isArray(state.data.workingCopyFiles)) {
          var wcMatch = state.data.workingCopyFiles.find(function (wf) { return wf.path === jumpFilePath; });
          if (wcMatch) state.selectedFileId = wcMatch.id;
        }
        ctx.switchView('working-copy');
        ctx.announceStatus('Opened ' + jumpFilePath + ' in Working Copy.');
      }
      return true;
    }

    var dryRunFileBtn = target.closest('.dry-run-file-btn');
    if (!dryRunFileBtn) return false;
    var dryAction = dryRunFileBtn.dataset.dryRunAction;
    if (dryAction === 'checkpoint') {
      var cpId = dryRunFileBtn.dataset.checkpointId;
      if (cpId && ctx.findActionLogEntryById(cpId)) {
        ctx.syncSharedRevisionContext(cpId, {});
        state.actionLogTab = 'diffs';
        ctx.renderAll();
        ctx.announceStatus('Selected preserved checkpoint #' + cpId + ' in Action Log inspector.');
      }
      return true;
    }

    var targetPath = dryRunFileBtn.dataset.filePath || '';
    var undoCfgFile = ctx.getActionLogUndo();
    if (undoCfgFile) ctx.syncSharedRevisionContext(undoCfgFile.targetRevId, {});
    var undoEntry = ctx.getSelectedActionLogEntry();
    if (undoEntry && Array.isArray(undoEntry.files)) {
      var matchedIdx = undoEntry.files.findIndex(function (fileObj) { return fileObj.path === targetPath; });
      if (matchedIdx >= 0) state.actionLogFileIndex = matchedIdx;
    }
    state.actionLogTab = 'diffs';
    ctx.renderActionLog();
    ctx.announceStatus('Inspecting revert diff for ' + targetPath + '.');
    return true;
  }

  function syncVerifiedBanner(sigVerdict, sigStatusText) {
    var bar = document.getElementById('al-checklist-verified-bar');
    var text = document.getElementById('al-checklist-verified-text');
    if (!bar || !text) return;
    bar.classList.toggle('is-refused', sigVerdict === 'refused');
    bar.classList.toggle('is-incomplete', sigVerdict === 'incomplete');
    text.textContent =
      sigVerdict === 'refused'
        ? 'Verification refused: ' + sigStatusText
        : sigVerdict === 'incomplete'
          ? 'Verification incomplete: ' + sigStatusText
          : 'Composite ML-DSA-87 + ECDSA P-384 verified offline';
  }

  function bindInspectorUtilities(ctx) {
    var state = ctx.state;
    var changedBtn = document.getElementById('al-diff-changed-only-btn');
    if (changedBtn) {
      changedBtn.addEventListener('click', function () {
        state.actionLogChangedOnly = !state.actionLogChangedOnly;
        ctx.renderActionLogInspector();
        ctx.announceStatus(
          state.actionLogChangedOnly ? 'Showing changed diff lines only.' : 'Showing full diff with context lines.'
        );
      });
    }
    var copyBtn = document.getElementById('al-diff-copy-btn');
    if (copyBtn) {
      copyBtn.addEventListener('click', function () {
        var action = ctx.getSelectedActionLogEntry();
        var activeFile = action && (action.files[state.actionLogFileIndex] || action.files[0]);
        if (!activeFile) return;
        var diffText = activeFile.lines
          .map(function (l) { return (l.kind === 'add' ? '+' : l.kind === 'del' ? '-' : ' ') + ' ' + l.code; })
          .join('\n');
        ctx.copyValueText('diff for ' + activeFile.path, diffText, null, copyBtn);
      });
    }
    var exportBtn = document.getElementById('al-diff-export-btn');
    if (exportBtn) {
      exportBtn.addEventListener('click', function () {
        var action = ctx.getSelectedActionLogEntry();
        var activeFile = action && (action.files[state.actionLogFileIndex] || action.files[0]);
        if (!activeFile) return;
        var patchText =
          '--- a/' + activeFile.path + '\n+++ b/' + activeFile.path + '\n' +
          activeFile.lines
            .map(function (l) { return (l.kind === 'add' ? '+' : l.kind === 'del' ? '-' : ' ') + ' ' + l.code; })
            .join('\n');
        ctx.copyValueText('patch for ' + activeFile.path, patchText, null, exportBtn);
        ctx.appendCliLog(
          '$ ord diff ' + activeFile.path,
          'Exported unified patch for ' + activeFile.path + ' (' + activeFile.stats + ').'
        );
      });
    }
    var sigBtn = document.getElementById('al-inspect-sig-btn');
    if (sigBtn) {
      sigBtn.addEventListener('click', function () {
        state.actionLogTab = 'proof';
        ctx.renderActionLogInspector();
        ctx.announceStatus('Switched inspector to Offline Proof signature details.');
      });
    }
  }

  global.OrdActionLogControls = {
    renderDryRunFilesHtml: renderDryRunFilesHtml,
    handleDryRunClick: handleDryRunClick,
    syncVerifiedBanner: syncVerifiedBanner,
    bindInspectorUtilities: bindInspectorUtilities
  };
})(window);
