/* Live hunk-mutation engine for Working Copy patch verbs (`ord save -p`, `ord split -p`,
 * `ord squash -p`) with per-workspace undo stack and inline `Undo patch` button sync.
 */
(function (global) {
  'use strict';

  function cloneValue(obj) {
    return JSON.parse(JSON.stringify(obj));
  }

  function defaultRecomputeFileStatus(fileEntry) {
    if (!fileEntry.hunks || fileEntry.hunks.length === 0) {
      fileEntry.status = 'CLEAN';
      return;
    }
    fileEntry.status = fileEntry.hunks.every(function (h) {
      return h.status === 'reverted';
    })
      ? 'REVERTED'
      : 'M';
  }

  function synthesizeCleanLines(removedHunks) {
    var clean = [];
    var fallbackLine = 1;
    (removedHunks || []).forEach(function (hunk) {
      (hunk.lines || []).forEach(function (line) {
        if (line.type === 'del') return;
        var num = line.newLine !== null && line.newLine !== undefined ? line.newLine : fallbackLine;
        fallbackLine = num + 1;
        var rawText = String(line.text || '');
        var cleanedText = line.type === 'add' ? rawText.replace(/^\+\s?/, '  ') : rawText;
        clean.push({ num: num, text: cleanedText });
      });
    });
    return clean;
  }

  function recomputeRevisionFiles(rev, fileOrder, recomputeFn) {
    var fn = typeof recomputeFn === 'function' ? recomputeFn : defaultRecomputeFileStatus;
    var modifiedPaths = [];
    (fileOrder || []).forEach(function (filePath) {
      var entry = rev && rev.files ? rev.files[filePath] : null;
      if (!entry) return;
      fn(entry);
      if (entry.status === 'M') modifiedPaths.push(filePath);
    });
    return modifiedPaths;
  }

  function formatChangedFilesLabel(count) {
    return count + ' changed file' + (count === 1 ? '' : 's');
  }

  function fallbackDigest(snapshotNum, paths) {
    var acc = (snapshotNum * 2654435761) >>> 0;
    var seed = (paths || []).join(',');
    for (var i = 0; i < seed.length; i += 1) {
      acc = ((acc << 5) - acc + seed.charCodeAt(i)) >>> 0;
    }
    var hexA = acc.toString(16).padStart(8, '0');
    var hexB = ((acc ^ 0x5a3c9f1d) >>> 0).toString(16).padStart(8, '0');
    return 'sha384:' + hexA + hexB;
  }

  function ensureUndoStack(ws) {
    if (!ws) return [];
    if (!Array.isArray(ws.patchUndoStack)) ws.patchUndoStack = [];
    return ws.patchUndoStack;
  }

  function syncUndoPatchButton(ws) {
    var undoBtn = document.getElementById('btn-undo-patch');
    if (!undoBtn) return;
    var stack = ws && Array.isArray(ws.patchUndoStack) ? ws.patchUndoStack : [];
    var shouldHide = stack.length === 0;
    var wasFocused = document.activeElement === undoBtn;
    undoBtn.hidden = shouldHide;
    undoBtn.disabled = shouldHide;
    if (!shouldHide) {
      var top = stack[stack.length - 1];
      undoBtn.setAttribute('aria-label', 'Undo last patch operation (' + top.command + ')');
    } else if (wasFocused) {
      var bar = document.getElementById('hunk-patch-bar');
      var fallback = bar ? bar.querySelector('.btn-patch-cmd:not([hidden]):not([disabled])') : null;
      if (fallback && typeof fallback.focus === 'function') fallback.focus();
    }
  }

  function collectSelectableHunks(rev, fileOrder) {
    var all = [];
    (fileOrder || []).forEach(function (filePath) {
      var entry = rev && rev.files ? rev.files[filePath] : null;
      if (!entry || !Array.isArray(entry.hunks)) return;
      entry.hunks.forEach(function (hunk) {
        if (hunk.status === 'modified') {
          if (typeof hunk.selected !== 'boolean') {
            hunk.selected = true;
          }
          all.push({ filePath: filePath, entry: entry, hunk: hunk });
        }
      });
    });
    return all;
  }

  function filterFilesByHunkSet(sourceFiles, fileOrder, keepIds, selectRemaining) {
    var cloned = cloneValue(sourceFiles || {});
    (fileOrder || []).forEach(function (filePath) {
      var entry = cloned[filePath];
      if (!entry || !Array.isArray(entry.hunks)) return;
      var removed = [];
      entry.hunks = entry.hunks.filter(function (h) {
        if (h.status !== 'modified') return true;
        var keep = Boolean(keepIds[h.id]);
        if (!keep) removed.push(h);
        return keep;
      });
      if (selectRemaining) {
        entry.hunks.forEach(function (h) {
          if (h.status === 'modified') h.selected = true;
        });
      }
      if (entry.hunks.length === 0 && removed.length > 0 && (!entry.cleanLines || entry.cleanLines.length === 0)) {
        entry.cleanLines = synthesizeCleanLines(removed);
      }
    });
    return cloned;
  }

  function resolveMutableParent(rev, revisions) {
    var parentId = rev && rev.parents && rev.parents.length > 0 ? rev.parents[0] : null;
    if (!parentId || !Array.isArray(revisions)) return null;
    var parent = revisions.find(function (r) {
      return r.id === parentId;
    });
    if (!parent || parent.reverted) return null;
    return parent;
  }

  function pickSelectedFile(rev, fileOrder, currentFile) {
    if (currentFile && rev && rev.files && rev.files[currentFile] && rev.files[currentFile].status === 'M') {
      return currentFile;
    }
    var firstMod = (fileOrder || []).find(function (fp) {
      return rev && rev.files && rev.files[fp] && rev.files[fp].status === 'M';
    });
    return firstMod || currentFile || (fileOrder && fileOrder[0]) || '';
  }

  function hasJsonFlag(cleaned) {
    return /(?:^|\s)--json(?:\s|$)/.test(String(cleaned || ''));
  }

  function stripJsonFlag(cleaned) {
    return String(cleaned || '')
      .replace(/(?:^|\s)--json(?=\s|$)/g, ' ')
      .replace(/\s+/g, ' ')
      .trim();
  }

  function buildPatchJsonErrorResult(verb) {
    var env = global.OrdCliEnvelope;
    var output = '';
    var announcement = '';
    if (verb === 'split') {
      output =
        env && typeof env.cliErrorEnvelope === 'function'
          ? env.cliErrorEnvelope(
              'split',
              'json_unsupported',
              "'ord split -p' does not support --json output",
              "Run 'ord split -p' without --json for human-readable output.",
              { pretty: true }
            )
          : "'ord split -p' does not support --json output";
      announcement = 'ord split -p --json exited 1. ord split -p does not support --json output.';
    } else if (verb === 'save') {
      output =
        env && typeof env.cliErrorEnvelope === 'function'
          ? env.cliErrorEnvelope(
              'save',
              'editor_error',
              'ord save -p/--patch cannot be combined with --json',
              "omit '-p'/'--patch' or pass explicit file paths to save non-interactively",
              { pretty: true }
            )
          : 'ord save -p/--patch cannot be combined with --json';
      announcement = 'ord save -p --json exited 1. ord save -p/--patch cannot be combined with --json.';
    } else {
      output =
        env && typeof env.cliErrorEnvelope === 'function'
          ? env.cliErrorEnvelope(
              'squash',
              'interactive_required',
              'ord squash -p/--patch requires an interactive terminal',
              "omit '-p'/'--patch' or pass explicit file paths to squash non-interactively",
              { pretty: true }
            )
          : 'ord squash -p/--patch requires an interactive terminal';
      announcement = 'ord squash -p --json exited 1. ord squash -p/--patch requires an interactive terminal.';
    }
    return {
      exitCode: 1,
      mutated: false,
      output: output,
      announcement: announcement
    };
  }

  function countModifiedFiles(rev, fileOrder) {
    var count = 0;
    (fileOrder || []).forEach(function (filePath) {
      var entry = rev && rev.files ? rev.files[filePath] : null;
      if (entry && entry.status === 'M') count += 1;
    });
    return count;
  }

  function executePatchCommand(verb, ctx, options) {
    var asJson = Boolean((options && options.asJson) || (ctx && ctx.asJson));
    if (asJson) {
      return buildPatchJsonErrorResult(verb);
    }
    var ws = ctx && ctx.ws ? ctx.ws : null;
    var rev = ctx && ctx.rev ? ctx.rev : ws ? ws.revisions[ws.selectedRevIndex] : null;
    var fileOrder = (ctx && ctx.fileOrder) || (ws && ws.fileOrder) || [];
    var recomputeFn = ctx && ctx.recomputeFileStatusFromHunks;
    var digestFn = (ctx && ctx.computeSnapshotDigest) || fallbackDigest;

    var all = collectSelectableHunks(rev, fileOrder);
    var selected = all.filter(function (item) {
      return item.hunk.selected;
    });
    var remaining = all.filter(function (item) {
      return !item.hunk.selected;
    });

    if (selected.length === 0) {
      return {
        exitCode: 1,
        mutated: false,
        output:
          'No hunks selected for ord ' +
          verb +
          ' -p. Check at least one modified hunk to run partial patch selection.',
        announcement: 'No hunks selected for ord ' + verb + ' -p.'
      };
    }

    var selectedList = selected.map(function (item) {
      return item.filePath + ' ' + item.hunk.header;
    });
    var remainingList = remaining.map(function (item) {
      return item.filePath + ' ' + item.hunk.header;
    });
    var selectedIds = {};
    var remainingIds = {};
    var savedFilesSet = {};
    selected.forEach(function (item) {
      selectedIds[item.hunk.id] = true;
      savedFilesSet[item.filePath] = true;
    });
    remaining.forEach(function (item) {
      remainingIds[item.hunk.id] = true;
    });
    var savedFiles = Object.keys(savedFilesSet);

    if (!ws || !Array.isArray(ws.revisions)) {
      var fallbackSummary =
        (verb === 'save' ? 'Saved' : verb === 'split' ? 'Split' : 'Squashed') +
        ' ' +
        selected.length +
        ' selected hunk' +
        (selected.length === 1 ? '' : 's') +
        ' via ord ' +
        verb +
        ' -p (' +
        remaining.length +
        ' unselected hunk' +
        (remaining.length === 1 ? ' remains' : 's remain') +
        ' modified).';
      return {
        exitCode: 0,
        mutated: false,
        output: fallbackSummary,
        announcement: 'ord ' + verb + ' -p exited 0. ' + fallbackSummary
      };
    }

    if (verb === 'squash') {
      var mutableParentCheck = resolveMutableParent(rev, ws.revisions);
      if (!mutableParentCheck) {
        var squashErr =
          'Cannot squash from ' +
          rev.id +
          ' (' +
          rev.label +
          '): no mutable parent revision exists. Select a child revision with a non-reverted parent.';
        return {
          exitCode: 1,
          mutated: false,
          output: squashErr,
          announcement: squashErr
        };
      }
    }

    var undoSnapshot = {
      verb: verb,
      command: 'ord ' + verb + ' -p',
      previousRevisions: cloneValue(ws.revisions),
      previousSelectedRevIndex: ws.selectedRevIndex,
      previousSelectedFile: ws.selectedFile,
      previousNextSnapshotNumber: ws.nextSnapshotNumber
    };

    var nextRevisions = cloneValue(ws.revisions);
    var activeRev = nextRevisions[ws.selectedRevIndex];
    var summaryLine = '';

    if (verb === 'save') {
      var snapNum = ws.nextSnapshotNumber;
      ws.nextSnapshotNumber += 1;
      var newId = '#' + snapNum;
      var remainingFiles = filterFilesByHunkSet(activeRev.files, fileOrder, remainingIds, true);
      var newRev = {
        index: nextRevisions.length,
        id: newId,
        changeId: 'ord-change-' + snapNum,
        label: 'Partial Save (-p)',
        actor: 'human:local',
        parents: [activeRev.id],
        changedFilesLabel: formatChangedFilesLabel(savedFiles.length),
        tooltipStatus: 'partial save',
        proofDigest: digestFn(snapNum, savedFiles),
        reverted: false,
        defaultFile: '',
        files: remainingFiles
      };
      recomputeRevisionFiles(newRev, fileOrder, recomputeFn);
      newRev.defaultFile = pickSelectedFile(newRev, fileOrder, ws.selectedFile);
      nextRevisions.push(newRev);
      ws.revisions = nextRevisions;
      ws.selectedRevIndex = nextRevisions.length - 1;
      ws.selectedFile = newRev.defaultFile;

      var remainingFileNames = remaining
        .map(function (item) {
          return item.filePath;
        })
        .filter(function (fp, i, arr) {
          return arr.indexOf(fp) === i;
        });
      var cleanNote = savedFiles.length > 0 ? savedFiles.join(', ') + ' -> CLEAN; ' : '';
      var remNote =
        remaining.length === 0
          ? '0 hunks remain modified'
          : remaining.length +
            ' hunk' +
            (remaining.length === 1 ? ' remains' : 's remain') +
            ' modified in ' +
            remainingFileNames.join(', ');
      summaryLine =
        'Saved ' +
        selected.length +
        ' selected hunk' +
        (selected.length === 1 ? '' : 's') +
        ' into ' +
        newId +
        ' Partial Save (-p) (' +
        cleanNote +
        remNote +
        ').';
    } else if (verb === 'split') {
      var firstNum = ws.nextSnapshotNumber;
      var secondNum = ws.nextSnapshotNumber + 1;
      ws.nextSnapshotNumber += 2;
      var firstId = '#' + firstNum;
      var secondId = '#' + secondNum;

      var part1Files = filterFilesByHunkSet(activeRev.files, fileOrder, selectedIds, true);
      var part1Rev = {
        index: nextRevisions.length,
        id: firstId,
        changeId: 'ord-change-' + firstNum,
        label: 'Split Part 1 (-p)',
        actor: 'human:local',
        parents: [activeRev.id],
        changedFilesLabel: '',
        tooltipStatus: 'split 1/2',
        proofDigest: digestFn(firstNum, savedFiles),
        reverted: false,
        defaultFile: '',
        files: part1Files
      };
      var part1Mod = recomputeRevisionFiles(part1Rev, fileOrder, recomputeFn);
      part1Rev.changedFilesLabel = formatChangedFilesLabel(part1Mod.length);
      part1Rev.defaultFile = pickSelectedFile(part1Rev, fileOrder, savedFiles[0] || ws.selectedFile);

      var part2Files = filterFilesByHunkSet(activeRev.files, fileOrder, remainingIds, true);
      var part2Rev = {
        index: nextRevisions.length + 1,
        id: secondId,
        changeId: 'ord-change-' + secondNum,
        label: 'Split Part 2 (-p)',
        actor: 'human:local',
        parents: [firstId],
        changedFilesLabel: '',
        tooltipStatus: 'split 2/2',
        proofDigest: digestFn(secondNum, fileOrder),
        reverted: false,
        defaultFile: '',
        files: part2Files
      };
      var part2Mod = recomputeRevisionFiles(part2Rev, fileOrder, recomputeFn);
      part2Rev.changedFilesLabel = formatChangedFilesLabel(part2Mod.length);
      part2Rev.defaultFile = pickSelectedFile(part2Rev, fileOrder, ws.selectedFile);

      nextRevisions.push(part1Rev, part2Rev);
      ws.revisions = nextRevisions;
      ws.selectedRevIndex = nextRevisions.length - 1;
      ws.selectedFile = part2Rev.defaultFile;

      summaryLine =
        'Split ' +
        selected.length +
        ' selected hunk' +
        (selected.length === 1 ? '' : 's') +
        ' into ' +
        firstId +
        ' and ' +
        secondId +
        ' via ord split -p (' +
        remaining.length +
        ' unselected hunk' +
        (remaining.length === 1 ? '' : 's') +
        ' in ' +
        secondId +
        ').';
    } else {
      var targetParent = resolveMutableParent(activeRev, nextRevisions);
      selected.forEach(function (item) {
        var fp = item.filePath;
        if (!targetParent.files[fp]) {
          targetParent.files[fp] = { status: 'CLEAN', hunks: [], cleanLines: [] };
        }
        if (!Array.isArray(targetParent.files[fp].hunks)) {
          targetParent.files[fp].hunks = [];
        }
        var clonedHunk = cloneValue(item.hunk);
        clonedHunk.status = 'modified';
        clonedHunk.selected = true;
        var hasDupId = targetParent.files[fp].hunks.some(function (h) {
          return h.id === clonedHunk.id;
        });
        if (hasDupId) {
          clonedHunk.id = clonedHunk.id + '-squashed-' + targetParent.files[fp].hunks.length;
        }
        targetParent.files[fp].hunks.push(clonedHunk);
      });

      activeRev.files = filterFilesByHunkSet(activeRev.files, fileOrder, remainingIds, true);
      var parentMod = recomputeRevisionFiles(targetParent, fileOrder, recomputeFn);
      targetParent.changedFilesLabel = formatChangedFilesLabel(parentMod.length);
      var childMod = recomputeRevisionFiles(activeRev, fileOrder, recomputeFn);
      activeRev.changedFilesLabel = formatChangedFilesLabel(childMod.length);

      ws.revisions = nextRevisions;
      ws.selectedFile = pickSelectedFile(activeRev, fileOrder, ws.selectedFile);

      summaryLine =
        'Squashed ' +
        selected.length +
        ' selected hunk' +
        (selected.length === 1 ? '' : 's') +
        ' into ' +
        targetParent.id +
        ' (' +
        targetParent.label +
        ') via ord squash -p (' +
        remaining.length +
        ' unselected hunk' +
        (remaining.length === 1 ? ' remains' : 's remain') +
        ' modified in ' +
        activeRev.id +
        ').';
    }

    ensureUndoStack(ws).push(undoSnapshot);
    ws.absorbTargets = {};
    ws.rebasePreview = null;
    ws.rangeDiffPreview = null;

    return {
      exitCode: 0,
      mutated: true,
      verb: verb,
      revId: (ws.revisions[ws.selectedRevIndex] && ws.revisions[ws.selectedRevIndex].id) || null,
      savedFiles: savedFiles,
      selectedCount: selected.length,
      remainingCount: remaining.length,
      summaryLine: summaryLine,
      output: summaryLine,
      announcement: 'ord ' + verb + ' -p exited 0. ' + summaryLine
    };
  }

  function executeUndoPatch(ws, options) {
    var asJson = Boolean(options && options.asJson);
    var env = global.OrdCliEnvelope;
    var stack = ensureUndoStack(ws);
    if (stack.length === 0) {
      var emptyMsg = 'No patch operation to undo in the active workspace.';
      return {
        exitCode: 1,
        restored: false,
        output:
          asJson && env && typeof env.cliErrorEnvelope === 'function'
            ? env.cliErrorEnvelope('undo', 'unknown_operation', emptyMsg, '', { pretty: true })
            : emptyMsg,
        announcement: 'No patch operation to undo.'
      };
    }
    var entry = stack.pop();
    ws.revisions = cloneValue(entry.previousRevisions);
    ws.selectedRevIndex = entry.previousSelectedRevIndex;
    ws.selectedFile = entry.previousSelectedFile;
    ws.nextSnapshotNumber = entry.previousNextSnapshotNumber;
    ws.absorbTargets = {};
    ws.rebasePreview = null;
    ws.rangeDiffPreview = null;

    var restoredRev = ws.revisions[ws.selectedRevIndex] || ws.revisions[0];
    var summaryLine =
      'Undid ' +
      entry.command +
      ': restored working copy to ' +
      restoredRev.id +
      ' (' +
      restoredRev.label +
      ', ' +
      ws.revisions.length +
      ' revisions).';
    var output = summaryLine;
    if (asJson && env && typeof env.cliEnvelope === 'function') {
      var revNum = String(restoredRev.id || '').replace(/^#/, '') || '0';
      var writtenCount = countModifiedFiles(restoredRev, ws.fileOrder);
      output = env.cliEnvelope(
        'undo',
        {
          schema: 'pqvcs/undo/v1',
          mode: 'op',
          dry_run: false,
          op_id: 'op_undo_' + revNum,
          target_op_id: 'op_' + entry.verb + '_' + String(entry.previousNextSnapshotNumber || 0),
          target_op_type: entry.verb,
          working_copy: restoredRev.changeId || restoredRev.id,
          checkout: {
            written: writtenCount,
            removed: 0,
            rescued: 0,
            unmaterialized: 0,
            pending: 0
          }
        },
        { pretty: true }
      );
    }
    return {
      exitCode: 0,
      restored: true,
      undoneCommand: entry.command,
      revId: restoredRev.id,
      summaryLine: summaryLine,
      output: output,
      announcement: 'ord undo exited 0. ' + summaryLine
    };
  }

  function tryRunPatchCommand(cleaned, ctx, updateSummaryFn) {
    var asJson = hasJsonFlag(cleaned);
    var withoutJson = stripJsonFlag(cleaned);
    var patchMatch = withoutJson.match(/^ord\s+(save|split|squash)\s+(?:-p|--patch|-i|--interactive)\b/);
    if (!patchMatch) return false;
    var ws = ctx.ws;
    var res = executePatchCommand(patchMatch[1], ctx, { asJson: asJson });
    if (res.mutated) {
      if (typeof ctx.renderDagAndScrubber === 'function') ctx.renderDagAndScrubber();
      if (typeof ctx.renderFileTree === 'function') ctx.renderFileTree();
      if (typeof ctx.renderDiffPane === 'function') ctx.renderDiffPane();
      if (typeof updateSummaryFn === 'function') {
        updateSummaryFn(ws.revisions[ws.selectedRevIndex], ws.fileOrder, ws);
      } else {
        syncUndoPatchButton(ws);
      }
      if (typeof ctx.notifyChange === 'function') ctx.notifyChange('patch');
      if (
        global.OrdShellBus &&
        global.OrdShellBus.store &&
        typeof global.OrdShellBus.store.dispatchWorkspaceMutation === 'function'
      ) {
        var verb = res.verb || patchMatch[1];
        var patchTitle =
          verb === 'save'
            ? 'Partial Patch Saved (-p)'
            : verb === 'split'
              ? 'Partial Patch Split (-p)'
              : 'Partial Patch Squashed (-p)';
        var activeRev = ws.revisions[ws.selectedRevIndex];
        global.OrdShellBus.store.dispatchWorkspaceMutation({
          sourceView: 'working-copy',
          sourceLabel: 'Working Copy',
          revId: res.revId || (activeRev && activeRev.id) || null,
          opType: 'patch_' + verb,
          title: patchTitle,
          paths: Array.isArray(res.savedFiles) && res.savedFiles.length > 0 ? res.savedFiles : ['src/auth/token.rs'],
          summary: res.summaryLine || patchTitle,
          opDescription: 'partial ' + verb + ' (' + (res.selectedCount || 1) + ' hunk' + ((res.selectedCount || 1) === 1 ? '' : 's') + ')'
        });
      }
    }
    if (typeof ctx.setCommandOutput === 'function') {
      ctx.setCommandOutput(res.output, res.exitCode, res.announcement);
    }
    return true;
  }

  function tryUndoPatch(cleaned, ctx, updateSummaryFn) {
    var asJson = hasJsonFlag(cleaned);
    var withoutJson = stripJsonFlag(cleaned);
    if (withoutJson !== 'ord undo') return false;
    var ws = ctx && ctx.ws;
    if (!ws || !Array.isArray(ws.patchUndoStack) || ws.patchUndoStack.length === 0) return false;
    var res = executeUndoPatch(ws, { asJson: asJson });
    if (res.restored) {
      if (typeof ctx.renderDagAndScrubber === 'function') ctx.renderDagAndScrubber();
      if (typeof ctx.renderFileTree === 'function') ctx.renderFileTree();
      if (typeof ctx.renderDiffPane === 'function') ctx.renderDiffPane();
      if (typeof updateSummaryFn === 'function') {
        updateSummaryFn(ws.revisions[ws.selectedRevIndex], ws.fileOrder, ws);
      } else {
        syncUndoPatchButton(ws);
      }
      if (typeof ctx.notifyChange === 'function') ctx.notifyChange('undo');
      if (
        global.OrdShellBus &&
        global.OrdShellBus.store &&
        typeof global.OrdShellBus.store.dispatchWorkspaceMutation === 'function'
      ) {
        var restoredRev = ws.revisions[ws.selectedRevIndex];
        global.OrdShellBus.store.dispatchWorkspaceMutation({
          sourceView: 'working-copy',
          sourceLabel: 'Working Copy',
          revId: res.revId || (restoredRev && restoredRev.id) || null,
          opType: 'patch_undo',
          title: 'Partial Patch Undone',
          paths: ws.selectedFile ? [ws.selectedFile] : ['src/auth/token.rs'],
          summary: res.summaryLine || 'Undid partial patch operation.',
          opDescription: 'undo ' + (res.undoneCommand || 'partial patch')
        });
      }
    }
    if (typeof ctx.setCommandOutput === 'function') {
      ctx.setCommandOutput(res.output, res.exitCode, res.announcement);
    }
    return true;
  }

  global.OrdHunkPatchEngine = {
    syncUndoPatchButton: syncUndoPatchButton,
    executePatchCommand: executePatchCommand,
    executeUndoPatch: executeUndoPatch,
    tryRunPatchCommand: tryRunPatchCommand,
    tryUndoPatch: tryUndoPatch
  };
})(window);
