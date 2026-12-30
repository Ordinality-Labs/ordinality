/* Interactive hunk selection helper (-p / --patch) for Working Copy in index.html and Home.html.
 * Tracks per-hunk checkbox selection and simulates `ord save -p`, `ord split -p`, and `ord squash -p`
 * while preserving unselected modified hunks and existing Revert/Restore Hunk controls.
 */
(function (global) {
  'use strict';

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

  function updatePatchBarSummary(rev, fileOrder) {
    var summaryEl = document.getElementById('hunk-selection-summary');
    if (!summaryEl) return;
    var all = collectSelectableHunks(rev, fileOrder);
    var selected = all.filter(function (item) {
      return item.hunk.selected;
    });
    summaryEl.textContent =
      selected.length +
      '/' +
      all.length +
      ' hunk' +
      (all.length === 1 ? '' : 's') +
      ' selected for -p';
  }

  function executePatchCommand(verb, ctx) {
    var rev = ctx.rev;
    var all = collectSelectableHunks(rev, ctx.fileOrder);
    var selected = all.filter(function (item) {
      return item.hunk.selected;
    });
    var remaining = all.filter(function (item) {
      return !item.hunk.selected;
    });

    if (selected.length === 0) {
      return {
        exitCode: 1,
        output:
          'No hunks selected for ord ' +
          verb +
          ' -p. Check at least one modified hunk to preview partial patch selection.',
        announcement: 'No hunks selected for ord ' + verb + ' -p.'
      };
    }

    var selectedList = selected.map(function (item) {
      return item.filePath + ' ' + item.hunk.header;
    });
    var remainingList = remaining.map(function (item) {
      return item.filePath + ' ' + item.hunk.header;
    });

    var envOut =
      verb === 'split'
        ? global.OrdCliEnvelope.cliErrorEnvelope(
            'split -p',
            'json_unsupported',
            "'ord split -p' does not support --json output",
            "Run 'ord split -p' without --json for interactive patch selection.",
            { pretty: true }
          )
        : global.OrdCliEnvelope.cliEnvelope(
            verb,
            {
              revision: rev.id,
              patch: true,
              selected_hunks: selectedList,
              remaining_modified_hunks: remainingList,
              lock_free_patch_select: true
            },
            { pretty: true }
          );

    var actionWord =
      verb === 'save'
        ? 'Saved'
        : verb === 'split'
          ? 'Split'
          : 'Squashed';

    var summaryLine =
      actionWord +
      ' ' +
      selected.length +
      ' selected hunk' +
      (selected.length === 1 ? '' : 's') +
      ' via ord ' +
      verb +
      ' -p (' +
      remaining.length +
      ' unselected hunk' +
      (remaining.length === 1 ? '' : 's') +
      ' remain modified).';

    return {
      exitCode: 0,
      output: summaryLine + '\n' + envOut,
      announcement: 'ord ' + verb + ' -p exited 0. ' + summaryLine
    };
  }

  function parseHunkHeaderRanges(header) {
    var match = String(header || '').match(/@@\s*-(\d+)(?:,(\d+))?\s+\+(\d+)(?:,(\d+))?\s*@@/);
    if (!match) {
      return { old_start: 1, old_count: 1, new_start: 1, new_count: 1 };
    }
    return {
      old_start: parseInt(match[1], 10),
      old_count: match[2] ? parseInt(match[2], 10) : 1,
      new_start: parseInt(match[3], 10),
      new_count: match[4] ? parseInt(match[4], 10) : 1
    };
  }

  function resolveAbsorbTarget(rev, revisions, filePath) {
    if (!rev || !Array.isArray(revisions)) return null;
    var currentIdx = revisions.findIndex(function (r) {
      return r.id === rev.id;
    });
    if (currentIdx <= 0) return null;
    for (var i = currentIdx - 1; i >= 0; i -= 1) {
      var candidate = revisions[i];
      if (!candidate || candidate.reverted) continue;
      var entry = candidate.files && candidate.files[filePath];
      if (entry && entry.status === 'M' && Array.isArray(entry.hunks) && entry.hunks.length > 0) {
        return candidate;
      }
    }
    var parentId = rev.parents && rev.parents.length > 0 ? rev.parents[0] : null;
    if (parentId) {
      return (
        revisions.find(function (r) {
          return r.id === parentId && !r.reverted;
        }) || null
      );
    }
    return null;
  }

  function executeAbsorbDryRun(ctx) {
    var rev = ctx.rev;
    var revisions = ctx.revisions || [];
    var all = collectSelectableHunks(rev, ctx.fileOrder);
    var selected = all.filter(function (item) {
      return item.hunk.selected;
    });
    var unselected = all.filter(function (item) {
      return !item.hunk.selected;
    });

    if (selected.length === 0) {
      return {
        exitCode: 1,
        targetMap: {},
        output:
          'No hunks selected for ord absorb --dry-run. Check at least one modified hunk to preview ancestor routing.',
        announcement: 'No hunks selected for ord absorb --dry-run.'
      };
    }

    var absorbedHunks = [];
    var skippedHunks = [];
    var targetMap = {};
    var targetRevsById = {};

    selected.forEach(function (item) {
      var ranges = parseHunkHeaderRanges(item.hunk.header);
      var target = resolveAbsorbTarget(rev, revisions, item.filePath);
      if (!target) {
        skippedHunks.push({
          path: item.filePath,
          header: item.hunk.header,
          old_start: ranges.old_start,
          old_count: ranges.old_count,
          new_start: ranges.new_start,
          new_count: ranges.new_count,
          reason: 'no_mutable_ancestor',
          detail: 'No mutable local ancestor revision found for ' + item.filePath
        });
        return;
      }
      targetRevsById[target.id] = target;
      targetMap[item.hunk.id] = {
        id: target.id,
        label: target.label,
        changeId: target.changeId
      };
      absorbedHunks.push({
        path: item.filePath,
        header: item.hunk.header,
        old_start: ranges.old_start,
        old_count: ranges.old_count,
        new_start: ranges.new_start,
        new_count: ranges.new_count,
        target_revision: target.id,
        target_change_id: target.changeId,
        target_label: target.label,
        new_target_revision: null
      });
    });

    unselected.forEach(function (item) {
      var ranges = parseHunkHeaderRanges(item.hunk.header);
      skippedHunks.push({
        path: item.filePath,
        header: item.hunk.header,
        old_start: ranges.old_start,
        old_count: ranges.old_count,
        new_start: ranges.new_start,
        new_count: ranges.new_count,
        reason: 'unselected_hunk',
        detail: 'Unchecked in Working Copy hunk selection bar'
      });
    });

    var rewrittenRevisions = Object.keys(targetRevsById).map(function (tid) {
      var target = targetRevsById[tid];
      return {
        change_id: target.changeId,
        old_revision: target.id,
        new_revision: null,
        role: 'target'
      };
    });
    if (absorbedHunks.length > 0) {
      rewrittenRevisions.push({
        change_id: rev.changeId,
        old_revision: rev.id,
        new_revision: null,
        role: 'source'
      });
    }

    var absorbJson = global.OrdCliEnvelope.buildAbsorb(
      {
        dry_run: true,
        noop: absorbedHunks.length === 0,
        op_id: null,
        source_revision: rev.id,
        source_change_id: rev.changeId,
        absorbed_hunk_count: absorbedHunks.length,
        skipped_hunk_count: skippedHunks.length,
        rewritten_count: rewrittenRevisions.length,
        absorbed_hunks: absorbedHunks,
        rewritten_revisions: rewrittenRevisions,
        skipped_hunks: skippedHunks,
        conflicts: []
      },
      { pretty: true }
    );

    var targetCount = Object.keys(targetRevsById).length;
    var summary =
      absorbedHunks.length > 0
        ? 'ord absorb --dry-run routed ' +
          absorbedHunks.length +
          ' hunk' +
          (absorbedHunks.length === 1 ? '' : 's') +
          ' into ' +
          targetCount +
          ' ancestor revision' +
          (targetCount === 1 ? '' : 's') +
          ' (no repo changes made).'
        : 'ord absorb --dry-run found no mutable ancestor targets for selected hunks.';

    return {
      exitCode: 0,
      targetMap: targetMap,
      output: absorbJson,
      announcement: summary
    };
  }

  function createHunkSelectControl(hunk, filePath, rev, fileOrder, announceStatus) {
    if (typeof hunk.selected !== 'boolean') hunk.selected = true;
    var selLabel = document.createElement('label');
    selLabel.className = 'hunk-select-label';
    var selCb = document.createElement('input');
    selCb.type = 'checkbox';
    selCb.className = 'hunk-select-checkbox';
    selCb.dataset.hunkId = hunk.id;
    selCb.checked = hunk.selected;
    selCb.setAttribute('aria-label', 'Select hunk ' + hunk.header + ' for patch operation');
    selCb.addEventListener('change', function () {
      hunk.selected = selCb.checked;
      updatePatchBarSummary(rev, fileOrder);
      if (typeof announceStatus === 'function') {
        announceStatus((hunk.selected ? 'Selected' : 'Deselected') + ' hunk ' + hunk.header + ' in ' + filePath + '.');
      }
    });
    selLabel.appendChild(selCb);
    selLabel.appendChild(document.createTextNode('Select'));
    return selLabel;
  }

  function executeRebasePreview(ctx) {
    var ws = ctx.ws;
    var rev = ctx.rev;
    var destIdx =
      ws.selectedRevIndex + 1 < ws.revisions.length
        ? ws.selectedRevIndex + 1
        : ws.selectedRevIndex - 1;
    if (destIdx < 0 || !ws.revisions[destIdx]) {
      return {
        exitCode: 1,
        preview: null,
        output: 'Cannot preview rebase: no alternate destination revision available.',
        announcement: 'Cannot preview rebase: no alternate destination revision available.'
      };
    }
    var destRev = ws.revisions[destIdx];
    var cmd = ['ord', 'rebase', '-r', rev.changeId, '--destination', destRev.changeId, '--dry-run'].join(' ');
    var rebaseJson = global.OrdCliEnvelope.buildRebase(
      {
        dry_run: true,
        source_revision: rev.id,
        source_change_id: rev.changeId,
        destination_revision: destRev.id,
        destination_change_id: destRev.changeId,
        previous_parents: rev.parents || [],
        planned_parents: [destRev.id],
        conflicts: []
      },
      { pretty: true }
    );
    var msg =
      'Rebase dry-run preview: move ' +
      rev.id +
      ' (' +
      rev.label +
      ') onto ' +
      destRev.id +
      ' (' +
      destRev.label +
      ') with 0 conflicts.';
    return {
      exitCode: 0,
      preview: { sourceId: rev.id, destId: destRev.id, destIdx: destIdx },
      command: cmd,
      output: msg + '\n' + rebaseJson,
      announcement: 'Rebase preview exited 0. ' + msg
    };
  }

  function executeRangeDiff(ctx) {
    var ws = ctx.ws;
    var rev = ctx.rev;
    var parentId = rev.parents && rev.parents.length > 0 ? rev.parents[0] : null;
    var predIdx = parentId
      ? ws.revisions.findIndex(function (r) {
          return r.id === parentId;
        })
      : -1;
    if (predIdx === -1) {
      return {
        exitCode: 1,
        preview: null,
        output: 'No predecessor revision for ' + rev.id + ' (' + rev.label + ') to compare.',
        announcement: 'No predecessor revision for ' + rev.id + ' to compare.'
      };
    }
    var predRev = ws.revisions[predIdx];
    var cmd = ['ord', 'range-diff', '-r', rev.changeId, '--stat'].join(' ');
    var changedFiles = ws.fileOrder.filter(function (fp) {
      return rev.files[fp] && rev.files[fp].status === 'M';
    });
    var statLines = changedFiles.map(function (fp) {
      var hCount = (rev.files[fp].hunks || []).length;
      return '  ' + fp + ' | ' + hCount + ' hunk' + (hCount === 1 ? '' : 's') + ' updated';
    });
    var out = [
      '1: ' + predRev.id + ' (' + predRev.changeId + ') ! 1: ' + rev.id + ' (' + rev.changeId + ') ' + rev.label,
      '   match_method: change_id | command: ' + cmd
    ]
      .concat(statLines.length > 0 ? statLines : ['  (no file-level patch delta)'])
      .join('\n');
    return {
      exitCode: 0,
      preview: { revId: rev.id, predId: predRev.id, predIdx: predIdx },
      command: cmd,
      output: out,
      announcement: 'Range-diff exited 0. Compared ' + rev.id + ' against predecessor ' + predRev.id + '.'
    };
  }

  function appendAbsorbTargetBadge(headerLeft, ws, hunk) {
    var target = ws && ws.absorbTargets && ws.absorbTargets[hunk.id];
    if (!target || hunk.status !== 'modified' || hunk.selected === false) return;
    var badge = document.createElement('span');
    badge.className = 'hunk-absorb-target';
    badge.dataset.absorbTarget = target.id;
    badge.textContent = '-> ' + target.id + ' ' + target.label;
    headerLeft.appendChild(badge);
  }

  function appendGraphPreviewEdge(dagSvg, createSvgElement, ws, rev, idx, positions) {
    if (ws.rebasePreview && ws.rebasePreview.sourceId === rev.id && typeof ws.rebasePreview.destIdx === 'number' && ws.rebasePreview.destIdx >= 0 && ws.rebasePreview.destIdx < positions.length) {
      var fromX = positions[idx];
      var toX = positions[ws.rebasePreview.destIdx];
      dagSvg.appendChild(createSvgElement('path', {
        id: 'rebase-preview-edge',
        d: 'M ' + fromX + ' 34 Q ' + Math.round((fromX + toX) / 2) + ' 6 ' + toX + ' 34',
        fill: 'none',
        stroke: 'var(--cobalt, #2151DA)',
        'stroke-width': 2,
        'stroke-dasharray': '5 3'
      }));
    } else if (ws.rangeDiffPreview && ws.rangeDiffPreview.revId === rev.id && typeof ws.rangeDiffPreview.predIdx === 'number' && ws.rangeDiffPreview.predIdx >= 0 && ws.rangeDiffPreview.predIdx < positions.length) {
      dagSvg.appendChild(createSvgElement('line', {
        id: 'range-diff-edge',
        stroke: 'var(--cobalt, #2151DA)',
        'stroke-width': 3,
        x1: positions[ws.rangeDiffPreview.predIdx],
        x2: positions[idx],
        y1: 45,
        y2: 45
      }));
    }
  }

  function formatGraphTooltip(ws, rev, defaultText) {
    var rebaseBtn = document.getElementById('btn-graph-rebase');
    var rangeDiffBtn = document.getElementById('btn-graph-range-diff');
    if (rebaseBtn) rebaseBtn.classList.toggle('is-active', Boolean(ws.rebasePreview && ws.rebasePreview.sourceId === rev.id));
    if (rangeDiffBtn) rangeDiffBtn.classList.toggle('is-active', Boolean(ws.rangeDiffPreview && ws.rangeDiffPreview.revId === rev.id));
    if (ws.rebasePreview && ws.rebasePreview.sourceId === rev.id) return 'rebase preview -> ' + ws.rebasePreview.destId;
    if (ws.rangeDiffPreview && ws.rangeDiffPreview.revId === rev.id) return 'range-diff vs ' + ws.rangeDiffPreview.predId;
    return defaultText;
  }

  function tryRunHistoryCommand(cleaned, ctx) {
    var ws = ctx.ws;
    var rev = ctx.rev;
    if (cleaned === 'ord absorb' || cleaned.indexOf('ord absorb ') === 0) {
      var absorbRes = executeAbsorbDryRun({ rev: rev, revisions: ws.revisions, fileOrder: ws.fileOrder });
      ws.absorbTargets = absorbRes.targetMap || {};
      ctx.renderDiffPane();
      ctx.setCommandOutput(absorbRes.output, absorbRes.exitCode, absorbRes.announcement);
      return true;
    }
    if (cleaned === 'ord rebase' || cleaned.indexOf('ord rebase ') === 0) {
      var rebaseRes = executeRebasePreview({ ws: ws, rev: rev });
      ws.rebasePreview = rebaseRes.preview;
      ws.rangeDiffPreview = null;
      ctx.renderDagAndScrubber();
      ctx.setCommandOutput(rebaseRes.output, rebaseRes.exitCode, rebaseRes.announcement);
      return true;
    }
    if (cleaned === 'ord range-diff' || cleaned.indexOf('ord range-diff ') === 0) {
      var rangeRes = executeRangeDiff({ ws: ws, rev: rev });
      ws.rangeDiffPreview = rangeRes.preview;
      ws.rebasePreview = null;
      ctx.renderDagAndScrubber();
      ctx.setCommandOutput(rangeRes.output, rangeRes.exitCode, rangeRes.announcement);
      return true;
    }
    if ((cleaned === 'ord doctor' || cleaned.indexOf('ord doctor ') === 0) && global.OrdRepoDoctor) {
      var docRes = global.OrdRepoDoctor.runCommand(cleaned);
      ctx.setCommandOutput(docRes.output, docRes.exitCode, false);
      return true;
    }
    return false;
  }

  function bindGraphActionButtons(getWs, getRev, executeCommand) {
    var rebaseBtn = document.getElementById('btn-graph-rebase');
    var rangeDiffBtn = document.getElementById('btn-graph-range-diff');
    if (rebaseBtn) {
      rebaseBtn.addEventListener('click', function () {
        var ws = getWs();
        var rev = getRev();
        var destIdx = ws.selectedRevIndex + 1 < ws.revisions.length ? ws.selectedRevIndex + 1 : ws.selectedRevIndex - 1;
        var destRev = destIdx >= 0 ? ws.revisions[destIdx] : null;
        executeCommand(destRev ? ['ord', 'rebase', '-r', rev.changeId, '--destination', destRev.changeId, '--dry-run'].join(' ') : 'ord rebase');
      });
    }
    if (rangeDiffBtn) {
      rangeDiffBtn.addEventListener('click', function () {
        executeCommand(['ord', 'range-diff', '-r', getRev().changeId, '--stat'].join(' '));
      });
    }
  }

  global.OrdHunkSelection = {
    collectSelectableHunks: collectSelectableHunks,
    createHunkSelectControl: createHunkSelectControl,
    updatePatchBarSummary: updatePatchBarSummary,
    executePatchCommand: executePatchCommand,
    executeAbsorbDryRun: executeAbsorbDryRun,
    resolveAbsorbTarget: resolveAbsorbTarget,
    executeRebasePreview: executeRebasePreview,
    executeRangeDiff: executeRangeDiff,
    appendAbsorbTargetBadge: appendAbsorbTargetBadge,
    appendGraphPreviewEdge: appendGraphPreviewEdge,
    formatGraphTooltip: formatGraphTooltip,
    tryRunHistoryCommand: tryRunHistoryCommand,
    bindGraphActionButtons: bindGraphActionButtons
  };
})(window);
