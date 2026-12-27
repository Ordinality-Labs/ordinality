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

    var payload = {
      command: 'ord ' + verb + ' -p',
      revision: rev.id,
      selected_hunks: selectedList,
      remaining_modified_hunks: remainingList,
      lock_free_patch_select: true
    };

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
      output: summaryLine + '\n' + JSON.stringify(payload, null, 2),
      announcement: 'ord ' + verb + ' -p exited 0. ' + summaryLine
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

  global.OrdHunkSelection = {
    collectSelectableHunks: collectSelectableHunks,
    createHunkSelectControl: createHunkSelectControl,
    updatePatchBarSummary: updatePatchBarSummary,
    executePatchCommand: executePatchCommand
  };
})(window);
