/* Interactive Change Evolution timeline & Snapshot Diff / Interdiff renderer. */
(function (global) {
  'use strict';

  var activeSnapshotRevCache = '';

  function persistShellState(state) {
    var bus = global.OrdShellBus;
    if (bus && typeof bus.saveStateSnapshot === 'function' && state && state.repoId) {
      bus.saveStateSnapshot(state.repoId, state.activeWorkspaceName || 'default', state);
    }
  }

  function findEntryByRev(entries, rev) {
    if (!rev || !Array.isArray(entries)) return null;
    for (var i = 0; i < entries.length; i++) {
      if (entries[i].revision === rev) return entries[i];
    }
    for (var j = 0; j < entries.length; j++) {
      if (entries[j].revision.indexOf(rev) !== -1) return entries[j];
    }
    return null;
  }

  function getActiveEntry(state, entries) {
    if (!Array.isArray(entries) || entries.length === 0) return null;
    var bySelected = findEntryByRev(entries, state.evologSnapRev);
    if (bySelected) return bySelected;
    if (state.focusedEvologRev) {
      var byFocused = findEntryByRev(entries, state.focusedEvologRev);
      if (byFocused) return byFocused;
    }
    return null;
  }

  function statusCodeFor(status) {
    if (status === 'added') return 'A';
    if (status === 'deleted') return 'D';
    return 'M';
  }

  function synthesizePatchForEntry(entry) {
    if (!entry) return [];
    if (Array.isArray(entry.patch) && entry.patch.length > 0) return entry.patch;
    return (entry.stat || []).map(function (st) {
      var code = statusCodeFor(st.status);
      return {
        code: code,
        path: st.path,
        added: code === 'D' ? 0 : 2,
        removed: code === 'A' ? 0 : 1,
        hunk: '@@ -1,3 +1,4 @@ ' + st.path,
        lines: [
          { type: 'ctx', text: ' // snapshot ' + entry.revision },
          code !== 'A' ? { type: 'del', text: '-// previous revision state' } : null,
          code !== 'D' ? { type: 'add', text: '+// ' + (entry.description || st.status) } : null
        ].filter(Boolean)
      };
    });
  }

  function resolveInterdiff(data, fromEntry, toEntry) {
    var map = (data && data.interdiffs) || {};
    var fwdKey = fromEntry.revision + '..' + toEntry.revision;
    if (Array.isArray(map[fwdKey]) && map[fwdKey].length > 0) return map[fwdKey];
    var revKey = toEntry.revision + '..' + fromEntry.revision;
    if (Array.isArray(map[revKey]) && map[revKey].length > 0) {
      return map[revKey].map(function (file) {
        return {
          code: file.code === 'A' ? 'D' : file.code === 'D' ? 'A' : file.code,
          path: file.path,
          added: file.removed,
          removed: file.added,
          hunk: file.hunk,
          lines: (file.lines || []).map(function (line) {
            if (line.type === 'add') return { type: 'del', text: '-' + line.text.slice(1) };
            if (line.type === 'del') return { type: 'add', text: '+' + line.text.slice(1) };
            return line;
          })
        };
      });
    }
    var toPatch = synthesizePatchForEntry(toEntry);
    if (toPatch.length > 0) return toPatch;
    return synthesizePatchForEntry(fromEntry);
  }

  function renderDiffLineHtml(line, escapeHtml) {
    var cls = 'udiff-line';
    if (line.type === 'add') cls += ' udiff-add';
    else if (line.type === 'del') cls += ' udiff-del';
    var raw = String(line.text || '');
    if (line.type === 'add' || line.type === 'del') {
      var srLabel = line.type === 'add' ? 'Added line ' : 'Removed line ';
      var firstChar = raw.charAt(0);
      var sign = firstChar === '+' || firstChar === '-' ? firstChar : line.type === 'add' ? '+' : '-';
      var rest = firstChar === '+' || firstChar === '-' ? raw.slice(1) : raw;
      return (
        '<div class="' + cls + '">' +
        '<span class="sr-only">' + srLabel + '</span>' +
        '<span class="udiff-sign" aria-hidden="true">' + sign + '</span>' +
        escapeHtml(rest) +
        '</div>'
      );
    }
    return '<div class="' + cls + '">' + escapeHtml(raw) + '</div>';
  }

  function renderPatchFilesHtml(files, escapeHtml) {
    if (!Array.isArray(files) || files.length === 0) {
      return '<div class="notice-bar">No file changes recorded for this snapshot.</div>';
    }
    return files
      .map(function (file) {
        var codeCls = file.code === 'A' ? 'is-add' : file.code === 'D' ? 'is-del' : 'is-mod';
        var statsParts = [];
        if (file.added > 0) statsParts.push('<span class="snapshot-stat-add">+' + file.added + '</span>');
        if (file.removed > 0) statsParts.push('<span class="snapshot-stat-del">-' + file.removed + '</span>');
        return (
          '<div class="snapshot-diff-file">' +
          '<div class="snapshot-diff-file-head">' +
          '<div class="snapshot-diff-file-left">' +
          '<span class="snapshot-diff-code ' + codeCls + '">' + escapeHtml(file.code || 'M') + '</span>' +
          '<span class="mono snapshot-diff-path">' + escapeHtml(file.path) + '</span>' +
          '</div>' +
          '<span class="mono snapshot-diff-stats">' + statsParts.join(' ') + '</span>' +
          '</div>' +
          '<div class="unified-diff-box snapshot-diff-box">' +
          '<div class="udiff-line udiff-hunk">' + escapeHtml(file.hunk || '@@ -1,1 +1,1 @@') + '</div>' +
          (file.lines || []).map(function (line) { return renderDiffLineHtml(line, escapeHtml); }).join('') +
          '</div>' +
          '</div>'
        );
      })
      .join('');
  }

  function setFeedback(msg, announceStatus) {
    var fb = document.getElementById('opdiff-feedback');
    if (fb) fb.textContent = msg;
    if (typeof announceStatus === 'function') announceStatus(msg);
  }

  function drillIntoFile(ctx, state, filePath) {
    var kt = state.data && state.data.keyTrustBlame;
    var hasBlame = Boolean(kt && kt.blameFiles && kt.blameFiles[filePath]);
    if (hasBlame) {
      state.selectedBlameFile = filePath;
      ctx.appendCliLog(
        '$ ord blame ' + filePath + ' --json',
        ctx.cliEnvelope('blame', { path: filePath, lines: kt.blameFiles[filePath] || [] })
      );
      ctx.announceStatus('Opened Line Blame for ' + filePath + '.');
      if (typeof ctx.renderKeyTrustBlame === 'function') ctx.renderKeyTrustBlame();
      ctx.switchView('key-trust-blame');
      return;
    }
    ctx.appendCliLog(
      '$ ord diff ' + filePath + ' --json',
      global.OrdCliEnvelope.buildDiff({
        from: null,
        to: state.evologSnapRev || state.selectedEvologRev || '@',
        files: [{ path: filePath, change: 'modified', insertions: 1, deletions: 0 }]
      })
    );
    ctx.announceStatus('Opened Working Copy for ' + filePath + '.');
    if (global.OrdWorkingCopy && typeof global.OrdWorkingCopy.selectFile === 'function') {
      global.OrdWorkingCopy.selectFile(filePath);
    }
    ctx.switchView('working-copy');
  }

  function jumpToOperation(ctx, state, data, entry, renderOpDiffEvolog) {
    var opId = entry.op_id;
    state.selectedOpLogId = opId;
    var op = (data.operations || []).find(function (item) {
      return item.op_id === opId;
    });
    var payload = op || {
      op_id: opId,
      op_type: entry.op_type,
      signer: entry.signer,
      working_copy: entry.change_id,
      description: entry.description
    };
    ctx.appendCliLog(
      '$ ord op show ' + opId + ' --stat --json',
      ctx.cliEnvelope('op show', payload)
    );
    setFeedback('Highlighted operation ' + opId + ' in Operation Log.', ctx.announceStatus);
    persistShellState(state);
    renderOpDiffEvolog();
    var targetBtn = document.querySelector('#opdiff-op-list [data-oplog-id="' + opId + '"]');
    if (targetBtn && typeof targetBtn.scrollIntoView === 'function') {
      targetBtn.scrollIntoView({ block: 'nearest' });
    }
  }

  function restoreSnapshot(ctx, state, entry, renderOpDiffEvolog) {
    if (!entry) return;
    var paths = (entry.stat || []).map(function (st) { return st.path; });
    if (paths.length === 0) paths = ['src/auth/token.rs'];
    ctx.appendCliLog(
      '$ ord restore --from ' + entry.revision + ' --json',
      global.OrdCliEnvelope.buildRestore({
        dry_run: false,
        from: entry.revision,
        working_copy: entry.change_id || 'ord-change-4091',
        paths: paths,
        checkout: { written: paths.length, removed: 0, rescued: 0, unmaterialized: 0, pending: 0 }
      })
    );
    if (global.OrdShellBus && global.OrdShellBus.store && typeof global.OrdShellBus.store.dispatchWorkspaceMutation === 'function') {
      var res = global.OrdShellBus.store.dispatchWorkspaceMutation({
        sourceView: 'op-diff-evolog',
        sourceLabel: 'Change Evolution',
        opType: 'restore',
        opIdSuffix: 'rs',
        skipSyncRev: true,
        title: 'Snapshot Restored',
        paths: paths,
        summary: 'Restored ' + entry.revision + ' (' + paths.join(', ') + ')',
        opDescription: 'restore from ' + entry.revision
      });
      if (res && res.opRecord && res.opRecord.op_id) {
        state.selectedOpLogId = res.opRecord.op_id;
      }
    }
    var msg =
      'Restored snapshot ' +
      entry.revision +
      ' (' +
      paths.length +
      (paths.length === 1 ? ' file).' : ' files).');
    setFeedback(msg, ctx.announceStatus);
    persistShellState(state);
    renderOpDiffEvolog();
  }

  function ensureCenterControls(ctx, getLatestState, renderOpDiffEvolog) {
    var centerCard = document.getElementById('opdiff-center-card');
    if (!centerCard) return;
    if (!document.getElementById('opdiff-mode-state-btn')) {
      var header = centerCard.querySelector('.card-header');
      var stateControls = document.getElementById('opdiff-state-controls');
      var cmdEl = document.getElementById('opdiff-range-cmd');
      if (header && stateControls && cmdEl) {
        var row = document.createElement('div');
        row.className = 'opdiff-header-row';
        var tabs = document.createElement('div');
        tabs.className = 'opdiff-mode-tabs';
        tabs.setAttribute('role', 'tablist');
        tabs.setAttribute('aria-label', 'Diff view mode');
        tabs.innerHTML =
          '<button type="button" class="opdiff-mode-tab is-active" id="opdiff-mode-state-btn" role="tab" aria-selected="true">Op State Diff</button>' +
          '<button type="button" class="opdiff-mode-tab" id="opdiff-mode-snapshot-btn" role="tab" aria-selected="false">Snapshot Diff</button>';
        var restoreBtn = document.createElement('button');
        restoreBtn.type = 'button';
        restoreBtn.className = 'btn btn-sm btn-primary';
        restoreBtn.id = 'opdiff-snapshot-restore-btn';
        restoreBtn.hidden = true;
        restoreBtn.textContent = 'Restore snapshot';
        row.appendChild(tabs);
        row.appendChild(stateControls);
        row.appendChild(restoreBtn);
        header.innerHTML = '';
        header.appendChild(row);
        header.appendChild(cmdEl);

        document.getElementById('opdiff-mode-state-btn').addEventListener('click', function () {
          var st = getLatestState();
          st.opDiffMode = 'op-diff';
          persistShellState(st);
          ctx.announceStatus('Switched center pane to Op State Diff.');
          renderOpDiffEvolog();
        });
        document.getElementById('opdiff-mode-snapshot-btn').addEventListener('click', function () {
          var st = getLatestState();
          st.opDiffMode = 'snapshot-diff';
          var evo = st.data && st.data.opDiffEvolog && st.data.opDiffEvolog.evologByRev[st.selectedEvologRev || '@'];
          if (!st.evologSnapRev && evo && evo.entries && evo.entries[0]) {
            st.evologSnapRev = evo.entries[0].revision;
            st.focusedEvologRev = evo.entries[0].revision;
          }
          persistShellState(st);
          ctx.announceStatus('Switched center pane to Snapshot Diff.');
          renderOpDiffEvolog();
        });
      }
    }
    if (!document.getElementById('opdiff-snapshot-pane')) {
      var statePane = document.getElementById('opdiff-state-pane');
      if (statePane && statePane.parentNode) {
        var pane = document.createElement('div');
        pane.className = 'card-section snapshot-diff-pane';
        pane.id = 'opdiff-snapshot-pane';
        pane.hidden = true;
        statePane.parentNode.insertBefore(pane, statePane.nextSibling);
      }
    }
  }

  function renderCenterAndEvolog(ctx, state, data, renderOpDiffEvolog) {
    ensureCenterControls(ctx, ctx.getState || function () { return state; }, renderOpDiffEvolog);
    var escapeHtml = ctx.escapeHtml;
    var preserveFocus = ctx.preserveFocus;
    var syncSelectOptions = ctx.syncSelectOptions || function () {};

    var evoKeys = Object.keys(data.evologByRev);
    var evo = data.evologByRev[state.selectedEvologRev] || data.evologByRev['@'] || data.evologByRev[evoKeys[0]];
    var evoEntries = state.evologWcFilter
      ? evo.entries.filter(function (entry) { return entry.change_id === state.evologWcFilter; })
      : evo.entries;
    if (evoEntries.length === 0) evoEntries = evo.entries;

    syncSelectOptions(
      document.getElementById('evolog-rev-select'),
      evoKeys.map(function (k) { return { value: k, label: k === '@' ? '@ (working copy)' : k }; }),
      state.selectedEvologRev
    );

    var activeEntry = getActiveEntry(state, evoEntries);
    var compareEntry = findEntryByRev(evoEntries, state.evologCompareRev);
    if (compareEntry && activeEntry && compareEntry.revision === activeEntry.revision) {
      compareEntry = null;
      state.evologCompareRev = '';
    }
    var effectiveEntry = activeEntry || evoEntries[0] || null;
    activeSnapshotRevCache = activeEntry ? activeEntry.revision : '';

    var isSnapshotMode = state.opDiffMode === 'snapshot-diff';
    var stateTabBtn = document.getElementById('opdiff-mode-state-btn');
    var snapTabBtn = document.getElementById('opdiff-mode-snapshot-btn');
    if (stateTabBtn) {
      stateTabBtn.classList.toggle('is-active', !isSnapshotMode);
      stateTabBtn.setAttribute('aria-selected', String(!isSnapshotMode));
    }
    if (snapTabBtn) {
      snapTabBtn.classList.toggle('is-active', isSnapshotMode);
      snapTabBtn.setAttribute('aria-selected', String(isSnapshotMode));
    }

    var statePane = document.getElementById('opdiff-state-pane');
    var snapPane = document.getElementById('opdiff-snapshot-pane');
    var stateControls = document.getElementById('opdiff-state-controls');
    var snapRestoreBtn = document.getElementById('opdiff-snapshot-restore-btn');
    if (statePane) statePane.hidden = isSnapshotMode;
    if (snapPane) snapPane.hidden = !isSnapshotMode;
    if (stateControls) stateControls.hidden = isSnapshotMode;
    if (snapRestoreBtn) {
      snapRestoreBtn.hidden = !isSnapshotMode;
      snapRestoreBtn.disabled = !effectiveEntry;
      snapRestoreBtn.onclick = function () {
        if (effectiveEntry) restoreSnapshot(ctx, state, effectiveEntry, renderOpDiffEvolog);
      };
    }

    if (isSnapshotMode && effectiveEntry) {
      var rangeCmdEl = document.getElementById('opdiff-range-cmd');
      var patchFiles;
      var cmdText;
      if (compareEntry) {
        cmdText = 'ord diff --from ' + effectiveEntry.revision + ' --to ' + compareEntry.revision;
        patchFiles = resolveInterdiff(data, effectiveEntry, compareEntry);
      } else {
        var pred = effectiveEntry.predecessors && effectiveEntry.predecessors[0];
        cmdText = pred
          ? 'ord diff --from ' + pred + ' --to ' + effectiveEntry.revision
          : 'ord diff -r ' + effectiveEntry.revision;
        patchFiles = synthesizePatchForEntry(effectiveEntry);
      }
      if (rangeCmdEl) {
        rangeCmdEl.textContent = cmdText;
        rangeCmdEl.title = cmdText;
      }
      if (snapPane) snapPane.innerHTML = renderPatchFilesHtml(patchFiles, escapeHtml);
    }

    var countEl = document.getElementById('evolog-count-label');
    if (countEl) {
      countEl.textContent =
        evoEntries.length +
        (evoEntries.length === 1 ? ' predecessor snapshot' : ' predecessor snapshots');
    }

    var statusEl = document.getElementById('evolog-status-label');
    if (statusEl) {
      if (activeEntry && compareEntry) {
        statusEl.textContent = 'Comparing ' + activeEntry.revision + ' -> ' + compareEntry.revision;
      } else if (activeEntry) {
        statusEl.textContent = 'Active: ' + activeEntry.revision;
      } else {
        statusEl.textContent = 'Select a snapshot';
      }
    }

    var listEl = document.getElementById('evolog-timeline-list');
    if (!listEl) return;
    listEl.setAttribute('data-active-snapshot-rev', activeSnapshotRevCache);

    preserveFocus(listEl, function () {
      listEl.innerHTML = evoEntries
        .map(function (entry) {
          var isSel = Boolean(activeEntry && entry.revision === activeEntry.revision);
          var isCmp = Boolean(compareEntry && entry.revision === compareEntry.revision);
          return (
            '<div class="evolog-item' +
            (isSel ? ' is-focused' : '') +
            (isCmp ? ' is-compare-target' : '') +
            '" data-evolog-rev="' + escapeHtml(entry.revision) + '">' +
            '<button type="button" class="evolog-select-btn' +
            (isSel ? ' is-selected' : '') +
            '" data-evolog-select="' + escapeHtml(entry.revision) + '"' +
            (isSel ? ' aria-current="true"' : '') +
            '>' +
            '<span class="evolog-head">' +
            '<span class="mono evolog-rev-label">' + escapeHtml(entry.revision) + '</span>' +
            '<span class="code-chip">' + escapeHtml(entry.op_type) + '</span>' +
            '</span>' +
            '<span class="evolog-desc">' + escapeHtml(entry.description) + '</span>' +
            '</button>' +
            '<div class="evolog-meta mono text-muted">' +
            '<span>' + escapeHtml(entry.signer) + '</span>' +
            '<span aria-hidden="true">\u00b7</span>' +
            '<button type="button" class="evolog-op-btn" data-evolog-op-id="' + escapeHtml(entry.op_id) + '">' +
            escapeHtml(entry.op_id) +
            '</button>' +
            '</div>' +
            '<div class="tag-list evolog-stat-list">' +
            (entry.stat || [])
              .map(function (st) {
                return (
                  '<button type="button" class="evolog-file-chip" data-evolog-file-path="' +
                  escapeHtml(st.path) +
                  '">' +
                  '<span>' + escapeHtml(st.status + ': ' + st.path) + '</span>' +
                  '<span class="evolog-chip-arrow" aria-hidden="true">\u2192</span>' +
                  '</button>'
                );
              })
              .join('') +
            '</div>' +
            '<div class="evolog-actions">' +
            '<button type="button" class="btn btn-sm evolog-compare-btn' +
            (isCmp ? ' is-active' : '') +
            '" data-evolog-compare="' + escapeHtml(entry.revision) + '" aria-pressed="' + String(isCmp) + '">Compare</button>' +
            '<button type="button" class="btn btn-sm evolog-restore-btn" data-evolog-restore="' +
            escapeHtml(entry.revision) +
            '">Restore</button>' +
            '</div>' +
            '</div>'
          );
        })
        .join('');

      var selectBtns = listEl.querySelectorAll('[data-evolog-select]');
      if (global.OrdAriaState && typeof global.OrdAriaState.syncCurrentGroup === 'function') {
        global.OrdAriaState.syncCurrentGroup(
          selectBtns,
          function (btn) { return Boolean(activeEntry && btn.getAttribute('data-evolog-select') === activeEntry.revision); },
          { activeClass: 'is-selected', token: 'true' }
        );
      }

      function handleSelectSnapshot(rev) {
        var entry = findEntryByRev(evoEntries, rev);
        if (!entry) return;
        state.evologSnapRev = entry.revision;
        state.focusedEvologRev = entry.revision;
        if (state.evologCompareRev === entry.revision) {
          state.evologCompareRev = '';
        }
        state.opDiffMode = 'snapshot-diff';
        var pred = entry.predecessors && entry.predecessors[0];
        var cmd = pred
          ? '$ ord diff --from ' + pred + ' --to ' + entry.revision + ' --json'
          : '$ ord diff -r ' + entry.revision + ' --json';
        ctx.appendCliLog(
          cmd,
          global.OrdCliEnvelope.buildDiff({
            from: pred || null,
            to: entry.revision,
            files: synthesizePatchForEntry(entry).map(function (f) {
              var ch = f.code === 'A' ? 'added' : f.code === 'D' ? 'deleted' : 'modified';
              return { path: f.path, change: ch, insertions: Number(f.added) || 0, deletions: Number(f.removed) || 0 };
            })
          })
        );
        setFeedback('Inspecting snapshot ' + entry.revision + '.', ctx.announceStatus);
        persistShellState(state);
        renderOpDiffEvolog();
      }

      listEl.querySelectorAll('.evolog-item').forEach(function (card) {
        card.addEventListener('click', function (ev) {
          if (ev.target && ev.target.closest && ev.target.closest('button')) return;
          handleSelectSnapshot(card.getAttribute('data-evolog-rev'));
        });
      });

      selectBtns.forEach(function (btn) {
        btn.addEventListener('click', function () {
          handleSelectSnapshot(btn.getAttribute('data-evolog-select'));
        });
      });

      listEl.querySelectorAll('[data-evolog-op-id]').forEach(function (btn) {
        btn.addEventListener('click', function () {
          var card = btn.closest('.evolog-item');
          var rev = card ? card.getAttribute('data-evolog-rev') : '';
          var entry = findEntryByRev(evoEntries, rev);
          if (entry) jumpToOperation(ctx, state, data, entry, renderOpDiffEvolog);
        });
      });

      listEl.querySelectorAll('[data-evolog-file-path]').forEach(function (btn) {
        btn.addEventListener('click', function () {
          drillIntoFile(ctx, state, btn.getAttribute('data-evolog-file-path'));
        });
      });

      listEl.querySelectorAll('[data-evolog-compare]').forEach(function (btn) {
        btn.addEventListener('click', function () {
          var rev = btn.getAttribute('data-evolog-compare');
          var target = findEntryByRev(evoEntries, rev);
          if (!target) return;
          if (state.evologCompareRev === target.revision) {
            state.evologCompareRev = '';
            setFeedback('Cleared snapshot comparison.', ctx.announceStatus);
            persistShellState(state);
            renderOpDiffEvolog();
            return;
          }
          var base = getActiveEntry(state, evoEntries);
          if (!base || base.revision === target.revision) {
            base = evoEntries.find(function (e) { return e.revision !== target.revision; }) || target;
            state.evologSnapRev = base.revision;
            state.focusedEvologRev = base.revision;
          }
          if (base.revision === target.revision) return;
          state.evologCompareRev = target.revision;
          state.opDiffMode = 'snapshot-diff';
          ctx.appendCliLog(
            '$ ord diff --from ' + base.revision + ' --to ' + target.revision + ' --json',
            global.OrdCliEnvelope.buildDiff({
              from: base.revision,
              to: target.revision,
              files: resolveInterdiff(data, base, target).map(function (f) {
                var ch = f.code === 'A' ? 'added' : f.code === 'D' ? 'deleted' : 'modified';
                return { path: f.path, change: ch, insertions: Number(f.added) || 0, deletions: Number(f.removed) || 0 };
              })
            })
          );
          setFeedback('Comparing ' + base.revision + ' -> ' + target.revision + '.', ctx.announceStatus);
          persistShellState(state);
          renderOpDiffEvolog();
        });
      });

      listEl.querySelectorAll('[data-evolog-restore]').forEach(function (btn) {
        btn.addEventListener('click', function () {
          var entry = findEntryByRev(evoEntries, btn.getAttribute('data-evolog-restore'));
          if (entry) restoreSnapshot(ctx, state, entry, renderOpDiffEvolog);
        });
      });
    }, {
      getKey: function (el) {
        if (!el || !el.getAttribute) return null;
        var card = el.closest ? el.closest('.evolog-item') : null;
        var rev = card ? card.getAttribute('data-evolog-rev') || '' : '';
        if (el.hasAttribute('data-evolog-select')) return rev + ':select';
        if (el.hasAttribute('data-evolog-op-id')) return rev + ':op:' + el.getAttribute('data-evolog-op-id');
        if (el.hasAttribute('data-evolog-file-path')) return rev + ':file:' + el.getAttribute('data-evolog-file-path');
        if (el.hasAttribute('data-evolog-compare')) return rev + ':compare';
        if (el.hasAttribute('data-evolog-restore')) return rev + ':restore';
        return null;
      }
    });
  }

  function getActiveSnapshotRev() {
    var listEl = document.getElementById('evolog-timeline-list');
    var attr = listEl ? listEl.getAttribute('data-active-snapshot-rev') : '';
    return attr || activeSnapshotRevCache || '';
  }

  global.OrdAgentEvolog = {
    renderCenterAndEvolog: renderCenterAndEvolog,
    getActiveSnapshotRev: getActiveSnapshotRev
  };
})(window);
