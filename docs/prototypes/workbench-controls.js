/* Reactive controller for Workspace, Sparse Filter, Patch Shelf (stash/shelve),
 * and Bisect Mode controls inside the Ordinality Working Copy workbench.
 */
(function (global) {
  'use strict';

  function clone(obj) {
    return JSON.parse(JSON.stringify(obj));
  }

  function escapeAttrValue(value) {
    return String(value).replace(/\\/g, '\\\\').replace(/"/g, '\\"');
  }

  function preserveFocus(container, renderFn, options) {
    if (global.OrdFocusManager && typeof global.OrdFocusManager.preserveFocus === 'function') {
      return global.OrdFocusManager.preserveFocus(container, renderFn, options);
    }
    if (typeof renderFn === 'function') {
      renderFn();
    }
    return null;
  }

  function escapeRegex(str) {
    return String(str).replace(/[.+?^${}()|[\]\\]/g, '\\$&');
  }

  function globToRegex(pattern) {
    var normalized = String(pattern || '').trim().replace(/^\/+/, '');
    if (!normalized) return null;
    if (normalized.indexOf('*') === -1) {
      var trimmed = normalized.replace(/\/+$/, '');
      return new RegExp('^' + escapeRegex(trimmed) + '(?:/|$)');
    }
    var reStr = normalized
      .split('**')
      .map(function (part) {
        return part.split('*').map(escapeRegex).join('[^/]*');
      })
      .join('.*');
    return new RegExp('^' + reStr + '$');
  }

  function matchesSparse(ws, filePath) {
    var sparse = ws && ws.sparse;
    if (!sparse || !sparse.enabled || !Array.isArray(sparse.patterns) || sparse.patterns.length === 0) {
      return true;
    }
    return sparse.patterns.some(function (pat) {
      var rx = globToRegex(pat);
      return rx ? rx.test(filePath) : true;
    });
  }

  function getActiveWorkspaceEntry(ws) {
    var list = (ws && ws.workspaces) || [];
    return (
      list.find(function (w) {
        return w.name === ws.activeWorkspaceName;
      }) ||
      list[0] || { name: 'default', root: '/workspace/repo', rev: '#4091', stale: false, isDefault: true }
    );
  }

  function getBisectNodeState(ws, revId) {
    var b = ws && ws.bisect;
    if (!b || !b.active) return null;
    if (b.good.indexOf(revId) !== -1) return 'good';
    if (b.bad.indexOf(revId) !== -1) return 'bad';
    if (b.skipped.indexOf(revId) !== -1) return 'skip';
    if (b.midpointId === revId) return 'midpoint';
    return null;
  }

  function resolveBisectDotStyle(bisectState) {
    if (bisectState === 'good') {
      return { fill: 'var(--ok-tint, #F0FDF4)', stroke: 'var(--ok, #166534)', dashed: false };
    }
    if (bisectState === 'bad') {
      return { fill: 'var(--del-bg, #FEF2F2)', stroke: 'var(--reverted-dot-stroke, #DC2626)', dashed: false };
    }
    if (bisectState === 'skip') {
      return { fill: 'var(--warn-tint, #FFF7ED)', stroke: 'var(--warn, #802A00)', dashed: true };
    }
    return null;
  }

  function appendBisectNodeBadge(g, nodeX, bisectState, createSvgElement) {
    if (bisectState !== 'good' && bisectState !== 'bad' && bisectState !== 'skip') return;
    var pillBg =
      bisectState === 'good'
        ? 'var(--ok-tint, #F0FDF4)'
        : bisectState === 'bad'
          ? 'var(--del-bg, #FEF2F2)'
          : 'var(--warn-tint, #FFF7ED)';
    var pillStroke =
      bisectState === 'good'
        ? 'var(--ok-border, #BBF7D0)'
        : bisectState === 'bad'
          ? '#FECACA'
          : 'var(--warn-border, #FDBA74)';
    var pillFg =
      bisectState === 'good'
        ? 'var(--ok, #166534)'
        : bisectState === 'bad'
          ? 'var(--del-fg, #991B1B)'
          : 'var(--warn, #802A00)';
    g.appendChild(
      createSvgElement('rect', {
        x: nodeX - 24,
        y: 88,
        width: 48,
        height: 18,
        rx: 2,
        fill: pillBg,
        stroke: pillStroke,
        'stroke-width': 1,
        'aria-hidden': 'true',
      })
    );
    var pillText = createSvgElement('text', {
      class: 'dag-bisect-badge-text',
      x: nodeX,
      y: 100,
      'text-anchor': 'middle',
      fill: pillFg,
      'aria-hidden': 'true',
    });
    pillText.textContent = bisectState.toUpperCase();
    g.appendChild(pillText);
  }

  function mountControlMarkup() {
    var wsPopover = document.getElementById('workspace-popover');
    if (wsPopover && !wsPopover.firstElementChild) {
      wsPopover.innerHTML =
        '<div class="workspace-popover-head"><span class="section-heading">Workspaces</span><button type="button" class="wb-ctrl-btn" id="workspace-close-btn">Close</button></div>' +
        '<div class="workspace-root-readout" id="workspace-root-readout">root: /workspace/app-repo</div>' +
        '<ul class="workspace-list" id="workspace-list" aria-label="Linked workspaces"></ul>' +
        '<form class="workspace-add-form" id="workspace-add-form"><label class="sr-only" for="workspace-add-name">New workspace name</label><input type="text" class="workspace-text-input" id="workspace-add-name" placeholder="new-wt" value="review-2"><button type="submit" class="wb-ctrl-btn" id="workspace-add-btn">Add</button></form>' +
        '<div class="workspace-footer-actions" role="group" aria-label="Workspace maintenance commands">' +
        '<button type="button" class="wb-ctrl-btn" data-ws-cmd="ord workspace list">List</button>' +
        '<button type="button" class="wb-ctrl-btn" data-ws-cmd="ord workspace root">Root</button>' +
        '<button type="button" class="wb-ctrl-btn" data-ws-cmd="ord workspace prune">Prune</button>' +
        '<button type="button" class="wb-ctrl-btn" data-ws-cmd="ord workspace update-stale">Update Stale</button>' +
        '<button type="button" class="wb-ctrl-btn" data-ws-cmd="ord init --strict">Init</button>' +
        '</div>';
    }
    var sparseEditor = document.getElementById('sparse-editor-panel');
    if (sparseEditor && !sparseEditor.firstElementChild) {
      sparseEditor.innerHTML =
        '<div class="sparse-editor-row"><label class="sr-only" for="sparse-pattern-input">Sparse path pattern</label><input type="text" class="workspace-text-input" id="sparse-pattern-input" value="src/auth/**" placeholder="e.g. src/auth/**"></div>' +
        '<div class="sparse-editor-actions" role="group" aria-label="Sparse checkout commands">' +
        '<button type="button" class="wb-ctrl-btn" id="sparse-init-btn">Init</button>' +
        '<button type="button" class="wb-ctrl-btn" id="sparse-set-btn">Set</button>' +
        '<button type="button" class="wb-ctrl-btn" id="sparse-add-btn">Add</button>' +
        '<button type="button" class="wb-ctrl-btn" id="sparse-list-btn">List</button>' +
        '<button type="button" class="wb-ctrl-btn" id="sparse-disable-btn">Disable</button>' +
        '</div>';
    }
    var shelfSection = document.getElementById('patch-shelf-section');
    if (shelfSection && !shelfSection.firstElementChild) {
      shelfSection.innerHTML =
        '<div class="patch-shelf-header">' +
        '<button type="button" class="patch-shelf-toggle" id="patch-shelf-toggle" aria-expanded="true" aria-controls="patch-shelf-body"><span id="patch-shelf-title">PATCH SHELF (2)</span></button>' +
        '<div class="patch-shelf-header-actions"><button type="button" class="wb-link-btn" id="patch-shelf-list-btn" title="List stashes and shelves">List</button><button type="button" class="wb-link-btn" id="patch-shelf-clear-btn" title="Clear signed stashes">Clear</button></div>' +
        '</div>' +
        '<div class="patch-shelf-body" id="patch-shelf-body"><ul class="patch-shelf-list" id="patch-shelf-list" aria-label="Patch shelf entries"></ul></div>';
    }
    var bisectControls = document.getElementById('bisect-controls');
    if (bisectControls && !bisectControls.firstElementChild) {
      bisectControls.innerHTML =
        '<button type="button" class="wb-ctrl-btn" id="bisect-start-btn" data-bisect-action="start">Start</button>' +
        '<button type="button" class="wb-ctrl-btn" id="bisect-good-btn" data-bisect-action="good">Good</button>' +
        '<button type="button" class="wb-ctrl-btn" id="bisect-bad-btn" data-bisect-action="bad">Bad</button>' +
        '<button type="button" class="wb-ctrl-btn" id="bisect-skip-btn" data-bisect-action="skip">Skip</button>' +
        '<button type="button" class="wb-ctrl-btn" id="bisect-run-btn" data-bisect-action="run">Run</button>' +
        '<button type="button" class="wb-ctrl-btn" id="bisect-status-btn" data-bisect-action="status">Status</button>' +
        '<button type="button" class="wb-ctrl-btn" id="bisect-reset-btn" data-bisect-action="reset">Reset</button>' +
        '<span class="bisect-status-text" id="bisect-status-text">ord bisect status</span>';
    }
  }

  function create(host) {
    mountControlMarkup();
    var expandedShelfId = null;
    var uiState = {
      workspaceOpen: false,
      sparseEditorOpen: false,
      shelfExpanded: true,
    };

    var els = {
      wsBtn: document.getElementById('workspace-selector'),
      wsLabel: document.getElementById('workspace-selector-label'),
      wsPopover: document.getElementById('workspace-popover'),
      wsCloseBtn: document.getElementById('workspace-close-btn'),
      wsRootReadout: document.getElementById('workspace-root-readout'),
      wsList: document.getElementById('workspace-list'),
      wsAddForm: document.getElementById('workspace-add-form'),
      wsAddInput: document.getElementById('workspace-add-name'),
      sparseSummary: document.getElementById('sparse-summary-text'),
      sparseFilteredCount: document.getElementById('sparse-filtered-count'),
      sparseEditToggle: document.getElementById('sparse-edit-toggle'),
      sparseEditorPanel: document.getElementById('sparse-editor-panel'),
      sparsePatternInput: document.getElementById('sparse-pattern-input'),
      sparseInitBtn: document.getElementById('sparse-init-btn'),
      sparseSetBtn: document.getElementById('sparse-set-btn'),
      sparseAddBtn: document.getElementById('sparse-add-btn'),
      sparseListBtn: document.getElementById('sparse-list-btn'),
      sparseDisableBtn: document.getElementById('sparse-disable-btn'),
      shelfToggle: document.getElementById('patch-shelf-toggle'),
      shelfTitle: document.getElementById('patch-shelf-title'),
      shelfBody: document.getElementById('patch-shelf-body'),
      shelfList: document.getElementById('patch-shelf-list'),
      shelfListBtn: document.getElementById('patch-shelf-list-btn'),
      shelfClearBtn: document.getElementById('patch-shelf-clear-btn'),
      bisectToggle: document.getElementById('bisect-mode-toggle'),
      bisectControls: document.getElementById('bisect-controls'),
      bisectStatusText: document.getElementById('bisect-status-text'),
    };

    function initRepoWorkspaceState(raw) {
      var workspaces = clone(
        raw.workspaces || [
          { name: 'default', root: '/workspace/repo', rev: '#4091', stale: false, isDefault: true },
        ]
      );
      var sparse = clone(raw.sparse || { enabled: false, cone: false, patterns: [] });
      var patchShelf = clone(raw.patchShelf || []);
      var bisect = clone(
        raw.bisect || { active: false, good: [], bad: [], skipped: [], midpointId: null, stepsLeft: 0, culpritId: null }
      );
      return {
        workspaces: workspaces,
        activeWorkspaceName: raw.activeWorkspaceName || 'default',
        sparse: sparse,
        patchShelf: patchShelf,
        bisect: bisect,
        nextStashSeq: 1,
      };
    }

    function setWorkspacePopoverOpen(open, restoreFocus) {
      uiState.workspaceOpen = Boolean(open);
      if (els.wsPopover) els.wsPopover.hidden = !uiState.workspaceOpen;
      if (els.wsBtn) els.wsBtn.setAttribute('aria-expanded', String(uiState.workspaceOpen));
      if (global.OrdAriaState) {
        if (uiState.workspaceOpen && typeof global.OrdAriaState.pushOverlay === 'function') {
          global.OrdAriaState.pushOverlay({
            id: 'workspace-popover',
            panel: els.wsPopover,
            returnFocusEl: els.wsBtn,
            restoreFocus: 'always',
            isOpen: function () {
              return uiState.workspaceOpen;
            },
            close: function () {
              setWorkspacePopoverOpen(false, false);
            },
          });
        } else if (!uiState.workspaceOpen && typeof global.OrdAriaState.removeOverlay === 'function') {
          global.OrdAriaState.removeOverlay('workspace-popover');
        }
      }
      if (!uiState.workspaceOpen && restoreFocus && els.wsBtn) {
        if (
          !global.OrdFocusManager ||
          typeof global.OrdFocusManager.moveFocusSafely !== 'function' ||
          !global.OrdFocusManager.moveFocusSafely([els.wsBtn])
        ) {
          els.wsBtn.focus();
        }
      }
    }

    function renderWorkspaceSelector(renderOpts) {
      var ws = host.getActiveWorkspace();
      if (!ws) return;
      var opts = renderOpts || {};
      var activeEntry = getActiveWorkspaceEntry(ws);
      if (els.wsLabel) {
        els.wsLabel.textContent = 'ws: ' + activeEntry.name;
      }
      if (els.wsRootReadout) {
        els.wsRootReadout.textContent = 'root: ' + activeEntry.root;
      }
      if (!els.wsList) return;
      var activeEl = document.activeElement;
      var focusedIndex = -1;
      if (activeEl && els.wsList.contains(activeEl)) {
        var activeRow = typeof activeEl.closest === 'function' ? activeEl.closest('.workspace-item') : null;
        if (activeRow) {
          var currentRows = Array.prototype.slice.call(els.wsList.querySelectorAll('.workspace-item'));
          focusedIndex = currentRows.indexOf(activeRow);
        }
      }
      preserveFocus(
        els.wsList,
        function () {
          els.wsList.innerHTML = '';
          (ws.workspaces || []).forEach(function (item) {
            var li = document.createElement('li');
            li.className = 'workspace-item' + (item.name === ws.activeWorkspaceName ? ' is-active' : '');
            li.dataset.workspaceName = item.name;

            var switchBtn = document.createElement('button');
            switchBtn.type = 'button';
            switchBtn.className = 'workspace-switch-btn';
            switchBtn.textContent = item.name + ' (' + item.rev + ')';
            switchBtn.setAttribute('data-workspace-name', item.name);
            switchBtn.setAttribute('data-workspace-action', 'switch');
            switchBtn.setAttribute('aria-pressed', item.name === ws.activeWorkspaceName ? 'true' : 'false');
            switchBtn.addEventListener('click', function () {
              if (typeof host.switchWorkspace === 'function') {
                host.switchWorkspace(item.name, { runRootCmd: true });
              } else {
                ws.activeWorkspaceName = item.name;
                renderWorkspaceSelector();
                host.executeCommand('ord workspace root ' + item.name);
              }
            });
            li.appendChild(switchBtn);

            if (item.stale) {
              var badge = document.createElement('span');
              badge.className = 'workspace-stale-badge';
              badge.textContent = 'STALE';
              li.appendChild(badge);
            }

            if (!item.isDefault) {
              var actions = document.createElement('div');
              actions.className = 'workspace-item-actions';

              var renameBtn = document.createElement('button');
              renameBtn.type = 'button';
              renameBtn.className = 'wb-link-btn';
              renameBtn.textContent = 'Rename';
              renameBtn.setAttribute('data-workspace-name', item.name);
              renameBtn.setAttribute('data-workspace-action', 'rename');
              renameBtn.setAttribute('aria-label', 'Rename workspace ' + item.name);
              renameBtn.addEventListener('click', function () {
                var nextName = item.name.indexOf('-renamed') === -1 ? item.name + '-renamed' : item.name + '-2';
                host.executeCommand('ord workspace rename ' + item.name + ' ' + nextName);
              });

              var forgetBtn = document.createElement('button');
              forgetBtn.type = 'button';
              forgetBtn.className = 'wb-link-btn';
              forgetBtn.textContent = 'Forget';
              forgetBtn.setAttribute('data-workspace-name', item.name);
              forgetBtn.setAttribute('data-workspace-action', 'forget');
              forgetBtn.setAttribute('aria-label', 'Forget workspace ' + item.name);
              forgetBtn.addEventListener('click', function () {
                host.executeCommand('ord workspace forget ' + item.name);
              });

              var removeBtn = document.createElement('button');
              removeBtn.type = 'button';
              removeBtn.className = 'wb-link-btn';
              removeBtn.textContent = 'Remove';
              removeBtn.setAttribute('data-workspace-name', item.name);
              removeBtn.setAttribute('data-workspace-action', 'remove');
              removeBtn.setAttribute('aria-label', 'Remove workspace ' + item.name);
              removeBtn.addEventListener('click', function () {
                host.executeCommand('ord workspace remove ' + item.name);
              });

              actions.appendChild(renameBtn);
              actions.appendChild(forgetBtn);
              actions.appendChild(removeBtn);
              li.appendChild(actions);
            }
            els.wsList.appendChild(li);
          });
        },
        {
          resolveFallback: function (container, snapshot) {
            var candidates = [];
            var snapAttrs = (snapshot && snapshot.attrs) || {};
            if (opts.renamedFrom && opts.renamedTo && snapAttrs['data-workspace-name'] === opts.renamedFrom) {
              var newNameEsc = escapeAttrValue(opts.renamedTo);
              if (snapAttrs['data-workspace-action']) {
                candidates.push(
                  container.querySelector(
                    '[data-workspace-name="' +
                      newNameEsc +
                      '"][data-workspace-action="' +
                      escapeAttrValue(snapAttrs['data-workspace-action']) +
                      '"]'
                  )
                );
              }
              candidates.push(container.querySelector('.workspace-switch-btn[data-workspace-name="' + newNameEsc + '"]'));
            }
            var remainingBtns = Array.prototype.slice.call(container.querySelectorAll('.workspace-switch-btn'));
            if (remainingBtns.length > 0) {
              var targetIdx = focusedIndex >= 0 ? Math.min(focusedIndex, remainingBtns.length - 1) : 0;
              candidates.push(remainingBtns[targetIdx]);
              if (targetIdx > 0) {
                candidates.push(remainingBtns[targetIdx - 1]);
              }
              candidates.push(remainingBtns[0]);
            }
            if (els.wsAddInput) {
              candidates.push(els.wsAddInput);
            }
            if (els.wsCloseBtn) {
              candidates.push(els.wsCloseBtn);
            }
            if (els.wsBtn) {
              candidates.push(els.wsBtn);
            }
            return candidates;
          },
        }
      );
    }

    function renderSparseStrip() {
      var ws = host.getActiveWorkspace();
      if (!ws) return;
      var sparse = ws.sparse || { enabled: false, patterns: [] };
      var filteredCount = 0;
      (ws.fileOrder || []).forEach(function (filePath) {
        if (!matchesSparse(ws, filePath)) filteredCount += 1;
      });
      if (els.sparseSummary) {
        els.sparseSummary.textContent =
          sparse.enabled && sparse.patterns.length > 0
            ? 'SPARSE: ' + sparse.patterns.join(', ')
            : 'SPARSE: full tree';
      }
      if (els.sparseFilteredCount) {
        els.sparseFilteredCount.textContent =
          sparse.enabled && filteredCount > 0 ? filteredCount + ' filtered' : 'all visible';
      }
      if (els.sparsePatternInput && sparse.patterns.length > 0 && document.activeElement !== els.sparsePatternInput) {
        els.sparsePatternInput.value = sparse.patterns[0];
      }
      if (els.sparseEditorPanel) {
        els.sparseEditorPanel.hidden = !uiState.sparseEditorOpen;
      }
      if (els.sparseEditToggle) {
        els.sparseEditToggle.setAttribute('aria-expanded', String(uiState.sparseEditorOpen));
      }
    }

    function renderPatchShelf() {
      var ws = host.getActiveWorkspace();
      if (!ws) return;
      if (global.OrdWorkbenchControlCmds) global.OrdWorkbenchControlCmds.reindexStashes(ws);
      var items = ws.patchShelf || [];
      if (els.shelfTitle) {
        els.shelfTitle.textContent = 'PATCH SHELF (' + items.length + ')';
      }
      if (els.shelfBody) {
        els.shelfBody.hidden = !uiState.shelfExpanded;
      }
      if (els.shelfToggle) {
        els.shelfToggle.setAttribute('aria-expanded', String(uiState.shelfExpanded));
      }
      if (!els.shelfList) return;
      if (els.shelfList.dataset.ssrShelf === String(items.length) && expandedShelfId === null) {
        var ssrItems = els.shelfList.querySelectorAll('.patch-shelf-item[data-shelf-id]');
        var ssrMatch = ssrItems.length === items.length && items.every(function (entry, idx) {
          return ssrItems[idx] && ssrItems[idx].getAttribute('data-shelf-id') === entry.id;
        });
        if (ssrMatch) {
          delete els.shelfList.dataset.ssrShelf;
          items.forEach(function (entry, idx) {
            var li = ssrItems[idx];
            var labelBtn = li.querySelector('[data-shelf-control="toggle"]');
            if (labelBtn) {
              labelBtn.addEventListener('click', function () {
                expandedShelfId = expandedShelfId === entry.id ? null : entry.id;
                renderPatchShelf();
                var showCmd = entry.kind === 'stash' ? 'ord stash show ' + entry.ref : 'ord shelve show ' + entry.name;
                host.executeCommand(showCmd);
              });
            }
            if (entry.kind === 'stash') {
              var applyBtn = li.querySelector('[data-shelf-control="quick-apply"]');
              if (applyBtn) {
                applyBtn.addEventListener('click', function () {
                  host.executeCommand('ord stash apply ' + entry.ref);
                });
              }
              var popBtn = li.querySelector('[data-shelf-control="quick-pop"]');
              if (popBtn) {
                popBtn.addEventListener('click', function () {
                  host.executeCommand('ord stash pop ' + entry.ref);
                });
              }
            } else {
              var showBtn = li.querySelector('[data-shelf-control="quick-show"]');
              if (showBtn) {
                showBtn.addEventListener('click', function () {
                  expandedShelfId = entry.id;
                  renderPatchShelf();
                  host.executeCommand('ord shelve show ' + entry.name);
                });
              }
            }
          });
          return;
        }
      }
      var activeEl = document.activeElement;
      var focusedIndex = -1;
      if (activeEl && els.shelfList.contains(activeEl)) {
        var activeRow = typeof activeEl.closest === 'function' ? activeEl.closest('.patch-shelf-item') : null;
        if (activeRow) {
          var currentRows = Array.prototype.slice.call(els.shelfList.querySelectorAll('.patch-shelf-item'));
          focusedIndex = currentRows.indexOf(activeRow);
        }
      }
      preserveFocus(
        els.shelfList,
        function () {
          els.shelfList.innerHTML = '';

          if (items.length === 0) {
            var emptyLi = document.createElement('li');
            emptyLi.className = 'patch-shelf-empty';
            emptyLi.textContent = 'No stashed or shelved patches.';
            els.shelfList.appendChild(emptyLi);
            return;
          }

          items.forEach(function (entry) {
            var li = document.createElement('li');
            li.className = 'patch-shelf-item';
            li.dataset.shelfId = entry.id;
            li.dataset.shelfKind = entry.kind;

            var row = document.createElement('div');
            row.className = 'patch-shelf-row';

            var labelBtn = document.createElement('button');
            labelBtn.type = 'button';
            labelBtn.className = 'patch-shelf-name-btn';
            labelBtn.textContent = entry.kind === 'stash' ? entry.ref + ' ' + entry.name : entry.ref;
            labelBtn.setAttribute('data-shelf-id', entry.id);
            labelBtn.setAttribute('data-shelf-control', 'toggle');
            labelBtn.setAttribute('aria-expanded', String(expandedShelfId === entry.id));
            labelBtn.addEventListener('click', function () {
              expandedShelfId = expandedShelfId === entry.id ? null : entry.id;
              renderPatchShelf();
              var showCmd = entry.kind === 'stash' ? 'ord stash show ' + entry.ref : 'ord shelve show ' + entry.name;
              host.executeCommand(showCmd);
            });
            row.appendChild(labelBtn);

            var quick = document.createElement('div');
            quick.className = 'patch-shelf-quick-actions';
            if (entry.kind === 'stash') {
              var applyBtn = document.createElement('button');
              applyBtn.type = 'button';
              applyBtn.className = 'wb-link-btn';
              applyBtn.textContent = 'Apply';
              applyBtn.setAttribute('data-shelf-id', entry.id);
              applyBtn.setAttribute('data-shelf-control', 'quick-apply');
              applyBtn.addEventListener('click', function () {
                host.executeCommand('ord stash apply ' + entry.ref);
              });
              var popBtn = document.createElement('button');
              popBtn.type = 'button';
              popBtn.className = 'wb-link-btn';
              popBtn.textContent = 'Pop';
              popBtn.setAttribute('data-shelf-id', entry.id);
              popBtn.setAttribute('data-shelf-control', 'quick-pop');
              popBtn.addEventListener('click', function () {
                host.executeCommand('ord stash pop ' + entry.ref);
              });
              quick.appendChild(applyBtn);
              quick.appendChild(popBtn);
            } else {
              var showBtn = document.createElement('button');
              showBtn.type = 'button';
              showBtn.className = 'wb-link-btn';
              showBtn.textContent = 'Show';
              showBtn.setAttribute('data-shelf-id', entry.id);
              showBtn.setAttribute('data-shelf-control', 'quick-show');
              showBtn.addEventListener('click', function () {
                expandedShelfId = entry.id;
                renderPatchShelf();
                host.executeCommand('ord shelve show ' + entry.name);
              });
              quick.appendChild(showBtn);
            }
            row.appendChild(quick);
            li.appendChild(row);

            if (expandedShelfId === entry.id) {
              var detail = document.createElement('div');
              detail.className = 'patch-shelf-detail-actions';
              var prefix = entry.kind === 'stash' ? 'ord stash ' : 'ord shelve ';
              var target = entry.kind === 'stash' ? entry.ref : entry.name;
              ['apply', 'pop', 'show', 'drop'].forEach(function (verb) {
                var actBtn = document.createElement('button');
                actBtn.type = 'button';
                actBtn.className = 'wb-ctrl-btn';
                actBtn.textContent = verb.charAt(0).toUpperCase() + verb.slice(1);
                actBtn.dataset.shelfAction = verb;
                actBtn.setAttribute('data-shelf-id', entry.id);
                actBtn.setAttribute('data-shelf-control', 'detail-' + verb);
                actBtn.addEventListener('click', function () {
                  host.executeCommand(prefix + verb + ' ' + target);
                });
                detail.appendChild(actBtn);
              });
              li.appendChild(detail);
            }

            els.shelfList.appendChild(li);
          });
        },
        {
          resolveFallback: function (container) {
            var remainingBtns = Array.prototype.slice.call(container.querySelectorAll('.patch-shelf-name-btn'));
            var candidates = [];
            if (remainingBtns.length > 0) {
              var targetIdx = focusedIndex >= 0 ? Math.min(focusedIndex, remainingBtns.length - 1) : 0;
              candidates.push(remainingBtns[targetIdx]);
              if (targetIdx > 0) {
                candidates.push(remainingBtns[targetIdx - 1]);
              }
              candidates.push(remainingBtns[0]);
            }
            if (els.shelfToggle) {
              candidates.push(els.shelfToggle);
            }
            return candidates;
          },
        }
      );
    }

    function renderBisectBar() {
      var ws = host.getActiveWorkspace();
      if (!ws) return;
      var b = ws.bisect || { active: false };
      if (els.bisectToggle) {
        els.bisectToggle.textContent = b.active ? 'Bisect Mode: ON' : 'Bisect Mode: OFF';
        els.bisectToggle.classList.toggle('is-active', Boolean(b.active));
        els.bisectToggle.setAttribute('aria-pressed', String(Boolean(b.active)));
      }
      if (els.bisectControls) {
        els.bisectControls.hidden = !b.active;
      }
      if (els.bisectStatusText && b.active) {
        var statusCmd = 'ord bisect status';
        if (b.culpritId) {
          els.bisectStatusText.textContent = [statusCmd, 'culprit ' + b.culpritId].join(' · ');
        } else {
          var stepLabel = b.stepsLeft === 1 ? '1 step left' : b.stepsLeft + ' steps left';
          els.bisectStatusText.textContent = [statusCmd, stepLabel].join(' · ');
        }
      }
    }

    function renderAll() {
      renderWorkspaceSelector(); renderSparseStrip(); renderPatchShelf(); renderBisectBar();
      if (global.HOME_WORKBENCH_FIXTURES && typeof global.HOME_WORKBENCH_FIXTURES.mountLazyBranchesHistoryShell === 'function') global.HOME_WORKBENCH_FIXTURES.mountLazyBranchesHistoryShell(host);
      else if (global.OrdBranchesHistory && typeof global.OrdBranchesHistory.mountWorkingCopyControls === 'function') global.OrdBranchesHistory.mountWorkingCopyControls(host);
    }

    function executeControlCommand(cleaned) {
      if (!global.OrdWorkbenchControlCmds) return false;
      return global.OrdWorkbenchControlCmds.dispatch(
        host,
        {
          renderWorkspaceSelector: renderWorkspaceSelector,
          renderSparseStrip: renderSparseStrip,
          renderPatchShelf: renderPatchShelf,
          renderBisectBar: renderBisectBar,
          clearExpandedShelf: function (id) {
            if (!id || expandedShelfId === id) expandedShelfId = null;
          },
        },
        cleaned
      );
    }

    function bindEvents() {
      if (els.wsBtn) {
        els.wsBtn.addEventListener('click', function () {
          setWorkspacePopoverOpen(!uiState.workspaceOpen, false);
        });
      }
      if (els.wsCloseBtn) {
        els.wsCloseBtn.addEventListener('click', function () {
          setWorkspacePopoverOpen(false, true);
        });
      }
      if (els.wsAddForm) {
        els.wsAddForm.addEventListener('submit', function (e) {
          e.preventDefault();
          var rawName = (els.wsAddInput && els.wsAddInput.value ? els.wsAddInput.value : 'review-2').trim().replace(/\s+/g, '-');
          if (!rawName) return;
          host.executeCommand('ord workspace add ../app-repo-' + rawName + ' --name ' + rawName);
        });
      }
      document.querySelectorAll('[data-ws-cmd]').forEach(function (btn) {
        btn.addEventListener('click', function () {
          host.executeCommand(btn.getAttribute('data-ws-cmd') || '');
        });
      });
      document.addEventListener('ord:overlay-close', function (e) {
        if (e.detail && e.detail.id === 'mobile-nav-drawer' && uiState.workspaceOpen) {
          setWorkspacePopoverOpen(false, false);
        }
      });
      document.addEventListener('click', function (e) {
        if (!uiState.workspaceOpen) return;
        var path = typeof e.composedPath === 'function' ? e.composedPath() : null;
        if (els.wsPopover && (els.wsPopover.contains(e.target) || (path && path.indexOf(els.wsPopover) !== -1))) return;
        if (els.wsBtn && (els.wsBtn.contains(e.target) || (path && path.indexOf(els.wsBtn) !== -1))) return;
        setWorkspacePopoverOpen(false, false);
      });

      if (els.sparseEditToggle) {
        els.sparseEditToggle.addEventListener('click', function () {
          uiState.sparseEditorOpen = !uiState.sparseEditorOpen;
          renderSparseStrip();
        });
      }
      if (els.sparseInitBtn) {
        els.sparseInitBtn.addEventListener('click', function () {
          host.executeCommand('ord git sparse init --no-cone');
        });
      }
      if (els.sparseSetBtn) {
        els.sparseSetBtn.addEventListener('click', function () {
          var pat = (els.sparsePatternInput && els.sparsePatternInput.value.trim()) || 'src/auth/**';
          host.executeCommand('ord git sparse set --no-cone ' + pat);
        });
      }
      if (els.sparseAddBtn) {
        els.sparseAddBtn.addEventListener('click', function () {
          var pat = (els.sparsePatternInput && els.sparsePatternInput.value.trim()) || 'Cargo.toml';
          host.executeCommand('ord git sparse add ' + pat);
        });
      }
      if (els.sparseListBtn) {
        els.sparseListBtn.addEventListener('click', function () {
          host.executeCommand('ord git sparse list');
        });
      }
      if (els.sparseDisableBtn) {
        els.sparseDisableBtn.addEventListener('click', function () {
          host.executeCommand('ord git sparse disable');
        });
      }

      if (els.shelfToggle) {
        els.shelfToggle.addEventListener('click', function () {
          uiState.shelfExpanded = !uiState.shelfExpanded;
          renderPatchShelf();
        });
      }
      if (els.shelfListBtn) {
        els.shelfListBtn.addEventListener('click', function () {
          host.executeCommand('ord stash list');
        });
      }
      if (els.shelfClearBtn) {
        els.shelfClearBtn.addEventListener('click', function () {
          host.executeCommand('ord stash clear');
        });
      }

      if (els.bisectToggle) {
        els.bisectToggle.addEventListener('click', function () {
          var ws = host.getActiveWorkspace();
          if (ws.bisect && ws.bisect.active) {
            host.executeCommand('ord bisect reset');
          } else {
            var revs = ws.revisions || [];
            var firstId = revs[0] ? revs[0].id : '#4089';
            var lastId = revs[revs.length - 1] ? revs[revs.length - 1].id : '#4092';
            host.executeCommand('ord bisect start --good ' + firstId + ' --bad ' + lastId);
          }
        });
      }
      var BISECT_ACTION_CMDS = {
        good: 'ord bisect good',
        bad: 'ord bisect bad',
        skip: 'ord bisect skip',
        run: 'ord bisect run -- cargo test',
        status: 'ord bisect status',
        reset: 'ord bisect reset',
      };
      document.querySelectorAll('[data-bisect-action]').forEach(function (btn) {
        btn.addEventListener('click', function () {
          var action = btn.getAttribute('data-bisect-action');
          var ws = host.getActiveWorkspace();
          var revs = ws.revisions || [];
          if (action === 'start') {
            var firstId = revs[0] ? revs[0].id : '#4089';
            var lastId = revs[revs.length - 1] ? revs[revs.length - 1].id : '#4092';
            host.executeCommand('ord bisect start --good ' + firstId + ' --bad ' + lastId);
          } else if (action && BISECT_ACTION_CMDS[action]) {
            host.executeCommand(BISECT_ACTION_CMDS[action]);
          }
        });
      });
    }

    bindEvents();

    function computeWcFingerprint(ws) {
      return JSON.stringify({
        revisions: ws.revisions,
        sparse: ws.sparse,
        patchShelf: ws.patchShelf,
        bisect: ws.bisect,
        workspaces: ws.workspaces
      });
    }

    function reportWcDirty(repoId, ws) {
      if (!ws) return;
      var wsName = ws.activeWorkspaceName || 'default';
      if (!ws.workspaceBaselines || !ws.workspaceBaselines[wsName]) return;
      var dirty = computeWcFingerprint(ws) !== ws.workspaceBaselines[wsName] ? 1 : 0;
      if (global.OrdShellBus && typeof global.OrdShellBus.setWorkingCopyDirty === 'function') {
        global.OrdShellBus.setWorkingCopyDirty(repoId, wsName, dirty);
      } else if (dirty > 0 && global.OrdWorkbenchLoader) {
        global.OrdWorkbenchLoader.loadChunk('shell-state-cache').then(function () {
          if (global.OrdShellBus && typeof global.OrdShellBus.setWorkingCopyDirty === 'function') {
            global.OrdShellBus.setWorkingCopyDirty(repoId, wsName, dirty);
          }
        }).catch(function () {});
      }
    }

    function switchRepoWorkspace(ws, targetName, buildFreshFn) {
      var targetEntry = (ws.workspaces || []).find(function (w) { return w.name === targetName; });
      if (!targetEntry) return null;
      var prevName = ws.activeWorkspaceName || 'default';
      if (!ws.workspaceStates) ws.workspaceStates = Object.create(null);
      if (!ws.workspaceBaselines) ws.workspaceBaselines = Object.create(null);
      ws.workspaceStates[prevName] = clone({
        revisions: ws.revisions,
        selectedRevIndex: ws.selectedRevIndex,
        selectedFile: ws.selectedFile,
        nextSnapshotNumber: ws.nextSnapshotNumber,
        sparse: ws.sparse,
        patchShelf: ws.patchShelf,
        bisect: ws.bisect,
        absorbTargets: ws.absorbTargets,
        rebasePreview: ws.rebasePreview,
        rangeDiffPreview: ws.rangeDiffPreview, patchUndoStack: ws.patchUndoStack || []
      });
      ws.activeWorkspaceName = targetEntry.name;
      var cached = ws.workspaceStates[targetEntry.name];
      if (cached) {
        Object.assign(ws, clone(cached));
      } else {
        var fresh = buildFreshFn();
        ws.revisions = fresh.revisions;
        ws.sparse = fresh.sparse;
        ws.patchShelf = fresh.patchShelf;
        ws.bisect = fresh.bisect;
        ws.nextSnapshotNumber = fresh.nextSnapshotNumber;
        ws.absorbTargets = {};
        ws.rebasePreview = null;
        ws.rangeDiffPreview = null; ws.patchUndoStack = [];
        var targetRevClean = String(targetEntry.rev || '').replace(/^#/, '');
        var revIdx = ws.revisions.findIndex(function (r) { return r.id.replace(/^#/, '') === targetRevClean; });
        ws.selectedRevIndex = revIdx !== -1 ? revIdx : fresh.selectedRevIndex;
        ws.selectedFile = (ws.revisions[ws.selectedRevIndex] && ws.revisions[ws.selectedRevIndex].defaultFile) || ws.fileOrder[0] || '';
      }
      return { prevName: prevName, targetEntry: targetEntry, isFirstVisit: !cached };
    }

    function emitWorkspaceChanged(repoId, ws, rev, prevWsName) {
      if (typeof CustomEvent !== 'function') return;
      var activeEntry = (ws.workspaces || []).find(function (w) { return w.name === ws.activeWorkspaceName; }) || {};
      document.dispatchEvent(new CustomEvent('ord:workspace-changed', {
        detail: {
          repoId: repoId,
          workspaceName: ws.activeWorkspaceName || 'default',
          prevWorkspaceName: prevWsName || ws.activeWorkspaceName || 'default',
          revId: rev.id.replace(/^#/, ''),
          revIndex: ws.selectedRevIndex,
          root: activeEntry.root || '',
          stale: Boolean(activeEntry.stale)
        }
      }));
    }

    return {
      initRepoWorkspaceState: initRepoWorkspaceState,
      matchesSparse: matchesSparse,
      getBisectNodeState: getBisectNodeState,
      resolveBisectDotStyle: resolveBisectDotStyle,
      appendBisectNodeBadge: appendBisectNodeBadge,
      computeWcFingerprint: computeWcFingerprint,
      reportWcDirty: reportWcDirty,
      switchRepoWorkspace: switchRepoWorkspace,
      emitWorkspaceChanged: emitWorkspaceChanged,
      renderAll: renderAll,
      executeControlCommand: executeControlCommand,
    };
  }

  global.OrdWorkbenchControls = { create: create };
})(window);
