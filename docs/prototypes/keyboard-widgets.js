/* Shared zero-dependency keyboard widget helper for Ordinality prototypes.
 * Implements WCAG 2.2 SC 2.1.1 (Keyboard), SC 2.1.2 (No Keyboard Trap),
 * SC 2.4.7 (Focus Visible), and SC 4.1.2 (Name, Role, Value) for:
 *   - Selectable table rows with roving tabindex, aria-selected, and focus restoration
 *   - ARIA tablists with roving tabindex and ArrowLeft/ArrowRight/Home/End wrap-around
 *   - Keyboard-focusable scrollable regions (tabindex="0", role="region", aria-label)
 */
(function (global) {
  'use strict';

  var INTERACTIVE_DESCENDANT_SELECTOR =
    'button, a[href], input, select, textarea, [contenteditable="true"]';
  var TABLE_STATE_KEY = '__ordSelectableTableState';
  var TABLIST_STATE_KEY = '__ordTablistState';

  function toArray(nodeList) {
    return Array.prototype.slice.call(nodeList || []);
  }

  function isInsideInteractiveDescendant(target, container) {
    if (!target || typeof target.closest !== 'function') {
      return false;
    }
    var interactive = target.closest(INTERACTIVE_DESCENDANT_SELECTOR);
    return Boolean(interactive && interactive !== container && container.contains(interactive));
  }

  function announceSelection(message) {
    if (!message) {
      return;
    }
    if (
      global.OrdLiveAnnouncer &&
      typeof global.OrdLiveAnnouncer.announceStatus === 'function'
    ) {
      global.OrdLiveAnnouncer.announceStatus(message);
    }
  }

  function getRowIdFromOptions(row, options) {
    if (!row) {
      return null;
    }
    if (options && typeof options.getRowId === 'function') {
      return options.getRowId(row);
    }
    var attr = (options && options.rowIdAttr) || 'data-row-id';
    return row.getAttribute(attr);
  }

  function syncSelectableTableRows(tbody, options) {
    var rows = toArray(tbody.querySelectorAll('tr'));
    if (rows.length === 0) {
      return rows;
    }

    var selectedId = options && options.selectedId != null ? String(options.selectedId) : null;
    var activeIndex = -1;

    rows.forEach(function (row, idx) {
      var rowId = getRowIdFromOptions(row, options);
      var isSelected = selectedId !== null && rowId !== null && String(rowId) === selectedId;
      row.setAttribute('aria-selected', String(isSelected));
      if (isSelected && activeIndex === -1) {
        activeIndex = idx;
      }
    });

    if (activeIndex === -1) {
      activeIndex = 0;
    }

    rows.forEach(function (row, idx) {
      row.setAttribute('tabindex', idx === activeIndex ? '0' : '-1');
    });

    return rows;
  }

  function moveRowFocus(rows, targetIndex) {
    if (rows.length === 0) {
      return;
    }
    var clamped = Math.max(0, Math.min(targetIndex, rows.length - 1));
    rows.forEach(function (row, idx) {
      row.setAttribute('tabindex', idx === clamped ? '0' : '-1');
    });
    rows[clamped].focus();
  }

  /**
   * Bind roving-tabindex keyboard and click selection to a <tbody> whose
   * innerHTML may be replaced on re-render. Safe to call on every render.
   */
  function bindSelectableTable(tbody, options) {
    if (!tbody) {
      return null;
    }
    var opts = options || {};
    var state = tbody[TABLE_STATE_KEY];

    if (!state) {
      state = {
        options: opts,
        pendingFocusId: null,
      };
      tbody[TABLE_STATE_KEY] = state;

      tbody.addEventListener('click', function (e) {
        var currentOpts = state.options;
        if (isInsideInteractiveDescendant(e.target, tbody)) {
          return;
        }
        var row = e.target && typeof e.target.closest === 'function' ? e.target.closest('tr') : null;
        if (!row || !tbody.contains(row)) {
          return;
        }
        var rowId = getRowIdFromOptions(row, currentOpts);
        if (rowId === null || typeof currentOpts.onSelect !== 'function') {
          return;
        }
        currentOpts.onSelect(rowId, row);
        if (typeof currentOpts.getAnnouncement === 'function') {
          announceSelection(currentOpts.getAnnouncement(rowId, row));
        }
      });

      tbody.addEventListener('keydown', function (e) {
        var currentOpts = state.options;
        if (isInsideInteractiveDescendant(e.target, tbody)) {
          return;
        }
        var row = e.target && typeof e.target.closest === 'function' ? e.target.closest('tr') : null;
        if (!row || !tbody.contains(row)) {
          return;
        }
        var rows = toArray(tbody.querySelectorAll('tr'));
        var idx = rows.indexOf(row);
        if (idx === -1) {
          return;
        }

        if (e.key === 'ArrowDown') {
          e.preventDefault();
          moveRowFocus(rows, idx + 1);
          return;
        }
        if (e.key === 'ArrowUp') {
          e.preventDefault();
          moveRowFocus(rows, idx - 1);
          return;
        }
        if (e.key === 'Home') {
          e.preventDefault();
          moveRowFocus(rows, 0);
          return;
        }
        if (e.key === 'End') {
          e.preventDefault();
          moveRowFocus(rows, rows.length - 1);
          return;
        }
        if (e.key === 'Enter' || e.key === ' ' || e.key === 'Spacebar') {
          e.preventDefault();
          var rowId = getRowIdFromOptions(row, currentOpts);
          if (rowId === null || typeof currentOpts.onSelect !== 'function') {
            return;
          }
          state.pendingFocusId = String(rowId);
          currentOpts.onSelect(rowId, row);
          if (typeof currentOpts.getAnnouncement === 'function') {
            announceSelection(currentOpts.getAnnouncement(rowId, row));
          }
          /* If onSelect did not synchronously re-render tbody, clear stale pending focus */
          if (state.pendingFocusId !== null && tbody.contains(row)) {
            state.pendingFocusId = null;
          }
        }
      });
    } else {
      state.options = opts;
    }

    var rows = syncSelectableTableRows(tbody, opts);

    if (state.pendingFocusId !== null) {
      var targetId = state.pendingFocusId;
      state.pendingFocusId = null;
      var match = rows.find(function (row) {
        var id = getRowIdFromOptions(row, opts);
        return id !== null && String(id) === targetId;
      });
      if (match) {
        match.focus();
      }
    }

    return {
      sync: function (selectedId) {
        state.options = Object.assign({}, state.options, { selectedId: selectedId });
        syncSelectableTableRows(tbody, state.options);
      },
    };
  }

  function getTabIdFromOptions(tab, options) {
    if (!tab) {
      return null;
    }
    if (options && typeof options.getTabId === 'function') {
      return options.getTabId(tab);
    }
    return tab.getAttribute('data-tab') || tab.id || null;
  }

  function getTabsInTablist(tablist) {
    return toArray(tablist.querySelectorAll('[role="tab"]')).filter(function (tab) {
      return !tab.disabled && tab.getAttribute('aria-disabled') !== 'true';
    });
  }

  function syncTablistState(tablist, activeId, options) {
    var tabs = getTabsInTablist(tablist);
    if (tabs.length === 0) {
      return tabs;
    }

    var activeIndex = -1;
    if (activeId != null) {
      var target = String(activeId);
      tabs.forEach(function (tab, idx) {
        var id = getTabIdFromOptions(tab, options);
        if (id !== null && String(id) === target && activeIndex === -1) {
          activeIndex = idx;
        }
      });
    } else {
      tabs.forEach(function (tab, idx) {
        if (tab.getAttribute('aria-selected') === 'true' && activeIndex === -1) {
          activeIndex = idx;
        }
      });
    }

    if (activeIndex === -1) {
      activeIndex = 0;
    }

    tabs.forEach(function (tab, idx) {
      var isActive = idx === activeIndex;
      tab.setAttribute('aria-selected', String(isActive));
      tab.setAttribute('tabindex', isActive ? '0' : '-1');
    });

    return tabs;
  }

  /**
   * Bind roving-tabindex and ArrowLeft/ArrowRight/Home/End wrap-around
   * keyboard navigation to a role="tablist" container.
   */
  function bindTablist(tablist, options) {
    if (!tablist) {
      return null;
    }
    var opts = options || {};
    var state = tablist[TABLIST_STATE_KEY];

    if (!state) {
      state = { options: opts };
      tablist[TABLIST_STATE_KEY] = state;

      tablist.addEventListener('click', function (e) {
        var currentOpts = state.options;
        var tab =
          e.target && typeof e.target.closest === 'function'
            ? e.target.closest('[role="tab"]')
            : null;
        if (!tab || !tablist.contains(tab) || tab.disabled) {
          return;
        }
        var tabId = getTabIdFromOptions(tab, currentOpts);
        syncTablistState(tablist, tabId, currentOpts);
        if (typeof currentOpts.onSelect === 'function') {
          currentOpts.onSelect(tabId, tab);
        }
      });

      tablist.addEventListener('keydown', function (e) {
        var currentOpts = state.options;
        var tab =
          e.target && typeof e.target.closest === 'function'
            ? e.target.closest('[role="tab"]')
            : null;
        if (!tab || !tablist.contains(tab)) {
          return;
        }
        var tabs = getTabsInTablist(tablist);
        var idx = tabs.indexOf(tab);
        if (idx === -1) {
          return;
        }

        var nextIdx = -1;
        if (e.key === 'ArrowRight') {
          nextIdx = (idx + 1) % tabs.length;
        } else if (e.key === 'ArrowLeft') {
          nextIdx = (idx - 1 + tabs.length) % tabs.length;
        } else if (e.key === 'Home') {
          nextIdx = 0;
        } else if (e.key === 'End') {
          nextIdx = tabs.length - 1;
        } else {
          return;
        }

        e.preventDefault();
        var nextTab = tabs[nextIdx];
        var nextId = getTabIdFromOptions(nextTab, currentOpts);
        syncTablistState(tablist, nextId, currentOpts);
        nextTab.focus();
        if (typeof currentOpts.onSelect === 'function') {
          currentOpts.onSelect(nextId, nextTab);
        }
      });
    } else {
      state.options = opts;
    }

    syncTablistState(tablist, opts.activeId, opts);

    return {
      sync: function (activeId) {
        syncTablistState(tablist, activeId, state.options);
      },
    };
  }

  /**
   * Make an overflowing scroll container keyboard-focusable with a named
   * ARIA landmark region (WCAG 2.2 SC 2.1.1, SC 4.1.2, Technique ARIA11).
   */
  function enhanceScrollRegion(element, label) {
    if (!element) {
      return null;
    }
    element.setAttribute('tabindex', '0');
    element.setAttribute('role', 'region');
    var cleanLabel = label == null ? '' : String(label).replace(/\s+/g, ' ').trim();
    if (cleanLabel) {
      element.setAttribute('aria-label', cleanLabel);
    } else if (!element.getAttribute('aria-label')) {
      element.setAttribute('aria-label', 'Scrollable content');
    }
    return element;
  }

  global.OrdKeyboardWidgets = {
    bindSelectableTable: bindSelectableTable,
    bindTablist: bindTablist,
    enhanceScrollRegion: enhanceScrollRegion,
  };
})(window);

(function (global) {
  'use strict';

  function writeClipboardText(text) {
    if (global.OrdCliDrawer && typeof global.OrdCliDrawer.writeClipboardText === 'function') {
      return global.OrdCliDrawer.writeClipboardText(text);
    }
    if (!navigator.clipboard || typeof navigator.clipboard.writeText !== 'function') {
      return Promise.reject(new Error('Clipboard API unavailable'));
    }
    try {
      return Promise.resolve(navigator.clipboard.writeText(text));
    } catch (err) {
      return Promise.reject(err);
    }
  }

  function resolveCopyTriggerButton(triggerBtn) {
    var target = null;
    try {
      if (typeof triggerBtn === 'function') {
        target = triggerBtn();
      } else if (typeof triggerBtn === 'string') {
        target = document.querySelector(triggerBtn);
      } else if (triggerBtn && typeof triggerBtn === 'object') {
        target = triggerBtn;
      }
    } catch (_err) {
      return null;
    }
    return target && target.isConnected ? target : null;
  }

  function flashCopyButton(btn, nextLabel, durationMs) {
    if (global.OrdCliDrawer && typeof global.OrdCliDrawer.flashCopyButton === 'function') {
      return global.OrdCliDrawer.flashCopyButton(btn, nextLabel, durationMs);
    }
    if (!btn || !btn.isConnected) return;
    if (!btn.hasAttribute('data-copy-orig-label')) {
      btn.setAttribute('data-copy-orig-label', btn.textContent || '');
    }
    var orig = btn.getAttribute('data-copy-orig-label') || '';
    if (btn._ordCopyResetTimer) {
      global.clearTimeout(btn._ordCopyResetTimer);
    }
    btn.textContent = nextLabel;
    btn._ordCopyResetTimer = global.setTimeout(function () {
      btn._ordCopyResetTimer = null;
      if (btn.isConnected) btn.textContent = orig;
    }, durationMs || 1200);
  }

  function announceAlertMessage(msg, announceFn) {
    if (typeof announceFn === 'function') {
      announceFn(msg);
    } else if (global.OrdAppBridge && typeof global.OrdAppBridge.announceAlert === 'function') {
      global.OrdAppBridge.announceAlert(msg);
    } else if (global.OrdLiveAnnouncer && typeof global.OrdLiveAnnouncer.announceAlert === 'function') {
      global.OrdLiveAnnouncer.announceAlert(msg);
    }
  }

  function clearChunkLoadError(chunkName) {
    var selector = chunkName
      ? '.chunk-load-error[data-chunk-error="' + chunkName + '"]'
      : '.chunk-load-error';
    document.querySelectorAll(selector).forEach(function (el) {
      if (el.parentNode) el.parentNode.removeChild(el);
    });
  }

  function showChunkLoadError(options) {
    var opts = options || {};
    var chunkName = String(opts.chunkName || 'workbench');
    var label = String(opts.label || chunkName);
    var container = typeof opts.container === 'function' ? opts.container() : (opts.container || document.getElementById('main-content'));
    var onRetry = typeof opts.onRetry === 'function' ? opts.onRetry : null;
    var msg = 'Failed to load ' + label + ' (' + chunkName + '). Check your connection and retry.';

    clearChunkLoadError(chunkName);
    announceAlertMessage(msg, opts.announceAlert);

    if (!container) return null;
    var banner = document.createElement('div');
    banner.className = 'notice-bar chunk-load-error';
    banner.setAttribute('role', 'alert');
    banner.setAttribute('data-chunk-error', chunkName);

    var textEl = document.createElement('span');
    textEl.className = 'chunk-load-error-msg';
    textEl.textContent = msg;
    banner.appendChild(textEl);

    if (onRetry) {
      var retryBtn = document.createElement('button');
      retryBtn.type = 'button';
      retryBtn.className = 'btn btn-sm btn-primary chunk-load-retry-btn';
      retryBtn.setAttribute('data-chunk-retry', chunkName);
      retryBtn.textContent = 'Retry';
      retryBtn.addEventListener('click', function () {
        retryBtn.disabled = true;
        retryBtn.textContent = 'Retrying...';
        clearChunkLoadError(chunkName);
        onRetry();
      });
      banner.appendChild(retryBtn);
    }

    container.insertBefore(banner, container.firstChild);
    return banner;
  }

  function getCliChunkErrorContainer() {
    var drawerEl = document.getElementById('cli-drawer');
    if (drawerEl && drawerEl.classList.contains('is-open')) {
      return document.getElementById('cli-log-entries') || drawerEl;
    }
    return document.getElementById('main-content');
  }

  function loadChunkWithRecovery(chunkOrChunks, options) {
    var opts = options || {};
    var loader = global.OrdWorkbenchLoader;
    if (!loader) return Promise.resolve();
    var chunks = Array.isArray(chunkOrChunks) ? chunkOrChunks.filter(Boolean) : (chunkOrChunks ? [chunkOrChunks] : []);
    var styles = Array.isArray(opts.styles) ? opts.styles.filter(Boolean) : [];
    var errorKey = opts.errorKey || (chunks.length ? chunks[chunks.length - 1] : (styles[0] || 'chunk'));
    var tasks = [];
    chunks.forEach(function (c) { tasks.push(loader.loadChunk(c)); });
    styles.forEach(function (s) {
      if (typeof loader.loadStyle === 'function') tasks.push(loader.loadStyle(s));
    });
    if (!tasks.length) {
      clearChunkLoadError(errorKey);
      if (typeof opts.onLoaded === 'function') opts.onLoaded();
      return Promise.resolve();
    }
    return Promise.all(tasks).then(
      function () {
        clearChunkLoadError(errorKey);
        if (typeof opts.onLoaded === 'function') opts.onLoaded();
      },
      function () {
        if (typeof opts.isStale === 'function' && opts.isStale()) return;
        if (typeof opts.onError === 'function') opts.onError();
        showChunkLoadError({
          container: opts.container || document.getElementById('main-content'),
          chunkName: errorKey,
          label: opts.label || errorKey,
          onRetry: opts.onRetry,
          announceAlert: opts.announceAlert
        });
      }
    );
  }

  function wireDoctorBootstrap(toggleDoctorBtn) {
    if (!toggleDoctorBtn || global.OrdRepoDoctor || !global.OrdWorkbenchLoader) return;
    if (toggleDoctorBtn.getAttribute('data-doctor-bootstrap-bound') === 'true') return;
    toggleDoctorBtn.setAttribute('data-doctor-bootstrap-bound', 'true');
    var loadAndOpenDoctor = function () {
      if (global.OrdRepoDoctor) {
        toggleDoctorBtn.removeEventListener('click', handleDoctorBootstrapClick);
        return;
      }
      if (toggleDoctorBtn.getAttribute('data-doctor-loading') === 'true') return;
      toggleDoctorBtn.setAttribute('data-doctor-loading', 'true');
      var tasks = [
        global.OrdWorkbenchLoader.loadChunk('command-router'),
        global.OrdWorkbenchLoader.loadChunk('workbench-controls-cmds')
      ];
      if (typeof global.OrdWorkbenchLoader.loadStyle === 'function') {
        tasks.push(global.OrdWorkbenchLoader.loadStyle('pr-workbench'));
      }
      Promise.all(tasks).then(function () {
        toggleDoctorBtn.removeAttribute('data-doctor-loading');
        toggleDoctorBtn.removeEventListener('click', handleDoctorBootstrapClick);
        clearChunkLoadError('workbench-controls-cmds');
        if (global.OrdRepoDoctor && typeof global.OrdRepoDoctor.setOpen === 'function') {
          global.OrdRepoDoctor.setOpen(true);
        }
      }).catch(function () {
        toggleDoctorBtn.removeAttribute('data-doctor-loading');
        var doctorDrawer = document.getElementById('repo-doctor-drawer');
        if (doctorDrawer) {
          doctorDrawer.classList.add('is-open');
          toggleDoctorBtn.setAttribute('aria-expanded', 'true');
          document.documentElement.classList.add('doctor-drawer-open');
        }
        showChunkLoadError({
          container: doctorDrawer || document.getElementById('main-content'),
          chunkName: 'workbench-controls-cmds',
          label: 'Repo Doctor diagnostics',
          onRetry: loadAndOpenDoctor
        });
      });
    };
    var handleDoctorBootstrapClick = function () {
      if (global.OrdRepoDoctor) {
        toggleDoctorBtn.removeEventListener('click', handleDoctorBootstrapClick);
        return;
      }
      var doctorDrawer = document.getElementById('repo-doctor-drawer');
      if (doctorDrawer && doctorDrawer.classList.contains('is-open') && doctorDrawer.querySelector('.chunk-load-error')) {
        doctorDrawer.classList.remove('is-open');
        toggleDoctorBtn.setAttribute('aria-expanded', 'false');
        document.documentElement.classList.remove('doctor-drawer-open');
        return;
      }
      loadAndOpenDoctor();
    };
    toggleDoctorBtn.addEventListener('click', handleDoctorBootstrapClick);
  }

  var pendingCommandAdapters = [];
  function registerCommandAdapter(name, adapter) {
    if (!name || !adapter) return;
    if (global.OrdCommandRouter && typeof global.OrdCommandRouter.registerAdapter === 'function') {
      var resolved = typeof adapter === 'function' ? adapter(global.OrdCommandRouter) : adapter;
      if (resolved) global.OrdCommandRouter.registerAdapter(name, resolved);
      return;
    }
    pendingCommandAdapters.push({ name: name, adapter: adapter });
  }
  function flushCommandAdapters(router) {
    var target = router || global.OrdCommandRouter;
    if (!target || typeof target.registerAdapter !== 'function') return;
    while (pendingCommandAdapters.length > 0) {
      var item = pendingCommandAdapters.shift();
      var resolved = typeof item.adapter === 'function' ? item.adapter(target) : item.adapter;
      if (resolved) target.registerAdapter(item.name, resolved);
    }
  }
  function withShellStateCache(shellBus, fn) {
    if (shellBus && (!shellBus.saveStateSnapshot || !shellBus.clearRepoCache) && global.OrdWorkbenchLoader) {
      loadChunkWithRecovery('shell-state-cache', { label: 'workspace state cache', onLoaded: fn, onRetry: fn });
      return;
    }
    fn();
  }
  function reportDirtyWithCache(shellBus, repoId, wsName, dirty) {
    if (shellBus && typeof shellBus.setWorkingCopyDirty === 'function') {
      shellBus.setWorkingCopyDirty(repoId, wsName, dirty);
    } else if (dirty > 0 && global.OrdWorkbenchLoader) {
      global.OrdWorkbenchLoader.loadChunk('shell-state-cache').then(function () {
        if (shellBus && typeof shellBus.setWorkingCopyDirty === 'function') shellBus.setWorkingCopyDirty(repoId, wsName, dirty);
      }).catch(function () {});
    }
  }
  function prependCoreLazyChunks(chunks, shellBus) {
    var out = (chunks || []).slice();
    if (!global.OrdWorkbenchLoader) return out;
    if (!global.OrdFocusManager && out.indexOf('focus-manager') === -1) out.unshift('focus-manager');
    if ((!shellBus || !shellBus.saveStateSnapshot) && out.indexOf('shell-state-cache') === -1) out.unshift('shell-state-cache');
    if (!global.OrdCommandRouter && out.indexOf('command-router') === -1) out.unshift('command-router');
    return out;
  }
  function dispatchOrLoadCommand(rawCmd, dispatchOpts, retryFn, announceAlert) {
    if (global.OrdCommandRouter && typeof global.OrdCommandRouter.dispatch === 'function') {
      return { dispatched: true, result: global.OrdCommandRouter.dispatch(rawCmd, dispatchOpts) };
    }
    if (!global.OrdWorkbenchLoader) return { dispatched: false };
    loadChunkWithRecovery('command-router', {
      errorKey: 'command-router',
      container: getCliChunkErrorContainer,
      label: 'CLI command router',
      onLoaded: function () {
        if (global.OrdCommandRouter && typeof global.OrdCommandRouter.dispatch === 'function') {
          global.OrdCommandRouter.dispatch(rawCmd, dispatchOpts);
        }
      },
      onRetry: retryFn,
      announceAlert: announceAlert
    });
    return { dispatched: true, result: null };
  }
  function warmFocusManagerOnKeydown() {
    if (global.OrdWorkbenchLoader && !global.OrdFocusManager) {
      document.addEventListener('keydown', function () {
        if (!global.OrdFocusManager) global.OrdWorkbenchLoader.loadChunk('focus-manager').catch(function () {});
      }, { once: true });
    }
  }
  function hydrateSsrFileTree(fileTreeList, rev, selectedFile, fileOrder, onEntry, onSelectFile) {
    if (!fileTreeList || fileTreeList.dataset.ssrRev !== rev.id || fileTreeList.dataset.ssrFile !== selectedFile) return -1;
    var ssrRows = fileTreeList.querySelectorAll('li.file-row[data-file]');
    if (ssrRows.length !== fileOrder.length) return -1;
    delete fileTreeList.dataset.ssrRev;
    delete fileTreeList.dataset.ssrFile;
    var modifiedCount = 0;
    fileOrder.forEach(function (filePath, idx) {
      var entry = rev.files[filePath];
      if (!entry) return;
      if (onEntry(entry)) modifiedCount += 1;
      var li = ssrRows[idx];
      var selectBtn = li && li.querySelector('.file-select-btn');
      if (selectBtn) selectBtn.addEventListener('click', function () { onSelectFile(filePath); });
      if (li) li.addEventListener('click', function (e) { if (!e.target || !e.target.closest('button')) onSelectFile(filePath); });
    });
    return modifiedCount;
  }
  function hydrateSsrPatchShelf(shelfList, items, expandedShelfId, handlers) {
    if (!shelfList || shelfList.dataset.ssrShelf !== String(items.length) || expandedShelfId !== null) return false;
    var ssrItems = shelfList.querySelectorAll('.patch-shelf-item[data-shelf-id]');
    var ssrMatch = ssrItems.length === items.length && items.every(function (entry, idx) {
      return ssrItems[idx] && ssrItems[idx].getAttribute('data-shelf-id') === entry.id;
    });
    if (!ssrMatch) return false;
    delete shelfList.dataset.ssrShelf;
    items.forEach(function (entry, idx) {
      var li = ssrItems[idx];
      var labelBtn = li.querySelector('[data-shelf-control="toggle"]');
      if (labelBtn) labelBtn.addEventListener('click', function () { handlers.onToggle(entry); });
      if (entry.kind === 'stash') {
        var applyBtn = li.querySelector('[data-shelf-control="quick-apply"]');
        if (applyBtn) applyBtn.addEventListener('click', function () { handlers.onExec('ord stash apply ' + entry.ref); });
        var popBtn = li.querySelector('[data-shelf-control="quick-pop"]');
        if (popBtn) popBtn.addEventListener('click', function () { handlers.onExec('ord stash pop ' + entry.ref); });
      } else {
        var showBtn = li.querySelector('[data-shelf-control="quick-show"]');
        if (showBtn) showBtn.addEventListener('click', function () { handlers.onShow(entry); });
      }
    });
    return true;
  }

  function matchesAuthorFilter(entry, actor, node, rawFilter) {
    if (global.OrdCliDrawer && typeof global.OrdCliDrawer.matchesAuthorFilter === 'function') {
      return global.OrdCliDrawer.matchesAuthorFilter(entry, actor, node, rawFilter);
    }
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

  function mountLazyTemplates(loader, viewName, onMounted) {
    if (!loader) return false;
    var mounted = false;
    if (typeof loader.mountRegisteredTemplates === 'function') {
      mounted = Boolean(loader.mountRegisteredTemplates());
    } else if (typeof loader.mountTemplate === 'function') {
      mounted = Boolean(loader.mountTemplate(viewName));
    }
    if (mounted && typeof onMounted === 'function') onMounted();
    return mounted;
  }

  global.OrdWorkbenchCoreHelpers = {
    writeClipboardText: writeClipboardText,
    resolveCopyTriggerButton: resolveCopyTriggerButton,
    flashCopyButton: flashCopyButton,
    matchesAuthorFilter: matchesAuthorFilter,
    clearChunkLoadError: clearChunkLoadError,
    showChunkLoadError: showChunkLoadError,
    getCliChunkErrorContainer: getCliChunkErrorContainer,
    loadChunkWithRecovery: loadChunkWithRecovery,
    wireDoctorBootstrap: wireDoctorBootstrap,
    registerCommandAdapter: registerCommandAdapter,
    flushCommandAdapters: flushCommandAdapters,
    withShellStateCache: withShellStateCache,
    reportDirtyWithCache: reportDirtyWithCache,
    prependCoreLazyChunks: prependCoreLazyChunks,
    dispatchOrLoadCommand: dispatchOrLoadCommand,
    warmFocusManagerOnKeydown: warmFocusManagerOnKeydown,
    hydrateSsrFileTree: hydrateSsrFileTree,
    hydrateSsrPatchShelf: hydrateSsrPatchShelf,
    mountLazyTemplates: mountLazyTemplates
  };
})(window);
