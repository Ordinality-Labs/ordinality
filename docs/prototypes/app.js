(function () {
  'use strict';
  var shellBus = window.OrdShellBus || {};
  function cloneRepoFixtures(repoId) {
    return shellBus.cloneRepoFixtures
      ? shellBus.cloneRepoFixtures(repoId)
      : JSON.parse(JSON.stringify(window.ORD_FIXTURES));
  }
  var ALL_VIEWS = ['working-copy', 'action-log', 'conflict-resolver', 'offline-proofs', 'git-bridge', 'pr-workbench', 'rehearsal-matrix', 'agent-guardrails', 'op-diff-evolog', 'key-trust-blame', 'hosted-policy-gates'];
  var MORE_VIEWS = ['rehearsal-matrix', 'agent-guardrails', 'op-diff-evolog', 'key-trust-blame', 'hosted-policy-gates'];
  var VIEW_LABELS = { 'working-copy': 'Working Copy', 'action-log': 'Action Log', 'conflict-resolver': 'Conflict Resolver', 'offline-proofs': 'Offline Proofs', 'git-bridge': 'Git Bridge', 'pr-workbench': 'Pull Requests', 'rehearsal-matrix': 'Rehearsal Matrix', 'agent-guardrails': 'Agent Guardrails', 'op-diff-evolog': 'Op Diff & Evolog', 'key-trust-blame': 'Key Trust & Blame', 'hosted-policy-gates': 'Hosted Policy' };
  var VIEW_TITLES = {};
  ALL_VIEWS.forEach(function (v) { VIEW_TITLES[v] = VIEW_LABELS[v] + ' — Ordinality Workbench'; });
  function getChangeToActionId() {
    return (state && state.data && state.data.changeToActionId) || {};
  }
  function getActionLogUndo() {
    return (state && state.data && state.data.actionLogUndo) || null;
  }
  function syncSelectOptions(selectEl, options, selectedVal) {
    if (shellBus.syncSelectOptions) shellBus.syncSelectOptions(selectEl, options, selectedVal);
  }

  var actionLogTablist = null;

  function createInitialProofState(data) {
    var trusted = {};
    if (data.trustedSigners) {
      Object.keys(data.trustedSigners).forEach(function (k) {
        trusted[k] = Boolean(data.trustedSigners[k]);
      });
    }
    var faults = {};
    var scopeInputs = {};
    var dirty = {};
    (data.proofBundles || []).forEach(function (b) {
      faults[b.bundleId] = { digest: false, signer: false, scope: false, parent: false };
      scopeInputs[b.bundleId] = '';
      dirty[b.bundleId] = false;
    });
    return {
      trustedSigners: trusted,
      proofFaults: faults,
      proofScopeInputs: scopeInputs,
      proofDirty: dirty,
      proofVerifications: {},
      proofHighlightKey: null
    };
  }

  function buildRepoSelections(data) {
    return shellBus.buildRepoSelections(data, createInitialProofState(data));
  }

  function createInitialState(repoId) {
    var activeRepoId = repoId || 'my-team/app-repo@main';
    var initialData = cloneRepoFixtures(activeRepoId);
    return Object.assign(
      {
        activeView: 'working-copy',
        repoId: activeRepoId,
        proofRailCollapsed: false,
        diffSyncScroll: true,
        diffWrap: true,
        actionLogTab: 'diffs',
        cliFilterOpen: false,
        cliFilterQuery: '',
        cliLogNextId: 2,
        cliLog: [
          {
            id: 'cli-1',
            cmd: '$ ord status',
            out: 'colocated .ord <-> .git (synced) | 2 conflicted files | 1 parked revision | 0 uncommitted drift'
          }
        ]
      },
      buildRepoSelections(initialData)
    );
  }

  let state = createInitialState();

  function cliEnvelope(command, data) {
    return window.OrdCliEnvelope.cliEnvelope(command, data);
  }

  function formatCliJson(raw) {
    return window.OrdCliEnvelope.prettyEnvelope(raw);
  }

  function conflictIdForPath(filePath) {
    if (filePath === 'src/session/store.rs') return 'store-rs';
    return 'token-rs';
  }

  var coreHelpers = window.OrdWorkbenchCoreHelpers || {};
  function copyValueText(label, text, feedbackEl, triggerBtn) {
    var write = coreHelpers.writeClipboardText ? coreHelpers.writeClipboardText(text) : Promise.reject(new Error('Clipboard API unavailable'));
    return write.then(function () {
      var msg = 'Copied ' + label + ': ' + text;
      if (feedbackEl) feedbackEl.textContent = msg;
      if (triggerBtn && coreHelpers.flashCopyButton) coreHelpers.flashCopyButton(coreHelpers.resolveCopyTriggerButton ? coreHelpers.resolveCopyTriggerButton(triggerBtn) : triggerBtn, 'Copied', 1200);
      announceStatus(msg); return true;
    }, function () {
      var errMsg = 'Clipboard unavailable. Unable to copy ' + label + '.';
      if (feedbackEl) feedbackEl.textContent = errMsg;
      if (triggerBtn && coreHelpers.flashCopyButton) coreHelpers.flashCopyButton(coreHelpers.resolveCopyTriggerButton ? coreHelpers.resolveCopyTriggerButton(triggerBtn) : triggerBtn, 'Copy failed', 2000);
      announceAlert(errMsg); return false;
    });
  }

  function escapeHtml(str) {
    return String(str)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }

  function preserveFocus(container, renderFn, options) {
    if (window.OrdFocusManager && typeof window.OrdFocusManager.preserveFocus === 'function') {
      return window.OrdFocusManager.preserveFocus(container, renderFn, options);
    }
    renderFn();
    return null;
  }

  function moveFocusSafely(candidates, options) {
    if (window.OrdFocusManager && typeof window.OrdFocusManager.moveFocusSafely === 'function') {
      return window.OrdFocusManager.moveFocusSafely(candidates, options);
    }
    return null;
  }

  function appendCliLog(cmd, out, exitCode, meta) {
    var entryId = 'cli-' + state.cliLogNextId;
    state.cliLogNextId += 1;
    var code = typeof exitCode === 'number' ? exitCode : 0;
    var adapterLabel = (meta && meta.adapterLabel) || (window.OrdCommandRouter && typeof window.OrdCommandRouter.resolveAdapterLabel === 'function' ? window.OrdCommandRouter.resolveAdapterLabel(cmd, { activeView: state.activeView }) : '');
    state.cliLog.unshift({ id: entryId, cmd: cmd, out: out, exitCode: code, isError: code !== 0, adapterLabel: adapterLabel });
    renderCliDrawer();
  }

  function announceStatus(message) {
    if (window.OrdLiveAnnouncer && typeof window.OrdLiveAnnouncer.announceStatus === 'function') {
      window.OrdLiveAnnouncer.announceStatus(message);
    }
  }

  function announceAlert(message) {
    if (window.OrdLiveAnnouncer && typeof window.OrdLiveAnnouncer.announceAlert === 'function') {
      window.OrdLiveAnnouncer.announceAlert(message);
    }
  }

  function getParkedCount() {
    return ((state && state.data && state.data.bridgeRevisions) || []).filter(function (r) {
      return r.status === 'Parked';
    }).length;
  }

  var DEFAULT_REPO_ID = shellBus.DEFAULT_REPO_ID || 'my-team/app-repo@main';

  function parseHashRoute(rawHash, rawSearch) {
    var cleaned = String(rawHash || '').replace(/^#/, '');
    var searchStr = rawSearch !== undefined ? String(rawSearch || '') : String((window.location && window.location.search) || '');
    var cleanSearch = searchStr.replace(/^\?/, '');
    if (!cleaned && !cleanSearch) return { view: null, repo: null, rev: null, cli: false, unknownView: null, search: '' };
    var parts = cleaned ? cleaned.split('?') : ['', ''], rawView = parts[0] || null;
    var unknownView = rawView && ALL_VIEWS.indexOf(rawView) === -1 ? rawView : null;
    var hashParams = parts[1] ? new URLSearchParams(parts[1]) : null;
    var searchParams = cleanSearch ? new URLSearchParams(cleanSearch) : null;
    var repo = (hashParams && hashParams.has('repo') ? hashParams.get('repo') : null) || (searchParams ? searchParams.get('repo') : null);
    var rev = (hashParams && hashParams.has('rev') ? hashParams.get('rev') : null) || (searchParams ? searchParams.get('rev') : null);
    var rawCli = hashParams && hashParams.has('cli') ? hashParams.get('cli') : (searchParams ? searchParams.get('cli') : null);
    var cli = rawCli === '1' || (rawCli !== null && rawCli.toLowerCase() === 'true');
    return { view: unknownView ? 'working-copy' : rawView, repo: repo, rev: rev, cli: cli, unknownView: unknownView, search: parts[1] || '' };
  }

  function serializeHashRoute(viewName, options) {
    var opts = options || {}, params = new URLSearchParams();
    if (state.repoId) params.set('repo', state.repoId);
    if (state.activeRevId) params.set('rev', state.activeRevId);
    if (opts.cli !== undefined ? Boolean(opts.cli) : parseHashRoute(window.location.hash).cli) params.set('cli', '1');
    var qs = params.toString(); return '#' + viewName + (qs ? '?' + qs : '');
  }

  var routeCoordinator = {
    normalizeHashRoute: function (rawHash) {
      var parsed = parseHashRoute(rawHash), cleanRev = parsed.rev ? String(parsed.rev).replace(/^#/, '') : null;
      return { view: parsed.view || 'working-copy', hasExplicitView: Boolean(parsed.view), repo: parsed.repo || null, repoId: parsed.repo || DEFAULT_REPO_ID, rev: cleanRev || null, revId: cleanRev || null, cli: Boolean(parsed.cli), unknownView: parsed.unknownView, search: parsed.search };
    },
    setIntent: function (intent) { return shellBus.setRouteIntent ? shellBus.setRouteIntent(intent) : intent; },
    getIntent: function () { return shellBus.getRouteIntent ? shellBus.getRouteIntent() : { token: 0, view: state.activeView, repoId: state.repoId, revId: state.activeRevId || null, explicitRev: false }; },
    syncIntentFromState: function (explicitRev) { return this.setIntent({ view: state.activeView, repoId: state.repoId, revId: state.activeRevId || null, explicitRev: Boolean(explicitRev) }); },
    getTargetRevForRepo: function (repoId) { var intent = this.getIntent(); return intent && intent.repoId === repoId && intent.revId ? intent.revId : null; },
    replaceHashRoute: function (viewName, historyState) { var nextHash = serializeHashRoute(viewName || state.activeView); window.history.replaceState(historyState !== undefined ? historyState : null, '', nextHash); return nextHash; },
    pushHashRoute: function (viewName, historyState) { var targetView = viewName || state.activeView, nextHash = serializeHashRoute(targetView); window.history.pushState(historyState !== undefined ? historyState : { view: targetView }, '', nextHash); return nextHash; }
  };

  function findActionLogEntryById(id) {
    var clean = String(id || '').replace(/^#/, '');
    if (!clean) return null;
    return (
      (state.data.actionLog || []).find(function (entry) {
        return entry.id === clean || entry.opId === clean || entry.changeId === clean;
      }) || null
    );
  }

  function getSelectedActionLogEntry() {
    return (
      findActionLogEntryById(state.actionLogSelectedId) ||
      findActionLogEntryById('4091') ||
      (state.data.actionLog && state.data.actionLog[0]) ||
      null
    );
  }

  function recordActionLogEntry(partial) {
    var id = partial.id ? String(partial.id).replace(/^#/, '') : String(state.nextActionLogId++);
    var opId = partial.opId || 'op_91f' + String(id).slice(-3);
    var actor = partial.actor || partial.actorType || 'human';
    var node =
      partial.node ||
      partial.delegationNode ||
      (actor === 'agent' ? 'agent:refactor-bot' : actor === 'bridge' ? 'root' : 'human:dan');
    var paths = Array.isArray(partial.paths) && partial.paths.length > 0 ? partial.paths : ['src/auth/token.rs'];
    var proofId = partial.proofId || (actor === 'bridge' ? 'pcc_7c1b02e8' : 'pcc_8f2a9c41');
    var linkedBundle = (state.data.proofBundles || []).find(function (b) {
      return b.bundleId === proofId;
    });
    var files =
      Array.isArray(partial.files) && partial.files.length > 0
        ? partial.files
        : [
            {
              path: paths[0],
              stats: partial.stats || '+1 -0',
              lines: [
                { kind: 'ctx', oldNo: '1', newNo: '1', code: '  // Recorded local operation #' + id },
                { kind: 'add', oldNo: '', newNo: '2', code: '+ ' + (partial.summary || partial.title || 'Local operation recorded') }
              ]
            }
          ];
    var normalized = {
      id: id,
      opId: opId,
      runId: partial.runId || null,
      changeId: partial.changeId || 'ord-change-' + id,
      title: partial.title || 'Local Operation',
      actor: actor,
      actorType: actor,
      node: node,
      delegationNode: node,
      timeLabel: partial.timeLabel || 'just now',
      summaryHtml: partial.summaryHtml || escapeHtml(partial.summary || partial.title || 'Local operation'),
      summaryMuted: Boolean(partial.summaryMuted),
      summary: partial.summary || partial.title || 'Local operation',
      proofId: proofId,
      bridgeId: partial.bridgeId || partial.changeId || 'ord-change-7c1b',
      conflictId: partial.conflictId || 'token-rs',
      warrantTag: partial.warrantTag || null,
      reversible: partial.reversible !== false,
      reverted: Boolean(partial.reverted),
      preservedLabel: partial.preservedLabel || 'prior checkpoints',
      paths: paths,
      subtitle:
        partial.subtitle ||
        'actor: ' + node + ' · ' + (actor === 'bridge' ? 'git bridge sync' : 'local signed operation') + ' · ' + paths.length + (paths.length === 1 ? ' file' : ' files'),
      proof: partial.proof || {
        pccHash: linkedBundle ? linkedBundle.treeDigest : 'sha384:9f82c1e4...7b0a',
        sigStatus: 'Valid (Local Keyring)',
        verifiedAt: new Date().toISOString().replace(/\.\d{3}Z$/, 'Z'),
        cliCmd: window.OrdCliBuilders ? window.OrdCliBuilders.buildProofVerifyCommand({ bundle: linkedBundle, path: linkedBundle ? linkedBundle.filePath : '.ord/proofs/' + proofId + '.ocp', json: true }) : 'ord proof verify --trust-anchors .ord/signers ' + (linkedBundle ? linkedBundle.filePath : '.ord/proofs/' + proofId + '.ocp') + ' --json',
        rootHash: '0x' + id + 'a9c4e7f01b22d810',
        parent: '#4092 (Human Checkpoint)'
      },
      warrant: partial.warrant || {
        title: actor === 'bridge' ? 'Local .git Bridge Record' : 'Direct Human Device Key',
        desc:
          actor === 'bridge'
            ? 'Bridge records attest the synchronized Git tree state; Git author fields remain unverified claims.'
            : 'Human checkpoints and conflict resolutions are signed directly by the local device key.',
        delegatedBy: actor === 'bridge' ? 'Repo Root (colocated .git)' : 'Local Device Owner (dan)',
        assignee: actor === 'bridge' ? 'git-bridge' : node,
        paths: paths.join(', '),
        ttl: actor === 'bridge' ? 'n/a (bridge sync)' : 'n/a (device key)'
      },
      files: files,
      impacted: Boolean(partial.impacted)
    };
    if (!Array.isArray(state.data.actionLog)) state.data.actionLog = [];
    state.data.actionLog.unshift(normalized);
    if (!partial.skipRender && (state.activeView === 'action-log' || actionLogView)) renderActionLog();
    return normalized;
  }

  function mapRevToActionId(revId, revIndex) {
    var changeMap = getChangeToActionId();
    var clean = String(revId || '').replace(/^#/, '');
    var direct = findActionLogEntryById(clean);
    if (direct) return direct.id;
    if (changeMap[clean]) return changeMap[clean];
    var entries = state.data.actionLog || [];
    if (typeof revIndex === 'number' && revIndex >= 0 && entries.length > 0) {
      return entries[revIndex % entries.length].id;
    }
    return (state.data && state.data.defaultRevId) || (entries[0] && entries[0].id) || '';
  }

  function syncSharedRevisionContext(revId, options) {
    var opts = options || {};
    var cleanRev = String(revId || '').replace(/^#/, '');
    if (!cleanRev) return;
    state.activeRevId = cleanRev;

    var actionId = mapRevToActionId(cleanRev, opts.revIndex);
    var action = findActionLogEntryById(actionId);
    if (action) {
      state.actionLogSelectedId = action.id;
      state.selectedOpId = action.opId;
      state.actionLogFileIndex = 0;
      if (action.proofId) {
        state.selectedProofId = action.proofId;
      }
      if (action.bridgeId) {
        state.selectedBridgeId = action.bridgeId;
      }
      if (action.conflictId) {
        state.selectedConflictId = action.conflictId;
        state.selectedHunkIndex = 0;
      }
    }

    if (
      !opts.fromWorkingCopy &&
      window.OrdWorkingCopy &&
      typeof window.OrdWorkingCopy.selectRevisionById === 'function'
    ) {
      window.OrdWorkingCopy.selectRevisionById(cleanRev, { silent: true });
    }
  }

  var REPO_FIXTURE_CHUNKS = { 'my-team/app-repo@feat/auth-v2': 'repo-fixtures-auth-v2', 'my-team/core-sdk@main': 'repo-fixtures-core-sdk' };
  var repoSwitchToken = 0, viewSwitchToken = 0;

  function applyRepositoryState(repoId, options) {
    var opts = options || {}, byRepo = window.ORD_FIXTURES_BY_REPO || {}, fixtureChunk = REPO_FIXTURE_CHUNKS[repoId];
    var neededChunks = [];
    if (!shellBus.saveStateSnapshot && window.OrdWorkbenchLoader) neededChunks.push('shell-state-cache');
    if (fixtureChunk && !byRepo[repoId] && window.OrdWorkbenchLoader) neededChunks.push(fixtureChunk);
    if (neededChunks.length > 0 && window.OrdWorkbenchLoader) {
      var token = ++repoSwitchToken;
      coreHelpers.loadChunkWithRecovery(neededChunks, { label: 'repository fixtures for ' + repoId, isStale: function () { return token !== repoSwitchToken; }, onLoaded: function () { if (shellBus.registerAppBaseline && state && state.repoId) shellBus.registerAppBaseline(state.repoId, state.activeWorkspaceName || 'default', state); if (token === repoSwitchToken) applyRepositoryState(repoId, options); }, onRetry: function () { applyRepositoryState(repoId, options); } });
      return;
    }
    if (coreHelpers.clearChunkLoadError) { coreHelpers.clearChunkLoadError('repo-fixtures-auth-v2'); coreHelpers.clearChunkLoadError('repo-fixtures-core-sdk'); }
    repoSwitchToken += 1;
    var resolvedRepoId = byRepo[repoId] ? repoId : DEFAULT_REPO_ID;
    if (!opts.skipSave && state && state.repoId && shellBus.saveStateSnapshot) {
      shellBus.saveStateSnapshot(state.repoId, state.activeWorkspaceName || 'default', state);
    }
    var targetWs = opts.workspaceName || (window.OrdWorkingCopy && typeof window.OrdWorkingCopy.getActiveWorkspaceName === 'function' ? window.OrdWorkingCopy.getActiveWorkspaceName(resolvedRepoId) : '') || (shellBus.getRepoWorkspace ? shellBus.getRepoWorkspace(resolvedRepoId) : 'default');
    state.repoId = resolvedRepoId;
    var cached = !opts.forceFresh && shellBus.getStateSnapshot ? shellBus.getStateSnapshot(resolvedRepoId, targetWs) : null;
    if (cached) {
      Object.assign(state, cached.slice);
      state.activeWorkspaceName = targetWs;
      if (shellBus.restoreBanners) shellBus.restoreBanners(cached.banners);
      if (opts.revId) syncSharedRevisionContext(opts.revId, { fromWorkingCopy: Boolean(opts.fromWorkingCopy), revIndex: opts.revIndex });
    } else {
      var nextData = cloneRepoFixtures(resolvedRepoId);
      Object.assign(state, buildRepoSelections(nextData));
      state.activeWorkspaceName = targetWs;
      if (shellBus.clearAllBanners) shellBus.clearAllBanners();
      var targetRev = opts.revId || nextData.defaultRevId;
      if (targetRev) syncSharedRevisionContext(targetRev, { fromWorkingCopy: Boolean(opts.fromWorkingCopy), revIndex: opts.revIndex });
    }
    if (shellBus.setRepoWorkspace) shellBus.setRepoWorkspace(resolvedRepoId, targetWs);
    if (shellBus.store) shellBus.store.reset(state, { reason: 'repo-switch', repoId: resolvedRepoId });
    if (window.OrdPrWorkbench && typeof window.OrdPrWorkbench.setRepository === 'function') {
      window.OrdPrWorkbench.setRepository(resolvedRepoId, { silent: true, workspaceName: targetWs, force: Boolean(opts.forceFresh) });
    }
    routeCoordinator.syncIntentFromState(Boolean(opts.revId));
    renderAll(); if (window.OrdMobileChrome) window.OrdMobileChrome.syncMobileContextPill(state, VIEW_LABELS); if (opts.updateHash) routeCoordinator.replaceHashRoute(state.activeView);
    if (!cached && shellBus.registerAppBaseline) { shellBus.registerAppBaseline(resolvedRepoId, targetWs, state); if (shellBus.updateHeaderIndicators) shellBus.updateHeaderIndicators(state); }
    if (!opts.silent) announceStatus('Switched repository to ' + state.data.repo.name + ' on ' + state.data.repo.branch + ' in ' + (VIEW_LABELS[state.activeView] || state.activeView) + '.');
  }

  function switchView(viewName, updateHash, options) {
    var opts = options || {};
    if (ALL_VIEWS.indexOf(viewName) === -1) viewName = 'working-copy';
    var prevView = state.activeView;
    var activeEl = document.activeElement;
    var outgoingPanel = activeEl && activeEl.closest ? activeEl.closest('.view-panel') : null;
    var moreMenu = document.getElementById('more-views-menu');
    var morePopover = moreMenu ? moreMenu.querySelector('.more-views-popover') : null;
    var shouldRelocateFocus = Boolean(
      (outgoingPanel && outgoingPanel.getAttribute('data-view-panel') !== viewName) ||
        (moreMenu && moreMenu.open && morePopover && morePopover.contains(activeEl))
    );
    state.activeView = viewName;
    document.querySelectorAll('.nav-tab').forEach(function (tab) {
      if (tab.getAttribute('data-view') === viewName) tab.setAttribute('aria-current', 'page');
      else tab.removeAttribute('aria-current');
    });
    if (moreMenu) {
      var isMoreActive = MORE_VIEWS.indexOf(viewName) !== -1;
      moreMenu.open = false;
      moreMenu.classList.toggle('has-active', isMoreActive);
      var moreSummary = moreMenu.querySelector('.more-views-summary');
      if (moreSummary) { var summaryLabel = isMoreActive ? 'More Views: ' + (VIEW_LABELS[viewName] || viewName) : 'More Views'; moreSummary.textContent = summaryLabel; if (isMoreActive) moreSummary.setAttribute('title', summaryLabel); else moreSummary.removeAttribute('title'); }
    }
    var incomingPanel = null;
    document.querySelectorAll('.view-panel').forEach(function (panel) {
      var isTarget = panel.getAttribute('data-view-panel') === viewName;
      panel.classList.toggle('is-active', isTarget);
      if (isTarget) incomingPanel = panel;
    });
    if (shellBus.store) {
      shellBus.store.clearViewImpact(viewName);
      shellBus.store.flushPendingRenders(viewName);
      shellBus.store.syncNavImpactBadges(viewName);
    }
    if ((viewName === 'pr-workbench' || viewName === 'git-bridge') && window.OrdWorkbenchLoader) {
      var prToken = ++viewSwitchToken;
      var prChunks = coreHelpers.prependCoreLazyChunks(window.OrdPrWorkbench ? [] : ['pr-workbench'], shellBus);
      var prStyles = viewName === 'pr-workbench' ? ['workbench-views', 'pr-workbench'] : [];
      coreHelpers.loadChunkWithRecovery(prChunks, { styles: prStyles, errorKey: 'pr-workbench', label: viewName === 'pr-workbench' ? 'Pull Requests workbench' : 'Git Bridge PR tools', isStale: function () { return prToken !== viewSwitchToken; }, container: function () { return document.querySelector('#view-' + viewName + ' .workbench-container') || document.getElementById('view-' + viewName); }, onLoaded: function () { if (window.OrdPrWorkbench && typeof window.OrdPrWorkbench.setRepository === 'function') window.OrdPrWorkbench.setRepository(state.repoId, { silent: true, workspaceName: state.activeWorkspaceName || 'default' }); if (prToken === viewSwitchToken && state.activeView === 'pr-workbench' && window.OrdPrWorkbench && window.OrdPrWorkbench.render) window.OrdPrWorkbench.render(); if (prToken === viewSwitchToken && state.activeView === 'git-bridge') renderGitBridge(); }, onRetry: function () { switchView(viewName, false, { silent: true }); } });
    } else { viewSwitchToken += 1; }
    renderViewByName(viewName); if (window.OrdMobileChrome) window.OrdMobileChrome.syncMobileContextPill(state, VIEW_LABELS);
    if (cliDrawerModule && typeof cliDrawerModule.renderQuickChips === 'function') cliDrawerModule.renderQuickChips();
    if (VIEW_TITLES[viewName]) document.title = VIEW_TITLES[viewName];
    if (updateHash !== false) {
      var nextHash = serializeHashRoute(viewName);
      routeCoordinator.syncIntentFromState(false);
      if (prevView !== viewName && window.location.hash !== nextHash) routeCoordinator.pushHashRoute(viewName, { view: viewName });
      else if (window.location.hash !== nextHash) routeCoordinator.replaceHashRoute(viewName, { view: viewName });
    }
    if (shouldRelocateFocus && incomingPanel && window.OrdFocusManager && window.OrdFocusManager.focusContainer) window.OrdFocusManager.focusContainer(incomingPanel, { focusTarget: opts.focusTarget });
    if (prevView !== viewName && !opts.silent && MORE_VIEWS.indexOf(viewName) !== -1) announceStatus('Switched view to ' + (VIEW_LABELS[viewName] || viewName) + '.');
  }

  function applyHashRoute(rawHash) {
    var route = routeCoordinator.normalizeHashRoute(rawHash);
    routeCoordinator.setIntent({ view: route.view, repoId: route.repoId, revId: route.revId, explicitRev: Boolean(route.revId) });
    if (route.repoId !== state.repoId) {
      applyRepositoryState(route.repoId, { silent: true, revId: route.revId, fromWorkingCopy: false });
      if (window.OrdWorkingCopy && typeof window.OrdWorkingCopy.setRepo === 'function') window.OrdWorkingCopy.setRepo(route.repoId, { silent: true, revId: route.revId });
    } else {
      repoSwitchToken += 1;
      if (route.revId && route.revId !== state.activeRevId) {
        syncSharedRevisionContext(route.revId, {});
        renderActiveView();
      }
    }
    if (route.unknownView) {
      window.history.replaceState({ view: 'working-copy' }, '', '#working-copy' + (route.search ? '?' + route.search : ''));
      if (state.activeView !== 'working-copy') switchView('working-copy', false, { silent: true });
      announceStatus('Unknown view "' + route.unknownView + '"; showing Working Copy.');
    } else if (route.hasExplicitView) { if (route.view !== state.activeView) switchView(route.view, false, { silent: true }); }
    else if (state.activeView !== 'working-copy') switchView('working-copy', false, { silent: true });
    if (route.cli && typeof openCliDrawerRef === 'function') openCliDrawerRef();
    else if (!route.cli && typeof closeCliDrawerRef === 'function') closeCliDrawerRef({ syncHash: false });
  }

  /* ── Lazy View & Style Dispatch ───────────────────────────────────────── */
  function runLazyView(chunks, styles, ensureFn, method, viewName, args) {
    var loader = window.OrdWorkbenchLoader;
    var allChunks = coreHelpers.prependCoreLazyChunks(chunks, shellBus);
    var stylesReady = !loader || typeof loader.isStyleLoaded !== 'function' || (styles || []).every(function (s) { return loader.isStyleLoaded(s); });
    var runtimeReady = !loader || (window.OrdCommandRouter && shellBus.saveStateSnapshot && window.OrdFocusManager);
    var mod = ensureFn();
    if (mod && stylesReady && runtimeReady) return mod[method].apply(null, args);
    if (loader && state.activeView === viewName) {
      var token = viewSwitchToken;
      coreHelpers.loadChunkWithRecovery(allChunks, { styles: styles, label: (VIEW_LABELS[viewName] || viewName) + ' view', isStale: function () { return token !== viewSwitchToken || state.activeView !== viewName; }, container: function () { var p = document.getElementById('view-' + viewName); return (p && p.querySelector('.workbench-container')) || p || document.getElementById('main-content'); }, onLoaded: function () { var loaded = ensureFn(); if (loaded && token === viewSwitchToken && state.activeView === viewName) { loaded[method](); if (shellBus.updateHeaderIndicators) shellBus.updateHeaderIndicators(state); } }, onRetry: function () { runLazyView(chunks, styles, ensureFn, method, viewName, args); } });
    } else if (mod) {
      return mod[method].apply(null, args);
    }
  }

  var proofEvalMod = null;
  function ensureProofEval() {
    if (!proofEvalMod && window.OrdOfflineProofsEval) {
      proofEvalMod = window.OrdOfflineProofsEval.create({
        getState: function () { return state; },
        announceAlert: announceAlert,
        announceStatus: announceStatus,
        appendCliLog: appendCliLog,
        findActionLogEntryById: findActionLogEntryById,
        renderActionLog: function () { return renderActionLog.apply(null, arguments); },
        renderConflictResolver: function () { return renderConflictResolver.apply(null, arguments); },
        renderOfflineProofs: function () { return renderOfflineProofs.apply(null, arguments); },
        shellBus: shellBus
      });
    }
    return proofEvalMod;
  }

  function evaluateProofBundle(bundle) {
    var ev = ensureProofEval();
    return ev ? ev.evaluateProofBundle(bundle) : null;
  }
  function evaluateLiveProofBundle(bundle) {
    var ev = ensureProofEval();
    return ev ? ev.evaluateLiveProofBundle(bundle) : null;
  }
  function runOfflineProofVerification(bundle, options) {
    var ev = ensureProofEval();
    return ev ? ev.runOfflineProofVerification(bundle, options) : null;
  }
  function checkBadgeClass(status) {
    var ev = ensureProofEval();
    return ev ? ev.checkBadgeClass(status) : 'badge badge-ok';
  }

  var conflictResolverView = null;
  function ensureConflictResolverView() {
    var ev = ensureProofEval();
    if (!conflictResolverView && window.OrdConflictResolverView && window.OrdResolverReceipt && ev) {
      conflictResolverView = window.OrdConflictResolverView.create({
        getState: function () { return state; },
        announceAlert: announceAlert,
        announceStatus: announceStatus,
        appendCliLog: appendCliLog,
        cliEnvelope: cliEnvelope,
        copyValueText: copyValueText,
        escapeHtml: escapeHtml,
        getParkedCount: getParkedCount,
        moveFocusSafely: moveFocusSafely,
        preserveFocus: preserveFocus,
        proofEval: ev,
        recordActionLogEntry: recordActionLogEntry,
        renderAgentGuardrails: function () { return renderAgentGuardrails.apply(null, arguments); },
        renderOfflineProofs: function () { return renderOfflineProofs.apply(null, arguments); },
        renderRehearsalMatrix: function () { return renderRehearsalMatrix.apply(null, arguments); },
        shellBus: shellBus,
        switchView: switchView
      });
      conflictResolverView.bindEvents();
    }
    ensureAppViewAdaptersRegistered();
    return conflictResolverView;
  }
  function renderConflictResolver() { return runLazyView(['app-view-adapters', 'proof-eval', 'view-conflict-resolver'], ['workbench-views'], ensureConflictResolverView, 'renderConflictResolver', 'conflict-resolver', arguments); }
  function renderConflictQueue() { var m = ensureConflictResolverView(); if (m) return m.renderConflictQueue(); }

  var gitBridgeView = null;
  function ensureGitBridgeView() {
    if (!gitBridgeView && window.OrdGitBridgeView) {
      gitBridgeView = window.OrdGitBridgeView.create({
        getState: function () { return state; },
        announceStatus: announceStatus,
        appendCliLog: appendCliLog,
        cliEnvelope: cliEnvelope,
        copyCliText: copyCliText,
        escapeHtml: escapeHtml,
        getParkedCount: getParkedCount,
        preserveFocus: preserveFocus,
        recordActionLogEntry: recordActionLogEntry,
        renderConflictQueue: renderConflictQueue,
        renderOfflineProofs: function () { return renderOfflineProofs.apply(null, arguments); },
        switchView: switchView,
        syncSharedRevisionContext: syncSharedRevisionContext
      });
      gitBridgeView.bindEvents();
    }
    ensureAppViewAdaptersRegistered();
    return gitBridgeView;
  }
  function renderGitBridge() { return runLazyView(['app-view-adapters', 'view-git-bridge', 'workbench-extensions'], ['workbench-views'], ensureGitBridgeView, 'renderGitBridge', 'git-bridge', arguments); }

  var offlineProofsView = null;
  function ensureOfflineProofsView() {
    var ev = ensureProofEval();
    if (!offlineProofsView && window.OrdOfflineProofsView && ev) {
      offlineProofsView = window.OrdOfflineProofsView.create({
        getState: function () { return state; },
        announceStatus: announceStatus,
        appendCliLog: appendCliLog,
        copyCliText: copyCliText,
        copyValueText: copyValueText,
        escapeHtml: escapeHtml,
        findActionLogEntryById: findActionLogEntryById,
        formatCliJson: formatCliJson,
        getChangeToActionId: getChangeToActionId,
        mapRevToActionId: mapRevToActionId,
        preserveFocus: preserveFocus,
        proofEval: ev,
        renderActionLog: function () { return renderActionLog.apply(null, arguments); },
        renderConflictResolver: renderConflictResolver,
        renderGitBridge: renderGitBridge,
        renderKeyTrustBlame: function () { return renderKeyTrustBlame.apply(null, arguments); },
        shellBus: shellBus,
        switchView: switchView,
        syncSharedRevisionContext: syncSharedRevisionContext
      });
      offlineProofsView.bindEvents();
    }
    return offlineProofsView;
  }
  function renderOfflineProofs() { return runLazyView(['proof-eval', 'view-offline-proofs', 'workbench-extensions'], ['workbench-views'], ensureOfflineProofsView, 'renderOfflineProofs', 'offline-proofs', arguments); }

  var actionLogView = null;
  function ensureActionLogView() {
    var ev = ensureProofEval();
    if (!actionLogView && window.OrdActionLogView && ev) {
      actionLogView = window.OrdActionLogView.create({
        getState: function () { return state; },
        announceStatus: announceStatus,
        appendCliLog: appendCliLog,
        copyValueText: copyValueText,
        escapeHtml: escapeHtml,
        findActionLogEntryById: findActionLogEntryById,
        getActionLogUndo: getActionLogUndo,
        getSelectedActionLogEntry: getSelectedActionLogEntry,
        moveFocusSafely: moveFocusSafely,
        preserveFocus: preserveFocus,
        proofEval: ev,
        renderConflictResolver: renderConflictResolver,
        renderGitBridge: renderGitBridge,
        renderOfflineProofs: renderOfflineProofs,
        serializeHashRoute: serializeHashRoute,
        shellBus: shellBus,
        switchView: switchView,
        syncSharedRevisionContext: syncSharedRevisionContext
      });
      actionLogView.bindEvents();
    }
    return actionLogView;
  }
  function formatActionStreamAnnouncement(visibleCount) {
    var m = ensureActionLogView();
    if (m) return m.formatActionStreamAnnouncement(visibleCount);
    return 'Showing ' + visibleCount + (visibleCount === 1 ? ' operation' : ' operations') + ' in Action Stream.';
  }
  function matchesActionLogFilters(entry) {
    var m = ensureActionLogView();
    if (m) return m.matchesActionLogFilters(entry);
    var actor = entry.actor || entry.actorType || 'human';
    var node = entry.node || entry.delegationNode || 'root';
    var matchesActor = window.OrdCliDrawer && typeof window.OrdCliDrawer.matchesAuthorFilter === 'function'
      ? window.OrdCliDrawer.matchesAuthorFilter(entry, actor, node, state.actionLogFilter)
      : (state.actionLogFilter || 'all') === 'all' || actor === state.actionLogFilter;
    var matchesNode = state.actionLogNode === 'all' || state.actionLogNode === 'root' || node === state.actionLogNode;
    return matchesActor && matchesNode;
  }
  function renderActionLog() { return runLazyView(['proof-eval', 'view-action-log'], ['workbench-views'], ensureActionLogView, 'renderActionLog', 'action-log', arguments); }

  var rehearsalMatrixView = null;
  function ensureRehearsalMatrixView() {
    if (!rehearsalMatrixView && window.OrdRehearsalMatrixView) {
      rehearsalMatrixView = window.OrdRehearsalMatrixView.create({
        getState: function () { return state; },
        announceStatus: announceStatus,
        appendCliLog: appendCliLog,
        cliEnvelope: cliEnvelope,
        conflictIdForPath: conflictIdForPath,
        copyCliText: copyCliText,
        copyValueText: copyValueText,
        escapeHtml: escapeHtml,
        formatCliJson: formatCliJson,
        preserveFocus: preserveFocus,
        renderConflictResolver: renderConflictResolver,
        switchView: switchView,
        syncSelectOptions: syncSelectOptions
      });
      rehearsalMatrixView.bindEvents();
    }
    return rehearsalMatrixView;
  }
  function renderRehearsalMatrix() { return runLazyView(['view-rehearsal-matrix', 'workbench-extensions'], ['workbench-views', 'workbench-agent-rehearsal'], ensureRehearsalMatrixView, 'renderRehearsalMatrix', 'rehearsal-matrix', arguments); }

  var agentOpsViews = null;
  function ensureAgentOpsViews() {
    if (!agentOpsViews && window.OrdAgentOpsViews) {
      var evMod = window.OrdAgentOpsEvents;
      var globFn = evMod && evMod.globMatchesPath ? evMod.globMatchesPath : function () { return false; };
      agentOpsViews = window.OrdAgentOpsViews.create({ getState: function () { return state; }, announceStatus: announceStatus, appendCliLog: appendCliLog, cliEnvelope: cliEnvelope, copyValueText: copyValueText, escapeHtml: escapeHtml, globMatchesPath: globFn, moveFocusSafely: moveFocusSafely, preserveFocus: preserveFocus, renderKeyTrustBlame: function () { return renderKeyTrustBlame.apply(null, arguments); }, switchView: switchView, syncSelectOptions: syncSelectOptions });
      if (evMod && typeof evMod.bindEvents === 'function') evMod.bindEvents({ getState: function () { return state; }, announceStatus: announceStatus, appendCliLog: appendCliLog, cliEnvelope: cliEnvelope, renderAgentGuardrails: renderAgentGuardrails, renderOpDiffEvolog: renderOpDiffEvolog });
    }
    return agentOpsViews;
  }
  if (window.OrdAgentOpsViews) ensureAgentOpsViews();
  function renderAgentGuardrails() { return runLazyView(['view-agent-ops'], ['workbench-views', 'workbench-agent-rehearsal'], ensureAgentOpsViews, 'renderAgentGuardrails', 'agent-guardrails', arguments); }
  function renderOpDiffEvolog() { return runLazyView(['view-agent-ops', 'workbench-controls-cmds'], ['workbench-views', 'workbench-agent-rehearsal'], ensureAgentOpsViews, 'renderOpDiffEvolog', 'op-diff-evolog', arguments); }

  var trustHostedViews = null;
  function ensureTrustHostedViews() {
    if (!trustHostedViews && window.OrdTrustHostedViews) {
      var thEv = window.OrdTrustHostedEvents;
      trustHostedViews = window.OrdTrustHostedViews.create({ getState: function () { return state; }, announceStatus: announceStatus, appendCliLog: appendCliLog, cliEnvelope: cliEnvelope, computeHostedPreviewDigest: function (p, d) { return thEv ? thEv.computeHostedPreviewDigest(p, d) : ''; }, copyValueText: copyValueText, escapeHtml: escapeHtml, findOpForBlameRev: function (r) { return thEv ? thEv.findOpForBlameRev(state, r) : { opId: 'op_91f4c2', evoRev: '@', entry: null }; }, moveFocusSafely: moveFocusSafely, preserveFocus: preserveFocus, renderAgentGuardrails: function () { return renderAgentGuardrails.apply(null, arguments); }, renderOpDiffEvolog: function () { return renderOpDiffEvolog.apply(null, arguments); }, switchView: switchView, syncSelectOptions: syncSelectOptions });
      if (thEv && typeof thEv.bindEvents === 'function') thEv.bindEvents({ getState: function () { return state; }, announceStatus: announceStatus, appendCliLog: appendCliLog, cliEnvelope: cliEnvelope, shellBus: shellBus, renderKeyTrustBlame: renderKeyTrustBlame, renderHostedPolicy: renderHostedPolicy });
    }
    return trustHostedViews;
  }
  if (window.OrdTrustHostedViews) ensureTrustHostedViews();
  function renderKeyTrustBlame() { return runLazyView(['view-trust-hosted'], ['workbench-views'], ensureTrustHostedViews, 'renderKeyTrustBlame', 'key-trust-blame', arguments); }
  function renderHostedPolicy() { return runLazyView(['view-trust-hosted'], ['workbench-views'], ensureTrustHostedViews, 'renderHostedPolicy', 'hosted-policy-gates', arguments); }

  var appViewAdaptersRegistered = false;
  function ensureAppViewAdaptersRegistered() {
    if (!appViewAdaptersRegistered && window.OrdAppViewAdapters && typeof window.OrdAppViewAdapters.register === 'function') {
      appViewAdaptersRegistered = true;
      window.OrdAppViewAdapters.register({ getState: function () { return state; }, renderConflictResolver: renderConflictResolver, renderGitBridge: renderGitBridge, renderConflictQueue: renderConflictQueue, getParkedCount: getParkedCount });
    }
    return appViewAdaptersRegistered;
  }
  if (window.OrdAppViewAdapters) {
    ensureAppViewAdaptersRegistered();
  }

  function ensureStatusFixtures(chunks, onLoaded, onRetry) {
    if (!window.OrdWorkbenchLoader || !coreHelpers.loadChunkWithRecovery) return false;
    var needed = (Array.isArray(chunks) ? chunks : []).filter(Boolean);
    if (needed.length === 0) return false;
    coreHelpers.loadChunkWithRecovery(needed, {
      errorKey: 'status-fixtures',
      container: coreHelpers.getCliChunkErrorContainer,
      label: 'repository status fixtures',
      onLoaded: onLoaded,
      onRetry: onRetry
    });
    return true;
  }

  function ensureWorkbenchExtensions() {
    if (window.OrdWorkbenchExtensions && typeof window.OrdWorkbenchExtensions.initAll === 'function') {
      window.OrdWorkbenchExtensions.initAll();
      return true;
    }
    return false;
  }

  var openCliDrawerRef = null, closeCliDrawerRef = null;
  var cliDrawerModule = null;
  function ensureCliDrawerModule() {
    if (!cliDrawerModule && window.OrdCliDrawer) {
      cliDrawerModule = window.OrdCliDrawer.create({ getState: function () { return state; }, announceAlert: announceAlert, announceStatus: announceStatus, appendCliLog: appendCliLog, cliEnvelope: cliEnvelope, ensureStatusFixtures: ensureStatusFixtures, escapeHtml: escapeHtml, evaluateProofBundle: evaluateProofBundle, formatActionStreamAnnouncement: formatActionStreamAnnouncement, getActionLogUndo: getActionLogUndo, getParkedCount: getParkedCount, getSelectedActionLogEntry: getSelectedActionLogEntry, matchesActionLogFilters: matchesActionLogFilters, openDrawer: function () { if (typeof openCliDrawerRef === 'function') openCliDrawerRef(); }, preserveFocus: preserveFocus, renderActionLog: renderActionLog, renderConflictResolver: renderConflictResolver, renderOfflineProofs: renderOfflineProofs, shellBus: shellBus, syncSharedRevisionContext: syncSharedRevisionContext });
    }
    return cliDrawerModule;
  }
  if (window.OrdCliDrawer) {
    ensureCliDrawerModule();
  } else if (window.OrdWorkbenchLoader && coreHelpers.registerCommandAdapter) {
    coreHelpers.registerCommandAdapter('cli-drawer', {
      getActiveView: function () { return state.activeView; },
      appendCliLog: appendCliLog,
      openDrawer: function () { if (typeof openCliDrawerRef === 'function') openCliDrawerRef(); },
      execute: function (parsed, opts) {
        var chunks = ['command-router', 'proof-eval', 'view-action-log', 'cli-drawer'];
        if (parsed && parsed.verb === 'status') {
          if (!Array.isArray(state.data.conflicts)) chunks.push('view-conflict-resolver');
          if (!Array.isArray(state.data.bridgeRevisions)) chunks.push('view-git-bridge');
        }
        coreHelpers.loadChunkWithRecovery(chunks, { styles: ['cli-drawer'], errorKey: 'cli-drawer', container: coreHelpers.getCliChunkErrorContainer, label: 'CLI command handler', onLoaded: function () { if (ensureCliDrawerModule()) window.OrdCommandRouter.dispatch(parsed.raw, opts); }, onRetry: function () { window.OrdCommandRouter.dispatch(parsed.raw, opts); } });
        return { output: 'Loading CLI drawer...', exitCode: 0, announcement: false, isError: false, skipCliLog: true };
      },
      executeUndo: function (parsed) { coreHelpers.loadChunkWithRecovery(['command-router', 'proof-eval', 'view-action-log', 'cli-drawer'], { styles: ['cli-drawer'], errorKey: 'cli-drawer', container: coreHelpers.getCliChunkErrorContainer, label: 'CLI undo handler', onLoaded: function () { if (ensureCliDrawerModule()) window.OrdCommandRouter.dispatch(parsed.raw, { surface: 'cli-drawer', activeView: state.activeView }); }, onRetry: function () { window.OrdCommandRouter.dispatch(parsed.raw, { surface: 'cli-drawer', activeView: state.activeView }); } }); return { output: 'Loading CLI drawer...', exitCode: 0, announcement: false, isError: false, skipCliLog: true }; }
    });
  }
  function copyCliText(text, btn) { var mod = ensureCliDrawerModule(); return mod ? mod.copyCliText(text, btn) : copyValueText('command', text, null, btn); }
  function executeCliCommand(rawCmd) {
    var mod = ensureCliDrawerModule();
    if (mod && window.OrdCommandRouter) return mod.executeCliCommand(rawCmd);
    if (window.OrdWorkbenchLoader) coreHelpers.loadChunkWithRecovery(['command-router', 'proof-eval', 'view-action-log', 'cli-drawer'], { styles: ['cli-drawer'], errorKey: 'cli-drawer', container: coreHelpers.getCliChunkErrorContainer, label: 'CLI command runner', onLoaded: function () { var loaded = ensureCliDrawerModule(); if (loaded) loaded.executeCliCommand(rawCmd); }, onRetry: function () { executeCliCommand(rawCmd); } });
  }
  function renderCliDrawer() { var mod = ensureCliDrawerModule(); if (mod) return mod.renderCliDrawer(); }

  /* ── Event Wiring ─────────────────────────────────────────────────────── */

  function wireEvents() {
    var navTabs = Array.prototype.slice.call(document.querySelectorAll('.nav-tab'));
    navTabs.forEach(function (tab, idx) {
      tab.addEventListener('click', function () {
        switchView(tab.getAttribute('data-view'));
        if (mobileNavCtrl) mobileNavCtrl.close();
      });
      tab.addEventListener('keydown', function (e) {
        if (e.key === 'ArrowRight' || e.key === 'ArrowLeft') {
          e.preventDefault();
          var dir = e.key === 'ArrowRight' ? 1 : -1;
          var next = navTabs[(idx + dir + navTabs.length) % navTabs.length];
          next.focus();
          switchView(next.getAttribute('data-view'));
        }
      });
    });

    document.querySelector('.brand').addEventListener('click', function (e) {
      var p = window.location.pathname;
      if (p === '/' || p === '/index.html') { e.preventDefault(); switchView('working-copy'); }
      if (mobileNavCtrl) mobileNavCtrl.close();
    });

    document.addEventListener('ord:working-copy-change', function (e) {
      var detail = e.detail || {};
      var repoChanged = Boolean(detail.repoId && (detail.repoId !== state.repoId || detail.source === 'repo'));
      if (repoChanged) {
        applyRepositoryState(detail.repoId, { revId: detail.revId, revIndex: detail.revIndex, workspaceName: detail.workspaceName, fromWorkingCopy: true, silent: detail.source === 'init' || state.activeView === 'working-copy', updateHash: detail.source !== 'init' });
      } else if (detail.revId) {
        syncSharedRevisionContext(detail.revId, { fromWorkingCopy: true, revIndex: detail.revIndex });
        routeCoordinator.syncIntentFromState(false);
        renderAll();
        if (detail.source !== 'init') routeCoordinator.replaceHashRoute(state.activeView);
      }
    });

    document.addEventListener('ord:workspace-changed', function (e) {
      var detail = (e && e.detail) || {};
      coreHelpers.withShellStateCache(shellBus, function () {
        var repoId = detail.repoId || state.repoId, nextWs = detail.workspaceName || 'default', prevWs = detail.prevWorkspaceName || state.activeWorkspaceName || 'default';
        if (shellBus.saveStateSnapshot && prevWs !== nextWs) shellBus.saveStateSnapshot(repoId, prevWs, state);
        var cached = shellBus.getStateSnapshot ? shellBus.getStateSnapshot(repoId, nextWs) : null;
        if (cached) { Object.assign(state, cached.slice); state.activeWorkspaceName = nextWs; if (shellBus.restoreBanners) shellBus.restoreBanners(cached.banners); }
        else { var freshData = cloneRepoFixtures(repoId); Object.assign(state, buildRepoSelections(freshData)); state.activeWorkspaceName = nextWs; if (shellBus.clearAllBanners) shellBus.clearAllBanners(); }
        if (detail.revId) syncSharedRevisionContext(detail.revId, { fromWorkingCopy: true, revIndex: detail.revIndex });
        if (shellBus.store) shellBus.store.reset(state, { reason: 'workspace-switch', repoId: repoId, workspaceName: nextWs });
        if (shellBus.setRepoWorkspace) shellBus.setRepoWorkspace(repoId, nextWs);
        routeCoordinator.syncIntentFromState(false);
        renderAll(); if (!cached && shellBus.registerAppBaseline) { shellBus.registerAppBaseline(repoId, nextWs, state); shellBus.updateHeaderIndicators(state); }
        routeCoordinator.replaceHashRoute(state.activeView);
      });
    });

    document.addEventListener('ord:working-copy-command', function (e) {
      var detail = e.detail || {};
      if (detail.cmd) {
        appendCliLog(detail.cmd, detail.output || '', detail.exitCode);
      }
    });

    /* CLI Drawer, Settings Popover & Mobile Navigation Drawer */
    var cliDrawer = document.getElementById('cli-drawer');
    var toggleCliBtn = document.getElementById('toggle-cli-btn');
    var closeCliBtn = document.getElementById('close-cli-btn');
    var settingsPopover = document.getElementById('settings-popover');
    var toggleSettingsBtn = document.getElementById('toggle-settings-btn');
    var closeSettingsBtn = document.getElementById('close-settings-btn');
    var resetFixturesBtn = document.getElementById('reset-fixtures-btn');
    var moreMenu = document.getElementById('more-views-menu');
    var moreMenuSummary = moreMenu ? moreMenu.querySelector('summary') : null;

    var syncSharedOverlay =
      window.OrdAriaState && typeof window.OrdAriaState.syncOverlay === 'function'
        ? window.OrdAriaState.syncOverlay
        : function () {};
    function closeMoreViewsMenu(restoreFocus) {
      syncSharedOverlay('more-views-menu', false);
      if (!moreMenu || !moreMenu.open) return;
      var wasFocusInside = moreMenu.contains(document.activeElement);
      moreMenu.open = false;
      if (restoreFocus !== false && wasFocusInside && moreMenuSummary) {
        if (!moveFocusSafely([moreMenuSummary])) moreMenuSummary.focus();
      }
    }
    if (moreMenu) {
      if (window.OrdAriaState && typeof window.OrdAriaState.bindDetailsOverlay === 'function') {
        window.OrdAriaState.bindDetailsOverlay(moreMenu, moreMenuSummary, closeMoreViewsMenu, 'more-views-menu');
      }
      moreMenu.addEventListener('focusout', function (e) {
        if (moreMenu.open && e.relatedTarget && !moreMenu.contains(e.relatedTarget)) closeMoreViewsMenu(false);
      });
      document.addEventListener('pointerdown', function (e) {
        if (moreMenu.open && !moreMenu.contains(e.target)) closeMoreViewsMenu(false);
      });
    }

    function setOverlayOpen(overlay, triggerBtn, isOpen, options) {
      var opts = options || {}, wasFocusInside = overlay.contains(document.activeElement);
      if (!isOpen && wasFocusInside && !moveFocusSafely([triggerBtn])) triggerBtn.focus();
      overlay.classList.toggle('is-open', isOpen);
      triggerBtn.setAttribute('aria-expanded', String(isOpen));
      if (opts.rootClass) document.documentElement.classList.toggle(opts.rootClass, isOpen);
      if (isOpen && opts.initialFocusEl && !moveFocusSafely([opts.initialFocusEl])) opts.initialFocusEl.focus();
    }

    var cliDrawerOpenToken = 0;
    function openCliDrawer() {
      var openToken = ++cliDrawerOpenToken, loader = window.OrdWorkbenchLoader;
      var needsCliStyle = Boolean(loader && typeof loader.loadStyle === 'function' && (!loader.isStyleLoaded || !loader.isStyleLoaded('cli-drawer')));
      setOverlayOpen(cliDrawer, toggleCliBtn, true, { rootClass: 'cli-drawer-open', initialFocusEl: needsCliStyle ? null : closeCliBtn });
      syncSharedOverlay('cli-drawer', true, { panel: cliDrawer, returnFocusEl: toggleCliBtn, isOpen: function () { return cliDrawer.classList.contains('is-open'); }, close: closeCliDrawer });
      if (needsCliStyle) {
        loader.loadStyle('cli-drawer').then(function () {
          if (openToken !== cliDrawerOpenToken || !cliDrawer.classList.contains('is-open') || (document.activeElement && cliDrawer.contains(document.activeElement))) return;
          if (closeCliBtn && !moveFocusSafely([closeCliBtn])) closeCliBtn.focus();
        }).catch(function () {});
      }
      if (ensureCliDrawerModule() && window.OrdCommandRouter) renderCliDrawer();
      else if (loader) coreHelpers.loadChunkWithRecovery(['command-router', 'proof-eval', 'view-action-log', 'cli-drawer'], { styles: ['cli-drawer'], errorKey: 'cli-drawer', container: function () { return document.getElementById('cli-log-entries') || cliDrawer; }, label: 'CLI command log drawer', onLoaded: renderCliDrawer, onRetry: openCliDrawer });
    }
    openCliDrawerRef = function () { if (!cliDrawer.classList.contains('is-open')) openCliDrawer(); };
    function closeCliDrawer(options) {
      var opts = options || {};
      cliDrawerOpenToken += 1;
      syncSharedOverlay('cli-drawer', false);
      setOverlayOpen(cliDrawer, toggleCliBtn, false, { rootClass: 'cli-drawer-open' });
      if (opts.syncHash !== false && parseHashRoute(window.location.hash).cli) {
        var nextUrl = serializeHashRoute(state.activeView, { cli: false });
        if (window.location.search) {
          var searchParams = new URLSearchParams(window.location.search);
          if (searchParams.has('cli')) {
            searchParams.delete('cli');
            var qs = searchParams.toString();
            nextUrl = window.location.pathname + (qs ? '?' + qs : '') + nextUrl;
          }
        }
        window.history.replaceState({ view: state.activeView }, '', nextUrl);
      }
    }
    closeCliDrawerRef = function (options) { if (cliDrawer.classList.contains('is-open')) closeCliDrawer(options); };

    var paletteAcController = null;
    var paletteAcLoading = false;
    function ensurePaletteAutocomplete() {
      if (paletteAcController) return paletteAcController;
      if (window.OrdCliDrawerAutocomplete && typeof window.OrdCliDrawerAutocomplete.create === 'function') {
        paletteAcController = window.OrdCliDrawerAutocomplete.create({
          containerId: 'command-palette-input-shell',
          formId: 'command-palette-form',
          inputId: 'command-palette-input',
          popoverId: 'command-palette-autocomplete-popover',
          placement: 'bottom',
          overlayId: 'command-palette-autocomplete',
          maxSuggestions: 5,
          getState: function () { return state; },
          escapeHtml: escapeHtml,
          announceStatus: announceStatus,
          onExecute: function (cmd) { return window.OrdShellCommandDispatcher(cmd); }
        });
        paletteAcController.ensureAutocompleteElements();
        return paletteAcController;
      }
      return null;
    }
    function loadPaletteAutocompleteIfNeeded(refreshAfterLoad) {
      if (ensurePaletteAutocomplete() || paletteAcLoading || !window.OrdWorkbenchLoader) return;
      paletteAcLoading = true;
      coreHelpers.loadChunkWithRecovery(['command-router', 'cli-drawer'], {
        styles: ['cli-drawer'],
        errorKey: 'cli-drawer',
        container: coreHelpers.getCliChunkErrorContainer,
        label: 'command palette autocomplete',
        onLoaded: function () {
          paletteAcLoading = false;
          var ctrl = ensurePaletteAutocomplete();
          var inputEl = document.getElementById('command-palette-input');
          if (ctrl && refreshAfterLoad && inputEl && document.activeElement === inputEl) {
            ctrl.updateAutocomplete(inputEl.value);
          }
        },
        onRetry: function () { paletteAcLoading = false; loadPaletteAutocompleteIfNeeded(refreshAfterLoad); }
      });
    }
    function isEditableTarget(el) {
      if (!el || el.nodeType !== 1) return false;
      var tag = el.tagName ? el.tagName.toLowerCase() : '';
      if (tag === 'input' || tag === 'textarea' || tag === 'select') return true;
      if (el.isContentEditable) return true;
      return Boolean(el.closest && el.closest('[contenteditable=""], [contenteditable="true"], [contenteditable="plaintext-only"]'));
    }
    function focusCommandPalette() {
      var paletteInput = document.getElementById('command-palette-input');
      if (!paletteInput) return;
      if (mobileNavCtrl && typeof mobileNavCtrl.isExpanded === 'function' && !mobileNavCtrl.isExpanded() && window.innerWidth <= 960) {
        mobileNavCtrl.setExpanded(true);
      }
      paletteInput.focus();
      if (typeof paletteInput.select === 'function') paletteInput.select();
      loadPaletteAutocompleteIfNeeded(false);
    }

    ensurePaletteAutocomplete();
    var paletteInputEl = document.getElementById('command-palette-input');
    if (paletteInputEl) {
      paletteInputEl.addEventListener('focus', function () { loadPaletteAutocompleteIfNeeded(false); });
      paletteInputEl.addEventListener('input', function () {
        if (!ensurePaletteAutocomplete()) loadPaletteAutocompleteIfNeeded(true);
      });
    }
    document.addEventListener('keydown', function (e) {
      if (e.defaultPrevented) return;
      var key = String(e.key || '').toLowerCase();
      if ((e.metaKey || e.ctrlKey) && !e.altKey && !e.shiftKey && key === 'k') {
        e.preventDefault();
        focusCommandPalette();
        return;
      }
      if (!e.metaKey && !e.ctrlKey && !e.altKey && e.key === '/' && !isEditableTarget(e.target || document.activeElement)) {
        e.preventDefault();
        focusCommandPalette();
      }
    });

    window.OrdShellCommandDispatcher = function (rawCmd) {
      if (paletteAcController) paletteAcController.closeAutocomplete();
      var cleaned = String(rawCmd || '').replace(/^\$\s*/, '').trim();
      var paletteInput = document.getElementById('command-palette-input');
      if (paletteInput && cleaned) paletteInput.value = '$ ' + cleaned;
      var dispatched = coreHelpers.dispatchOrLoadCommand(rawCmd, { surface: 'palette', activeView: state.activeView }, function () { window.OrdShellCommandDispatcher(rawCmd); });
      return dispatched.dispatched ? dispatched.result : executeCliCommand(rawCmd);
    };
    function openSettingsPopover() {
      setOverlayOpen(settingsPopover, toggleSettingsBtn, true, { initialFocusEl: resetFixturesBtn });
      syncSharedOverlay('settings-popover', true, { panel: settingsPopover, returnFocusEl: toggleSettingsBtn, isOpen: function () { return settingsPopover.classList.contains('is-open'); }, close: closeSettingsPopover });
      if (window.OrdWorkbenchLoader) coreHelpers.loadChunkWithRecovery('workbench-extensions', { container: function () { return settingsPopover; }, label: 'workbench settings extensions', onRetry: openSettingsPopover });
    }
    function closeSettingsPopover() {
      syncSharedOverlay('settings-popover', false);
      setOverlayOpen(settingsPopover, toggleSettingsBtn, false);
    }

    var mobileNavCtrl =
      window.OrdAriaState && typeof window.OrdAriaState.bindMobileNavDrawer === 'function'
        ? window.OrdAriaState.bindMobileNavDrawer({
            trigger: '#toggle-mobile-nav-btn',
            panel: '#mobile-nav-drawer',
            initialFocusEl: '#repo-selector', toolsContainer: '.mobile-nav-drawer-tools', desktopAnchor: '.header-row-1-right',
            setOverlayOpen: setOverlayOpen
          })
        : null;

    toggleCliBtn.addEventListener('click', function () {
      if (cliDrawer.classList.contains('is-open')) closeCliDrawer(); else openCliDrawer();
    });
    closeCliBtn.addEventListener('click', closeCliDrawer);
    if (coreHelpers.wireDoctorBootstrap) coreHelpers.wireDoctorBootstrap(document.getElementById('toggle-doctor-btn'));

    var cliFilterBtn = document.getElementById('cli-filter-btn');
    var cliFilterInput = document.getElementById('cli-filter-input');
    var cliFilterClearBtn = document.getElementById('cli-filter-clear-btn');
    var cliClearBtn = document.getElementById('cli-clear-btn');
    var cliCommandForm = document.getElementById('cli-command-form');
    var cliCommandInput = document.getElementById('cli-command-input');

    if (cliFilterBtn) {
      cliFilterBtn.addEventListener('click', function () {
        state.cliFilterOpen = !state.cliFilterOpen;
        renderCliDrawer();
        if (state.cliFilterOpen && cliFilterInput) {
          cliFilterInput.focus();
        }
      });
    }
    if (cliFilterInput) {
      cliFilterInput.addEventListener('input', function () {
        state.cliFilterQuery = cliFilterInput.value;
        renderCliDrawer();
      });
    }
    if (cliFilterClearBtn) {
      cliFilterClearBtn.addEventListener('click', function () {
        state.cliFilterQuery = '';
        renderCliDrawer();
        if (cliFilterInput) cliFilterInput.focus();
      });
    }
    if (cliClearBtn) {
      cliClearBtn.addEventListener('click', function () { state.cliLog = []; renderCliDrawer(); announceStatus('Cleared ord CLI command log.'); });
    }
    var cliQuickChips = document.getElementById('cli-quick-chips');
    if (cliQuickChips) cliQuickChips.addEventListener('click', function (e) {
      var chip = e.target && e.target.closest ? e.target.closest('.cli-chip-btn') : null;
      if (!chip) return;
      var cmd = chip.getAttribute('data-quick-cmd');
      if (cliCommandInput) cliCommandInput.value = cmd;
      executeCliCommand(cmd);
    });
    if (cliCommandForm && cliCommandInput) cliCommandForm.addEventListener('submit', function (e) {
      e.preventDefault();
      var raw = cliCommandInput.value;
      cliCommandInput.value = '';
      if (cliDrawerModule && typeof cliDrawerModule.closeAutocomplete === 'function') cliDrawerModule.closeAutocomplete();
      executeCliCommand(raw);
    });

    toggleSettingsBtn.addEventListener('click', function () {
      if (settingsPopover.classList.contains('is-open')) closeSettingsPopover(); else openSettingsPopover();
    });
    closeSettingsBtn.addEventListener('click', closeSettingsPopover);
    var resetRepoBtn = document.getElementById('reset-repo-fixtures-btn');
    if (resetRepoBtn) {
      resetRepoBtn.addEventListener('click', function () {
        coreHelpers.withShellStateCache(shellBus, function () {
          var activeRepo = state.repoId;
          if (shellBus.clearRepoCache) shellBus.clearRepoCache(activeRepo);
          if (shellBus.clearAllBanners) shellBus.clearAllBanners();
          if (window.OrdWorkingCopy && typeof window.OrdWorkingCopy.resetRepo === 'function') window.OrdWorkingCopy.resetRepo(activeRepo);
          if (window.OrdPrWorkbench && typeof window.OrdPrWorkbench.resetRepo === 'function') window.OrdPrWorkbench.resetRepo(activeRepo);
          applyRepositoryState(activeRepo, { skipSave: true, forceFresh: true, workspaceName: 'default', fromWorkingCopy: true, silent: true, updateHash: true });
          announceStatus('Reset fixtures for ' + state.data.repo.name + ' on ' + state.data.repo.branch + '.');
        });
      });
    }
    resetFixturesBtn.addEventListener('click', function () {
      coreHelpers.withShellStateCache(shellBus, function () {
        var currentView = state.activeView;
        repoSwitchToken += 1;
        if (shellBus.clearAllCaches) shellBus.clearAllCaches();
        if (shellBus.clearAllBanners) shellBus.clearAllBanners();
        state = createInitialState(); state.activeView = currentView;
        if (shellBus.store) shellBus.store.reset(state, { reason: 'reset', repoId: state.repoId });
        if (window.OrdWorkingCopy && typeof window.OrdWorkingCopy.reset === 'function') window.OrdWorkingCopy.reset();
        if (window.OrdPrWorkbench && typeof window.OrdPrWorkbench.reset === 'function') window.OrdPrWorkbench.reset();
        routeCoordinator.syncIntentFromState(false);
        routeCoordinator.replaceHashRoute(state.activeView);
        moveFocusSafely([toggleSettingsBtn]); renderAll(); if (window.OrdMobileChrome) window.OrdMobileChrome.syncMobileContextPill(state, VIEW_LABELS);
        if (shellBus.registerAppBaseline) { shellBus.registerAppBaseline(state.repoId, state.activeWorkspaceName || 'default', state); shellBus.updateHeaderIndicators(state); }
        closeSettingsPopover(); announceStatus('Prototype fixtures reset to initial state.');
      });
    });

    coreHelpers.warmFocusManagerOnKeydown();

    ensureConflictResolverView(); ensureGitBridgeView(); ensureOfflineProofsView(); ensureActionLogView(); ensureRehearsalMatrixView();
    var onRouteEvent = function () { applyHashRoute(window.location.hash); };
    window.addEventListener('hashchange', onRouteEvent); window.addEventListener('popstate', onRouteEvent);
  }

  function renderViewByName(viewName) {
    var map = { 'conflict-resolver': renderConflictResolver, 'git-bridge': renderGitBridge, 'offline-proofs': renderOfflineProofs, 'action-log': renderActionLog, 'pr-workbench': function () { if (window.OrdPrWorkbench && window.OrdPrWorkbench.render) window.OrdPrWorkbench.render(); }, 'rehearsal-matrix': renderRehearsalMatrix, 'agent-guardrails': renderAgentGuardrails, 'op-diff-evolog': renderOpDiffEvolog, 'key-trust-blame': renderKeyTrustBlame, 'hosted-policy-gates': renderHostedPolicy };
    if (map[viewName]) map[viewName]();
  }
  function renderActiveView() {
    renderViewByName(state.activeView);
    var drawerEl = document.getElementById('cli-drawer');
    if (drawerEl && drawerEl.classList.contains('is-open')) renderCliDrawer();
    if (shellBus.updateHeaderIndicators) shellBus.updateHeaderIndicators(state);
  }
  function renderAll() { renderActiveView(); }
  if (shellBus.store) shellBus.store.init(state, { recordActionLogEntry: recordActionLogEntry, renderView: renderViewByName, syncSharedRevisionContext: syncSharedRevisionContext, updateHeaderIndicators: function () { if (shellBus.updateHeaderIndicators) shellBus.updateHeaderIndicators(state); } });

  function mergeBaseFixture(patch) {
    if (!patch || !state || !state.data || state.repoId !== 'my-team/app-repo@main') return;
    var cloned = JSON.parse(JSON.stringify(patch));
    var domains = [];
    if (cloned.conflicts && (!state.data.conflicts || state.data.conflicts.length === 0)) {
      state.data.conflicts = cloned.conflicts;
      if (!state.selectedConflictId && cloned.conflicts[0]) state.selectedConflictId = cloned.conflicts[0].id;
      domains.push('conflicts');
    }
    if (cloned.bridgeRevisions && (!state.data.bridgeRevisions || state.data.bridgeRevisions.length === 0)) {
      state.data.bridgeRevisions = cloned.bridgeRevisions;
      if (!state.selectedBridgeId && cloned.bridgeRevisions[0]) {
        state.selectedBridgeId = cloned.bridgeRevisions[0].changeId;
        state.selectedBridgeFilePath = (cloned.bridgeRevisions[0].files && cloned.bridgeRevisions[0].files[0] && cloned.bridgeRevisions[0].files[0].path) || '';
      }
      domains.push('bridgeRevisions');
    }
    if (cloned.proofBundles && (!state.data.proofBundles || state.data.proofBundles.length === 0)) {
      state.data.proofBundles = cloned.proofBundles;
      if (!state.selectedProofId && cloned.proofBundles[0]) state.selectedProofId = cloned.proofBundles[0].bundleId;
      cloned.proofBundles.forEach(function (b) {
        if (!state.proofFaults[b.bundleId]) state.proofFaults[b.bundleId] = { digest: false, signer: false, scope: false, parent: false };
        if (state.proofScopeInputs[b.bundleId] === undefined) state.proofScopeInputs[b.bundleId] = '';
        if (state.proofDirty[b.bundleId] === undefined) state.proofDirty[b.bundleId] = false;
      });
      domains.push('proofs');
    }
    if (cloned.actionLogItems || cloned.actionLog) {
      var existingUserEntries = Array.isArray(state.data.actionLog) ? state.data.actionLog.slice() : [];
      if (cloned.delegationTree) state.data.delegationTree = cloned.delegationTree;
      if (cloned.actionLog) state.data.actionLog = cloned.actionLog;
      if (cloned.actionLogOrder) state.data.actionLogOrder = cloned.actionLogOrder;
      if (cloned.actionLogTree) state.data.actionLogTree = cloned.actionLogTree;
      if (cloned.actionLogUndo) state.data.actionLogUndo = cloned.actionLogUndo;
      if (cloned.actionLogItems) state.data.actionLogItems = cloned.actionLogItems;
      if (shellBus.normalizeActionLog) shellBus.normalizeActionLog(state.data);
      if (existingUserEntries.length > 0) {
        var existingIds = {};
        (state.data.actionLog || []).forEach(function (e) { existingIds[e.id] = true; });
        var extra = existingUserEntries.filter(function (e) { return !existingIds[e.id]; });
        if (extra.length > 0) state.data.actionLog = extra.concat(state.data.actionLog || []);
      }
      var desiredActionRev = routeCoordinator.getTargetRevForRepo(state.repoId) || state.activeRevId;
      if (desiredActionRev) syncSharedRevisionContext(desiredActionRev, { fromWorkingCopy: true });
      if (!state.selectedOpId && state.data.actionLog && state.data.actionLog[0]) state.selectedOpId = state.data.actionLog[0].opId;
      domains.push('actionLog');
    }
    if (cloned.rehearsal && !state.data.rehearsal) {
      state.data.rehearsal = cloned.rehearsal;
      var pKeys = Object.keys(cloned.rehearsal.pairMatrix || {});
      if (!state.rehearsalSelectedPair && pKeys[0]) state.rehearsalSelectedPair = pKeys[0];
      state.rehearsalLastCmd = '$ ord rehearse pairs --base ' + (cloned.rehearsal.base || 'main') + ' --json';
      domains.push('rehearsal');
    }
    if (cloned.agentGuardrails && !state.data.agentGuardrails) {
      state.data.agentGuardrails = cloned.agentGuardrails;
      if (!state.selectedAgentRun && cloned.agentGuardrails.runs && cloned.agentGuardrails.runs[0]) state.selectedAgentRun = cloned.agentGuardrails.runs[0].prefix;
      state.selectedAgentProfile = cloned.agentGuardrails.activeProfile || 'default';
      domains.push('agentGuardrails');
    }
    if (cloned.opDiffEvolog && !state.data.opDiffEvolog) {
      state.data.opDiffEvolog = cloned.opDiffEvolog;
      if (!state.selectedOpLogId && cloned.opDiffEvolog.operations && cloned.opDiffEvolog.operations[0]) state.selectedOpLogId = cloned.opDiffEvolog.operations[0].op_id;
      var dKeys = Object.keys(cloned.opDiffEvolog.diffs || {});
      if (!state.selectedOpDiffRange && dKeys[0]) state.selectedOpDiffRange = dKeys[0];
      domains.push('opDiffEvolog');
    }
    if (cloned.keyTrustBlame && !state.data.keyTrustBlame) {
      state.data.keyTrustBlame = cloned.keyTrustBlame;
      var bKeys = Object.keys(cloned.keyTrustBlame.blameFiles || {});
      var prKeys = Object.keys(cloned.keyTrustBlame.provenanceByRevset || {});
      if (!state.selectedBlameFile && bKeys[0]) state.selectedBlameFile = bKeys[0];
      if (prKeys[0]) state.selectedProvenanceRevset = prKeys[0];
      if (!state.selectedKeyShortId && cloned.keyTrustBlame.keys && cloned.keyTrustBlame.keys[0]) state.selectedKeyShortId = cloned.keyTrustBlame.keys[0].short_id;
      domains.push('keyTrustBlame');
    }
    if (cloned.hostedPolicy && !state.data.hostedPolicy) {
      state.data.hostedPolicy = cloned.hostedPolicy;
      var rels = cloned.hostedPolicy.policyReleases || [];
      var nextRel = rels.find(function (r) { return !r.activated; }) || rels[0];
      if (!state.selectedHostedRelease && nextRel) state.selectedHostedRelease = nextRel.id;
      domains.push('hostedPolicy');
    }
    if (domains.length > 0 && shellBus.updateAppBaselineSection) {
      shellBus.updateAppBaselineSection(state.repoId, state.activeWorkspaceName || 'default', state, domains);
    }
  }

  window.OrdAppBridge = { mergeBaseFixture: mergeBaseFixture, appendCliLog: appendCliLog, announceStatus: announceStatus, announceAlert: announceAlert, showChunkLoadError: coreHelpers.showChunkLoadError, clearChunkLoadError: coreHelpers.clearChunkLoadError, ensureAppViewAdaptersRegistered: ensureAppViewAdaptersRegistered, ensureAgentOpsViews: ensureAgentOpsViews, ensureTrustHostedViews: ensureTrustHostedViews, ensureWorkbenchExtensions: ensureWorkbenchExtensions, getRepoId: function () { return state.repoId; }, getState: function () { return state; }, cliEnvelope: cliEnvelope, renderRehearsalMatrix: renderRehearsalMatrix, renderOfflineProofs: renderOfflineProofs, renderGitBridge: renderGitBridge, refreshIndicators: function () { if (shellBus.updateHeaderIndicators) shellBus.updateHeaderIndicators(state); } };
  var mainEl = document.getElementById('main-content');
  if (mainEl) {
    var syncAfterUi = function () { Promise.resolve().then(function () { if (shellBus.updateHeaderIndicators) shellBus.updateHeaderIndicators(state); }); };
    mainEl.addEventListener('click', syncAfterUi); mainEl.addEventListener('change', syncAfterUi);
  }
  wireEvents(); if (window.OrdMobileChrome) window.OrdMobileChrome.initStickyMastheadObserver();
  if (window.location.hash || window.location.search) applyHashRoute(window.location.hash);
  else renderActiveView();
  if (window.OrdMobileChrome) window.OrdMobileChrome.syncMobileContextPill(state, VIEW_LABELS); if (VIEW_TITLES[state.activeView]) document.title = VIEW_TITLES[state.activeView];
  if (shellBus.registerAppBaseline) { shellBus.registerAppBaseline(state.repoId, state.activeWorkspaceName || 'default', state); shellBus.updateHeaderIndicators(state); }
})();
