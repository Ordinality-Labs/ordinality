(function () {
  'use strict';
  var shellBus = window.OrdShellBus || {};
  function cloneRepoFixtures(repoId) {
    return shellBus.cloneRepoFixtures
      ? shellBus.cloneRepoFixtures(repoId)
      : JSON.parse(JSON.stringify(window.ORD_FIXTURES));
  }
  var ALL_VIEWS = [
    'working-copy',
    'action-log',
    'conflict-resolver',
    'offline-proofs',
    'git-bridge',
    'pr-workbench',
    'rehearsal-matrix',
    'agent-guardrails',
    'op-diff-evolog',
    'key-trust-blame',
    'hosted-policy-gates'
  ];
  var MORE_VIEWS = [
    'rehearsal-matrix',
    'agent-guardrails',
    'op-diff-evolog',
    'key-trust-blame',
    'hosted-policy-gates'
  ];
  var VIEW_LABELS = {
    'working-copy': 'Working Copy',
    'action-log': 'Action Log',
    'conflict-resolver': 'Conflict Resolver',
    'offline-proofs': 'Offline Proofs',
    'git-bridge': 'Git Bridge',
    'pr-workbench': 'Pull Requests',
    'rehearsal-matrix': 'Rehearsal Matrix',
    'agent-guardrails': 'Agent Guardrails',
    'op-diff-evolog': 'Op Diff & Evolog',
    'key-trust-blame': 'Key Trust & Blame',
    'hosted-policy-gates': 'Hosted Policy'
  };
  var VIEW_TITLES = {
    'working-copy': 'Working Copy — Ordinality Prototype Suite',
    'action-log': 'Action Log — Ordinality Prototype Suite',
    'conflict-resolver': 'Conflict Resolver — Ordinality Prototype Suite',
    'offline-proofs': 'Offline Proofs — Ordinality Prototype Suite',
    'git-bridge': 'Git Bridge — Ordinality Prototype Suite',
    'pr-workbench': 'Pull Requests — Ordinality Prototype Suite',
    'rehearsal-matrix': 'Rehearsal Matrix — Ordinality Prototype Suite',
    'agent-guardrails': 'Agent Guardrails — Ordinality Prototype Suite',
    'op-diff-evolog': 'Op Diff & Evolog — Ordinality Prototype Suite',
    'key-trust-blame': 'Key Trust & Blame — Ordinality Prototype Suite',
    'hosted-policy-gates': 'Hosted Policy — Ordinality Prototype Suite'
  };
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

  function globMatchesPath(pattern, filePath) {
    var pat = String(pattern || '').trim();
    var target = String(filePath || '').trim();
    if (!pat || !target) return false;
    if (pat === target) return true;
    if (pat.endsWith('/**')) {
      var prefix = pat.slice(0, -3);
      return target === prefix || target.indexOf(prefix + '/') === 0;
    }
    var escaped = pat
      .replace(/[.+^${}()|[\]\\]/g, '\\$&')
      .replace(/\*\*/g, '.*')
      .replace(/\*/g, '[^/]*');
    return new RegExp('^' + escaped + '$').test(target);
  }

  function conflictIdForPath(filePath) {
    if (filePath === 'src/session/store.rs') return 'store-rs';
    return 'token-rs';
  }

  function findOpForBlameRev(rev) {
    var data = state.data.opDiffEvolog;
    var evoKeys = Object.keys(data.evologByRev || {});
    for (var i = 0; i < evoKeys.length; i += 1) {
      var evoKey = evoKeys[i];
      var entries = (data.evologByRev[evoKey] && data.evologByRev[evoKey].entries) || [];
      for (var j = 0; j < entries.length; j += 1) {
        if (entries[j].revision && entries[j].revision.indexOf(rev) !== -1) {
          return { opId: entries[j].op_id, evoRev: evoKey, entry: entries[j] };
        }
      }
    }
    var fallbackOp = data.operations && data.operations[0] ? data.operations[0].op_id : 'op_91f4c2';
    return { opId: fallbackOp, evoRev: '@', entry: null };
  }

  function computeHostedPreviewDigest(preset, disabled) {
    var activeGrants = preset.grants.filter(function (g) {
      return !(disabled.grants && disabled.grants[g]);
    });
    var activeTransfers = preset.transfers.filter(function (t) {
      return !(disabled.transfers && disabled.transfers[t]);
    });
    var activeEvidence = preset.evidence.filter(function (e) {
      return !(disabled.evidence && disabled.evidence[e]);
    });
    var seed = [
      preset.target,
      String(preset.retention_days),
      String(preset.cancellation_export_days),
      activeGrants.join(','),
      activeTransfers.join(','),
      activeEvidence.join(',')
    ].join('|');
    var h1 = 0x811c9dc5;
    var h2 = 0x9e3779b9;
    for (var i = 0; i < seed.length; i += 1) {
      var ch = seed.charCodeAt(i);
      h1 = Math.imul(h1 ^ ch, 0x01000193) >>> 0;
      h2 = Math.imul(h2 ^ (ch + i), 0x85ebca6b) >>> 0;
    }
    var hex = (
      h1.toString(16).padStart(8, '0') +
      h2.toString(16).padStart(8, '0') +
      ((h1 ^ h2) >>> 0).toString(16).padStart(8, '0') +
      ((h1 + h2) >>> 0).toString(16).padStart(8, '0')
    );
    return (hex + hex).slice(0, 64);
  }

  var coreHelpers = window.OrdWorkbenchCoreHelpers || {};
  function copyValueText(label, text, feedbackEl, triggerBtn) {
    var write = coreHelpers.writeClipboardText ? coreHelpers.writeClipboardText(text) : Promise.reject(new Error('Clipboard API unavailable'));
    return write.then(function () {
      var msg = 'Copied ' + label + ': ' + text;
      if (feedbackEl) feedbackEl.textContent = msg;
      if (triggerBtn && coreHelpers.flashCopyButton) coreHelpers.flashCopyButton(triggerBtn, 'Copied', 1200);
      announceStatus(msg); return true;
    }, function () {
      var errMsg = 'Clipboard unavailable. Unable to copy ' + label + '.';
      if (feedbackEl) feedbackEl.textContent = errMsg;
      if (triggerBtn && coreHelpers.flashCopyButton) coreHelpers.flashCopyButton(triggerBtn, 'Copy failed', 2000);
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

  function parseHashRoute(rawHash) {
    var cleaned = String(rawHash || '').replace(/^#/, '');
    if (!cleaned) return { view: null, repo: null, rev: null, unknownView: null, search: '' };
    var parts = cleaned.split('?');
    var rawView = parts[0] || null;
    var unknownView = rawView && ALL_VIEWS.indexOf(rawView) === -1 ? rawView : null;
    var repo = null, rev = null;
    if (parts[1]) {
      var params = new URLSearchParams(parts[1]);
      repo = params.get('repo'); rev = params.get('rev');
    }
    return { view: unknownView ? 'working-copy' : rawView, repo: repo, rev: rev, unknownView: unknownView, search: parts[1] || '' };
  }

  function serializeHashRoute(viewName) {
    var params = new URLSearchParams();
    if (state.repoId) params.set('repo', state.repoId);
    if (state.activeRevId) params.set('rev', state.activeRevId);
    var qs = params.toString();
    return '#' + viewName + (qs ? '?' + qs : '');
  }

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
    if (fixtureChunk && !byRepo[repoId] && window.OrdWorkbenchLoader) {
      var token = ++repoSwitchToken;
      coreHelpers.loadChunkWithRecovery(fixtureChunk, { label: 'repository fixtures for ' + repoId, isStale: function () { return token !== repoSwitchToken; }, onLoaded: function () { if (token === repoSwitchToken) applyRepositoryState(repoId, options); }, onRetry: function () { applyRepositoryState(repoId, options); } });
      return;
    }
    if (coreHelpers.clearChunkLoadError) { coreHelpers.clearChunkLoadError('repo-fixtures-auth-v2'); coreHelpers.clearChunkLoadError('repo-fixtures-core-sdk'); }
    repoSwitchToken += 1;
    var resolvedRepoId = byRepo[repoId] ? repoId : 'my-team/app-repo@main';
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
    } else {
      var nextData = cloneRepoFixtures(resolvedRepoId);
      Object.assign(state, buildRepoSelections(nextData));
      state.activeWorkspaceName = targetWs;
      if (shellBus.clearAllBanners) shellBus.clearAllBanners();
      var targetRev = opts.revId || nextData.defaultRevId;
      if (targetRev) syncSharedRevisionContext(targetRev, { fromWorkingCopy: true, revIndex: opts.revIndex });
    }
    if (shellBus.setRepoWorkspace) shellBus.setRepoWorkspace(resolvedRepoId, targetWs);
    if (shellBus.store) shellBus.store.reset(state, { reason: 'repo-switch', repoId: resolvedRepoId });
    if (window.OrdPrWorkbench && typeof window.OrdPrWorkbench.setRepository === 'function') {
      window.OrdPrWorkbench.setRepository(resolvedRepoId, { silent: true, workspaceName: targetWs, force: Boolean(opts.forceFresh) });
    }
    renderAll(); if (opts.updateHash) window.history.replaceState(null, '', serializeHashRoute(state.activeView));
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
      if (moreSummary) moreSummary.textContent = isMoreActive ? 'More Views: ' + (VIEW_LABELS[viewName] || viewName) : 'More Views';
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
      var prChunks = window.OrdPrWorkbench ? [] : ['pr-workbench'];
      var prStyles = viewName === 'pr-workbench' ? ['pr-workbench'] : [];
      coreHelpers.loadChunkWithRecovery(prChunks, { styles: prStyles, errorKey: 'pr-workbench', label: viewName === 'pr-workbench' ? 'Pull Requests workbench' : 'Git Bridge PR tools', isStale: function () { return prToken !== viewSwitchToken; }, container: function () { return document.querySelector('#view-' + viewName + ' .workbench-container') || document.getElementById('view-' + viewName); }, onLoaded: function () { if (window.OrdPrWorkbench && typeof window.OrdPrWorkbench.setRepository === 'function') window.OrdPrWorkbench.setRepository(state.repoId, { silent: true, workspaceName: state.activeWorkspaceName || 'default' }); if (prToken === viewSwitchToken && state.activeView === 'pr-workbench' && window.OrdPrWorkbench && window.OrdPrWorkbench.render) window.OrdPrWorkbench.render(); if (prToken === viewSwitchToken && state.activeView === 'git-bridge') renderGitBridge(); }, onRetry: function () { switchView(viewName, false, { silent: true }); } });
    } else { viewSwitchToken += 1; }
    renderViewByName(viewName);
    if (cliDrawerModule && typeof cliDrawerModule.renderQuickChips === 'function') cliDrawerModule.renderQuickChips();
    if (VIEW_TITLES[viewName]) document.title = VIEW_TITLES[viewName];
    if (updateHash !== false) {
      var nextHash = serializeHashRoute(viewName);
      if (prevView !== viewName && window.location.hash !== nextHash) window.history.pushState({ view: viewName }, '', nextHash);
      else if (window.location.hash !== nextHash) window.history.replaceState({ view: viewName }, '', nextHash);
    }
    if (shouldRelocateFocus && incomingPanel && window.OrdFocusManager && window.OrdFocusManager.focusContainer) window.OrdFocusManager.focusContainer(incomingPanel, { focusTarget: opts.focusTarget });
    if (prevView !== viewName && !opts.silent && MORE_VIEWS.indexOf(viewName) !== -1) announceStatus('Switched view to ' + (VIEW_LABELS[viewName] || viewName) + '.');
  }

  function applyHashRoute(rawHash) {
    var parsed = parseHashRoute(rawHash);
    if (parsed.repo && parsed.repo !== state.repoId) {
      applyRepositoryState(parsed.repo, { silent: true, revId: parsed.rev });
      if (window.OrdWorkingCopy && typeof window.OrdWorkingCopy.setRepo === 'function') window.OrdWorkingCopy.setRepo(parsed.repo, { silent: true });
    } else if (parsed.rev && parsed.rev !== state.activeRevId) {
      syncSharedRevisionContext(parsed.rev, {});
      renderActiveView();
    }
    if (parsed.unknownView) {
      window.history.replaceState({ view: 'working-copy' }, '', '#working-copy' + (parsed.search ? '?' + parsed.search : ''));
      if (state.activeView !== 'working-copy') switchView('working-copy', false, { silent: true });
      announceStatus('Unknown view "' + parsed.unknownView + '"; showing Working Copy.');
    } else if (parsed.view) { if (parsed.view !== state.activeView) switchView(parsed.view, false, { silent: true }); }
    else if (state.activeView !== 'working-copy') switchView('working-copy', false, { silent: true });
  }


  /* ── Lazy View & Style Dispatch ───────────────────────────────────────── */


  function runLazyView(chunks, styles, ensureFn, method, viewName, args) {
    var loader = window.OrdWorkbenchLoader;
    var stylesReady = !loader || typeof loader.isStyleLoaded !== 'function' || (styles || []).every(function (s) { return loader.isStyleLoaded(s); });
    var mod = ensureFn();
    if (mod && stylesReady) return mod[method].apply(null, args);
    if (loader && state.activeView === viewName) {
      var token = viewSwitchToken;
      coreHelpers.loadChunkWithRecovery(chunks, { styles: styles, label: (VIEW_LABELS[viewName] || viewName) + ' view', isStale: function () { return token !== viewSwitchToken || state.activeView !== viewName; }, container: function () { var p = document.getElementById('view-' + viewName); return (p && p.querySelector('.workbench-container')) || p || document.getElementById('main-content'); }, onLoaded: function () { var loaded = ensureFn(); if (loaded && token === viewSwitchToken && state.activeView === viewName) loaded[method](); }, onRetry: function () { runLazyView(chunks, styles, ensureFn, method, viewName, args); } });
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
    return conflictResolverView;
  }
  function renderConflictResolver() { return runLazyView(['proof-eval', 'view-conflict-resolver'], ['workbench-views'], ensureConflictResolverView, 'renderConflictResolver', 'conflict-resolver', arguments); }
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
    return gitBridgeView;
  }
  function renderGitBridge() { return runLazyView(['view-git-bridge', 'workbench-extensions'], ['workbench-views'], ensureGitBridgeView, 'renderGitBridge', 'git-bridge', arguments); }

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
      agentOpsViews = window.OrdAgentOpsViews.create({ getState: function () { return state; }, announceStatus: announceStatus, appendCliLog: appendCliLog, cliEnvelope: cliEnvelope, copyValueText: copyValueText, escapeHtml: escapeHtml, globMatchesPath: globMatchesPath, moveFocusSafely: moveFocusSafely, preserveFocus: preserveFocus, renderKeyTrustBlame: function () { return renderKeyTrustBlame.apply(null, arguments); }, switchView: switchView, syncSelectOptions: syncSelectOptions });
    }
    return agentOpsViews;
  }
  if (window.OrdAgentOpsViews) ensureAgentOpsViews();
  function renderAgentGuardrails() { return runLazyView(['view-agent-ops'], ['workbench-views', 'workbench-agent-rehearsal'], ensureAgentOpsViews, 'renderAgentGuardrails', 'agent-guardrails', arguments); }
  function renderOpDiffEvolog() { return runLazyView(['view-agent-ops'], ['workbench-views', 'workbench-agent-rehearsal'], ensureAgentOpsViews, 'renderOpDiffEvolog', 'op-diff-evolog', arguments); }

  var trustHostedViews = null;
  function ensureTrustHostedViews() {
    if (!trustHostedViews && window.OrdTrustHostedViews) {
      trustHostedViews = window.OrdTrustHostedViews.create({ getState: function () { return state; }, announceStatus: announceStatus, appendCliLog: appendCliLog, cliEnvelope: cliEnvelope, computeHostedPreviewDigest: computeHostedPreviewDigest, copyValueText: copyValueText, escapeHtml: escapeHtml, findOpForBlameRev: findOpForBlameRev, moveFocusSafely: moveFocusSafely, preserveFocus: preserveFocus, renderAgentGuardrails: function () { return renderAgentGuardrails.apply(null, arguments); }, renderOpDiffEvolog: function () { return renderOpDiffEvolog.apply(null, arguments); }, switchView: switchView, syncSelectOptions: syncSelectOptions });
    }
    return trustHostedViews;
  }
  if (window.OrdTrustHostedViews) ensureTrustHostedViews();
  function renderKeyTrustBlame() { return runLazyView(['view-trust-hosted'], ['workbench-views'], ensureTrustHostedViews, 'renderKeyTrustBlame', 'key-trust-blame', arguments); }
  function renderHostedPolicy() { return runLazyView(['view-trust-hosted'], ['workbench-views'], ensureTrustHostedViews, 'renderHostedPolicy', 'hosted-policy-gates', arguments); }

  if (window.OrdAppViewAdapters && typeof window.OrdAppViewAdapters.register === 'function') window.OrdAppViewAdapters.register({ getState: function () { return state; }, renderConflictResolver: renderConflictResolver, renderGitBridge: renderGitBridge, renderConflictQueue: renderConflictQueue, getParkedCount: getParkedCount });

  var openCliDrawerRef = null;
  var cliDrawerModule = null;
  function ensureCliDrawerModule() {
    if (!cliDrawerModule && window.OrdCliDrawer) {
      cliDrawerModule = window.OrdCliDrawer.create({ getState: function () { return state; }, announceAlert: announceAlert, announceStatus: announceStatus, appendCliLog: appendCliLog, cliEnvelope: cliEnvelope, escapeHtml: escapeHtml, evaluateProofBundle: evaluateProofBundle, formatActionStreamAnnouncement: formatActionStreamAnnouncement, getActionLogUndo: getActionLogUndo, getParkedCount: getParkedCount, getSelectedActionLogEntry: getSelectedActionLogEntry, matchesActionLogFilters: matchesActionLogFilters, openDrawer: function () { if (typeof openCliDrawerRef === 'function') openCliDrawerRef(); }, preserveFocus: preserveFocus, renderActionLog: renderActionLog, renderConflictResolver: renderConflictResolver, renderOfflineProofs: renderOfflineProofs, shellBus: shellBus, syncSharedRevisionContext: syncSharedRevisionContext });
    }
    return cliDrawerModule;
  }
  if (window.OrdCliDrawer) {
    ensureCliDrawerModule();
  } else if (window.OrdWorkbenchLoader && window.OrdCommandRouter && typeof window.OrdCommandRouter.registerAdapter === 'function') {
    window.OrdCommandRouter.registerAdapter('cli-drawer', {
      getActiveView: function () { return state.activeView; },
      appendCliLog: appendCliLog,
      openDrawer: function () { if (typeof openCliDrawerRef === 'function') openCliDrawerRef(); },
      execute: function (parsed, opts) { coreHelpers.loadChunkWithRecovery(['proof-eval', 'view-action-log', 'cli-drawer'], { errorKey: 'cli-drawer', container: coreHelpers.getCliChunkErrorContainer, label: 'CLI command handler', onLoaded: function () { if (ensureCliDrawerModule()) window.OrdCommandRouter.dispatch(parsed.raw, opts); }, onRetry: function () { window.OrdCommandRouter.dispatch(parsed.raw, opts); } }); return { output: 'Loading CLI drawer...', exitCode: 0, announcement: false, isError: false, skipCliLog: true }; },
      executeUndo: function (parsed) { coreHelpers.loadChunkWithRecovery(['proof-eval', 'view-action-log', 'cli-drawer'], { errorKey: 'cli-drawer', container: coreHelpers.getCliChunkErrorContainer, label: 'CLI undo handler', onLoaded: function () { if (ensureCliDrawerModule()) window.OrdCommandRouter.dispatch(parsed.raw, { surface: 'cli-drawer', activeView: state.activeView }); }, onRetry: function () { window.OrdCommandRouter.dispatch(parsed.raw, { surface: 'cli-drawer', activeView: state.activeView }); } }); return { output: 'Loading CLI drawer...', exitCode: 0, announcement: false, isError: false, skipCliLog: true }; }
    });
  }
  function copyCliText(text, btn) { var mod = ensureCliDrawerModule(); return mod ? mod.copyCliText(text, btn) : copyValueText('command', text, null, btn); }
  function executeCliCommand(rawCmd) {
    var mod = ensureCliDrawerModule();
    if (mod) return mod.executeCliCommand(rawCmd);
    if (window.OrdWorkbenchLoader) coreHelpers.loadChunkWithRecovery(['proof-eval', 'view-action-log', 'cli-drawer'], { errorKey: 'cli-drawer', container: coreHelpers.getCliChunkErrorContainer, label: 'CLI command runner', onLoaded: function () { var loaded = ensureCliDrawerModule(); if (loaded) loaded.executeCliCommand(rawCmd); }, onRetry: function () { executeCliCommand(rawCmd); } });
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
        applyRepositoryState(detail.repoId, { revId: detail.revId, revIndex: detail.revIndex, workspaceName: detail.workspaceName, silent: detail.source === 'init' || state.activeView === 'working-copy', updateHash: detail.source !== 'init' });
      } else if (detail.revId) {
        syncSharedRevisionContext(detail.revId, { fromWorkingCopy: true, revIndex: detail.revIndex });
        renderAll();
        if (detail.source !== 'init') window.history.replaceState(null, '', serializeHashRoute(state.activeView));
      }
    });

    document.addEventListener('ord:workspace-changed', function (e) {
      var detail = (e && e.detail) || {};
      var repoId = detail.repoId || state.repoId;
      var nextWs = detail.workspaceName || 'default';
      var prevWs = detail.prevWorkspaceName || state.activeWorkspaceName || 'default';
      if (shellBus.saveStateSnapshot && prevWs !== nextWs) shellBus.saveStateSnapshot(repoId, prevWs, state);
      var cached = shellBus.getStateSnapshot ? shellBus.getStateSnapshot(repoId, nextWs) : null;
      if (cached) {
        Object.assign(state, cached.slice);
        state.activeWorkspaceName = nextWs;
        if (shellBus.restoreBanners) shellBus.restoreBanners(cached.banners);
      } else {
        var freshData = cloneRepoFixtures(repoId);
        Object.assign(state, buildRepoSelections(freshData));
        state.activeWorkspaceName = nextWs;
        if (shellBus.clearAllBanners) shellBus.clearAllBanners();
      }
      if (detail.revId) syncSharedRevisionContext(detail.revId, { fromWorkingCopy: true, revIndex: detail.revIndex });
      if (shellBus.store) shellBus.store.reset(state, { reason: 'workspace-switch', repoId: repoId, workspaceName: nextWs });
      if (shellBus.setRepoWorkspace) shellBus.setRepoWorkspace(repoId, nextWs);
      renderAll(); if (!cached && shellBus.registerAppBaseline) { shellBus.registerAppBaseline(repoId, nextWs, state); shellBus.updateHeaderIndicators(state); }
      window.history.replaceState(null, '', serializeHashRoute(state.activeView));
    });

    document.addEventListener('ord:working-copy-command', function (e) {
      var detail = e.detail || {};
      if (detail.cmd) {
        appendCliLog(detail.cmd, detail.output || '', detail.exitCode);
      }
    });

    /* View 6: Agent Guardrails Events */
    document.querySelectorAll('#agent-status-filters .status-chip-btn').forEach(function (btn) {
      btn.addEventListener('click', function () {
        state.agentStatusFilter = btn.getAttribute('data-run-status');
        var flag =
          state.agentStatusFilter === 'all' ? '' : ' --status ' + state.agentStatusFilter;
        var matching =
          state.agentStatusFilter === 'all'
            ? state.data.agentGuardrails.runs
            : state.data.agentGuardrails.runs.filter(function (r) {
                return r.status === state.agentStatusFilter;
              });
        appendCliLog(
          '$ ord agent list' + flag + ' --json',
          cliEnvelope('agent list', {
            status_filter: state.agentStatusFilter,
            runs: matching.map(function (r) {
              return { prefix: r.prefix, status: r.status, workload: r.workload, ops: r.ops };
            })
          })
        );
        var filterLabel = (btn.textContent || state.agentStatusFilter || '').trim();
        announceStatus(
          'Showing ' +
            matching.length +
            (matching.length === 1 ? ' run' : ' runs') +
            ' for ' +
            filterLabel +
            ' filter.'
        );
        renderAgentGuardrails();
      });
    });

    document.getElementById('agent-mode-diff-btn').addEventListener('click', function () {
      state.agentPaneMode = 'diff';
      var run = state.data.agentGuardrails.runs.find(function (r) {
        return r.prefix === state.selectedAgentRun;
      });
      if (run) {
        appendCliLog(
          '$ ord agent diff ' + run.prefix + ' --json',
          cliEnvelope('agent diff', { run_id: run.run_id, files: run.files.length })
        );
      }
      announceStatus(
        run ? 'Showing Unified Diff for ' + run.prefix + '.' : 'Showing Unified Diff.'
      );
      renderAgentGuardrails();
    });

    document.getElementById('agent-mode-stat-btn').addEventListener('click', function () {
      state.agentPaneMode = 'stat';
      var run = state.data.agentGuardrails.runs.find(function (r) {
        return r.prefix === state.selectedAgentRun;
      });
      if (run) {
        appendCliLog(
          '$ ord agent diff ' + run.prefix + ' --stat --json',
          cliEnvelope('agent diff', { run_id: run.run_id, stat: run.files })
        );
      }
      announceStatus(
        run ? 'Showing File Stat for ' + run.prefix + '.' : 'Showing File Stat.'
      );
      renderAgentGuardrails();
    });

    document.getElementById('agent-profile-select').addEventListener('change', function (e) {
      state.selectedAgentProfile = e.target.value;
      var policy =
        state.data.agentGuardrails.policies[state.selectedAgentProfile] ||
        state.data.agentGuardrails.policies.default;
      var flag =
        state.selectedAgentProfile === 'default' ? '' : ' --profile ' + state.selectedAgentProfile;
      appendCliLog('$ ord agent policy' + flag + ' --json', cliEnvelope('agent policy', policy));
      var profileLabel =
        state.selectedAgentProfile === 'default' ? 'default' : state.selectedAgentProfile;
      announceStatus('Loaded ' + profileLabel + ' guardrail profile (' + policy.name + ').');
      renderAgentGuardrails();
    });

    document.getElementById('agent-close-dead-btn').addEventListener('click', function () {
      var run = state.data.agentGuardrails.runs.find(function (r) {
        return r.prefix === state.selectedAgentRun;
      });
      if (!run || run.status !== 'dead') return;
      run.status = 'closed';
      run.ended_at = '2026-12-23T16:00:00Z';
      var closeMsg =
        'Closed dead run ' + run.prefix + ' via Device-signed RUN_CLOSED operation.';
      document.getElementById('agent-action-feedback').textContent = closeMsg;
      announceStatus(closeMsg);
      appendCliLog(
        '$ ord agent close ' + run.prefix + ' --json',
        cliEnvelope('agent close', {
          closed_runs: [run.run_id],
          status: 'closed'
        })
      );
      renderAgentGuardrails();
    });

    /* View 7: Op Diff & Evolog Events */
    document.getElementById('opdiff-range-select').addEventListener('change', function (e) {
      state.selectedOpDiffRange = e.target.value;
      var diff = state.data.opDiffEvolog.diffs[state.selectedOpDiffRange];
      if (diff) {
        appendCliLog(
          '$ ord op diff --from ' + diff.from + ' --to ' + diff.to + ' --stat --json',
          cliEnvelope('op diff', diff)
        );
        var branchCount = diff.branches ? diff.branches.length : 0;
        var pathCount = diff.stat ? diff.stat.length : 0;
        announceStatus(
          'Loaded operation diff ' +
            diff.from +
            ' to ' +
            diff.to +
            ' (' +
            branchCount +
            (branchCount === 1 ? ' branch delta, ' : ' branch deltas, ') +
            pathCount +
            (pathCount === 1 ? ' changed path).' : ' changed paths).')
        );
      }
      renderOpDiffEvolog();
    });

    document.getElementById('opdiff-redo-btn').addEventListener('click', function () {
      var redo = state.data.opDiffEvolog.redoResult;
      var exists = state.data.opDiffEvolog.operations.some(function (op) {
        return op.op_id === redo.new_op_id;
      });
      if (!exists) {
        state.data.opDiffEvolog.operations.unshift({
          op_id: redo.new_op_id,
          op_type: 'redo',
          timestamp: '2026-12-23T16:02:00Z',
          signer: 'human-local-4092',
          working_copy: redo.restored_working_copy,
          description: 'redo ' + redo.redone_op
        });
      }
      state.selectedOpLogId = redo.new_op_id;
      var redoMsg = 'Redone ' + redo.redone_op + ' as ' + redo.new_op_id + '.';
      document.getElementById('opdiff-feedback').textContent = redoMsg;
      announceStatus(redoMsg);
      appendCliLog('$ ord redo --json', cliEnvelope('redo', redo));
      renderOpDiffEvolog();
    });

    document.getElementById('evolog-rev-select').addEventListener('change', function (e) {
      state.selectedEvologRev = e.target.value;
      var evo = state.data.opDiffEvolog.evologByRev[state.selectedEvologRev];
      if (evo) {
        appendCliLog(
          '$ ord evolog -r ' + state.selectedEvologRev + ' --stat --json',
          cliEnvelope('evolog', evo)
        );
        var snapCount = evo.entries ? evo.entries.length : 0;
        announceStatus(
          'Loaded evolution log for ' +
            state.selectedEvologRev +
            ' (' +
            snapCount +
            (snapCount === 1 ? ' predecessor snapshot).' : ' predecessor snapshots).')
        );
      }
      renderOpDiffEvolog();
    });

    /* View 8: Key Trust & Blame Events */
    document.getElementById('blame-file-select').addEventListener('change', function (e) {
      state.selectedBlameFile = e.target.value;
      var lines = state.data.keyTrustBlame.blameFiles[state.selectedBlameFile] || [];
      appendCliLog(
        '$ ord blame ' + state.selectedBlameFile + ' --json',
        cliEnvelope('blame', { path: state.selectedBlameFile, lines: lines })
      );
      announceStatus(
        'Loaded blame for ' +
          state.selectedBlameFile +
          ' (' +
          lines.length +
          (lines.length === 1 ? ' annotated line).' : ' annotated lines).')
      );
      renderKeyTrustBlame();
    });

    document.getElementById('provenance-revset-select').addEventListener('change', function (e) {
      state.selectedProvenanceRevset = e.target.value;
      var prov = state.data.keyTrustBlame.provenanceByRevset[state.selectedProvenanceRevset];
      if (prov) {
        appendCliLog(
          '$ ord provenance ' + state.selectedProvenanceRevset + ' --format json',
          cliEnvelope('provenance', prov)
        );
        var humanCount = prov.human_signers ? prov.human_signers.length : 0;
        var agentCount = prov.agent_runs ? prov.agent_runs.length : 0;
        announceStatus(
          'Loaded provenance for ' +
            state.selectedProvenanceRevset +
            ' (' +
            humanCount +
            (humanCount === 1 ? ' human signer, ' : ' human signers, ') +
            agentCount +
            (agentCount === 1 ? ' agent run).' : ' agent runs).')
        );
      }
      renderKeyTrustBlame();
    });

    /* View 9: Hosted Policy Gates Events */
    document.getElementById('hosted-toggle-sync-btn').addEventListener('click', function () {
      var st = state.data.hostedPolicy.status;
      var nextEnabled = !st.sync_enabled;
      if (shellBus.store) {
        shellBus.store.setHostedSyncEnabled(nextEnabled, { sourceView: 'hosted-policy-gates' });
      } else {
        st.sync_enabled = nextEnabled;
      }
      var syncCmd = st.sync_enabled ? '$ ord hosted enable-sync && ord hosted status --json' : '$ ord hosted disable-sync && ord hosted status --json';
      var syncMsg = st.sync_enabled
        ? 'Local transfer gate enabled (offline pin unchanged).'
        : 'Local transfer gate disabled; proofs and active policy unchanged.';
      document.getElementById('hosted-sync-feedback').textContent = syncMsg;
      announceStatus(syncMsg);
      appendCliLog(syncCmd, window.OrdCliEnvelope.buildHosted('status', st));
      renderHostedPolicy();
    });

    document.getElementById('hosted-preset-select').addEventListener('change', function (e) {
      state.selectedHostedPreset = e.target.value;
      var preset = state.data.hostedPolicy.previewPresets[state.selectedHostedPreset];
      if (preset) {
        appendCliLog(
          '$ ord hosted preview --target ' + preset.target + ' --json',
          window.OrdCliEnvelope.buildHosted('preview', preset)
        );
        announceStatus(
          'Loaded enrollment preview for ' +
            preset.target +
            ' (' +
            preset.retention_days +
            'd retention).'
        );
      }
      renderHostedPolicy();
    });

    document.getElementById('hosted-release-select').addEventListener('change', function (e) {
      state.selectedHostedRelease = e.target.value;
      document.getElementById('hosted-policy-feedback').textContent = '';
      var rel = state.data.hostedPolicy.policyReleases.find(function (r) {
        return r.id === state.selectedHostedRelease;
      });
      announceStatus(
        rel
          ? 'Selected policy release ' +
              rel.id +
              ' (v' +
              rel.version +
              ', ' +
              (rel.activated ? 'active' : 'staged') +
              ').'
          : 'Selected policy release ' + state.selectedHostedRelease + '.'
      );
      renderHostedPolicy();
    });

    document.getElementById('hosted-dry-run-btn').addEventListener('click', function () {
      var rel = state.data.hostedPolicy.policyReleases.find(function (r) {
        return r.id === state.selectedHostedRelease;
      });
      if (!rel) return;
      var dryRunMsg =
        'Dry-run PASS for ' + rel.id + ' (signature & chain verified; not activated).';
      document.getElementById('hosted-policy-feedback').textContent = dryRunMsg;
      announceStatus(dryRunMsg);
      appendCliLog(
        '$ ord hosted policy-import ' + rel.id + ' --dry-run --json',
        window.OrdCliEnvelope.buildHosted('policy-import', Object.assign({ dry_run: true }, rel))
      );
    });

    document.getElementById('hosted-activate-policy-btn').addEventListener('click', function () {
      var rel = state.data.hostedPolicy.policyReleases.find(function (r) {
        return r.id === state.selectedHostedRelease;
      });
      if (!rel || rel.activated) return;
      rel.activated = true;
      state.data.hostedPolicy.status.active_policy_version = rel.version;
      var activateMsg = 'Activated signed policy v' + rel.version + ' from ' + rel.id + '.';
      document.getElementById('hosted-policy-feedback').textContent = activateMsg;
      announceStatus(activateMsg);
      appendCliLog(
        '$ ord hosted policy-import ' + rel.id + ' --json',
        window.OrdCliEnvelope.buildHosted('policy-import', Object.assign({ dry_run: false }, rel))
      );
      renderHostedPolicy();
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
      var opts = options || {};
      var wasFocusInside = overlay.contains(document.activeElement);
      if (!isOpen && wasFocusInside) {
        if (!moveFocusSafely([triggerBtn])) {
          triggerBtn.focus();
        }
      }
      overlay.classList.toggle('is-open', isOpen);
      triggerBtn.setAttribute('aria-expanded', String(isOpen));
      if (opts.rootClass) {
        document.documentElement.classList.toggle(opts.rootClass, isOpen);
      }
      if (isOpen && opts.initialFocusEl) {
        if (!moveFocusSafely([opts.initialFocusEl])) {
          opts.initialFocusEl.focus();
        }
      }
    }

    function openCliDrawer() {
      setOverlayOpen(cliDrawer, toggleCliBtn, true, { rootClass: 'cli-drawer-open', initialFocusEl: closeCliBtn });
      syncSharedOverlay('cli-drawer', true, { panel: cliDrawer, returnFocusEl: toggleCliBtn, isOpen: function () { return cliDrawer.classList.contains('is-open'); }, close: closeCliDrawer });
      if (ensureCliDrawerModule()) renderCliDrawer();
      else if (window.OrdWorkbenchLoader) coreHelpers.loadChunkWithRecovery(['proof-eval', 'view-action-log', 'cli-drawer'], { errorKey: 'cli-drawer', container: function () { return document.getElementById('cli-log-entries') || cliDrawer; }, label: 'CLI command log drawer', onLoaded: renderCliDrawer, onRetry: openCliDrawer });
    }
    openCliDrawerRef = function () { if (!cliDrawer.classList.contains('is-open')) openCliDrawer(); };
    function closeCliDrawer() {
      syncSharedOverlay('cli-drawer', false);
      setOverlayOpen(cliDrawer, toggleCliBtn, false, { rootClass: 'cli-drawer-open' });
    }

    window.OrdShellCommandDispatcher = function (rawCmd) {
      var cleaned = String(rawCmd || '').replace(/^\$\s*/, '').trim();
      var paletteInput = document.getElementById('command-palette-input');
      if (paletteInput && cleaned) paletteInput.value = '$ ' + cleaned;
      if (window.OrdCommandRouter && typeof window.OrdCommandRouter.dispatch === 'function') {
        return window.OrdCommandRouter.dispatch(rawCmd, { surface: 'palette', activeView: state.activeView });
      }
      return executeCliCommand(rawCmd);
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
        var activeRepo = state.repoId;
        if (shellBus.clearRepoCache) shellBus.clearRepoCache(activeRepo);
        if (shellBus.clearAllBanners) shellBus.clearAllBanners();
        if (window.OrdWorkingCopy && typeof window.OrdWorkingCopy.resetRepo === 'function') window.OrdWorkingCopy.resetRepo(activeRepo);
        if (window.OrdPrWorkbench && typeof window.OrdPrWorkbench.resetRepo === 'function') window.OrdPrWorkbench.resetRepo(activeRepo);
        applyRepositoryState(activeRepo, { skipSave: true, forceFresh: true, workspaceName: 'default', silent: true });
        announceStatus('Reset fixtures for ' + state.data.repo.name + ' on ' + state.data.repo.branch + '.');
      });
    }
    resetFixturesBtn.addEventListener('click', function () {
      var currentView = state.activeView;
      if (shellBus.clearAllCaches) shellBus.clearAllCaches();
      if (shellBus.clearAllBanners) shellBus.clearAllBanners();
      state = createInitialState();
      state.activeView = currentView;
      if (shellBus.store) shellBus.store.reset(state, { reason: 'reset', repoId: state.repoId });
      if (window.OrdWorkingCopy && typeof window.OrdWorkingCopy.reset === 'function') window.OrdWorkingCopy.reset();
      if (window.OrdPrWorkbench && typeof window.OrdPrWorkbench.reset === 'function') window.OrdPrWorkbench.reset();
      moveFocusSafely([toggleSettingsBtn]);
      renderAll();
      if (shellBus.registerAppBaseline) { shellBus.registerAppBaseline(state.repoId, state.activeWorkspaceName || 'default', state); shellBus.updateHeaderIndicators(state); }
      closeSettingsPopover();
      announceStatus('Prototype fixtures reset to initial state.');
    });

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

  window.OrdAppBridge = { mergeBaseFixture: mergeBaseFixture, appendCliLog: appendCliLog, announceStatus: announceStatus, announceAlert: announceAlert, showChunkLoadError: coreHelpers.showChunkLoadError, clearChunkLoadError: coreHelpers.clearChunkLoadError, getRepoId: function () { return state.repoId; }, getState: function () { return state; }, cliEnvelope: cliEnvelope, renderRehearsalMatrix: renderRehearsalMatrix, renderOfflineProofs: renderOfflineProofs, renderGitBridge: renderGitBridge, refreshIndicators: function () { if (shellBus.updateHeaderIndicators) shellBus.updateHeaderIndicators(state); } };
  var mainEl = document.getElementById('main-content');
  if (mainEl) {
    var syncAfterUi = function () { Promise.resolve().then(function () { if (shellBus.updateHeaderIndicators) shellBus.updateHeaderIndicators(state); }); };
    mainEl.addEventListener('click', syncAfterUi); mainEl.addEventListener('change', syncAfterUi);
  }
  wireEvents();
  if (window.location.hash) applyHashRoute(window.location.hash);
  else renderActiveView();
  if (VIEW_TITLES[state.activeView]) document.title = VIEW_TITLES[state.activeView];
  if (shellBus.registerAppBaseline) { shellBus.registerAppBaseline(state.repoId, state.activeWorkspaceName || 'default', state); shellBus.updateHeaderIndicators(state); }
})();
