(function (global) {
  'use strict';

  var FEEDBACK_BANNER_IDS = [
    'resolver-save-feedback',
    'proof-verify-feedback',
    'rehearsal-feedback',
    'agent-action-feedback',
    'opdiff-feedback',
    'key-trust-feedback',
    'hosted-sync-feedback',
    'hosted-policy-feedback',
    'proof-run-status'
  ];

  var APP_CACHE_KEYS = [
    'activeRevId',
    'data',
    'nextActionLogId',
    'selectedConflictId',
    'selectedHunkIndex',
    'resolverProofStatus',
    'selectedBridgeId',
    'selectedBridgeRefFilter',
    'selectedBridgeFilePath',
    'selectedTreeSide',
    'bridgeInspectorMode',
    'selectedProofId',
    'trustedSigners',
    'proofFaults',
    'proofScopeInputs',
    'proofDirty',
    'proofVerifications',
    'proofHighlightKey',
    'selectedLogActor',
    'selectedDelegationNode',
    'selectedOpId',
    'actionLogFilter',
    'actionLogNode',
    'actionLogSelectedId',
    'actionLogFileIndex',
    'actionLogDryRunOpen',
    'actionLogUndoConfirmed',
    'actionLogVerifyCount',
    'rehearsalSelectedPair',
    'rehearsalLastCmd',
    'rehearsalLastJson',
    'rehearsalJsonExpanded',
    'revealedFields',
    'agentStatusFilter',
    'selectedAgentRun',
    'agentPaneMode',
    'agentScopeFilter',
    'selectedAgentProfile',
    'selectedOpLogId',
    'selectedOpDiffRange',
    'opDiffReversed',
    'opDiffBranchFilter',
    'selectedEvologRev',
    'evologWcFilter',
    'focusedEvologRev',
    'selectedBlameFile',
    'selectedBlameRev',
    'blameSignerFilter',
    'selectedProvenanceRevset',
    'selectedKeyShortId',
    'keyLabelDraft',
    'keyRevokeReasonDraft',
    'keyManifestDryRun',
    'keyRotateCounter',
    'selectedHostedPreset',
    'selectedHostedRelease',
    'hostedDisabledItems',
    'hostedClientMode',
    'hostedApproveDigestInput',
    'activeWorkspaceName',
    'sparsePatterns',
    'bisectActive'
  ];

  var appStateCache = Object.create(null);
  var appBaselines = Object.create(null);
  var prStateCache = Object.create(null);
  var prBaselines = Object.create(null);
  var wcDirtyCounts = Object.create(null);
  var prDirtyCounts = Object.create(null);
  var appDirtyCounts = Object.create(null);
  var repoActiveWorkspace = Object.create(null);

  function deepClone(val) {
    return val === undefined ? undefined : JSON.parse(JSON.stringify(val));
  }

  function makeCacheKey(repoId, workspaceName) {
    return String(repoId || 'my-team/app-repo@main') + '::' + String(workspaceName || 'default');
  }

  function snapshotBanners() {
    var out = {};
    FEEDBACK_BANNER_IDS.forEach(function (id) {
      var el = document.getElementById(id);
      if (!el) return;
      out[id] = {
        text: el.textContent || '',
        hidden: el.classList.contains('is-hidden')
      };
    });
    return out;
  }

  function restoreBanners(bannerMap) {
    var map = bannerMap || {};
    FEEDBACK_BANNER_IDS.forEach(function (id) {
      var el = document.getElementById(id);
      if (!el) return;
      var saved = map[id];
      if (saved) {
        el.textContent = saved.text || '';
        if (id === 'proof-run-status') {
          el.classList.toggle('is-hidden', Boolean(saved.hidden || !saved.text));
        }
      } else {
        el.textContent = '';
        if (id === 'proof-run-status') {
          el.classList.add('is-hidden');
        }
      }
    });
  }

  function clearAllBanners() {
    FEEDBACK_BANNER_IDS.forEach(function (id) {
      var el = document.getElementById(id);
      if (!el) return;
      el.textContent = '';
      if (id === 'proof-run-status') {
        el.classList.add('is-hidden');
      }
    });
  }

  function buildAppDirtyFingerprint(state) {
    if (!state || !state.data) return {};
    var d = state.data;
    var banners = snapshotBanners();
    var nonEmptyBanners = {};
    FEEDBACK_BANNER_IDS.forEach(function (id) {
      if (banners[id] && banners[id].text && banners[id].text.trim()) {
        nonEmptyBanners[id] = banners[id].text.trim();
      }
    });
    return {
      conflicts: JSON.stringify(d.conflicts || []),
      actionLog: JSON.stringify(d.actionLog || []),
      bridgeRevisions: JSON.stringify(d.bridgeRevisions || []),
      proofs: JSON.stringify({
        trustedSigners: state.trustedSigners || {},
        proofFaults: state.proofFaults || {},
        proofScopeInputs: state.proofScopeInputs || {},
        proofVerifications: state.proofVerifications || {}
      }),
      rehearsal: JSON.stringify(d.rehearsal || {}),
      agentGuardrails: JSON.stringify({
        data: d.agentGuardrails || {},
        profile: state.selectedAgentProfile || ''
      }),
      opDiffEvolog: JSON.stringify(d.opDiffEvolog || {}),
      keyTrustBlame: JSON.stringify(d.keyTrustBlame || {}),
      hostedPolicy: JSON.stringify({
        data: d.hostedPolicy || {},
        disabled: state.hostedDisabledItems || {},
        preset: state.selectedHostedPreset || ''
      }),
      banners: JSON.stringify(nonEmptyBanners)
    };
  }

  function countAppDirtyDomains(repoId, workspaceName, state) {
    var key = makeCacheKey(repoId, workspaceName);
    var base = appBaselines[key];
    if (!base) return 0;
    var curr = buildAppDirtyFingerprint(state);
    var count = 0;
    var domains = [
      'conflicts',
      'actionLog',
      'bridgeRevisions',
      'proofs',
      'rehearsal',
      'agentGuardrails',
      'opDiffEvolog',
      'keyTrustBlame',
      'hostedPolicy'
    ];
    domains.forEach(function (k) {
      if (curr[k] !== base[k]) count += 1;
    });
    if (count === 0 && curr.banners !== base.banners) {
      count = 1;
    }
    return count;
  }

  function registerAppBaseline(repoId, workspaceName, state) {
    var key = makeCacheKey(repoId, workspaceName);
    appBaselines[key] = buildAppDirtyFingerprint(state);
    appDirtyCounts[key] = 0;
    repoActiveWorkspace[repoId] = workspaceName || 'default';
  }

  function saveStateSnapshot(repoId, workspaceName, state) {
    if (!repoId || !state || !state.data) return;
    var wsName = workspaceName || state.activeWorkspaceName || 'default';
    var key = makeCacheKey(repoId, wsName);
    var slice = {};
    APP_CACHE_KEYS.forEach(function (k) {
      if (Object.prototype.hasOwnProperty.call(state, k)) {
        slice[k] = deepClone(state[k]);
      }
    });
    slice.activeWorkspaceName = wsName;
    appStateCache[key] = {
      repoId: repoId,
      workspaceName: wsName,
      slice: slice,
      banners: snapshotBanners()
    };
    appDirtyCounts[key] = countAppDirtyDomains(repoId, wsName, state);
    repoActiveWorkspace[repoId] = wsName;
  }

  function getStateSnapshot(repoId, workspaceName) {
    var key = makeCacheKey(repoId, workspaceName);
    var entry = appStateCache[key];
    if (!entry) return null;
    return {
      repoId: entry.repoId,
      workspaceName: entry.workspaceName,
      slice: deepClone(entry.slice),
      banners: deepClone(entry.banners)
    };
  }

  function getRepoWorkspace(repoId) {
    return repoActiveWorkspace[repoId] || 'default';
  }

  function setRepoWorkspace(repoId, workspaceName) {
    if (repoId) repoActiveWorkspace[repoId] = workspaceName || 'default';
  }

  function savePrSnapshot(repoId, workspaceName, snapshot) {
    if (!repoId || !snapshot) return;
    var key = makeCacheKey(repoId, workspaceName);
    prStateCache[key] = deepClone(snapshot);
  }

  function getPrSnapshot(repoId, workspaceName) {
    var key = makeCacheKey(repoId, workspaceName);
    var entry = prStateCache[key];
    return entry ? deepClone(entry) : null;
  }

  function serializePrForges(forgesData) {
    var copy = deepClone(forgesData || {});
    var ensure = global.OrdPrWorkbenchComments && global.OrdPrWorkbenchComments.ensureComments;
    if (typeof ensure === 'function') Object.keys(copy).forEach(function (k) { if (copy[k] && Array.isArray(copy[k].items)) copy[k].items.forEach(ensure); });
    return JSON.stringify(copy);
  }

  function registerPrBaseline(repoId, workspaceName, forgesData) {
    var key = makeCacheKey(repoId, workspaceName);
    if (!prBaselines[key]) prBaselines[key] = serializePrForges(forgesData);
  }

  function updatePrDirty(repoId, workspaceName, forgesData) {
    var key = makeCacheKey(repoId, workspaceName);
    var curr = serializePrForges(forgesData);
    if (!prBaselines[key]) prBaselines[key] = curr;
    prDirtyCounts[key] = curr !== prBaselines[key] ? 1 : 0;
    refreshDirtyBadgesFromDom(repoId, workspaceName);
  }

  function setWorkingCopyDirty(repoId, workspaceName, dirtyCount) {
    var key = makeCacheKey(repoId, workspaceName);
    wcDirtyCounts[key] = Math.max(0, Number(dirtyCount) || 0);
    refreshDirtyBadgesFromDom(repoId, workspaceName);
  }

  function clearRepoCache(repoId) {
    var prefix = String(repoId || '') + '::';
    [appStateCache, appBaselines, prStateCache, prBaselines, wcDirtyCounts, prDirtyCounts, appDirtyCounts].forEach(
      function (map) {
        Object.keys(map).forEach(function (k) {
          if (k.indexOf(prefix) === 0) delete map[k];
        });
      }
    );
    delete repoActiveWorkspace[repoId];
  }

  function clearAllCaches() {
    [
      appStateCache,
      appBaselines,
      prStateCache,
      prBaselines,
      wcDirtyCounts,
      prDirtyCounts,
      appDirtyCounts,
      repoActiveWorkspace
    ].forEach(function (map) {
      Object.keys(map).forEach(function (k) {
        delete map[k];
      });
    });
  }

  function getWorkspaceEditCount(repoId, workspaceName) {
    var key = makeCacheKey(repoId, workspaceName);
    return (wcDirtyCounts[key] || 0) + (appDirtyCounts[key] || 0) + (prDirtyCounts[key] || 0);
  }

  function getRepoEditCount(repoId) {
    var prefix = String(repoId || '') + '::';
    var keys = Object.create(null);
    [wcDirtyCounts, appDirtyCounts, prDirtyCounts].forEach(function (map) {
      Object.keys(map).forEach(function (k) {
        if (k.indexOf(prefix) === 0) keys[k] = true;
      });
    });
    var total = 0;
    Object.keys(keys).forEach(function (k) {
      total += (wcDirtyCounts[k] || 0) + (appDirtyCounts[k] || 0) + (prDirtyCounts[k] || 0);
    });
    return total;
  }

  function refreshDirtyBadgesFromDom(repoId, workspaceName, activeRevId) {
    var activeRepo = repoId;
    if (!activeRepo) {
      var repoSel = document.getElementById('repo-selector');
      activeRepo = repoSel && repoSel.value ? repoSel.value : 'my-team/app-repo@main';
    }
    var activeWs = workspaceName || getRepoWorkspace(activeRepo);
    var revClean = String(activeRevId || '').replace(/^#/, '');
    if (!revClean && global.OrdWorkingCopy && typeof global.OrdWorkingCopy.getState === 'function') {
      var wcState = global.OrdWorkingCopy.getState();
      if (wcState && wcState.revId) revClean = String(wcState.revId).replace(/^#/, '');
    }

    var repoEdits = getRepoEditCount(activeRepo);
    var wsEdits = getWorkspaceEditCount(activeRepo, activeWs);

    var repoBadge = document.getElementById('repo-dirty-badge');
    var repoSelEl = document.getElementById('repo-selector');
    if (repoBadge) {
      if (repoEdits > 0) {
        repoBadge.textContent = repoEdits === 1 ? '1 edit' : repoEdits + ' edits';
        repoBadge.hidden = false;
      } else {
        repoBadge.textContent = '';
        repoBadge.hidden = true;
      }
    }
    if (repoSelEl) {
      repoSelEl.setAttribute('data-dirty', repoEdits > 0 ? 'true' : 'false');
    }

    var wsBadge = document.getElementById('workspace-dirty-badge');
    var wsBtn = document.getElementById('workspace-selector');
    if (wsBadge) {
      if (wsEdits > 0) {
        wsBadge.textContent = (revClean ? '#' + revClean + ' \u00b7 ' : '') + 'edited';
        wsBadge.hidden = false;
      } else {
        wsBadge.textContent = '';
        wsBadge.hidden = true;
      }
    }
    if (wsBtn) {
      wsBtn.setAttribute('data-dirty', wsEdits > 0 ? 'true' : 'false');
    }

    var syncedTag = document.getElementById('synced-workspace-tag');
    if (syncedTag) {
      syncedTag.textContent = 'Synced: ws ' + activeWs + (revClean ? ' (#' + revClean + ')' : '');
    }
  }

  function findVisibleHeaderHost(panel) {
    var preferred = panel.querySelector('.pr-center-col .card-header');
    if (preferred && !preferred.classList.contains('sr-only') && !preferred.closest('.sr-only')) {
      return preferred;
    }
    var hosts = panel.querySelectorAll(
      '.panel-header, .card-header, .view-header, .resolver-header, .al-header, .bridge-header, .stream-header, .file-header'
    );
    for (var i = 0; i < hosts.length; i += 1) {
      var candidate = hosts[i];
      if (!candidate.classList.contains('sr-only') && !candidate.closest('.sr-only')) {
        return candidate;
      }
    }
    var child = panel.firstElementChild;
    while (child) {
      if (!child.classList.contains('sr-only') && child.id !== 'pr-workbench-root') {
        return child;
      }
      child = child.nextElementSibling;
    }
    return null;
  }

  function syncViewContextBadges(state) {
    if (!state) return;
    var wsName = state.activeWorkspaceName || 'default';
    var revClean = String(state.activeRevId || '').replace(/^#/, '');
    var label = 'ws: ' + wsName + (revClean ? ' (#' + revClean + ')' : '');
    var panels = document.querySelectorAll('.view-panel[data-view-panel]');
    panels.forEach(function (panel) {
      var viewId = panel.getAttribute('data-view-panel');
      panel.setAttribute('data-active-workspace', wsName);
      if (revClean) panel.setAttribute('data-active-rev', revClean);
      if (viewId === 'working-copy') return;
      var chip = panel.querySelector('.view-ws-context');
      if (chip && chip.closest('.sr-only')) {
        chip.parentNode.removeChild(chip);
        chip = null;
      }
      if (!chip) {
        var host = findVisibleHeaderHost(panel);
        if (host) {
          chip = document.createElement('span');
          chip.className = 'view-ws-context';
          chip.setAttribute('data-purpose', 'view-workspace-context');
          host.appendChild(chip);
        }
      }
      if (chip) {
        chip.textContent = label;
      }
    });
  }

  function updateHeaderIndicators(state) {
    if (!state) return;
    var repoId = state.repoId || 'my-team/app-repo@main';
    var wsName = state.activeWorkspaceName || 'default';
    var key = makeCacheKey(repoId, wsName);
    if (!appBaselines[key]) {
      registerAppBaseline(repoId, wsName, state);
    } else {
      appDirtyCounts[key] = countAppDirtyDomains(repoId, wsName, state);
    }
    refreshDirtyBadgesFromDom(repoId, wsName, state.activeRevId);
    syncViewContextBadges(state);
  }

  function hydratePrRepoState(state, repoId, opts, helpers) {
    var targetWs = opts.workspaceName || getRepoWorkspace(repoId);
    var repoData = helpers.resolveRepoFixture(state.allData, repoId);
    if (state.repoId === repoData.repoId && state.workspaceName === targetWs && !opts.force) return false;
    if (!opts.skipSave) {
      savePrSnapshot(state.repoId, state.workspaceName || 'default', {
        forges: helpers.getRepoData().forges,
        forge: state.forge,
        selectedNumber: state.selectedNumber,
        opts: state.opts,
        previewMode: state.previewMode,
        lastOutput: state.lastOutput
      });
    }
    state.repoId = repoData.repoId;
    state.workspaceName = targetWs;
    var cached = !opts.force ? getPrSnapshot(repoData.repoId, targetWs) : null;
    if (cached) {
      repoData.forges = cached.forges;
      var prKey = makeCacheKey(repoData.repoId, targetWs);
      var isPrDirty = Boolean(prDirtyCounts[prKey]);
      state.forge = isPrDirty ? cached.forge : (repoData.defaultForge || 'github');
      state.selectedNumber = isPrDirty ? cached.selectedNumber : helpers.getForge().defaultId;
      state.opts = cached.opts || state.opts;
      state.previewMode = isPrDirty ? (cached.previewMode || 'create') : 'create';
      state.lastOutput = cached.lastOutput || '';
    } else {
      var pristineRepo = helpers.resolveRepoFixture(deepClone(global.ORD_PR_FIXTURES), repoData.repoId);
      repoData.forges = pristineRepo.forges;
      state.forge = repoData.defaultForge || 'github';
      state.selectedNumber = helpers.getForge().defaultId;
      state.previewMode = 'create';
      state.lastOutput = '';
      registerPrBaseline(repoData.repoId, targetWs, repoData.forges);
    }
    state.openComposerIdx = null;
    state.editOpen = false;
    return { cached: Boolean(cached), repoData: repoData };
  }

  global.OrdShellBus = global.OrdShellBus || {};
  Object.assign(global.OrdShellBus, {
    FEEDBACK_BANNER_IDS: FEEDBACK_BANNER_IDS,
    snapshotBanners: snapshotBanners,
    restoreBanners: restoreBanners,
    clearAllBanners: clearAllBanners,
    registerAppBaseline: registerAppBaseline,
    saveStateSnapshot: saveStateSnapshot,
    getStateSnapshot: getStateSnapshot,
    getRepoWorkspace: getRepoWorkspace,
    setRepoWorkspace: setRepoWorkspace,
    savePrSnapshot: savePrSnapshot,
    getPrSnapshot: getPrSnapshot,
    registerPrBaseline: registerPrBaseline,
    updatePrDirty: updatePrDirty,
    hydratePrRepoState: hydratePrRepoState,
    setWorkingCopyDirty: setWorkingCopyDirty,
    clearRepoCache: clearRepoCache,
    clearAllCaches: clearAllCaches,
    getWorkspaceEditCount: getWorkspaceEditCount,
    getRepoEditCount: getRepoEditCount,
    refreshDirtyBadgesFromDom: refreshDirtyBadgesFromDom,
    updateHeaderIndicators: updateHeaderIndicators
  });
})(window);
