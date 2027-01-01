/* Shared shell state bus, repository selection builder, Action Log renderer,
 * and CLI output formatting helpers for the 10-view Ordinality desktop workbench.
 */
(function (global) {
  'use strict';

  function escapeHtml(str) {
    return String(str)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }

  function normalizeActionLog(data) {
    var items = (data && data.actionLogItems) || {};
    var order = (data && data.actionLogOrder) || Object.keys(items);
    if (!order.length) return data;
    var legacy = Array.isArray(data.actionLog) ? data.actionLog : [];
    var undoCfg = data.actionLogUndo || null;
    data.actionLog = order
      .map(function (id) {
        var item = items[id];
        if (!item) return null;
        var match = legacy.find(function (e) {
          return (
            (e.id && e.id === id) ||
            (item.proofId && e.proofId === item.proofId) ||
            (item.bridgeId && e.changeId === item.bridgeId)
          );
        });
        var actor =
          item.actor === 'bridge' ||
          (item.node === 'root' && String(item.title || '').indexOf('Bridge') !== -1)
            ? 'bridge'
            : item.actor || (match && match.actorType) || 'human';
        var summaryHtml = item.cardSummaryMuted
          ? escapeHtml(item.cardSummaryPrefix || '') +
            ' <span class="summary-mono-ink">' +
            escapeHtml(item.cardSummaryTarget || '') +
            '</span>'
          : '<span class="' +
            (actor === 'agent' ? 'actor-agent' : 'actor-human') +
            '">' +
            escapeHtml(item.cardActorLabel || '') +
            '</span> ' +
            escapeHtml(item.cardVerb || '') +
            ' <span class="' +
            (item.cardSummaryStyle === 'mono' ? 'summary-mono' : 'summary-strong') +
            '">' +
            escapeHtml(item.cardSummaryTarget || '') +
            '</span>';
        var paths =
          item.paths ||
          (match && match.paths) ||
          (item.files || []).map(function (f) {
            return f.path;
          });
        var isUndoTarget = undoCfg && undoCfg.targetRevId === id;
        return Object.assign({}, item, {
          id: id,
          opId: item.opId || (match && match.opId) || 'op_' + id,
          runId:
            item.runId !== undefined
              ? item.runId
              : match && match.runId !== undefined
                ? match.runId
                : isUndoTarget
                  ? undoCfg.runId
                  : null,
          changeId: item.changeId || (match && match.changeId) || item.bridgeId || 'ord-change-' + id,
          actor: actor,
          actorType: actor,
          node: item.node || (match && match.delegationNode) || 'root',
          delegationNode: item.node || (match && match.delegationNode) || 'root',
          timeLabel: item.timeLabel || item.cardTime || 'just now',
          summaryHtml: item.summaryHtml || summaryHtml,
          summaryMuted: Boolean(item.cardSummaryMuted || item.summaryMuted),
          summary:
            item.summary ||
            (match && match.summary) ||
            (item.cardSummaryMuted
              ? (item.cardSummaryPrefix || '') + ' ' + (item.cardSummaryTarget || '')
              : (item.cardActorLabel || '') +
                ' ' +
                (item.cardVerb || '') +
                ' ' +
                (item.cardSummaryTarget || '')),
          warrantTag: item.warrantTag || (isUndoTarget ? undoCfg.warrantTag : null),
          reversible: item.reversible !== false,
          reverted: Boolean(item.reverted),
          preservedLabel:
            item.preservedLabel || (match && match.preservedLabel) || 'prior checkpoints',
          paths: paths
        });
      })
      .filter(Boolean);
    return data;
  }

  function cloneRepoFixtures(repoId) {
    var byRepo = global.ORD_FIXTURES_BY_REPO || {};
    var source = byRepo[repoId] || global.ORD_FIXTURES;
    return normalizeActionLog(JSON.parse(JSON.stringify(source)));
  }

  function syncSelectOptions(selectEl, options, selectedVal) {
    if (!selectEl) return;
    var keyStr = options
      .map(function (o) {
        return o.value + ':' + o.label;
      })
      .join('|');
    if (selectEl.dataset.optionsKey !== keyStr) {
      selectEl.innerHTML = options
        .map(function (o) {
          return (
            '<option value="' +
            escapeHtml(o.value) +
            '">' +
            escapeHtml(o.label) +
            '</option>'
          );
        })
        .join('');
      selectEl.dataset.optionsKey = keyStr;
    }
    if (selectedVal !== undefined && selectedVal !== null) {
      selectEl.value = selectedVal;
    }
  }

  function buildRepoSelections(data, proofState) {
    var bridgeRevs = data.bridgeRevisions || [], firstBridge = bridgeRevs[0];
    var reh = data.rehearsal || {}, pairKeys = Object.keys(reh.pairMatrix || {});
    var opDiff = data.opDiffEvolog || {}, diffKeys = Object.keys(opDiff.diffs || {}), opOps = opDiff.operations || [];
    var ktb = data.keyTrustBlame || {}, blameKeys = Object.keys(ktb.blameFiles || {}), provKeys = Object.keys(ktb.provenanceByRevset || {});
    var defaultRev = data.defaultRevId || (data.actionLogOrder && data.actionLogOrder[0]) || '4091';
    var policyReleases = (data.hostedPolicy && data.hostedPolicy.policyReleases) || [];
    var nextRelease = policyReleases.find(function (r) { return !r.activated; }) || policyReleases[0];
    var conflicts = data.conflicts || [], proofBundles = data.proofBundles || [], actionLog = data.actionLog || [];
    var ag = data.agentGuardrails || {}, agRuns = ag.runs || [];
    var maxActionId = actionLog.reduce(function (acc, entry) {
      var num = parseInt(entry.id, 10);
      return !isNaN(num) && num > acc ? num : acc;
    }, 4092);
    return {
      activeRevId: defaultRev,
      data: data,
      nextActionLogId: maxActionId + 1,
      selectedConflictId: conflicts[0] ? conflicts[0].id : '',
      selectedHunkIndex: 0,
      resolverProofStatus: {},
      selectedBridgeId: firstBridge ? firstBridge.changeId : '',
      selectedBridgeRefFilter: null,
      selectedBridgeFilePath: firstBridge && firstBridge.files && firstBridge.files[0] ? firstBridge.files[0].path : '',
      selectedTreeSide: 'ord',
      bridgeInspectorMode: 'dry-run',
      selectedProofId: proofBundles[0] ? proofBundles[0].bundleId : '',
      trustedSigners: proofState.trustedSigners,
      proofFaults: proofState.proofFaults,
      proofScopeInputs: proofState.proofScopeInputs,
      proofDirty: proofState.proofDirty,
      proofVerifications: proofState.proofVerifications,
      proofHighlightKey: proofState.proofHighlightKey,
      selectedLogActor: 'all',
      selectedDelegationNode: 'all',
      selectedOpId: actionLog[0] ? actionLog[0].opId : '',
      actionLogFilter: 'all',
      actionLogNode: 'all',
      actionLogSelectedId: defaultRev,
      actionLogFileIndex: 0,
      actionLogDryRunOpen: false,
      actionLogUndoConfirmed: false,
      actionLogVerifyCount: 0,
      rehearsalSelectedPair: pairKeys[0] || '',
      rehearsalLastCmd: '$ ord rehearse pairs --base ' + (reh.base || 'main') + ' --json',
      rehearsalLastJson: '',
      rehearsalJsonExpanded: false,
      revealedFields: {},
      agentStatusFilter: 'all',
      selectedAgentRun: agRuns[0] ? agRuns[0].prefix : '',
      agentPaneMode: 'diff',
      agentScopeFilter: '',
      selectedAgentProfile: ag.activeProfile || 'default',
      selectedOpLogId: opOps[0] ? opOps[0].op_id : '',
      selectedOpDiffRange: diffKeys[0] || '',
      opDiffReversed: false,
      opDiffBranchFilter: '',
      selectedEvologRev: '@',
      evologWcFilter: '',
      focusedEvologRev: '', opDiffMode: 'op-diff', evologSnapRev: '', evologCompareRev: '',
      selectedBlameFile: blameKeys[0] || '',
      selectedBlameRev: '',
      blameSignerFilter: '',
      selectedProvenanceRevset: provKeys[0] || 'main..@',
      selectedKeyShortId: ktb.keys && ktb.keys[0] ? ktb.keys[0].short_id : '',
      keyLabelDraft: '',
      keyRevokeReasonDraft: '',
      keyManifestDryRun: false,
      keyRotateCounter: 1,
      selectedHostedPreset: 'strict-evidence',
      selectedHostedRelease: nextRelease ? nextRelease.id : '',
      hostedDisabledItems: { grants: {}, transfers: {}, evidence: {} },
      hostedClientMode: false,
      hostedApproveDigestInput: '',
      activeWorkspaceName: 'default',
      sparsePatterns: ['src/auth/**'],
      bisectActive: false
    };
  }

  function renderActionLogRepoStructure(state) {
    var treeEl = document.getElementById('delegation-tree');
    if (!treeEl || treeEl.dataset.repoId === state.repoId) return;
    treeEl.dataset.repoId = state.repoId;

    var treeNodes = (state.data && state.data.actionLogTree) || [];
    treeEl.innerHTML = treeNodes
      .map(function (node) {
        var liCls =
          node.indent === 1
            ? ' class="tree-indent-1"'
            : node.indent === 2
              ? ' class="tree-indent-2"'
              : '';
        if (node.kind === 'agent') {
          return (
            '<li' +
            liCls +
            '><button class="tree-node tree-node-agent" data-node="' +
            escapeHtml(node.id) +
            '" aria-pressed="false" type="button">' +
            '<span class="tree-agent-header"><span class="tree-agent-name">' +
            escapeHtml(node.label) +
            '</span></span>' +
            '<span class="tree-agent-meta">' +
            escapeHtml(node.meta || '') +
            '</span>' +
            '<span class="tree-agent-scope" id="warrant-scope-chip">' +
            escapeHtml(node.scope || '') +
            '</span></button></li>'
          );
        }
        var inner =
          node.kind === 'root'
            ? '<span class="tree-node-root">' + escapeHtml(node.label) + '</span>'
            : '<span>' + escapeHtml(node.label) + '</span>';
        return (
          '<li' +
          liCls +
          '><button class="tree-node" data-node="' +
          escapeHtml(node.id) +
          '" aria-pressed="false" type="button">' +
          inner +
          '</button></li>'
        );
      })
      .join('');
  }

  function formatCliLogOutput(state, repoLabel, hasExplicitFilter, matchesFilterFn) {
    if (state.activeView === 'rehearsal-matrix' && !hasExplicitFilter) {
      var cands = (state.data.rehearsal && state.data.rehearsal.candidates) || [];
      return (
        'repo: ' +
        repoLabel +
        '\n' +
        cands
          .map(function (c) {
            return c.id + ' ' + c.name;
          })
          .join('\n')
      );
    }
    var entries = (state.data && state.data.actionLog) || [];
    var matchingItems = entries.filter(function (item) {
      if (!item) return false;
      if (typeof matchesFilterFn === 'function') return matchesFilterFn(item);
      var actor = item.actor || item.actorType || 'human';
      var node = item.node || item.delegationNode || 'root';
      var actorMatch = state.actionLogFilter === 'all' || actor === state.actionLogFilter;
      var nodeMatch =
        state.actionLogNode === 'all' || state.actionLogNode === 'root' || node === state.actionLogNode;
      return actorMatch && nodeMatch;
    });
    return (
      'repo: ' +
      repoLabel +
      '\n' +
      (matchingItems.length === 0
        ? '0 matching action log events.'
        : matchingItems
            .map(function (item) {
              return (
                '#' +
                item.id +
                '  ' +
                (item.node || item.delegationNode) +
                '  ' +
                item.title +
                (item.reverted ? ' (Reverted)' : '')
              );
            })
            .join('\n'))
    );
  }

  /* ── Centralized Reactive Store & Pub-Sub Event Bus ───────────────────── */
  var MORE_VIEW_IDS = [
    'rehearsal-matrix',
    'agent-guardrails',
    'op-diff-evolog',
    'key-trust-blame',
    'hosted-policy-gates'
  ];

  function createWorkbenchStore() {
    var appState = null;
    var hooks = {};
    var listeners = {};
    var keyedListeners = {};
    var unreadImpacts = {};
    var impactedBundles = {};
    var impactedActionIds = {};
    var impactedOpIds = {};
    var signerMeta = {};
    var lastRevocationBanner = null;
    var pendingViews = {};
    var rafId = null;

    function on(eventType, handler) {
      if (typeof handler !== 'function') return function () {};
      if (!listeners[eventType]) listeners[eventType] = [];
      listeners[eventType].push(handler);
      return function () { off(eventType, handler); };
    }
    function off(eventType, handler) {
      if (!listeners[eventType]) return;
      listeners[eventType] = listeners[eventType].filter(function (fn) { return fn !== handler; });
    }
    function subscribe(key, eventType, handler) {
      var mapKey = String(key) + '::' + String(eventType);
      if (keyedListeners[mapKey]) off(eventType, keyedListeners[mapKey]);
      keyedListeners[mapKey] = handler;
      return on(eventType, handler);
    }
    function emit(eventType, payload) {
      var run = function (fn) { try { fn(payload, eventType); } catch (_err) {} };
      (listeners[eventType] || []).slice().forEach(run);
      (listeners['*'] || []).slice().forEach(run);
    }

    function resolveKeyAliases(key, data) {
      var aliases = [];
      if (!key) return aliases;
      if (key.label) aliases.push(key.label);
      if (key.short_id) aliases.push(key.short_id);
      var bundles = (data && data.proofBundles) || [];
      var trustedMap = (data && data.trustedSigners) || {};
      var allSigners = Object.keys(trustedMap);
      bundles.forEach(function (b) {
        if (b && b.signer && allSigners.indexOf(b.signer) === -1) allSigners.push(b.signer);
      });
      var keys = (data && data.keyTrustBlame && data.keyTrustBlame.keys) || [];
      var exactLabels = {};
      keys.forEach(function (k) {
        if (k.label) exactLabels[k.label] = true;
      });
      if (key.active_device) {
        allSigners.forEach(function (s) {
          if (!exactLabels[s] && s.indexOf('human-') === 0 && aliases.indexOf(s) === -1) {
            aliases.push(s);
          }
        });
      } else if (!key.archived) {
        var shortPrefix = String(key.short_id || '').slice(0, 6);
        bundles.forEach(function (b) {
          if (
            b &&
            b.signer &&
            !exactLabels[b.signer] &&
            shortPrefix &&
            String(b.bundleId || '').indexOf(shortPrefix) !== -1 &&
            aliases.indexOf(b.signer) === -1
          ) {
            aliases.push(b.signer);
          }
        });
        if (aliases.length === 2 && key.trusted) {
          allSigners.forEach(function (s) {
            if (!exactLabels[s] && s.indexOf('agent-') === 0 && aliases.indexOf(s) === -1) {
              aliases.push(s);
            }
          });
        }
      }
      return aliases;
    }

    function findKeyForSigner(signerId) {
      if (!appState || !appState.data || !appState.data.keyTrustBlame) return null;
      var keys = appState.data.keyTrustBlame.keys || [];
      for (var i = 0; i < keys.length; i++) {
        var k = keys[i];
        if (k.short_id === signerId || k.label === signerId) return k;
        var aliases = resolveKeyAliases(k, appState.data);
        if (aliases.indexOf(signerId) !== -1) return k;
      }
      return null;
    }

    function syncSignerTrustFromState() {
      signerMeta = {};
      if (!appState || !appState.data) return;
      var data = appState.data;
      if (!appState.trustedSigners) appState.trustedSigners = {};
      var keys = (data.keyTrustBlame && data.keyTrustBlame.keys) || [];
      keys.forEach(function (k) {
        var aliases = resolveKeyAliases(k, data);
        var entry = {
          trusted: Boolean(k.trusted) && !k.revoked,
          revoked: Boolean(k.revoked),
          reason: k.revocation_reason || null,
          keyShortId: k.short_id,
          keyLabel: k.label,
          aliases: aliases,
          syncedFromKeyTrust: false
        };
        aliases.forEach(function (alias) {
          signerMeta[alias] = entry;
          if (Object.prototype.hasOwnProperty.call(appState.trustedSigners, alias)) {
            appState.trustedSigners[alias] = entry.trusted;
          }
        });
      });
    }

    function getSignerStatus(signerId) {
      if (signerMeta[signerId]) return signerMeta[signerId];
      var trusted = appState && appState.trustedSigners && Object.prototype.hasOwnProperty.call(appState.trustedSigners, signerId)
        ? Boolean(appState.trustedSigners[signerId])
        : true;
      return { trusted: trusted, revoked: false, reason: null, keyShortId: null, keyLabel: signerId, aliases: [signerId], syncedFromKeyTrust: false };
    }
    function isSignerTrusted(signerId) { return Boolean(getSignerStatus(signerId).trusted); }

    function markViewImpact(viewName, severity) {
      if (!viewName) return;
      if (appState && appState.activeView === viewName) return;
      var cur = unreadImpacts[viewName] || { count: 0, severity: 'info' };
      cur.count += 1;
      if (severity === 'danger') cur.severity = 'danger';
      unreadImpacts[viewName] = cur;
      syncNavImpactBadges(appState ? appState.activeView : '');
      emit('impact:changed', { unreadImpacts: unreadImpacts });
    }

    function clearViewImpact(viewName) {
      if (!viewName || !unreadImpacts[viewName]) return;
      delete unreadImpacts[viewName];
      syncNavImpactBadges(appState ? appState.activeView : viewName);
      emit('impact:changed', { unreadImpacts: unreadImpacts });
    }

    function syncNavImpactBadges(activeView) {
      var tabs = document.querySelectorAll('.unified-header .nav-tab[data-view]');
      tabs.forEach(function (tab) {
        var view = tab.getAttribute('data-view');
        var impact = unreadImpacts[view];
        var existing = tab.querySelector('.nav-impact-badge');
        if (impact && impact.count > 0 && view !== activeView) {
          if (!existing) {
            existing = document.createElement('span');
            existing.className = 'nav-impact-badge';
            tab.appendChild(existing);
          }
          existing.textContent = String(impact.count);
          existing.setAttribute('data-impact-count', String(impact.count));
          existing.setAttribute(
            'aria-label',
            impact.count + (impact.count === 1 ? ' cross-view update' : ' cross-view updates')
          );
          existing.classList.toggle('is-danger', impact.severity === 'danger');
        } else if (existing) {
          existing.remove();
        }
      });

      var moreSummary = document.querySelector('#more-views-menu > .more-views-summary');
      if (moreSummary) {
        var totalMore = 0;
        var hasDanger = false;
        MORE_VIEW_IDS.forEach(function (v) {
          if (v !== activeView && unreadImpacts[v] && unreadImpacts[v].count > 0) {
            totalMore += unreadImpacts[v].count;
            if (unreadImpacts[v].severity === 'danger') hasDanger = true;
          }
        });
        var existingMore = moreSummary.querySelector('.nav-impact-badge');
        if (totalMore > 0) {
          if (!existingMore) {
            existingMore = document.createElement('span');
            existingMore.className = 'nav-impact-badge';
            moreSummary.appendChild(existingMore);
          }
          existingMore.textContent = String(totalMore);
          existingMore.setAttribute('data-impact-count', String(totalMore));
          existingMore.setAttribute(
            'aria-label',
            totalMore + (totalMore === 1 ? ' More Views update' : ' More Views updates')
          );
          existingMore.classList.toggle('is-danger', hasDanger);
        } else if (existingMore) {
          existingMore.remove();
        }
      }
    }

    function scheduleRender(views) {
      (views || []).forEach(function (v) {
        pendingViews[v] = true;
      });
      if (rafId !== null) return;
      var run = function () {
        rafId = null;
        flushPendingRenders();
      };
      if (typeof global.requestAnimationFrame === 'function') {
        rafId = global.requestAnimationFrame(run);
      } else {
        rafId = global.setTimeout(run, 0);
      }
    }

    function flushPendingRenders(onlyView) {
      if (onlyView) {
        if (!pendingViews[onlyView]) return;
        delete pendingViews[onlyView];
        if (typeof hooks.renderView === 'function') hooks.renderView(onlyView);
        return;
      }
      var list = Object.keys(pendingViews);
      pendingViews = {};
      list.forEach(function (v) {
        if (typeof hooks.renderView === 'function') hooks.renderView(v);
      });
    }

    function defaultHumanNode() {
      var tree = (appState && appState.data && appState.data.actionLogTree) || [];
      var found = tree.find(function (n) {
        return n && n.kind === 'human';
      });
      return found ? found.id : 'human:dan';
    }

    function activeDeviceLabel() {
      var keys =
        (appState &&
          appState.data &&
          appState.data.keyTrustBlame &&
          appState.data.keyTrustBlame.keys) ||
        [];
      var active = keys.find(function (k) {
        return k.active_device;
      });
      return active ? active.label : 'workstation-primary';
    }

    function mutateSignerKey(action, payload) {
      if (!appState || !appState.data) return null;
      var opts = payload || {};
      var sourceView = opts.sourceView || appState.activeView || 'key-trust-blame';
      var key = opts.key || findKeyForSigner(opts.shortId || opts.signerId);
      var signerIds = [];
      if (key) {
        signerIds = resolveKeyAliases(key, appState.data);
      } else if (opts.signerId) {
        signerIds = [opts.signerId];
      }

      if (action === 'revoke' && key) {
        key.revoked = true;
        key.trusted = false;
        key.scope = 'none';
        key.revocation_reason = opts.reason || key.revocation_reason || 'lost-device';
      } else if (action === 'untrust') {
        if (key) {
          key.trusted = false;
          key.scope = 'none';
        }
      } else if (action === 'trust') {
        if (key && !key.revoked) {
          key.trusted = true;
          key.scope = opts.scope || 'local';
        }
      }

      var trustedVal =
        action === 'revoke' || action === 'untrust'
          ? false
          : action === 'trust'
            ? true
            : key
              ? Boolean(key.trusted) && !key.revoked
              : true;
      var revokedVal = action === 'revoke' || Boolean(key && key.revoked);
      var reasonVal = revokedVal ? (opts.reason || (key && key.revocation_reason) || 'lost-device') : null;

      var metaEntry = {
        trusted: trustedVal,
        revoked: revokedVal,
        reason: reasonVal,
        keyShortId: key ? key.short_id : opts.shortId || null,
        keyLabel: key ? key.label : opts.signerId || '',
        aliases: signerIds,
        syncedFromKeyTrust: sourceView === 'key-trust-blame'
      };

      signerIds.forEach(function (alias) {
        signerMeta[alias] = metaEntry;
        appState.trustedSigners[alias] = trustedVal;
      });

      var affectedBundles = [];
      (appState.data.proofBundles || []).forEach(function (b) {
        if (signerIds.indexOf(b.signer) !== -1) {
          affectedBundles.push(b.bundleId);
          delete appState.proofVerifications[b.bundleId];
          delete appState.resolverProofStatus[b.bundleId];
          if (sourceView === 'key-trust-blame') {
            appState.proofDirty[b.bundleId] = false;
            impactedBundles[b.bundleId] = {
              reason: reasonVal,
              action: action,
              signer: b.signer
            };
          } else {
            appState.proofDirty[b.bundleId] = true;
          }
        }
      });

      if (sourceView === 'key-trust-blame' && affectedBundles.length > 0 && (action === 'revoke' || action === 'untrust')) {
        var primaryBundle = (appState.data.proofBundles || []).find(function (b) {
          return b.bundleId === affectedBundles[0];
        });
        lastRevocationBanner = {
          action: action,
          signer: primaryBundle ? primaryBundle.signer : metaEntry.keyLabel,
          keyLabel: metaEntry.keyLabel,
          keyShortId: metaEntry.keyShortId,
          reason: reasonVal || 'untrusted locally',
          bundleIds: affectedBundles.slice()
        };
      } else if (action === 'trust' && lastRevocationBanner && signerIds.indexOf(lastRevocationBanner.signer) !== -1) {
        lastRevocationBanner = null;
      }

      var actionEntry = null;
      if (typeof hooks.recordActionLogEntry === 'function') {
        var targetLabel = key ? key.label : opts.signerId || 'signer';
        var shortLabel = key ? key.short_id : opts.shortId || targetLabel;
        var title =
          action === 'revoke'
            ? 'Signer Key Revoked'
            : action === 'rotate'
              ? 'Device Key Rotated'
              : action === 'import'
                ? 'Signer Manifest Imported'
                : trustedVal
                  ? 'Signer Key Trusted'
                  : 'Signer Key Untrusted';
        var verb =
          action === 'revoke'
            ? 'revoked signer key'
            : action === 'rotate'
              ? 'rotated device key to'
              : action === 'import'
                ? 'imported signer manifest'
                : trustedVal
                  ? 'trusted signer key'
                  : 'untrusted signer key';
        var summaryText =
          targetLabel +
          (action === 'revoke' && reasonVal ? ' (' + reasonVal + ')' : ' (' + shortLabel + ')');
        actionEntry = hooks.recordActionLogEntry({
          title: title,
          actor: 'human',
          node: defaultHumanNode(),
          paths: ['.ord/trust'],
          proofId: affectedBundles[0] || undefined,
          summary: verb + ' ' + summaryText,
          summaryHtml:
            '<span class="actor-human">Key Trust</span> ' +
            escapeHtml(verb) +
            ' <span class="summary-mono">' +
            escapeHtml(summaryText) +
            '</span>',
          impacted: true,
          skipRender: true
        });
        if (actionEntry) impactedActionIds[actionEntry.id] = true;
      }

      var trustAffected = affectedBundles.length > 0 || action === 'revoke' || action === 'untrust' || action === 'trust', impactSev = action === 'revoke' || !trustedVal ? 'danger' : 'info';
      if (sourceView !== 'offline-proofs' && trustAffected) {
        markViewImpact('offline-proofs', impactSev);
      }
      if (sourceView !== 'pr-workbench' && trustAffected) {
        markViewImpact('pr-workbench', impactSev);
      }
      if (sourceView !== 'action-log' && actionEntry) markViewImpact('action-log', 'info');
      if (sourceView !== 'key-trust-blame' && key) markViewImpact('key-trust-blame', 'info');

      var viewsToRender = ['action-log', 'offline-proofs', 'conflict-resolver', 'pr-workbench'];
      if (sourceView !== 'key-trust-blame') viewsToRender.push('key-trust-blame');
      scheduleRender(viewsToRender);

      var eventPayload = {
        action: action,
        key: key,
        signerIds: signerIds,
        trusted: trustedVal,
        revoked: revokedVal,
        reason: reasonVal,
        affectedBundles: affectedBundles,
        actionEntry: actionEntry,
        sourceView: sourceView
      };
      emit('signer-trust:changed', eventPayload);
      return eventPayload;
    }

    function getHostedSyncStatus() {
      var st =
        appState &&
        appState.data &&
        appState.data.hostedPolicy &&
        appState.data.hostedPolicy.status;
      return {
        syncEnabled: st ? Boolean(st.sync_enabled) : true,
        enrolled: st ? Boolean(st.enrolled) : true,
        target: st ? st.target : 'refs/heads/main',
        activePolicyVersion: st ? st.active_policy_version : 1
      };
    }

    function setHostedSyncEnabled(enabled, meta) {
      if (!appState || !appState.data || !appState.data.hostedPolicy) return null;
      var opts = meta || {};
      var sourceView = opts.sourceView || appState.activeView || 'hosted-policy-gates';
      var st = appState.data.hostedPolicy.status;
      st.sync_enabled = Boolean(enabled);
      if (opts.enrolled !== undefined) {
        st.enrolled = Boolean(opts.enrolled);
      }
      var actionEntry = null;
      if (typeof hooks.recordActionLogEntry === 'function') {
        var stateLabel = st.sync_enabled ? 'Hosted Sync Enabled' : 'Hosted Sync Disabled';
        var desc = st.sync_enabled
          ? 'enabled hosted transfer sync gate for ' + st.target
          : 'disabled hosted transfer sync gate (local-only mode) for ' + st.target;
        actionEntry = hooks.recordActionLogEntry({
          title: stateLabel,
          actor: 'human',
          node: defaultHumanNode(),
          paths: ['.ord/hosted-policy.toml'],
          summary: desc,
          summaryHtml:
            '<span class="actor-human">Hosted Policy</span> ' +
            escapeHtml(desc),
          impacted: true,
          skipRender: true
        });
        if (actionEntry) impactedActionIds[actionEntry.id] = true;
      }

      markViewImpact('pr-workbench', st.sync_enabled ? 'info' : 'danger');
      markViewImpact('agent-guardrails', st.sync_enabled ? 'info' : 'danger');
      if (sourceView !== 'action-log' && actionEntry) {
        markViewImpact('action-log', 'info');
      }

      scheduleRender(['action-log', 'agent-guardrails']);

      var payload = Object.assign(getHostedSyncStatus(), {
        actionEntry: actionEntry,
        sourceView: sourceView
      });
      emit('hosted-policy:sync-changed', payload);
      return payload;
    }

    function dispatchWorkspaceMutation(payload) {
      if (!appState || !appState.data) return null;
      var opts = payload || {}, sourceView = opts.sourceView || appState.activeView || 'working-copy';
      var opType = opts.opType || 'workspace_mutation', cleanRev = '';
      if (opts.revId) { cleanRev = String(opts.revId).replace(/^#/, ''); }
      else if (opts.bumpRev) { var curMatch = String(appState.activeRevId || '').match(/(\d+)/); cleanRev = String(curMatch ? parseInt(curMatch[1], 10) + 1 : 4092); }
      var revWithHash = cleanRev ? '#' + cleanRev : '';
      var resolveText = function (val, fallback) { return typeof val === 'function' ? val(revWithHash, cleanRev) : (val !== undefined && val !== null ? String(val) : fallback); };
      var title = resolveText(opts.title, 'Workspace Mutation'), summary = resolveText(opts.summary, title);
      var summaryHtml = resolveText(opts.summaryHtml, '<span class="actor-human">' + escapeHtml(opts.sourceLabel || 'Workspace') + '</span> ' + escapeHtml(summary));
      var opDescription = resolveText(opts.opDescription, summary);
      var paths = Array.isArray(opts.paths) && opts.paths.length > 0 ? opts.paths : ['src/auth/token.rs'];
      var actionEntry = null;
      if (typeof hooks.recordActionLogEntry === 'function') {
        var actionPayload = { title: title, actor: opts.actor || 'human', node: opts.node || defaultHumanNode(), paths: paths, summary: summary, summaryHtml: summaryHtml, impacted: true, skipRender: true };
        if (opts.stats) actionPayload.stats = opts.stats;
        if (Array.isArray(opts.files) && opts.files.length > 0) actionPayload.files = opts.files;
        if (cleanRev && !opts.skipSyncRev) {
          var existingAction = (appState.data.actionLog || []).some(function (entry) { return String(entry.id || '').replace(/^#/, '') === cleanRev; });
          if (!existingAction) {
            actionPayload.id = cleanRev;
            var parsedRevNum = parseInt(cleanRev, 10);
            if (!isNaN(parsedRevNum) && (!appState.nextActionLogId || appState.nextActionLogId <= parsedRevNum)) appState.nextActionLogId = parsedRevNum + 1;
          }
        }
        actionEntry = hooks.recordActionLogEntry(actionPayload);
        if (actionEntry) impactedActionIds[actionEntry.id] = true;
      }
      var opRecord = null;
      if (appState.data.opDiffEvolog && Array.isArray(appState.data.opDiffEvolog.operations)) {
        var opsList = appState.data.opDiffEvolog.operations, suffix = opts.opIdSuffix || String(opType).replace(/[^a-z0-9]/gi, '').slice(0, 2) || 'mu';
        var baseOpId = 'op_' + (actionEntry ? actionEntry.id : Date.now().toString(16).slice(-4)) + suffix;
        var opId = opsList.some(function (o) { return o.op_id === baseOpId; }) ? baseOpId + opsList.length : baseOpId;
        opRecord = { op_id: opId, op_type: opType, timestamp: new Date().toISOString().replace(/\.\d{3}Z$/, 'Z'), signer: activeDeviceLabel(), working_copy: actionEntry ? actionEntry.changeId : (cleanRev ? 'ord-change-' + cleanRev : 'ord-change-wc'), description: opDescription, impacted: true };
        opsList.unshift(opRecord);
        impactedOpIds[opId] = true;
      }
      if (!opts.skipSyncRev) {
        if (cleanRev && typeof hooks.syncSharedRevisionContext === 'function') hooks.syncSharedRevisionContext(cleanRev, { fromWorkingCopy: sourceView === 'working-copy' });
        if (actionEntry) { appState.actionLogSelectedId = actionEntry.id; appState.selectedOpId = actionEntry.opId; appState.actionLogFileIndex = 0; }
        if (typeof hooks.updateHeaderIndicators === 'function') hooks.updateHeaderIndicators(appState);
        else if (global.OrdShellBus && typeof global.OrdShellBus.updateHeaderIndicators === 'function') global.OrdShellBus.updateHeaderIndicators(appState);
      }
      if (sourceView !== 'action-log' && actionEntry) markViewImpact('action-log', opts.severity || 'info');
      if (sourceView !== 'op-diff-evolog' && opRecord) markViewImpact('op-diff-evolog', opts.severity || 'info');
      scheduleRender(['action-log', 'op-diff-evolog']);
      var eventPayload = { opType: opType, revId: revWithHash || null, cleanRev: cleanRev || null, title: title, summary: summary, paths: paths, actionEntry: actionEntry, opRecord: opRecord, sourceView: sourceView };
      if (!opts.suppressEvent) emit('workspace:mutated', eventPayload);
      return eventPayload;
    }

    function dispatchWorkingCopyHunk(payload) {
      if (!appState || !appState.data) return null;
      var opts = payload || {}, isRestore = opts.action === 'restore';
      var filePath = opts.filePath || 'src/auth/token.rs', hunkHeader = opts.hunkHeader || '@@ hunk @@', sourceView = opts.sourceView || 'working-copy';
      var verb = isRestore ? 'restored hunk in' : 'reverted hunk in';
      var res = dispatchWorkspaceMutation({
        sourceView: sourceView, sourceLabel: 'Working Copy', revId: opts.revId || null, skipSyncRev: true, suppressEvent: true,
        opType: isRestore ? 'restore_hunk' : 'revert_hunk', opIdSuffix: isRestore ? 'rs' : 'rv',
        title: isRestore ? 'Hunk Restored' : 'Hunk Reverted', paths: [filePath],
        summary: (isRestore ? 'Restored hunk ' : 'Reverted hunk ') + hunkHeader + ' in ' + filePath,
        summaryHtml: '<span class="actor-human">Working Copy</span> ' + escapeHtml(verb) + ' <span class="summary-mono">' + escapeHtml(filePath) + '</span>',
        opDescription: (isRestore ? 'restore hunk ' : 'revert hunk ') + hunkHeader + ' in ' + filePath
      });
      var eventPayload = { action: isRestore ? 'restore' : 'revert', filePath: filePath, hunkHeader: hunkHeader, hunkId: opts.hunkId || null, revId: opts.revId || null, actionEntry: res ? res.actionEntry : null, opRecord: res ? res.opRecord : null, sourceView: sourceView };
      emit('working-copy:hunk-mutated', eventPayload); return eventPayload;
    }

    function init(nextState, nextHooks) {
      appState = nextState;
      if (nextHooks) hooks = nextHooks;
      unreadImpacts = {};
      impactedBundles = {};
      impactedActionIds = {};
      impactedOpIds = {};
      lastRevocationBanner = null;
      pendingViews = {};
      if (rafId !== null) {
        if (typeof global.cancelAnimationFrame === 'function') global.cancelAnimationFrame(rafId);
        rafId = null;
      }
      syncSignerTrustFromState();
      syncNavImpactBadges(appState ? appState.activeView : '');
    }

    function reset(nextState, meta) {
      init(nextState, hooks);
      emit('store:reset', Object.assign({ repoId: nextState ? nextState.repoId : '' }, meta || {}));
    }

    return {
      init: init,
      reset: reset,
      on: on,
      off: off,
      subscribe: subscribe,
      emit: emit,
      getSignerStatus: getSignerStatus,
      isSignerTrusted: isSignerTrusted,
      mutateSignerKey: mutateSignerKey,
      getHostedSyncStatus: getHostedSyncStatus,
      setHostedSyncEnabled: setHostedSyncEnabled,
      dispatchWorkingCopyHunk: dispatchWorkingCopyHunk,
      dispatchWorkspaceMutation: dispatchWorkspaceMutation,
      markViewImpact: markViewImpact,
      clearViewImpact: clearViewImpact,
      syncNavImpactBadges: syncNavImpactBadges,
      flushPendingRenders: flushPendingRenders,
      isBundleImpacted: function (bundleId) { return Boolean(impactedBundles[bundleId]); },
      isActionImpacted: function (actionId) { return Boolean(impactedActionIds[actionId]); },
      isOpImpacted: function (opId) { return Boolean(impactedOpIds[opId]); },
      getRevocationBanner: function (bundleId) {
        if (!lastRevocationBanner) return null;
        return !bundleId || lastRevocationBanner.bundleIds.indexOf(bundleId) !== -1 ? lastRevocationBanner : null;
      },
      getUnreadImpacts: function () { return JSON.parse(JSON.stringify(unreadImpacts)); }
    };
  }

  var workbenchStore = createWorkbenchStore();

  function renderOfflineProofSyncBanner(bundle, switchViewFn) {
    var metaEl = document.getElementById('proof-detail-meta');
    if (!metaEl || !metaEl.parentNode) return;
    var existing = document.getElementById('proof-sync-banner');
    var banner = bundle ? workbenchStore.getRevocationBanner(bundle.bundleId) : null;
    if (!banner) {
      if (existing) existing.remove();
      return;
    }
    if (!existing) {
      existing = document.createElement('div');
      existing.id = 'proof-sync-banner';
      existing.className = 'proof-sync-banner';
      existing.setAttribute('role', 'status');
      metaEl.parentNode.insertBefore(existing, metaEl);
    }
    var verb = banner.action === 'revoke' ? 'revoked' : 'untrusted';
    existing.innerHTML =
      '<span class="proof-sync-banner-text">Synced from Key Trust &amp; Blame: signer <code class="mono">' +
      escapeHtml(banner.signer) +
      '</code> ' +
      escapeHtml(verb) +
      ' (' +
      escapeHtml(banner.reason) +
      ')</span>' +
      '<button type="button" class="link-btn proof-sync-banner-link" id="proof-sync-view-action-log">View in Action Log</button>';
    var linkBtn = document.getElementById('proof-sync-view-action-log');
    if (linkBtn && typeof switchViewFn === 'function') {
      linkBtn.addEventListener('click', function () {
        switchViewFn('action-log');
      });
    }
  }

  function syncPrLifecycleGate(lifecycleBar, syncBtn) {
    if (!lifecycleBar) return;
    var status = workbenchStore.getHostedSyncStatus();
    var pill = document.getElementById('pr-sync-gate-status');
    if (!pill) {
      pill = document.createElement('span');
      pill.id = 'pr-sync-gate-status';
      lifecycleBar.appendChild(pill);
    }
    pill.className = 'pr-sync-gate-pill ' + (status.syncEnabled ? 'is-enabled' : 'is-local-only');
    pill.textContent = status.syncEnabled ? 'Sync Gate: Enabled' : 'Sync Gate: Local-Only';
    if (syncBtn) {
      syncBtn.title = status.syncEnabled
        ? 'Preview stacked branch sync'
        : 'Hosted transfer sync disabled in Hosted Policy (local-only mode)';
      syncBtn.classList.toggle('is-sync-gated', !status.syncEnabled);
    }
  }

  var DEFAULT_REPO_ID = 'my-team/app-repo@main', routeIntentToken = 0;
  var activeRouteIntent = { token: 0, view: 'working-copy', repoId: DEFAULT_REPO_ID, revId: null, explicitRev: false };
  function normalizeRouteIntent(route) {
    var r = route || {}, rawRev = r.revId !== undefined ? r.revId : r.rev, cleanRev = rawRev ? String(rawRev).replace(/^#/, '') : null;
    return { view: r.view || 'working-copy', repoId: r.repoId || r.repo || DEFAULT_REPO_ID, revId: cleanRev || null, explicitRev: Boolean(r.explicitRev !== undefined ? r.explicitRev : cleanRev) };
  }
  function setRouteIntent(route) { var n = normalizeRouteIntent(route); activeRouteIntent = { token: ++routeIntentToken, view: n.view, repoId: n.repoId, revId: n.revId, explicitRev: n.explicitRev }; return Object.assign({}, activeRouteIntent); }
  function getRouteIntent() { return Object.assign({}, activeRouteIntent); }
  global.OrdShellBus = { DEFAULT_REPO_ID: DEFAULT_REPO_ID, normalizeRouteIntent: normalizeRouteIntent, setRouteIntent: setRouteIntent, getRouteIntent: getRouteIntent, cloneRepoFixtures: cloneRepoFixtures, normalizeActionLog: normalizeActionLog, syncSelectOptions: syncSelectOptions, buildRepoSelections: buildRepoSelections, renderActionLogRepoStructure: renderActionLogRepoStructure, formatCliLogOutput: formatCliLogOutput, store: workbenchStore, renderOfflineProofSyncBanner: renderOfflineProofSyncBanner, syncPrLifecycleGate: syncPrLifecycleGate };
})(window);
