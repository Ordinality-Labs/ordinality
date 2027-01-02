/* Interactive Branches & Tags drawer (`ord branch`, `ord tag`, `ord switch`) and
 * History Revision Action controls (`ord cherry-pick <rev>`, `ord revert <rev>`, `ord abandon <rev>`,
 * `ord describe`, `ord restore`, `ord verify`) for #view-working-copy and #view-op-diff-evolog.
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

  function escapeAttrValue(value) {
    return String(value).replace(/\\/g, '\\\\').replace(/"/g, '\\"');
  }

  function preserveFocus(container, renderFn, options) {
    if (global.OrdFocusManager && typeof global.OrdFocusManager.preserveFocus === 'function') {
      return global.OrdFocusManager.preserveFocus(container, renderFn, options);
    }
    renderFn();
    return null;
  }

  function moveFocusSafely(candidates, options) {
    if (global.OrdFocusManager && typeof global.OrdFocusManager.moveFocusSafely === 'function') {
      return global.OrdFocusManager.moveFocusSafely(candidates, options);
    }
    var list = Array.isArray(candidates) ? candidates : [candidates];
    for (var i = 0; i < list.length; i += 1) {
      var target = list[i];
      if (target && typeof target.focus === 'function') {
        target.focus();
        return target;
      }
    }
    return null;
  }

  function findFirstFocusable(container) {
    if (!container) return null;
    if (global.OrdFocusManager && typeof global.OrdFocusManager.findFirstFocusable === 'function') {
      return global.OrdFocusManager.findFirstFocusable(container);
    }
    return container.querySelector('button:not([disabled]), input:not([disabled]), a[href]');
  }

  function syncOverlay(id, isOpen, entry) {
    if (!global.OrdAriaState) return;
    if (typeof global.OrdAriaState.syncOverlay === 'function') {
      global.OrdAriaState.syncOverlay(id, isOpen, entry);
    } else if (isOpen && typeof global.OrdAriaState.pushOverlay === 'function') {
      global.OrdAriaState.pushOverlay(Object.assign({ id: id }, entry || {}));
    } else if (!isOpen && typeof global.OrdAriaState.removeOverlay === 'function') {
      global.OrdAriaState.removeOverlay(id);
    }
  }

  function getActiveRowIndex(listEl) {
    var active = document.activeElement;
    if (!listEl || !active || !listEl.contains(active) || typeof active.closest !== 'function') {
      return -1;
    }
    var row = active.closest('li.wc-ref-row');
    if (!row) return -1;
    var rows = listEl.querySelectorAll('li.wc-ref-row');
    for (var i = 0; i < rows.length; i += 1) {
      if (rows[i] === row) return i;
    }
    return -1;
  }

  function adjacentRowFocusCandidate(container, activeRowIdx) {
    var rows = container.querySelectorAll('li.wc-ref-row');
    if (!rows.length) return null;
    var idx = activeRowIdx >= 0 ? Math.min(activeRowIdx, rows.length - 1) : 0;
    return findFirstFocusable(rows[idx]);
  }

  function ensureRefState(ws) {
    if (!ws) return { branches: [], tags: [], activeBranch: 'main' };
    var revs = Array.isArray(ws.revisions) ? ws.revisions : [];
    var rev0 = (revs[0] && revs[0].id) ? revs[0].id : '@';
    var rev1 = (revs[1] && revs[1].id) ? revs[1].id : rev0;
    var revBase = (revs[revs.length - 1] && revs[revs.length - 1].id) ? revs[revs.length - 1].id : rev0;
    if (!Array.isArray(ws.branches)) {
      ws.branches = [
        { name: 'main', rev: rev1 },
        { name: 'feat/active-stack', rev: rev0 }
      ];
    }
    if (!Array.isArray(ws.tags)) {
      ws.tags = [
        { name: 'v0.1.0-rc1', rev: revBase }
      ];
    }
    if (!ws.activeBranch) ws.activeBranch = 'main';
    return ws;
  }

  function logCli(cmd, out) {
    if (global.OrdAppBridge && typeof global.OrdAppBridge.appendCliLog === 'function') {
      global.OrdAppBridge.appendCliLog(cmd, out);
    }
  }

  function announce(msg) {
    if (global.OrdLiveAnnouncer && typeof global.OrdLiveAnnouncer.announceStatus === 'function') {
      global.OrdLiveAnnouncer.announceStatus(msg);
    } else if (global.OrdAppBridge && typeof global.OrdAppBridge.announceStatus === 'function') {
      global.OrdAppBridge.announceStatus(msg);
    }
  }

  function handleRefOrHistoryCommand(host, cleaned, cmd, args) {
    var ws = ensureRefState(host.getActiveWorkspace());
    var rev = host.getCurrentRevision();
    var revId = rev ? rev.id : '#4091';

    if (cmd === 'branch') {
      var sub = args[0] || 'list';
      if (sub === 'list') {
        var lines = ws.branches.map(function (b) {
          return (b.name === ws.activeBranch ? '* ' : '  ') + b.name + ' -> ' + b.rev;
        });
        host.setCommandOutput(lines.join('\n'), 0, 'Listed ' + ws.branches.length + ' local branches.');
        return true;
      }
      if (sub === 'create') {
        var name = args[1] || 'feat/new-branch';
        if (!ws.branches.some(function (b) { return b.name === name; })) {
          ws.branches.push({ name: name, rev: revId });
        }
        renderBranchesTags(host);
        host.setCommandOutput('Created branch "' + name + '" at ' + revId + '.', 0, 'Created branch ' + name + '.');
        return true;
      }
      if (sub === 'set') {
        var setName = args[1] || ws.activeBranch;
        var existing = ws.branches.find(function (b) { return b.name === setName; });
        if (existing) existing.rev = revId;
        else ws.branches.push({ name: setName, rev: revId });
        renderBranchesTags(host);
        host.setCommandOutput('Moved branch "' + setName + '" to ' + revId + '.', 0, 'Moved branch ' + setName + ' to ' + revId + '.');
        return true;
      }
      if (sub === 'delete') {
        var delName = args[1];
        if (!delName || delName === ws.activeBranch) {
          host.setCommandOutput('Cannot delete active branch "' + (delName || '') + '".', 1);
          return true;
        }
        ws.branches = ws.branches.filter(function (b) { return b.name !== delName; });
        renderBranchesTags(host);
        host.setCommandOutput('Deleted branch "' + delName + '".', 0, 'Deleted branch ' + delName + '.');
        return true;
      }
    }

    if (cmd === 'tag') {
      var tSub = args[0] || 'list';
      if (tSub === 'list') {
        var tLines = ws.tags.length === 0 ? ['(no tags)'] : ws.tags.map(function (t) { return t.name + ' -> ' + t.rev; });
        host.setCommandOutput(tLines.join('\n'), 0, 'Listed ' + ws.tags.length + ' tags.');
        return true;
      }
      if (tSub === 'set') {
        var tName = args[1] || 'v0.1.1';
        var tHit = ws.tags.find(function (t) { return t.name === tName; });
        if (tHit) tHit.rev = revId;
        else ws.tags.push({ name: tName, rev: revId });
        renderBranchesTags(host);
        host.setCommandOutput('Set tag "' + tName + '" -> ' + revId + '.', 0, 'Set tag ' + tName + ' at ' + revId + '.');
        return true;
      }
      if (tSub === 'show' || tSub === 'verify') {
        var tagName = args[1];
        var tag = ws.tags.find(function (t) { return t.name === tagName; });
        if (!tagName) {
          host.setCommandOutput('A tag name is required.', 1);
        } else if (!tag) {
          host.setCommandOutput('Tag "' + tagName + '" does not exist.', 1);
        } else if (tSub === 'show') {
          host.setCommandOutput('tag ' + tag.name + '\ntype: lightweight\ntarget: ' + tag.rev, 0, 'Displayed tag ' + tag.name + '.');
        } else {
          host.setCommandOutput('Tag "' + tag.name + '" is lightweight and has no signature.', 1);
        }
        return true;
      }
      if (tSub === 'delete') {
        var tDel = args[1];
        ws.tags = ws.tags.filter(function (t) { return t.name !== tDel; });
        renderBranchesTags(host);
        host.setCommandOutput('Deleted tag "' + (tDel || '') + '".', 0, 'Deleted tag ' + (tDel || '') + '.');
        return true;
      }
    }

    if (cmd === 'switch') {
      var targetBranch = args.find(function (a) { return a.indexOf('-') !== 0; }) || 'main';
      var hit = ws.branches.find(function (b) { return b.name === targetBranch; });
      if (!hit) {
        ws.branches.push({ name: targetBranch, rev: revId });
      }
      ws.activeBranch = targetBranch;
      renderBranchesTags(host);
      host.setCommandOutput('Switched working copy to branch "' + targetBranch + '" (' + (hit ? hit.rev : revId) + ').', 0, 'Switched to branch ' + targetBranch + '.');
      return true;
    }

    if (cmd === 'cherry-pick') {
      var cpTarget = args.find(function (a) { return a.indexOf('-') !== 0; }) || revId;
      host.setCommandOutput('Dry-run cherry-pick ' + cpTarget + ' onto ' + ws.activeBranch + ': 0 conflicts, 1 revision replayed.', 0, 'Previewed ord cherry-pick ' + cpTarget + '.');
      return true;
    }

    if (cmd === 'revert') {
      var rvTarget = args.find(function (a) { return a.indexOf('-') !== 0; }) || revId;
      host.setCommandOutput('Dry-run revert ' + rvTarget + ': inverse patch cleanly applies (0 conflicts).', 0, 'Previewed ord revert ' + rvTarget + '.');
      return true;
    }

    if (cmd === 'abandon') {
      var abTarget = args.find(function (a) { return a.indexOf('-') !== 0; }) || revId;
      host.setCommandOutput('Dry-run abandon ' + abTarget + ': would reparent 0 descendant revisions.', 0, 'Previewed ord abandon ' + abTarget + '.');
      return true;
    }

    if (cmd === 'describe') {
      var msgIdx = args.indexOf('-m');
      if (msgIdx === -1) msgIdx = args.indexOf('--message');
      var nextDesc = msgIdx !== -1 && args[msgIdx + 1] ? args[msgIdx + 1].replace(/^["']|["']$/g, '') : 'updated revision summary';
      if (rev) rev.label = nextDesc;
      host.renderDagAndScrubber();
      host.setCommandOutput('Updated description for ' + revId + ': "' + nextDesc + '".', 0, 'Updated revision description via ord describe.');
      return true;
    }

    if (cmd === 'restore') {
      var targetFile = ws.selectedFile || (ws.fileOrder && ws.fileOrder[0]) || 'src/auth/token.rs';
      host.setCommandOutput('Dry-run restore ' + targetFile + ' from ' + revId + ' (working copy preview unchanged).', 0, 'Previewed ord restore for ' + targetFile + '.');
      return true;
    }

    if (cmd === 'verify') {
      host.setCommandOutput('Verified repository integrity: all signed operations, tree digests, and local trust anchors verified (0 errors).', 0, 'Repository integrity verified via ord verify.');
      return true;
    }

    if (cmd === 'init') {
      host.setCommandOutput('initialized ord repository (git colocation: active, signing profile: strict).', 0, 'Previewed ord init.');
      return true;
    }

    if (cmd === 'who') {
      host.setCommandOutput('dan@local-workstation (device key 7f05f2e8812c, ML-DSA-87 + ECDSA P-384)', 0, 'Displayed local identity via ord who.');
      return true;
    }

    if (cmd === 'version') {
      host.setCommandOutput('ordinality 0.1.0-preview (local-first static prototype)', 0, 'Displayed CLI version via ord version.');
      return true;
    }

    return false;
  }

  var drawerExpanded = false;
  var historyPopoverOpen = false;
  var cachedHost = null;

  function renderBranchesTags(host) {
    var h = host || cachedHost;
    if (!h) return;
    var ws = ensureRefState(h.getActiveWorkspace());
    var titleEl = document.getElementById('wc-branches-title');
    var bodyEl = document.getElementById('wc-branches-body');
    var toggleEl = document.getElementById('wc-branches-toggle');
    var branchList = document.getElementById('wc-branch-list');
    var tagList = document.getElementById('wc-tag-list');

    if (titleEl) {
      titleEl.textContent = 'BRANCHES & TAGS (' + ws.branches.length + ' / ' + ws.tags.length + ')';
    }
    if (toggleEl) toggleEl.setAttribute('aria-expanded', String(drawerExpanded));
    if (bodyEl) bodyEl.hidden = !drawerExpanded;

    if (branchList) {
      var activeBranchRowIdx = getActiveRowIndex(branchList);
      preserveFocus(
        branchList,
        function () {
          branchList.innerHTML = ws.branches.map(function (b) {
            var isActive = b.name === ws.activeBranch;
            return (
              '<li class="wc-ref-row">' +
                '<span class="wc-ref-name">' + escapeHtml((isActive ? '* ' : '') + b.name + ' (' + b.rev + ')') + '</span>' +
                '<span class="wc-ref-actions">' +
                  '<button type="button" class="wb-link-btn" data-branch-switch="' + escapeHtml(b.name) + '"' + (isActive ? ' disabled' : '') + '>Switch</button>' +
                  '<button type="button" class="wb-link-btn" data-branch-set="' + escapeHtml(b.name) + '">Set</button>' +
                  '<button type="button" class="wb-link-btn" data-branch-del="' + escapeHtml(b.name) + '"' + (isActive ? ' disabled' : '') + '>Del</button>' +
                '</span>' +
              '</li>'
            );
          }).join('');

          branchList.querySelectorAll('[data-branch-switch]').forEach(function (btn) {
            btn.addEventListener('click', function () {
              h.executeCommand('ord switch ' + btn.getAttribute('data-branch-switch'));
            });
          });
          branchList.querySelectorAll('[data-branch-set]').forEach(function (btn) {
            btn.addEventListener('click', function () {
              var rev = h.getCurrentRevision();
              h.executeCommand('ord branch set ' + btn.getAttribute('data-branch-set') + ' -r ' + (rev ? rev.id.replace(/^#/, '') : '4091'));
            });
          });
          branchList.querySelectorAll('[data-branch-del]').forEach(function (btn) {
            btn.addEventListener('click', function () {
              h.executeCommand('ord branch delete ' + btn.getAttribute('data-branch-del'));
            });
          });
        },
        {
          resolveFallback: function (container, snapshot) {
            var branchName =
              snapshot.attrs['data-branch-switch'] ||
              snapshot.attrs['data-branch-set'] ||
              snapshot.attrs['data-branch-del'];
            var candidates = [];
            if (branchName) {
              var escaped = escapeAttrValue(branchName);
              candidates.push(container.querySelector('[data-branch-set="' + escaped + '"]'));
            }
            candidates.push(adjacentRowFocusCandidate(container, activeBranchRowIdx));
            candidates.push(findFirstFocusable(container));
            candidates.push(document.getElementById('wc-branch-name-input'));
            return candidates;
          },
        }
      );
    }

    if (tagList) {
      var activeTagRowIdx = getActiveRowIndex(tagList);
      preserveFocus(
        tagList,
        function () {
          tagList.innerHTML = ws.tags.map(function (t) {
            return (
              '<li class="wc-ref-row">' +
                '<span class="wc-ref-name">' + escapeHtml(t.name + ' (' + t.rev + ')') + '</span>' +
                '<span class="wc-ref-actions">' +
                  '<button type="button" class="wb-link-btn" data-tag-show="' + escapeHtml(t.name) + '">Show</button>' +
                  '<button type="button" class="wb-link-btn" data-tag-verify="' + escapeHtml(t.name) + '">Verify</button>' +
                  '<button type="button" class="wb-link-btn" data-tag-del="' + escapeHtml(t.name) + '">Del</button>' +
                '</span>' +
              '</li>'
            );
          }).join('');
          tagList.querySelectorAll('[data-tag-show]').forEach(function (btn) {
            btn.addEventListener('click', function () {
              h.executeCommand('ord tag show ' + btn.getAttribute('data-tag-show'));
            });
          });
          tagList.querySelectorAll('[data-tag-verify]').forEach(function (btn) {
            btn.addEventListener('click', function () {
              h.executeCommand('ord tag verify ' + btn.getAttribute('data-tag-verify'));
            });
          });
          tagList.querySelectorAll('[data-tag-del]').forEach(function (btn) {
            btn.addEventListener('click', function () {
              h.executeCommand('ord tag delete ' + btn.getAttribute('data-tag-del'));
            });
          });
        },
        {
          resolveFallback: function (container) {
            return [
              adjacentRowFocusCandidate(container, activeTagRowIdx),
              findFirstFocusable(container),
              document.getElementById('wc-tag-name-input'),
            ];
          },
        }
      );
    }
  }

  function mountWorkingCopyControls(host) {
    cachedHost = host;
    var shelfSection = document.getElementById('patch-shelf-section');
    if (shelfSection && !document.getElementById('wc-branches-tags-section')) {
      var sec = document.createElement('div');
      sec.className = 'wc-branches-section';
      sec.id = 'wc-branches-tags-section';
      sec.innerHTML =
        '<div class="wc-branches-header">' +
          '<button type="button" class="wc-branches-toggle" id="wc-branches-toggle" aria-expanded="false" aria-controls="wc-branches-body"><span id="wc-branches-title">BRANCHES &amp; TAGS (2 / 1)</span></button>' +
          '<button type="button" class="wb-link-btn" id="wc-verify-btn" title="ord verify">Verify</button>' +
        '</div>' +
        '<div class="wc-branches-body" id="wc-branches-body" hidden>' +
          '<div>' +
            '<div class="wc-ref-group-head"><span>Branches</span><button type="button" class="wb-link-btn" id="wc-branch-list-btn">List</button></div>' +
            '<ul class="wc-ref-list" id="wc-branch-list" aria-label="Local branches"></ul>' +
            '<form class="wc-ref-form" id="wc-branch-create-form"><label class="sr-only" for="wc-branch-name-input">New branch name</label><input type="text" class="wc-ref-input" id="wc-branch-name-input" value="feat/review-hunks" placeholder="branch-name"><button type="submit" class="wb-ctrl-btn">Create</button></form>' +
          '</div>' +
          '<div>' +
            '<div class="wc-ref-group-head"><span>Tags</span><button type="button" class="wb-link-btn" id="wc-tag-list-btn">List</button></div>' +
            '<ul class="wc-ref-list" id="wc-tag-list" aria-label="Local tags"></ul>' +
            '<form class="wc-ref-form" id="wc-tag-set-form"><label class="sr-only" for="wc-tag-name-input">New tag name</label><input type="text" class="wc-ref-input" id="wc-tag-name-input" value="v0.1.0-rc2" placeholder="v0.1.0"><button type="submit" class="wb-ctrl-btn">Set Tag</button></form>' +
          '</div>' +
        '</div>';
      shelfSection.parentNode.insertBefore(sec, shelfSection.nextSibling);

      document.getElementById('wc-branches-toggle').addEventListener('click', function () {
        drawerExpanded = !drawerExpanded;
        renderBranchesTags(host);
      });
      document.getElementById('wc-verify-btn').addEventListener('click', function () {
        host.executeCommand('ord verify --json');
      });
      document.getElementById('wc-branch-list-btn').addEventListener('click', function () {
        host.executeCommand('ord branch list');
      });
      document.getElementById('wc-tag-list-btn').addEventListener('click', function () {
        host.executeCommand('ord tag list');
      });
      document.getElementById('wc-branch-create-form').addEventListener('submit', function (e) {
        e.preventDefault();
        var inp = document.getElementById('wc-branch-name-input');
        var name = inp ? inp.value.trim() : '';
        if (name) host.executeCommand('ord branch create ' + name);
      });
      document.getElementById('wc-tag-set-form').addEventListener('submit', function (e) {
        e.preventDefault();
        var inp = document.getElementById('wc-tag-name-input');
        var name = inp ? inp.value.trim() : '';
        if (name) host.executeCommand('ord tag set ' + name);
      });

      var repoSel = document.getElementById('repo-selector');
      if (repoSel) {
        repoSel.addEventListener('change', function () {
          setTimeout(function () { renderBranchesTags(host); }, 0);
        });
      }
    }

    var graphActions = document.querySelector('#view-working-copy .graph-header-actions');
    if (graphActions && !document.getElementById('wc-history-actions-toggle')) {
      var wrap = document.createElement('div');
      wrap.className = 'wc-history-popover-wrap';
      wrap.innerHTML =
        '<button type="button" class="btn-graph-cmd" id="wc-history-actions-toggle" aria-expanded="false" aria-controls="wc-history-actions-panel">History &#9662;</button>' +
        '<div class="wc-history-popover" id="wc-history-actions-panel" role="region" aria-label="Revision history actions" hidden>' +
          '<div class="wc-history-btn-grid">' +
            '<button type="button" class="wb-ctrl-btn" data-wc-hist="cherry-pick">ord cherry-pick &lt;rev&gt;</button>' +
            '<button type="button" class="wb-ctrl-btn" data-wc-hist="revert">ord revert &lt;rev&gt;</button>' +
            '<button type="button" class="wb-ctrl-btn" data-wc-hist="abandon">ord abandon &lt;rev&gt;</button>' +
            '<button type="button" class="wb-ctrl-btn" data-wc-hist="describe">ord describe</button>' +
            '<button type="button" class="wb-ctrl-btn" data-wc-hist="restore">ord restore</button>' +
            '<button type="button" class="wb-ctrl-btn" data-wc-hist="verify">ord verify</button>' +
          '</div>' +
        '</div>';
      graphActions.appendChild(wrap);

      var toggle = document.getElementById('wc-history-actions-toggle');
      var panel = document.getElementById('wc-history-actions-panel');
      function setHistoryPopoverOpen(isOpen, opts) {
        var shouldRestore = Boolean(opts && opts.restoreFocus);
        if (!isOpen && (shouldRestore || panel.contains(document.activeElement))) {
          moveFocusSafely([toggle]);
        }
        historyPopoverOpen = Boolean(isOpen);
        panel.hidden = !historyPopoverOpen;
        toggle.setAttribute('aria-expanded', String(historyPopoverOpen));
        syncOverlay('wc-history-actions-panel', historyPopoverOpen, {
          panel: panel,
          returnFocusEl: toggle,
          isOpen: function () {
            return historyPopoverOpen && !panel.hidden;
          },
          close: function (info) {
            setHistoryPopoverOpen(false, {
              restoreFocus: !info || info.restoreFocus !== false,
            });
          },
        });
      }

      toggle.addEventListener('click', function () {
        setHistoryPopoverOpen(!historyPopoverOpen);
      });

      panel.querySelectorAll('[data-wc-hist]').forEach(function (btn) {
        btn.addEventListener('click', function () {
          var verb = btn.getAttribute('data-wc-hist');
          var rev = host.getCurrentRevision();
          var revToken = rev ? rev.id.replace(/^#/, '') : '4091';
          var ws = host.getActiveWorkspace();
          var filePath = (ws && ws.selectedFile) || 'src/auth/token.rs';
          if (verb === 'cherry-pick') host.executeCommand('ord cherry-pick ' + revToken + ' --dry-run');
          else if (verb === 'revert') host.executeCommand('ord revert ' + revToken + ' --dry-run');
          else if (verb === 'abandon') host.executeCommand('ord abandon ' + revToken + ' --dry-run');
          else if (verb === 'describe') host.executeCommand('ord describe -r ' + revToken + ' -m "verified checkpoint"');
          else if (verb === 'restore') host.executeCommand('ord restore --from ' + revToken + ' ' + filePath + ' --dry-run');
          else if (verb === 'verify') host.executeCommand('ord verify --json');
          setHistoryPopoverOpen(false, { restoreFocus: true });
        });
      });
    }

    renderBranchesTags(host);
  }

  function mountOpDiffRevisionActions() {
    var pathStats = document.getElementById('opdiff-path-stats');
    if (!pathStats || document.getElementById('opdiff-rev-actions-section')) return;
    var anchor = document.getElementById('opdiff-state-pane') || pathStats.closest('.card-section');
    if (!anchor || !anchor.parentNode) return;

    var sec = document.createElement('div');
    sec.className = 'card-section';
    sec.id = 'opdiff-rev-actions-section';
    sec.innerHTML =
      '<h3 class="section-label mb-2">REVISION ACTIONS</h3>' +
      '<div class="opdiff-rev-actions" role="group" aria-label="Revision mutation actions">' +
        '<button type="button" class="btn btn-sm" data-opdiff-rev-cmd="cherry-pick">Cherry-Pick</button>' +
        '<button type="button" class="btn btn-sm" data-opdiff-rev-cmd="revert">Revert</button>' +
        '<button type="button" class="btn btn-sm" data-opdiff-rev-cmd="abandon">Abandon</button>' +
        '<button type="button" class="btn btn-sm" data-opdiff-rev-cmd="describe">Describe</button>' +
        '<button type="button" class="btn btn-sm" data-opdiff-rev-cmd="restore">Restore</button>' +
      '</div>';
    anchor.parentNode.insertBefore(sec, anchor.nextSibling);

    sec.querySelectorAll('[data-opdiff-rev-cmd]').forEach(function (btn) {
      btn.addEventListener('click', function () {
        var verb = btn.getAttribute('data-opdiff-rev-cmd');
        var activeSnap =
          global.OrdAgentEvolog && typeof global.OrdAgentEvolog.getActiveSnapshotRev === 'function'
            ? global.OrdAgentEvolog.getActiveSnapshotRev()
            : '';
        var revSel = document.getElementById('evolog-rev-select');
        var rev = activeSnap || (revSel && revSel.value) || '@';
        var cmd = '';
        var out = '';
        var env = global.OrdCliEnvelope;
        if (verb === 'cherry-pick') {
          cmd = '$ ord cherry-pick ' + rev + ' --dry-run --json';
          out = env.buildCherryPick({ dry_run: true, summary: ['would cherry-pick ' + rev] });
        } else if (verb === 'revert') {
          cmd = '$ ord revert ' + rev + ' --dry-run --json';
          out = env.buildRevert({ dry_run: true, summary: ['would revert ' + rev] });
        } else if (verb === 'abandon') {
          cmd = '$ ord abandon ' + rev + ' --dry-run --json';
          out = env.buildAbandon({ dry_run: true, abandoned_count: 1, replayed_descendants: 0 });
        } else if (verb === 'describe') {
          cmd = '$ ord describe -r ' + rev + ' -m "updated change summary" --json';
          out = env.buildDescribe({ dry_run: false, revision: rev, description: 'updated change summary', replayed_descendants: 0 });
        } else if (verb === 'restore') {
          cmd = '$ ord restore --from ' + rev + ' src/auth/token.rs --dry-run --json';
          out = env.buildRestore({ dry_run: true, from: rev, paths: ['src/auth/token.rs'], working_copy_changes: [{ action: 'restore', path: 'src/auth/token.rs' }] });
        }
        logCli(cmd, out);
        var fb = document.getElementById('opdiff-feedback');
        var msg = 'Executed ' + cmd.replace(/^\$\s*/, '') + '.';
        if (fb) fb.textContent = msg;
        announce(msg);
      });
    });
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', mountOpDiffRevisionActions);
  } else {
    mountOpDiffRevisionActions();
  }

  global.OrdBranchesHistory = {
    mountWorkingCopyControls: mountWorkingCopyControls,
    renderBranchesTags: renderBranchesTags,
    handleCommand: handleRefOrHistoryCommand
  };
})(window);
