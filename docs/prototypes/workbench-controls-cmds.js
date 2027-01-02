/* Command execution handlers for ord workspace, sparse, stash, shelve, and bisect
 * inside the Ordinality Working Copy prototype.
 */
(function (global) {
  'use strict';

  function reindexStashes(ws) {
    var idx = 0;
    (ws.patchShelf || []).forEach(function (entry) {
      if (entry.kind === 'stash') {
        entry.ref = 'stash@{' + idx + '}';
        idx += 1;
      } else {
        entry.ref = 'shelf/' + entry.name;
      }
    });
  }

  function findShelfEntry(ws, refOrName, kindFilter) {
    var list = ws.patchShelf || [];
    var target = String(refOrName || '').trim();
    if (!target) {
      return list.find(function (e) { return !kindFilter || e.kind === kindFilter; }) || null;
    }
    if (/^\d+$/.test(target)) target = 'stash@{' + target + '}';
    return (
      list.find(function (e) {
        if (kindFilter && e.kind !== kindFilter) return false;
        return e.ref === target || e.name === target || 'shelf/' + e.name === target;
      }) || null
    );
  }

  function recomputeBisectPlan(ws) {
    var b = ws.bisect;
    if (!b || !b.active) return;
    var revs = ws.revisions || [];
    var goodIdx = -1;
    var badIdx = revs.length;
    revs.forEach(function (r, idx) {
      if (b.good.indexOf(r.id) !== -1 && idx > goodIdx) goodIdx = idx;
      if (b.bad.indexOf(r.id) !== -1 && idx < badIdx) badIdx = idx;
    });
    var candidates = [];
    for (var i = goodIdx + 1; i < badIdx; i += 1) {
      if (b.skipped.indexOf(revs[i].id) === -1) candidates.push(revs[i]);
    }
    if (candidates.length === 0) {
      b.midpointId = null;
      b.stepsLeft = 0;
      b.culpritId = badIdx < revs.length ? revs[badIdx].id : null;
    } else {
      b.midpointId = candidates[Math.floor(candidates.length / 2)].id;
      b.stepsLeft = Math.max(1, Math.ceil(Math.log2(candidates.length + 1)));
      b.culpritId = null;
    }
  }

  function handleWorkspace(host, ui, args) {
    var ws = host.getActiveWorkspace();
    var sub = args[0] || 'list';
    if (sub === 'list') {
      var lines = ws.workspaces.map(function (w) {
        return (w.name === ws.activeWorkspaceName ? '* ' : '  ') + w.name + '  ' + w.rev + '  ' + w.root + (w.stale ? ' [stale]' : '');
      });
      host.setCommandOutput(lines.join('\n'), 0, 'ord workspace list exited 0. ' + ws.workspaces.length + ' workspaces.');
      return true;
    }
    if (sub === 'root') {
      var reqName = args[1] || ws.activeWorkspaceName;
      var found = ws.workspaces.find(function (w) { return w.name === reqName; });
      if (!found) {
        host.setCommandOutput('Workspace "' + reqName + '" not found.', 1);
        return true;
      }
      host.setCommandOutput(found.root, 0, 'ord workspace root exited 0. ' + found.name + ' at ' + found.root + '.');
      return true;
    }
    if (sub === 'add') {
      var pathArg = args[1] || '../app-repo-wt';
      var nameIdx = args.indexOf('--name');
      var nameArg = nameIdx !== -1 && args[nameIdx + 1] ? args[nameIdx + 1] : pathArg.split('/').pop().replace(/[^a-zA-Z0-9_-]/g, '');
      if (!nameArg) nameArg = 'wt-' + (ws.workspaces.length + 1);
      if (ws.workspaces.some(function (w) { return w.name === nameArg; })) {
        host.setCommandOutput('Workspace "' + nameArg + '" already exists.', 1);
        return true;
      }
      var rev = host.getCurrentRevision();
      var rootPath = pathArg.charAt(0) === '/' ? pathArg : '/workspace/' + pathArg.replace(/^\.\.\//, '');
      ws.workspaces.push({ name: nameArg, root: rootPath, rev: rev.id, stale: false, isDefault: false });
      ws.activeWorkspaceName = nameArg;
      ui.renderWorkspaceSelector();
      if (typeof host.onWorkspaceChanged === 'function') host.onWorkspaceChanged(nameArg);
      host.setCommandOutput('Added workspace "' + nameArg + '" at ' + rootPath + ' (base ' + rev.id + ').', 0, 'Added workspace ' + nameArg + '.');
      return true;
    }
    if (sub === 'rename') {
      var oldName = args[1];
      var newName = args[2];
      var entry = ws.workspaces.find(function (w) { return w.name === oldName; });
      if (!entry || entry.isDefault || !newName) {
        host.setCommandOutput('Cannot rename workspace "' + (oldName || '') + '".', 1);
        return true;
      }
      entry.name = newName;
      if (ws.activeWorkspaceName === oldName) ws.activeWorkspaceName = newName;
      ui.renderWorkspaceSelector({ renamedFrom: oldName, renamedTo: newName });
      if (typeof host.onWorkspaceChanged === 'function') host.onWorkspaceChanged(ws.activeWorkspaceName, oldName);
      host.setCommandOutput('Renamed workspace "' + oldName + '" to "' + newName + '".', 0, 'Renamed workspace to ' + newName + '.');
      return true;
    }
    if (sub === 'remove' || sub === 'forget') {
      var targetName = args[1];
      var idx = ws.workspaces.findIndex(function (w) { return w.name === targetName; });
      if (idx === -1 || ws.workspaces[idx].isDefault) {
        host.setCommandOutput('Cannot ' + sub + ' workspace "' + (targetName || '') + '".', 1);
        return true;
      }
      ws.workspaces.splice(idx, 1);
      if (ws.activeWorkspaceName === targetName) ws.activeWorkspaceName = 'default';
      ui.renderWorkspaceSelector();
      if (typeof host.onWorkspaceChanged === 'function') host.onWorkspaceChanged(ws.activeWorkspaceName, targetName);
      var verb = sub === 'remove' ? 'Removed' : 'Forgot';
      host.setCommandOutput(verb + ' workspace "' + targetName + '".', 0, verb + ' workspace ' + targetName + '.');
      return true;
    }
    if (sub === 'prune') {
      var staleItems = ws.workspaces.filter(function (w) { return w.stale && !w.isDefault; });
      var dryRun = args.indexOf('--dry-run') !== -1 || args.indexOf('-n') !== -1;
      if (!dryRun) {
        ws.workspaces = ws.workspaces.filter(function (w) { return !w.stale || w.isDefault; });
        if (!ws.workspaces.some(function (w) { return w.name === ws.activeWorkspaceName; })) ws.activeWorkspaceName = 'default';
        ui.renderWorkspaceSelector();
      }
      var names = staleItems.map(function (w) { return w.name; }).join(', ') || 'none';
      host.setCommandOutput((dryRun ? 'Dry-run prune: ' : 'Pruned ') + staleItems.length + ' stale workspace(s): ' + names + '.', 0, 'Pruned ' + staleItems.length + ' stale workspaces.');
      return true;
    }
    if (sub === 'update-stale') {
      var revNow = host.getCurrentRevision();
      var updated = 0;
      ws.workspaces.forEach(function (w) {
        if (w.stale) {
          w.stale = false;
          w.rev = revNow.id;
          updated += 1;
        }
      });
      ui.renderWorkspaceSelector();
      host.setCommandOutput('Updated ' + updated + ' stale workspace(s) to ' + revNow.id + '.', 0, 'Updated ' + updated + ' stale workspaces to ' + revNow.id + '.');
      return true;
    }
    return false;
  }

  function handleSparse(host, ui, args, prefix) {
    var ws = host.getActiveWorkspace();
    var sub = args[0] || 'list';
    var cmdPrefix = prefix || 'git sparse';
    var isDeprecated = cmdPrefix === 'sparse';
    var envOpts = { pretty: true, prefix: cmdPrefix };
    var warnNote = isDeprecated
      ? ' Warning: `' + ['ord', 'sparse'].join(' ') + '` is deprecated; use `' + ['ord', 'git', 'sparse'].join(' ') + '` instead.'
      : '';
    if (sub === 'init') {
      ws.sparse.enabled = true;
      ws.sparse.cone = args.indexOf('--no-cone') === -1;
      ui.renderSparseStrip();
      host.renderFileTree();
      host.setCommandOutput(
        global.OrdCliEnvelope.buildSparse('init', { enabled: true, cone: ws.sparse.cone, patterns: ws.sparse.patterns }, envOpts),
        0,
        'Initialized sparse checkout.' + warnNote
      );
      return true;
    }
    if (sub === 'set' || sub === 'add') {
      var pats = args.slice(1).filter(function (a) { return a.indexOf('-') !== 0; });
      if (pats.length === 0) {
        host.setCommandOutput('Sparse pattern required.', 1);
        return true;
      }
      ws.sparse.enabled = true;
      if (args.indexOf('--no-cone') !== -1) ws.sparse.cone = false;
      if (sub === 'set') {
        ws.sparse.patterns = pats.slice();
      } else {
        pats.forEach(function (p) { if (ws.sparse.patterns.indexOf(p) === -1) ws.sparse.patterns.push(p); });
      }
      ui.renderSparseStrip();
      host.renderFileTree();
      host.setCommandOutput(
        global.OrdCliEnvelope.buildSparse(sub, { enabled: true, patterns: ws.sparse.patterns }, envOpts),
        0,
        'Sparse filter updated: ' + ws.sparse.patterns.join(', ') + '.' + warnNote
      );
      return true;
    }
    if (sub === 'list') {
      host.setCommandOutput(
        global.OrdCliEnvelope.buildSparse('list', { enabled: ws.sparse.enabled, patterns: ws.sparse.patterns }, envOpts),
        0,
        'Listed ' + ws.sparse.patterns.length + ' sparse patterns.' + warnNote
      );
      return true;
    }
    if (sub === 'disable') {
      ws.sparse.enabled = false;
      ws.sparse.patterns = [];
      ui.renderSparseStrip();
      host.renderFileTree();
      host.setCommandOutput(
        global.OrdCliEnvelope.buildSparse('disable', { enabled: false, patterns: [] }, envOpts),
        0,
        'Disabled sparse checkout; full working tree visible.' + warnNote
      );
      return true;
    }
    return false;
  }

  function handleStashOrShelve(host, ui, family, args) {
    var ws = host.getActiveWorkspace();
    var rev = host.getCurrentRevision();
    var sub = args[0] || 'list';
    var isStash = family === 'stash';
    if (sub === 'push') {
      var nameArg = '';
      if (isStash) {
        var nIdx = args.indexOf('--name');
        nameArg = nIdx !== -1 && args[nIdx + 1] ? args[nIdx + 1] : 'wip-' + ws.nextStashSeq;
      } else {
        nameArg = args.slice(1).find(function (a) { return a.indexOf('-') !== 0; }) || 'wip-hunks';
      }
      ws.nextStashSeq += 1;
      var selectedFile = ws.selectedFile || ws.fileOrder[0] || 'src/auth/token.rs';
      var newEntry = {
        id: family + '-' + Date.now() + '-' + ws.nextStashSeq,
        kind: isStash ? 'stash' : 'shelve',
        ref: isStash ? 'stash@{0}' : 'shelf/' + nameArg,
        name: nameArg,
        message: 'Saved from ' + rev.id + ' (' + selectedFile + ')',
        files: [selectedFile],
        diff: host.renderLiveDiffText(),
      };
      ws.patchShelf.unshift(newEntry);
      reindexStashes(ws);
      ui.renderPatchShelf();
      host.setCommandOutput('Saved ' + newEntry.ref + ' (' + newEntry.name + ') from ' + rev.id + ' [' + selectedFile + '].', 0, 'Saved ' + newEntry.ref + ' to Patch Shelf.');
      return true;
    }
    if (sub === 'list') {
      reindexStashes(ws);
      var entries = ws.patchShelf.filter(function (e) { return isStash ? true : e.kind === 'shelve'; });
      var text = entries.length === 0 ? 'No entries in Patch Shelf.' : entries.map(function (e) { return e.ref + '  ' + e.name + '  (' + e.files.join(', ') + ')'; }).join('\n');
      host.setCommandOutput(text, 0, 'Listed ' + entries.length + ' patch shelf entries.');
      return true;
    }
    if (sub === 'clear' && isStash) {
      var removed = ws.patchShelf.filter(function (e) { return e.kind === 'stash'; }).length;
      ws.patchShelf = ws.patchShelf.filter(function (e) { return e.kind !== 'stash'; });
      ui.clearExpandedShelf();
      ui.renderPatchShelf();
      host.setCommandOutput('Cleared ' + removed + ' signed stash(es).', 0, 'Cleared ' + removed + ' stashes.');
      return true;
    }
    var match = findShelfEntry(ws, args[1] || '', isStash ? null : 'shelve');
    if (!match) {
      host.setCommandOutput('No matching ' + family + ' entry found.', 1);
      return true;
    }
    if (sub === 'show') {
      host.setCommandOutput(match.diff || ('# ' + match.ref + ' ' + match.name), 0, 'Showing diff for ' + match.ref + '.');
      return true;
    }
    if (sub === 'apply') {
      host.setCommandOutput('Applied ' + match.ref + ' (' + match.name + ') onto ' + rev.id + ' via 3-way merge (entry retained).', 0, 'Applied ' + match.ref + '.');
      return true;
    }
    if (sub === 'pop' || sub === 'drop') {
      ws.patchShelf = ws.patchShelf.filter(function (e) { return e.id !== match.id; });
      ui.clearExpandedShelf(match.id);
      reindexStashes(ws);
      ui.renderPatchShelf();
      var msg = sub === 'pop'
        ? 'Popped ' + match.ref + ' (' + match.name + ') onto ' + rev.id + ' and removed from shelf.'
        : 'Dropped ' + match.ref + ' (' + match.name + ') from shelf.';
      host.setCommandOutput(msg, 0, msg);
      return true;
    }
    return false;
  }

  function handleBisect(host, ui, args) {
    var ws = host.getActiveWorkspace();
    var b = ws.bisect;
    var revs = ws.revisions || [];
    var rev = host.getCurrentRevision();
    var sub = args[0] || 'status';
    if (sub === 'start') {
      var goodRev = revs[0] ? revs[0].id : '#4089';
      var badRev = revs[revs.length - 1] ? revs[revs.length - 1].id : '#4092';
      for (var i = 1; i < args.length; i += 1) {
        if (args[i] === '--good' && args[i + 1]) goodRev = args[i + 1];
        if (args[i] === '--bad' && args[i + 1]) badRev = args[i + 1];
      }
      b.active = true;
      b.good = [goodRev];
      b.bad = [badRev];
      b.skipped = [];
      recomputeBisectPlan(ws);
      if (b.midpointId) {
        var midIdx = revs.findIndex(function (r) { return r.id === b.midpointId; });
        if (midIdx !== -1) host.selectRevisionIndex(midIdx, { silent: true });
      }
      ui.renderBisectBar();
      host.renderDagAndScrubber();
      host.setCommandOutput('Bisect started: good=' + goodRev + ', bad=' + badRev + ', testing midpoint ' + (b.midpointId || badRev) + ' (' + b.stepsLeft + ' step(s) left).', 0, 'Bisect started. Testing midpoint ' + (b.midpointId || badRev) + '.');
      return true;
    }
    if (sub === 'reset') {
      b.active = false;
      b.good = [];
      b.bad = [];
      b.skipped = [];
      b.midpointId = null;
      b.stepsLeft = 0;
      b.culpritId = null;
      ui.renderBisectBar();
      host.renderDagAndScrubber();
      host.setCommandOutput('Bisect session reset; restored working copy to ' + rev.id + '.', 0, 'Bisect session reset.');
      return true;
    }
    if (sub === 'status') {
      ui.renderBisectBar();
      host.setCommandOutput(
        global.OrdCliEnvelope.buildBisectStatus({ active: b.active, good: b.good, bad: b.bad, skipped: b.skipped, midpoint: b.midpointId, steps_left: b.stepsLeft, culprit: b.culpritId }, { pretty: true }),
        0,
        b.active ? 'Bisect active: ' + b.stepsLeft + ' steps left.' : 'No active bisect session.'
      );
      return true;
    }
    if (!b.active) {
      b.active = true;
      if (revs[0]) b.good = [revs[0].id];
      if (revs[revs.length - 1]) b.bad = [revs[revs.length - 1].id];
    }
    if (sub === 'good' || sub === 'bad' || sub === 'skip') {
      var targetId = args[1] || rev.id;
      b.good = b.good.filter(function (id) { return id !== targetId; });
      b.bad = b.bad.filter(function (id) { return id !== targetId; });
      b.skipped = b.skipped.filter(function (id) { return id !== targetId; });
      if (sub === 'good') b.good.push(targetId);
      if (sub === 'bad') b.bad.push(targetId);
      if (sub === 'skip') b.skipped.push(targetId);
      recomputeBisectPlan(ws);
      if (b.midpointId) {
        var nextIdx = revs.findIndex(function (r) { return r.id === b.midpointId; });
        if (nextIdx !== -1) host.selectRevisionIndex(nextIdx, { silent: true });
      }
      ui.renderBisectBar();
      host.renderDagAndScrubber();
      var summary = b.culpritId
        ? 'Marked ' + targetId + ' ' + sub + '. First bad revision isolated: ' + b.culpritId + '.'
        : 'Marked ' + targetId + ' ' + sub + '. Next midpoint: ' + (b.midpointId || rev.id) + ' (' + b.stepsLeft + ' step(s) left).';
      host.setCommandOutput(summary, 0, summary);
      return true;
    }
    if (sub === 'run') {
      var sepIdx = args.indexOf('--');
      var runCmd = sepIdx !== -1 ? args.slice(sepIdx + 1).join(' ') : args.slice(1).join(' ') || 'cargo test';
      var culprit = revs[Math.min(2, revs.length - 1)] || rev;
      b.active = true;
      b.culpritId = culprit.id;
      b.midpointId = culprit.id;
      if (b.bad.indexOf(culprit.id) === -1) b.bad.push(culprit.id);
      b.stepsLeft = 0;
      var cIdx = revs.findIndex(function (r) { return r.id === culprit.id; });
      if (cIdx !== -1) host.selectRevisionIndex(cIdx, { silent: true });
      ui.renderBisectBar();
      host.renderDagAndScrubber();
      var runMsg = 'Bisect run "' + runCmd + '" completed: first bad revision ' + culprit.id + ' (' + culprit.label + ', actor ' + culprit.actor + ').';
      host.setCommandOutput(runMsg, 0, runMsg);
      return true;
    }
    return false;
  }

  function dispatch(host, ui, cleaned) {
    var tokens = String(cleaned || '').trim().split(/\s+/);
    if (tokens[0] !== 'ord') return false;
    var family = tokens[1];
    var args = tokens.slice(2);
    if (family === 'workspace') return handleWorkspace(host, ui, args);
    if (family === 'git' && args[0] === 'sparse') return handleSparse(host, ui, args.slice(1), 'git sparse');
    if (family === 'sparse') return handleSparse(host, ui, args, 'sparse');
    if (family === 'stash' || family === 'shelve') return handleStashOrShelve(host, ui, family, args);
    if (family === 'bisect') return handleBisect(host, ui, args);
    if (global.OrdBranchesHistory && typeof global.OrdBranchesHistory.handleCommand === 'function') {
      return global.OrdBranchesHistory.handleCommand(host, cleaned, family, args);
    }
    return false;
  }

  global.OrdWorkbenchControlCmds = {
    reindexStashes: reindexStashes,
    dispatch: dispatch,
  };
})(window);
