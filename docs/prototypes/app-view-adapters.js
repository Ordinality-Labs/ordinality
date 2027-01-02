/* Declarative OrdCommandRouter adapters owned by app.js:
 * Conflict Resolver (`ord resolve`) and Git Bridge (`ord git ...`).
 * Loaded immediately before app.js.
 */
(function () {
  'use strict';

  function readFlag(args, flag) {
    for (var i = 0; i < args.length; i += 1) {
      if (args[i] === flag && i + 1 < args.length) return args[i + 1];
      if (args[i].indexOf(flag + '=') === 0) return args[i].slice(flag.length + 1);
    }
    return null;
  }

  function register(ctx) {
    if (!window.OrdCommandRouter || typeof window.OrdCommandRouter.registerAdapter !== 'function') return;

    var getState = ctx.getState;
    var getSelectedConflict = ctx.getSelectedConflict || function () {
      var st = getState();
      var conflicts = (st.data && st.data.conflicts) || [];
      return conflicts.find(function (c) { return c.id === st.selectedConflictId; }) || conflicts[0] || null;
    };
    var syncHunkLineSelectionsFromChoice = ctx.syncHunkLineSelectionsFromChoice || function (hunk, choice) {
      var selected = { ours: {}, theirs: {} };
      if (choice === 'ours' || choice === 'both') {
        (hunk.oursLines || []).forEach(function (line, idx) {
          if (line.diff) selected.ours[idx] = true;
        });
      }
      if (choice === 'theirs' || choice === 'both') {
        (hunk.theirsLines || []).forEach(function (line, idx) {
          if (line.diff) selected.theirs[idx] = true;
        });
      }
      hunk.selectedLines = selected;
    };
    var renderConflictResolver = ctx.renderConflictResolver;
    var getSelectedBridgeRevision = ctx.getSelectedBridgeRevision || function () {
      var st = getState();
      var revs = (st.data && st.data.bridgeRevisions) || [];
      var visible = !st.selectedBridgeRefFilter
        ? revs
        : revs.filter(function (r) { return r.ordRef === st.selectedBridgeRefFilter; });
      var match = visible.find(function (r) { return r.changeId === st.selectedBridgeId; });
      if (match) return match;
      if (visible.length > 0) {
        st.selectedBridgeId = visible[0].changeId;
        return visible[0];
      }
      return revs.find(function (r) { return r.changeId === st.selectedBridgeId; }) || revs[0] || null;
    };
    var renderGitBridge = ctx.renderGitBridge;
    var renderConflictQueue = ctx.renderConflictQueue;
    var formatMappingJsonOutput = ctx.formatMappingJsonOutput || function () {
      var st = getState();
      var entries = ((st.data && st.data.bridgeRevisions) || [])
        .filter(function (r) {
          return !st.selectedBridgeRefFilter || r.ordRef === st.selectedBridgeRefFilter;
        })
        .map(function (r) {
          return { git: r.gitSha, revision: r.changeId, ref: r.ordRef };
        });
      return window.OrdCliEnvelope.buildGitMapping({ entries: entries });
    };
    var getParkedCount = ctx.getParkedCount;

    window.OrdCommandRouter.registerAdapter('conflict-resolver', {
      label: 'Conflict Resolver',
      view: 'conflict-resolver',
      verbs: ['resolve'],
      help: [
        'ord resolve --show | ord resolve --take ours --hunk 1 src/auth/token.rs | ord resolve --mark-resolved src/auth/token.rs'
      ],
      suggestions: [
        { cmd: 'ord resolve --take ours --hunk 1', label: 'Conflict Resolver', view: 'conflict-resolver' },
        { cmd: 'ord resolve --show', label: 'Conflict Resolver', view: 'conflict-resolver' },
        { cmd: 'ord resolve --take theirs --hunk 1 src/auth/token.rs', label: 'Conflict Resolver', view: 'conflict-resolver' },
        { cmd: 'ord resolve --mark-resolved src/auth/token.rs', label: 'Conflict Resolver', view: 'conflict-resolver' }
      ],
      execute: function (parsed) {
        var state = getState();
        var rawArgs = parsed.args || [];
        var chainIdx = rawArgs.indexOf('&&');
        var args = chainIdx === -1 ? rawArgs : rawArgs.slice(0, chainIdx);
        var conflicts = (state.data && state.data.conflicts) || [];
        if (conflicts.length === 0) {
          return { output: 'No conflicted files in current repository.', exitCode: 0, isError: false };
        }

        var pathArg = null;
        for (var i = 0; i < args.length; i += 1) {
          var tok = args[i];
          if (tok === '--take' || tok === '--hunk') {
            i += 1;
            continue;
          }
          if (tok.charAt(0) === '-') continue;
          pathArg = tok;
          break;
        }

        var file =
          (pathArg && conflicts.find(function (c) { return c.path === pathArg || c.id === pathArg; })) ||
          getSelectedConflict() ||
          conflicts[0];
        if (!file) {
          var noFileMsg = 'error: no conflicted file matched "' + (pathArg || '') + '".';
          return { output: noFileMsg, exitCode: 1, announcement: noFileMsg, isError: true };
        }
        state.selectedConflictId = file.id;

        var takeChoice = readFlag(args, '--take');
        var hunkArg = readFlag(args, '--hunk');
        var markResolved = args.indexOf('--mark-resolved') !== -1;

        if (takeChoice) {
          var normChoice = String(takeChoice).toLowerCase();
          if (['ours', 'theirs', 'both'].indexOf(normChoice) === -1) {
            var badChoice = 'error: invalid --take value "' + takeChoice + '" (expected ours, theirs, or both).';
            return { output: badChoice, exitCode: 1, announcement: badChoice, isError: true };
          }
          var hunkIdx = state.selectedHunkIndex || 0;
          if (hunkArg !== null) {
            var parsedHunk = parseInt(hunkArg, 10);
            if (isNaN(parsedHunk) || parsedHunk < 1 || parsedHunk > file.hunks.length) {
              var badHunk = 'error: hunk ' + hunkArg + ' out of range for ' + file.path + '.';
              return { output: badHunk, exitCode: 1, announcement: badHunk, isError: true };
            }
            hunkIdx = parsedHunk - 1;
          }
          state.selectedHunkIndex = hunkIdx;
          var hunk = file.hunks[hunkIdx] || file.hunks[0];
          hunk.choice = normChoice;
          hunk.status = 'resolved';
          hunk.resolvedText = hunk.snippets[normChoice];
          syncHunkLineSelectionsFromChoice(hunk, normChoice);
          renderConflictResolver();
          var appliedMsg = 'Applied ' + normChoice + ' to ' + file.path + ' (Hunk ' + hunk.index + ') \u00b7 view synced';
          return {
            output: appliedMsg,
            exitCode: 0,
            announcement: 'ord resolve exited 0. ' + appliedMsg,
            isError: false
          };
        }

        if (markResolved) {
          var pending = file.hunks.filter(function (h) { return h.status !== 'resolved'; });
          if (pending.length > 0 && chainIdx === -1) {
            pending.forEach(function (h) {
              h.choice = 'both';
              h.status = 'resolved';
              h.resolvedText = h.snippets.both;
              syncHunkLineSelectionsFromChoice(h, 'both');
            });
          }
          file.saved = true;
          renderConflictResolver();
          var markedMsg = 'Marked ' + file.path + ' resolved (' + file.hunks.length + '/' + file.hunks.length + ' hunks) \u00b7 view synced';
          return {
            output: markedMsg,
            exitCode: 0,
            announcement: 'ord resolve exited 0. ' + markedMsg,
            isError: false
          };
        }

        renderConflictResolver();
        var resolvedCount = file.hunks.filter(function (h) { return h.status === 'resolved'; }).length;
        var showMsg =
          file.path +
          ': ' +
          resolvedCount +
          '/' +
          file.hunks.length +
          ' hunks resolved (active: Hunk ' +
          ((state.selectedHunkIndex || 0) + 1) +
          ')';
        return {
          output: showMsg,
          exitCode: 0,
          announcement: 'ord resolve exited 0. ' + showMsg,
          isError: false
        };
      }
    });

    window.OrdCommandRouter.registerAdapter('git-bridge', {
      label: 'Git Bridge',
      view: 'git-bridge',
      verbs: ['git'],
      routes: [
        { verb: 'git', subcommand: 'sync' },
        { verb: 'git', subcommand: 'mapping' },
        { verb: 'git', subcommand: 'push' },
        { verb: 'git', subcommand: 'colocate' }
      ],
      help: [
        'ord git sync | ord git mapping --json | ord git push --dry-run origin main | ord git colocate --json'
      ],
      suggestions: [
        { cmd: 'ord git sync', label: 'Git Bridge', view: 'git-bridge' },
        { cmd: 'ord git mapping --json', label: 'Git Bridge', view: 'git-bridge' },
        { cmd: 'ord git push --dry-run origin main', label: 'Git Bridge', view: 'git-bridge' },
        { cmd: 'ord git colocate --json', label: 'Git Bridge', view: 'git-bridge' }
      ],
      execute: function (parsed) {
        var state = getState();
        var args = parsed.args || [];
        var gitUsage = ['Usage:', 'ord', 'git', '<colocate|sync|mapping|push|sparse>', '[OPTIONS]'].join(' ');
        var firstArg = args.length > 0 ? String(args[0] || '') : '';
        var sub = firstArg.toLowerCase();

        if (!firstArg || sub === '--help' || sub === '-h' || sub === 'help') {
          return {
            output: gitUsage,
            exitCode: 0,
            announcement: gitUsage,
            isError: false
          };
        }

        if (firstArg.charAt(0) === '-') {
          var flagErr = 'error: unexpected option "' + firstArg + '" before a Git Bridge subcommand. ' + gitUsage;
          return { output: flagErr, exitCode: 1, announcement: flagErr, isError: true };
        }

        var repoLabel = (state.data.repo && state.data.repo.name) || 'my-team/app-repo';
        var branch = (state.data.repo && state.data.repo.branch) || 'main';
        var selected = getSelectedBridgeRevision();

        if (sub === 'sync') {
          state.data.repo.uncommittedDrift = 0;
          (state.data.bridgeRevisions || []).forEach(function (rev) {
            rev.status = 'Synced';
            rev.ordTree = rev.gitTree;
          });
          renderGitBridge();
          renderConflictQueue();
          var syncMsg = 'Synchronized colocated .ord <-> .git for ' + repoLabel + ' (0 parked, 0 drift).';
          return { output: syncMsg, exitCode: 0, announcement: syncMsg, isError: false };
        }

        if (sub === 'mapping') {
          renderGitBridge();
          var mapOut = formatMappingJsonOutput();
          return {
            output: mapOut,
            exitCode: 0,
            announcement: 'ord git mapping exited 0 for ' + repoLabel + '.',
            isError: false
          };
        }

        if (sub === 'push') {
          renderGitBridge();
          var pushOut =
            (selected && selected.dryRunOutput) ||
            'Dry-run push origin ' + branch + ' (' + repoLabel + '): refs/ord/heads/' + branch + ' == refs/heads/' + branch;
          return {
            output: pushOut,
            exitCode: 0,
            announcement: 'ord git push previewed for ' + repoLabel + ' (' + branch + ').',
            isError: false
          };
        }

        if (sub === 'colocate') {
          var drift = (state.data.repo && state.data.repo.uncommittedDrift) || 0;
          var parked = getParkedCount();
          renderGitBridge();
          var colocateMsg =
            'Colocated .ord/ alongside .git/ in ' +
            repoLabel +
            ' @ ' +
            branch +
            ' (' +
            parked +
            ' parked, ' +
            drift +
            ' drift).';
          var wantsJson = args.indexOf('--json') !== -1;
          var colocateOut =
            wantsJson && window.OrdCliEnvelope && typeof window.OrdCliEnvelope.buildGitColocate === 'function'
              ? window.OrdCliEnvelope.buildGitColocate({ already_colocated: true, colocated: true })
              : colocateMsg;
          return {
            output: colocateOut,
            exitCode: 0,
            announcement: colocateMsg,
            isError: false
          };
        }

        var unknownErr = 'error: unknown Git Bridge subcommand "' + firstArg + '". ' + gitUsage;
        return { output: unknownErr, exitCode: 1, announcement: unknownErr, isError: true };
      }
    });
  }

  window.OrdAppViewAdapters = { register: register };
})();
