/* Declarative adapter help, autocomplete suggestion indexing, and shared metadata
 * for OrdCommandRouter. Loaded immediately before command-router.js.
 */
(function (global) {
  'use strict';

  var WORKING_COPY_META = {
    label: 'Working Copy',
    view: 'working-copy',
    verbs: [
      'diff', 'save', 'split', 'squash', 'absorb', 'rebase', 'range-diff', 'doctor',
      'stash', 'shelve', 'sparse', 'bisect', 'workspace', 'branch', 'switch', 'tag',
      'cherry-pick', 'revert', 'abandon', 'describe', 'restore', 'verify', 'init', 'who', 'version'
    ],
    sharedVerbs: ['status', 'log', 'proof', 'undo'],
    routes: [{ verb: 'git', subcommand: 'sparse' }],
    help: [
      'ord status | ord status --json | ord diff',
      'ord save | ord save -p | ord split -p | ord squash -p | ord absorb --dry-run',
      'ord rebase | ord range-diff | ord describe | ord restore | ord revert <rev> | ord cherry-pick <rev> | ord abandon',
      'ord stash list | ord shelve show wip-hunks | ord git sparse list | ord bisect status | ord workspace list',
      'ord branch list | ord switch | ord tag list | ord verify | ord doctor | ord init | ord who | ord version'
    ],
    suggestions: [
      { cmd: 'ord status', label: 'Working Copy', view: 'working-copy' },
      { cmd: 'ord diff', label: 'Working Copy', view: 'working-copy' },
      { cmd: 'ord save -p', label: 'Working Copy', view: 'working-copy' },
      { cmd: 'ord git sparse list', label: 'Working Copy', view: 'working-copy' },
      { cmd: 'ord stash list', label: 'Working Copy', view: 'working-copy' },
      { cmd: 'ord workspace list', label: 'Working Copy', view: 'working-copy' }
    ]
  };

  var PR_WORKBENCH_META = {
    label: 'Pull Requests',
    view: 'pr-workbench',
    verbs: ['pr', 'rehearse'],
    help: [
      'ord pr list | ord pr view 1786 | ord pr checks 1786',
      'ord rehearse inventory | ord rehearse pairs --base main --json | ord rehearse plan --base main --json'
    ],
    suggestions: [
      { cmd: 'ord pr list', label: 'Pull Requests', view: 'pr-workbench' },
      { cmd: 'ord pr view 1786', label: 'Pull Requests', view: 'pr-workbench' },
      { cmd: 'ord rehearse pairs --base main --json', label: 'Rehearsal Matrix', view: 'rehearsal-matrix' },
      { cmd: 'ord rehearse plan --base main --json', label: 'Rehearsal Matrix', view: 'rehearsal-matrix' }
    ]
  };

  function buildHelpOutput(adapters, adapterOrder, getAdapter) {
    var cliAdapter = getAdapter('cli-drawer');
    var ctx = cliAdapter && typeof cliAdapter.getHelpContext === 'function' ? cliAdapter.getHelpContext() : {};
    var lines = ['Supported ord commands:'];
    var grouped = Object.create(null);
    var groupOrder = [];

    adapterOrder.forEach(function (name) {
      var adapter = adapters[name];
      if (!adapter) return;
      var label = adapter.label || name;
      var metaFallback = name === 'working-copy' ? WORKING_COPY_META : name === 'pr-workbench' ? PR_WORKBENCH_META : null;
      var helpSource = adapter.help || (metaFallback && metaFallback.help);
      var helpLines = [];
      if (typeof helpSource === 'function') {
        helpLines = helpSource(ctx) || [];
      } else if (Array.isArray(helpSource)) {
        helpLines = helpSource;
      } else if (Array.isArray(adapter.verbs) && adapter.verbs.length > 0) {
        helpLines = [adapter.verbs.map(function (v) { return 'ord ' + v; }).join(' | ')];
      }
      if (!helpLines || helpLines.length === 0) return;
      if (!grouped[label]) {
        grouped[label] = [];
        groupOrder.push(label);
      }
      helpLines.forEach(function (line) {
        if (line && grouped[label].indexOf(line) === -1) {
          grouped[label].push(line);
        }
      });
    });

    if (groupOrder.length === 0) {
      var proofPath = ctx.proofPath || '.ord/proofs/pcc_8f2a9c41.ocp';
      var repoName = ctx.repoName || 'my-team/app-repo';
      var sampleProofCmd =
        global.OrdCliBuilders && typeof global.OrdCliBuilders.buildProofVerifyCommand === 'function'
          ? global.OrdCliBuilders.buildProofVerifyCommand({ bundle: ctx.proofBundle || null, path: proofPath })
          : 'ord proof verify --trust-anchors .ord/signers ' + proofPath;
      return [
        'Supported ord commands:',
        '  ord status | ord status --json',
        '  ord diff',
        '  ord save | ord save -p | ord split -p | ord squash -p | ord absorb --dry-run',
        '  ord undo --dry-run --run 8f2a | ord undo --run 8f2a --yes | ord undo --op op_91f4c2',
        '  ord log [--author <TEXT>]',
        '  ' + sampleProofCmd,
        '  ord stash list | ord shelve show wip-hunks | ord git sparse list | ord bisect status | ord workspace list',
        '  ord pr list | ord pr view 1786',
        '  ord clone https://github.com/' + repoName + '.git | ord pull --dry-run',
        '  help'
      ].join('\n');
    }

    groupOrder.forEach(function (label) {
      lines.push('  [' + label + ']');
      grouped[label].forEach(function (entry) {
        lines.push('    ' + entry);
      });
    });
    lines.push('  help');
    return lines.join('\n');
  }

  function getAutocompleteSuggestions(adapters, adapterOrder, getAdapter, rawQuery, activeView, limit) {
    var cliAdapter = getAdapter('cli-drawer');
    var ctx = cliAdapter && typeof cliAdapter.getHelpContext === 'function' ? cliAdapter.getHelpContext() : {};
    var query = String(rawQuery || '').trim().replace(/^\$\s*/, '').toLowerCase();
    var maxItems = typeof limit === 'number' && limit > 0 ? limit : 8;
    var allItems = [];
    var seen = Object.create(null);

    adapterOrder.forEach(function (name) {
      var adapter = adapters[name];
      if (!adapter) return;
      var label = adapter.label || name;
      var view = adapter.view || name;
      var metaFallback = name === 'working-copy' ? WORKING_COPY_META : name === 'pr-workbench' ? PR_WORKBENCH_META : null;
      var suggestionSource = adapter.suggestions || (metaFallback && metaFallback.suggestions);
      var rawSuggestions =
        typeof suggestionSource === 'function'
          ? suggestionSource(ctx)
          : Array.isArray(suggestionSource)
            ? suggestionSource
            : [];
      rawSuggestions.forEach(function (item) {
        var cmd = typeof item === 'string' ? item : item && item.cmd ? item.cmd : '';
        if (!cmd || seen[cmd]) return;
        seen[cmd] = true;
        allItems.push({
          cmd: cmd,
          label: (item && item.label) || label,
          view: (item && item.view) || view,
          adapterName: name
        });
      });
    });

    var filtered = allItems.filter(function (item) {
      if (!query || query === 'ord') return true;
      var cmdLower = item.cmd.toLowerCase();
      var labelLower = item.label.toLowerCase();
      if (cmdLower.indexOf(query) !== -1 || labelLower.indexOf(query) !== -1) return true;
      var noPrefix = query.indexOf('ord ') === 0 ? query.slice(4).trim() : query;
      if (!noPrefix) return true;
      return cmdLower.indexOf(noPrefix) !== -1 || labelLower.indexOf(noPrefix) !== -1;
    });

    filtered.sort(function (a, b) {
      var aActive = activeView && a.view === activeView ? 0 : 1;
      var bActive = activeView && b.view === activeView ? 0 : 1;
      if (aActive !== bActive) return aActive - bActive;
      if (query && query !== 'ord') {
        var aStarts = a.cmd.toLowerCase().indexOf(query) === 0 ? 0 : 1;
        var bStarts = b.cmd.toLowerCase().indexOf(query) === 0 ? 0 : 1;
        if (aStarts !== bStarts) return aStarts - bStarts;
      }
      return 0;
    });

    return filtered.slice(0, maxItems);
  }

  function parseUndoArgs(args) {
    var list = Array.isArray(args) ? args : [];
    var dryRun = false;
    var yes = false;
    var selective = false;
    var force = false;
    var stat = false;
    var patch = false;
    var json = false;
    var parent = null;
    var exclude = [];
    var paths = [];
    var explicitTarget = false;
    var targetKind = null;
    var targetToken = null;
    var afterDoubleDash = false;

    function setTarget(kind, val) {
      if (explicitTarget) {
        return {
          ok: false,
          error:
            'error: multiple undo targets specified ("' +
            targetToken +
            '" and "' +
            val +
            '").'
        };
      }
      explicitTarget = true;
      targetKind = kind;
      targetToken = val;
      return null;
    }

    function parseParentValue(rawVal) {
      var trimmed = String(rawVal || '').trim();
      if (!/^[1-9]\d*$/.test(trimmed)) {
        return {
          ok: false,
          error:
            'error: invalid value "' +
            rawVal +
            '" for --parent in ord undo (expected positive integer >= 1).'
        };
      }
      parent = parseInt(trimmed, 10);
      return null;
    }

    for (var i = 0; i < list.length; i += 1) {
      var arg = list[i];
      if (!arg) continue;

      if (afterDoubleDash) {
        paths.push(arg);
        continue;
      }

      if (arg === '--') {
        afterDoubleDash = true;
        continue;
      }

      if (arg === '--dry-run' || arg === '-n') {
        dryRun = true;
        continue;
      }

      if (arg === '--yes' || arg === '-y') {
        yes = true;
        continue;
      }

      if (arg === '--selective') {
        selective = true;
        continue;
      }

      if (arg === '--force' || arg === '-f') {
        force = true;
        continue;
      }

      if (arg === '--stat') {
        stat = true;
        continue;
      }

      if (arg === '--patch' || arg === '-p') {
        patch = true;
        continue;
      }

      if (arg === '--json') {
        json = true;
        continue;
      }

      if (arg === '--run' || arg === '--op' || arg === '--revision' || arg === '-r') {
        var next = list[i + 1];
        if (!next || next.charAt(0) === '-') {
          return {
            ok: false,
            error: 'error: missing value for ' + arg + ' in ord undo.'
          };
        }
        var kind = arg === '--run' ? 'run' : arg === '--op' ? 'op' : 'revision';
        var targetErr = setTarget(kind, next);
        if (targetErr) return targetErr;
        i += 1;
        continue;
      }

      if (
        arg.indexOf('--run=') === 0 ||
        arg.indexOf('--op=') === 0 ||
        arg.indexOf('--revision=') === 0 ||
        arg.indexOf('-r=') === 0
      ) {
        var eqIdx = arg.indexOf('=');
        var flagName = arg.slice(0, eqIdx);
        var val = arg.slice(eqIdx + 1).trim();
        if (!val) {
          return {
            ok: false,
            error: 'error: missing value for ' + flagName + ' in ord undo.'
          };
        }
        var eqKind = flagName === '--run' ? 'run' : flagName === '--op' ? 'op' : 'revision';
        var eqTargetErr = setTarget(eqKind, val);
        if (eqTargetErr) return eqTargetErr;
        continue;
      }

      if (arg === '--parent') {
        var nextParent = list[i + 1];
        if (!nextParent || nextParent.charAt(0) === '-') {
          return {
            ok: false,
            error: 'error: missing value for --parent in ord undo.'
          };
        }
        var parentErr = parseParentValue(nextParent);
        if (parentErr) return parentErr;
        i += 1;
        continue;
      }

      if (arg.indexOf('--parent=') === 0) {
        var eqParentVal = arg.slice('--parent='.length).trim();
        if (!eqParentVal) {
          return {
            ok: false,
            error: 'error: missing value for --parent in ord undo.'
          };
        }
        var eqParentErr = parseParentValue(eqParentVal);
        if (eqParentErr) return eqParentErr;
        continue;
      }

      if (arg === '--exclude') {
        var nextExclude = list[i + 1];
        if (!nextExclude || nextExclude.charAt(0) === '-') {
          return {
            ok: false,
            error: 'error: missing value for --exclude in ord undo.'
          };
        }
        exclude.push(nextExclude);
        i += 1;
        continue;
      }

      if (arg.indexOf('--exclude=') === 0) {
        var eqExcludeVal = arg.slice('--exclude='.length).trim();
        if (!eqExcludeVal) {
          return {
            ok: false,
            error: 'error: missing value for --exclude in ord undo.'
          };
        }
        exclude.push(eqExcludeVal);
        continue;
      }

      if (arg.charAt(0) === '-') {
        return {
          ok: false,
          error: 'error: unknown option "' + arg + '" for ord undo.'
        };
      }

      paths.push(arg);
    }

    if (selective && targetKind !== 'op') {
      return {
        ok: false,
        error:
          targetKind === 'run' || targetKind === 'revision'
            ? 'error: --selective cannot be combined with --' + targetKind + ' in ord undo.'
            : 'error: --selective requires --op <OP> in ord undo.'
      };
    }

    if (parent !== null && targetKind !== 'revision') {
      return {
        ok: false,
        error:
          targetKind === 'op' || targetKind === 'run'
            ? 'error: --parent cannot be combined with --' + targetKind + ' in ord undo.'
            : 'error: --parent requires --revision <REV> in ord undo.'
      };
    }

    if (yes && !selective && targetKind !== 'run' && targetKind !== 'revision') {
      return {
        ok: false,
        error: 'error: --yes requires --run, --revision, or --selective in ord undo.'
      };
    }

    if (exclude.length > 0 && targetKind !== 'run' && targetKind !== 'revision') {
      return {
        ok: false,
        error:
          targetKind === 'op'
            ? 'error: --exclude cannot be combined with --op in ord undo.'
            : 'error: --exclude requires --run or --revision in ord undo.'
      };
    }

    if (paths.length > 0 && targetKind !== 'run' && targetKind !== 'revision') {
      return {
        ok: false,
        error:
          targetKind === 'op'
            ? 'error: positional path arguments cannot be combined with --op in ord undo.'
            : 'error: positional path "' +
              paths[0] +
              '" requires --run or --revision in ord undo (use --op, --run, or --revision to select an undo target).'
      };
    }

    return {
      ok: true,
      dryRun: dryRun,
      yes: yes,
      selective: selective,
      force: force,
      stat: stat,
      patch: patch,
      json: json,
      parent: parent,
      exclude: exclude,
      paths: paths,
      explicitTarget: explicitTarget,
      targetKind: targetKind,
      targetToken: targetToken
    };
  }

  global.OrdCommandRouterHelp = {
    WORKING_COPY_META: WORKING_COPY_META,
    PR_WORKBENCH_META: PR_WORKBENCH_META,
    buildHelpOutput: buildHelpOutput,
    getAutocompleteSuggestions: getAutocompleteSuggestions,
    parseUndoArgs: parseUndoArgs
  };
})(window);
