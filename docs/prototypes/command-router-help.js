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
      'ord rebase | ord range-diff | ord describe | ord restore | ord revert | ord cherry-pick | ord abandon',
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
      var helpLines = [];
      if (typeof adapter.help === 'function') {
        helpLines = adapter.help(ctx) || [];
      } else if (Array.isArray(adapter.help)) {
        helpLines = adapter.help;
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
        '  ord log [--author all|human|agent|bridge]',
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
      var rawSuggestions =
        typeof adapter.suggestions === 'function'
          ? adapter.suggestions(ctx)
          : Array.isArray(adapter.suggestions)
            ? adapter.suggestions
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

  global.OrdCommandRouterHelp = {
    WORKING_COPY_META: WORKING_COPY_META,
    PR_WORKBENCH_META: PR_WORKBENCH_META,
    buildHelpOutput: buildHelpOutput,
    getAutocompleteSuggestions: getAutocompleteSuggestions
  };
})(window);
