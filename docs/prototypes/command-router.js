/* Shared command parser, validator, and adapter dispatcher for the Ordinality static workbench.
 * Loaded before home-workbench.js, cli-drawer.js, app.js, and pr-workbench.js.
 */
(function (global) {
  'use strict';

  var EMPTY_USAGE_MESSAGE = 'Usage: ord <status|diff|save|undo|log|proof verify|help>';

  var adapters = Object.create(null);
  var adapterOrder = [];
  var verbRoutes = Object.create(null);
  var subcommandRoutes = Object.create(null);
  var sharedVerbAdapters = Object.create(null);

  function addUnique(list, item) {
    if (list.indexOf(item) === -1) list.push(item);
  }

  function removeAdapterFromIndex(name) {
    Object.keys(verbRoutes).forEach(function (verb) {
      verbRoutes[verb] = verbRoutes[verb].filter(function (n) { return n !== name; });
      if (verbRoutes[verb].length === 0) delete verbRoutes[verb];
    });
    Object.keys(subcommandRoutes).forEach(function (key) {
      subcommandRoutes[key] = subcommandRoutes[key].filter(function (n) { return n !== name; });
      if (subcommandRoutes[key].length === 0) delete subcommandRoutes[key];
    });
    Object.keys(sharedVerbAdapters).forEach(function (verb) {
      sharedVerbAdapters[verb] = sharedVerbAdapters[verb].filter(function (n) { return n !== name; });
      if (sharedVerbAdapters[verb].length === 0) delete sharedVerbAdapters[verb];
    });
  }

  function indexAdapter(name, adapter) {
    removeAdapterFromIndex(name);
    if (adapterOrder.indexOf(name) === -1) {
      adapterOrder.push(name);
    }
    var verbs = Array.isArray(adapter.verbs) ? adapter.verbs : [];
    verbs.forEach(function (v) {
      var key = String(v || '').trim().toLowerCase();
      if (!key) return;
      if (!verbRoutes[key]) verbRoutes[key] = [];
      addUnique(verbRoutes[key], name);
    });
    var sharedVerbs = Array.isArray(adapter.sharedVerbs) ? adapter.sharedVerbs : [];
    sharedVerbs.forEach(function (v) {
      var key = String(v || '').trim().toLowerCase();
      if (!key) return;
      if (!sharedVerbAdapters[key]) sharedVerbAdapters[key] = [];
      addUnique(sharedVerbAdapters[key], name);
    });
    var routes = Array.isArray(adapter.routes) ? adapter.routes : [];
    routes.forEach(function (route) {
      var verb = '';
      var sub = '';
      if (typeof route === 'string') {
        var parts = route.trim().toLowerCase().split(/\s+/);
        verb = parts[0] || '';
        sub = parts[1] || '';
      } else if (route && typeof route === 'object') {
        verb = String(route.verb || '').trim().toLowerCase();
        sub = String(route.subcommand || '').trim().toLowerCase();
      }
      if (!verb) return;
      if (sub) {
        var pairKey = verb + ' ' + sub;
        if (!subcommandRoutes[pairKey]) subcommandRoutes[pairKey] = [];
        addUnique(subcommandRoutes[pairKey], name);
      } else {
        if (!verbRoutes[verb]) verbRoutes[verb] = [];
        addUnique(verbRoutes[verb], name);
      }
    });
  }

  function tokenize(raw) {
    var src = String(raw || '');
    var tokens = [];
    var current = '';
    var quote = null;
    for (var i = 0; i < src.length; i += 1) {
      var ch = src[i];
      if (quote) {
        if (ch === '\\' && i + 1 < src.length && src[i + 1] === quote) {
          current += src[i + 1];
          i += 1;
        } else if (ch === quote) {
          quote = null;
        } else {
          current += ch;
        }
      } else if (ch === '"' || ch === "'") {
        quote = ch;
      } else if (/\s/.test(ch)) {
        if (current) {
          tokens.push(current);
          current = '';
        }
      } else {
        current += ch;
      }
    }
    if (current) {
      tokens.push(current);
    }
    return tokens;
  }

  function parseCommand(rawInput) {
    var cleaned = String(rawInput || '').trim().replace(/^\$\s*/, '').trim();
    if (!cleaned) {
      return {
        raw: rawInput,
        cleaned: '',
        isEmpty: true,
        tokens: [],
        verb: '',
        args: [],
        normalizedCmd: '',
        displayCmd: '$ (empty)'
      };
    }

    var tokens = tokenize(cleaned);
    if (tokens.length === 0) {
      return {
        raw: rawInput,
        cleaned: '',
        isEmpty: true,
        tokens: [],
        verb: '',
        args: [],
        normalizedCmd: '',
        displayCmd: '$ (empty)'
      };
    }

    var hasOrdPrefix = tokens[0].toLowerCase() === 'ord';
    if (hasOrdPrefix && tokens.length === 1) {
      return {
        raw: rawInput,
        cleaned: '',
        isEmpty: true,
        tokens: tokens,
        verb: '',
        args: [],
        normalizedCmd: '',
        displayCmd: '$ ord'
      };
    }

    var rawVerb = (hasOrdPrefix ? tokens[1] : tokens[0]).toLowerCase();
    var args = hasOrdPrefix ? tokens.slice(2) : tokens.slice(1);
    var isHelp = rawVerb === 'help' || rawVerb === '--help' || rawVerb === '-h';
    var verb = isHelp ? 'help' : rawVerb;
    var normalizedCmd = hasOrdPrefix ? cleaned : 'ord ' + cleaned;
    var displayCmd = '$ ' + (isHelp && !hasOrdPrefix ? cleaned : normalizedCmd);

    return {
      raw: rawInput,
      cleaned: cleaned,
      isEmpty: false,
      tokens: tokens,
      verb: verb,
      args: args,
      normalizedCmd: normalizedCmd,
      displayCmd: displayCmd
    };
  }

  function parseUndoArgs(args) {
    var list = Array.isArray(args) ? args : [];
    var dryRun = false;
    var yes = false;
    var json = false;
    var explicitTarget = false;
    var targetKind = null;
    var targetToken = null;

    for (var i = 0; i < list.length; i += 1) {
      var arg = list[i];
      if (!arg) continue;

      if (arg === '--dry-run' || arg === '-n') {
        dryRun = true;
        continue;
      }

      if (arg === '--yes' || arg === '-y') {
        yes = true;
        continue;
      }

      if (arg === '--json') {
        json = true;
        continue;
      }

      if (arg === '--run' || arg === '--op') {
        var next = list[i + 1];
        if (!next || next.charAt(0) === '-') {
          return {
            ok: false,
            error: 'error: missing value for ' + arg + ' in ord undo.'
          };
        }
        if (explicitTarget) {
          return {
            ok: false,
            error:
              'error: multiple undo targets specified ("' +
              targetToken +
              '" and "' +
              next +
              '").'
          };
        }
        explicitTarget = true;
        targetKind = arg === '--run' ? 'run' : 'op';
        targetToken = next;
        i += 1;
        continue;
      }

      if (arg.indexOf('--run=') === 0 || arg.indexOf('--op=') === 0) {
        var eqIdx = arg.indexOf('=');
        var flagName = arg.slice(0, eqIdx);
        var val = arg.slice(eqIdx + 1).trim();
        if (!val) {
          return {
            ok: false,
            error: 'error: missing value for ' + flagName + ' in ord undo.'
          };
        }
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
        targetKind = flagName === '--run' ? 'run' : 'op';
        targetToken = val;
        continue;
      }

      if (arg.charAt(0) === '-') {
        return {
          ok: false,
          error: 'error: unknown option "' + arg + '" for ord undo.'
        };
      }

      if (explicitTarget) {
        return {
          ok: false,
          error: 'error: unexpected extra argument "' + arg + '" for ord undo.'
        };
      }
      explicitTarget = true;
      targetKind = 'positional';
      targetToken = arg;
    }

    return {
      ok: true,
      dryRun: dryRun,
      yes: yes,
      json: json,
      explicitTarget: explicitTarget,
      targetKind: targetKind,
      targetToken: targetToken
    };
  }

  function registerAdapter(name, adapter) {
    if (!name || !adapter) return;
    adapters[name] = adapter;
    indexAdapter(name, adapter);
  }

  function getAdapter(name) {
    return adapters[name] || null;
  }

  function listAdapters() {
    return adapterOrder
      .filter(function (name) { return Boolean(adapters[name]); })
      .map(function (name) {
        var adapter = adapters[name];
        return {
          name: name,
          label: adapter.label || name,
          view: adapter.view || name,
          verbs: Array.isArray(adapter.verbs) ? adapter.verbs.slice() : [],
          routes: Array.isArray(adapter.routes) ? adapter.routes.slice() : []
        };
      });
  }

  function getAdapterLabel(name) {
    var adapter = getAdapter(name);
    if (!adapter) return '';
    return adapter.label || name;
  }

  function pickRegisteredAdapter(candidateNames, activeView) {
    if (!candidateNames || candidateNames.length === 0) return null;
    if (candidateNames.length === 1) return candidateNames[0];
    if (activeView) {
      for (var i = 0; i < candidateNames.length; i += 1) {
        var cand = adapters[candidateNames[i]];
        if (cand && cand.view === activeView) return candidateNames[i];
      }
    }
    return candidateNames[0];
  }

  function resolveRoute(parsedOrVerb, argsOrOpts, maybeOpts) {
    var parsed = parsedOrVerb;
    var opts = argsOrOpts;
    if (typeof parsedOrVerb === 'string') {
      parsed = {
        isEmpty: !parsedOrVerb,
        verb: String(parsedOrVerb || '').toLowerCase(),
        args: Array.isArray(argsOrOpts) ? argsOrOpts : []
      };
      opts = maybeOpts || {};
    }
    if (!parsed || parsed.isEmpty || !parsed.verb) return null;
    var activeView = opts && opts.activeView ? opts.activeView : '';
    var sub = parsed.args && parsed.args.length > 0 ? String(parsed.args[0] || '').toLowerCase() : '';
    if (sub && sub.charAt(0) !== '-') {
      var pairKey = parsed.verb + ' ' + sub;
      var subCandidates = subcommandRoutes[pairKey];
      var subMatch = pickRegisteredAdapter(subCandidates, activeView);
      if (subMatch && adapters[subMatch]) {
        return {
          name: subMatch,
          label: adapters[subMatch].label || subMatch,
          view: adapters[subMatch].view || subMatch,
          adapter: adapters[subMatch],
          matchKind: 'subcommand'
        };
      }
    }
    var verbCandidates = verbRoutes[parsed.verb];
    var verbMatch = pickRegisteredAdapter(verbCandidates, activeView);
    if (verbMatch && adapters[verbMatch]) {
      return {
        name: verbMatch,
        label: adapters[verbMatch].label || verbMatch,
        view: adapters[verbMatch].view || verbMatch,
        adapter: adapters[verbMatch],
        matchKind: 'verb'
      };
    }
    return null;
  }

  function resolveAdapterLabel(rawCmd, opts) {
    var parsed = typeof rawCmd === 'string' ? parseCommand(rawCmd) : rawCmd;
    if (!parsed || parsed.isEmpty) return '';
    if (parsed.verb === 'help') return 'CLI Drawer';
    if (parsed.verb === 'undo') {
      var activeView = opts && opts.activeView ? opts.activeView : '';
      return activeView === 'working-copy' ? getAdapterLabel('working-copy') || 'Working Copy' : 'Action Log';
    }
    if (parsed.verb === 'status') {
      var statusView = opts && opts.activeView ? opts.activeView : '';
      return statusView === 'working-copy' ? getAdapterLabel('working-copy') || 'Working Copy' : 'CLI Drawer';
    }
    if (parsed.verb === 'log') return 'Action Log';
    if (parsed.verb === 'proof') return 'Offline Proofs';
    var route = resolveRoute(parsed, opts);
    if (route) return route.adapter.label || route.name;
    return '';
  }

  function buildHelpOutput() {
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

  function getAutocompleteSuggestions(rawQuery, activeView, limit) {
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

  function announceResult(result) {
    if (result.announcement === false) return;
    var msg = result.announcement || result.output;
    if (!msg) return;
    if (result.isError || result.exitCode !== 0) {
      if (global.OrdLiveAnnouncer && typeof global.OrdLiveAnnouncer.announceAlert === 'function') {
        global.OrdLiveAnnouncer.announceAlert(msg);
      }
    } else if (global.OrdLiveAnnouncer && typeof global.OrdLiveAnnouncer.announceStatus === 'function') {
      global.OrdLiveAnnouncer.announceStatus(msg);
    }
  }

  function normalizeResult(raw, parsed) {
    var exitCode = typeof raw.exitCode === 'number' ? raw.exitCode : raw.isError ? 1 : 0;
    var isError = typeof raw.isError === 'boolean' ? raw.isError : exitCode !== 0;
    return {
      ok: !isError && exitCode === 0,
      cmd: raw.cmd || parsed.displayCmd,
      normalizedCmd: raw.normalizedCmd !== undefined ? raw.normalizedCmd : parsed.normalizedCmd,
      verb: parsed.verb,
      output: String(raw.output || ''),
      exitCode: exitCode,
      announcement: raw.announcement !== undefined ? raw.announcement : raw.output || '',
      isError: isError,
      syncWorkingCopy: Boolean(raw.syncWorkingCopy),
      skipCliLog: Boolean(raw.skipCliLog),
      adapterName: raw.adapterName || '',
      adapterLabel: raw.adapterLabel || ''
    };
  }

  function dispatch(rawInput, options) {
    var opts = options || {};
    var parsed = parseCommand(rawInput);
    var cliAdapter = getAdapter('cli-drawer');
    var wcAdapter = getAdapter('working-copy');
    var prAdapter = getAdapter('pr-workbench');
    var activeView =
      opts.activeView ||
      (cliAdapter && typeof cliAdapter.getActiveView === 'function' ? cliAdapter.getActiveView() : 'working-copy');
    var surface = opts.surface || 'palette';
    var isWorkingCopyContext = activeView === 'working-copy' && surface !== 'cli-drawer';

    var rawResult = null;
    var matchedAdapterName = '';
    var matchedAdapterLabel = '';

    if (parsed.isEmpty) {
      rawResult = {
        output: EMPTY_USAGE_MESSAGE,
        exitCode: 1,
        announcement: EMPTY_USAGE_MESSAGE,
        isError: true,
        syncWorkingCopy: activeView === 'working-copy'
      };
    } else if (parsed.verb === 'help') {
      var helpText = buildHelpOutput();
      matchedAdapterName = 'cli-drawer';
      matchedAdapterLabel = 'CLI Drawer';
      rawResult = {
        output: helpText,
        exitCode: 0,
        announcement: 'ord help exited 0. Listed supported ord commands.',
        isError: false,
        syncWorkingCopy: activeView === 'working-copy'
      };
    } else if (parsed.verb === 'undo') {
      var undoParsed = parseUndoArgs(parsed.args);
      if (!undoParsed.ok) {
        matchedAdapterName = isWorkingCopyContext ? 'working-copy' : 'cli-drawer';
        matchedAdapterLabel = isWorkingCopyContext ? getAdapterLabel('working-copy') || 'Working Copy' : 'Action Log';
        rawResult = {
          output: undoParsed.error,
          exitCode: 1,
          announcement: undoParsed.error,
          isError: true,
          syncWorkingCopy: activeView === 'working-copy'
        };
      } else if (isWorkingCopyContext && wcAdapter && typeof wcAdapter.executeUndo === 'function') {
        matchedAdapterName = 'working-copy';
        matchedAdapterLabel = wcAdapter.label || 'Working Copy';
        rawResult = wcAdapter.executeUndo(parsed, undoParsed);
        if (rawResult) rawResult.syncWorkingCopy = true;
      } else if (cliAdapter && typeof cliAdapter.executeUndo === 'function') {
        matchedAdapterName = 'cli-drawer';
        matchedAdapterLabel = 'Action Log';
        rawResult = cliAdapter.executeUndo(parsed, undoParsed);
        if (rawResult && activeView === 'working-copy') rawResult.syncWorkingCopy = true;
      } else if (wcAdapter && typeof wcAdapter.executeUndo === 'function') {
        matchedAdapterName = 'working-copy';
        matchedAdapterLabel = wcAdapter.label || 'Working Copy';
        rawResult = wcAdapter.executeUndo(parsed, undoParsed);
        if (rawResult) rawResult.syncWorkingCopy = true;
      }
    } else if (parsed.verb === 'status' || parsed.verb === 'log' || parsed.verb === 'proof') {
      var hasActionLogFilterFlag =
        parsed.verb === 'log' &&
        parsed.args.some(function (a) {
          return a === '--author' || a.indexOf('--author=') === 0 || a === '--actor' || a === '--node';
        });
      if (isWorkingCopyContext && !hasActionLogFilterFlag && wcAdapter && typeof wcAdapter.execute === 'function') {
        matchedAdapterName = 'working-copy';
        matchedAdapterLabel = wcAdapter.label || 'Working Copy';
        rawResult = wcAdapter.execute(parsed, { activeView: activeView, surface: surface });
        if (rawResult) rawResult.syncWorkingCopy = true;
      } else if (cliAdapter && typeof cliAdapter.execute === 'function') {
        matchedAdapterName = 'cli-drawer';
        matchedAdapterLabel =
          parsed.verb === 'log' ? 'Action Log' : parsed.verb === 'proof' ? 'Offline Proofs' : 'CLI Drawer';
        rawResult = cliAdapter.execute(parsed, { activeView: activeView, surface: surface });
        if (rawResult && activeView === 'working-copy') rawResult.syncWorkingCopy = true;
      } else if (wcAdapter && typeof wcAdapter.execute === 'function') {
        matchedAdapterName = 'working-copy';
        matchedAdapterLabel = wcAdapter.label || 'Working Copy';
        rawResult = wcAdapter.execute(parsed, { activeView: activeView, surface: surface });
        if (rawResult) rawResult.syncWorkingCopy = true;
      }
    } else {
      var route = resolveRoute(parsed, { activeView: activeView, surface: surface });
      if (route && typeof route.adapter.execute === 'function') {
        matchedAdapterName = route.name;
        matchedAdapterLabel = route.adapter.label || route.name;
        rawResult = route.adapter.execute(parsed, { activeView: activeView, surface: surface, route: route });
        if (rawResult && route.name === 'working-copy') {
          rawResult.syncWorkingCopy = true;
        }
      } else if (
        (parsed.verb === 'pr' || parsed.verb === 'rehearse') &&
        (!prAdapter || typeof prAdapter.execute !== 'function') &&
        global.OrdWorkbenchLoader
      ) {
        global.OrdWorkbenchLoader.loadChunk('pr-workbench').then(function () {
          var loaded = getAdapter('pr-workbench');
          if (loaded && typeof loaded.execute === 'function') dispatch(rawInput, opts);
        });
        return normalizeResult(
          {
            output: 'Loading PR workbench...',
            exitCode: 0,
            announcement: false,
            isError: false,
            skipCliLog: true,
            adapterName: 'pr-workbench',
            adapterLabel: parsed.verb === 'rehearse' ? 'Rehearsal Matrix' : 'Pull Requests'
          },
          parsed
        );
      }
    }

    if (!rawResult) {
      var unknownMsg =
        'Unknown command: "' + parsed.normalizedCmd + '". Run "help" to see supported commands.';
      rawResult = {
        output: unknownMsg,
        exitCode: 1,
        announcement: unknownMsg,
        isError: true,
        syncWorkingCopy: activeView === 'working-copy'
      };
    }

    if (!rawResult.adapterName && matchedAdapterName) rawResult.adapterName = matchedAdapterName;
    if (!rawResult.adapterLabel && matchedAdapterLabel) rawResult.adapterLabel = matchedAdapterLabel;

    var result = normalizeResult(rawResult, parsed);

    if (result.syncWorkingCopy && wcAdapter && typeof wcAdapter.syncOutput === 'function') {
      wcAdapter.syncOutput(result.output, result.exitCode, parsed.normalizedCmd);
    }

    if (!opts.skipCliLog && !result.skipCliLog && cliAdapter && typeof cliAdapter.appendCliLog === 'function') {
      cliAdapter.appendCliLog(result.cmd, result.output, result.exitCode, {
        adapterName: result.adapterName,
        adapterLabel: result.adapterLabel
      });
    }

    if (surface === 'palette' && activeView !== 'working-copy' && cliAdapter && typeof cliAdapter.openDrawer === 'function') {
      cliAdapter.openDrawer();
    }

    if (!opts.silent) {
      announceResult(result);
    }

    return result;
  }

  function findRevisionIndexByUndoTarget(ws, targetToken) {
    var clean = String(targetToken || '').trim().replace(/^#/, '');
    if (!clean) return -1;
    var cleanLower = clean.toLowerCase();
    var directIdx = ws.revisions.findIndex(function (r) {
      if (!r) return false;
      var revNum = String(r.id || '').replace(/^#/, '').toLowerCase();
      if (revNum === cleanLower) return true;
      if (r.changeId && String(r.changeId).toLowerCase() === cleanLower) return true;
      if (r.runId && String(r.runId).toLowerCase() === cleanLower) return true;
      if (r.opId && (String(r.opId).toLowerCase() === cleanLower || String(r.opId).toLowerCase().indexOf(cleanLower) === 0)) return true;
      if (r.label && String(r.label).toLowerCase().indexOf('#' + cleanLower) !== -1) return true;
      return false;
    });
    if (directIdx !== -1) return directIdx;
    var cliAdapter = getAdapter('cli-drawer');
    if (cliAdapter && typeof cliAdapter.resolveActionLogTarget === 'function') {
      var matchedOp = cliAdapter.resolveActionLogTarget(targetToken);
      if (matchedOp && matchedOp.id) {
        var opRevId = '#' + String(matchedOp.id).replace(/^#/, '');
        return ws.revisions.findIndex(function (r) { return r && r.id === opRevId; });
      }
    }
    return -1;
  }

  function executeWorkingCopyUndo(ctx, parsed, undoParsed) {
    ctx.setActiveVerbButton('ord undo');
    var ws = ctx.getActiveWorkspace();
    var cleaned = (parsed && (parsed.normalizedCmd || parsed.cleaned)) || '';
    if ((!undoParsed || (!undoParsed.explicitTarget && !undoParsed.dryRun)) && ctx.tryUndoPatch) {
      var patchRes = ctx.tryUndoPatch(cleaned, ws);
      if (patchRes) return patchRes;
    }
    var targetIdx = ws.selectedRevIndex;
    if (undoParsed && undoParsed.explicitTarget) {
      targetIdx = findRevisionIndexByUndoTarget(ws, undoParsed.targetToken);
      if (targetIdx === -1) {
        var notFoundMsg = 'error: no revision or action log operation matched undo target "' + undoParsed.targetToken + '".';
        return { output: notFoundMsg, exitCode: 1, announcement: notFoundMsg, isError: true };
      }
    }
    if (undoParsed && undoParsed.targetKind === 'run' && global.OrdCliBuilders) {
      var undoCheck = global.OrdCliBuilders.evaluateUndoRunInvocation(cleaned);
      if (!undoCheck.ok) {
        var needsYesMsg = 'REFUSED (exit 1): ' + undoCheck.code + ' — ' + undoCheck.message;
        return { output: needsYesMsg, exitCode: 1, announcement: needsYesMsg, isError: true };
      }
      if (undoCheck.requiresConfirmation) {
        return { output: undoCheck.message, exitCode: 0, announcement: undoCheck.message, isError: false };
      }
    }
    var targetRev = ws.revisions[targetIdx];
    if (!targetRev) {
      var noRevMsg = 'Cannot undo: no active revision selected.';
      return { output: noRevMsg, exitCode: 1, announcement: noRevMsg, isError: true };
    }
    if (targetRev.reverted) {
      var alreadyMsg = 'Cannot undo ' + targetRev.id + ' (' + targetRev.label + '): revision is already reverted.';
      return { output: alreadyMsg, exitCode: 1, announcement: alreadyMsg, isError: true };
    }
    var parentId = targetRev.parents && targetRev.parents.length > 0 ? targetRev.parents[0] : null;
    if (!parentId) {
      var rootMsg = 'Cannot undo root revision ' + targetRev.id + ' (' + targetRev.label + '): no parent revision exists.';
      return { output: rootMsg, exitCode: 1, announcement: rootMsg, isError: true };
    }
    var parentIdx = ws.revisions.findIndex(function (r) { return r.id === parentId; });
    if (parentIdx === -1) {
      var missingParentMsg = 'Cannot undo ' + targetRev.id + ': parent revision ' + parentId + ' not found.';
      return { output: missingParentMsg, exitCode: 1, announcement: missingParentMsg, isError: true };
    }
    var parentRev = ws.revisions[parentIdx];
    if (undoParsed && undoParsed.dryRun) {
      var dryMsg = 'Dry-run ready for ' + targetRev.id + ' (' + targetRev.label + ') -> would restore working copy to ' + parentRev.id + ' (' + parentRev.label + ').';
      return { output: dryMsg, exitCode: 0, announcement: 'ord undo exited 0. ' + dryMsg, isError: false };
    }
    targetRev.reverted = true;
    targetRev.tooltipStatus = 'reverted';
    ws.selectedRevIndex = parentIdx;
    ws.selectedFile = parentRev.defaultFile || ws.fileOrder[0] || '';
    ctx.renderAll();
    var undoMsg = 'Reverted ' + targetRev.label + ' (' + targetRev.id + ') -> restored working copy to ' + parentRev.id + ' (' + parentRev.label + ').';
    ctx.notifyChange('undo');
    return { output: undoMsg, exitCode: 0, announcement: 'ord undo exited 0. ' + undoMsg, isError: false };
  }

  var prCapture = null;
  function capturePrOutput(payload, outText) {
    if (!prCapture) return false;
    var isErr = typeof payload === 'string' && payload.indexOf('error:') === 0;
    prCapture.output = outText;
    prCapture.exitCode = isErr ? 1 : 0;
    prCapture.isError = isErr;
    return true;
  }
  function capturePrAnnounce(msg) {
    if (!prCapture) return false;
    prCapture.announcement = msg;
    return true;
  }
  function registerPrAdapter(cliRunner) {
    if (!cliRunner) return;
    registerAdapter('pr-workbench', {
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
      ],
      execute: function (parsed) {
        prCapture = {
          output: '',
          exitCode: 0,
          announcement: '',
          isError: false,
          adapterLabel: parsed.verb === 'rehearse' ? 'Rehearsal Matrix' : 'Pull Requests'
        };
        var captured = prCapture;
        try {
          cliRunner.executeCommand(parsed.normalizedCmd || parsed.cleaned);
        } finally {
          prCapture = null;
        }
        return captured;
      }
    });
  }

  // Register declarative metadata for the lazy-loaded PR / Rehearsal workbench chunk
  // so `help` and CLI autocomplete advertise `ord pr` and `ord rehearse` before first chunk load.
  registerAdapter('pr-workbench', {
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
  });

  global.OrdCommandRouter = {
    EMPTY_USAGE_MESSAGE: EMPTY_USAGE_MESSAGE,
    tokenize: tokenize,
    parseCommand: parseCommand,
    parseUndoArgs: parseUndoArgs,
    registerAdapter: registerAdapter,
    getAdapter: getAdapter,
    listAdapters: listAdapters,
    resolveRoute: resolveRoute,
    resolveAdapterLabel: resolveAdapterLabel,
    getAutocompleteSuggestions: getAutocompleteSuggestions,
    buildHelpOutput: buildHelpOutput,
    executeWorkingCopyUndo: executeWorkingCopyUndo,
    capturePrOutput: capturePrOutput,
    capturePrAnnounce: capturePrAnnounce,
    registerPrAdapter: registerPrAdapter,
    dispatch: dispatch
  };
})(window);
