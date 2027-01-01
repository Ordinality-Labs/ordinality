/* Shared command parser, validator, and adapter dispatcher for the Ordinality static workbench.
 * Loaded before home-workbench.js, cli-drawer.js, app.js, and pr-workbench.js.
 */
(function (global) {
  'use strict';

  var EMPTY_USAGE_MESSAGE = 'Usage: ord <status|diff|save|undo|log|proof verify|help>';

  var WORKING_COPY_CORE_META = {
    label: 'Working Copy',
    view: 'working-copy',
    verbs: [
      'diff', 'save', 'split', 'squash', 'absorb', 'rebase', 'range-diff', 'doctor',
      'stash', 'shelve', 'sparse', 'bisect', 'workspace', 'branch', 'switch', 'tag',
      'cherry-pick', 'revert', 'abandon', 'describe', 'restore', 'verify', 'init', 'who', 'version'
    ],
    sharedVerbs: ['status', 'log', 'proof', 'undo'],
    routes: [{ verb: 'git', subcommand: 'sparse' }]
  };

  function getWorkingCopyMeta() {
    return (global.OrdCommandRouterHelp && global.OrdCommandRouterHelp.WORKING_COPY_META) || WORKING_COPY_CORE_META;
  }

  var adapters = Object.create(null);
  var adapterOrder = [];
  var verbRoutes = Object.create(null);
  var subcommandRoutes = Object.create(null);
  var sharedVerbAdapters = Object.create(null);

  function addUnique(list, item) {
    if (list.indexOf(item) === -1) list.push(item);
  }

  function removeAdapterFromIndex(name) {
    [verbRoutes, subcommandRoutes, sharedVerbAdapters].forEach(function (map) {
      Object.keys(map).forEach(function (k) {
        map[k] = map[k].filter(function (n) { return n !== name; });
        if (map[k].length === 0) delete map[k];
      });
    });
  }

  function addRouteKey(map, key, name) {
    if (!key) return;
    if (!map[key]) map[key] = [];
    addUnique(map[key], name);
  }

  function indexAdapter(name, adapter) {
    removeAdapterFromIndex(name);
    addUnique(adapterOrder, name);
    (Array.isArray(adapter.verbs) ? adapter.verbs : []).forEach(function (v) {
      addRouteKey(verbRoutes, String(v || '').trim().toLowerCase(), name);
    });
    (Array.isArray(adapter.sharedVerbs) ? adapter.sharedVerbs : []).forEach(function (v) {
      addRouteKey(sharedVerbAdapters, String(v || '').trim().toLowerCase(), name);
    });
    (Array.isArray(adapter.routes) ? adapter.routes : []).forEach(function (route) {
      var verb = '', sub = '';
      if (typeof route === 'string') {
        var parts = route.trim().toLowerCase().split(/\s+/);
        verb = parts[0] || ''; sub = parts[1] || '';
      } else if (route && typeof route === 'object') {
        verb = String(route.verb || '').trim().toLowerCase();
        sub = String(route.subcommand || '').trim().toLowerCase();
      }
      if (!verb) return;
      addRouteKey(sub ? subcommandRoutes : verbRoutes, sub ? verb + ' ' + sub : verb, name);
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

  function emptyParsed(rawInput, tokens, displayCmd) {
    return { raw: rawInput, cleaned: '', isEmpty: true, tokens: tokens, verb: '', args: [], normalizedCmd: '', displayCmd: displayCmd };
  }

  function parseCommand(rawInput) {
    var cleaned = String(rawInput || '').trim().replace(/^\$\s*/, '').trim();
    if (!cleaned) return emptyParsed(rawInput, [], '$ (empty)');

    var tokens = tokenize(cleaned);
    if (tokens.length === 0) return emptyParsed(rawInput, [], '$ (empty)');

    var hasOrdPrefix = tokens[0].toLowerCase() === 'ord';
    if (hasOrdPrefix && tokens.length === 1) return emptyParsed(rawInput, tokens, '$ ord');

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
    if (global.OrdCommandRouterHelp && typeof global.OrdCommandRouterHelp.parseUndoArgs === 'function') {
      return global.OrdCommandRouterHelp.parseUndoArgs(args);
    }
    return {
      ok: true, dryRun: false, yes: false, selective: false, force: false, stat: false, patch: false,
      json: false, parent: null, exclude: [], paths: [], explicitTarget: false, targetKind: null, targetToken: null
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
    if (global.OrdCommandRouterHelp && typeof global.OrdCommandRouterHelp.buildHelpOutput === 'function') {
      return global.OrdCommandRouterHelp.buildHelpOutput(adapters, adapterOrder, getAdapter);
    }
    return 'Supported ord commands:\n  ' + EMPTY_USAGE_MESSAGE + '\n  ord git sparse list | ord shelve show wip-hunks | ord proof verify --trust-anchors .ord/signers .ord/proofs/pcc_8f2a9c41.ocp';
  }

  function getAutocompleteSuggestions(rawQuery, activeView, limit) {
    if (global.OrdCommandRouterHelp && typeof global.OrdCommandRouterHelp.getAutocompleteSuggestions === 'function') {
      return global.OrdCommandRouterHelp.getAutocompleteSuggestions(adapters, adapterOrder, getAdapter, rawQuery, activeView, limit);
    }
    return [];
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
      if (!global.OrdCommandRouterHelp && global.OrdWorkbenchLoader) {
        var onHelpLoaded = function () { dispatch(rawInput, opts); };
        if (global.OrdWorkbenchCoreHelpers && typeof global.OrdWorkbenchCoreHelpers.loadChunkWithRecovery === 'function') {
          global.OrdWorkbenchCoreHelpers.loadChunkWithRecovery('cli-drawer', {
            styles: ['cli-drawer'],
            errorKey: 'cli-drawer',
            container: global.OrdWorkbenchCoreHelpers.getCliChunkErrorContainer,
            label: 'CLI help module',
            onLoaded: onHelpLoaded,
            onRetry: function () { dispatch(rawInput, opts); }
          });
        } else {
          global.OrdWorkbenchLoader.loadChunk('cli-drawer').then(onHelpLoaded);
        }
        var helpLoadingResult = normalizeResult(
          {
            output: 'Loading CLI help...',
            exitCode: 0,
            announcement: false,
            isError: false,
            skipCliLog: true,
            syncWorkingCopy: activeView === 'working-copy',
            adapterName: 'cli-drawer',
            adapterLabel: 'CLI Drawer'
          },
          parsed
        );
        if (helpLoadingResult.syncWorkingCopy && wcAdapter && typeof wcAdapter.syncOutput === 'function') {
          wcAdapter.syncOutput(helpLoadingResult.output, helpLoadingResult.exitCode, parsed.normalizedCmd);
        }
        return helpLoadingResult;
      }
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
      if (parsed.args.length > 0 && !global.OrdCommandRouterHelp && global.OrdWorkbenchLoader) {
        var onUndoHelpLoaded = function () { dispatch(rawInput, opts); };
        if (global.OrdWorkbenchCoreHelpers && typeof global.OrdWorkbenchCoreHelpers.loadChunkWithRecovery === 'function') {
          global.OrdWorkbenchCoreHelpers.loadChunkWithRecovery('cli-drawer', {
            styles: ['cli-drawer'],
            errorKey: 'cli-drawer',
            container: global.OrdWorkbenchCoreHelpers.getCliChunkErrorContainer,
            label: 'CLI undo parser',
            onLoaded: onUndoHelpLoaded,
            onRetry: function () { dispatch(rawInput, opts); }
          });
        } else {
          global.OrdWorkbenchLoader.loadChunk('cli-drawer').then(onUndoHelpLoaded);
        }
        var undoLoadingResult = normalizeResult(
          {
            output: 'Loading undo parser...',
            exitCode: 0,
            announcement: false,
            isError: false,
            skipCliLog: true,
            syncWorkingCopy: activeView === 'working-copy',
            adapterName: isWorkingCopyContext ? 'working-copy' : 'cli-drawer',
            adapterLabel: isWorkingCopyContext ? getAdapterLabel('working-copy') || 'Working Copy' : 'Action Log'
          },
          parsed
        );
        if (undoLoadingResult.syncWorkingCopy && wcAdapter && typeof wcAdapter.syncOutput === 'function') {
          wcAdapter.syncOutput(undoLoadingResult.output, undoLoadingResult.exitCode, parsed.normalizedCmd);
        }
        return undoLoadingResult;
      }
      var undoParsed = parseUndoArgs(parsed.args);
      if (!undoParsed.ok) {
        matchedAdapterName = isWorkingCopyContext ? 'working-copy' : 'cli-drawer';
        matchedAdapterLabel = isWorkingCopyContext ? getAdapterLabel('working-copy') || 'Working Copy' : 'Action Log';
        var undoArgOut =
          parsed.args.indexOf('--json') !== -1 && global.OrdCliEnvelope
            ? global.OrdCliEnvelope.cliErrorEnvelope('undo', 'invalid_argument', undoParsed.error)
            : undoParsed.error;
        rawResult = {
          output: undoArgOut, exitCode: 1, announcement: undoParsed.error,
          isError: true, syncWorkingCopy: activeView === 'working-copy'
        };
      } else if ((isWorkingCopyContext || !cliAdapter || typeof cliAdapter.executeUndo !== 'function') && wcAdapter && typeof wcAdapter.executeUndo === 'function') {
        matchedAdapterName = 'working-copy';
        matchedAdapterLabel = wcAdapter.label || 'Working Copy';
        rawResult = wcAdapter.executeUndo(parsed, undoParsed);
        if (rawResult) rawResult.syncWorkingCopy = true;
      } else if (cliAdapter && typeof cliAdapter.executeUndo === 'function') {
        matchedAdapterName = 'cli-drawer';
        matchedAdapterLabel = 'Action Log';
        rawResult = cliAdapter.executeUndo(parsed, undoParsed);
        if (rawResult && activeView === 'working-copy') rawResult.syncWorkingCopy = true;
      }
    } else if (parsed.verb === 'status' || parsed.verb === 'log' || parsed.verb === 'proof') {
      var routeLogToCli = false;
      if (parsed.verb === 'log') {
        var knownLogValueFlags = { '-n': true, '-r': true, '--revision': true };
        var knownLogBoolFlags = { '--all': true, '--ops': true, '--json': true, '--no-graph': true };
        for (var li = 0; li < parsed.args.length; li += 1) {
          var logArg = parsed.args[li];
          if (logArg === '--author' || logArg.indexOf('--author=') === 0) { routeLogToCli = true; break; }
          if (logArg.charAt(0) !== '-' || knownLogBoolFlags[logArg] || logArg.indexOf('--revision=') === 0 || logArg.indexOf('-r=') === 0 || logArg.indexOf('-n=') === 0) continue;
          if (knownLogValueFlags[logArg]) { li += 1; continue; }
          routeLogToCli = true;
          break;
        }
      }
      var useWc = (isWorkingCopyContext && !routeLogToCli) || !cliAdapter || typeof cliAdapter.execute !== 'function';
      if (useWc && wcAdapter && typeof wcAdapter.execute === 'function') {
        matchedAdapterName = 'working-copy';
        matchedAdapterLabel = wcAdapter.label || 'Working Copy';
        rawResult = wcAdapter.execute(parsed, { activeView: activeView, surface: surface });
        if (rawResult) rawResult.syncWorkingCopy = true;
      } else if (cliAdapter && typeof cliAdapter.execute === 'function') {
        matchedAdapterName = 'cli-drawer';
        matchedAdapterLabel = parsed.verb === 'log' ? 'Action Log' : parsed.verb === 'proof' ? 'Offline Proofs' : 'CLI Drawer';
        rawResult = cliAdapter.execute(parsed, {
          activeView: activeView,
          surface: surface,
          _statusFixturesHydrated: Boolean(opts._statusFixturesHydrated)
        });
        if (rawResult && activeView === 'working-copy') rawResult.syncWorkingCopy = true;
      }
    } else {
      var route = resolveRoute(parsed, { activeView: activeView, surface: surface });
      if (route && typeof route.adapter.execute === 'function') {
        matchedAdapterName = route.name;
        matchedAdapterLabel = route.adapter.label || route.name;
        rawResult = route.adapter.execute(parsed, { activeView: activeView, surface: surface, route: route });
        if (rawResult && (route.name === 'working-copy' || route.name === 'pr-workbench')) {
          rawResult.syncWorkingCopy = true;
        }
      } else if (global.OrdWorkbenchLoader) {
        var lazyMatch = findLazyAdapterForParsed(parsed, route);
        if (lazyMatch && opts._lazyLoadedAdapter !== lazyMatch.name) {
          var lazyAdapter = lazyMatch.adapter;
          var lazyName = lazyMatch.name;
          var lazyChunks = lazyAdapter.chunks.slice();
          var lazyStyles = Array.isArray(lazyAdapter.styles) ? lazyAdapter.styles.slice() : [];
          var lazyErrorKey = lazyAdapter.errorKey || lazyChunks[lazyChunks.length - 1] || lazyName;
          var lazyLabel = lazyAdapter.errorLabel || ((lazyAdapter.label || lazyName) + ' command module');
          var replayOpts = Object.assign({}, opts, { _lazyLoadedAdapter: lazyName });
          var onLazyLoaded = function () {
            if (
              lazyAdapter.initHook &&
              global.OrdAppBridge &&
              typeof global.OrdAppBridge[lazyAdapter.initHook] === 'function'
            ) {
              global.OrdAppBridge[lazyAdapter.initHook]();
            }
            var loaded = getAdapter(lazyName);
            if (loaded && typeof loaded.execute === 'function') {
              dispatch(rawInput, replayOpts);
            }
          };
          var coreHelpers = global.OrdWorkbenchCoreHelpers;
          if (coreHelpers && typeof coreHelpers.loadChunkWithRecovery === 'function') {
            var getContainer = function () {
              if (typeof coreHelpers.getCliChunkErrorContainer === 'function') {
                return coreHelpers.getCliChunkErrorContainer();
              }
              var panel = document.getElementById('view-' + (lazyAdapter.view || lazyName));
              return (panel && panel.classList.contains('is-active') && panel.querySelector('.workbench-container')) || document.getElementById('main-content');
            };
            coreHelpers.loadChunkWithRecovery(lazyChunks, {
              styles: lazyStyles,
              errorKey: lazyErrorKey,
              container: getContainer,
              label: lazyLabel,
              onLoaded: onLazyLoaded,
              onRetry: function () { dispatch(rawInput, opts); }
            });
          } else {
            Promise.all(
              lazyChunks.map(function (c) { return global.OrdWorkbenchLoader.loadChunk(c); })
            ).then(
              function () {
                if (global.OrdAppBridge && typeof global.OrdAppBridge.clearChunkLoadError === 'function') {
                  global.OrdAppBridge.clearChunkLoadError(lazyErrorKey);
                }
                onLazyLoaded();
              },
              function () {
                if (global.OrdAppBridge && typeof global.OrdAppBridge.showChunkLoadError === 'function') {
                  var panel = document.getElementById('view-' + (lazyAdapter.view || lazyName));
                  var container = (panel && panel.classList.contains('is-active') && panel.querySelector('.workbench-container')) || document.getElementById('main-content');
                  global.OrdAppBridge.showChunkLoadError({
                    container: container,
                    chunkName: lazyErrorKey,
                    label: lazyLabel,
                    onRetry: function () { dispatch(rawInput, opts); }
                  });
                } else if (global.OrdLiveAnnouncer && typeof global.OrdLiveAnnouncer.announceAlert === 'function') {
                  global.OrdLiveAnnouncer.announceAlert('Failed to load ' + lazyLabel + ' (' + lazyErrorKey + ').');
                }
              }
            );
          }
          var loadingLabel =
            lazyName === 'pr-workbench' && parsed.verb === 'rehearse'
              ? 'Rehearsal Matrix'
              : lazyAdapter.label || lazyName;
          var loadingResult = normalizeResult({
            output: lazyAdapter.loadingText || ('Loading ' + loadingLabel + '...'),
            exitCode: 0,
            announcement: false,
            isError: false,
            skipCliLog: true,
            syncWorkingCopy: activeView === 'working-copy',
            adapterName: lazyName,
            adapterLabel: loadingLabel
          }, parsed);
          if (loadingResult.syncWorkingCopy && wcAdapter && typeof wcAdapter.syncOutput === 'function') {
            wcAdapter.syncOutput(loadingResult.output, loadingResult.exitCode, parsed.normalizedCmd);
          }
          return loadingResult;
        }
      }
    }

    if (!rawResult) {
      var unknownMsg = 'Unknown command: "' + parsed.normalizedCmd + '". Run "help" to see supported commands.';
      rawResult = { output: unknownMsg, exitCode: 1, announcement: unknownMsg, isError: true, syncWorkingCopy: activeView === 'working-copy' };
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
    var wantsJson = Boolean((undoParsed && undoParsed.json) || (parsed && parsed.args && parsed.args.indexOf('--json') !== -1));
    var env = wantsJson && global.OrdCliEnvelope ? global.OrdCliEnvelope : null;
    var undoMode = (undoParsed && undoParsed.targetKind) || 'op';
    function undoErr(kind, msg) {
      return { output: env ? env.cliErrorEnvelope('undo', kind, msg) : msg, exitCode: 1, announcement: msg, isError: true };
    }
    if ((!undoParsed || (!undoParsed.explicitTarget && !undoParsed.dryRun)) && ctx.tryUndoPatch) {
      var patchRes = ctx.tryUndoPatch(cleaned, ws);
      if (patchRes) return patchRes;
    }
    var targetIdx = ws.selectedRevIndex;
    if (undoParsed && undoParsed.explicitTarget) {
      targetIdx = findRevisionIndexByUndoTarget(ws, undoParsed.targetToken);
      if (targetIdx === -1) {
        return undoErr('target_not_found', 'error: no revision or action log operation matched undo target "' + undoParsed.targetToken + '".');
      }
    }
    if (undoParsed && undoParsed.targetKind === 'run' && global.OrdCliBuilders) {
      var undoCheck = global.OrdCliBuilders.evaluateUndoRunInvocation(cleaned);
      if (!undoCheck.ok) {
        return undoErr(undoCheck.code || 'undo_refused', 'REFUSED (exit 1): ' + undoCheck.code + ' — ' + undoCheck.message);
      }
      if (undoCheck.requiresConfirmation) {
        return { output: undoCheck.message, exitCode: 0, announcement: undoCheck.message, isError: false };
      }
    }
    var targetRev = ws.revisions[targetIdx];
    if (!targetRev) return undoErr('nothing_to_undo', 'Cannot undo: no active revision selected.');
    if (targetRev.reverted) return undoErr('already_reverted', 'Cannot undo ' + targetRev.id + ' (' + targetRev.label + '): revision is already reverted.');
    var parentId = targetRev.parents && targetRev.parents.length > 0 ? targetRev.parents[0] : null;
    if (!parentId) return undoErr('nothing_to_undo', 'Cannot undo root revision ' + targetRev.id + ' (' + targetRev.label + '): no parent revision exists.');
    var parentIdx = ws.revisions.findIndex(function (r) { return r.id === parentId; });
    if (parentIdx === -1) return undoErr('missing_parent', 'Cannot undo ' + targetRev.id + ': parent revision ' + parentId + ' not found.');
    var parentRev = ws.revisions[parentIdx];
    var revFiles = Object.keys(targetRev.files || {});
    if (undoParsed && undoParsed.dryRun) {
      var dryMsg = 'Dry-run ready for ' + targetRev.id + ' (' + targetRev.label + ') -> would restore working copy to ' + parentRev.id + ' (' + parentRev.label + ').';
      var dryOut = env
        ? env.buildUndo({
            mode: undoMode, dry_run: true, target_op_id: targetRev.opId || targetRev.id, target_op_type: 'save',
            working_copy_changes: revFiles.map(function (p) { return { action: 'revert', path: p }; })
          })
        : dryMsg;
      return { output: dryOut, exitCode: 0, announcement: 'ord undo exited 0. ' + dryMsg, isError: false };
    }
    targetRev.reverted = true;
    targetRev.tooltipStatus = 'reverted';
    ws.selectedRevIndex = parentIdx;
    ws.selectedFile = parentRev.defaultFile || ws.fileOrder[0] || '';
    ctx.renderAll();
    var undoMsg = 'Reverted ' + targetRev.label + ' (' + targetRev.id + ') -> restored working copy to ' + parentRev.id + ' (' + parentRev.label + ').';
    var undoOut = env
      ? env.buildUndo({
          mode: undoMode, dry_run: false, op_id: 'op_undo_' + String(targetRev.id || '').replace(/^#/, ''),
          target_op_id: targetRev.opId || targetRev.id, target_op_type: 'save',
          working_copy: parentRev.changeId || parentRev.id,
          checkout: { written: revFiles.length, removed: 0, rescued: 0, unmaterialized: 0, pending: 0 }
        })
      : undoMsg;
    ctx.notifyChange('undo');
    return { output: undoOut, exitCode: 0, announcement: 'ord undo exited 0. ' + undoMsg, isError: false };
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
  var LAZY_ADAPTER_CORE_META = {
    'pr-workbench': {
      label: 'Pull Requests',
      view: 'pr-workbench',
      verbs: ['pr', 'rehearse'],
      chunks: ['pr-workbench'],
      styles: [],
      errorKey: 'pr-workbench',
      loadingText: 'Loading PR workbench...',
      errorLabel: 'Pull Requests command module'
    },
    'conflict-resolver': {
      label: 'Conflict Resolver',
      view: 'conflict-resolver',
      verbs: ['resolve'],
      chunks: ['command-router', 'app-view-adapters', 'proof-eval', 'view-conflict-resolver'],
      styles: ['workbench-views'],
      errorKey: 'app-view-adapters',
      loadingText: 'Loading Conflict Resolver...',
      errorLabel: 'Conflict Resolver command adapter',
      initHook: 'ensureAppViewAdaptersRegistered'
    },
    'git-bridge': {
      label: 'Git Bridge',
      view: 'git-bridge',
      verbs: ['git'],
      routes: [
        { verb: 'git', subcommand: 'status' },
        { verb: 'git', subcommand: 'sync' },
        { verb: 'git', subcommand: 'mapping' },
        { verb: 'git', subcommand: 'push' },
        { verb: 'git', subcommand: 'export' }
      ],
      chunks: ['command-router', 'app-view-adapters', 'view-git-bridge', 'workbench-extensions'],
      styles: ['workbench-views'],
      errorKey: 'app-view-adapters',
      loadingText: 'Loading Git Bridge...',
      errorLabel: 'Git Bridge command adapter',
      initHook: 'ensureAppViewAdaptersRegistered'
    },
    'agent-guardrails': {
      label: 'Agent Guardrails',
      view: 'agent-guardrails',
      verbs: ['agent'],
      chunks: ['view-agent-ops'],
      styles: ['workbench-views', 'workbench-agent-rehearsal'],
      errorKey: 'view-agent-ops',
      loadingText: 'Loading Agent Guardrails...',
      errorLabel: 'Agent Guardrails command module',
      initHook: 'ensureAgentOpsViews'
    },
    'op-diff-evolog': {
      label: 'Op Diff & Evolog',
      view: 'op-diff-evolog',
      verbs: ['op', 'evolog', 'redo'],
      chunks: ['view-agent-ops'],
      styles: ['workbench-views', 'workbench-agent-rehearsal'],
      errorKey: 'view-agent-ops',
      loadingText: 'Loading Op Diff & Evolog...',
      errorLabel: 'Op Diff & Evolog command module',
      initHook: 'ensureAgentOpsViews'
    },
    'key-trust-blame': {
      label: 'Key Trust & Blame',
      view: 'key-trust-blame',
      verbs: ['key', 'blame', 'provenance'],
      chunks: ['view-trust-hosted'],
      styles: ['workbench-views'],
      errorKey: 'view-trust-hosted',
      loadingText: 'Loading Key Trust & Blame...',
      errorLabel: 'Key Trust & Blame command module',
      initHook: 'ensureTrustHostedViews'
    },
    'hosted-policy-gates': {
      label: 'Hosted Policy Gates',
      view: 'hosted-policy-gates',
      verbs: ['hosted'],
      chunks: ['view-trust-hosted'],
      styles: ['workbench-views'],
      errorKey: 'view-trust-hosted',
      loadingText: 'Loading Hosted Policy Gates...',
      errorLabel: 'Hosted Policy Gates command module',
      initHook: 'ensureTrustHostedViews'
    },
    'rehearsal-merge': {
      label: 'Rehearsal Matrix',
      view: 'rehearsal-matrix',
      verbs: ['merge'],
      chunks: ['view-rehearsal-matrix', 'workbench-extensions'],
      styles: ['workbench-views', 'workbench-agent-rehearsal'],
      errorKey: 'workbench-extensions',
      loadingText: 'Loading Rehearsal Matrix...',
      errorLabel: 'Rehearsal Matrix merge adapter',
      initHook: 'ensureWorkbenchExtensions'
    },
    'git-colocate': {
      label: 'Git Bridge',
      view: 'git-bridge',
      routes: [{ verb: 'git', subcommand: 'colocate' }],
      chunks: ['workbench-extensions'],
      styles: [],
      errorKey: 'workbench-extensions',
      loadingText: 'Loading Git Bridge...',
      errorLabel: 'Git Bridge colocate adapter',
      initHook: 'ensureWorkbenchExtensions'
    }
  };

  function getLazyAdapterMeta(name) {
    var helpMap = global.OrdCommandRouterHelp && global.OrdCommandRouterHelp.LAZY_ADAPTER_META;
    var base = LAZY_ADAPTER_CORE_META[name] || {};
    var extra = (helpMap && helpMap[name]) || {};
    return Object.assign({}, base, extra);
  }

  function findLazyAdapterForParsed(parsed, route) {
    if (route && route.adapter && Array.isArray(route.adapter.chunks) && route.adapter.chunks.length > 0) {
      return { name: route.name, adapter: route.adapter };
    }
    if (!parsed || parsed.isEmpty || !parsed.verb) return null;
    var verb = parsed.verb;
    var sub = parsed.args && parsed.args.length > 0 ? String(parsed.args[0] || '').toLowerCase() : '';
    var names = Object.keys(LAZY_ADAPTER_CORE_META);
    var verbFallback = null;
    for (var i = 0; i < names.length; i += 1) {
      var name = names[i];
      var existing = getAdapter(name);
      if (existing && typeof existing.execute === 'function') continue;
      var meta = getLazyAdapterMeta(name);
      if (!Array.isArray(meta.chunks) || meta.chunks.length === 0) continue;
      if (sub && sub.charAt(0) !== '-' && Array.isArray(meta.routes)) {
        for (var j = 0; j < meta.routes.length; j += 1) {
          var r = meta.routes[j];
          var rv = r && typeof r === 'object' ? String(r.verb || '').toLowerCase() : '';
          var rs = r && typeof r === 'object' ? String(r.subcommand || '').toLowerCase() : '';
          if (rv === verb && rs === sub) return { name: name, adapter: meta };
        }
      }
      if (!verbFallback && Array.isArray(meta.verbs) && meta.verbs.indexOf(verb) !== -1) {
        verbFallback = { name: name, adapter: meta };
      }
    }
    return verbFallback;
  }

  function prWorkbenchMeta() {
    return getLazyAdapterMeta('pr-workbench');
  }
  function registerPrAdapter(cliRunner) {
    if (!cliRunner) return;
    registerAdapter('pr-workbench', Object.assign({}, prWorkbenchMeta(), {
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
    }));
  }

  // Register declarative metadata for all lazy-loaded CLI adapter chunks so
  // `help`, CLI autocomplete, and cross-view commands work before chunks load.
  Object.keys(LAZY_ADAPTER_CORE_META).forEach(function (adapterName) {
    registerAdapter(adapterName, getLazyAdapterMeta(adapterName));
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
    getWorkingCopyMeta: getWorkingCopyMeta,
    buildHelpOutput: buildHelpOutput,
    executeWorkingCopyUndo: executeWorkingCopyUndo,
    capturePrOutput: capturePrOutput,
    capturePrAnnounce: capturePrAnnounce,
    registerPrAdapter: registerPrAdapter,
    dispatch: dispatch
  };

  if (global.OrdWorkbenchCoreHelpers && typeof global.OrdWorkbenchCoreHelpers.flushCommandAdapters === 'function') {
    global.OrdWorkbenchCoreHelpers.flushCommandAdapters(global.OrdCommandRouter);
  }
})(window);
