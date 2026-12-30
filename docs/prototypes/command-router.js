/* Shared command parser, validator, and adapter dispatcher for the Ordinality static workbench.
 * Loaded before home-workbench.js, cli-drawer.js, app.js, and pr-workbench.js.
 */
(function (global) {
  'use strict';

  var EMPTY_USAGE_MESSAGE = 'Usage: ord <status|diff|save|undo|log|proof verify|help>';

  var WORKING_COPY_VERBS = {
    diff: true,
    save: true,
    split: true,
    squash: true,
    absorb: true,
    rebase: true,
    'range-diff': true,
    doctor: true,
    stash: true,
    shelve: true,
    sparse: true,
    bisect: true,
    workspace: true,
    branch: true,
    switch: true,
    tag: true,
    'cherry-pick': true,
    revert: true,
    abandon: true,
    describe: true,
    restore: true,
    verify: true,
    init: true,
    who: true,
    version: true
  };

  var PR_VERBS = {
    pr: true,
    rehearse: true
  };

  var SHELL_ONLY_VERBS = {
    clone: true,
    pull: true
  };

  var adapters = Object.create(null);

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
      explicitTarget: explicitTarget,
      targetKind: targetKind,
      targetToken: targetToken
    };
  }

  function registerAdapter(name, adapter) {
    if (!name || !adapter) return;
    adapters[name] = adapter;
  }

  function getAdapter(name) {
    return adapters[name] || null;
  }

  function buildHelpOutput() {
    var cliAdapter = getAdapter('cli-drawer');
    var ctx = cliAdapter && typeof cliAdapter.getHelpContext === 'function' ? cliAdapter.getHelpContext() : {};
    var proofPath = ctx.proofPath || '.ord/proofs/pcc_8f2a9c41.ocp';
    var repoName = ctx.repoName || 'my-team/app-repo';
    return [
      'Supported ord commands:',
      '  ord status | ord status --json',
      '  ord diff',
      '  ord save | ord save -p | ord split -p | ord squash -p | ord absorb --dry-run',
      '  ord undo --dry-run --run 8f2a | ord undo --op op_91f4c2',
      '  ord log [--author all|human|agent|bridge]',
      '  ord proof verify ' + proofPath,
      '  ord stash list | ord shelve show | ord git sparse list | ord bisect status | ord workspace list',
      '  ord pr list | ord pr view 1786',
      '  ord clone https://github.com/' + repoName + '.git | ord pull --dry-run',
      '  help'
    ].join('\n');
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
      skipCliLog: Boolean(raw.skipCliLog)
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
        rawResult = {
          output: undoParsed.error,
          exitCode: 1,
          announcement: undoParsed.error,
          isError: true,
          syncWorkingCopy: activeView === 'working-copy'
        };
      } else if (isWorkingCopyContext && wcAdapter && typeof wcAdapter.executeUndo === 'function') {
        rawResult = wcAdapter.executeUndo(parsed, undoParsed);
        if (rawResult) rawResult.syncWorkingCopy = true;
      } else if (cliAdapter && typeof cliAdapter.executeUndo === 'function') {
        rawResult = cliAdapter.executeUndo(parsed, undoParsed);
        if (rawResult && activeView === 'working-copy') rawResult.syncWorkingCopy = true;
      } else if (wcAdapter && typeof wcAdapter.executeUndo === 'function') {
        rawResult = wcAdapter.executeUndo(parsed, undoParsed);
        if (rawResult) rawResult.syncWorkingCopy = true;
      }
    } else if (WORKING_COPY_VERBS[parsed.verb] || (parsed.verb === 'git' && parsed.args[0] === 'sparse')) {
      if (wcAdapter && typeof wcAdapter.execute === 'function') {
        rawResult = wcAdapter.execute(parsed, { activeView: activeView, surface: surface });
        if (rawResult) rawResult.syncWorkingCopy = true;
      }
    } else if (PR_VERBS[parsed.verb]) {
      if (prAdapter && typeof prAdapter.execute === 'function') {
        rawResult = prAdapter.execute(parsed, { activeView: activeView, surface: surface });
      }
    } else if (SHELL_ONLY_VERBS[parsed.verb]) {
      if (cliAdapter && typeof cliAdapter.execute === 'function') {
        rawResult = cliAdapter.execute(parsed, { activeView: activeView, surface: surface });
      }
    } else if (parsed.verb === 'status' || parsed.verb === 'log' || parsed.verb === 'proof') {
      var hasActionLogFilterFlag =
        parsed.verb === 'log' &&
        (parsed.args.indexOf('--author') !== -1 ||
          parsed.args.indexOf('--actor') !== -1 ||
          parsed.args.indexOf('--node') !== -1);
      if (isWorkingCopyContext && !hasActionLogFilterFlag && wcAdapter && typeof wcAdapter.execute === 'function') {
        rawResult = wcAdapter.execute(parsed, { activeView: activeView, surface: surface });
        if (rawResult) rawResult.syncWorkingCopy = true;
      } else if (cliAdapter && typeof cliAdapter.execute === 'function') {
        rawResult = cliAdapter.execute(parsed, { activeView: activeView, surface: surface });
        if (rawResult && activeView === 'working-copy') rawResult.syncWorkingCopy = true;
      } else if (wcAdapter && typeof wcAdapter.execute === 'function') {
        rawResult = wcAdapter.execute(parsed, { activeView: activeView, surface: surface });
        if (rawResult) rawResult.syncWorkingCopy = true;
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

    var result = normalizeResult(rawResult, parsed);

    if (result.syncWorkingCopy && wcAdapter && typeof wcAdapter.syncOutput === 'function') {
      wcAdapter.syncOutput(result.output, result.exitCode, parsed.normalizedCmd);
    }

    if (!opts.skipCliLog && !result.skipCliLog && cliAdapter && typeof cliAdapter.appendCliLog === 'function') {
      cliAdapter.appendCliLog(result.cmd, result.output, result.exitCode);
    }

    if (surface === 'palette' && activeView !== 'working-copy' && cliAdapter && typeof cliAdapter.openDrawer === 'function') {
      cliAdapter.openDrawer();
    }

    if (!opts.silent) {
      announceResult(result);
    }

    return result;
  }

  global.OrdCommandRouter = {
    EMPTY_USAGE_MESSAGE: EMPTY_USAGE_MESSAGE,
    tokenize: tokenize,
    parseCommand: parseCommand,
    parseUndoArgs: parseUndoArgs,
    registerAdapter: registerAdapter,
    getAdapter: getAdapter,
    buildHelpOutput: buildHelpOutput,
    dispatch: dispatch
  };
})(window);
