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
        if (rawResult) rawResult.syncWorkingCopy = true;
      } else if (global.OrdWorkbenchLoader) {
        global.OrdWorkbenchLoader.loadChunk('pr-workbench').then(function () {
          if (global.OrdAppBridge && typeof global.OrdAppBridge.clearChunkLoadError === 'function') {
            global.OrdAppBridge.clearChunkLoadError('pr-workbench');
          }
          if (getAdapter('pr-workbench')) dispatch(rawInput, opts);
        }).catch(function () {
          if (global.OrdAppBridge && typeof global.OrdAppBridge.showChunkLoadError === 'function') {
            var prPanel = document.getElementById('view-pr-workbench');
            var container = (prPanel && prPanel.classList.contains('is-active') && prPanel.querySelector('.workbench-container')) || document.getElementById('main-content');
            global.OrdAppBridge.showChunkLoadError({
              container: container,
              chunkName: 'pr-workbench',
              label: 'Pull Requests command module',
              onRetry: function () { dispatch(rawInput, opts); }
            });
          } else if (global.OrdLiveAnnouncer && typeof global.OrdLiveAnnouncer.announceAlert === 'function') {
            global.OrdLiveAnnouncer.announceAlert('Failed to load Pull Requests command module (pr-workbench).');
          }
        });
        var loadingResult = normalizeResult(
          {
            output: 'Loading PR workbench...',
            exitCode: 0,
            announcement: false,
            isError: false,
            skipCliLog: true,
            syncWorkingCopy: activeView === 'working-copy'
          },
          parsed
        );
        if (loadingResult.syncWorkingCopy && wcAdapter && typeof wcAdapter.syncOutput === 'function') {
          wcAdapter.syncOutput(loadingResult.output, loadingResult.exitCode, parsed.normalizedCmd);
        }
        return loadingResult;
      }
    } else if (SHELL_ONLY_VERBS[parsed.verb]) {
      if (cliAdapter && typeof cliAdapter.execute === 'function') {
        rawResult = cliAdapter.execute(parsed, { activeView: activeView, surface: surface });
      }
    } else if (parsed.verb === 'status' || parsed.verb === 'log' || parsed.verb === 'proof') {
      var routeLogToCli = false;
      if (parsed.verb === 'log') {
        var knownLogValueFlags = { '-n': true, '-r': true, '--revision': true };
        var knownLogBoolFlags = { '--all': true, '--ops': true, '--json': true, '--no-graph': true };
        for (var li = 0; li < parsed.args.length; li += 1) {
          var logArg = parsed.args[li];
          if (logArg === '--author' || logArg.indexOf('--author=') === 0) {
            routeLogToCli = true;
            break;
          }
          if (logArg.charAt(0) !== '-') {
            continue;
          }
          if (knownLogBoolFlags[logArg]) {
            continue;
          }
          if (knownLogValueFlags[logArg]) {
            li += 1;
            continue;
          }
          if (
            logArg.indexOf('--revision=') === 0 ||
            logArg.indexOf('-r=') === 0 ||
            logArg.indexOf('-n=') === 0
          ) {
            continue;
          }
          routeLogToCli = true;
          break;
        }
      }
      if (isWorkingCopyContext && !routeLogToCli && wcAdapter && typeof wcAdapter.execute === 'function') {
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
      execute: function (parsed) {
        prCapture = { output: '', exitCode: 0, announcement: '', isError: false };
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

  global.OrdCommandRouter = {
    EMPTY_USAGE_MESSAGE: EMPTY_USAGE_MESSAGE,
    tokenize: tokenize,
    parseCommand: parseCommand,
    parseUndoArgs: parseUndoArgs,
    registerAdapter: registerAdapter,
    getAdapter: getAdapter,
    buildHelpOutput: buildHelpOutput,
    executeWorkingCopyUndo: executeWorkingCopyUndo,
    capturePrOutput: capturePrOutput,
    capturePrAnnounce: capturePrAnnounce,
    registerPrAdapter: registerPrAdapter,
    dispatch: dispatch
  };
})(window);
