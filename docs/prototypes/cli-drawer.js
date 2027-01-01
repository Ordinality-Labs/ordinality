/* Extracted from app.js; loaded before it and bound through create(ctx). */
(function () {
  'use strict';

  function writeClipboardText(text) {
    if (!navigator.clipboard || typeof navigator.clipboard.writeText !== 'function') {
      return Promise.reject(new Error('Clipboard API unavailable'));
    }
    try {
      return Promise.resolve(navigator.clipboard.writeText(text));
    } catch (err) {
      return Promise.reject(err);
    }
  }

  function flashCopyButton(btn, nextLabel, durationMs) {
    if (!btn) return;
    if (!btn.hasAttribute('data-copy-orig-label')) {
      btn.setAttribute('data-copy-orig-label', btn.textContent || '');
    }
    var orig = btn.getAttribute('data-copy-orig-label') || '';
    if (btn._ordCopyResetTimer) {
      window.clearTimeout(btn._ordCopyResetTimer);
    }
    btn.textContent = nextLabel;
    btn._ordCopyResetTimer = window.setTimeout(function () {
      btn._ordCopyResetTimer = null;
      if (btn.isConnected) btn.textContent = orig;
    }, durationMs || 1200);
  }

  function create(ctx) {
    var state;
    var announceAlert = ctx.announceAlert;
    var announceStatus = ctx.announceStatus;
    var appendCliLog = ctx.appendCliLog;
    var cliEnvelope = ctx.cliEnvelope;
    var escapeHtml = ctx.escapeHtml;
    var evaluateProofBundle = ctx.evaluateProofBundle;
    var formatActionStreamAnnouncement = ctx.formatActionStreamAnnouncement;
    var getActionLogUndo = ctx.getActionLogUndo || function () { return null; };
    var getParkedCount = ctx.getParkedCount;
    var getSelectedActionLogEntry = ctx.getSelectedActionLogEntry;
    var matchesActionLogFilters = ctx.matchesActionLogFilters;
    var preserveFocus = ctx.preserveFocus;
    var renderActionLog = ctx.renderActionLog;
    var renderConflictResolver = ctx.renderConflictResolver;
    var renderOfflineProofs = ctx.renderOfflineProofs;
    var shellBus = ctx.shellBus || {};
    var syncSharedRevisionContext = ctx.syncSharedRevisionContext;

    /* ── CLI Drawer Rendering & Local Command Execution ───────────────────── */

    function copyCliText(text, btn) {
      return writeClipboardText(text).then(
        function () {
          flashCopyButton(btn, 'Copied', 1200);
          announceStatus('Copied command: ' + text);
          return true;
        },
        function () {
          flashCopyButton(btn, 'Copy failed', 2000);
          announceAlert('Clipboard unavailable. Unable to copy command.');
          return false;
        }
      );
    }

    function findActionLogOpByTarget(token) {
      if (!token) {
        return (
          getSelectedActionLogEntry() ||
          state.data.actionLog.find(function (o) {
            return o.opId === state.selectedOpId;
          }) ||
          state.data.actionLog[0]
        );
      }
      var clean = String(token).replace(/^#/, '');
      return (
        state.data.actionLog.find(function (o) {
          return (
            o.id === clean ||
            o.opId === clean ||
            (o.opId && o.opId.indexOf(clean) === 0) ||
            (o.runId && o.runId === clean) ||
            o.changeId === clean
          );
        }) || null
      );
    }

    function executeCliUndo(parsed, undoParsed) {
      var undoCfg = getActionLogUndo();
      var isDryRun = Boolean(undoParsed && undoParsed.dryRun);
      var wantsJson = Boolean((undoParsed && undoParsed.json) || (parsed && parsed.args && parsed.args.indexOf('--json') !== -1));
      var env = wantsJson && window.OrdCliEnvelope ? window.OrdCliEnvelope : null;
      var undoMode = (undoParsed && undoParsed.targetKind) || 'op';
      var targetToken = undoParsed && undoParsed.explicitTarget ? undoParsed.targetToken : null;
      var targetOp = findActionLogOpByTarget(targetToken);
      if (!targetOp) {
        var notFoundMsg = 'error: no revision or action log operation matched undo target "' + (targetToken || '') + '".';
        return { output: env ? env.cliErrorEnvelope('undo', 'target_not_found', notFoundMsg) : notFoundMsg, exitCode: 1, announcement: notFoundMsg, isError: true };
      }
      var cliBuilders = window.OrdCliBuilders;
      var isRunUndo = Boolean(undoParsed && undoParsed.targetKind === 'run');
      var undoCmdStr = (parsed && (parsed.normalizedCmd || parsed.cleaned)) || '';
      var undoCheck = isRunUndo && cliBuilders ? cliBuilders.evaluateUndoRunInvocation(undoCmdStr) : null;
      if (undoCheck && !undoCheck.ok) {
        var needsYesMsg = 'REFUSED (EXIT 1): ' + undoCheck.code + ' — ' + undoCheck.message;
        return { output: env ? env.cliErrorEnvelope('undo', undoCheck.code || 'undo_refused', undoCheck.message || needsYesMsg) : needsYesMsg, exitCode: 1, announcement: needsYesMsg, isError: true };
      }
      syncSharedRevisionContext(targetOp.id, {});
      var isUndoTarget = undoCfg ? targetOp.id === undoCfg.targetRevId : targetOp.id === '4091';
      if (isUndoTarget) state.actionLogDryRunOpen = true;
      var opPaths = targetOp.paths && targetOp.paths.length > 0 ? targetOp.paths : ['working-copy'];
      var pathsList = opPaths.join(', ');
      var fileCount = targetOp.paths ? targetOp.paths.length : 1;
      var fileWord = fileCount === 1 ? 'file' : 'files';
      var preserved = targetOp.preservedLabel || 'prior checkpoints';
      if (isDryRun) {
        renderActionLog();
        var dryMsg = 'Dry-run ready for #' + targetOp.id + ' (' + targetOp.opId + '): ' + fileCount + ' ' + fileWord + ' restored (' + pathsList + '), ' + preserved + ' preserved.';
        var dryOut = env
          ? env.buildUndo({
              mode: undoMode, dry_run: true, target_op_id: targetOp.opId || targetOp.id,
              target_op_type: targetOp.opType || 'save',
              working_copy_changes: opPaths.map(function (p) { return { action: 'revert', path: p }; })
            })
          : dryMsg;
        return { output: dryOut, exitCode: 0, announcement: dryMsg, isError: false };
      }
      if (undoCheck && undoCheck.requiresConfirmation) {
        renderActionLog();
        var confirmPromptMsg = 'Confirmation required for #' + targetOp.id + ' (' + targetOp.opId + '): ' + undoCheck.message;
        return { output: confirmPromptMsg, exitCode: 0, announcement: confirmPromptMsg, isError: false };
      }
      targetOp.reverted = true;
      if (isUndoTarget) state.actionLogUndoConfirmed = true;
      renderActionLog();
      var undoMsg = 'Executed undo for #' + targetOp.id + ' (' + targetOp.opId + '): ' + fileCount + ' ' + fileWord + ' restored (' + pathsList + '), ' + preserved + ' preserved.';
      var undoOut = env
        ? env.buildUndo({
            mode: undoMode, dry_run: false, op_id: 'op_undo_' + targetOp.id,
            target_op_id: targetOp.opId || targetOp.id, target_op_type: targetOp.opType || 'save',
            working_copy: targetOp.changeId || ('ord-change-' + targetOp.id),
            checkout: { written: fileCount, removed: 0, rescued: 0, unmaterialized: 0, pending: 0 }
          })
        : undoMsg;
      return { output: undoOut, exitCode: 0, announcement: undoMsg, isError: false };
    }

    function executeCliAdapter(parsed, execOpts) {
      var cmdHead = parsed.verb;
      var args = parsed.args || [];
      var displayCmd = parsed.displayCmd;
      var repoLabel = state.data.repo.name + ' @ ' + state.data.repo.branch;

      if (cmdHead === 'status') {
        var missingStatusChunks = [];
        if (!Array.isArray(state.data.conflicts)) missingStatusChunks.push('view-conflict-resolver');
        if (!Array.isArray(state.data.bridgeRevisions)) missingStatusChunks.push('view-git-bridge');
        if (
          missingStatusChunks.length > 0 &&
          !(execOpts && execOpts._statusFixturesHydrated) &&
          typeof ctx.ensureStatusFixtures === 'function'
        ) {
          var replayOpts = Object.assign({}, execOpts || {}, { _statusFixturesHydrated: true });
          var hydratedAsync = ctx.ensureStatusFixtures(
            missingStatusChunks,
            function () {
              if (window.OrdCommandRouter && typeof window.OrdCommandRouter.dispatch === 'function') {
                window.OrdCommandRouter.dispatch(parsed.raw, replayOpts);
              }
            },
            function () {
              if (window.OrdCommandRouter && typeof window.OrdCommandRouter.dispatch === 'function') {
                window.OrdCommandRouter.dispatch(parsed.raw, execOpts || {});
              }
            }
          );
          if (hydratedAsync) {
            return {
              output: 'Loading repository status fixtures...',
              exitCode: 0,
              announcement: false,
              isError: false,
              skipCliLog: true
            };
          }
        }
        var conflicts = Array.isArray(state.data.conflicts) ? state.data.conflicts : [];
        var bridgeRevisions = Array.isArray(state.data.bridgeRevisions) ? state.data.bridgeRevisions : [];
        var actionLog = Array.isArray(state.data.actionLog) ? state.data.actionLog : [];
        var unresolvedConflicts = conflicts.filter(function (c) {
          return !c.saved;
        }).length;
        var parked = getParkedCount();
        var drift = state.data.repo.uncommittedDrift || 0;
        var wantsJson = args.indexOf('--json') !== -1;
        var statusConflicts = conflicts
          .filter(function (c) { return !c.saved; })
          .map(function (c) {
            return { path: c.path, kind: 'content', origin: null, current: 'file', base: 'file', other: 'file' };
          });
        var parkedList = bridgeRevisions
          .filter(function (r) { return r.status === 'Parked'; })
          .map(function (r) {
            return {
              name: 'parked:' + r.ordRef,
              git_ref: r.ordRef,
              git_oid: r.gitSha,
              git_oid_prefix: String(r.gitSha || '').slice(0, 12),
              revision: r.changeId,
              revision_prefix: String(r.changeId || '').slice(0, 12)
            };
          });
        var out =
          wantsJson && window.OrdCliEnvelope
            ? window.OrdCliEnvelope.buildStatus({
                working_copy: 'ord-change-' + state.activeRevId,
                parent: null,
                branch: state.data.repo.branch,
                changes: [],
                conflicts: statusConflicts,
                parked_branches: parkedList,
                pending_index: drift > 0
              })
            : 'repo: ' +
              repoLabel +
              ' | colocated .ord <-> .git (' +
              (drift > 0 ? 'drift detected' : 'synced') +
              ') | ' +
              unresolvedConflicts +
              ' conflicted ' +
              (unresolvedConflicts === 1 ? 'file' : 'files') +
              ' | ' +
              parked +
              ' parked ' +
              (parked === 1 ? 'revision' : 'revisions') +
              ' | ' +
              drift +
              ' uncommitted drift | ' +
              actionLog.length +
              ' operations';
        return {
          output: out,
          exitCode: 0,
          announcement:
            'ord status exited 0 for ' +
            repoLabel +
            '. ' +
            unresolvedConflicts +
            ' conflicted, ' +
            parked +
            ' parked.',
          isError: false
        };
      }

      if (cmdHead === 'log') {
        var reqAuthor = null;
        var unknownFlag = null;
        var logWantsJson = args.indexOf('--json') !== -1;
        var logEnv = logWantsJson && window.OrdCliEnvelope ? window.OrdCliEnvelope : null;
        var validValueFlags = ['--author', '-n', '-r', '--revision'];
        var validBoolFlags = ['--all', '--ops', '--json', '--no-graph'];
        for (var li = 0; li < args.length; li += 1) {
          var tok = args[li];
          if (tok === '--author') {
            if (li + 1 >= args.length || args[li + 1].indexOf('-') === 0) {
              var missingAuthorMsg = 'error: flag `--author` requires a value (use `--author <TEXT>`).';
              return { output: logEnv ? logEnv.cliErrorEnvelope('log', 'invalid_argument', missingAuthorMsg) : missingAuthorMsg, exitCode: 1, announcement: missingAuthorMsg, isError: true };
            }
            reqAuthor = args[li + 1].trim().toLowerCase();
            li += 1;
          } else if (tok.indexOf('--author=') === 0) {
            var eqAuthorVal = tok.slice('--author='.length).trim();
            if (!eqAuthorVal) {
              var missingEqAuthorMsg = 'error: flag `--author` requires a value (use `--author <TEXT>`).';
              return { output: logEnv ? logEnv.cliErrorEnvelope('log', 'invalid_argument', missingEqAuthorMsg) : missingEqAuthorMsg, exitCode: 1, announcement: missingEqAuthorMsg, isError: true };
            }
            reqAuthor = eqAuthorVal.toLowerCase();
          } else if (validValueFlags.indexOf(tok) !== -1) {
            li += 1;
          } else if (tok.indexOf('--revision=') === 0 || tok.indexOf('-r=') === 0 || tok.indexOf('-n=') === 0) {
            // supported value flag with inline assignment
          } else if (validBoolFlags.indexOf(tok) !== -1) {
            // supported boolean flag
          } else if (tok.indexOf('-') === 0) {
            unknownFlag = tok;
            break;
          }
        }
        if (unknownFlag) {
          var flagHint = unknownFlag === '--actor' || unknownFlag === '--node' ? ' Use `--author <TEXT>` instead.' : '';
          var unknownFlagMsg = 'error: unknown flag `' + unknownFlag + '` for `ord log`.' + flagHint;
          return { output: logEnv ? logEnv.cliErrorEnvelope('log', 'invalid_argument', unknownFlagMsg, flagHint.trim() || undefined) : unknownFlagMsg, exitCode: 1, announcement: unknownFlagMsg, isError: true };
        }
        var hasExplicitFilter = false;
        if (reqAuthor !== null) {
          state.actionLogFilter = reqAuthor;
          state.actionLogNode = 'all';
          hasExplicitFilter = true;
        } else if (args.length === 0) {
          state.actionLogFilter = 'all';
          state.actionLogNode = 'all';
        }
        var visibleCount = renderActionLog();
        var logOut;
        if (logEnv) {
          var matchedOps = (state.data.actionLog || []).filter(function (item) {
            return item && (typeof matchesActionLogFilters === 'function' ? matchesActionLogFilters(item) : true);
          }).map(function (item, idx) {
            return {
              op_id: item.opId || ('op_' + item.id), position: idx,
              timestamp: item.timestamp || '', op_type: item.opType || 'save',
              signer: item.signer || item.author || item.actor || 'human',
              agent_run: item.runId || null, created: item.changeId ? [item.changeId] : [],
              undone: Boolean(item.reverted)
            };
          });
          logOut = logEnv.buildLog({ mode: 'operations', operations: matchedOps });
        } else {
          logOut = shellBus.formatCliLogOutput
            ? shellBus.formatCliLogOutput(state, repoLabel, hasExplicitFilter, matchesActionLogFilters)
            : 'repo: ' + repoLabel;
        }
        return {
          output: logOut, exitCode: 0,
          announcement: 'ord log exited 0 for ' + repoLabel + '. ' + formatActionStreamAnnouncement(visibleCount),
          isError: false
        };
      }

      if (cmdHead === 'proof') {
        var proofWantsJson = args.indexOf('--json') !== -1;
        var proofEnv = proofWantsJson && window.OrdCliEnvelope ? window.OrdCliEnvelope : null;
        var requestedBundle = null;
        args.forEach(function (arg) {
          if (requestedBundle || arg.indexOf('-') === 0) return;
          var match = (state.data.proofBundles || []).find(function (b) {
            return b.bundleId === arg || b.filePath === arg || arg.indexOf(b.bundleId) !== -1;
          });
          if (match) requestedBundle = match;
        });
        var selectedAction = getSelectedActionLogEntry();
        var bundleId =
          (requestedBundle && requestedBundle.bundleId) ||
          (selectedAction && selectedAction.proofId) ||
          state.selectedProofId ||
          (state.data.proofBundles[0] && state.data.proofBundles[0].bundleId);
        var bundle =
          requestedBundle ||
          state.data.proofBundles.find(function (b) { return b.bundleId === bundleId; }) ||
          state.data.proofBundles[0];
        var proofBuilders = window.OrdCliBuilders;
        var proofCmdStr = (parsed && (parsed.normalizedCmd || parsed.cleaned)) || '';
        var precondition = proofBuilders ? proofBuilders.validateProofVerifyInvocation(proofCmdStr, bundle) : null;
        var proofText = 'repo: ' + repoLabel + ' | ACCEPTED (EXIT 0) | 0 network calls';
        var proofOut = proofText;
        var proofExitCode = 0;
        if (precondition && !precondition.ok) {
          var prePrefix = bundle ? 'repo: ' + repoLabel + ' | ' + bundle.bundleId + ' (' + bundle.changeId + '): ' : 'repo: ' + repoLabel + ' | ';
          proofText = prePrefix + 'REFUSED (EXIT 1) | ' + precondition.code + ' (' + precondition.field + ') | ' + precondition.hint;
          proofOut = proofEnv
            ? proofEnv.buildProofVerify({
                accepted: false, code: precondition.code, field: precondition.field,
                path: bundle ? bundle.filePath : null, next_action_detail: precondition.hint, message: proofText
              })
            : proofText;
          return { output: proofOut, exitCode: 1, announcement: proofText, isError: true };
        }
        if (bundle) {
          var verification = evaluateProofBundle(bundle);
          state.proofVerifications[bundle.bundleId] = verification;
          state.proofDirty[bundle.bundleId] = false;
          delete state.resolverProofStatus[bundle.bundleId];
          renderOfflineProofs();
          renderConflictResolver();
          renderActionLog();
          var sigCheck = verification.checks.find(function (c) { return c.key === 'signature'; });
          var hashCheck = verification.checks.find(function (c) { return c.key === 'treeHash'; });
          var sigStatus = sigCheck ? sigCheck.status : 'PASS';
          var hashStatus = hashCheck ? hashCheck.status : 'PASS';
          var prefix = 'repo: ' + repoLabel + ' | ' + bundle.bundleId + ' (' + bundle.changeId + '): ';
          if (verification.verdict === 'refused') {
            proofExitCode = 1;
            var code = verification.firstRefusal && verification.firstRefusal.code ? verification.firstRefusal.code : 'PROOF_REFUSED';
            proofText = prefix + verification.badgeText + ' | ' + code + ' | ML-DSA-87 + ECDSA P-384 ' + sigStatus + ' | SHA-384 ' + hashStatus + ' | 0 network calls';
            proofOut = proofEnv
              ? proofEnv.buildProofVerify({
                  accepted: false, code: code,
                  field: (verification.firstRefusal && verification.firstRefusal.field) || 'authorization.signature',
                  path: bundle.filePath || null, message: proofText
                })
              : proofText;
          } else if (verification.verdict === 'incomplete') {
            proofExitCode = 3;
            proofText = prefix + verification.badgeText + ' | missing [' + verification.missingObjects.join(', ') + '] | 0 network calls';
            proofOut = proofEnv
              ? proofEnv.buildProofVerify({
                  accepted: false, code: 'ERR_PCC_MISSING_OBJECT', field: 'repository.objects',
                  path: bundle.filePath || null, missing_dependencies: verification.missingObjects || [], message: proofText
                })
              : proofText;
          } else {
            proofText = prefix + verification.badgeText + ' | ML-DSA-87 + ECDSA P-384 ' + sigStatus + ' | SHA-384 ' + hashStatus + ' | 0 network calls';
            proofOut = proofEnv
              ? proofEnv.buildProofVerify({
                  accepted: true, proof_digest: bundle.proofDigest || bundle.digest, capsule_digest: bundle.capsuleDigest
                })
              : proofText;
          }
        } else if (proofEnv) {
          proofOut = proofEnv.buildProofVerify({ accepted: true });
        }
        return { output: proofOut, exitCode: proofExitCode, announcement: proofText, isError: proofExitCode !== 0 };
      }

      if (cmdHead === 'clone') {
        var repoName = (state.data.repo && state.data.repo.name) || 'my-team/app-repo';
        var repoBranch = (state.data.repo && state.data.repo.branch) || 'main';
        var cloneWantsJson = args.indexOf('--json') !== -1;
        var cloneEnv = cloneWantsJson && window.OrdCliEnvelope ? window.OrdCliEnvelope : null;
        var cloneBranchArg = null, cloneDepthArg = null, cloneFilterArg = null;
        var cloneSparse = false, cloneSingleBranch = false, cloneRecursive = false;
        var clonePositionals = [], unknownCloneFlag = null;
        for (var ci = 0; ci < args.length; ci += 1) {
          var ctok = args[ci];
          if (ctok === '--json') continue;
          if (ctok === '--branch' || ctok === '-b') {
            if (ci + 1 < args.length) { cloneBranchArg = args[ci + 1]; ci += 1; }
          } else if (ctok.indexOf('--branch=') === 0) {
            cloneBranchArg = ctok.slice('--branch='.length) || null;
          } else if (ctok.indexOf('-b=') === 0) {
            cloneBranchArg = ctok.slice('-b='.length) || null;
          } else if (ctok === '--depth') {
            if (ci + 1 < args.length) {
              var parsedDepth = parseInt(args[ci + 1], 10);
              cloneDepthArg = isFinite(parsedDepth) && parsedDepth >= 0 ? parsedDepth : null;
              ci += 1;
            }
          } else if (ctok.indexOf('--depth=') === 0) {
            var eqDepth = parseInt(ctok.slice('--depth='.length), 10);
            cloneDepthArg = isFinite(eqDepth) && eqDepth >= 0 ? eqDepth : null;
          } else if (ctok === '--filter') {
            if (ci + 1 < args.length) { cloneFilterArg = args[ci + 1]; ci += 1; }
          } else if (ctok.indexOf('--filter=') === 0) {
            cloneFilterArg = ctok.slice('--filter='.length) || null;
          } else if (ctok === '--sparse') {
            cloneSparse = true;
          } else if (ctok === '--single-branch') {
            cloneSingleBranch = true;
          } else if (ctok === '--recursive') {
            cloneRecursive = true;
          } else if (ctok.indexOf('-') === 0) {
            unknownCloneFlag = ctok;
            break;
          } else {
            clonePositionals.push(ctok);
          }
        }
        if (unknownCloneFlag) {
          var cloneFlagErr = 'error: unknown flag `' + unknownCloneFlag + '` for clone subcommand.';
          return {
            output: cloneEnv ? cloneEnv.cliErrorEnvelope('clone', 'invalid_argument', cloneFlagErr) : cloneFlagErr,
            exitCode: 1, announcement: cloneFlagErr, isError: true
          };
        }
        var cloneUrl = clonePositionals[0] || ('https://github.com/' + repoName + '.git');
        var cleanPath = cloneUrl.replace(/[\/\\]+$/, '');
        var sepIdx = Math.max(cleanPath.lastIndexOf('/'), cleanPath.lastIndexOf('\\'), cleanPath.lastIndexOf(':'));
        var derivedDir = (sepIdx === -1 ? cleanPath : cleanPath.slice(sepIdx + 1)).replace(/\.git$/, '') || 'repo';
        var dirName = clonePositionals[1] || derivedDir;
        var displayBranch = cloneBranchArg || repoBranch;
        var cloneOut = cloneEnv
          ? cloneEnv.buildClone({
              url: cloneUrl, root: dirName, branch: cloneBranchArg, depth: cloneDepthArg,
              filter: cloneFilterArg, sparse: cloneSparse, single_branch: cloneSingleBranch, recursive: cloneRecursive
            })
          : 'Planned colocated clone: ' + cloneUrl + ' -> ./' + dirName + '\n' +
            '+ init .ord/ colocated store alongside .git/\n' +
            '~ map refs/heads/' + displayBranch + ' -> refs/ord/heads/' + displayBranch + '\n' +
            'Ready (0 network writes in static preview).';
        var dryCloneCmd = document.getElementById('dry-run-cmd');
        var dryCloneOut = document.getElementById('dry-run-output');
        if (dryCloneCmd) dryCloneCmd.textContent = displayCmd;
        if (dryCloneOut) dryCloneOut.textContent = cloneOut;
        return {
          output: cloneOut, exitCode: 0,
          announcement: 'Previewed ord clone colocated bootstrap for ' + repoName + '.',
          isError: false
        };
      }

      if (cmdHead === 'pull') {
        var pullRepoName = (state.data.repo && state.data.repo.name) || 'my-team/app-repo';
        var defaultPullBranch = (state.data.repo && state.data.repo.branch) || 'main';
        var pullWantsJson = args.indexOf('--json') !== -1;
        var pullEnv = pullWantsJson && window.OrdCliEnvelope ? window.OrdCliEnvelope : null;
        var pullDryRun = false, pullRebase = false, pullMerge = false, pullStack = false;
        var pullPositionals = [];
        for (var pi = 0; pi < args.length; pi += 1) {
          var ptok = args[pi];
          if (ptok === '--json') continue;
          if (ptok === '--dry-run') pullDryRun = true;
          else if (ptok === '--rebase') pullRebase = true;
          else if (ptok === '--merge') pullMerge = true;
          else if (ptok === '--stack') pullStack = true;
          else if (ptok.indexOf('-') !== 0) pullPositionals.push(ptok);
        }
        var pullRemote = pullPositionals[0] || 'origin';
        var pullBranch = pullPositionals[1] || defaultPullBranch;
        var pullUpstream = pullRemote + '/' + pullBranch;
        var pullAction = pullStack ? 'stack_rebase' : (pullRebase ? 'rebase' : (pullMerge ? 'merge' : 'fast_forward'));
        var pullPayload = {
          action: pullAction, dry_run: pullDryRun, remote: pullRemote, branch: pullBranch,
          upstream: pullUpstream, revision: pullDryRun ? null : 'c81e04f'
        };
        if (pullStack) {
          pullPayload.stack = true;
          pullPayload.stack_branches = [pullBranch];
          pullPayload.rebased_count = pullDryRun ? 0 : 1;
          pullPayload.auto_resolved = [];
          pullPayload.pruned_branches = [];
          pullPayload.skipped_prune_branches = [];
        }
        var pullOut = pullEnv
          ? pullEnv.buildPull(pullPayload)
          : 'Dry-run pull from ' + pullUpstream + ' (' + pullRepoName + ') -> refs/ord/heads/' + pullBranch + '\n' +
            '+ fast-forward 2 upstream commits (a4f9d21..c81e04f)\n' +
            '~ refs/heads/' + pullBranch + ' == refs/ord/heads/' + pullBranch + ' (0 conflicts, 0 objects written)';
        var dryPullCmd = document.getElementById('dry-run-cmd');
        var dryPullOut = document.getElementById('dry-run-output');
        if (dryPullCmd) dryPullCmd.textContent = displayCmd;
        if (dryPullOut) dryPullOut.textContent = pullOut;
        return {
          output: pullOut, exitCode: 0,
          announcement: 'Previewed ord pull --dry-run upstream synchronization for ' + pullRepoName + '.',
          isError: false
        };
      }

      return null;
    }

    function executeCliCommand(rawInput) {
      if (window.OrdCommandRouter && typeof window.OrdCommandRouter.dispatch === 'function') {
        return window.OrdCommandRouter.dispatch(rawInput, {
          surface: 'cli-drawer',
          activeView: state.activeView
        });
      }
      return null;
    }

    var acController =
      window.OrdCliDrawerAutocomplete && typeof window.OrdCliDrawerAutocomplete.create === 'function'
        ? window.OrdCliDrawerAutocomplete.create({
            getState: ctx.getState,
            escapeHtml: escapeHtml,
            announceStatus: announceStatus,
            executeCliCommand: function (cmd) {
              state = ctx.getState();
              return executeCliCommand(cmd);
            }
          })
        : null;

    function ensureAutocompleteElements() {
      return acController ? acController.ensureAutocompleteElements() : null;
    }
    function closeAutocomplete() {
      if (acController) acController.closeAutocomplete();
    }
    function renderQuickChips() {
      if (acController) acController.renderQuickChips();
    }

    function renderCliDrawer() {
      var container = document.getElementById('cli-log-entries');
      var filterBar = document.getElementById('cli-filter-bar');
      var filterBtn = document.getElementById('cli-filter-btn');
      var filterInput = document.getElementById('cli-filter-input');

      ensureAutocompleteElements();
      renderQuickChips();

      if (filterBar && filterBtn) {
        filterBar.classList.toggle('is-hidden', !state.cliFilterOpen);
        filterBtn.setAttribute('aria-pressed', String(state.cliFilterOpen));
      }
      if (filterInput && filterInput.value !== state.cliFilterQuery) {
        filterInput.value = state.cliFilterQuery;
      }

      if (window.OrdKeyboardWidgets && typeof window.OrdKeyboardWidgets.enhanceScrollRegion === 'function') {
        window.OrdKeyboardWidgets.enhanceScrollRegion(container, 'ord CLI command log output');
      }

      var query = (state.cliFilterQuery || '').trim().toLowerCase();
      var visibleEntries = query
        ? state.cliLog.filter(function (entry) {
            return (
              entry.cmd.toLowerCase().indexOf(query) !== -1 ||
              entry.out.toLowerCase().indexOf(query) !== -1 ||
              String(entry.adapterLabel || '').toLowerCase().indexOf(query) !== -1
            );
          })
        : state.cliLog;

      preserveFocus(container, function () {
        if (visibleEntries.length === 0) {
          container.innerHTML =
            '<div class="cli-empty">' +
            (state.cliLog.length === 0
              ? 'CLI command log cleared. Run an ord command below or click a quick-command chip.'
              : 'No logged commands match "' + escapeHtml(state.cliFilterQuery) + '".') +
            '</div>';
          return;
        }

        container.innerHTML = visibleEntries
          .map(function (entry, idx) {
            var rawCmd = entry.cmd === '$ (empty)' ? '' : entry.cmd.replace(/^\$\s*/, '');
            var entryId = entry.id || 'cli-idx-' + idx;
            var exitCode = typeof entry.exitCode === 'number' ? entry.exitCode : entry.isError ? 1 : 0;
            var isError = Boolean(entry.isError || exitCode !== 0);
            var statusLabel = isError ? 'exit ' + exitCode + ' · ERROR' : 'exit ' + exitCode;
            var viewBadge =
              entry.adapterLabel ||
              (window.OrdCommandRouter && typeof window.OrdCommandRouter.resolveAdapterLabel === 'function'
                ? window.OrdCommandRouter.resolveAdapterLabel(entry.cmd, { activeView: state.activeView })
                : '');
            var viewBadgeHtml = viewBadge
              ? '<span class="cli-entry-view-badge">' + escapeHtml(viewBadge) + '</span>'
              : '';
            return (
              '<div class="cli-entry' +
              (isError ? ' is-error' : '') +
              '" data-exit-code="' +
              exitCode +
              '">' +
              '<div class="cli-entry-head">' +
              '<div class="cli-entry-cmd-wrap">' +
              '<span class="cli-entry-cmd">' +
              escapeHtml(entry.cmd) +
              '</span>' +
              '<span class="cli-entry-status' +
              (isError ? ' is-error' : '') +
              '" data-exit-code="' +
              exitCode +
              '">' +
              statusLabel +
              '</span>' +
              viewBadgeHtml +
              '</div>' +
              '<div class="cli-entry-actions">' +
              '<button type="button" class="btn btn-xs cli-replay-btn" data-cli-entry-id="' +
              escapeHtml(entryId) +
              '" data-cli-action="replay" data-cli-cmd="' +
              escapeHtml(rawCmd) +
              '">Replay</button>' +
              '<button type="button" class="btn btn-xs cli-copy-btn" data-cli-entry-id="' +
              escapeHtml(entryId) +
              '" data-cli-action="copy" data-cli-cmd="' +
              escapeHtml(rawCmd) +
              '">Copy</button>' +
              '</div>' +
              '</div>' +
              '<div class="cli-entry-out">' +
              escapeHtml(entry.out) +
              '</div>' +
              '</div>'
            );
          })
          .join('');

        container.querySelectorAll('.cli-replay-btn').forEach(function (btn) {
          btn.addEventListener('click', function () {
            executeCliCommand(btn.getAttribute('data-cli-cmd'));
          });
        });

        container.querySelectorAll('.cli-copy-btn').forEach(function (btn) {
          btn.addEventListener('click', function () {
            copyCliText(btn.getAttribute('data-cli-cmd'), btn);
          });
        });
      });
    }

    // app.js replaces its state object on reset, so re-read it on every entry.
    function bind(fn) {
      return function () {
        state = ctx.getState();
        return fn.apply(null, arguments);
      };
    }

    if (window.OrdCommandRouter && typeof window.OrdCommandRouter.registerAdapter === 'function') {
      window.OrdCommandRouter.registerAdapter('cli-drawer', {
        label: 'Action Log & Proofs',
        view: 'action-log',
        verbs: ['clone', 'pull'],
        sharedVerbs: ['status', 'log', 'proof', 'undo'],
        help: function (helpCtx) {
          var proofPath = (helpCtx && helpCtx.proofPath) || '.ord/proofs/pcc_8f2a9c41.ocp';
          var repoName = (helpCtx && helpCtx.repoName) || 'my-team/app-repo';
          var sampleProofCmd =
            window.OrdCliBuilders && typeof window.OrdCliBuilders.buildProofVerifyCommand === 'function'
              ? window.OrdCliBuilders.buildProofVerifyCommand({
                  bundle: (helpCtx && helpCtx.proofBundle) || null,
                  path: proofPath
                })
              : 'ord proof verify --trust-anchors .ord/signers ' + proofPath;
          return [
            'ord log [--author <TEXT>] | ord undo --dry-run --run 8f2a | ord undo --run 8f2a --yes | ord undo --op op_91f4c2',
            sampleProofCmd,
            'ord clone https://github.com/' + repoName + '.git | ord pull --dry-run'
          ];
        },
        suggestions: function (helpCtx) {
          var proofPath = (helpCtx && helpCtx.proofPath) || '.ord/proofs/pcc_8f2a9c41.ocp';
          var sampleProofCmd =
            window.OrdCliBuilders && typeof window.OrdCliBuilders.buildProofVerifyCommand === 'function'
              ? window.OrdCliBuilders.buildProofVerifyCommand({
                  bundle: (helpCtx && helpCtx.proofBundle) || null,
                  path: proofPath
                })
              : 'ord proof verify --trust-anchors .ord/signers ' + proofPath;
          return [
            { cmd: 'ord log --author agent', label: 'Action Log', view: 'action-log' },
            { cmd: 'ord undo --dry-run --run 8f2a', label: 'Action Log', view: 'action-log' },
            { cmd: sampleProofCmd, label: 'Offline Proofs', view: 'offline-proofs' },
            { cmd: 'ord pull --dry-run', label: 'Git Bridge', view: 'git-bridge' }
          ];
        },
        execute: bind(executeCliAdapter),
        executeUndo: bind(executeCliUndo),
        resolveActionLogTarget: bind(findActionLogOpByTarget),
        appendCliLog: appendCliLog,
        openDrawer: function () {
          if (typeof ctx.openDrawer === 'function') ctx.openDrawer();
        },
        getActiveView: bind(function () {
          return state.activeView || 'working-copy';
        }),
        getHelpContext: bind(function () {
          var firstBundle = state.data.proofBundles && state.data.proofBundles[0];
          return {
            proofBundle: firstBundle || null,
            proofPath: (firstBundle && firstBundle.filePath) || '.ord/proofs/pcc_8f2a9c41.ocp',
            repoName: (state.data.repo && state.data.repo.name) || 'my-team/app-repo'
          };
        })
      });
    }

    return {
      copyCliText: bind(copyCliText),
      executeCliCommand: bind(executeCliCommand),
      renderCliDrawer: bind(renderCliDrawer),
      renderQuickChips: bind(renderQuickChips),
      closeAutocomplete: closeAutocomplete
    };
  }

  function matchesAuthorFilter(entry, actor, node, rawFilter) {
    var filter = String(rawFilter || 'all').toLowerCase();
    if (filter === 'all') return true;
    if (filter === 'human' || filter === 'agent' || filter === 'bridge') {
      return actor === filter;
    }
    var authorHaystack = [
      actor,
      node,
      entry.author,
      entry.signer,
      entry.cardActorLabel,
      entry.warrant && entry.warrant.assignee,
      entry.subtitle
    ]
      .filter(Boolean)
      .join(' ')
      .toLowerCase();
    return authorHaystack.indexOf(filter) !== -1;
  }

  window.OrdCliDrawer = {
    create: create,
    writeClipboardText: writeClipboardText,
    flashCopyButton: flashCopyButton,
    matchesAuthorFilter: matchesAuthorFilter
  };
})();
