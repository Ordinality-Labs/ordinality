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

    function extractUndoTargetToken(args) {
      for (var i = 0; i < args.length; i += 1) {
        var arg = args[i];
        if (arg === '--dry-run' || arg === '-n') {
          continue;
        }
        if (arg === '--op' || arg === '--run') {
          return args[i + 1] || null;
        }
        if (arg.indexOf('--op=') === 0) {
          return arg.slice(5);
        }
        if (arg.indexOf('--run=') === 0) {
          return arg.slice(6);
        }
        if (arg.indexOf('-') !== 0) {
          return arg;
        }
      }
      return null;
    }

    function executeCliCommand(rawInput) {
      var trimmed = String(rawInput || '').trim().replace(/^\$\s*/, '');
      if (!trimmed) return;

      var tokens = trimmed.split(/\s+/);
      var cmdHead = tokens[0] === 'ord' ? tokens[1] || '' : tokens[0];
      var args = tokens[0] === 'ord' ? tokens.slice(2) : tokens.slice(1);
      var displayCmd = '$ ' + (tokens[0] === 'ord' ? trimmed : 'ord ' + trimmed);
      var repoLabel = state.data.repo.name + ' @ ' + state.data.repo.branch;

      if (cmdHead === 'status') {
        var unresolvedConflicts = state.data.conflicts.filter(function (c) {
          return !c.saved;
        }).length;
        var parked = getParkedCount();
        var drift = state.data.repo.uncommittedDrift || 0;
        var wantsJson = args.indexOf('--json') !== -1;
        var statusConflicts = state.data.conflicts
          .filter(function (c) { return !c.saved; })
          .map(function (c) {
            return { path: c.path, kind: 'content', origin: null, current: 'file', base: 'file', other: 'file' };
          });
        var parkedList = (state.data.bridgeRevisions || [])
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
              state.data.actionLog.length +
              ' operations';
        appendCliLog(displayCmd, out);
        announceStatus(
          'ord status exited 0 for ' +
            repoLabel +
            '. ' +
            unresolvedConflicts +
            ' conflicted, ' +
            parked +
            ' parked.'
        );
        return;
      }

      if (cmdHead === 'log') {
        var authorIdx = args.indexOf('--author');
        if (authorIdx === -1) {
          authorIdx = args.indexOf('--actor');
        }
        var nodeIdx = args.indexOf('--node');
        var hasExplicitFilter = false;
        if (authorIdx !== -1 && args[authorIdx + 1]) {
          var reqAuthor = args[authorIdx + 1].toLowerCase();
          if (['all', 'human', 'agent', 'bridge'].indexOf(reqAuthor) !== -1) {
            state.actionLogFilter = reqAuthor;
            state.actionLogNode = 'all';
            hasExplicitFilter = true;
          }
        } else if (nodeIdx !== -1 && args[nodeIdx + 1]) {
          state.actionLogNode = args[nodeIdx + 1];
          state.actionLogFilter = 'all';
          hasExplicitFilter = true;
        } else if (args.length === 0) {
          state.actionLogFilter = 'all';
          state.actionLogNode = 'all';
        }
        var visibleCount = renderActionLog();
        var logOut = shellBus.formatCliLogOutput
          ? shellBus.formatCliLogOutput(state, repoLabel, hasExplicitFilter, matchesActionLogFilters)
          : 'repo: ' + repoLabel;
        appendCliLog(displayCmd, logOut);
        announceStatus(
          'ord log exited 0 for ' + repoLabel + '. ' + formatActionStreamAnnouncement(visibleCount)
        );
        return;
      }

      if (cmdHead === 'undo') {
        var undoCfg = getActionLogUndo();
        var cliBuilders = window.OrdCliBuilders;
        var isRunUndo = args.indexOf('--run') !== -1 || args.some(function (a) { return a.indexOf('--run=') === 0; });
        var undoCheck = isRunUndo && cliBuilders ? cliBuilders.evaluateUndoRunInvocation(trimmed) : null;
        var isDryRun = args.indexOf('--dry-run') !== -1 || args.indexOf('-n') !== -1;
        var targetToken = extractUndoTargetToken(args);
        var targetOp = findActionLogOpByTarget(targetToken);
        if (!targetOp) {
          var notFoundMsg = 'error: no action log operation matched target "' + targetToken + '".';
          appendCliLog(displayCmd, notFoundMsg);
          announceAlert(notFoundMsg);
          return;
        }
        if (undoCheck && !undoCheck.ok) {
          var needsYesMsg = 'REFUSED (EXIT 1): ' + undoCheck.code + ' — ' + undoCheck.message;
          appendCliLog(displayCmd, needsYesMsg);
          announceAlert(needsYesMsg);
          return;
        }
        syncSharedRevisionContext(targetOp.id, {});
        var isUndoTarget = undoCfg ? targetOp.id === undoCfg.targetRevId : targetOp.id === '4091';
        if (isUndoTarget) {
          state.actionLogDryRunOpen = true;
        }
        var pathsList = (targetOp.paths && targetOp.paths.length > 0 ? targetOp.paths : ['working-copy']).join(', ');
        var fileCount = targetOp.paths ? targetOp.paths.length : 1;
        var fileWord = fileCount === 1 ? 'file' : 'files';
        var preserved = targetOp.preservedLabel || 'prior checkpoints';
        if (isDryRun) {
          renderActionLog();
          var dryMsg =
            'Dry-run ready for #' +
            targetOp.id +
            ' (' +
            targetOp.opId +
            '): ' +
            fileCount +
            ' ' +
            fileWord +
            ' restored (' +
            pathsList +
            '), ' +
            preserved +
            ' preserved.';
          appendCliLog(displayCmd, dryMsg);
          announceStatus(dryMsg);
        } else if (undoCheck && undoCheck.requiresConfirmation) {
          renderActionLog();
          var confirmPromptMsg =
            'Confirmation required for #' +
            targetOp.id +
            ' (' +
            targetOp.opId +
            '): ' +
            undoCheck.message;
          appendCliLog(displayCmd, confirmPromptMsg);
          announceStatus(confirmPromptMsg);
        } else {
          targetOp.reverted = true;
          if (isUndoTarget) {
            state.actionLogUndoConfirmed = true;
          }
          renderActionLog();
          var undoMsg =
            'Executed undo for #' +
            targetOp.id +
            ' (' +
            targetOp.opId +
            '): ' +
            fileCount +
            ' ' +
            fileWord +
            ' restored (' +
            pathsList +
            '), ' +
            preserved +
            ' preserved.';
          appendCliLog(displayCmd, undoMsg);
          announceStatus(undoMsg);
        }
        return;
      }

      if (cmdHead === 'proof') {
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
          state.data.proofBundles.find(function (b) {
            return b.bundleId === bundleId;
          }) ||
          state.data.proofBundles[0];
        var proofBuilders = window.OrdCliBuilders;
        var precondition = proofBuilders ? proofBuilders.validateProofVerifyInvocation(trimmed, bundle) : null;
        var proofOut = 'repo: ' + repoLabel + ' | ACCEPTED (EXIT 0) | 0 network calls';
        if (precondition && !precondition.ok) {
          var prePrefix = bundle ? 'repo: ' + repoLabel + ' | ' + bundle.bundleId + ' (' + bundle.changeId + '): ' : 'repo: ' + repoLabel + ' | ';
          proofOut =
            prePrefix +
            'REFUSED (EXIT 1) | ' +
            precondition.code +
            ' (' +
            precondition.field +
            ') | ' +
            precondition.hint;
          appendCliLog(displayCmd, proofOut);
          announceAlert(proofOut);
          return;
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
            var code =
              verification.firstRefusal && verification.firstRefusal.code
                ? verification.firstRefusal.code
                : 'PROOF_REFUSED';
            proofOut =
              prefix +
              verification.badgeText +
              ' | ' +
              code +
              ' | ML-DSA-87 + ECDSA P-384 ' +
              sigStatus +
              ' | SHA-384 ' +
              hashStatus +
              ' | 0 network calls';
          } else if (verification.verdict === 'incomplete') {
            proofOut =
              prefix +
              verification.badgeText +
              ' | missing [' +
              verification.missingObjects.join(', ') +
              '] | 0 network calls';
          } else {
            proofOut =
              prefix +
              verification.badgeText +
              ' | ML-DSA-87 + ECDSA P-384 ' +
              sigStatus +
              ' | SHA-384 ' +
              hashStatus +
              ' | 0 network calls';
          }
        }
        appendCliLog(displayCmd, proofOut);
        announceStatus(proofOut);
        return;
      }

      if (
        cmdHead === 'stash' ||
        cmdHead === 'shelve' ||
        (cmdHead === 'git' && args[0] === 'sparse') ||
        cmdHead === 'sparse' ||
        cmdHead === 'bisect' ||
        cmdHead === 'workspace'
      ) {
        var fullCmd = tokens[0] === 'ord' ? trimmed : 'ord ' + trimmed;
        if (window.OrdWorkingCopy && typeof window.OrdWorkingCopy.executeCommand === 'function') {
          window.OrdWorkingCopy.executeCommand(fullCmd);
        } else {
          appendCliLog(displayCmd, 'Executed ' + fullCmd + ' (local fixture preview).');
          announceStatus(fullCmd + ' exited 0.');
        }
        return;
      }

      if (cmdHead === 'pr' || cmdHead === 'rehearse') {
        var prCmd = tokens[0] === 'ord' ? trimmed : 'ord ' + trimmed;
        if (window.OrdPrWorkbench && typeof window.OrdPrWorkbench.executeCommand === 'function') {
          window.OrdPrWorkbench.executeCommand(prCmd);
        } else {
          appendCliLog(displayCmd, 'Executed ' + prCmd + ' (local fixture preview).');
          announceStatus(prCmd + ' exited 0.');
        }
        return;
      }

      if (cmdHead === 'clone') {
        var repoName = (state.data.repo && state.data.repo.name) || 'my-team/app-repo';
        var repoBranch = (state.data.repo && state.data.repo.branch) || 'main';
        var urlArg = args.find(function (a) { return a.indexOf('-') !== 0; });
        var cloneUrl = urlArg || 'https://github.com/' + repoName + '.git';
        var cleanPath = cloneUrl.replace(/\.git$/, '').replace(/\/+$/, '');
        var slashIdx = cleanPath.lastIndexOf('/');
        var dirName = slashIdx === -1 ? cleanPath : cleanPath.slice(slashIdx + 1);
        var cloneOut =
          'Planned colocated clone: ' + cloneUrl + ' -> ./' + dirName + '\n' +
          '+ init .ord/ colocated store alongside .git/\n' +
          '~ map refs/heads/' + repoBranch + ' -> refs/ord/heads/' + repoBranch + '\n' +
          'Ready (0 network writes in static preview).';
        var dryCloneCmd = document.getElementById('dry-run-cmd');
        var dryCloneOut = document.getElementById('dry-run-output');
        if (dryCloneCmd) dryCloneCmd.textContent = displayCmd;
        if (dryCloneOut) dryCloneOut.textContent = cloneOut;
        appendCliLog(displayCmd, cloneOut);
        announceStatus('Previewed ord clone colocated bootstrap for ' + repoName + '.');
        return;
      }

      if (cmdHead === 'pull') {
        var pullRepoName = (state.data.repo && state.data.repo.name) || 'my-team/app-repo';
        var pullBranch = (state.data.repo && state.data.repo.branch) || 'main';
        var pullOut =
          'Dry-run pull from origin/' + pullBranch + ' (' + pullRepoName + ') -> refs/ord/heads/' + pullBranch + '\n' +
          '+ fast-forward 2 upstream commits (a4f9d21..c81e04f)\n' +
          '~ refs/heads/' + pullBranch + ' == refs/ord/heads/' + pullBranch + ' (0 conflicts, 0 objects written)';
        var dryPullCmd = document.getElementById('dry-run-cmd');
        var dryPullOut = document.getElementById('dry-run-output');
        if (dryPullCmd) dryPullCmd.textContent = displayCmd;
        if (dryPullOut) dryPullOut.textContent = pullOut;
        appendCliLog(displayCmd, pullOut);
        announceStatus('Previewed ord pull --dry-run upstream synchronization for ' + pullRepoName + '.');
        return;
      }

      var activeProofPath =
        (state.data.proofBundles &&
          state.data.proofBundles[0] &&
          state.data.proofBundles[0].filePath) ||
        '.ord/proofs/pcc_8f2a9c41.ocp';
      var activeRepoName = (state.data.repo && state.data.repo.name) || 'my-team/app-repo';
      var sampleProofCmd = window.OrdCliBuilders
        ? window.OrdCliBuilders.buildProofVerifyCommand({ bundle: state.data.proofBundles && state.data.proofBundles[0], path: activeProofPath })
        : 'ord proof verify --trust-anchors .ord/signers --evaluation-time 1766332330 ' + activeProofPath;
      var helpOut =
        'Local prototype commands: ord status | ord log [--author all|human|agent|bridge] | ord undo [--dry-run] [--yes] [--op <op_id>|--run <run_id>] | ' +
        sampleProofCmd +
        ' | ord stash list | ord shelve show | ord git sparse list | ord bisect status | ord workspace list | ord pr list | ord pr view 1786 | ord clone https://github.com/' +
        activeRepoName +
        '.git | ord pull --dry-run';
      appendCliLog(displayCmd, helpOut);
      announceStatus(helpOut);
    }

    function renderCliDrawer() {
      var container = document.getElementById('cli-log-entries');
      var filterBar = document.getElementById('cli-filter-bar');
      var filterBtn = document.getElementById('cli-filter-btn');
      var filterInput = document.getElementById('cli-filter-input');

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
              entry.out.toLowerCase().indexOf(query) !== -1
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
            var rawCmd = entry.cmd.replace(/^\$\s*/, '');
            var entryId = entry.id || 'cli-idx-' + idx;
            return (
              '<div class="cli-entry">' +
              '<div class="cli-entry-head">' +
              '<span class="cli-entry-cmd">' +
              escapeHtml(entry.cmd) +
              '</span>' +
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

    return {
      copyCliText: bind(copyCliText),
      executeCliCommand: bind(executeCliCommand),
      renderCliDrawer: bind(renderCliDrawer)
    };
  }

  window.OrdCliDrawer = {
    create: create,
    writeClipboardText: writeClipboardText,
    flashCopyButton: flashCopyButton
  };
})();
