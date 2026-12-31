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
      var targetToken = undoParsed && undoParsed.explicitTarget ? undoParsed.targetToken : null;
      var targetOp = findActionLogOpByTarget(targetToken);
      if (!targetOp) {
        var notFoundMsg =
          'error: no revision or action log operation matched undo target "' +
          (targetToken || '') +
          '".';
        return { output: notFoundMsg, exitCode: 1, announcement: notFoundMsg, isError: true };
      }
      var cliBuilders = window.OrdCliBuilders;
      var isRunUndo = Boolean(undoParsed && undoParsed.targetKind === 'run');
      var undoCmdStr = (parsed && (parsed.normalizedCmd || parsed.cleaned)) || '';
      var undoCheck = isRunUndo && cliBuilders ? cliBuilders.evaluateUndoRunInvocation(undoCmdStr) : null;
      if (undoCheck && !undoCheck.ok) {
        var needsYesMsg = 'REFUSED (EXIT 1): ' + undoCheck.code + ' — ' + undoCheck.message;
        return { output: needsYesMsg, exitCode: 1, announcement: needsYesMsg, isError: true };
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
        return { output: dryMsg, exitCode: 0, announcement: dryMsg, isError: false };
      }
      if (undoCheck && undoCheck.requiresConfirmation) {
        renderActionLog();
        var confirmPromptMsg =
          'Confirmation required for #' +
          targetOp.id +
          ' (' +
          targetOp.opId +
          '): ' +
          undoCheck.message;
        return { output: confirmPromptMsg, exitCode: 0, announcement: confirmPromptMsg, isError: false };
      }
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
      return { output: undoMsg, exitCode: 0, announcement: undoMsg, isError: false };
    }

    function executeCliAdapter(parsed) {
      var cmdHead = parsed.verb;
      var args = parsed.args || [];
      var displayCmd = parsed.displayCmd;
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
        var validValueFlags = ['--author', '-n', '-r', '--revision'];
        var validBoolFlags = ['--all', '--ops', '--json', '--no-graph'];
        for (var li = 0; li < args.length; li += 1) {
          var tok = args[li];
          if (tok === '--author') {
            if (li + 1 >= args.length || args[li + 1].indexOf('-') === 0) {
              var missingAuthorMsg =
                'error: flag `--author` requires a value (use `--author all|human|agent|bridge`).';
              return { output: missingAuthorMsg, exitCode: 1, announcement: missingAuthorMsg, isError: true };
            }
            reqAuthor = args[li + 1].toLowerCase();
            li += 1;
          } else if (tok.indexOf('--author=') === 0) {
            reqAuthor = tok.slice('--author='.length).toLowerCase();
          } else if (validValueFlags.indexOf(tok) !== -1) {
            li += 1;
          } else if (validBoolFlags.indexOf(tok) !== -1) {
            // supported boolean flag
          } else if (tok.indexOf('-') === 0) {
            unknownFlag = tok;
            break;
          }
        }
        if (unknownFlag) {
          var flagHint =
            unknownFlag === '--actor' || unknownFlag === '--node'
              ? ' Use `--author all|human|agent|bridge` instead.'
              : '';
          var unknownFlagMsg =
            'error: unknown flag `' + unknownFlag + '` for `ord log`.' + flagHint;
          return { output: unknownFlagMsg, exitCode: 1, announcement: unknownFlagMsg, isError: true };
        }
        var hasExplicitFilter = false;
        if (reqAuthor !== null) {
          if (['all', 'human', 'agent', 'bridge'].indexOf(reqAuthor) !== -1) {
            state.actionLogFilter = reqAuthor;
            state.actionLogNode = 'all';
            hasExplicitFilter = true;
          }
        } else if (args.length === 0) {
          state.actionLogFilter = 'all';
          state.actionLogNode = 'all';
        }
        var visibleCount = renderActionLog();
        var logOut = shellBus.formatCliLogOutput
          ? shellBus.formatCliLogOutput(state, repoLabel, hasExplicitFilter, matchesActionLogFilters)
          : 'repo: ' + repoLabel;
        return {
          output: logOut,
          exitCode: 0,
          announcement:
            'ord log exited 0 for ' + repoLabel + '. ' + formatActionStreamAnnouncement(visibleCount),
          isError: false
        };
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
        var proofCmdStr = (parsed && (parsed.normalizedCmd || parsed.cleaned)) || '';
        var precondition = proofBuilders ? proofBuilders.validateProofVerifyInvocation(proofCmdStr, bundle) : null;
        var proofOut = 'repo: ' + repoLabel + ' | ACCEPTED (EXIT 0) | 0 network calls';
        var proofExitCode = 0;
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
          return { output: proofOut, exitCode: 1, announcement: proofOut, isError: true };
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
            proofExitCode = 1;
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
        return {
          output: proofOut,
          exitCode: proofExitCode,
          announcement: proofOut,
          isError: proofExitCode !== 0
        };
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
        return {
          output: cloneOut,
          exitCode: 0,
          announcement: 'Previewed ord clone colocated bootstrap for ' + repoName + '.',
          isError: false
        };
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
        return {
          output: pullOut,
          exitCode: 0,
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

    var QUICK_CHIPS_BY_VIEW = {
      'working-copy': [
        'ord status',
        'ord diff',
        'ord save -p',
        'ord git sparse list',
        'ord undo --dry-run',
        'ord agent list'
      ],
      'conflict-resolver': [
        'ord resolve --show',
        'ord resolve --take ours --hunk 1',
        'ord status',
        'ord agent list',
        'ord key list',
        'ord hosted status'
      ],
      'action-log': [
        'ord log --author agent',
        'ord undo --dry-run',
        'ord op log --json',
        'ord status',
        'ord proof verify .ord/proofs/pcc_8f2a9c41.ocp'
      ],
      'offline-proofs': [
        'ord proof verify .ord/proofs/pcc_8f2a9c41.ocp',
        'ord status',
        'ord key list',
        'ord agent list',
        'ord hosted status'
      ],
      'git-bridge': [
        'ord git sync',
        'ord git mapping --json',
        'ord git push --dry-run origin main',
        'ord git colocate --json',
        'ord status'
      ],
      'pr-workbench': [
        'ord pr list',
        'ord pr view 1786',
        'ord rehearse pairs --base main --json',
        'ord status',
        'ord key list'
      ],
      'rehearsal-matrix': [
        'ord rehearse pairs --base main --json',
        'ord rehearse plan --base main --json',
        'ord merge --from-rehearsal .ord/rehearsal-plan.json --wave 1',
        'ord resolve --show',
        'ord status'
      ],
      'agent-guardrails': [
        'ord agent list',
        'ord agent show dc1b867b --stat --json',
        'ord agent policy --json',
        'ord undo --dry-run',
        'ord status'
      ],
      'op-diff-evolog': [
        'ord op log --json',
        'ord op diff --from op_91f1d0 --to op_91f4c2 --stat',
        'ord evolog -r @ --stat --json',
        'ord redo --json',
        'ord status'
      ],
      'key-trust-blame': [
        'ord key list --json',
        'ord key trust 8a1e4d90c3f2 --local',
        'ord blame src/auth/token.rs --json',
        'ord provenance main..@ --format json',
        'ord status'
      ],
      'hosted-policy-gates': [
        'ord hosted status --json',
        'ord hosted preview --json',
        'ord hosted policy-import policy-release-v4-draft.rec --dry-run --json',
        'ord key list',
        'ord status'
      ]
    };

    var acItems = [];
    var acActiveIdx = -1;
    var acOpen = false;
    var acBound = false;

    function ensureAutocompleteElements() {
      var drawer = document.getElementById('cli-drawer');
      var form = document.getElementById('cli-command-form');
      var input = document.getElementById('cli-command-input');
      if (!drawer || !form || !input) return null;

      var popover = document.getElementById('cli-autocomplete-popover');
      if (!popover) {
        popover = document.createElement('div');
        popover.id = 'cli-autocomplete-popover';
        popover.className = 'cli-autocomplete-popover is-hidden';
        popover.setAttribute('role', 'listbox');
        popover.setAttribute('aria-label', 'Registered ord command suggestions');
        drawer.insertBefore(popover, form);
      }

      input.setAttribute('role', 'combobox');
      input.setAttribute('aria-autocomplete', 'list');
      input.setAttribute('aria-controls', 'cli-autocomplete-popover');
      if (!input.hasAttribute('aria-expanded')) {
        input.setAttribute('aria-expanded', 'false');
      }

      if (!acBound) {
        acBound = true;
        input.addEventListener('input', function () {
          state = ctx.getState();
          updateAutocomplete(input.value);
        });
        input.addEventListener('keydown', function (e) {
          if (!acOpen || acItems.length === 0) return;
          if (e.key === 'ArrowDown') {
            e.preventDefault();
            setAutocompleteActive((acActiveIdx + 1) % acItems.length);
          } else if (e.key === 'ArrowUp') {
            e.preventDefault();
            setAutocompleteActive(acActiveIdx <= 0 ? acItems.length - 1 : acActiveIdx - 1);
          } else if (e.key === 'Escape') {
            e.preventDefault();
            e.stopPropagation();
            closeAutocomplete();
          } else if (e.key === 'Tab') {
            var tabChoice = acItems[acActiveIdx >= 0 ? acActiveIdx : 0];
            if (tabChoice) {
              e.preventDefault();
              input.value = tabChoice.cmd;
              closeAutocomplete();
              announceStatus('Completed ' + tabChoice.cmd + ' (' + tabChoice.label + ').');
            }
          } else if (e.key === 'Enter') {
            var enterChoice = acItems[acActiveIdx >= 0 ? acActiveIdx : 0];
            if (enterChoice) {
              e.preventDefault();
              selectAutocompleteItem(enterChoice, true);
            }
          }
        });
        popover.addEventListener('mousedown', function (e) {
          // Keep focus from blurring input before click fires
          e.preventDefault();
        });
        popover.addEventListener('click', function (e) {
          var btn = e.target && e.target.closest ? e.target.closest('.cli-autocomplete-item') : null;
          if (!btn) return;
          var idx = parseInt(btn.getAttribute('data-ac-index'), 10);
          var chosen = acItems[idx];
          if (chosen) {
            selectAutocompleteItem(chosen, true);
          }
        });
        document.addEventListener('click', function (e) {
          if (!acOpen) return;
          if (popover.contains(e.target) || input.contains(e.target)) return;
          closeAutocomplete();
        });
      }

      return { popover: popover, input: input };
    }

    function setAutocompleteActive(nextIdx) {
      acActiveIdx = nextIdx;
      var popover = document.getElementById('cli-autocomplete-popover');
      var input = document.getElementById('cli-command-input');
      if (!popover || !input) return;
      var opts = popover.querySelectorAll('.cli-autocomplete-item');
      opts.forEach(function (opt, idx) {
        var isSel = idx === acActiveIdx;
        opt.classList.toggle('is-active', isSel);
        opt.setAttribute('aria-selected', String(isSel));
        if (isSel) {
          input.setAttribute('aria-activedescendant', opt.id);
        }
      });
    }

    function closeAutocomplete() {
      acOpen = false;
      acItems = [];
      acActiveIdx = -1;
      var popover = document.getElementById('cli-autocomplete-popover');
      var input = document.getElementById('cli-command-input');
      if (popover) {
        popover.classList.add('is-hidden');
        popover.innerHTML = '';
      }
      if (input) {
        input.setAttribute('aria-expanded', 'false');
        input.removeAttribute('aria-activedescendant');
      }
    }

    function selectAutocompleteItem(item, shouldRun) {
      var input = document.getElementById('cli-command-input');
      if (input) {
        input.value = item.cmd;
        input.focus();
      }
      closeAutocomplete();
      announceStatus('Selected ' + item.cmd + ' (' + item.label + ').');
      if (shouldRun) {
        state = ctx.getState();
        executeCliCommand(item.cmd);
      }
    }

    function updateAutocomplete(rawQuery) {
      var els = ensureAutocompleteElements();
      if (!els) return;
      var trimmed = String(rawQuery || '').trim();
      if (!trimmed) {
        closeAutocomplete();
        return;
      }
      var activeView = (state && state.activeView) || 'working-copy';
      var suggestions =
        window.OrdCommandRouter && typeof window.OrdCommandRouter.getAutocompleteSuggestions === 'function'
          ? window.OrdCommandRouter.getAutocompleteSuggestions(rawQuery, activeView, 6)
          : [];
      if (!suggestions || suggestions.length === 0) {
        closeAutocomplete();
        return;
      }
      acItems = suggestions;
      acOpen = true;
      acActiveIdx = 0;
      els.popover.innerHTML = suggestions
        .map(function (item, idx) {
          var isSel = idx === 0;
          return (
            '<button type="button" class="cli-autocomplete-item' +
            (isSel ? ' is-active' : '') +
            '" role="option" id="cli-ac-opt-' +
            idx +
            '" aria-selected="' +
            String(isSel) +
            '" data-ac-index="' +
            idx +
            '" data-ac-cmd="' +
            escapeHtml(item.cmd) +
            '">' +
            '<span class="cli-ac-cmd">' +
            escapeHtml(item.cmd) +
            '</span>' +
            '<span class="cli-ac-view">' +
            escapeHtml(item.label) +
            '</span>' +
            '</button>'
          );
        })
        .join('');
      els.popover.classList.remove('is-hidden');
      els.input.setAttribute('aria-expanded', 'true');
      els.input.setAttribute('aria-activedescendant', 'cli-ac-opt-0');
    }

    function renderQuickChips() {
      var chipsEl = document.getElementById('cli-quick-chips');
      if (!chipsEl) return;
      var activeView = (state && state.activeView) || 'working-copy';
      var cmds = QUICK_CHIPS_BY_VIEW[activeView] || QUICK_CHIPS_BY_VIEW['working-copy'];
      var sig = activeView + '|' + cmds.join('|');
      if (chipsEl.getAttribute('data-view-sig') === sig) return;
      chipsEl.setAttribute('data-view-sig', sig);
      chipsEl.innerHTML = cmds
        .map(function (cmd) {
          return (
            '<button type="button" class="cli-chip-btn" data-quick-cmd="' +
            escapeHtml(cmd) +
            '">' +
            escapeHtml(cmd) +
            '</button>'
          );
        })
        .join('');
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
            'ord log [--author all|human|agent|bridge] | ord undo --dry-run --run 8f2a | ord undo --run 8f2a --yes | ord undo --op op_91f4c2',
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

  window.OrdCliDrawer = {
    create: create,
    writeClipboardText: writeClipboardText,
    flashCopyButton: flashCopyButton
  };
})();
