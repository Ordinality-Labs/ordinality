/* Interactive Review Hunks, Watch Stream, and Checkpoints/Rollback controls
 * for #view-agent-guardrails (ord agent review / watch / checkpoint / rollback).
 * Loaded before view-agent-ops.js and invoked from renderAgentGuardrails().
 */
(function (global) {
  'use strict';

  function ensureRunExtensionState(run) {
    if (!run) return;
    if (!Array.isArray(run.hunkDecisions)) {
      run.hunkDecisions = [{ id: 'hunk-1', path: (run.files && run.files[0] && run.files[0].path) || 'src/auth/token.rs', decision: 'keep' }];
    }
    if (!Array.isArray(run.checkpoints)) {
      run.checkpoints = [
        { id: 'cp_02', label: run.message || 'token leeway helper', age: '1m ago', ops: run.ops },
        { id: 'cp_01', label: 'initial scope lock', age: '6m ago', ops: Math.max(1, (run.ops || 1) - 2) }
      ];
    }
    if (!Array.isArray(run.watchEvents)) {
      run.watchEvents = [
        { ts: '14:21:04Z', op: 'RUN_START', detail: run.workload + ' scoped to ' + (run.scope || []).join(', ') },
        { ts: '14:21:19Z', op: 'SAVE_HUNK', detail: (run.files && run.files[0] ? run.files[0].path : 'src/auth/token.rs') + ' (+' + (run.files && run.files[0] ? run.files[0].added : 2) + ')' }
      ];
    }
    if (typeof run.watchActive !== 'boolean') {
      run.watchActive = false;
    }
  }

  function buildReviewDryRunInput(run, excludedPaths) {
    var excluded = Array.isArray(excludedPaths) ? excludedPaths : [];
    var files = (run.files || [])
      .filter(function (f) { return excluded.indexOf(f.path) === -1; })
      .map(function (f) { return { path: f.path, kind: 'text', hunks: 1 }; });
    return { run_id: run.run_id, start_op: 'op_' + run.prefix + '_start', files: files };
  }

  function buildWatchEventInput(run, eventName) {
    var isEnded = eventName === 'ended';
    return {
      event: eventName, run_id: run.run_id, workspace: 'agent-' + run.prefix,
      status: run.discarded ? 'discarded' : (run.status || 'active'),
      available: true, scope: run.scope || [], deny_paths: run.deny_paths || [],
      files: isEnded ? [] : (run.files || []).map(function (f) {
        return { path: f.path, action: f.kind || 'modified', in_scope: true, insertions: f.added || 0, deletions: f.removed || 0, binary: false };
      }),
      reverted: []
    };
  }

  function makeModeBtn(id, pane, label) {
    var btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'btn btn-sm';
    btn.id = id;
    btn.setAttribute('data-agent-pane', pane);
    btn.setAttribute('aria-pressed', 'false');
    btn.textContent = label;
    return btn;
  }

  function mountStaticControls(ctx) {
    var modeGroup = document.querySelector('#view-agent-guardrails .card-header .inline-controls');
    if (modeGroup && !document.getElementById('agent-mode-review-btn')) {
      modeGroup.classList.add('agent-mode-group');
      modeGroup.setAttribute('role', 'group');
      modeGroup.setAttribute('aria-label', 'Agent run view mode');
      var reviewBtn = makeModeBtn('agent-mode-review-btn', 'review', 'Review Hunks');
      var watchBtn = makeModeBtn('agent-mode-watch-btn', 'watch', 'Watch Stream');
      var compareBtn = makeModeBtn('agent-mode-compare-btn', 'compare', 'Compare Runs');
      modeGroup.appendChild(reviewBtn);
      modeGroup.appendChild(watchBtn);
      modeGroup.appendChild(compareBtn);

      reviewBtn.addEventListener('click', function () {
        var st = ctx.getState();
        st.agentPaneMode = 'review';
        var run = findSelectedRun(st);
        if (run) {
          ctx.appendCliLog(
            '$ ord agent review ' + run.prefix + ' --dry-run --json',
            global.OrdCliEnvelope.buildAgentReview(buildReviewDryRunInput(run))
          );
          ctx.announceStatus('Opened Review Hunks for ' + run.prefix + '.');
        }
        ctx.renderAgentGuardrails();
      });

      watchBtn.addEventListener('click', function () {
        var st = ctx.getState();
        st.agentPaneMode = 'watch';
        var run = findSelectedRun(st);
        if (run) {
          ensureRunExtensionState(run);
          run.watchActive = true;
          var watchPayload = run.status === 'active'
            ? buildWatchEventInput(run, 'change')
            : [buildWatchEventInput(run, 'change'), buildWatchEventInput(run, 'ended')];
          ctx.appendCliLog(
            '$ ord agent watch --stat --json',
            global.OrdCliEnvelope.buildAgentWatch(watchPayload)
          );
          ctx.announceStatus('Opened Watch Stream for ' + run.prefix + '.');
        }
        ctx.renderAgentGuardrails();
      });

      compareBtn.addEventListener('click', function () {
        var st = ctx.getState();
        st.agentPaneMode = 'compare';
        var compared = getComparedRuns(st);
        if (compared.length >= 2) {
          var analysis = buildCompareAnalysis(compared);
          var prefixes = compared.map(function (r) { return r.prefix; });
          var prefixToRunId = {};
          compared.forEach(function (r) { ensureRunExtensionState(r); prefixToRunId[r.prefix] = r.run_id; });
          ctx.appendCliLog(
            '$ ord agent compare ' + prefixes.join(' ') + ' --stat --patch --json',
            global.OrdCliEnvelope.buildAgentCompare({
              runs: compared.map(function (r) {
                return Object.assign({}, r, { status: r.discarded ? 'discarded' : r.status, workspace: 'agent-' + r.prefix });
              }),
              base_alignment: { aligned: true, same_base_view: true },
              overlap: {
                shared_paths: analysis.shared.map(function (row) {
                  return { path: row.path, runs: row.runs.map(function (p) { return prefixToRunId[p] || p; }), outputs_match: false };
                }),
                unique_paths: compared.map(function (r) {
                  return { run_id: r.run_id, paths: analysis.unique.filter(function (row) { return row.runs[0] === r.prefix; }).map(function (row) { return row.path; }) };
                })
              },
              comparisons: compared.slice(1).map(function (rightRun) {
                var leftRun = compared[0];
                return {
                  left_run_id: leftRun.run_id, right_run_id: rightRun.run_id,
                  files: (leftRun.files || []).concat(rightRun.files || []).map(function (f) {
                    var k = f.kind || 'modified';
                    return { path: f.path, change: k, before_kind: k === 'added' ? null : 'file', after_kind: k === 'deleted' ? null : 'file', binary: false, insertions: f.added || 0, deletions: f.removed || 0, patch: (rightRun.diff || []).map(function (d) { return d.text; }).join('\n') || null };
                  })
                };
              })
            })
          );
          ctx.announceStatus('Comparing ' + prefixes.join(' vs ') + ' (' + analysis.shared.length + ' overlapping paths).');
        } else {
          ctx.announceStatus('Select two or more agent runs in the left rail to compare.');
        }
        ctx.renderAgentGuardrails();
      });
    }

    var centerCard = document.querySelector('#view-agent-guardrails section.card');
    if (centerCard && !document.getElementById('agent-watch-footer')) {
      var footer = document.createElement('div');
      footer.className = 'agent-watch-footer';
      footer.id = 'agent-watch-footer';
      footer.innerHTML =
        '<span class="agent-watch-status" id="agent-watch-status">Watch: paused</span>' +
        '<button type="button" class="btn btn-sm" id="agent-watch-toggle-btn" aria-pressed="false">Start Watch (ord agent watch)</button>';
      centerCard.appendChild(footer);

      var promoteFooter = document.createElement('div');
      promoteFooter.className = 'agent-promote-footer';
      promoteFooter.id = 'agent-promote-footer';
      promoteFooter.hidden = true;
      promoteFooter.innerHTML =
        '<div class="agent-promote-controls">' +
          '<label class="sr-only" for="agent-promote-winner-select">Select winning run</label>' +
          '<select id="agent-promote-winner-select" class="compact-select" aria-label="Select winning run"></select>' +
          '<label class="sr-only" for="agent-promote-message-input">Save message</label>' +
          '<input type="text" id="agent-promote-message-input" class="agent-promote-msg-input" placeholder="Save message (-m)" aria-label="Save message">' +
          '<label class="agent-promote-check-label">' +
            '<input type="checkbox" id="agent-promote-keep-ws">' +
            '<span>Keep Workspaces</span>' +
          '</label>' +
        '</div>' +
        '<div class="agent-promote-actions">' +
          '<span class="agent-promote-discard" id="agent-promote-discard-summary"></span>' +
          '<button type="button" class="btn btn-sm" id="agent-promote-dry-run-btn">Dry Run</button>' +
          '<button type="button" class="btn btn-sm btn-primary" id="agent-promote-submit-btn">Promote Winner</button>' +
        '</div>';
      centerCard.appendChild(promoteFooter);

      document.getElementById('agent-promote-winner-select').addEventListener('change', function (e) {
        var st = ctx.getState();
        st.agentPromoteWinner = e.target.value;
        ctx.renderAgentGuardrails();
      });

      document.getElementById('agent-promote-message-input').addEventListener('input', function (e) {
        var st = ctx.getState();
        st.agentPromoteMessage = e.target.value;
      });

      document.getElementById('agent-promote-keep-ws').addEventListener('change', function (e) {
        var st = ctx.getState();
        st.agentPromoteKeepWorkspaces = Boolean(e.target.checked);
      });

      document.getElementById('agent-promote-dry-run-btn').addEventListener('click', function () {
        executePromoteAction(ctx, true);
      });

      document.getElementById('agent-promote-submit-btn').addEventListener('click', function () {
        executePromoteAction(ctx, false);
      });

      document.getElementById('agent-watch-toggle-btn').addEventListener('click', function () {
        var st = ctx.getState();
        var run = findSelectedRun(st);
        if (!run) return;
        ensureRunExtensionState(run);
        run.watchActive = !run.watchActive;
        if (run.watchActive) {
          run.watchEvents.unshift({
            ts: '14:22:0' + (run.watchEvents.length % 9) + 'Z',
            op: 'WATCH_HEARTBEAT',
            detail: run.prefix + ' · ' + run.ops + ' signed ops verified'
          });
          st.agentPaneMode = 'watch';
        }
        var toggleEvent = run.watchActive
          ? (run.status === 'active' ? buildWatchEventInput(run, 'change') : [buildWatchEventInput(run, 'change'), buildWatchEventInput(run, 'ended')])
          : buildWatchEventInput(run, 'ended');
        ctx.appendCliLog('$ ord agent watch --stat --json', global.OrdCliEnvelope.buildAgentWatch(toggleEvent));
        var msg = run.watchActive ? 'Started Watch Stream for ' + run.prefix + '.' : 'Paused Watch Stream for ' + run.prefix + '.';
        var fb = document.getElementById('agent-action-feedback');
        if (fb) fb.textContent = msg;
        ctx.announceStatus(msg);
        ctx.renderAgentGuardrails();
      });
    }

    var closeBtn = document.getElementById('agent-close-dead-btn');
    if (closeBtn && !document.getElementById('agent-checkpoints-section')) {
      var closeSection = closeBtn.closest('.card-section');
      var cpSection = document.createElement('div');
      cpSection.className = 'card-section';
      cpSection.id = 'agent-checkpoints-section';
      cpSection.innerHTML =
        '<div class="agent-checkpoints-head">' +
          '<h3 class="section-label">CHECKPOINTS</h3>' +
          '<button type="button" class="btn btn-sm" id="agent-create-checkpoint-btn" title="ord agent checkpoint">+ Checkpoint</button>' +
        '</div>' +
        '<div class="agent-checkpoint-list" id="agent-checkpoint-list"></div>';
      closeSection.parentNode.insertBefore(cpSection, closeSection);

      document.getElementById('agent-create-checkpoint-btn').addEventListener('click', function () {
        var st = ctx.getState();
        var run = findSelectedRun(st);
        if (!run) return;
        ensureRunExtensionState(run);
        var nextNum = run.checkpoints.length + 1;
        var cpId = 'cp_' + (nextNum < 10 ? '0' + nextNum : String(nextNum));
        var label = 'manual savepoint #' + nextNum;
        run.checkpoints.unshift({ id: cpId, label: label, age: 'just now', ops: run.ops });
        run.ops = (run.ops || 0) + 1;
        ctx.appendCliLog(
          '$ ord agent checkpoint ' + cpId + ' -m "' + label + '" --json',
          global.OrdCliEnvelope.buildAgentCheckpoint({
            run_id: run.run_id, name: cpId, message: label,
            op_id: 'op_' + run.prefix + '_' + cpId, view_id: 'view_' + run.prefix + '_' + cpId,
            snapshot_recorded: true
          })
        );
        var msg = 'Created checkpoint ' + cpId + ' for run ' + run.prefix + '.';
        var fb = document.getElementById('agent-action-feedback');
        if (fb) fb.textContent = msg;
        ctx.announceStatus(msg);
        ctx.renderAgentGuardrails();
      });
    }
  }

  function findSelectedRun(state) {
    var ag = state && state.data && state.data.agentGuardrails;
    if (!ag || !Array.isArray(ag.runs)) return null;
    return ag.runs.find(function (r) { return r.prefix === state.selectedAgentRun; }) || ag.runs[0] || null;
  }

  function getComparedRuns(state) {
    var ag = state && state.data && state.data.agentGuardrails;
    if (!ag || !Array.isArray(ag.runs)) return [];
    var prefixes = Array.isArray(state.agentCompareRuns) ? state.agentCompareRuns : [];
    return prefixes
      .map(function (p) { return ag.runs.find(function (r) { return r.prefix === p; }); })
      .filter(Boolean);
  }

  function isPromotableRun(run) {
    if (!run || run.discarded) return false;
    return run.status !== 'active' && run.status !== 'dead';
  }

  function buildCompareAnalysis(runs) {
    var byPath = {};
    var pathOrder = [];
    runs.forEach(function (run) {
      (run.files || []).forEach(function (f) {
        if (!byPath[f.path]) {
          byPath[f.path] = { path: f.path, added: 0, removed: 0, runs: [] };
          pathOrder.push(f.path);
        }
        byPath[f.path].added += f.added || 0;
        byPath[f.path].removed += f.removed || 0;
        byPath[f.path].runs.push(run.prefix);
      });
    });
    var rows = pathOrder.map(function (p) { return byPath[p]; });
    var shared = rows.filter(function (row) { return row.runs.length > 1; });
    var unique = rows.filter(function (row) { return row.runs.length === 1; });
    return { rows: rows, shared: shared, unique: unique };
  }

  function executePromoteAction(ctx, isDryRun) {
    var st = ctx.getState();
    var compared = getComparedRuns(st);
    if (compared.length < 2) return;
    var winner = compared.find(function (r) { return r.prefix === st.agentPromoteWinner; }) || compared[0];
    if (!winner) return;
    if (!isDryRun && !isPromotableRun(winner)) {
      var blockedMsg = 'Run ' + winner.prefix + ' is ' + (winner.discarded ? 'discarded' : winner.status) + ' and cannot be promoted.';
      var fbBlocked = document.getElementById('agent-action-feedback');
      if (fbBlocked) fbBlocked.textContent = blockedMsg;
      ctx.announceStatus(blockedMsg);
      return;
    }

    var losers = compared.filter(function (r) { return r.prefix !== winner.prefix; });
    var msgText = (st.agentPromoteMessage || '').trim();
    var keepWs = Boolean(st.agentPromoteKeepWorkspaces);
    var parts = ['$ ord agent promote ' + winner.prefix];
    if (msgText) {
      parts.push('--save', '-m', '"' + msgText.replace(/"/g, '\\"') + '"');
    }
    losers.forEach(function (l) {
      parts.push('--discard', l.prefix);
    });
    if (isDryRun) parts.push('--dry-run');
    if (keepWs) parts.push('--keep-workspaces');
    parts.push('--json');
    var cmd = parts.join(' ');

    var newRev = null;
    if (!isDryRun) {
      winner.promoted = true;
      losers.forEach(function (l) {
        l.discarded = true;
        l.status = 'discarded';
      });
      var loserPrefixes = losers.map(function (l) { return l.prefix; });
      var winnerPaths = (winner.files || []).map(function (f) { return f.path; }).filter(Boolean);
      var mutation =
        global.OrdShellBus &&
        global.OrdShellBus.store &&
        typeof global.OrdShellBus.store.dispatchWorkspaceMutation === 'function'
          ? global.OrdShellBus.store.dispatchWorkspaceMutation({
              sourceView: 'agent-guardrails',
              sourceLabel: 'Agent Guardrails',
              bumpRev: true,
              opType: 'agent_promote',
              title: 'Agent Winner Promoted',
              paths: winnerPaths.length > 0 ? winnerPaths : ['src/auth/token.rs'],
              summary: function (rev) {
                return 'Promoted ' + winner.prefix + (loserPrefixes.length ? '; discarded ' + loserPrefixes.join(', ') : '') + ' (' + rev + ').';
              },
              summaryHtml: function (rev) {
                return '<span class="actor-human">Agent Guardrails</span> promoted <span class="summary-mono">' + ctx.escapeHtml(winner.prefix) + '</span>' +
                  (loserPrefixes.length ? ' and discarded <span class="summary-mono">' + ctx.escapeHtml(loserPrefixes.join(', ')) + '</span>' : '') +
                  ' (<span class="summary-mono">' + ctx.escapeHtml(rev) + '</span>)';
              },
              opDescription: 'promote winner ' + winner.prefix + (loserPrefixes.length ? ' (discarded ' + loserPrefixes.join(', ') + ')' : '')
            })
          : null;
      newRev = (mutation && mutation.revId) || '#4092';
    }

    var winnerFiles = Array.isArray(winner.files) ? winner.files : [];
    var removedWorkspaces = keepWs ? [] : losers.map(function (l) {
      var ws = { name: 'agent-' + l.prefix, path: '.ord/workspaces/agent-' + l.prefix };
      return isDryRun ? ws : Object.assign(ws, { removed_directory: true, git_worktree_removed: false, op_id: 'op_rm_ws_' + l.prefix });
    });
    var promoteInput = {
      dry_run: Boolean(isDryRun), run_id: winner.run_id, workspace: 'agent-' + winner.prefix,
      discarded_runs: losers.map(function (l) { return l.run_id; }), keep_workspaces: keepWs, removed_workspaces: removedWorkspaces,
      save: Boolean(msgText), save_op_id: msgText ? ('op_save_' + winner.prefix) : null,
      working_copy_changes: winnerFiles.map(function (f) { return { action: f.kind === 'deleted' ? 'remove' : 'restore', path: f.path }; }),
      checkout: {
        written: winnerFiles.filter(function (f) { return f.kind !== 'deleted'; }).length,
        removed: winnerFiles.filter(function (f) { return f.kind === 'deleted'; }).length
      }
    };
    ctx.appendCliLog(cmd, global.OrdCliEnvelope.buildAgentPromote(promoteInput));

    var feedback = isDryRun
      ? 'Dry-run preview: would promote ' + winner.prefix + (losers.length ? ' and discard ' + losers.map(function (l) { return l.prefix; }).join(', ') : '') + ' (0 mutations).'
      : 'Promoted ' + winner.prefix + (losers.length ? '; marked ' + losers.map(function (l) { return l.prefix; }).join(', ') + ' as discarded' : '') + ' (' + newRev + ').';
    var fb = document.getElementById('agent-action-feedback');
    if (fb) fb.textContent = feedback;
    ctx.announceStatus(feedback);
    if (!isDryRun) {
      ctx.renderAgentGuardrails();
    }
  }

  function renderDiffLinesHtml(lines, escapeHtml) {
    return (lines || []).map(function (line) {
      var cls = 'udiff-line';
      if (line.type === 'meta') cls += ' udiff-meta';
      else if (line.type === 'hunk') cls += ' udiff-hunk';
      else if (line.type === 'add') cls += ' udiff-add';
      else if (line.type === 'del') cls += ' udiff-del';
      var statusLabel = line.type === 'add' ? 'Added line ' : line.type === 'del' ? 'Removed line ' : '';
      var srHtml = statusLabel ? '<span class="sr-only">' + escapeHtml(statusLabel) + '</span>' : '';
      var txt = String(line.text || '');
      if ((line.type === 'add' || line.type === 'del') && (txt.charAt(0) === '+' || txt.charAt(0) === '-')) {
        return '<div class="' + cls + '">' + srHtml + '<span class="udiff-sign" aria-hidden="true">' + escapeHtml(txt.charAt(0)) + '</span>' + escapeHtml(txt.slice(1)) + '</div>';
      }
      return '<div class="' + cls + '">' + srHtml + escapeHtml(txt) + '</div>';
    }).join('');
  }

  function syncPromoteFooter(ctx, state, compared, isCompareMode) {
    var watchFooter = document.getElementById('agent-watch-footer');
    var promoteFooter = document.getElementById('agent-promote-footer');
    if (watchFooter) watchFooter.hidden = Boolean(isCompareMode);
    if (!promoteFooter) return;
    if (!isCompareMode || compared.length < 2) {
      promoteFooter.hidden = true;
      return;
    }
    promoteFooter.hidden = false;
    var winnerSelect = document.getElementById('agent-promote-winner-select');
    var msgInput = document.getElementById('agent-promote-message-input');
    var keepWsCb = document.getElementById('agent-promote-keep-ws');
    var discardEl = document.getElementById('agent-promote-discard-summary');
    var submitBtn = document.getElementById('agent-promote-submit-btn');

    var currentWinner = compared.find(function (r) { return r.prefix === state.agentPromoteWinner; })
      || compared.find(isPromotableRun)
      || compared[0];
    state.agentPromoteWinner = currentWinner.prefix;

    if (winnerSelect) {
      var optsHtml = compared.map(function (r) {
        var stLabel = r.discarded ? 'discarded' : r.status;
        return '<option value="' + ctx.escapeHtml(r.prefix) + '"' + (r.prefix === currentWinner.prefix ? ' selected' : '') + '>' +
          ctx.escapeHtml('Winner: ' + r.prefix + ' (' + stLabel + ')') + '</option>';
      }).join('');
      if (winnerSelect.innerHTML !== optsHtml) winnerSelect.innerHTML = optsHtml;
      winnerSelect.value = currentWinner.prefix;
    }
    if (msgInput && msgInput.value !== (state.agentPromoteMessage || '')) {
      msgInput.value = state.agentPromoteMessage || '';
    }
    if (keepWsCb) {
      keepWsCb.checked = Boolean(state.agentPromoteKeepWorkspaces);
    }

    var losers = compared.filter(function (r) { return r.prefix !== currentWinner.prefix; });
    if (discardEl) {
      discardEl.textContent = losers.length
        ? 'Discards ' + losers.map(function (l) { return l.prefix; }).join(', ')
        : 'No runs discarded';
    }
    if (submitBtn) {
      var canPromote = isPromotableRun(currentWinner);
      submitBtn.disabled = !canPromote;
      submitBtn.title = canPromote
        ? 'Promote ' + currentWinner.prefix + ' into the active workspace'
        : 'Cannot promote ' + (currentWinner.discarded ? 'discarded' : currentWinner.status) + ' run (finished runs only)';
    }
  }

  function renderExtensions(ctx, state, selected) {
    mountStaticControls(ctx);
    if (!selected) return false;
    ensureRunExtensionState(selected);

    var mode = state.agentPaneMode || 'diff';
    var diffBtn = document.getElementById('agent-mode-diff-btn');
    var statBtn = document.getElementById('agent-mode-stat-btn');
    var reviewBtn = document.getElementById('agent-mode-review-btn');
    var watchBtn = document.getElementById('agent-mode-watch-btn');
    var compareBtn = document.getElementById('agent-mode-compare-btn');
    var modeBtns = [diffBtn, statBtn, reviewBtn, watchBtn, compareBtn].filter(Boolean);
    var activeBtn =
      mode === 'stat' ? statBtn
      : mode === 'review' ? reviewBtn
      : mode === 'watch' ? watchBtn
      : mode === 'compare' ? compareBtn
      : diffBtn;

    if (global.OrdAriaState && typeof global.OrdAriaState.syncPressedGroup === 'function') {
      global.OrdAriaState.syncPressedGroup(modeBtns, activeBtn, {
        activeClassName: 'btn btn-sm btn-primary',
        inactiveClassName: 'btn btn-sm'
      });
    }

    var compared = getComparedRuns(state);
    var detailMetaEl = document.getElementById('agent-detail-meta');
    var detailStatusEl = document.getElementById('agent-detail-status');
    if (detailMetaEl) detailMetaEl.hidden = mode === 'compare';
    if (detailStatusEl) detailStatusEl.hidden = mode === 'compare';
    syncPromoteFooter(ctx, state, compared, mode === 'compare');

    var watchStatus = document.getElementById('agent-watch-status');
    var watchToggle = document.getElementById('agent-watch-toggle-btn');
    if (watchStatus) {
      watchStatus.textContent = selected.watchActive
        ? 'Watch: streaming (' + selected.watchEvents.length + ' events)'
        : 'Watch: paused';
    }
    if (watchToggle) {
      watchToggle.setAttribute('aria-pressed', String(selected.watchActive));
      watchToggle.textContent = selected.watchActive
        ? 'Pause Watch (ord agent watch)'
        : 'Start Watch (ord agent watch)';
    }

    /* Render Checkpoints list */
    var cpList = document.getElementById('agent-checkpoint-list');
    if (cpList) {
      ctx.preserveFocus(cpList, function () {
        cpList.innerHTML = selected.checkpoints.slice(0, 3).map(function (cp) {
          return (
            '<div class="agent-checkpoint-row">' +
              '<span class="agent-checkpoint-label" title="' + ctx.escapeHtml(cp.id + ' · ' + cp.label + ' · ' + cp.age) + '">' +
                ctx.escapeHtml(cp.id + ' · ' + cp.label + ' · ' + cp.age) +
              '</span>' +
              '<button type="button" class="btn btn-xs" data-agent-rollback="' + ctx.escapeHtml(cp.id) + '" title="Roll back run to checkpoint">Rollback</button>' +
            '</div>'
          );
        }).join('');

        cpList.querySelectorAll('[data-agent-rollback]').forEach(function (btn) {
          btn.addEventListener('click', function () {
            var cpId = btn.getAttribute('data-agent-rollback');
            var cp = selected.checkpoints.find(function (c) { return c.id === cpId; });
            if (!cp) return;
            selected.ops = cp.ops;
            var rbFiles = Array.isArray(selected.files) ? selected.files : [];
            ctx.appendCliLog(
              '$ ord agent rollback ' + cp.id + ' --run ' + selected.prefix + ' --yes --json',
              global.OrdCliEnvelope.buildAgentRollback({
                dry_run: false, run_id: selected.run_id, to_start: false, checkpoint: cp.id,
                op_id: 'op_rollback_' + selected.prefix + '_' + cp.id,
                target_op_id: 'op_' + selected.prefix + '_' + cp.id,
                view_id: 'view_' + selected.prefix + '_' + cp.id,
                checkout: { written: rbFiles.filter(function (f) { return f.kind !== 'deleted'; }).length, removed: rbFiles.filter(function (f) { return f.kind === 'deleted'; }).length }
              })
            );
            var msg = 'Rolled back run ' + selected.prefix + ' to checkpoint ' + cp.id + ' (' + cp.ops + ' ops).';
            var fb = document.getElementById('agent-action-feedback');
            if (fb) fb.textContent = msg;
            ctx.announceStatus(msg);
            ctx.renderAgentGuardrails();
          });
        });
      }, {
        getKey: function (el) { return el && el.getAttribute ? el.getAttribute('data-agent-rollback') : null; }
      });
    }

    if (mode !== 'review' && mode !== 'watch' && mode !== 'compare') {
      return false;
    }

    var labelEl = document.getElementById('agent-pane-label');
    var cmdEl = document.getElementById('agent-pane-cmd');
    var bodyEl = document.getElementById('agent-pane-body');

    if (mode === 'compare') {
      var headingEl = document.getElementById('agent-detail-heading');
      if (compared.length < 2) {
        if (labelEl) labelEl.textContent = 'COMPARE RUNS';
        if (cmdEl) cmdEl.textContent = 'ord agent compare run-a run-b --stat --patch --json';
        bodyEl.innerHTML = '<div class="notice-bar">Select two or more runs using the checkboxes in the left Agent Runs rail to compare changes and promote a winner.</div>';
        return true;
      }

      var prefixes = compared.map(function (r) { return r.prefix; });
      if (headingEl) headingEl.textContent = 'Compare ' + prefixes.join(' vs ');
      if (labelEl) labelEl.textContent = 'COMPARE RUNS';
      if (cmdEl) cmdEl.textContent = 'ord agent compare ' + prefixes.join(' ') + ' --stat --patch --json';

      var analysis = buildCompareAnalysis(compared);
      var baseRun = compared[0];
      var otherRuns = compared.slice(1);
      var activeRight = otherRuns.find(function (r) { return r.prefix === state.agentCompareRightRun; }) || otherRuns[0];
      state.agentCompareRightRun = activeRight.prefix;

      var overlapBadgeCls = analysis.shared.length > 0 ? 'badge badge-warn' : 'badge badge-ok';
      var overlapBadgeText = analysis.shared.length + (analysis.shared.length === 1 ? ' overlapping path' : ' overlapping paths');

      var pairTabsHtml = otherRuns.length > 1
        ? '<div class="agent-compare-pair-tabs" role="group" aria-label="Pairwise diff tabs">' +
            otherRuns.map(function (other) {
              var isOn = other.prefix === activeRight.prefix;
              return '<button type="button" class="btn btn-xs' + (isOn ? ' btn-primary' : '') + '" data-compare-pair-right="' + ctx.escapeHtml(other.prefix) + '" aria-pressed="' + String(isOn) + '">' +
                ctx.escapeHtml(baseRun.prefix + ' vs ' + other.prefix) + '</button>';
            }).join('') +
          '</div>'
        : '';

      ctx.preserveFocus(bodyEl, function () {
        bodyEl.innerHTML =
          '<div class="agent-compare-overlap">' +
            '<div class="agent-compare-overlap-head">' +
              '<h4 class="section-label">CHANGED PATHS &amp; OVERLAP</h4>' +
              '<span class="' + overlapBadgeCls + '" id="agent-compare-overlap-badge">' + ctx.escapeHtml(overlapBadgeText) + '</span>' +
            '</div>' +
            '<table class="agent-compare-table"><tbody>' +
              analysis.rows.map(function (row) {
                var runAttr = row.runs.length > 1
                  ? 'shared (' + row.runs.join(', ') + ')'
                  : 'in ' + row.runs[0];
                return '<tr>' +
                  '<td>' + ctx.escapeHtml(row.path) + '</td>' +
                  '<td class="agent-compare-stat-cell">' +
                    '<span class="agent-compare-add">+' + row.added + '</span>' +
                    '<span class="agent-compare-del">-' + row.removed + '</span>' +
                    '<span class="agent-compare-run-tag">' + ctx.escapeHtml(runAttr) + '</span>' +
                  '</td>' +
                '</tr>';
              }).join('') +
            '</tbody></table>' +
          '</div>' +
          pairTabsHtml +
          '<div class="agent-compare-diff-grid">' +
            '<div class="agent-compare-diff-panel">' +
              '<div class="agent-compare-diff-head">' +
                '<strong>' + ctx.escapeHtml(baseRun.prefix) + '</strong>' +
                '<span class="text-muted">' + ctx.escapeHtml((baseRun.files[0] && baseRun.files[0].path) || '') + '</span>' +
              '</div>' +
              '<div class="unified-diff-box" tabindex="0" role="region" aria-label="Diff for run ' + ctx.escapeHtml(baseRun.prefix) + '">' +
                renderDiffLinesHtml(baseRun.diff, ctx.escapeHtml) +
              '</div>' +
            '</div>' +
            '<div class="agent-compare-diff-panel">' +
              '<div class="agent-compare-diff-head">' +
                '<strong>' + ctx.escapeHtml(activeRight.prefix) + '</strong>' +
                '<span class="text-muted">' + ctx.escapeHtml((activeRight.files[0] && activeRight.files[0].path) || '') + '</span>' +
              '</div>' +
              '<div class="unified-diff-box" tabindex="0" role="region" aria-label="Diff for run ' + ctx.escapeHtml(activeRight.prefix) + '">' +
                renderDiffLinesHtml(activeRight.diff, ctx.escapeHtml) +
              '</div>' +
            '</div>' +
          '</div>';

        bodyEl.querySelectorAll('[data-compare-pair-right]').forEach(function (tabBtn) {
          tabBtn.addEventListener('click', function () {
            state.agentCompareRightRun = tabBtn.getAttribute('data-compare-pair-right');
            ctx.announceStatus('Switched pairwise diff to ' + baseRun.prefix + ' vs ' + state.agentCompareRightRun + '.');
            ctx.renderAgentGuardrails();
          });
        });
      }, {
        getKey: function (el) { return el && el.getAttribute ? el.getAttribute('data-compare-pair-right') : null; }
      });
      return true;
    }

    if (mode === 'review') {
      var hunk = selected.hunkDecisions[0];
      var keptCount = selected.hunkDecisions.filter(function (h) { return h.decision !== 'drop'; }).length;
      if (labelEl) labelEl.textContent = 'REVIEW HUNKS' + (state.agentScopeFilter ? ' \u00b7 ' + state.agentScopeFilter : '');
      if (cmdEl) cmdEl.textContent = 'ord agent review ' + selected.prefix + ' --dry-run --json';
      ctx.preserveFocus(bodyEl, function () {
        bodyEl.innerHTML =
          '<div class="agent-hunk-card' + (hunk.decision === 'drop' ? ' is-dropped' : '') + '">' +
            '<div class="agent-hunk-triage-bar">' +
              '<div class="agent-hunk-triage-actions" role="group" aria-label="Hunk review actions">' +
                '<button type="button" class="btn btn-sm btn-primary" id="agent-hunk-promote-btn">Promote Hunk</button>' +
                '<button type="button" class="btn btn-sm' + (hunk.decision === 'keep' ? ' is-active' : '') + '" id="agent-hunk-keep-btn" aria-pressed="' + String(hunk.decision === 'keep') + '">Keep</button>' +
                '<button type="button" class="btn btn-sm' + (hunk.decision === 'drop' ? ' is-active' : '') + '" id="agent-hunk-drop-btn" aria-pressed="' + String(hunk.decision === 'drop') + '">Drop</button>' +
              '</div>' +
              '<span class="agent-hunk-status-text" id="agent-hunk-summary-text">' +
                keptCount + ' of ' + selected.hunkDecisions.length + ' hunk selected for save' +
              '</span>' +
            '</div>' +
            '<div class="unified-diff-box" tabindex="0" role="region" aria-label="Agent review diff hunk">' +
              renderDiffLinesHtml(selected.diff, ctx.escapeHtml) +
            '</div>' +
          '</div>';

        var promoteBtn = document.getElementById('agent-hunk-promote-btn');
        var keepBtn = document.getElementById('agent-hunk-keep-btn');
        var dropBtn = document.getElementById('agent-hunk-drop-btn');
        if (promoteBtn) {
          promoteBtn.addEventListener('click', function () {
            hunk.decision = 'promoted';
            selected.ops = (selected.ops || 0) + 1;
            ctx.appendCliLog(
              '$ ord agent review ' + selected.prefix + ' --save -m "promote reviewed hunks"',
              'reviewed run ' + selected.prefix + ': kept ' + keptCount + ' hunk(s) and saved revision (interactive terminal)'
            );
            var msg = 'Promoted ' + keptCount + ' hunk from ' + selected.prefix + '.';
            var fb = document.getElementById('agent-action-feedback');
            if (fb) fb.textContent = msg;
            ctx.announceStatus(msg);
            ctx.renderAgentGuardrails();
          });
        }
        if (keepBtn) {
          keepBtn.addEventListener('click', function () {
            hunk.decision = 'keep';
            ctx.appendCliLog(
              '$ ord agent review ' + selected.prefix + ' --dry-run --json',
              global.OrdCliEnvelope.buildAgentReview(buildReviewDryRunInput(selected))
            );
            var fb = document.getElementById('agent-action-feedback');
            if (fb) fb.textContent = 'Marked hunk in ' + hunk.path + ' to keep for save.';
            ctx.announceStatus('Marked hunk in ' + hunk.path + ' to keep.');
            ctx.renderAgentGuardrails();
          });
        }
        if (dropBtn) {
          dropBtn.addEventListener('click', function () {
            hunk.decision = 'drop';
            ctx.appendCliLog(
              '$ ord agent review ' + selected.prefix + ' --exclude ' + hunk.path + ' --dry-run --json',
              global.OrdCliEnvelope.buildAgentReview(buildReviewDryRunInput(selected, [hunk.path]))
            );
            var fb = document.getElementById('agent-action-feedback');
            if (fb) fb.textContent = 'Dropped hunk in ' + hunk.path + ' from save promotion.';
            ctx.announceStatus('Dropped hunk in ' + hunk.path + '.');
            ctx.renderAgentGuardrails();
          });
        }
      }, {
        getKey: function (el) { return el ? el.id : null; }
      });
      return true;
    }

    if (mode === 'watch') {
      if (labelEl) labelEl.textContent = 'WATCH STREAM';
      if (cmdEl) cmdEl.textContent = 'ord agent watch --stat --json';
      ctx.preserveFocus(bodyEl, function () {
        bodyEl.innerHTML =
          '<div class="agent-watch-stream" role="region" aria-label="Live agent watch stream" tabindex="0">' +
            selected.watchEvents.map(function (ev) {
              return (
                '<div class="agent-watch-event">' +
                  '<span class="mono"><strong>' + ctx.escapeHtml(ev.op) + '</strong> ' + ctx.escapeHtml(ev.detail) + '</span>' +
                  '<span class="code-chip">' + ctx.escapeHtml(ev.ts) + '</span>' +
                '</div>'
              );
            }).join('') +
          '</div>';
      });
      return true;
    }

    return false;
  }

  function ensureCompareRuns(state, ag) {
    if (!Array.isArray(state.agentCompareRuns)) {
      state.agentCompareRuns = (ag && Array.isArray(ag.runs) ? ag.runs : [])
        .filter(function (r) { return r.status === 'ended' || r.status === 'closed'; })
        .slice(0, 2)
        .map(function (r) { return r.prefix; });
    }
    return state.agentCompareRuns;
  }

  function wireCompareChecks(listEl, state, announceStatus, renderAgentGuardrails) {
    listEl.querySelectorAll('[data-agent-compare-check]').forEach(function (cb) {
      cb.addEventListener('change', function () {
        var prefix = cb.getAttribute('data-agent-compare-check');
        var idx = state.agentCompareRuns.indexOf(prefix);
        if (cb.checked && idx === -1) state.agentCompareRuns.push(prefix);
        else if (!cb.checked && idx !== -1) state.agentCompareRuns.splice(idx, 1);
        announceStatus(
          (cb.checked ? 'Selected ' : 'Deselected ') +
            prefix +
            ' for comparison (' +
            state.agentCompareRuns.length +
            ' selected).'
        );
        renderAgentGuardrails();
      });
    });
  }

  global.OrdAgentControls = {
    renderExtensions: renderExtensions,
    ensureCompareRuns: ensureCompareRuns,
    wireCompareChecks: wireCompareChecks
  };
})(window);
