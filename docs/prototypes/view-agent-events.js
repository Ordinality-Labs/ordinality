/* Lazy-loaded event wiring and helpers for View 6 (Agent Guardrails) and View 7 (Op Diff & Evolog).
 * Bundled into the `view-agent-ops` chunk and invoked once by ensureAgentOpsViews() in app.js.
 */
(function (global) {
  'use strict';

  function globMatchesPath(pattern, filePath) {
    var pat = String(pattern || '').trim();
    var target = String(filePath || '').trim();
    if (!pat || !target) return false;
    if (pat === target) return true;
    if (pat.endsWith('/**')) {
      var prefix = pat.slice(0, -3);
      return target === prefix || target.indexOf(prefix + '/') === 0;
    }
    var escaped = pat
      .replace(/[.+^${}()|[\]\\]/g, '\\$&')
      .replace(/\*\*/g, '.*')
      .replace(/\*/g, '[^/]*');
    return new RegExp('^' + escaped + '$').test(target);
  }

  var bound = false;

  function bindEvents(ctx) {
    if (bound) return;
    bound = true;

    var getState = ctx.getState;
    var announceStatus = ctx.announceStatus;
    var appendCliLog = ctx.appendCliLog;
    var cliEnvelope = ctx.cliEnvelope;
    var renderAgentGuardrails = ctx.renderAgentGuardrails;
    var renderOpDiffEvolog = ctx.renderOpDiffEvolog;

    /* View 6: Agent Guardrails Events */
    document.querySelectorAll('#agent-status-filters .status-chip-btn').forEach(function (btn) {
      btn.addEventListener('click', function () {
        var state = getState();
        state.agentStatusFilter = btn.getAttribute('data-run-status');
        var flag =
          state.agentStatusFilter === 'all' ? '' : ' --status ' + state.agentStatusFilter;
        var matching =
          state.agentStatusFilter === 'all'
            ? state.data.agentGuardrails.runs
            : state.data.agentGuardrails.runs.filter(function (r) {
                return r.status === state.agentStatusFilter;
              });
        appendCliLog(
          '$ ord agent list' + flag + ' --json',
          cliEnvelope('agent list', {
            status_filter: state.agentStatusFilter,
            runs: matching.map(function (r) {
              return { prefix: r.prefix, status: r.status, workload: r.workload, ops: r.ops };
            })
          })
        );
        var filterLabel = (btn.textContent || state.agentStatusFilter || '').trim();
        announceStatus(
          'Showing ' +
            matching.length +
            (matching.length === 1 ? ' run' : ' runs') +
            ' for ' +
            filterLabel +
            ' filter.'
        );
        renderAgentGuardrails();
      });
    });

    var diffBtn = document.getElementById('agent-mode-diff-btn');
    if (diffBtn) {
      diffBtn.addEventListener('click', function () {
        var state = getState();
        state.agentPaneMode = 'diff';
        var run = state.data.agentGuardrails.runs.find(function (r) {
          return r.prefix === state.selectedAgentRun;
        });
        if (run) {
          appendCliLog(
            '$ ord agent diff ' + run.prefix + ' --json',
            cliEnvelope('agent diff', { run_id: run.run_id, files: run.files.length })
          );
        }
        announceStatus(
          run ? 'Showing Unified Diff for ' + run.prefix + '.' : 'Showing Unified Diff.'
        );
        renderAgentGuardrails();
      });
    }

    var statBtn = document.getElementById('agent-mode-stat-btn');
    if (statBtn) {
      statBtn.addEventListener('click', function () {
        var state = getState();
        state.agentPaneMode = 'stat';
        var run = state.data.agentGuardrails.runs.find(function (r) {
          return r.prefix === state.selectedAgentRun;
        });
        if (run) {
          appendCliLog(
            '$ ord agent diff ' + run.prefix + ' --stat --json',
            cliEnvelope('agent diff', { run_id: run.run_id, stat: run.files })
          );
        }
        announceStatus(
          run ? 'Showing File Stat for ' + run.prefix + '.' : 'Showing File Stat.'
        );
        renderAgentGuardrails();
      });
    }

    var profileSel = document.getElementById('agent-profile-select');
    if (profileSel) {
      profileSel.addEventListener('change', function (e) {
        var state = getState();
        state.selectedAgentProfile = e.target.value;
        var policy =
          state.data.agentGuardrails.policies[state.selectedAgentProfile] ||
          state.data.agentGuardrails.policies.default;
        var flag =
          state.selectedAgentProfile === 'default' ? '' : ' --profile ' + state.selectedAgentProfile;
        appendCliLog('$ ord agent policy' + flag + ' --json', cliEnvelope('agent policy', policy));
        var profileLabel =
          state.selectedAgentProfile === 'default' ? 'default' : state.selectedAgentProfile;
        announceStatus('Loaded ' + profileLabel + ' guardrail profile (' + policy.name + ').');
        renderAgentGuardrails();
      });
    }

    var closeDeadBtn = document.getElementById('agent-close-dead-btn');
    if (closeDeadBtn) {
      closeDeadBtn.addEventListener('click', function () {
        var state = getState();
        var run = state.data.agentGuardrails.runs.find(function (r) {
          return r.prefix === state.selectedAgentRun;
        });
        if (!run || run.status !== 'dead') return;
        run.status = 'closed';
        run.ended_at = '2026-12-23T16:00:00Z';
        var closeMsg =
          'Closed dead run ' + run.prefix + ' via Device-signed RUN_CLOSED operation.';
        document.getElementById('agent-action-feedback').textContent = closeMsg;
        announceStatus(closeMsg);
        appendCliLog(
          '$ ord agent close ' + run.prefix + ' --json',
          cliEnvelope('agent close', {
            closed_runs: [run.run_id],
            status: 'closed'
          })
        );
        renderAgentGuardrails();
      });
    }

    /* View 7: Op Diff & Evolog Events */
    var opRangeSel = document.getElementById('opdiff-range-select');
    if (opRangeSel) {
      opRangeSel.addEventListener('change', function (e) {
        var state = getState();
        state.selectedOpDiffRange = e.target.value;
        var diff = state.data.opDiffEvolog.diffs[state.selectedOpDiffRange];
        if (diff) {
          appendCliLog(
            '$ ord op diff --from ' + diff.from + ' --to ' + diff.to + ' --stat --json',
            cliEnvelope('op diff', diff)
          );
          var branchCount = diff.branches ? diff.branches.length : 0;
          var pathCount = diff.stat ? diff.stat.length : 0;
          announceStatus(
            'Loaded operation diff ' +
              diff.from +
              ' to ' +
              diff.to +
              ' (' +
              branchCount +
              (branchCount === 1 ? ' branch delta, ' : ' branch deltas, ') +
              pathCount +
              (pathCount === 1 ? ' changed path).' : ' changed paths).')
          );
        }
        renderOpDiffEvolog();
      });
    }

    var opRedoBtn = document.getElementById('opdiff-redo-btn');
    if (opRedoBtn) {
      opRedoBtn.addEventListener('click', function () {
        var state = getState();
        var redo = state.data.opDiffEvolog.redoResult;
        var exists = state.data.opDiffEvolog.operations.some(function (op) {
          return op.op_id === redo.new_op_id;
        });
        if (!exists) {
          state.data.opDiffEvolog.operations.unshift({
            op_id: redo.new_op_id,
            op_type: 'redo',
            timestamp: '2026-12-23T16:02:00Z',
            signer: 'human-local-4092',
            working_copy: redo.restored_working_copy,
            description: 'redo ' + redo.redone_op
          });
        }
        state.selectedOpLogId = redo.new_op_id;
        var redoMsg = 'Redone ' + redo.redone_op + ' as ' + redo.new_op_id + '.';
        document.getElementById('opdiff-feedback').textContent = redoMsg;
        announceStatus(redoMsg);
        appendCliLog('$ ord redo --json', cliEnvelope('redo', redo));
        renderOpDiffEvolog();
      });
    }

    var evoRevSel = document.getElementById('evolog-rev-select');
    if (evoRevSel) {
      evoRevSel.addEventListener('change', function (e) {
        var state = getState();
        state.selectedEvologRev = e.target.value;
        state.opDiffMode = 'op-diff';
        state.evologSnapRev = '';
        state.evologCompareRev = '';
        state.focusedEvologRev = '';
        var evo = state.data.opDiffEvolog.evologByRev[state.selectedEvologRev];
        if (evo) {
          appendCliLog(
            '$ ord evolog -r ' + state.selectedEvologRev + ' --stat --json',
            cliEnvelope('evolog', evo)
          );
          var snapCount = evo.entries ? evo.entries.length : 0;
          announceStatus(
            'Loaded evolution log for ' +
              state.selectedEvologRev +
              ' (' +
              snapCount +
              (snapCount === 1 ? ' predecessor snapshot).' : ' predecessor snapshots).')
          );
        }
        if (global.OrdShellBus && typeof global.OrdShellBus.saveStateSnapshot === 'function') {
          global.OrdShellBus.saveStateSnapshot(state.repoId, state.activeWorkspaceName || 'default', state);
        }
        renderOpDiffEvolog();
      });
    }
  }

  global.OrdAgentOpsEvents = {
    globMatchesPath: globMatchesPath,
    bindEvents: bindEvents
  };
})(window);
