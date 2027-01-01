/* Declarative OrdCommandRouter adapters for Agent Guardrails (`ord agent`)
 * and Op Diff & Evolog (`ord op`, `ord evolog`, `ord redo`).
 * Loaded immediately before view-agent-ops.js.
 */
(function () {
  'use strict';

  function readFlag(args, flagNames) {
    var list = Array.isArray(args) ? args : [];
    for (var i = 0; i < list.length; i += 1) {
      var tok = list[i];
      for (var j = 0; j < flagNames.length; j += 1) {
        var f = flagNames[j];
        if (tok === f && i + 1 < list.length) return list[i + 1];
        if (tok.indexOf(f + '=') === 0) return tok.slice(f.length + 1);
      }
    }
    return null;
  }

  function firstPositional(args, valueFlags) {
    var list = Array.isArray(args) ? args : [];
    var skipSet = valueFlags || {};
    for (var i = 0; i < list.length; i += 1) {
      var tok = list[i];
      if (skipSet[tok]) {
        i += 1;
        continue;
      }
      if (tok.charAt(0) === '-') continue;
      return tok;
    }
    return null;
  }

  function findAgentRun(state, ag, token) {
    if (!ag || !Array.isArray(ag.runs) || ag.runs.length === 0) return null;
    if (!token) {
      return (
        ag.runs.find(function (r) { return r.prefix === state.selectedAgentRun; }) ||
        ag.runs[0]
      );
    }
    var lower = String(token).toLowerCase();
    return (
      ag.runs.find(function (r) {
        return (
          r.prefix.toLowerCase() === lower ||
          r.run_id.toLowerCase().indexOf(lower) === 0 ||
          r.workload.toLowerCase().indexOf(lower) !== -1
        );
      }) || null
    );
  }

  function register(ctx) {
    if (!window.OrdCommandRouter || typeof window.OrdCommandRouter.registerAdapter !== 'function') return;

    var getState = ctx.getState;
    var cliEnvelope = ctx.cliEnvelope;
    var renderAgentGuardrails = ctx.renderAgentGuardrails;
    var renderOpDiffEvolog = ctx.renderOpDiffEvolog;

    function executeAgentAdapter(parsed) {
      var state = getState();
      var ag = state.data && state.data.agentGuardrails;
      if (!ag) {
        return { output: 'error: agent guardrails fixture unavailable.', exitCode: 1, isError: true };
      }
      var args = parsed.args || [];
      var sub = args[0] && args[0].charAt(0) !== '-' ? String(args[0]).toLowerCase() : null;
      var rest = sub ? args.slice(1) : args.slice();
      var feedbackEl = document.getElementById('agent-action-feedback');

      if (!sub) {
        var bareRun = findAgentRun(state, ag, null);
        if (bareRun) {
          state.selectedAgentRun = bareRun.prefix;
        }
        var isolated = rest.indexOf('--isolated') !== -1 || Boolean(bareRun && bareRun.isolated);
        renderAgentGuardrails();
        return {
          output: window.OrdCliEnvelope.buildAgent(Object.assign({}, bareRun || {}, { isolated: isolated })),
          exitCode: 0,
          announcement: 'ord agent exited 0' + (bareRun ? ' for ' + bareRun.prefix + '.' : '.')
        };
      }

      if (sub === 'list') {
        var statusFilter = readFlag(rest, ['--status']);
        if (statusFilter && ['all', 'active', 'ended', 'closed', 'dead'].indexOf(statusFilter) !== -1) {
          state.agentStatusFilter = statusFilter;
        }
        var runs =
          state.agentStatusFilter === 'all'
            ? ag.runs
            : ag.runs.filter(function (r) { return r.status === state.agentStatusFilter; });
        renderAgentGuardrails();
        var listOut = window.OrdCliEnvelope.buildAgentList({ runs: runs });
        return {
          output: listOut,
          exitCode: 0,
          announcement: 'ord agent list exited 0 (' + runs.length + ' runs).'
        };
      }

      if (sub === 'show') {
        var targetTok = firstPositional(rest, { '--profile': true, '--status': true });
        var run = findAgentRun(state, ag, targetTok);
        if (!run && targetTok) {
          var missMsg = 'error: no agent run matched "' + targetTok + '".';
          return { output: missMsg, exitCode: 1, announcement: missMsg, isError: true };
        }
        if (run) {
          state.agentStatusFilter = 'all';
          state.selectedAgentRun = run.prefix;
          if (feedbackEl) feedbackEl.textContent = 'Inspected agent run ' + run.prefix + ' (' + run.workload + ').';
          renderAgentGuardrails();
        }
        var showStat = rest.indexOf('--stat') !== -1;
        var showPatch = rest.indexOf('--patch') !== -1;
        return {
          output: window.OrdCliEnvelope.buildAgentShow(
            Object.assign({}, run, { include_stat: showStat, include_patch: showPatch })
          ),
          exitCode: 0,
          announcement: 'ord agent show exited 0 for ' + run.prefix + ' (' + run.workload + ').'
        };
      }

      if (sub === 'diff') {
        var diffTok = firstPositional(rest, { '--profile': true });
        var diffRun = findAgentRun(state, ag, diffTok);
        if (!diffRun && diffTok) {
          var diffMiss = 'error: no agent run matched "' + diffTok + '".';
          return { output: diffMiss, exitCode: 1, announcement: diffMiss, isError: true };
        }
        state.agentStatusFilter = 'all';
        state.selectedAgentRun = diffRun.prefix;
        var diffStat = rest.indexOf('--stat') !== -1;
        state.agentPaneMode = diffStat ? 'stat' : 'diff';
        if (feedbackEl) feedbackEl.textContent = 'Loaded ' + (state.agentPaneMode === 'stat' ? 'file stat' : 'unified diff') + ' for ' + diffRun.prefix + '.';
        renderAgentGuardrails();
        return {
          output: window.OrdCliEnvelope.buildAgentDiff(Object.assign({}, diffRun, { stat: diffStat })),
          exitCode: 0,
          announcement: 'ord agent diff exited 0 for ' + diffRun.prefix + '.'
        };
      }

      if (sub === 'policy') {
        var reqProfile = readFlag(rest, ['--profile']);
        if (reqProfile && ag.policies[reqProfile]) {
          state.selectedAgentProfile = reqProfile;
        }
        var policy = ag.policies[state.selectedAgentProfile] || ag.policies.default;
        renderAgentGuardrails();
        return {
          output: window.OrdCliEnvelope.buildAgentPolicy(policy),
          exitCode: 0,
          announcement: 'ord agent policy exited 0 for profile ' + state.selectedAgentProfile + '.'
        };
      }

      if (sub === 'close') {
        var closeTok = firstPositional(rest, {});
        var closeRun = findAgentRun(state, ag, closeTok);
        if (!closeRun) {
          var closeMiss = 'error: no agent run matched "' + (closeTok || '') + '".';
          return { output: closeMiss, exitCode: 1, announcement: closeMiss, isError: true };
        }
        state.agentStatusFilter = 'all';
        state.selectedAgentRun = closeRun.prefix;
        closeRun.status = 'closed';
        closeRun.ended_at = closeRun.ended_at || '2026-12-23T16:00:00Z';
        var closeMsg = 'Closed run ' + closeRun.prefix + ' via Device-signed RUN_CLOSED operation.';
        if (feedbackEl) feedbackEl.textContent = closeMsg;
        renderAgentGuardrails();
        return {
          output: window.OrdCliEnvelope.buildAgentClose({ closed: [{ run_id: closeRun.run_id }] }),
          exitCode: 0,
          announcement: closeMsg
        };
      }

      var unknownMsg = "unknown agent subcommand '" + sub + "'";
      return {
        output: window.OrdCliEnvelope.cliErrorEnvelope(
          'agent ' + sub,
          'unknown_subcommand',
          unknownMsg,
          "Try 'ord agent list', 'ord agent show', 'ord agent diff', 'ord agent policy', or 'ord agent close'."
        ),
        exitCode: 2,
        announcement: 'error: ' + unknownMsg,
        isError: true
      };
    }

    function executeOpEvologRedoAdapter(parsed) {
      var state = getState();
      var data = state.data && state.data.opDiffEvolog;
      if (!data) {
        return { output: 'error: operation diff fixture unavailable.', exitCode: 1, isError: true };
      }
      var args = parsed.args || [];
      var feedbackEl = document.getElementById('opdiff-feedback');

      if (parsed.verb === 'redo') {
        var redo = data.redoResult;
        var exists = data.operations.some(function (op) { return op.op_id === redo.new_op_id; });
        if (!exists) {
          data.operations.unshift({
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
        if (feedbackEl) feedbackEl.textContent = redoMsg;
        renderOpDiffEvolog();
        return {
          output: cliEnvelope('redo', redo),
          exitCode: 0,
          announcement: redoMsg
        };
      }

      if (parsed.verb === 'evolog') {
        var reqRev = readFlag(args, ['-r', '--revision']) || firstPositional(args, { '-r': true, '--revision': true });
        if (reqRev && data.evologByRev[reqRev]) {
          state.selectedEvologRev = reqRev;
        }
        var evoKeys = Object.keys(data.evologByRev);
        var evo = data.evologByRev[state.selectedEvologRev] || data.evologByRev['@'] || data.evologByRev[evoKeys[0]];
        if (feedbackEl) feedbackEl.textContent = 'Loaded evolution log for ' + state.selectedEvologRev + '.';
        renderOpDiffEvolog();
        return {
          output: cliEnvelope('evolog', evo),
          exitCode: 0,
          announcement: 'ord evolog exited 0 for ' + state.selectedEvologRev + '.'
        };
      }

      var sub = args[0] && args[0].charAt(0) !== '-' ? String(args[0]).toLowerCase() : 'log';
      var rest = args[0] && args[0].charAt(0) !== '-' ? args.slice(1) : args.slice();

      if (sub === 'show') {
        var opTok = firstPositional(rest, {});
        var matchedOp =
          (opTok &&
            data.operations.find(function (op) {
              return op.op_id === opTok || op.op_id.indexOf(opTok) === 0;
            })) ||
          data.operations.find(function (op) { return op.op_id === state.selectedOpLogId; }) ||
          data.operations[0];
        if (!matchedOp) {
          var noOpMsg = 'error: no operation matched "' + (opTok || '') + '".';
          return { output: noOpMsg, exitCode: 1, announcement: noOpMsg, isError: true };
        }
        state.selectedOpLogId = matchedOp.op_id;
        if (feedbackEl) feedbackEl.textContent = 'Focused operation ' + matchedOp.op_id + '.';
        renderOpDiffEvolog();
        var opShowStat = rest.indexOf('--stat') !== -1;
        var opShowPatch = rest.indexOf('--patch') !== -1;
        return {
          output: window.OrdCliEnvelope.buildOpShow(
            Object.assign({}, matchedOp, { include_stat: opShowStat, include_patch: opShowPatch })
          ),
          exitCode: 0,
          announcement: 'ord op show exited 0 for ' + matchedOp.op_id + '.'
        };
      }

      if (sub === 'diff') {
        var fromOp = readFlag(rest, ['--from']);
        var toOp = readFlag(rest, ['--to']);
        var diffKeys = Object.keys(data.diffs);
        var matchedRange = null;
        if (fromOp && toOp) {
          var fwdKey = fromOp + '..' + toOp;
          var revKey = toOp + '..' + fromOp;
          if (data.diffs[fwdKey]) {
            matchedRange = fwdKey;
            state.opDiffReversed = false;
          } else if (data.diffs[revKey]) {
            matchedRange = revKey;
            state.opDiffReversed = true;
          }
        }
        if (matchedRange) state.selectedOpDiffRange = matchedRange;
        var diff = data.diffs[state.selectedOpDiffRange] || data.diffs[diffKeys[0]];
        renderOpDiffEvolog();
        return {
          output: cliEnvelope('op diff', diff),
          exitCode: 0,
          announcement: 'ord op diff exited 0 (' + diff.from + ' -> ' + diff.to + ').'
        };
      }

      renderOpDiffEvolog();
      return {
        output: window.OrdCliEnvelope.buildOpLog({ operations: data.operations }),
        exitCode: 0,
        announcement: 'ord op log exited 0 (' + data.operations.length + ' operations).'
      };
    }

    window.OrdCommandRouter.registerAdapter('agent-guardrails', {
      label: 'Agent Guardrails',
      view: 'agent-guardrails',
      verbs: ['agent'],
      help: [
        'ord agent list | ord agent show dc1b867b --stat --json | ord agent diff dc1b867b --json | ord agent policy --json | ord agent close dc1b867b'
      ],
      suggestions: [
        { cmd: 'ord agent list', label: 'Agent Guardrails', view: 'agent-guardrails' },
        { cmd: 'ord agent show dc1b867b --stat --json', label: 'Agent Guardrails', view: 'agent-guardrails' },
        { cmd: 'ord agent diff dc1b867b --stat --json', label: 'Agent Guardrails', view: 'agent-guardrails' },
        { cmd: 'ord agent policy --json', label: 'Agent Guardrails', view: 'agent-guardrails' }
      ],
      execute: executeAgentAdapter
    });

    window.OrdCommandRouter.registerAdapter('op-diff-evolog', {
      label: 'Op Diff & Evolog',
      view: 'op-diff-evolog',
      verbs: ['op', 'evolog', 'redo'],
      help: [
        'ord op log --json | ord op show op_91f4c2 --stat --json | ord op diff --from op_91f1d0 --to op_91f4c2 --stat',
        'ord evolog -r @ --stat --json | ord redo --json'
      ],
      suggestions: [
        { cmd: 'ord op log --json', label: 'Op Diff & Evolog', view: 'op-diff-evolog' },
        { cmd: 'ord op diff --from op_91f1d0 --to op_91f4c2 --stat', label: 'Op Diff & Evolog', view: 'op-diff-evolog' },
        { cmd: 'ord evolog -r @ --stat --json', label: 'Op Diff & Evolog', view: 'op-diff-evolog' },
        { cmd: 'ord redo --json', label: 'Op Diff & Evolog', view: 'op-diff-evolog' }
      ],
      execute: executeOpEvologRedoAdapter
    });
  }

  window.OrdAgentOpsCli = { register: register };
})();
