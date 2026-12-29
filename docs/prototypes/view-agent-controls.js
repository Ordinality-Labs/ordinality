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
        { id: 'cp_02', label: run.message ? run.message.slice(0, 22) : 'token leeway helper', age: '1m ago', ops: run.ops },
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

  function mountStaticControls(ctx) {
    var modeGroup = document.querySelector('#view-agent-guardrails .card-header .inline-controls');
    if (modeGroup && !document.getElementById('agent-mode-review-btn')) {
      modeGroup.classList.add('agent-mode-group');
      modeGroup.setAttribute('role', 'group');
      modeGroup.setAttribute('aria-label', 'Agent run view mode');
      var reviewBtn = document.createElement('button');
      reviewBtn.type = 'button';
      reviewBtn.className = 'btn btn-sm';
      reviewBtn.id = 'agent-mode-review-btn';
      reviewBtn.setAttribute('data-agent-pane', 'review');
      reviewBtn.setAttribute('aria-pressed', 'false');
      reviewBtn.textContent = 'Review Hunks';

      var watchBtn = document.createElement('button');
      watchBtn.type = 'button';
      watchBtn.className = 'btn btn-sm';
      watchBtn.id = 'agent-mode-watch-btn';
      watchBtn.setAttribute('data-agent-pane', 'watch');
      watchBtn.setAttribute('aria-pressed', 'false');
      watchBtn.textContent = 'Watch Stream';

      modeGroup.appendChild(reviewBtn);
      modeGroup.appendChild(watchBtn);

      reviewBtn.addEventListener('click', function () {
        var st = ctx.getState();
        st.agentPaneMode = 'review';
        var run = findSelectedRun(st);
        if (run) {
          ctx.appendCliLog(
            '$ ord agent review ' + run.prefix + ' --json',
            ctx.cliEnvelope('agent review', { run_id: run.run_id, prefix: run.prefix, hunks: run.files ? run.files.length : 1 })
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
          ctx.appendCliLog(
            '$ ord agent watch --stat --json',
            ctx.cliEnvelope('agent watch', { run_id: run.run_id, prefix: run.prefix, streaming: true, events: run.watchEvents.length })
          );
          ctx.announceStatus('Opened Watch Stream for ' + run.prefix + '.');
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
        ctx.appendCliLog(
          '$ ord agent watch --stat --json',
          ctx.cliEnvelope('agent watch', { run_id: run.run_id, streaming: run.watchActive, events: run.watchEvents.length })
        );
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
          '$ ord agent checkpoint ' + run.prefix + ' -m "' + label + '" --json',
          ctx.cliEnvelope('agent checkpoint', { run_id: run.run_id, checkpoint: cpId, message: label, ops: run.ops })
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

  function renderDiffLinesHtml(lines, escapeHtml) {
    return (lines || []).map(function (line) {
      var cls = 'udiff-line';
      if (line.type === 'meta') cls += ' udiff-meta';
      else if (line.type === 'hunk') cls += ' udiff-hunk';
      else if (line.type === 'add') cls += ' udiff-add';
      else if (line.type === 'del') cls += ' udiff-del';
      return '<div class="' + cls + '">' + escapeHtml(String(line.text || '')) + '</div>';
    }).join('');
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
    var modeBtns = [diffBtn, statBtn, reviewBtn, watchBtn].filter(Boolean);
    var activeBtn =
      mode === 'stat' ? statBtn : mode === 'review' ? reviewBtn : mode === 'watch' ? watchBtn : diffBtn;

    if (global.OrdAriaState && typeof global.OrdAriaState.syncPressedGroup === 'function') {
      global.OrdAriaState.syncPressedGroup(modeBtns, activeBtn, {
        activeClassName: 'btn btn-sm btn-primary',
        inactiveClassName: 'btn btn-sm'
      });
    }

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
            ctx.appendCliLog(
              '$ ord agent rollback --run ' + selected.prefix + ' --json',
              ctx.cliEnvelope('agent rollback', { run_id: selected.run_id, target_checkpoint: cp.id, restored_ops: cp.ops })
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

    if (mode !== 'review' && mode !== 'watch') {
      return false;
    }

    var labelEl = document.getElementById('agent-pane-label');
    var cmdEl = document.getElementById('agent-pane-cmd');
    var bodyEl = document.getElementById('agent-pane-body');

    if (mode === 'review') {
      var hunk = selected.hunkDecisions[0];
      var keptCount = selected.hunkDecisions.filter(function (h) { return h.decision !== 'drop'; }).length;
      if (labelEl) labelEl.textContent = 'REVIEW HUNKS' + (state.agentScopeFilter ? ' \u00b7 ' + state.agentScopeFilter : '');
      if (cmdEl) cmdEl.textContent = 'ord agent review ' + selected.prefix + ' --json';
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
              '$ ord agent review ' + selected.prefix + ' --save -m "promote reviewed hunks" --json',
              ctx.cliEnvelope('agent review', { run_id: selected.run_id, promoted_hunks: keptCount, saved: true })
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
              ctx.cliEnvelope('agent review', { run_id: selected.run_id, path: hunk.path, decision: 'keep' })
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
              ctx.cliEnvelope('agent review', { run_id: selected.run_id, excluded: [hunk.path], decision: 'drop' })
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

  global.OrdAgentControls = {
    renderExtensions: renderExtensions
  };
})(window);
