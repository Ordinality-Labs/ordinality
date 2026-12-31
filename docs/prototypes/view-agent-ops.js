/* Extracted from app.js; loaded before it and bound through create(ctx). */
(function () {
  'use strict';

  function create(ctx) {
    var state;
    var announceStatus = ctx.announceStatus;
    var appendCliLog = ctx.appendCliLog;
    var cliEnvelope = ctx.cliEnvelope;
    var copyValueText = ctx.copyValueText;
    var escapeHtml = ctx.escapeHtml;
    var globMatchesPath = ctx.globMatchesPath;
    var moveFocusSafely = ctx.moveFocusSafely;
    var preserveFocus = ctx.preserveFocus;
    var renderKeyTrustBlame = ctx.renderKeyTrustBlame;
    var switchView = ctx.switchView;
    var syncSelectOptions = ctx.syncSelectOptions || function () {};

    /* ── View 6: Agent Guardrails Rendering ───────────────────────────────── */

    function runStatusBadgeClass(status) {
      if (status === 'active') return 'badge badge-accent';
      if (status === 'ended') return 'badge badge-ok';
      if (status === 'dead') return 'badge badge-danger';
      return 'badge badge-warn';
    }

    function renderAgentGuardrails() {
      var ag = state.data.agentGuardrails;
      var compareRuns = window.OrdAgentControls && window.OrdAgentControls.ensureCompareRuns
        ? window.OrdAgentControls.ensureCompareRuns(state, ag) : [];
      var filtered =
        state.agentStatusFilter === 'all'
          ? ag.runs
          : ag.runs.filter(function (r) {
              return r.status === state.agentStatusFilter;
            });

      var agentFilterBtns = document.querySelectorAll('#agent-status-filters .status-chip-btn');
      if (window.OrdAriaState && typeof window.OrdAriaState.syncPressedGroup === 'function') {
        window.OrdAriaState.syncPressedGroup(
          agentFilterBtns,
          function (btn) {
            return btn.getAttribute('data-run-status') === state.agentStatusFilter;
          },
          { activeClass: 'is-active' }
        );
      } else {
        agentFilterBtns.forEach(function (btn) {
          var isActive = btn.getAttribute('data-run-status') === state.agentStatusFilter;
          btn.classList.toggle('is-active', isActive);
          btn.setAttribute('aria-pressed', isActive ? 'true' : 'false');
        });
      }

      document.getElementById('agent-run-count').textContent =
        compareRuns.length >= 2
          ? compareRuns.length + ' runs selected for compare'
          : filtered.length + (filtered.length === 1 ? ' run' : ' runs');

      var selected =
        filtered.find(function (r) {
          return r.prefix === state.selectedAgentRun;
        }) || filtered[0] || ag.runs[0];
      if (selected) {
        state.selectedAgentRun = selected.prefix;
      }

      var listEl = document.getElementById('agent-run-list');
      preserveFocus(listEl, function () {
        listEl.innerHTML = filtered
          .map(function (r) {
            var isSel = selected && r.prefix === selected.prefix;
            var isChecked = compareRuns.indexOf(r.prefix) !== -1;
            var statusText = r.discarded ? 'discarded' : r.status;
            return (
              '<li class="agent-run-row' + (isChecked ? ' is-compare-selected' : '') + '">' +
              '<label class="agent-run-check-wrap" title="Select run ' + escapeHtml(r.prefix) + ' for comparison">' +
              '<input type="checkbox" class="agent-run-checkbox" data-agent-compare-check="' + escapeHtml(r.prefix) +
              '" aria-label="Select run ' + escapeHtml(r.prefix) + ' for comparison"' + (isChecked ? ' checked' : '') + '></label>' +
              '<button type="button" class="queue-item-btn' + (isSel ? ' is-selected' : '') + '" data-agent-run="' + escapeHtml(r.prefix) + '">' +
              '<div class="queue-meta"><span class="queue-path">' + escapeHtml(r.prefix) + '</span>' +
              '<span class="' + runStatusBadgeClass(statusText) + '">' + escapeHtml(statusText) + '</span></div>' +
              '<div class="queue-meta"><span class="mono text-muted">' + escapeHtml(r.workload) + '</span>' +
              '<span class="mono text-muted">' + r.ops + ' ops</span></div></button></li>'
            );
          })
          .join('');

        var agentRunBtns = listEl.querySelectorAll('[data-agent-run]');
        if (window.OrdAriaState && typeof window.OrdAriaState.syncCurrentGroup === 'function') {
          window.OrdAriaState.syncCurrentGroup(
            agentRunBtns,
            function (btn) { return selected && btn.getAttribute('data-agent-run') === selected.prefix; },
            { activeClass: 'is-selected', token: 'true' }
          );
        } else {
          agentRunBtns.forEach(function (btn) {
            var isSel = Boolean(selected && btn.getAttribute('data-agent-run') === selected.prefix);
            btn.classList.toggle('is-selected', isSel);
            if (isSel) btn.setAttribute('aria-current', 'true');
            else btn.removeAttribute('aria-current');
          });
        }

        if (window.OrdAgentControls && window.OrdAgentControls.wireCompareChecks) {
          window.OrdAgentControls.wireCompareChecks(listEl, state, announceStatus, renderAgentGuardrails);
        }

        agentRunBtns.forEach(function (btn) {
          btn.addEventListener('click', function () {
            state.selectedAgentRun = btn.getAttribute('data-agent-run');
            var run = ag.runs.find(function (item) { return item.prefix === state.selectedAgentRun; });
            document.getElementById('agent-action-feedback').textContent = '';
            if (run) {
              appendCliLog(
                '$ ord agent show ' + run.prefix + ' --stat --json',
                cliEnvelope('agent show', {
                  run_id: run.run_id,
                  workload: run.workload,
                  status: run.status,
                  ops: run.ops,
                  files: run.files
                })
              );
            }
            renderAgentGuardrails();
          });
        });
      }, {
        getKey: function (el) {
          if (!el || !el.getAttribute) return null;
          var c = el.getAttribute('data-agent-compare-check');
          return c ? 'c:' + c : el.getAttribute('data-agent-run');
        }
      });

      if (selected) {
        document.getElementById('agent-detail-heading').textContent =
          selected.prefix + ' \u00b7 ' + selected.workload;
        var statusBadge = document.getElementById('agent-detail-status');
        statusBadge.textContent = selected.status;
        statusBadge.className = runStatusBadgeClass(selected.status);

        var runIdRevealed = Boolean(state.revealedFields['agent-run-id']);
        var msgRevealed = Boolean(state.revealedFields['agent-message']);
        var agentMetaEl = document.getElementById('agent-detail-meta');
        preserveFocus(agentMetaEl, function () {
          agentMetaEl.innerHTML =
            '<div class="kv-row kv-row-control">' +
            '<span class="kv-label">Run ID</span>' +
            '<button type="button" class="inline-copy-btn' +
            (runIdRevealed ? ' is-revealed' : '') +
            '" data-copy-reveal="agent-run-id" aria-expanded="' +
            String(runIdRevealed) +
            '" title="Click to copy and reveal full Run ID">' +
            escapeHtml(runIdRevealed ? selected.run_id : selected.run_id.slice(0, 16) + '...') +
            ' \u00b7 Copy</button>' +
            '</div>' +
            '<div class="kv-row kv-row-control">' +
            '<span class="kv-label">Message</span>' +
            '<button type="button" class="inline-copy-btn' +
            (msgRevealed ? ' is-revealed' : '') +
            '" data-copy-reveal="agent-message" aria-expanded="' +
            String(msgRevealed) +
            '" title="Click to copy run message">' +
            escapeHtml(
              msgRevealed || selected.message.length <= 36
                ? selected.message
                : selected.message.slice(0, 36) + '...'
            ) +
            ' \u00b7 Copy</button>' +
            '</div>' +
            '<div class="kv-row kv-row-control">' +
            '<span class="kv-label">Scope</span>' +
            '<div class="kv-control-group">' +
            selected.scope
              .map(function (glob) {
                var isOn = state.agentScopeFilter === glob;
                return (
                  '<button type="button" class="scope-chip-btn' +
                  (isOn ? ' is-active' : '') +
                  '" data-agent-scope-filter="' +
                  escapeHtml(glob) +
                  '" aria-pressed="' +
                  String(isOn) +
                  '">' +
                  escapeHtml(glob) +
                  '</button>'
                );
              })
              .join('') +
            '</div>' +
            '</div>';

          agentMetaEl.querySelectorAll('[data-copy-reveal]').forEach(function (btn) {
            btn.addEventListener('click', function () {
              var key = btn.getAttribute('data-copy-reveal');
              state.revealedFields[key] = !state.revealedFields[key];
              var val = key === 'agent-run-id' ? selected.run_id : selected.message;
              var lbl = key === 'agent-run-id' ? 'Run ID' : 'run message';
              copyValueText(lbl, val, document.getElementById('agent-action-feedback'));
              appendCliLog(
                '$ ord agent show ' + selected.prefix + ' --stat --json',
                cliEnvelope('agent show', { run_id: selected.run_id, message: selected.message })
              );
              renderAgentGuardrails();
            });
          });

          agentMetaEl.querySelectorAll('[data-agent-scope-filter]').forEach(function (btn) {
            btn.addEventListener('click', function () {
              var glob = btn.getAttribute('data-agent-scope-filter');
              state.agentScopeFilter = state.agentScopeFilter === glob ? '' : glob;
              var msg = state.agentScopeFilter
                ? 'Filtered run files to scope ' + state.agentScopeFilter + '.'
                : 'Cleared scope glob filter.';
              document.getElementById('agent-action-feedback').textContent = msg;
              appendCliLog(
                '$ ord agent diff ' + selected.prefix + ' --stat --json',
                cliEnvelope('agent diff', {
                  run_id: selected.run_id,
                  scope_filter: state.agentScopeFilter || 'all'
                })
              );
              announceStatus(msg);
              renderAgentGuardrails();
            });
          });
        }, {
          getKey: function (el) {
            if (!el || !el.getAttribute) return null;
            return el.getAttribute('data-copy-reveal') || el.getAttribute('data-agent-scope-filter');
          }
        });

        var agentControlsCtx = {
          getState: ctx.getState,
          appendCliLog: appendCliLog,
          cliEnvelope: cliEnvelope,
          announceStatus: announceStatus,
          escapeHtml: escapeHtml,
          preserveFocus: preserveFocus,
          renderAgentGuardrails: renderAgentGuardrails
        };
        var handledCustomMode = Boolean(
          window.OrdAgentControls &&
            typeof window.OrdAgentControls.renderExtensions === 'function' &&
            window.OrdAgentControls.renderExtensions(agentControlsCtx, state, selected)
        );

        var isDiff = state.agentPaneMode === 'diff';
        if (!handledCustomMode) {
          var agentDiffBtn = document.getElementById('agent-mode-diff-btn');
          var agentStatBtn = document.getElementById('agent-mode-stat-btn');
          if (!window.OrdAgentControls) {
            if (window.OrdAriaState && typeof window.OrdAriaState.syncPressedGroup === 'function') {
              window.OrdAriaState.syncPressedGroup(
                [agentDiffBtn, agentStatBtn],
                isDiff ? agentDiffBtn : agentStatBtn,
                { activeClassName: 'btn btn-sm btn-primary', inactiveClassName: 'btn btn-sm' }
              );
            } else {
              agentDiffBtn.className = isDiff ? 'btn btn-sm btn-primary' : 'btn btn-sm';
              agentDiffBtn.setAttribute('aria-pressed', isDiff ? 'true' : 'false');
              agentStatBtn.className = !isDiff ? 'btn btn-sm btn-primary' : 'btn btn-sm';
              agentStatBtn.setAttribute('aria-pressed', !isDiff ? 'true' : 'false');
            }
          }
          document.getElementById('agent-pane-label').textContent =
            (isDiff ? 'UNIFIED DIFF' : 'FILE STAT') +
            (state.agentScopeFilter ? ' \u00b7 ' + state.agentScopeFilter : '');
          document.getElementById('agent-pane-cmd').textContent = isDiff
            ? 'ord agent diff ' + selected.prefix + ' --json'
            : 'ord agent diff ' + selected.prefix + ' --stat --json';
        }

        var filteredFiles = state.agentScopeFilter
          ? selected.files.filter(function (f) {
              return globMatchesPath(state.agentScopeFilter, f.path);
            })
          : selected.files;

        var bodyEl = document.getElementById('agent-pane-body');
        if (handledCustomMode) {
          /* Rendered by OrdAgentControls */
        } else if (isDiff) {
          bodyEl.innerHTML =
            '<div class="unified-diff-box" tabindex="0" role="region" aria-label="Agent run unified diff">' +
            selected.diff
              .map(function (line) {
                var cls = 'udiff-line';
                if (line.type === 'meta') cls += ' udiff-meta';
                else if (line.type === 'hunk') cls += ' udiff-hunk';
                else if (line.type === 'add') cls += ' udiff-add';
                else if (line.type === 'del') cls += ' udiff-del';
                var statusLabel =
                  window.OrdAriaState && typeof window.OrdAriaState.diffLineStatusLabel === 'function'
                    ? window.OrdAriaState.diffLineStatusLabel(line.type)
                    : line.type === 'add'
                      ? 'Added line '
                      : line.type === 'del'
                        ? 'Removed line '
                        : '';
                var srLabelHtml = statusLabel
                  ? '<span class="sr-only">' + escapeHtml(statusLabel) + '</span>'
                  : '';
                var lineText = String(line.text || '');
                var bodyHtml;
                if (
                  (line.type === 'add' || line.type === 'del') &&
                  (lineText.charAt(0) === '+' || lineText.charAt(0) === '-')
                ) {
                  bodyHtml =
                    '<span class="udiff-sign" aria-hidden="true">' +
                    escapeHtml(lineText.charAt(0)) +
                    '</span>' +
                    escapeHtml(lineText.slice(1));
                } else {
                  bodyHtml = escapeHtml(lineText);
                }
                return '<div class="' + cls + '">' + srLabelHtml + bodyHtml + '</div>';
              })
              .join('') +
            '</div>';
        } else if (filteredFiles.length === 0) {
          bodyEl.innerHTML =
            '<div class="notice-bar">No files in this run match scope <code class="mono">' +
            escapeHtml(state.agentScopeFilter) +
            '</code>.</div>';
        } else {
          bodyEl.innerHTML = filteredFiles
            .map(function (f) {
              return (
                '<button type="button" class="affected-file-row affected-file-btn" data-agent-stat-file="' +
                escapeHtml(f.path) +
                '">' +
                '<span class="mono" style="font-size: 12px;">' +
                escapeHtml(f.path) +
                '</span>' +
                '<span class="mono text-muted" style="font-size: 11px;">' +
                escapeHtml(f.kind + ' (+' + f.added + ' -' + f.removed + ')') +
                ' \u2192</span>' +
                '</button>'
              );
            })
            .join('');
          bodyEl.querySelectorAll('[data-agent-stat-file]').forEach(function (btn) {
            btn.addEventListener('click', function () {
              var filePath = btn.getAttribute('data-agent-stat-file');
              state.agentPaneMode = 'diff';
              appendCliLog(
                '$ ord agent diff ' + selected.prefix + ' --json',
                cliEnvelope('agent diff', { run_id: selected.run_id, focus_path: filePath })
              );
              announceStatus('Viewing Unified Diff for ' + filePath + '.');
              renderAgentGuardrails();
            });
          });
        }

        var closeBtn = document.getElementById('agent-close-dead-btn');
        var shouldDisableClose = selected.status !== 'dead';
        if (shouldDisableClose && closeBtn && document.activeElement === closeBtn) {
          moveFocusSafely([
            '#agent-run-list [data-agent-run].is-selected',
            '#agent-profile-select'
          ]);
        }
        closeBtn.disabled = shouldDisableClose;
        closeBtn.textContent =
          selected.status === 'dead'
            ? 'Close Dead Run (ord agent close ' + selected.prefix + ')'
            : 'Run "' + selected.prefix + '" is ' + selected.status + ' (close dead only)';
      }

      /* Layered Policy Inspector */
      var policy = ag.policies[state.selectedAgentProfile] || ag.policies.default;
      syncSelectOptions(
        document.getElementById('agent-profile-select'),
        Object.keys(ag.policies).map(function (p) {
          return { value: p, label: p === 'default' ? '(default)' : p };
        }),
        state.selectedAgentProfile
      );
      var ttlSteps = [2, 4, 8, 24];
      var ttlIdx = ttlSteps.indexOf(policy.hours);
      if (ttlIdx === -1) ttlIdx = 2;
      var workloadOpts = ['coder', 'auth-bot', 'lint-fix', 'test-gen'];
      if (workloadOpts.indexOf(policy.name) === -1) workloadOpts.unshift(policy.name);

      var syncGate = window.OrdShellBus && window.OrdShellBus.store ? window.OrdShellBus.store.getHostedSyncStatus() : { syncEnabled: true };
      var policyMetaEl = document.getElementById('agent-policy-meta');
      preserveFocus(policyMetaEl, function () {
        policyMetaEl.innerHTML =
          '<div class="kv-row kv-row-control">' +
          '<span class="kv-label">Hosted sync gate</span>' +
          '<button type="button" class="badge ' + (syncGate.syncEnabled ? 'badge-ok' : 'badge-danger') + '" id="agent-hosted-sync-gate-btn" title="Open Hosted Policy to manage transfer sync gate">' +
          (syncGate.syncEnabled ? 'sync enabled' : 'local-only (sync disabled)') +
          '</button>' +
          '</div>' +
          '<div class="kv-row kv-row-control">' +
          '<label class="kv-label" for="agent-workload-select">Workload name</label>' +
          '<div class="kv-control-group">' +
          '<select id="agent-workload-select" class="compact-select" aria-label="Workload name">' +
          workloadOpts
            .map(function (w) {
              return (
                '<option value="' +
                escapeHtml(w) +
                '"' +
                (policy.name === w ? ' selected' : '') +
                '>' +
                escapeHtml(w) +
                '</option>'
              );
            })
            .join('') +
          '</select>' +
          '<span class="code-chip">' +
          escapeHtml(policy.name_source) +
          '</span>' +
          '</div>' +
          '</div>' +
          '<div class="kv-row kv-row-control">' +
          '<span class="kv-label">Delegation TTL</span>' +
          '<div class="kv-control-group">' +
          '<span class="kv-val">' +
          policy.hours +
          'h</span>' +
          '<div class="inline-stepper">' +
          '<button type="button" class="stepper-btn" data-ttl-step="-1" aria-label="Decrease delegation TTL"' +
          (ttlIdx <= 0 ? ' disabled' : '') +
          '>-</button>' +
          '<button type="button" class="stepper-btn" data-ttl-step="1" aria-label="Increase delegation TTL"' +
          (ttlIdx >= ttlSteps.length - 1 ? ' disabled' : '') +
          '>+</button>' +
          '</div>' +
          '<span class="code-chip">' +
          escapeHtml(policy.hours_source) +
          '</span>' +
          '</div>' +
          '</div>' +
          '<div class="kv-row kv-row-control">' +
          '<span class="kv-label">Allowed scope</span>' +
          '<div class="kv-control-group">' +
          policy.scope
            .map(function (glob) {
              var isOn = state.agentScopeFilter === glob;
              return (
                '<button type="button" class="scope-chip-btn' +
                (isOn ? ' is-active' : '') +
                '" data-policy-scope-filter="' +
                escapeHtml(glob) +
                '" aria-pressed="' +
                String(isOn) +
                '">' +
                escapeHtml(glob) +
                '</button>'
              );
            })
            .join('') +
          '</div>' +
          '</div>';

        var syncGateBtn = document.getElementById('agent-hosted-sync-gate-btn');
        if (syncGateBtn) {
          syncGateBtn.addEventListener('click', function () {
            switchView('hosted-policy-gates');
          });
        }
        var workloadSel = document.getElementById('agent-workload-select');
        if (workloadSel) {
          workloadSel.addEventListener('change', function (e) {
            policy.name = e.target.value;
            policy.name_source = 'local';
            var flag =
              state.selectedAgentProfile === 'default' ? '' : ' --profile ' + state.selectedAgentProfile;
            appendCliLog('$ ord agent policy' + flag + ' --json', cliEnvelope('agent policy', policy));
            var msg = 'Switched workload name to ' + policy.name + '.';
            document.getElementById('agent-action-feedback').textContent = msg;
            announceStatus(msg);
            renderAgentGuardrails();
          });
        }

        policyMetaEl.querySelectorAll('[data-ttl-step]').forEach(function (stepBtn) {
          stepBtn.addEventListener('click', function () {
            var delta = parseInt(stepBtn.getAttribute('data-ttl-step'), 10);
            var nextIdx = Math.max(0, Math.min(ttlSteps.length - 1, ttlIdx + delta));
            if (nextIdx === ttlIdx) return;
            policy.hours = ttlSteps[nextIdx];
            policy.hours_source = 'local';
            var flag =
              state.selectedAgentProfile === 'default' ? '' : ' --profile ' + state.selectedAgentProfile;
            appendCliLog('$ ord agent policy' + flag + ' --json', cliEnvelope('agent policy', policy));
            var msg = 'Set delegation TTL to ' + policy.hours + 'h.';
            document.getElementById('agent-action-feedback').textContent = msg;
            announceStatus(msg);
            renderAgentGuardrails();
          });
        });

        policyMetaEl.querySelectorAll('[data-policy-scope-filter]').forEach(function (btn) {
          btn.addEventListener('click', function () {
            var glob = btn.getAttribute('data-policy-scope-filter');
            state.agentScopeFilter = state.agentScopeFilter === glob ? '' : glob;
            var flag =
              state.selectedAgentProfile === 'default' ? '' : ' --profile ' + state.selectedAgentProfile;
            appendCliLog(
              '$ ord agent policy' + flag + ' --json',
              cliEnvelope('agent policy', { scope_filter: state.agentScopeFilter || 'all', policy: policy })
            );
            var msg = state.agentScopeFilter
              ? 'Filtered run files by policy scope ' + state.agentScopeFilter + '.'
              : 'Cleared policy scope filter.';
            document.getElementById('agent-action-feedback').textContent = msg;
            announceStatus(msg);
            renderAgentGuardrails();
          });
        });
      }, {
        getKey: function (el) {
          if (!el || !el.getAttribute) return null;
          return el.id || el.getAttribute('data-ttl-step') || el.getAttribute('data-policy-scope-filter');
        }
      });

      var deniesEl = document.getElementById('agent-policy-denies');
      preserveFocus(deniesEl, function () {
        deniesEl.innerHTML = policy.deny_rules
          .map(function (rule, idx) {
            var isEnabled = rule.enabled !== false;
            var hits =
              isEnabled && selected
                ? selected.files.filter(function (f) {
                    return globMatchesPath(rule.pattern, f.path);
                  }).length
                : 0;
            var statusBadge = !isEnabled
              ? '<span class="badge badge-warn">off</span>'
              : hits > 0
                ? '<span class="badge badge-danger">' + hits + ' hit</span>'
                : '<span class="badge badge-ok">on \u00b7 0 hits</span>';
            return (
              '<button type="button" class="affected-file-row affected-file-btn deny-rule-btn' +
              (isEnabled ? '' : ' is-disabled-rule') +
              '" data-deny-rule-idx="' +
              idx +
              '" aria-pressed="' +
              String(isEnabled) +
              '">' +
              '<span class="mono" style="font-size: 12px;">' +
              escapeHtml(rule.pattern) +
              '</span>' +
              '<span class="kv-control-group">' +
              '<span class="code-chip">' +
              escapeHtml(rule.source) +
              '</span>' +
              statusBadge +
              '</span>' +
              '</button>'
            );
          })
          .join('');

        deniesEl.querySelectorAll('[data-deny-rule-idx]').forEach(function (btn) {
          btn.addEventListener('click', function () {
            var idx = parseInt(btn.getAttribute('data-deny-rule-idx'), 10);
            var rule = policy.deny_rules[idx];
            if (!rule) return;
            rule.enabled = rule.enabled === false;
            var activeBlocked = selected
              ? selected.files.filter(function (f) {
                  return policy.deny_rules.some(function (r) {
                    return r.enabled !== false && globMatchesPath(r.pattern, f.path);
                  });
                }).length
              : 0;
            var flag =
              state.selectedAgentProfile === 'default' ? '' : ' --profile ' + state.selectedAgentProfile;
            appendCliLog(
              '$ ord agent policy' + flag + ' --json',
              cliEnvelope('agent policy', {
                toggled_rule: rule.pattern,
                enabled: rule.enabled,
                blocked_files: activeBlocked
              })
            );
            var msg =
              (rule.enabled ? 'Enabled' : 'Disabled') +
              ' deny rule ' +
              rule.pattern +
              ' (' +
              activeBlocked +
              ' matching files in ' +
              (selected ? selected.prefix : 'run') +
              ').';
            document.getElementById('agent-action-feedback').textContent = msg;
            announceStatus(msg);
            renderAgentGuardrails();
          });
        });
      }, {
        getKey: function (el) {
          return el && el.getAttribute ? el.getAttribute('data-deny-rule-idx') : null;
        }
      });
    }

    /* ── View 7: Op Diff & Evolog Rendering ───────────────────────────────── */

    function renderOpDiffEvolog() {
      var data = state.data.opDiffEvolog;
      var visibleOps = state.opDiffBranchFilter
        ? data.operations.filter(function (op) {
            var hay = (op.description + ' ' + op.op_type + ' ' + op.working_copy).toLowerCase();
            return (
              hay.indexOf(state.opDiffBranchFilter.toLowerCase()) !== -1 ||
              (state.opDiffBranchFilter === 'main' && op.op_type !== 'undo')
            );
          })
        : data.operations;
      if (visibleOps.length === 0) visibleOps = data.operations;

      var opList = document.getElementById('opdiff-op-list');
      preserveFocus(opList, function () {
        opList.innerHTML = visibleOps
          .map(function (op) {
            var isSel = op.op_id === state.selectedOpLogId;
            return (
              '<li><button type="button" class="queue-item-btn' +
              (isSel ? ' is-selected' : '') +
              '" data-oplog-id="' +
              escapeHtml(op.op_id) +
              '">' +
              '<div class="queue-meta">' +
              '<span class="queue-path">' +
              escapeHtml(op.op_id) +
              (op.impacted ? '<span class="impact-row-tag">Updated</span>' : '') +
              '</span>' +
              '<span class="code-chip">' +
              escapeHtml(op.op_type) +
              '</span>' +
              '</div>' +
              '<div class="queue-meta">' +
              '<span class="mono text-muted">' +
              escapeHtml(op.working_copy) +
              '</span>' +
              '<span class="mono text-muted">' +
              escapeHtml(op.signer) +
              '</span>' +
              '</div>' +
              '</button></li>'
            );
          })
          .join('');

        var opLogBtns = opList.querySelectorAll('[data-oplog-id]');
        if (window.OrdAriaState && typeof window.OrdAriaState.syncCurrentGroup === 'function') {
          window.OrdAriaState.syncCurrentGroup(
            opLogBtns,
            function (btn) {
              return btn.getAttribute('data-oplog-id') === state.selectedOpLogId;
            },
            { activeClass: 'is-selected', token: 'true' }
          );
        } else {
          opLogBtns.forEach(function (btn) {
            var isSel = btn.getAttribute('data-oplog-id') === state.selectedOpLogId;
            btn.classList.toggle('is-selected', isSel);
            if (isSel) {
              btn.setAttribute('aria-current', 'true');
            } else {
              btn.removeAttribute('aria-current');
            }
          });
        }

        opLogBtns.forEach(function (btn) {
          btn.addEventListener('click', function () {
            state.selectedOpLogId = btn.getAttribute('data-oplog-id');
            var op = data.operations.find(function (item) {
              return item.op_id === state.selectedOpLogId;
            });
            if (op) {
              appendCliLog(
                '$ ord op show ' + op.op_id + ' --stat --json',
                cliEnvelope('op show', op)
              );
            }
            renderOpDiffEvolog();
          });
        });
      });

      /* Center Op Diff */
      var diffKeys = Object.keys(data.diffs);
      var diff = data.diffs[state.selectedOpDiffRange] || data.diffs[diffKeys[0]];
      var displayFrom = state.opDiffReversed ? diff.to : diff.from;
      var displayTo = state.opDiffReversed ? diff.from : diff.to;
      var displayBeforeWc = state.opDiffReversed ? diff.after_wc : diff.before_wc;
      var displayAfterWc = state.opDiffReversed ? diff.before_wc : diff.after_wc;
      syncSelectOptions(
        document.getElementById('opdiff-range-select'),
        diffKeys.map(function (k) {
          return { value: k, label: k.replace('..', ' .. ') };
        }),
        state.selectedOpDiffRange
      );
      var rangeCmdEl = document.getElementById('opdiff-range-cmd');
      if (rangeCmdEl && diff) {
        rangeCmdEl.textContent = 'ord op diff --from ' + displayFrom + ' --to ' + displayTo + ' --stat';
      }

      var summaryMetaEl = document.getElementById('opdiff-summary-meta');
      preserveFocus(summaryMetaEl, function () {
        summaryMetaEl.innerHTML =
          '<div class="kv-row kv-row-control">' +
          '<span class="kv-label">From -> To</span>' +
          '<div class="kv-control-group">' +
          '<span class="kv-val">' +
          escapeHtml(displayFrom + ' -> ' + displayTo) +
          '</span>' +
          '<button type="button" class="btn btn-sm" id="opdiff-swap-range-btn" aria-pressed="' +
          String(state.opDiffReversed) +
          '">Swap</button>' +
          '</div>' +
          '</div>' +
          '<div class="kv-row kv-row-control">' +
          '<span class="kv-label">Working copy</span>' +
          '<div class="kv-control-group">' +
          '<button type="button" class="inline-chip-btn' +
          (state.evologWcFilter === displayBeforeWc ? ' is-active' : '') +
          '" data-evolog-filter-wc="' +
          escapeHtml(displayBeforeWc) +
          '" aria-pressed="' +
          String(state.evologWcFilter === displayBeforeWc) +
          '">' +
          escapeHtml(displayBeforeWc) +
          '</button>' +
          '<span class="mono text-muted">-&gt;</span>' +
          '<button type="button" class="inline-chip-btn' +
          (state.evologWcFilter === displayAfterWc ? ' is-active' : '') +
          '" data-evolog-filter-wc="' +
          escapeHtml(displayAfterWc) +
          '" aria-pressed="' +
          String(state.evologWcFilter === displayAfterWc) +
          '">' +
          escapeHtml(displayAfterWc) +
          '</button>' +
          '</div>' +
          '</div>';

        var swapBtn = document.getElementById('opdiff-swap-range-btn');
        if (swapBtn) {
          swapBtn.addEventListener('click', function () {
            state.opDiffReversed = !state.opDiffReversed;
            var nextFrom = state.opDiffReversed ? diff.to : diff.from;
            var nextTo = state.opDiffReversed ? diff.from : diff.to;
            appendCliLog(
              '$ ord op diff --from ' + nextFrom + ' --to ' + nextTo + ' --stat --json',
              cliEnvelope('op diff', { from: nextFrom, to: nextTo, reversed: state.opDiffReversed })
            );
            var msg = 'Swapped diff range to ' + nextFrom + ' -> ' + nextTo + '.';
            document.getElementById('opdiff-feedback').textContent = msg;
            announceStatus(msg);
            renderOpDiffEvolog();
          });
        }

        summaryMetaEl.querySelectorAll('[data-evolog-filter-wc]').forEach(function (btn) {
          btn.addEventListener('click', function () {
            var wc = btn.getAttribute('data-evolog-filter-wc');
            state.evologWcFilter = state.evologWcFilter === wc ? '' : wc;
            if (state.evologWcFilter === 'ord-change-4092' && data.evologByRev['ord-change-4092']) {
              state.selectedEvologRev = 'ord-change-4092';
            } else if (state.evologWcFilter === 'ord-change-3e90') {
              state.selectedEvologRev = '@';
            }
            appendCliLog(
              '$ ord evolog -r ' + state.selectedEvologRev + ' --stat --json',
              cliEnvelope('evolog', {
                rev: state.selectedEvologRev,
                filter_change: state.evologWcFilter || 'all'
              })
            );
            var msg = state.evologWcFilter
              ? 'Filtered Change Evolution to ' + state.evologWcFilter + '.'
              : 'Cleared Change Evolution filter.';
            document.getElementById('opdiff-feedback').textContent = msg;
            announceStatus(msg);
            renderOpDiffEvolog();
          });
        });
      }, {
        getKey: function (el) {
          if (!el || !el.getAttribute) return null;
          return el.id || el.getAttribute('data-evolog-filter-wc');
        }
      });

      var branchDeltasEl = document.getElementById('opdiff-branch-deltas');
      preserveFocus(branchDeltasEl, function () {
        branchDeltasEl.innerHTML = diff.branches
          .map(function (b) {
            var isActive = state.opDiffBranchFilter === b.name;
            return (
              '<button type="button" class="affected-file-row affected-file-btn' +
              (isActive ? ' is-active' : '') +
              '" data-opdiff-branch-filter="' +
              escapeHtml(b.name) +
              '" aria-pressed="' +
              String(isActive) +
              '">' +
              '<span class="mono" style="font-size: 12px;">' +
              escapeHtml(b.name) +
              '</span>' +
              '<span class="badge badge-accent">' +
              escapeHtml(isActive ? b.kind + ' \u00b7 filtered' : b.kind) +
              '</span>' +
              '</button>'
            );
          })
          .join('');

        branchDeltasEl.querySelectorAll('[data-opdiff-branch-filter]').forEach(function (btn) {
          btn.addEventListener('click', function () {
            var branchName = btn.getAttribute('data-opdiff-branch-filter');
            state.opDiffBranchFilter = state.opDiffBranchFilter === branchName ? '' : branchName;
            appendCliLog(
              '$ ord op log --json',
              cliEnvelope('op log', { branch_filter: state.opDiffBranchFilter || 'all' })
            );
            var msg = state.opDiffBranchFilter
              ? 'Filtered Operation Log by branch ' + state.opDiffBranchFilter + '.'
              : 'Cleared Operation Log branch filter.';
            document.getElementById('opdiff-feedback').textContent = msg;
            announceStatus(msg);
            renderOpDiffEvolog();
          });
        });
      }, {
        getKey: function (el) {
          return el && el.getAttribute ? el.getAttribute('data-opdiff-branch-filter') : null;
        }
      });

      var pathStatsEl = document.getElementById('opdiff-path-stats');
      pathStatsEl.innerHTML = diff.stat
        .map(function (s) {
          return (
            '<button type="button" class="affected-file-row affected-file-btn" data-opdiff-blame-path="' +
            escapeHtml(s.path) +
            '">' +
            '<span class="mono" style="font-size: 12px;"><strong class="text-accent">' +
            escapeHtml(s.code) +
            '</strong> ' +
            escapeHtml(s.path) +
            '</span>' +
            '<span class="mono text-muted" style="font-size: 11px;">' +
            escapeHtml(s.status) +
            ' \u2192</span>' +
            '</button>'
          );
        })
        .join('');

      pathStatsEl.querySelectorAll('[data-opdiff-blame-path]').forEach(function (btn) {
        btn.addEventListener('click', function () {
          var filePath = btn.getAttribute('data-opdiff-blame-path');
          var kt = state.data.keyTrustBlame;
          var targetFile = kt.blameFiles[filePath] ? filePath : 'src/auth/token.rs';
          state.selectedBlameFile = targetFile;
          appendCliLog(
            '$ ord blame ' + targetFile + ' --json',
            cliEnvelope('blame', { path: targetFile, lines: kt.blameFiles[targetFile] || [] })
          );
          announceStatus('Opened Line Blame for ' + targetFile + '.');
          renderKeyTrustBlame();
          switchView('key-trust-blame');
        });
      });

      /* Right Evolog */
      var evoKeys = Object.keys(data.evologByRev);
      var evo = data.evologByRev[state.selectedEvologRev] || data.evologByRev['@'] || data.evologByRev[evoKeys[0]];
      var evoEntries = state.evologWcFilter
        ? evo.entries.filter(function (entry) {
            return entry.change_id === state.evologWcFilter;
          })
        : evo.entries;
      if (evoEntries.length === 0) evoEntries = evo.entries;
      syncSelectOptions(
        document.getElementById('evolog-rev-select'),
        evoKeys.map(function (k) {
          return { value: k, label: k === '@' ? '@ (working copy)' : k };
        }),
        state.selectedEvologRev
      );
      document.getElementById('evolog-count-label').textContent =
        evoEntries.length +
        (evoEntries.length === 1 ? ' predecessor snapshot' : ' predecessor snapshots');
      document.getElementById('evolog-timeline-list').innerHTML = evoEntries
        .map(function (entry) {
          var isFocused =
            Boolean(state.focusedEvologRev) &&
            entry.revision.indexOf(state.focusedEvologRev) !== -1;
          return (
            '<div class="evolog-item' +
            (isFocused ? ' is-focused' : '') +
            '"' +
            (isFocused ? ' aria-current="true"' : '') +
            '>' +
            '<div class="evolog-head">' +
            '<span class="mono" style="font-size: 11px; font-weight: 600;">' +
            escapeHtml(entry.revision) +
            '</span>' +
            '<span class="code-chip">' +
            escapeHtml(entry.op_type) +
            '</span>' +
            '</div>' +
            '<div style="font-size: 12px; margin-bottom: 4px;">' +
            escapeHtml(entry.description) +
            '</div>' +
            '<div class="mono text-muted" style="font-size: 11px; margin-bottom: 4px;">' +
            escapeHtml(entry.signer + ' \u00b7 ' + entry.op_id) +
            '</div>' +
            '<div class="tag-list">' +
            entry.stat
              .map(function (st) {
                return (
                  '<span class="code-chip">' +
                  escapeHtml(st.status + ': ' + st.path) +
                  '</span>'
                );
              })
              .join('') +
            '</div>' +
            '</div>'
          );
        })
        .join('');
    }

    // app.js replaces its state object on reset, so re-read it on every entry.
    function bind(fn) {
      return function () {
        state = ctx.getState();
        return fn.apply(null, arguments);
      };
    }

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

    function findAgentRun(ag, token) {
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

    function executeAgentAdapter(parsed) {
      var ag = state.data && state.data.agentGuardrails;
      if (!ag) {
        return { output: 'error: agent guardrails fixture unavailable.', exitCode: 1, isError: true };
      }
      var args = parsed.args || [];
      var sub = args[0] && args[0].charAt(0) !== '-' ? String(args[0]).toLowerCase() : 'list';
      var rest = args[0] && args[0].charAt(0) !== '-' ? args.slice(1) : args.slice();
      var feedbackEl = document.getElementById('agent-action-feedback');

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
        var listOut = cliEnvelope('agent list', {
          status_filter: state.agentStatusFilter,
          count: runs.length,
          runs: runs.map(function (r) {
            return { prefix: r.prefix, run_id: r.run_id, workload: r.workload, status: r.status, ops: r.ops };
          })
        });
        return {
          output: listOut,
          exitCode: 0,
          announcement: 'ord agent list exited 0 (' + runs.length + ' runs).'
        };
      }

      if (sub === 'show') {
        var targetTok = firstPositional(rest, { '--profile': true, '--status': true });
        var run = findAgentRun(ag, targetTok);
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
        return {
          output: cliEnvelope('agent show', {
            run_id: run.run_id,
            prefix: run.prefix,
            workload: run.workload,
            status: run.status,
            ops: run.ops,
            files: run.files
          }),
          exitCode: 0,
          announcement: 'ord agent show exited 0 for ' + run.prefix + ' (' + run.workload + ').'
        };
      }

      if (sub === 'diff') {
        var diffTok = firstPositional(rest, { '--profile': true });
        var diffRun = findAgentRun(ag, diffTok);
        if (!diffRun && diffTok) {
          var diffMiss = 'error: no agent run matched "' + diffTok + '".';
          return { output: diffMiss, exitCode: 1, announcement: diffMiss, isError: true };
        }
        state.agentStatusFilter = 'all';
        state.selectedAgentRun = diffRun.prefix;
        state.agentPaneMode = rest.indexOf('--stat') !== -1 ? 'stat' : 'diff';
        if (feedbackEl) feedbackEl.textContent = 'Loaded ' + (state.agentPaneMode === 'stat' ? 'file stat' : 'unified diff') + ' for ' + diffRun.prefix + '.';
        renderAgentGuardrails();
        return {
          output: cliEnvelope('agent diff', {
            run_id: diffRun.run_id,
            prefix: diffRun.prefix,
            mode: state.agentPaneMode,
            files: diffRun.files
          }),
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
          output: cliEnvelope('agent policy', { profile: state.selectedAgentProfile, policy: policy }),
          exitCode: 0,
          announcement: 'ord agent policy exited 0 for profile ' + state.selectedAgentProfile + '.'
        };
      }

      if (sub === 'close') {
        var closeTok = firstPositional(rest, {});
        var closeRun = findAgentRun(ag, closeTok);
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
          output: cliEnvelope('agent close', { closed_runs: [closeRun.run_id], status: 'closed' }),
          exitCode: 0,
          announcement: closeMsg
        };
      }

      var fallbackRun = findAgentRun(ag, firstPositional(rest, { '--profile': true }));
      if (fallbackRun) {
        state.selectedAgentRun = fallbackRun.prefix;
      }
      renderAgentGuardrails();
      return {
        output: cliEnvelope('agent ' + sub, {
          subcommand: sub,
          run_id: fallbackRun ? fallbackRun.run_id : null,
          prefix: fallbackRun ? fallbackRun.prefix : null,
          status: fallbackRun ? fallbackRun.status : 'ok'
        }),
        exitCode: 0,
        announcement: 'ord agent ' + sub + ' exited 0.'
      };
    }

    function executeOpEvologRedoAdapter(parsed) {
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

      // parsed.verb === 'op'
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
        return {
          output: cliEnvelope('op show', matchedOp),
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
        output: cliEnvelope('op log', { count: data.operations.length, operations: data.operations }),
        exitCode: 0,
        announcement: 'ord op log exited 0 (' + data.operations.length + ' operations).'
      };
    }

    if (window.OrdCommandRouter && typeof window.OrdCommandRouter.registerAdapter === 'function') {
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
        execute: bind(executeAgentAdapter)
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
        execute: bind(executeOpEvologRedoAdapter)
      });
    }

    return {
      renderAgentGuardrails: bind(renderAgentGuardrails),
      renderOpDiffEvolog: bind(renderOpDiffEvolog)
    };
  }

  window.OrdAgentOpsViews = { create: create };
})();
