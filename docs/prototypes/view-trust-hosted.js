/* Extracted from app.js; loaded before it and bound through create(ctx). */
(function () {
  'use strict';

  function create(ctx) {
    var state;
    var announceStatus = ctx.announceStatus;
    var appendCliLog = ctx.appendCliLog;
    var cliEnvelope = ctx.cliEnvelope;
    var computeHostedPreviewDigest = ctx.computeHostedPreviewDigest;
    var copyValueText = ctx.copyValueText;
    var escapeHtml = ctx.escapeHtml;
    var findOpForBlameRev = ctx.findOpForBlameRev;
    var moveFocusSafely = ctx.moveFocusSafely;
    var preserveFocus = ctx.preserveFocus;
    var renderAgentGuardrails = ctx.renderAgentGuardrails;
    var renderOpDiffEvolog = ctx.renderOpDiffEvolog;
    var switchView = ctx.switchView;
    var syncSelectOptions = ctx.syncSelectOptions || function () {};
    var controls = window.OrdTrustHostedControls
      ? window.OrdTrustHostedControls.create(ctx)
      : null;

    /* ── View 8: Key Trust & Blame Rendering ──────────────────────────────── */

    function renderKeyTrustBlame() {
      var kt = state.data.keyTrustBlame;
      var keyListEl = document.getElementById('key-trust-list');
      preserveFocus(keyListEl, function () {
        keyListEl.innerHTML = kt.keys
          .map(function (k) {
            var isSelected = state.selectedKeyShortId === k.short_id;
            var trustBadge = k.revoked
              ? '<span class="badge badge-danger" title="' +
                escapeHtml(k.revocation_reason || 'revoked') +
                '">revoked</span>'
              : k.archived
                ? '<span class="badge badge-muted">archived</span>'
                : k.trusted
                  ? '<span class="badge badge-ok">trusted (' + escapeHtml(k.scope) + ')</span>'
                  : '<span class="badge badge-warn">untrusted</span>';
            var actionLabel = k.trusted ? 'Untrust' : 'Trust';
            var actionAriaLabel = actionLabel + ' ' + k.label + ' (' + k.short_id + ')';
            var actionButtons = '';
            if (k.active_device) {
              actionButtons =
                '<span class="code-chip">active device</span>' +
                '<button type="button" class="btn btn-sm" data-key-rotate="' +
                escapeHtml(k.short_id) +
                '" aria-label="Rotate ' +
                escapeHtml(k.label) +
                '">Rotate</button>' +
                '<button type="button" class="btn btn-sm" data-key-export="' +
                escapeHtml(k.short_id) +
                '" aria-label="Export ' +
                escapeHtml(k.label) +
                '">Export</button>';
            } else if (k.revoked) {
              actionButtons =
                '<button type="button" class="btn btn-sm" data-key-label="' +
                escapeHtml(k.short_id) +
                '" aria-label="Label ' +
                escapeHtml(k.label) +
                '">Label</button>' +
                '<button type="button" class="btn btn-sm" data-key-export="' +
                escapeHtml(k.short_id) +
                '" aria-label="Export ' +
                escapeHtml(k.label) +
                '">Export</button>';
            } else if (k.archived) {
              actionButtons =
                '<button type="button" class="btn btn-sm" data-key-export="' +
                escapeHtml(k.short_id) +
                '" aria-label="Export ' +
                escapeHtml(k.label) +
                '">Export</button>' +
                '<button type="button" class="btn btn-sm" data-toggle-key-trust="' +
                escapeHtml(k.short_id) +
                '" aria-label="' +
                escapeHtml(actionAriaLabel) +
                '">' +
                actionLabel +
                '</button>';
            } else {
              actionButtons =
                '<button type="button" class="btn btn-sm" data-key-label="' +
                escapeHtml(k.short_id) +
                '" aria-label="Label ' +
                escapeHtml(k.label) +
                '">Label</button>' +
                '<button type="button" class="btn btn-sm" data-key-revoke="' +
                escapeHtml(k.short_id) +
                '" aria-label="Revoke ' +
                escapeHtml(k.label) +
                '">Revoke</button>' +
                '<button type="button" class="btn btn-sm" data-toggle-key-trust="' +
                escapeHtml(k.short_id) +
                '" aria-label="' +
                escapeHtml(actionAriaLabel) +
                '">' +
                actionLabel +
                '</button>';
            }
            return (
              '<div class="evolog-item key-item' +
              (isSelected ? ' is-selected' : '') +
              '" data-select-key="' +
              escapeHtml(k.short_id) +
              '">' +
              '<div class="evolog-head">' +
              '<button type="button" class="key-select-btn" data-select-key-btn="' +
              escapeHtml(k.short_id) +
              '" aria-pressed="' +
              String(isSelected) +
              '">' +
              escapeHtml(k.label) +
              '</button>' +
              trustBadge +
              '</div>' +
              '<div class="evolog-head key-row-foot mb-0">' +
              '<span class="mono text-muted text-xs">' +
              escapeHtml(k.short_id) +
              '...</span>' +
              '<div class="key-row-actions">' +
              actionButtons +
              '</div>' +
              '</div>' +
              '</div>'
            );
          })
          .join('');

        keyListEl.querySelectorAll('[data-select-key-btn]').forEach(function (btn) {
          btn.addEventListener('click', function () {
            state.selectedKeyShortId = btn.getAttribute('data-select-key-btn');
            renderKeyTrustBlame();
          });
        });

        keyListEl.querySelectorAll('[data-key-rotate]').forEach(function (btn) {
          btn.addEventListener('click', function () {
            if (controls) {
              controls.rotateActiveKey(state, state.keyLabelDraft);
              renderKeyTrustBlame();
            }
          });
        });

        keyListEl.querySelectorAll('[data-key-export]').forEach(function (btn) {
          btn.addEventListener('click', function () {
            if (controls) {
              var shortId = btn.getAttribute('data-key-export');
              controls.exportKeyById(state, shortId, function () {
                return Array.prototype.find.call(document.querySelectorAll('#key-trust-list [data-key-export]'), function (el) { return el.getAttribute('data-key-export') === shortId; }) || null;
              });
              renderKeyTrustBlame();
            }
          });
        });

        keyListEl.querySelectorAll('[data-key-label]').forEach(function (btn) {
          btn.addEventListener('click', function () {
            var shortId = btn.getAttribute('data-key-label');
            state.selectedKeyShortId = shortId;
            if (controls) {
              controls.labelKeyById(state, shortId, state.keyLabelDraft);
              renderKeyTrustBlame();
              var inp = document.getElementById('key-label-input');
              if (inp && !state.keyLabelDraft) inp.focus();
            }
          });
        });

        keyListEl.querySelectorAll('[data-key-revoke]').forEach(function (btn) {
          btn.addEventListener('click', function () {
            if (controls) {
              controls.revokeKeyById(state, btn.getAttribute('data-key-revoke'), state.keyRevokeReasonDraft);
              renderKeyTrustBlame();
            }
          });
        });

        keyListEl.querySelectorAll('[data-toggle-key-trust]').forEach(function (btn) {
          btn.addEventListener('click', function () {
            var shortId = btn.getAttribute('data-toggle-key-trust');
            var target = kt.keys.find(function (item) {
              return item.short_id === shortId;
            });
            if (!target || target.active_device || target.revoked) return;
            state.selectedKeyShortId = target.short_id;
            var useLocal = document.getElementById('key-local-scope-checkbox').checked;
            var scopeFlag = useLocal ? ' --local' : '';
            if (target.trusted) {
              if (window.OrdShellBus && window.OrdShellBus.store) {
                window.OrdShellBus.store.mutateSignerKey('untrust', {
                  key: target,
                  shortId: target.short_id,
                  sourceView: 'key-trust-blame'
                });
              } else {
                target.trusted = false;
                target.scope = 'none';
              }
              appendCliLog(
                '$ ord key untrust ' + target.short_id + scopeFlag,
                'untrusted ' + target.short_id + ' (' + target.label + ', scope: none)'
              );
              var untrustMsg =
                'Cleared local trust for ' + target.label + ' (' + target.short_id + ').';
              document.getElementById('key-trust-feedback').textContent = untrustMsg;
              announceStatus(untrustMsg);
            } else {
              var nextScope = useLocal ? 'local' : 'global';
              if (window.OrdShellBus && window.OrdShellBus.store) {
                window.OrdShellBus.store.mutateSignerKey('trust', {
                  key: target,
                  shortId: target.short_id,
                  scope: nextScope,
                  sourceView: 'key-trust-blame'
                });
              } else {
                target.trusted = true;
                target.scope = nextScope;
              }
              appendCliLog(
                '$ ord key trust ' + target.short_id + ' --label ' + target.label + scopeFlag,
                'trusted ' + target.short_id + ' (' + target.label + ', scope: ' + target.scope + ')'
              );
              var trustMsg = 'Trusted ' + target.label + ' in ' + target.scope + ' trust store.';
              document.getElementById('key-trust-feedback').textContent = trustMsg;
              announceStatus(trustMsg);
            }
            renderKeyTrustBlame();
          });
        });
      }, {
        getKey: function (el) {
          if (!el || !el.getAttribute) return null;
          if (el.hasAttribute('data-toggle-key-trust')) return 'trust:' + el.getAttribute('data-toggle-key-trust');
          if (el.hasAttribute('data-key-rotate')) return 'rotate:' + el.getAttribute('data-key-rotate');
          if (el.hasAttribute('data-key-export')) return 'export:' + el.getAttribute('data-key-export');
          if (el.hasAttribute('data-key-label')) return 'label:' + el.getAttribute('data-key-label');
          if (el.hasAttribute('data-key-revoke')) return 'revoke:' + el.getAttribute('data-key-revoke');
          if (el.hasAttribute('data-select-key-btn')) return 'select:' + el.getAttribute('data-select-key-btn');
          return null;
        },
        resolveFallback: function (container, snapshot) {
          var key = snapshot && snapshot.key ? String(snapshot.key) : '';
          if (key.indexOf('rotate:') === 0) {
            return [
              container.querySelector('[data-key-rotate]'),
              container.querySelector('[data-select-key-btn][aria-pressed="true"]'),
              container.querySelector('button')
            ];
          }
          if (key.indexOf('revoke:') === 0) {
            var shortId = key.slice('revoke:'.length).replace(/\\/g, '\\\\').replace(/"/g, '\\"');
            return [
              container.querySelector('[data-key-export="' + shortId + '"]'),
              container.querySelector('[data-key-label="' + shortId + '"]'),
              container.querySelector('[data-select-key-btn="' + shortId + '"]'),
              container.querySelector('[data-select-key-btn][aria-pressed="true"]'),
              container.querySelector('button')
            ];
          }
          return [
            container.querySelector('[data-select-key-btn][aria-pressed="true"]'),
            container.querySelector('button')
          ];
        }
      });

      /* Blame Table */
      var blameKeys = Object.keys(kt.blameFiles);
      var lines = kt.blameFiles[state.selectedBlameFile] || kt.blameFiles[blameKeys[0]] || [];
      syncSelectOptions(
        document.getElementById('blame-file-select'),
        blameKeys.map(function (f) { return { value: f, label: f }; }),
        state.selectedBlameFile
      );
      var blameCmdEl = document.getElementById('blame-file-cmd');
      if (blameCmdEl) {
        blameCmdEl.textContent = 'ord blame ' + state.selectedBlameFile + ' --json';
      }
      document.getElementById('blame-file-summary').textContent =
        state.selectedBlameFile +
        ' \u00b7 ' +
        lines.length +
        ' annotated lines' +
        (state.blameSignerFilter ? ' \u00b7 signer: ' + state.blameSignerFilter : '');
      var blameTbody = document.getElementById('blame-tbody');
      preserveFocus(blameTbody, function () {
        blameTbody.innerHTML = lines
          .map(function (row) {
            var isRevSelected = state.selectedBlameRev === row.rev;
            var isSignerMatch =
              Boolean(state.blameSignerFilter) && row.signer === state.blameSignerFilter;
            var rowCls = isRevSelected || isSignerMatch ? ' class="is-blame-highlighted"' : '';
            return (
              '<tr' +
              rowCls +
              ' data-blame-row-rev="' +
              escapeHtml(row.rev) +
              '">' +
              '<td class="text-muted">' +
              row.line +
              '</td>' +
              '<td>' +
              '<button type="button" class="blame-rev-btn' +
              (isRevSelected ? ' is-active' : '') +
              '" data-blame-rev="' +
              escapeHtml(row.rev) +
              '" aria-pressed="' +
              String(isRevSelected) +
              '" aria-label="Inspect revision ' +
              escapeHtml(row.rev) +
              ' for line ' +
              row.line +
              '">' +
              escapeHtml(row.rev) +
              '</button>' +
              '</td>' +
              '<td>' +
              escapeHtml(row.signer) +
              '</td>' +
              '<td class="blame-code">' +
              escapeHtml(row.code) +
              '</td>' +
              '</tr>'
            );
          })
          .join('');

        blameTbody.querySelectorAll('.blame-rev-btn').forEach(function (btn) {
          btn.addEventListener('click', function () {
            var rev = btn.getAttribute('data-blame-rev');
            state.selectedBlameRev = rev;
            var match = findOpForBlameRev(rev);
            state.selectedOpLogId = match.opId;
            state.selectedEvologRev = match.evoRev;
            state.focusedEvologRev = rev;
            state.evologWcFilter = '';
            appendCliLog(
              '$ ord op show ' + match.opId + ' --stat --json',
              cliEnvelope('op show', {
                op_id: match.opId,
                revision: rev,
                file: state.selectedBlameFile
              })
            );
            var msg =
              'Highlighted revision ' +
              rev +
              ' and focused ' +
              match.opId +
              ' in Op Diff & Evolog.';
            document.getElementById('key-trust-feedback').textContent = msg;
            announceStatus(msg);
            renderKeyTrustBlame();
            renderOpDiffEvolog();
            switchView('op-diff-evolog');
          });
        });
      }, {
        getKey: function (el) {
          return el && el.getAttribute ? el.getAttribute('data-blame-rev') : null;
        }
      });

      /* Provenance Summary */
      var provKeys = Object.keys(kt.provenanceByRevset);
      var prov =
        kt.provenanceByRevset[state.selectedProvenanceRevset] ||
        kt.provenanceByRevset[provKeys[0]];
      syncSelectOptions(
        document.getElementById('provenance-revset-select'),
        provKeys.map(function (r) { return { value: r, label: r }; }),
        state.selectedProvenanceRevset
      );
      var provBody = document.getElementById('provenance-summary-body');
      preserveFocus(provBody, function () {
        provBody.innerHTML =
          '<h3 class="section-label mb-2">VERIFIED HUMAN SIGNERS</h3>' +
          prov.human_signers
            .map(function (h) {
              var isActive = state.blameSignerFilter === h.label;
              return (
                '<button type="button" class="affected-file-row affected-file-btn' +
                (isActive ? ' is-active' : '') +
                '" data-prov-signer="' +
                escapeHtml(h.label) +
                '" aria-pressed="' +
                String(isActive) +
                '">' +
                '<span class="mono text-xs">' +
                escapeHtml(h.label) +
                '</span>' +
                '<span class="badge badge-ok">' +
                h.revisions +
                ' rev</span>' +
                '</button>'
              );
            })
            .join('') +
          '<h3 class="section-label mt-2 mb-2">VERIFIED AGENT RUNS</h3>' +
          prov.agent_runs
            .map(function (a) {
              return (
                '<button type="button" class="affected-file-row affected-file-btn" data-prov-agent-run="' +
                escapeHtml(a.run_prefix) +
                '">' +
                '<span class="mono text-xs">' +
                escapeHtml(a.run_prefix + ' (' + a.workload + ')') +
                '</span>' +
                '<span class="badge badge-accent">' +
                a.revisions +
                ' rev \u2192</span>' +
                '</button>'
              );
            })
            .join('');

        provBody.querySelectorAll('[data-prov-signer]').forEach(function (btn) {
          btn.addEventListener('click', function () {
            var signer = btn.getAttribute('data-prov-signer');
            state.blameSignerFilter = state.blameSignerFilter === signer ? '' : signer;
            appendCliLog(
              '$ ord provenance ' + state.selectedProvenanceRevset + ' --format json',
              window.OrdCliEnvelope.buildProvenance(
                Object.assign({ revset: state.selectedProvenanceRevset, keys: kt.keys }, prov)
              )
            );
            var msg = state.blameSignerFilter
              ? 'Highlighted lines signed by ' + state.blameSignerFilter + '.'
              : 'Cleared signer highlight filter.';
            document.getElementById('key-trust-feedback').textContent = msg;
            announceStatus(msg);
            renderKeyTrustBlame();
          });
        });

        provBody.querySelectorAll('[data-prov-agent-run]').forEach(function (btn) {
          btn.addEventListener('click', function () {
            var runPrefix = btn.getAttribute('data-prov-agent-run');
            state.agentStatusFilter = 'all';
            state.selectedAgentRun = runPrefix;
            var run = state.data.agentGuardrails.runs.find(function (r) {
              return r.prefix === runPrefix;
            });
            appendCliLog(
              '$ ord agent show ' + runPrefix + ' --stat --json',
              cliEnvelope('agent show', run || { run_prefix: runPrefix })
            );
            announceStatus('Opened Agent Guardrails for run ' + runPrefix + '.');
            renderAgentGuardrails();
            switchView('agent-guardrails');
          });
        });
      }, {
        getKey: function (el) {
          if (!el || !el.getAttribute) return null;
          return el.getAttribute('data-prov-signer') || el.getAttribute('data-prov-agent-run');
        }
      });
      document.getElementById('provenance-advisory-note').textContent = prov.advisory_note;
      if (controls) {
        controls.renderKeyLifecycleBar(state, renderKeyTrustBlame);
      }
    }

    /* ── View 9: Hosted Policy Gates Rendering ────────────────────────────── */

    function renderHostedPolicy() {
      var hp = state.data.hostedPolicy;
      var st = hp.status;
      var hEv = window.OrdTrustHostedEvents || {};
      var statusIn = function () { return hEv.buildHostedStatusInput ? hEv.buildHostedStatusInput(hp) : st; };
      var previewIn = function (p) { return hEv.buildHostedPreviewInput ? hEv.buildHostedPreviewInput(hp, p, state.hostedDisabledItems) : p; };
      var policyIn = function (r, dry) { return hEv.buildHostedPolicyInput ? hEv.buildHostedPolicyInput(r, dry) : Object.assign({ dry_run: dry }, r); };
      var preset = hp.previewPresets[state.selectedHostedPreset] || hp.previewPresets['strict-evidence'];
      var release =
        hp.policyReleases.find(function (r) {
          return r.id === state.selectedHostedRelease;
        }) || hp.policyReleases[0];

      var syncBadge = document.getElementById('hosted-sync-badge');
      syncBadge.textContent = !st.enrolled
        ? 'unenrolled'
        : st.sync_enabled
          ? 'sync enabled'
          : 'sync disabled';
      syncBadge.className = !st.enrolled
        ? 'badge badge-warn'
        : st.sync_enabled
          ? 'badge badge-ok'
          : 'badge badge-warn';

      var targetOpts = ['refs/heads/main', 'refs/heads/release/1.4', 'refs/heads/staging'];
      if (targetOpts.indexOf(st.target) === -1) targetOpts.unshift(st.target);

      var teamRevealed = Boolean(state.revealedFields['hosted-team']);
      var pubRevealed = Boolean(state.revealedFields['hosted-publisher']);
      var statusMetaEl = document.getElementById('hosted-status-meta');
      preserveFocus(statusMetaEl, function () {
        statusMetaEl.innerHTML =
          '<div class="kv-row kv-row-control">' +
          '<label class="kv-label" for="hosted-target-select">Target ref</label>' +
          '<select id="hosted-target-select" class="compact-select" aria-label="Target ref">' +
          targetOpts
            .map(function (t) {
              return (
                '<option value="' +
                escapeHtml(t) +
                '"' +
                (st.target === t ? ' selected' : '') +
                '>' +
                escapeHtml(t) +
                '</option>'
              );
            })
            .join('') +
          '</select>' +
          '</div>' +
          '<div class="kv-row kv-row-control">' +
          '<span class="kv-label">Team ID</span>' +
          '<button type="button" class="inline-copy-btn' +
          (teamRevealed ? ' is-revealed' : '') +
          '" data-copy-reveal="hosted-team" aria-expanded="' +
          String(teamRevealed) +
          '">' +
          escapeHtml(teamRevealed ? st.team : st.team.slice(0, 12) + '...') +
          ' \u00b7 Copy</button>' +
          '</div>' +
          '<div class="kv-row kv-row-control">' +
          '<span class="kv-label">Publisher key</span>' +
          '<button type="button" class="inline-copy-btn' +
          (pubRevealed ? ' is-revealed' : '') +
          '" data-copy-reveal="hosted-publisher" aria-expanded="' +
          String(pubRevealed) +
          '">' +
          escapeHtml(
            pubRevealed
              ? st.trusted_policy_publisher
              : st.trusted_policy_publisher.slice(0, 12) + '...'
          ) +
          ' \u00b7 Copy</button>' +
          '</div>' +
          '<div class="kv-row kv-row-control">' +
          '<span class="kv-label">Active policy</span>' +
          '<button type="button" class="inline-link-btn" id="hosted-active-policy-btn">v' +
          st.active_policy_version +
          ' \u00b7 Inspect</button>' +
          '</div>';

        var targetSel = document.getElementById('hosted-target-select');
        if (targetSel) {
          targetSel.addEventListener('change', function (e) {
            st.target = e.target.value;
            preset.target = e.target.value;
            preset.preview_digest = computeHostedPreviewDigest(preset, state.hostedDisabledItems);
            appendCliLog('$ ord hosted status --json', window.OrdCliEnvelope.buildHosted('status', statusIn()));
            var msg = 'Updated target ref to ' + st.target + '.';
            document.getElementById('hosted-sync-feedback').textContent = msg;
            announceStatus(msg);
            renderHostedPolicy();
          });
        }

        statusMetaEl.querySelectorAll('[data-copy-reveal]').forEach(function (btn) {
          btn.addEventListener('click', function () {
            var key = btn.getAttribute('data-copy-reveal');
            state.revealedFields[key] = !state.revealedFields[key];
            var val = key === 'hosted-team' ? st.team : st.trusted_policy_publisher;
            var lbl = key === 'hosted-team' ? 'Team ID' : 'Publisher key';
            copyValueText(lbl, val, document.getElementById('hosted-sync-feedback'), '[data-copy-reveal="' + key + '"]');
            appendCliLog('$ ord hosted status --json', window.OrdCliEnvelope.buildHosted('status', statusIn()));
            renderHostedPolicy();
          });
        });

        var activePolicyBtn = document.getElementById('hosted-active-policy-btn');
        if (activePolicyBtn) {
          activePolicyBtn.addEventListener('click', function () {
            var activeRel =
              hp.policyReleases.find(function (r) {
                return r.version === st.active_policy_version;
              }) || hp.policyReleases[0];
            if (activeRel) {
              state.selectedHostedRelease = activeRel.id;
            }
            appendCliLog('$ ord hosted status --json', window.OrdCliEnvelope.buildHosted('status', statusIn()));
            var msg = 'Focused active policy release v' + st.active_policy_version + '.';
            document.getElementById('hosted-sync-feedback').textContent = msg;
            announceStatus(msg);
            renderHostedPolicy();
          });
        }
      }, {
        getKey: function (el) {
          if (!el || !el.getAttribute) return null;
          return el.id || el.getAttribute('data-copy-reveal');
        }
      });

      var toggleBtn = document.getElementById('hosted-toggle-sync-btn');
      toggleBtn.textContent = st.sync_enabled
        ? 'Disable Sync (disable-sync)'
        : 'Enable Sync (enable-sync)';

      /* Preview Pane */
      document.getElementById('hosted-preset-select').value = state.selectedHostedPreset;
      var retSteps = [30, 90, 180, 365];
      var retIdx = retSteps.indexOf(preset.retention_days);
      if (retIdx === -1) retIdx = 1;
      var expSteps = [14, 30, 60, 90];
      var expIdx = expSteps.indexOf(preset.cancellation_export_days);
      if (expIdx === -1) expIdx = 1;
      var digestRevealed = Boolean(state.revealedFields['hosted-digest']);

      var previewMetaEl = document.getElementById('hosted-preview-meta');
      preserveFocus(previewMetaEl, function () {
        previewMetaEl.innerHTML =
          '<div class="kv-row kv-row-control">' +
          '<label class="kv-label" for="hosted-preview-target-select">Target</label>' +
          '<select id="hosted-preview-target-select" class="compact-select" aria-label="Preview target ref">' +
          targetOpts
            .map(function (t) {
              return (
                '<option value="' +
                escapeHtml(t) +
                '"' +
                (preset.target === t ? ' selected' : '') +
                '>' +
                escapeHtml(t) +
                '</option>'
              );
            })
            .join('') +
          '</select>' +
          '</div>' +
          '<div class="kv-row kv-row-control">' +
          '<span class="kv-label">Retention</span>' +
          '<div class="kv-control-group">' +
          '<span class="kv-val">' +
          preset.retention_days +
          'd</span>' +
          '<div class="inline-stepper">' +
          '<button type="button" class="stepper-btn" data-hosted-ret-step="-1" aria-label="Decrease retention days"' +
          (retIdx <= 0 ? ' disabled' : '') +
          '>-</button>' +
          '<button type="button" class="stepper-btn" data-hosted-ret-step="1" aria-label="Increase retention days"' +
          (retIdx >= retSteps.length - 1 ? ' disabled' : '') +
          '>+</button>' +
          '</div>' +
          '<span class="mono text-muted text-xs">exp ' +
          preset.cancellation_export_days +
          'd</span>' +
          '<div class="inline-stepper">' +
          '<button type="button" class="stepper-btn" data-hosted-exp-step="-1" aria-label="Decrease export window days"' +
          (expIdx <= 0 ? ' disabled' : '') +
          '>-</button>' +
          '<button type="button" class="stepper-btn" data-hosted-exp-step="1" aria-label="Increase export window days"' +
          (expIdx >= expSteps.length - 1 ? ' disabled' : '') +
          '>+</button>' +
          '</div>' +
          '</div>' +
          '</div>' +
          '<div class="kv-row kv-row-control">' +
          '<span class="kv-label">Preview digest</span>' +
          '<button type="button" class="inline-copy-btn' +
          (digestRevealed ? ' is-revealed' : '') +
          '" data-copy-reveal="hosted-digest" aria-expanded="' +
          String(digestRevealed) +
          '">' +
          escapeHtml(
            digestRevealed ? preset.preview_digest : preset.preview_digest.slice(0, 16) + '...'
          ) +
          ' \u00b7 Copy</button>' +
          '</div>';

        var previewTargetSel = document.getElementById('hosted-preview-target-select');
        if (previewTargetSel) {
          previewTargetSel.addEventListener('change', function (e) {
            preset.target = e.target.value;
            st.target = e.target.value;
            preset.preview_digest = computeHostedPreviewDigest(preset, state.hostedDisabledItems);
            appendCliLog(
              '$ ord hosted preview --target ' + preset.target + ' --json',
              window.OrdCliEnvelope.buildHosted('preview', previewIn(preset))
            );
            announceStatus('Preview target set to ' + preset.target + '.');
            renderHostedPolicy();
          });
        }

        previewMetaEl.querySelectorAll('[data-hosted-ret-step]').forEach(function (stepBtn) {
          stepBtn.addEventListener('click', function () {
            var delta = parseInt(stepBtn.getAttribute('data-hosted-ret-step'), 10);
            var nextIdx = Math.max(0, Math.min(retSteps.length - 1, retIdx + delta));
            if (nextIdx === retIdx) return;
            preset.retention_days = retSteps[nextIdx];
            preset.preview_digest = computeHostedPreviewDigest(preset, state.hostedDisabledItems);
            appendCliLog(
              '$ ord hosted preview --target ' + preset.target + ' --json',
              window.OrdCliEnvelope.buildHosted('preview', previewIn(preset))
            );
            announceStatus('Retention updated to ' + preset.retention_days + 'd.');
            renderHostedPolicy();
          });
        });

        previewMetaEl.querySelectorAll('[data-hosted-exp-step]').forEach(function (stepBtn) {
          stepBtn.addEventListener('click', function () {
            var delta = parseInt(stepBtn.getAttribute('data-hosted-exp-step'), 10);
            var nextIdx = Math.max(0, Math.min(expSteps.length - 1, expIdx + delta));
            if (nextIdx === expIdx) return;
            preset.cancellation_export_days = expSteps[nextIdx];
            preset.preview_digest = computeHostedPreviewDigest(preset, state.hostedDisabledItems);
            appendCliLog(
              '$ ord hosted preview --target ' + preset.target + ' --json',
              window.OrdCliEnvelope.buildHosted('preview', previewIn(preset))
            );
            announceStatus('Export window updated to ' + preset.cancellation_export_days + 'd.');
            renderHostedPolicy();
          });
        });

        previewMetaEl.querySelectorAll('[data-copy-reveal]').forEach(function (btn) {
          btn.addEventListener('click', function () {
            var key = btn.getAttribute('data-copy-reveal');
            state.revealedFields[key] = !state.revealedFields[key];
            copyValueText('Preview digest', preset.preview_digest, document.getElementById('hosted-policy-feedback'), '[data-copy-reveal="' + key + '"]');
            appendCliLog(
              '$ ord hosted preview --target ' + preset.target + ' --json',
              window.OrdCliEnvelope.buildHosted('preview', previewIn(preset))
            );
            renderHostedPolicy();
          });
        });
      }, {
        getKey: function (el) {
          if (!el || !el.getAttribute) return null;
          if (el.id) return 'id:' + el.id;
          var retStep = el.getAttribute('data-hosted-ret-step');
          if (retStep !== null) return 'hosted-ret-step:' + retStep;
          var expStep = el.getAttribute('data-hosted-exp-step');
          if (expStep !== null) return 'hosted-exp-step:' + expStep;
          var copyReveal = el.getAttribute('data-copy-reveal');
          if (copyReveal !== null) return 'copy-reveal:' + copyReveal;
          return null;
        }
      });

      var previewListsEl = document.getElementById('hosted-preview-lists');
      preserveFocus(previewListsEl, function () {
        var renderToggleChips = function (kind, items) {
          return items
            .map(function (val) {
              var isOff = Boolean(
                state.hostedDisabledItems[kind] && state.hostedDisabledItems[kind][val]
              );
              return (
                '<button type="button" class="policy-toggle-chip' +
                (isOff ? ' is-off' : ' is-active') +
                '" data-hosted-toggle-kind="' +
                kind +
                '" data-hosted-toggle-val="' +
                escapeHtml(val) +
                '" aria-pressed="' +
                String(!isOff) +
                '">' +
                escapeHtml(val) +
                '</button>'
              );
            })
            .join('');
        };
        previewListsEl.innerHTML =
          '<h3 class="section-label mb-2">GRANTS</h3>' +
          '<div class="tag-list mb-2">' +
          renderToggleChips('grants', preset.grants) +
          '</div>' +
          '<h3 class="section-label mb-2">TRANSFERS</h3>' +
          '<div class="tag-list mb-2">' +
          renderToggleChips('transfers', preset.transfers) +
          '</div>' +
          '<h3 class="section-label mb-2">APPROVED EVIDENCE CLASSES</h3>' +
          '<div class="tag-list">' +
          renderToggleChips('evidence', preset.evidence) +
          '</div>';

        previewListsEl.querySelectorAll('[data-hosted-toggle-kind]').forEach(function (btn) {
          btn.addEventListener('click', function () {
            var kind = btn.getAttribute('data-hosted-toggle-kind');
            var val = btn.getAttribute('data-hosted-toggle-val');
            if (!state.hostedDisabledItems[kind]) state.hostedDisabledItems[kind] = {};
            state.hostedDisabledItems[kind][val] = !state.hostedDisabledItems[kind][val];
            var isEnabled = !state.hostedDisabledItems[kind][val];
            preset.preview_digest = computeHostedPreviewDigest(preset, state.hostedDisabledItems);
            appendCliLog(
              '$ ord hosted preview --target ' + preset.target + ' --json',
              window.OrdCliEnvelope.buildHosted('preview', previewIn(preset))
            );
            announceStatus(
              (isEnabled ? 'Enabled ' : 'Disabled ') + val + ' in enrollment preview.'
            );
            renderHostedPolicy();
          });
        });
      }, {
        getKey: function (el) {
          if (!el || !el.getAttribute) return null;
          return (
            (el.getAttribute('data-hosted-toggle-kind') || '') +
            ':' +
            (el.getAttribute('data-hosted-toggle-val') || '')
          );
        }
      });

      /* Policy Release Import Pane */
      syncSelectOptions(
        document.getElementById('hosted-release-select'),
        hp.policyReleases.map(function (r) { return { value: r.id, label: r.id }; }),
        release.id
      );
      var releaseMetaEl = document.getElementById('hosted-release-meta');
      preserveFocus(releaseMetaEl, function () {
        releaseMetaEl.innerHTML =
          '<div class="kv-row kv-row-control">' +
          '<span class="kv-label">Release version</span>' +
          '<button type="button" class="inline-link-btn" id="hosted-cycle-release-btn">v' +
          release.version +
          ' \u00b7 Switch</button>' +
          '</div>' +
          '<div class="kv-row kv-row-control">' +
          '<span class="kv-label">Publisher signature</span>' +
          '<button type="button" class="badge badge-ok badge-mono badge-btn" id="hosted-sig-jump-btn">PASS \u00b7 Verify key \u2192</button>' +
          '</div>' +
          '<div class="kv-row kv-row-control">' +
          '<span class="kv-label">Activation state</span>' +
          '<button type="button" class="badge ' +
          (release.activated ? 'badge-ok' : 'badge-warn') +
          ' badge-btn" id="hosted-state-dryrun-btn">' +
          (release.activated ? 'active \u00b7 Re-verify' : 'staged \u00b7 Dry-run') +
          '</button>' +
          '</div>';

        var cycleRelBtn = document.getElementById('hosted-cycle-release-btn');
        if (cycleRelBtn) {
          cycleRelBtn.addEventListener('click', function () {
            var curIdx = hp.policyReleases.findIndex(function (r) {
              return r.id === release.id;
            });
            var nextRel = hp.policyReleases[(curIdx + 1) % hp.policyReleases.length];
            if (nextRel) {
              state.selectedHostedRelease = nextRel.id;
              appendCliLog(
                '$ ord hosted policy-import ' + nextRel.id + ' --dry-run --json',
                window.OrdCliEnvelope.buildHosted('policy-import', policyIn(nextRel, true))
              );
              announceStatus('Switched policy release to v' + nextRel.version + '.');
              renderHostedPolicy();
            }
          });
        }

        var sigJumpBtn = document.getElementById('hosted-sig-jump-btn');
        if (sigJumpBtn) {
          sigJumpBtn.addEventListener('click', function () {
            appendCliLog('$ ord key list --json', window.OrdCliEnvelope.buildKeyList(state.data.keyTrustBlame.keys));
            announceStatus('Opened Key Trust & Blame to inspect publisher signing key.');
            renderKeyTrustBlame();
            switchView('key-trust-blame');
          });
        }

        var stateDryRunBtn = document.getElementById('hosted-state-dryrun-btn');
        if (stateDryRunBtn) {
          stateDryRunBtn.addEventListener('click', function () {
            var dryRunMsg =
              'Dry-run PASS for ' + release.id + ' (signature & chain verified; not activated).';
            document.getElementById('hosted-policy-feedback').textContent = dryRunMsg;
            announceStatus(dryRunMsg);
            appendCliLog(
              '$ ord hosted policy-import ' + release.id + ' --dry-run --json',
              window.OrdCliEnvelope.buildHosted('policy-import', policyIn(release, true))
            );
          });
        }
      }, {
        getKey: function (el) {
          return el ? el.id : null;
        }
      });

      document.getElementById('hosted-release-cmd').textContent =
        '$ ord hosted policy-import ' + release.id + ' --dry-run --json';
      document.getElementById('hosted-release-deltas').textContent = release.rule_deltas.join('\n');
      var activateBtn = document.getElementById('hosted-activate-policy-btn');
      if (release.activated && activateBtn && document.activeElement === activateBtn) {
        moveFocusSafely(['#hosted-dry-run-btn', '#hosted-release-select']);
      }
      if (activateBtn) {
        activateBtn.disabled = release.activated;
      }
      if (controls) {
        controls.renderHostedSyncBar(state, renderHostedPolicy);
      }
    }

    // app.js replaces its state object on reset, so re-read it on every entry.
    function bind(fn) {
      return function () {
        state = ctx.getState();
        return fn.apply(null, arguments);
      };
    }

    if (window.OrdTrustHostedCli && typeof window.OrdTrustHostedCli.register === 'function') window.OrdTrustHostedCli.register({ getState: ctx.getState, cliEnvelope: cliEnvelope, computeHostedPreviewDigest: computeHostedPreviewDigest, renderKeyTrustBlame: bind(renderKeyTrustBlame), renderHostedPolicy: bind(renderHostedPolicy) });
    return {
      renderKeyTrustBlame: bind(renderKeyTrustBlame), renderHostedPolicy: bind(renderHostedPolicy)
    };
  }

  window.OrdTrustHostedViews = { create: create };
})();
