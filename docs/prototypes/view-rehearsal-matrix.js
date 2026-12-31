/* Extracted from app.js; Rehearsal Matrix view rendering & event wiring. */
(function () {
  'use strict';

  function create(ctx) {
    var state = ctx.getState();
    var bound = false;
    var announceStatus = ctx.announceStatus;
    var appendCliLog = ctx.appendCliLog;
    var cliEnvelope = ctx.cliEnvelope;
    var conflictIdForPath = ctx.conflictIdForPath;
    var copyCliText = ctx.copyCliText;
    var copyValueText = ctx.copyValueText;
    var escapeHtml = ctx.escapeHtml;
    var formatCliJson = ctx.formatCliJson;
    var preserveFocus = ctx.preserveFocus;
    var renderConflictResolver = ctx.renderConflictResolver;
    var switchView = ctx.switchView;
    var syncSelectOptions = ctx.syncSelectOptions;

    function pairKey(aId, bId) {
      return aId < bId ? aId + '|' + bId : bId + '|' + aId;
    }

    function buildRehearsalPairsPayload() {
      var reh = state.data.rehearsal;
      var active = reh.candidates.filter(function (c) {
        return c.availability === 'available' && c.selected;
      });
      var pairs = [];
      for (var i = 0; i < active.length; i++) {
        for (var j = i + 1; j < active.length; j++) {
          var key = pairKey(active[i].id, active[j].id);
          var entry = reh.pairMatrix[key] || {
            a: active[i].id,
            b: active[j].id,
            class: 'clean_disjoint',
            shared_paths: [],
            conflicts: [],
            error: null
          };
          pairs.push({
            a: i,
            b: j,
            pair_ids: [active[i].id, active[j].id],
            class: entry.class,
            shared_paths: entry.shared_paths,
            conflicts: entry.conflicts.map(function (c) {
              return { path: c.path, kind: c.kind };
            }),
            error: entry.error
          });
        }
      }
      return window.OrdCliEnvelope.buildRehearsePairsData({
        base: Object.assign({ name: reh.base }, reh.bases[reh.base] || reh.bases.main),
        complete: true,
        overlay_cap_bytes: Math.round((Number(reh.overlayCapMib) || 64) * 1024 * 1024),
        candidates: active.map(function (c, idx) {
          return {
            index: idx,
            source: c.source,
            name: c.id + ' ' + c.name,
            head: c.head,
            availability: c.availability,
            state: 'rehearsed'
          };
        }),
        pairs: pairs
      });
    }

    function buildRehearsalInventoryPayload() {
      var reh = state.data.rehearsal;
      return {
        schema: 'pqvcs/rehearsal-inventory/v1',
        limit: 256,
        total: reh.candidates.length,
        truncated: false,
        omitted: 0,
        candidates: reh.candidates.map(function (c) {
          return {
            source: c.source,
            name: c.id + ' ' + c.name,
            head: c.head,
            base: reh.base,
            state: c.state,
            reason: c.reason,
            next_step: c.next_step
          };
        })
      };
    }

    function renderRehearsalMatrix() {
      var reh = state.data.rehearsal;
      var active = reh.candidates.filter(function (c) {
        return c.availability === 'available' && c.selected;
      });
      var usedMib = active.reduce(function (acc, c) {
        return acc + c.overlayMib;
      }, 0);

      document.getElementById('rehearsal-candidates-heading').textContent =
        'CANDIDATES \u00b7 ' + reh.candidates.length + ' local';
      syncSelectOptions(
        document.getElementById('rehearsal-base-select'),
        Object.keys(reh.bases).map(function (b) { return { value: b, label: b }; }),
        reh.base
      );
      document.getElementById('rehearsal-cap-summary').textContent =
        'Base: ' + reh.base + ' \u00b7 Cap: ' + usedMib + ' / ' + reh.overlayCapMib + ' MiB';
      document.getElementById('rehearsal-matrix-dims').textContent =
        active.length + ' \u00d7 ' + active.length + ' active';

      var listEl = document.getElementById('rehearsal-candidate-list');
      preserveFocus(listEl, function () {
        listEl.innerHTML = reh.candidates
          .map(function (c) {
            var isAvail = c.availability === 'available';
            var rowCls = 'candidate-row' + (isAvail && c.selected ? ' is-checked' : '') + (!isAvail ? ' is-disabled' : '');
            return (
              '<li class="' +
              rowCls +
              '">' +
              '<label class="candidate-label">' +
              '<input type="checkbox" data-rehearse-candidate="' +
              escapeHtml(c.id) +
              '"' +
              (c.selected ? ' checked' : '') +
              (!isAvail ? ' disabled' : '') +
              '>' +
              '<span>' +
              escapeHtml(c.id + ' ' + c.name) +
              '</span>' +
              '</label>' +
              '<span class="code-chip">(' +
              escapeHtml(c.state) +
              ')</span>' +
              '</li>'
            );
          })
          .join('');

        listEl.querySelectorAll('[data-rehearse-candidate]').forEach(function (cb) {
          cb.addEventListener('change', function () {
            var cid = cb.getAttribute('data-rehearse-candidate');
            var target = reh.candidates.find(function (item) {
              return item.id === cid;
            });
            if (!target || target.availability !== 'available') return;
            target.selected = cb.checked;
            var nextActive = reh.candidates.filter(function (item) {
              return item.availability === 'available' && item.selected;
            });
            if (nextActive.length >= 2) {
              state.rehearsalSelectedPair = pairKey(nextActive[0].id, nextActive[1].id);
            } else {
              state.rehearsalSelectedPair = '';
            }
            var cmd = '$ ord rehearse pairs --base ' + reh.base + ' --json';
            var jsonOut = cliEnvelope('rehearse pairs', buildRehearsalPairsPayload());
            state.rehearsalLastCmd = cmd;
            state.rehearsalLastJson = jsonOut;
            appendCliLog(cmd, jsonOut);
            var toggleAction = target.selected ? 'Included' : 'Excluded';
            var matrixSummary =
              nextActive.length >= 2
                ? nextActive.length + ' \u00d7 ' + nextActive.length + ' active matrix.'
                : 'Select at least two ready candidates to rehearse pairwise merges.';
            announceStatus(toggleAction + ' ' + target.id + ' (' + target.name + '); ' + matrixSummary);
            renderRehearsalMatrix();
          });
        });
      }, {
        getKey: function (el) {
          return el && el.getAttribute ? el.getAttribute('data-rehearse-candidate') : null;
        }
      });

      /* Matrix Table */
      var tableEl = document.getElementById('rehearsal-matrix-table');
      preserveFocus(tableEl, function () {
        var tableCaption =
          '<caption class="sr-only">Pairwise merge rehearsal compatibility matrix</caption>';
        if (active.length < 2) {
          tableEl.innerHTML =
            tableCaption +
            '<tbody><tr><td style="padding: 20px;" class="text-muted">Select at least two ready candidates to rehearse pairwise merges.</td></tr></tbody>';
        } else {
          var headRow =
            '<thead><tr><th scope="col">Pair</th>' +
            active
              .map(function (c) {
                return '<th scope="col">' + escapeHtml(c.id) + '</th>';
              })
              .join('') +
            '</tr></thead>';
          var bodyRows = active
            .map(function (rowCand) {
              var cells = active
                .map(function (colCand) {
                  if (rowCand.id === colCand.id) {
                    return '<td class="matrix-cell-diag">\u2014</td>';
                  }
                  var k = pairKey(rowCand.id, colCand.id);
                  var cellKey = rowCand.id + '|' + colCand.id;
                  var pair = reh.pairMatrix[k] || {
                    class: 'clean_disjoint',
                    conflicts: [],
                    shared_paths: []
                  };
                  var isSel = state.rehearsalSelectedPair === k;
                  var btnCls = 'matrix-cell-btn';
                  var label = 'Clean';
                  if (pair.class === 'conflict') {
                    btnCls += ' is-conflict';
                    label = 'Conflict (' + pair.conflicts.length + ')';
                  } else if (pair.class === 'clean_overlap') {
                    btnCls += ' is-overlap';
                    label = 'Clean (overlap)';
                  } else {
                    btnCls += ' is-clean';
                  }
                  if (isSel) {
                    btnCls += ' is-selected';
                  }
                  var pairAriaLabel =
                    'Rehearse pair ' + rowCand.id + ' and ' + colCand.id + ': ' + label;
                  return (
                    '<td><button type="button" class="' +
                    btnCls +
                    '" data-rehearse-pair="' +
                    escapeHtml(k) +
                    '" data-rehearse-cell="' +
                    escapeHtml(cellKey) +
                    '" aria-label="' +
                    escapeHtml(pairAriaLabel) +
                    '" aria-pressed="' +
                    String(isSel) +
                    '">' +
                    escapeHtml(label) +
                    '</button></td>'
                  );
                })
                .join('');
              return '<tr><th scope="row">' + escapeHtml(rowCand.id) + '</th>' + cells + '</tr>';
            })
            .join('');
          tableEl.innerHTML = tableCaption + headRow + '<tbody>' + bodyRows + '</tbody>';

          tableEl.querySelectorAll('[data-rehearse-pair]').forEach(function (btn) {
            btn.addEventListener('click', function () {
              state.rehearsalSelectedPair = btn.getAttribute('data-rehearse-pair');
              var parts = state.rehearsalSelectedPair.split('|');
              var cmd =
                '$ ord rehearse pairs --base ' +
                reh.base +
                ' --candidate ' +
                parts[0] +
                ' --candidate ' +
                parts[1] +
                ' --json';
              var jsonOut = cliEnvelope('rehearse pairs', buildRehearsalPairsPayload());
              state.rehearsalLastCmd = cmd;
              state.rehearsalLastJson = jsonOut;
              document.getElementById('rehearsal-feedback').textContent = '';
              appendCliLog(cmd, jsonOut);
              renderRehearsalMatrix();
            });
          });
        }
      });

      /* Right Pair Inspector */
      var inspectorTitle = document.getElementById('rehearsal-inspector-title');
      var inspectorBadge = document.getElementById('rehearsal-inspector-badge');
      var inspectorBody = document.getElementById('rehearsal-inspector-body');
      var selectedPair = reh.pairMatrix[state.rehearsalSelectedPair];
      if (!selectedPair && active.length >= 2) {
        state.rehearsalSelectedPair = pairKey(active[0].id, active[1].id);
        selectedPair = reh.pairMatrix[state.rehearsalSelectedPair];
      }

      if (!selectedPair) {
        inspectorTitle.textContent = 'PAIR INSPECTOR';
        inspectorBadge.textContent = 'no pair';
        inspectorBadge.className = 'badge';
        inspectorBody.innerHTML =
          '<div class="notice-bar">Select two ready candidates in the left rail to inspect pairwise merge conflicts.</div>';
      } else {
        inspectorTitle.textContent =
          'PAIR INSPECTOR \u00b7 ' + selectedPair.a + ' \u00d7 ' + selectedPair.b;
        if (selectedPair.class === 'conflict') {
          var c0 = selectedPair.conflicts[0];
          inspectorBadge.textContent = selectedPair.conflicts.length + ' conflict';
          inspectorBadge.className = 'badge badge-danger';
          inspectorBody.innerHTML =
            '<button type="button" class="affected-file-row affected-file-btn mb-2" data-rehearsal-open-file="' +
            escapeHtml(c0.path) +
            '" aria-label="' +
            escapeHtml(c0.path) +
            ' line ' +
            escapeHtml(c0.line) +
            ', open in Conflict Resolver">' +
            '<span class="mono" style="font-size: 12px; font-weight: 600;">' +
            escapeHtml(c0.path) +
            '</span> ' +
            '<span class="mono text-muted" style="font-size: var(--text-xs);">line ' +
            escapeHtml(c0.line) +
            ' \u2192</span>' +
            '</button>' +
            '<div class="conflict-preview-box" tabindex="0" role="region" aria-label="Conflict preview">' +
            '<div class="conflict-marker-row">&lt;&lt;&lt;&lt;&lt;&lt;&lt; ' +
            escapeHtml(c0.leftLabel) +
            '</div>' +
            '<div class="conflict-del-row">' +
            escapeHtml(c0.leftCode) +
            '</div>' +
            '<div class="conflict-marker-row">=======</div>' +
            '<div class="conflict-add-row">' +
            escapeHtml(c0.rightCode) +
            '</div>' +
            '<div class="conflict-marker-row">&gt;&gt;&gt;&gt;&gt;&gt;&gt; ' +
            escapeHtml(c0.rightLabel) +
            '</div>' +
            '</div>';
        } else if (selectedPair.class === 'clean_overlap') {
          inspectorBadge.textContent = 'clean overlap';
          inspectorBadge.className = 'badge badge-accent';
          inspectorBody.innerHTML =
            '<div class="notice-bar mb-2">Same file touched without conflicting hunks.</div>' +
            selectedPair.shared_paths
              .map(function (p) {
                return (
                  '<button type="button" class="affected-file-row affected-file-btn" data-rehearsal-open-file="' +
                  escapeHtml(p) +
                  '" aria-label="' +
                  escapeHtml(p) +
                  ' clean, inspect in Conflict Resolver">' +
                  '<span class="mono" style="font-size: 12px;">' +
                  escapeHtml(p) +
                  '</span> <span class="badge badge-ok">clean \u2192</span></button>'
                );
              })
              .join('');
        } else {
          inspectorBadge.textContent = 'clean disjoint';
          inspectorBadge.className = 'badge badge-ok';
          inspectorBody.innerHTML =
            '<div class="notice-bar">Disjoint file sets; merges cleanly onto <code class="mono">' +
            escapeHtml(reh.base) +
            '</code> with zero conflicts.</div>';
        }

        inspectorBody.querySelectorAll('[data-rehearsal-open-file]').forEach(function (btn) {
          btn.addEventListener('click', function () {
            var filePath = btn.getAttribute('data-rehearsal-open-file');
            state.selectedConflictId = conflictIdForPath(filePath);
            var cmd =
              '$ ord rehearse pairs --base ' +
              reh.base +
              ' --candidate ' +
              selectedPair.a +
              ' --candidate ' +
              selectedPair.b +
              ' --json';
            var jsonOut = cliEnvelope('rehearse pairs', buildRehearsalPairsPayload());
            state.rehearsalLastCmd = cmd;
            state.rehearsalLastJson = jsonOut;
            appendCliLog(cmd, jsonOut);
            announceStatus('Opened ' + filePath + ' in Conflict Resolver.');
            renderConflictResolver();
            switchView('conflict-resolver');
          });
        });
      }

      var capBudgets = [32, 64, 128];
      var capIdx = capBudgets.indexOf(reh.overlayCapMib);
      if (capIdx === -1) capIdx = 1;
      var overlayStatsEl = document.getElementById('rehearsal-overlay-stats');
      preserveFocus(overlayStatsEl, function () {
        overlayStatsEl.innerHTML =
          '<div class="kv-row kv-row-control">' +
          '<label class="kv-label" for="rehearsal-inspector-base-select">Base revision</label>' +
          '<select id="rehearsal-inspector-base-select" class="compact-select" aria-label="Base revision">' +
          '<option value="main"' +
          (reh.base === 'main' ? ' selected' : '') +
          '>main</option>' +
          '<option value="release/1.4"' +
          (reh.base === 'release/1.4' ? ' selected' : '') +
          '>release/1.4</option>' +
          '</select>' +
          '</div>' +
          '<div class="kv-row kv-row-control">' +
          '<span class="kv-label">Overlay cap usage</span>' +
          '<div class="kv-control-group">' +
          '<span class="kv-val">' +
          usedMib +
          ' / ' +
          reh.overlayCapMib +
          ' MiB</span>' +
          '<div class="inline-stepper">' +
          '<button type="button" class="stepper-btn" data-cap-step="-1" aria-label="Decrease overlay cap budget"' +
          (capIdx <= 0 ? ' disabled' : '') +
          '>-</button>' +
          '<button type="button" class="stepper-btn" data-cap-step="1" aria-label="Increase overlay cap budget"' +
          (capIdx >= capBudgets.length - 1 ? ' disabled' : '') +
          '>+</button>' +
          '</div>' +
          '</div>' +
          '</div>' +
          '<div class="kv-row kv-row-control">' +
          '<span class="kv-label">Mutations written</span>' +
          '<button type="button" class="inline-link-btn" id="rehearsal-view-audit-log-btn">0 (read-only) \u00b7 View log</button>' +
          '</div>';

        var inspBaseSel = document.getElementById('rehearsal-inspector-base-select');
        if (inspBaseSel) {
          inspBaseSel.addEventListener('change', function (e) {
            reh.base = e.target.value;
            var cmd = '$ ord rehearse pairs --base ' + reh.base + ' --json';
            var payload = buildRehearsalPairsPayload();
            var jsonOut = cliEnvelope('rehearse pairs', payload);
            state.rehearsalLastCmd = cmd;
            state.rehearsalLastJson = jsonOut;
            document.getElementById('rehearsal-feedback').textContent =
              'Base revision updated to ' + reh.base + '.';
            appendCliLog(cmd, jsonOut);
            announceStatus('Rehearsal base set to ' + reh.base + '.');
            renderRehearsalMatrix();
          });
        }

        overlayStatsEl.querySelectorAll('[data-cap-step]').forEach(function (stepBtn) {
          stepBtn.addEventListener('click', function () {
            var delta = parseInt(stepBtn.getAttribute('data-cap-step'), 10);
            var nextIdx = Math.max(0, Math.min(capBudgets.length - 1, capIdx + delta));
            if (nextIdx === capIdx) return;
            reh.overlayCapMib = capBudgets[nextIdx];
            var cmd = '$ ord rehearse pairs --base ' + reh.base + ' --json';
            var jsonOut = cliEnvelope('rehearse pairs', buildRehearsalPairsPayload());
            state.rehearsalLastCmd = cmd;
            state.rehearsalLastJson = jsonOut;
            var capMsg = 'Overlay cap budget set to ' + reh.overlayCapMib + ' MiB.';
            document.getElementById('rehearsal-feedback').textContent = capMsg;
            appendCliLog(cmd, jsonOut);
            announceStatus(capMsg);
            renderRehearsalMatrix();
          });
        });

        var auditLogBtn = document.getElementById('rehearsal-view-audit-log-btn');
        if (auditLogBtn) {
          auditLogBtn.addEventListener('click', function () {
            appendCliLog(
              '$ ord op log --json',
              cliEnvelope('op log', {
                mutations_written: 0,
                read_only: true,
                recent_ops: state.data.opDiffEvolog.operations.length
              })
            );
            announceStatus('Opened Action Log (0 rehearsal mutations written).');
            switchView('action-log');
          });
        }
      }, {
        getKey: function (el) {
          if (!el || !el.getAttribute) return null;
          return el.id || el.getAttribute('data-cap-step');
        }
      });

      if (!state.rehearsalLastJson) {
        state.rehearsalLastJson = cliEnvelope('rehearse pairs', buildRehearsalPairsPayload());
      }
      document.getElementById('rehearsal-cli-cmd').textContent = state.rehearsalLastCmd;
      var jsonPreEl = document.getElementById('rehearsal-cli-json');
      var toggleJsonBtn = document.getElementById('rehearsal-toggle-json-btn');
      if (jsonPreEl) {
        jsonPreEl.textContent = formatCliJson(state.rehearsalLastJson);
        jsonPreEl.classList.toggle('is-collapsed', !state.rehearsalJsonExpanded);
      }
      if (toggleJsonBtn) {
        toggleJsonBtn.setAttribute('aria-expanded', state.rehearsalJsonExpanded ? 'true' : 'false');
        toggleJsonBtn.textContent = state.rehearsalJsonExpanded ? 'Collapse JSON' : 'Expand JSON';
      }
    }

    function bindEvents() {
      if (bound) return;
      bound = true;
      /* View 5: Rehearsal Matrix Events */
      document.getElementById('rehearsal-refresh-inventory-btn').addEventListener('click', function () {
        state = ctx.getState();
        var cmd = '$ ord rehearse inventory --json';
        var jsonOut = cliEnvelope('rehearse inventory', buildRehearsalInventoryPayload());
        state.rehearsalLastCmd = cmd;
        state.rehearsalLastJson = jsonOut;
        var invMsg = 'Refreshed candidate inventory (4 listed, 3 ready, 1 missing head).';
        document.getElementById('rehearsal-feedback').textContent = invMsg;
        announceStatus(invMsg);
        appendCliLog(cmd, jsonOut);
        renderRehearsalMatrix();
      });

      document.getElementById('rehearsal-base-select').addEventListener('change', function (e) {
        state = ctx.getState();
        state.data.rehearsal.base = e.target.value;
        var cmd = '$ ord rehearse pairs --base ' + state.data.rehearsal.base + ' --json';
        var payload = buildRehearsalPairsPayload();
        var jsonOut = cliEnvelope('rehearse pairs', payload);
        state.rehearsalLastCmd = cmd;
        state.rehearsalLastJson = jsonOut;
        appendCliLog(cmd, jsonOut);
        var pairCount = payload.pairs.length;
        announceStatus(
          'Rehearsal base set to ' +
            state.data.rehearsal.base +
            ' (' +
            pairCount +
            (pairCount === 1 ? ' pair' : ' pairs') +
            ').'
        );
        renderRehearsalMatrix();
      });

      document.getElementById('rehearsal-open-resolver-btn').addEventListener('click', function () {
        state = ctx.getState();
        state.selectedConflictId = 'token-rs';
        renderConflictResolver();
        switchView('conflict-resolver');
      });

      var rehearsalCopyCmdBtn = document.getElementById('rehearsal-copy-cmd-btn');
      rehearsalCopyCmdBtn.addEventListener('click', function () {
        state = ctx.getState();
        var cmd = '$ ord rehearse pairs --base ' + state.data.rehearsal.base + ' --json';
        var rawCmd = cmd.replace(/^\$\s*/, '');
        var jsonOut = cliEnvelope('rehearse pairs', buildRehearsalPairsPayload());
        state.rehearsalLastCmd = cmd; state.rehearsalLastJson = jsonOut;
        copyValueText('command', rawCmd, document.getElementById('rehearsal-feedback'), rehearsalCopyCmdBtn);
        appendCliLog(cmd, jsonOut);
        renderRehearsalMatrix();
      });

      var rehearsalCopyJsonBtn = document.getElementById('rehearsal-copy-json-btn');
      if (rehearsalCopyJsonBtn) {
        rehearsalCopyJsonBtn.addEventListener('click', function () {
        state = ctx.getState();
          var formatted = formatCliJson(state.rehearsalLastJson || cliEnvelope('rehearse pairs', buildRehearsalPairsPayload()));
          copyCliText(formatted, rehearsalCopyJsonBtn).then(function (ok) {
            var fb = document.getElementById('rehearsal-feedback');
            var msg = ok ? 'Copied formatted rehearsal JSON payload.' : 'Clipboard unavailable. Unable to copy formatted rehearsal JSON payload.';
            if (fb) fb.textContent = msg;
            if (ok) announceStatus(msg);
          });
        });
      }

      var rehearsalToggleJsonBtn = document.getElementById('rehearsal-toggle-json-btn');
      if (rehearsalToggleJsonBtn) {
        rehearsalToggleJsonBtn.addEventListener('click', function () {
        state = ctx.getState();
          state.rehearsalJsonExpanded = !state.rehearsalJsonExpanded;
          renderRehearsalMatrix();
          announceStatus(
            state.rehearsalJsonExpanded
              ? 'Expanded rehearsal CLI JSON output.'
              : 'Collapsed rehearsal CLI JSON output.'
          );
        });
      }
    }

    function bind(fn) {
      return function () {
        state = ctx.getState();
        return fn.apply(null, arguments);
      };
    }

    return {
      bindEvents: bind(bindEvents),
      renderRehearsalMatrix: bind(renderRehearsalMatrix)
    };
  }

  window.OrdRehearsalMatrixView = { create: create };
})();
