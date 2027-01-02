/* Shared interactive diff surface module (OrdInteractiveDiffSurface).
 * Extends hunk-selection.js selection state and pr-workbench.js inline action patterns
 * across Git Bridge (#bridge-diff-body), Agent Guardrails (.unified-diff-box), and Action Log (#diff-lines).
 */
(function (global) {
  'use strict';

  function defaultEscapeHtml(str) {
    return String(str === null || str === undefined ? '' : str)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }

  function diffLineStatusLabel(type) {
    if (global.OrdAriaState && typeof global.OrdAriaState.diffLineStatusLabel === 'function') {
      return global.OrdAriaState.diffLineStatusLabel(type);
    }
    if (type === 'add') return 'Added line ';
    if (type === 'del') return 'Removed line ';
    return '';
  }

  function normalizeLineType(raw) {
    if (raw === 'add' || raw === 'del') return raw;
    return 'ctx';
  }

  function groupUnifiedLines(lines, defaultFilePath) {
    var src = Array.isArray(lines) ? lines : [];
    var currentFile = defaultFilePath || '';
    var hunks = [];
    var current = null;
    var pendingMeta = [];

    src.forEach(function (line) {
      if (!line) return;
      var text = String(line.text !== undefined ? line.text : line.code !== undefined ? line.code : '');
      if (line.type === 'meta') {
        pendingMeta.push(text);
        var plusMatch = text.match(/^\+\+\+\s+(?:b\/)?(.+)$/);
        if (plusMatch && plusMatch[1] && plusMatch[1] !== '/dev/null') {
          currentFile = plusMatch[1].trim();
        }
        return;
      }
      if (line.type === 'hunk') {
        current = {
          id: 'hunk-' + hunks.length,
          header: text,
          filePath: currentFile || defaultFilePath || '',
          metaLines: pendingMeta,
          lines: []
        };
        pendingMeta = [];
        hunks.push(current);
        return;
      }
      if (!current) {
        current = {
          id: 'hunk-' + hunks.length,
          header: currentFile ? '@@ ' + currentFile + ' @@' : '@@ diff hunk @@',
          filePath: currentFile || defaultFilePath || '',
          metaLines: pendingMeta,
          lines: []
        };
        pendingMeta = [];
        hunks.push(current);
      }
      var lType = normalizeLineType(line.type || line.kind);
      var sign = ' ';
      var bodyText = text;
      if (lType === 'add') {
        sign = '+';
        if (bodyText.charAt(0) === '+') bodyText = bodyText.slice(1);
      } else if (lType === 'del') {
        sign = '-';
        if (bodyText.charAt(0) === '-') bodyText = bodyText.slice(1);
      }
      current.lines.push({
        type: lType,
        sign: sign,
        oldNum: line.oldNum !== undefined ? line.oldNum : line.oldNo !== undefined ? line.oldNo : null,
        newNum: line.newNum !== undefined ? line.newNum : line.newNo !== undefined ? line.newNo : null,
        text: bodyText,
        rawCode: line.code !== undefined ? String(line.code) : text
      });
    });

    return hunks;
  }

  function formatHunkPatch(hunk, fallbackFilePath) {
    if (!hunk) return '';
    var filePath = hunk.filePath || fallbackFilePath || 'file';
    var out = [
      '--- a/' + filePath,
      '+++ b/' + filePath,
      hunk.header || '@@ -1,1 +1,1 @@'
    ];
    (hunk.lines || []).forEach(function (line) {
      var lType = normalizeLineType(line.type || line.kind);
      var prefix = lType === 'add' ? '+' : lType === 'del' ? '-' : ' ';
      var raw = line.rawCode !== undefined ? String(line.rawCode) : String(line.text || '');
      if ((lType === 'add' && raw.charAt(0) === '+') || (lType === 'del' && raw.charAt(0) === '-')) {
        out.push(raw);
      } else {
        out.push(prefix + raw);
      }
    });
    return out.join('\n');
  }

  function isHunkSelected(hunk, selectionMap) {
    if (selectionMap && Object.prototype.hasOwnProperty.call(selectionMap, hunk.id)) {
      return Boolean(selectionMap[hunk.id]);
    }
    if (typeof hunk.selected === 'boolean') {
      return hunk.selected;
    }
    return true;
  }

  function setHunkSelected(hunk, selectionMap, checked) {
    hunk.selected = Boolean(checked);
    if (selectionMap) {
      selectionMap[hunk.id] = Boolean(checked);
    }
  }

  function renderUdiffLineHtml(line, escapeHtml, showLineNumbers) {
    var lType = normalizeLineType(line.type || line.kind);
    var rowCls = 'udiff-line udiff-line-ctx';
    var sign = ' ';
    var num = line.newNum !== null && line.newNum !== undefined ? line.newNum : line.oldNum;
    if (lType === 'del') {
      rowCls = 'udiff-line udiff-line-del udiff-del';
      sign = '-';
      num = line.oldNum;
    } else if (lType === 'add') {
      rowCls = 'udiff-line udiff-line-add udiff-add';
      sign = '+';
      num = line.newNum;
    }
    var statusLabel = diffLineStatusLabel(lType);
    var srLabelHtml = statusLabel ? '<span class="sr-only">' + escapeHtml(statusLabel) + '</span>' : '';
    var numHtml = showLineNumbers
      ? '<span class="udiff-num">' + escapeHtml(num !== null && num !== undefined ? num : '') + '</span>'
      : '';
    var textVal = line.text !== undefined ? String(line.text) : '';
    if ((lType === 'add' || lType === 'del') && (textVal.charAt(0) === '+' || textVal.charAt(0) === '-')) {
      textVal = textVal.slice(1);
    }
    var signHtml =
      lType === 'add' || lType === 'del' || showLineNumbers
        ? '<span class="udiff-sign" aria-hidden="true">' + escapeHtml(sign) + '</span>'
        : '';
    return (
      '<div class="' + rowCls + '">' +
      numHtml +
      srLabelHtml +
      signHtml +
      '<span class="udiff-text">' + escapeHtml(textVal) + '</span>' +
      '</div>'
    );
  }

  function renderActionLogLineHtml(line, escapeHtml) {
    var lType = normalizeLineType(line.type || line.kind);
    var statusLabel = diffLineStatusLabel(lType);
    var srLabelHtml = statusLabel ? '<span class="sr-only">' + escapeHtml(statusLabel) + '</span>' : '';
    var oldNo = line.oldNo !== undefined && line.oldNo !== null ? line.oldNo : line.oldNum !== undefined && line.oldNum !== null ? line.oldNum : '';
    var newNo = line.newNo !== undefined && line.newNo !== null ? line.newNo : line.newNum !== undefined && line.newNum !== null ? line.newNum : '';
    var codeText = line.rawCode !== undefined ? line.rawCode : line.code !== undefined ? line.code : line.text || '';
    return (
      '<div class="diff-line diff-line-' + escapeHtml(lType) + '">' +
      '<span class="diff-ln">' + escapeHtml(oldNo) + '</span>' +
      '<span class="diff-ln">' + escapeHtml(newNo) + '</span>' +
      srLabelHtml +
      '<span class="diff-code">' + escapeHtml(codeText) + '</span>' +
      '</div>'
    );
  }

  function render(container, config) {
    if (!container) return;
    var cfg = config || {};
    var escapeHtml = typeof cfg.escapeHtml === 'function' ? cfg.escapeHtml : defaultEscapeHtml;
    var announceStatus = typeof cfg.announceStatus === 'function' ? cfg.announceStatus : function () {};
    var preserveFocusFn =
      typeof cfg.preserveFocus === 'function'
        ? cfg.preserveFocus
        : function (_el, fn) {
            fn();
          };
    var hunks = Array.isArray(cfg.hunks) ? cfg.hunks : [];
    var selectionMap = cfg.selectionMap || null;
    var selectable = cfg.selectable !== false;
    var lineClassPrefix = cfg.lineClassPrefix === 'diff' ? 'diff' : 'udiff';
    var showLineNumbers = cfg.showLineNumbers !== false;
    var hunkActions = Array.isArray(cfg.hunkActions) ? cfg.hunkActions : [];
    var summaryBar = cfg.summaryBar || null;
    var idPrefix = (summaryBar && summaryBar.idPrefix) || cfg.idPrefix || 'ids';

    hunks.forEach(function (h, idx) {
      if (!h.id) h.id = idPrefix + '-hunk-' + idx;
      if (selectable) {
        setHunkSelected(h, selectionMap, isHunkSelected(h, selectionMap));
      }
    });

    function getSelectedHunks() {
      return hunks.filter(function (h) {
        return isHunkSelected(h, selectionMap);
      });
    }

    function formatSummaryText(selectedCount, totalCount) {
      if (summaryBar && typeof summaryBar.summaryFormatter === 'function') {
        return summaryBar.summaryFormatter(selectedCount, totalCount);
      }
      return selectedCount + '/' + totalCount + ' hunk' + (totalCount === 1 ? '' : 's') + ' selected';
    }

    function updateSummaryUi() {
      var selected = getSelectedHunks();
      var summaryCountEl = container.querySelector('[data-ids-summary-count]');
      if (summaryCountEl) {
        summaryCountEl.textContent = formatSummaryText(selected.length, hunks.length);
      }
      if (summaryBar && Array.isArray(summaryBar.actions)) {
        summaryBar.actions.forEach(function (act) {
          if (!act.disabledWhenEmpty) return;
          var btn = container.querySelector('[data-ids-summary-action="' + act.id + '"]');
          if (btn) {
            btn.disabled = selected.length === 0;
          }
        });
      }
    }

    preserveFocusFn(
      container,
      function () {
        if (hunks.length === 0) {
          container.innerHTML =
            '<div class="ids-empty-state">' +
            escapeHtml(cfg.emptyText || 'No diff hunks to display.') +
            '</div>';
          return;
        }

        var selectedNow = getSelectedHunks();
        var summaryHtml = '';
        if (summaryBar) {
          var summaryActionsHtml = (summaryBar.actions || [])
            .map(function (act) {
              var cls = 'ids-hunk-btn';
              if (act.variant === 'primary') cls += ' ids-hunk-btn-primary';
              var disabledAttr = act.disabledWhenEmpty && selectedNow.length === 0 ? ' disabled' : '';
              var idAttr = act.domId ? ' id="' + escapeHtml(act.domId) + '"' : '';
              return (
                '<button type="button" class="' + cls + '"' + idAttr +
                ' data-ids-summary-action="' + escapeHtml(act.id) + '"' + disabledAttr + '>' +
                escapeHtml(act.label) +
                '</button>'
              );
            })
            .join('');
          summaryHtml =
            '<div class="ids-summary-bar" role="region" aria-label="Diff hunk selection summary">' +
            '<span class="ids-summary-count" data-ids-summary-count="true">' +
            escapeHtml(formatSummaryText(selectedNow.length, hunks.length)) +
            '</span>' +
            '<div class="ids-summary-actions">' + summaryActionsHtml + '</div>' +
            '</div>';
        }

        var hunksHtml = hunks
          .map(function (hunk) {
            var checked = isHunkSelected(hunk, selectionMap);
            var cbHtml = selectable
              ? '<label class="hunk-select-label">' +
                '<input type="checkbox" class="hunk-select-checkbox ids-hunk-checkbox" data-ids-hunk-cb="' +
                escapeHtml(hunk.id) + '" aria-label="Select hunk ' + escapeHtml(hunk.header) + '"' +
                (checked ? ' checked' : '') + '><span>Select</span></label>'
              : '';
            var actionsHtml = hunkActions
              .map(function (act) {
                var active = typeof act.isActive === 'function' ? Boolean(act.isActive(hunk)) : false;
                var cls = 'ids-hunk-btn';
                if (act.variant === 'primary') cls += ' ids-hunk-btn-primary';
                if (active) cls += ' is-active';
                var ariaLabel =
                  typeof act.ariaLabel === 'function'
                    ? act.ariaLabel(hunk)
                    : act.label + ' for ' + (hunk.filePath || hunk.header);
                var pressedAttr = typeof act.isActive === 'function' ? ' aria-pressed="' + String(active) + '"' : '';
                return (
                  '<button type="button" class="' + cls +
                  '" data-ids-hunk-action="' + escapeHtml(act.id) +
                  '" data-ids-hunk-id="' + escapeHtml(hunk.id) +
                  '" aria-label="' + escapeHtml(ariaLabel) + '"' + pressedAttr + '>' +
                  escapeHtml(act.label) +
                  '</button>'
                );
              })
              .join('');

            var headerCls = lineClassPrefix === 'udiff' ? 'udiff-hunk-head ids-hunk-header' : 'ids-hunk-header';
            var rangeCls = lineClassPrefix === 'udiff' && !showLineNumbers ? 'ids-hunk-range udiff-line udiff-hunk' : 'ids-hunk-range';
            var metaHtml =
              lineClassPrefix === 'udiff' && Array.isArray(hunk.metaLines) && hunk.metaLines.length > 0
                ? hunk.metaLines
                    .map(function (m) {
                      return '<div class="udiff-line udiff-meta">' + escapeHtml(m) + '</div>';
                    })
                    .join('')
                : '';
            var linesHtml = (hunk.lines || [])
              .map(function (line) {
                return lineClassPrefix === 'diff'
                  ? renderActionLogLineHtml(line, escapeHtml)
                  : renderUdiffLineHtml(line, escapeHtml, showLineNumbers);
              })
              .join('');

            return (
              '<div class="ids-hunk-block" data-ids-hunk-block="' + escapeHtml(hunk.id) + '">' +
              metaHtml +
              '<div class="' + headerCls + '">' +
              '<div class="ids-hunk-left">' +
              cbHtml +
              '<span class="' + rangeCls + '" title="' + escapeHtml(hunk.header) + '">' +
              escapeHtml(hunk.header) +
              '</span>' +
              '</div>' +
              '<div class="ids-hunk-actions">' + actionsHtml + '</div>' +
              '</div>' +
              '<div class="ids-hunk-lines">' + linesHtml + '</div>' +
              '</div>'
            );
          })
          .join('');

        container.innerHTML = summaryHtml + hunksHtml;

        if (selectable) {
          container.querySelectorAll('[data-ids-hunk-cb]').forEach(function (cb) {
            cb.addEventListener('change', function () {
              var hunkId = cb.getAttribute('data-ids-hunk-cb');
              var target = hunks.find(function (h) {
                return h.id === hunkId;
              });
              if (!target) return;
              setHunkSelected(target, selectionMap, cb.checked);
              updateSummaryUi();
              var selected = getSelectedHunks();
              announceStatus(
                (cb.checked ? 'Selected ' : 'Deselected ') +
                  'hunk ' + target.header + ' (' + selected.length + ' of ' + hunks.length + ' selected).'
              );
              if (typeof cfg.onSelectionChange === 'function') {
                cfg.onSelectionChange(target, selected, hunks);
              }
            });
          });
        }

        if (summaryBar && Array.isArray(summaryBar.actions)) {
          summaryBar.actions.forEach(function (act) {
            var btn = container.querySelector('[data-ids-summary-action="' + act.id + '"]');
            if (!btn || typeof act.onClick !== 'function') return;
            btn.addEventListener('click', function () {
              act.onClick(getSelectedHunks(), hunks, btn);
            });
          });
        }

        container.querySelectorAll('[data-ids-hunk-action]').forEach(function (btn) {
          btn.addEventListener('click', function () {
            var actionId = btn.getAttribute('data-ids-hunk-action');
            var hunkId = btn.getAttribute('data-ids-hunk-id');
            var act = hunkActions.find(function (a) {
              return a.id === actionId;
            });
            var target = hunks.find(function (h) {
              return h.id === hunkId;
            });
            if (act && target && typeof act.onClick === 'function') {
              act.onClick(target, btn);
            }
          });
        });
      },
      {
        getKey: function (el) {
          if (!el || !el.getAttribute) return null;
          if (el.getAttribute('data-ids-hunk-cb')) return 'cb:' + el.getAttribute('data-ids-hunk-cb');
          if (el.getAttribute('data-ids-hunk-action')) {
            return 'act:' + el.getAttribute('data-ids-hunk-action') + ':' + (el.getAttribute('data-ids-hunk-id') || '');
          }
          if (el.getAttribute('data-ids-summary-action')) {
            return 'sum:' + el.getAttribute('data-ids-summary-action');
          }
          return el.id || null;
        }
      }
    );
  }

  function renderBridgeDiff(diffBody, opts) {
    var state = opts.state;
    var selected = opts.selected;
    var activePath = opts.activePath;
    var hunksToRender = opts.hunksToRender || [];
    if (!state.bridgeHunkSelection) {
      state.bridgeHunkSelection = {};
    }
    var normalizedHunks = hunksToRender.map(function (h, idx) {
      return {
        id: selected.changeId + ':' + activePath + ':' + idx,
        header: h.header,
        filePath: activePath,
        lines: h.lines || []
      };
    });
    function copyPatch(label, patchText, logMsg, btn) {
      if (typeof opts.copyValueText === 'function') {
        opts.copyValueText(label, patchText, null, btn);
      } else if (typeof opts.copyCliText === 'function') {
        opts.copyCliText(patchText);
      }
      opts.appendCliLog('$ ord diff', logMsg);
    }
    function syncBridgeHunks(targetHunks, label) {
      if (!targetHunks || targetHunks.length === 0) return;
      var summaryCount = targetHunks.length + (targetHunks.length === 1 ? ' hunk' : ' hunks');
      selected.dryRunOutput =
        'Synced ' + summaryCount + ' in ' + activePath + ' (' + selected.changeId + ').\n' +
        targetHunks.map(function (h) { return '+ apply ' + h.header; }).join('\n') +
        '\n0 conflicts detected.';
      var feedback = document.getElementById('sync-rail-feedback');
      if (feedback) {
        feedback.innerHTML = 'Synced ' + opts.escapeHtml(summaryCount) + ' via <code class="mono">ord git sync</code>';
      }
      opts.appendCliLog(
        '$ ord git sync',
        'Synced ' + summaryCount + ' for ' + activePath + ' in ' + selected.changeId + ' (' + label + ').'
      );
      opts.announceStatus('Synced ' + summaryCount + ' in ' + activePath + ' via ord git sync.');
      opts.renderGitBridge();
    }
    render(diffBody, {
      hunks: normalizedHunks,
      selectionMap: state.bridgeHunkSelection,
      selectable: true,
      lineClassPrefix: 'udiff',
      showLineNumbers: true,
      escapeHtml: opts.escapeHtml,
      preserveFocus: opts.preserveFocus,
      announceStatus: opts.announceStatus,
      summaryBar: {
        idPrefix: 'bridge-diff',
        actions: [
          {
            id: 'copy-patch',
            domId: 'bridge-copy-patch-btn',
            label: 'Copy Patch',
            disabledWhenEmpty: true,
            onClick: function (selectedHunks, _all, btn) {
              var patchText = selectedHunks.map(function (h) { return formatHunkPatch(h, activePath); }).join('\n\n');
              copyPatch('selected patch for ' + activePath, patchText, 'Copied ' + selectedHunks.length + ' selected hunk(s) from ' + activePath + '.', btn);
            }
          },
          {
            id: 'sync-selected',
            domId: 'bridge-sync-selected-btn',
            label: 'Sync Selected Hunks',
            variant: 'primary',
            disabledWhenEmpty: true,
            onClick: function (selectedHunks) { syncBridgeHunks(selectedHunks, 'selective sync'); }
          }
        ]
      },
      hunkActions: [
        {
          id: 'sync-hunk',
          label: 'Sync Hunk',
          ariaLabel: function (h) { return 'Sync hunk ' + h.header; },
          onClick: function (hunk) { syncBridgeHunks([hunk], hunk.header); }
        },
        {
          id: 'copy-hunk',
          label: 'Copy Hunk',
          ariaLabel: function (h) { return 'Copy hunk ' + h.header; },
          onClick: function (hunk, btn) {
            copyPatch('hunk ' + hunk.header, formatHunkPatch(hunk, activePath), 'Copied hunk ' + hunk.header + ' from ' + activePath + '.', btn);
          }
        }
      ]
    });
  }

  function renderAgentDiff(bodyEl, opts) {
    var state = opts.state;
    var selected = opts.selected;
    var activePolicy = opts.activePolicy;
    var defaultDiffPath = (selected.files && selected.files[0] && selected.files[0].path) || 'src/auth/token.rs';
    var groupedHunks = groupUnifiedLines(selected.diff, defaultDiffPath);
    if (!state.agentDiffHunkSelection) {
      state.agentDiffHunkSelection = {};
    }
    groupedHunks.forEach(function (h, idx) {
      h.id = selected.prefix + ':' + (h.filePath || defaultDiffPath) + ':' + idx;
    });
    var visibleHunks = state.agentScopeFilter
      ? groupedHunks.filter(function (h) { return opts.globMatchesPath(state.agentScopeFilter, h.filePath || defaultDiffPath); })
      : groupedHunks;
    if (visibleHunks.length === 0) {
      visibleHunks = groupedHunks;
    }
    var diffBox = bodyEl.querySelector('.unified-diff-box');
    if (!diffBox) {
      bodyEl.innerHTML = '<div class="unified-diff-box" id="agent-unified-diff-box" tabindex="0" role="region" aria-label="Agent run unified diff"></div>';
      diffBox = bodyEl.querySelector('.unified-diff-box');
    }
    if (!diffBox) return;
    render(diffBox, {
      hunks: visibleHunks,
      selectionMap: state.agentDiffHunkSelection,
      selectable: true,
      lineClassPrefix: 'udiff',
      showLineNumbers: false,
      escapeHtml: opts.escapeHtml,
      preserveFocus: opts.preserveFocus,
      announceStatus: opts.announceStatus,
      summaryBar: {
        idPrefix: 'agent-diff',
        actions: [
          {
            id: 'copy-patch',
            label: 'Copy Patch',
            disabledWhenEmpty: true,
            onClick: function (selectedHunks, _all, btn) {
              var patchText = selectedHunks.map(function (h) { return formatHunkPatch(h, defaultDiffPath); }).join('\n\n');
              opts.copyValueText('agent diff patch', patchText, document.getElementById('agent-action-feedback'), btn);
            }
          }
        ]
      },
      hunkActions: [
        {
          id: 'filter-path',
          label: 'Filter Path',
          isActive: function (h) { return Boolean(state.agentScopeFilter && state.agentScopeFilter === h.filePath); },
          ariaLabel: function (h) { return 'Filter diff by path ' + (h.filePath || defaultDiffPath); },
          onClick: function (h) {
            var targetPath = h.filePath || defaultDiffPath;
            state.agentScopeFilter = state.agentScopeFilter === targetPath ? '' : targetPath;
            var msg = state.agentScopeFilter
              ? 'Filtered agent guardrails to path ' + state.agentScopeFilter + '.'
              : 'Cleared path filter in agent guardrails.';
            document.getElementById('agent-action-feedback').textContent = msg;
            opts.appendCliLog(
              '$ ord agent diff ' + selected.prefix + ' --json',
              opts.cliEnvelope('agent diff', { run_id: selected.run_id, scope_filter: state.agentScopeFilter || 'all' })
            );
            opts.announceStatus(msg);
            opts.renderAgentGuardrails();
          }
        },
        {
          id: 'deny-path',
          label: 'Deny Path',
          isActive: function (h) {
            var p = h.filePath || defaultDiffPath;
            return Boolean(activePolicy && Array.isArray(activePolicy.deny_rules) && activePolicy.deny_rules.some(function (r) { return r.pattern === p && r.enabled !== false; }));
          },
          ariaLabel: function (h) { return 'Add deny-path rule for ' + (h.filePath || defaultDiffPath); },
          onClick: function (h) {
            var targetPath = h.filePath || defaultDiffPath;
            if (!activePolicy || !Array.isArray(activePolicy.deny_rules)) return;
            var existing = activePolicy.deny_rules.find(function (r) { return r.pattern === targetPath; });
            var msg;
            if (existing) {
              existing.enabled = existing.enabled === false;
              msg = (existing.enabled ? 'Enabled' : 'Disabled') + ' deny-path rule ' + targetPath + '.';
            } else {
              activePolicy.deny_rules.push({ pattern: targetPath, source: 'local', enabled: true });
              msg = 'Added deny-path rule ' + targetPath + ' to policy.';
            }
            var flag = state.selectedAgentProfile === 'default' ? '' : ' --profile ' + state.selectedAgentProfile;
            opts.appendCliLog(
              '$ ord agent policy' + flag + ' --json',
              opts.cliEnvelope('agent policy', { deny_path: targetPath, deny_rules: activePolicy.deny_rules })
            );
            document.getElementById('agent-action-feedback').textContent = msg;
            opts.announceStatus(msg);
            opts.renderAgentGuardrails();
          }
        },
        {
          id: 'copy-hunk',
          label: 'Copy Hunk',
          ariaLabel: function (h) { return 'Copy hunk ' + h.header; },
          onClick: function (h, btn) {
            opts.copyValueText('hunk ' + h.header, formatHunkPatch(h, defaultDiffPath), document.getElementById('agent-action-feedback'), btn);
          }
        }
      ]
    });
  }

  function bindBridgeStatCards(opts) {
    var parkedStatBtn = document.getElementById('bridge-stat-parked-btn');
    if (parkedStatBtn) {
      parkedStatBtn.addEventListener('click', function () {
        var state = opts.getState();
        state.selectedBridgeStatusFilter = state.selectedBridgeStatusFilter === 'parked' ? null : 'parked';
        opts.appendCliLog('$ ord git mapping --json', opts.formatMappingJsonOutput());
        opts.renderGitBridge();
        var count = opts.getFilteredBridgeRevisions().length;
        opts.announceStatus(
          state.selectedBridgeStatusFilter === 'parked'
            ? 'Filtered revisions to Parked status: showing ' + count + (count === 1 ? ' revision.' : ' revisions.')
            : 'Cleared Parked status filter: showing ' + count + (count === 1 ? ' revision.' : ' revisions.')
        );
      });
    }
    var driftStatBtn = document.getElementById('bridge-stat-drift-btn');
    if (driftStatBtn) {
      driftStatBtn.addEventListener('click', function () {
        var state = opts.getState();
        state.selectedBridgeStatusFilter = state.selectedBridgeStatusFilter === 'drift' ? null : 'drift';
        var driftCount = state.data.repo.uncommittedDrift;
        if (state.selectedBridgeStatusFilter === 'drift' && driftCount > 0 && state.data.repo.driftedFiles && state.data.repo.driftedFiles[0]) {
          state.selectedBridgeFilePath = state.data.repo.driftedFiles[0].path;
        }
        opts.appendCliLog(
          '$ ord status',
          driftCount > 0
            ? 'colocated .ord <-> .git (drift detected) | ' + driftCount + ' uncommitted drifted files'
            : 'colocated .ord <-> .git (synced) | 0 uncommitted drift'
        );
        opts.renderGitBridge();
        opts.announceStatus(
          driftCount > 0
            ? 'Inspecting ' + driftCount + ' uncommitted drifted files in Unified Tree Diff.'
            : '0 uncommitted drift files in colocated working copy.'
        );
      });
    }
  }

  global.OrdInteractiveDiffSurface = {
    groupUnifiedLines: groupUnifiedLines,
    formatHunkPatch: formatHunkPatch,
    render: render,
    renderBridgeDiff: renderBridgeDiff,
    renderAgentDiff: renderAgentDiff,
    bindBridgeStatCards: bindBridgeStatCards
  };
})(window);
