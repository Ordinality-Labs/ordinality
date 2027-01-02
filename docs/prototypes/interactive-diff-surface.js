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

    src.forEach(function (line) {
      if (!line) return;
      var text = String(line.text !== undefined ? line.text : line.code !== undefined ? line.code : '');
      if (line.type === 'meta') {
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
          lines: []
        };
        hunks.push(current);
        return;
      }
      if (!current) {
        current = {
          id: 'hunk-' + hunks.length,
          header: currentFile ? '@@ ' + currentFile + ' @@' : '@@ diff hunk @@',
          filePath: currentFile || defaultFilePath || '',
          lines: []
        };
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
    return (
      '<div class="' + rowCls + '">' +
      numHtml +
      srLabelHtml +
      '<span class="udiff-sign" aria-hidden="true">' + escapeHtml(sign) + '</span>' +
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
            var linesHtml = (hunk.lines || [])
              .map(function (line) {
                return lineClassPrefix === 'diff'
                  ? renderActionLogLineHtml(line, escapeHtml)
                  : renderUdiffLineHtml(line, escapeHtml, showLineNumbers);
              })
              .join('');

            return (
              '<div class="ids-hunk-block" data-ids-hunk-block="' + escapeHtml(hunk.id) + '">' +
              '<div class="' + headerCls + '">' +
              '<div class="ids-hunk-left">' +
              cbHtml +
              '<span class="ids-hunk-range" title="' + escapeHtml(hunk.header) + '">' +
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

  global.OrdInteractiveDiffSurface = {
    groupUnifiedLines: groupUnifiedLines,
    formatHunkPatch: formatHunkPatch,
    render: render
  };
})(window);
