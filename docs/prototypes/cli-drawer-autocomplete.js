/* View-aware quick-command chips and registry-backed inline autocomplete
 * controller for the ord CLI drawer. Loaded immediately before cli-drawer.js.
 */
(function () {
  'use strict';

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
      'ord resolve --take ours --hunk 1 src/auth/token.rs',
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
      'ord proof verify .ord/proofs/pcc_8f2a9c41.ocp --trust-anchors .ord/signers --evaluation-time 1797868330000'
    ],
    'offline-proofs': [
      'ord proof verify .ord/proofs/pcc_8f2a9c41.ocp --trust-anchors .ord/signers --evaluation-time 1797868330000',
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
      'ord key trust 9c3f11d05a62 --local',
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

  function create(opts) {
    var cfg = opts || {};
    var getState = cfg.getState || function () { return {}; };
    var escapeHtml = cfg.escapeHtml || function (s) {
      return String(s || '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
    };
    var announceStatus = cfg.announceStatus || function () {};
    var onExecute = cfg.onExecute || cfg.executeCliCommand || function () {};
    var containerId = cfg.containerId || 'cli-drawer';
    var formId = cfg.formId || 'cli-command-form';
    var inputId = cfg.inputId || 'cli-command-input';
    var popoverId = cfg.popoverId || 'cli-autocomplete-popover';
    var optionIdPrefix = cfg.optionIdPrefix || (popoverId === 'cli-autocomplete-popover' ? 'cli-ac-opt-' : popoverId + '-opt-');
    var placement = cfg.placement === 'bottom' ? 'bottom' : 'top';
    var overlayId = cfg.overlayId || '';
    var maxSuggestions = typeof cfg.maxSuggestions === 'number' && cfg.maxSuggestions > 0 ? cfg.maxSuggestions : 6;

    var HINT_UNSELECTED = 'Tab to accept · Enter to run typed command';
    var HINT_SELECTED = 'Enter to run selected suggestion · Esc to clear';

    var acItems = [];
    var acActiveIdx = -1;
    var acOpen = false;
    var acBound = false;

    function syncAutocompleteOverlay(isOpen, popover, input) {
      if (!overlayId || !window.OrdAriaState || typeof window.OrdAriaState.syncOverlay !== 'function') return;
      if (isOpen) {
        window.OrdAriaState.syncOverlay(overlayId, true, {
          panel: popover,
          returnFocusEl: input,
          restoreFocus: 'always',
          isOpen: function () { return acOpen; },
          close: closeAutocomplete
        });
      } else {
        window.OrdAriaState.syncOverlay(overlayId, false);
      }
    }

    function setAutocompleteActive(nextIdx) {
      acActiveIdx = nextIdx;
      var popover = document.getElementById(popoverId);
      var input = document.getElementById(inputId);
      if (!popover || !input) return;
      var optsList = popover.querySelectorAll('.cli-autocomplete-item');
      var activeId = '';
      optsList.forEach(function (opt, idx) {
        var isSel = idx === acActiveIdx;
        opt.classList.toggle('is-active', isSel);
        opt.setAttribute('aria-selected', String(isSel));
        if (isSel) {
          activeId = opt.id;
        }
      });
      if (acActiveIdx >= 0 && activeId) {
        input.setAttribute('aria-activedescendant', activeId);
      } else {
        input.removeAttribute('aria-activedescendant');
      }
      var hintEl = popover.querySelector('.cli-autocomplete-hint');
      if (hintEl) {
        hintEl.textContent = acActiveIdx >= 0 ? HINT_SELECTED : HINT_UNSELECTED;
      }
    }

    function closeAutocomplete() {
      acOpen = false;
      acItems = [];
      acActiveIdx = -1;
      syncAutocompleteOverlay(false);
      var popover = document.getElementById(popoverId);
      var input = document.getElementById(inputId);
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
      var input = document.getElementById(inputId);
      if (input) {
        input.value = item.cmd;
        input.focus();
      }
      closeAutocomplete();
      announceStatus('Selected ' + item.cmd + ' (' + item.label + ').');
      if (shouldRun) {
        onExecute(item.cmd);
      }
    }

    function ensureAutocompleteElements() {
      var container = document.getElementById(containerId);
      var form = document.getElementById(formId);
      var input = document.getElementById(inputId);
      if (!container || !form || !input) return null;

      var popover = document.getElementById(popoverId);
      if (!popover) {
        popover = document.createElement('div');
        popover.id = popoverId;
        popover.className = 'cli-autocomplete-popover is-hidden' + (placement === 'bottom' ? ' is-placement-bottom' : '');
        popover.setAttribute('role', 'listbox');
        popover.setAttribute('aria-label', 'Registered ord command suggestions');
        if (placement === 'bottom') {
          container.appendChild(popover);
        } else {
          container.insertBefore(popover, form);
        }
      } else if (placement === 'bottom') {
        popover.classList.add('is-placement-bottom');
      }

      input.setAttribute('role', 'combobox');
      input.setAttribute('aria-autocomplete', 'list');
      input.setAttribute('aria-controls', popoverId);
      if (!input.hasAttribute('aria-expanded')) {
        input.setAttribute('aria-expanded', 'false');
      }

      if (!acBound) {
        acBound = true;
        input.addEventListener('input', function () {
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
            if (overlayId && window.OrdAriaState && typeof window.OrdAriaState.syncOverlay === 'function') {
              return;
            }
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
            if (acActiveIdx >= 0 && acItems[acActiveIdx]) {
              e.preventDefault();
              selectAutocompleteItem(acItems[acActiveIdx], true);
            }
          }
        });
        popover.addEventListener('mousedown', function (e) {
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

    function updateAutocomplete(rawQuery) {
      var els = ensureAutocompleteElements();
      if (!els) return;
      var cleanedQuery = String(rawQuery || '').replace(/^\$\s*/, '').trim();
      if (!cleanedQuery) {
        closeAutocomplete();
        return;
      }
      var state = getState();
      var activeView = (state && state.activeView) || 'working-copy';
      var suggestions =
        window.OrdCommandRouter && typeof window.OrdCommandRouter.getAutocompleteSuggestions === 'function'
          ? window.OrdCommandRouter.getAutocompleteSuggestions(cleanedQuery, activeView, maxSuggestions)
          : [];
      if (!suggestions || suggestions.length === 0) {
        closeAutocomplete();
        return;
      }
      acItems = suggestions;
      acOpen = true;
      acActiveIdx = -1;
      els.popover.innerHTML =
        suggestions
          .map(function (item, idx) {
            return (
              '<button type="button" class="cli-autocomplete-item" role="option" id="' +
              optionIdPrefix +
              idx +
              '" aria-selected="false" data-ac-index="' +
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
          .join('') +
        '<div class="cli-autocomplete-hint" role="presentation">' +
        escapeHtml(HINT_UNSELECTED) +
        '</div>';
      els.popover.classList.remove('is-hidden');
      els.input.setAttribute('aria-expanded', 'true');
      els.input.removeAttribute('aria-activedescendant');
      syncAutocompleteOverlay(true, els.popover, els.input);
    }

    function renderQuickChips() {
      var chipsEl = document.getElementById('cli-quick-chips');
      if (!chipsEl) return;
      var state = getState();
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

    return {
      ensureAutocompleteElements: ensureAutocompleteElements,
      renderQuickChips: renderQuickChips,
      closeAutocomplete: closeAutocomplete,
      updateAutocomplete: updateAutocomplete
    };
  }

  window.OrdCliDrawerAutocomplete = {
    create: create
  };
})();
