(function (global) {
  'use strict';

  function toArray(nodes) {
    if (!nodes) return [];
    return Array.prototype.slice.call(nodes);
  }

  /**
   * Synchronize aria-pressed across a group of toggle buttons.
   * activeMatcher may be a DOM element or a predicate function (btn) => boolean.
   */
  function syncPressedGroup(buttons, activeMatcher) {
    var list = toArray(buttons);
    var isFn = typeof activeMatcher === 'function';
    list.forEach(function (btn) {
      var isActive = isFn ? Boolean(activeMatcher(btn)) : btn === activeMatcher;
      btn.setAttribute('aria-pressed', isActive ? 'true' : 'false');
    });
  }

  /**
   * Initialize and bind click handlers for a single-select toggle button group.
   */
  function bindPressedGroup(buttons, options) {
    var list = toArray(buttons);
    var opts = options || {};
    if (!list.length) return;

    var initial = opts.initial || list.find(function (btn) {
      return btn.getAttribute('aria-pressed') === 'true';
    }) || list[0];

    syncPressedGroup(list, initial);

    list.forEach(function (btn) {
      btn.addEventListener('click', function (event) {
        syncPressedGroup(list, btn);
        if (typeof opts.onChange === 'function') {
          opts.onChange(btn, event);
        }
      });
    });
  }

  /**
   * Synchronize aria-current on a single-select list of buttons or links.
   * activeMatcher may be a DOM element or a predicate function (el) => boolean.
   */
  function syncCurrentItem(items, activeMatcher, currentValue) {
    var list = toArray(items);
    var isFn = typeof activeMatcher === 'function';
    var token = currentValue || 'true';
    list.forEach(function (el) {
      var isCurrent = isFn ? Boolean(activeMatcher(el)) : el === activeMatcher;
      if (isCurrent) {
        el.setAttribute('aria-current', token);
      } else {
        el.removeAttribute('aria-current');
      }
    });
  }

  var disclosureCounter = 0;

  /**
   * Synchronize aria-expanded and aria-controls on a disclosure trigger and panel.
   */
  function syncDisclosure(trigger, panel, isExpanded) {
    if (!trigger) return;
    if (panel) {
      if (!panel.id) {
        disclosureCounter += 1;
        panel.id = 'ord-disclosure-panel-' + disclosureCounter;
      }
      trigger.setAttribute('aria-controls', panel.id);
    }
    trigger.setAttribute('aria-expanded', isExpanded ? 'true' : 'false');
  }

  /**
   * Initialize and bind a click-to-toggle disclosure control.
   * Supports either hiddenClass (e.g. 'hidden') or openClass (e.g. 'is-open').
   */
  function bindDisclosure(trigger, panel, options) {
    if (!trigger || !panel) return;
    var opts = options || {};
    var hiddenClass = opts.hiddenClass || 'hidden';
    var openClass = opts.openClass || null;

    function readExpanded() {
      if (openClass) {
        return panel.classList.contains(openClass);
      }
      return !panel.classList.contains(hiddenClass);
    }

    function applyExpanded(expanded) {
      if (openClass) {
        panel.classList.toggle(openClass, expanded);
      } else {
        panel.classList.toggle(hiddenClass, !expanded);
      }
      syncDisclosure(trigger, panel, expanded);
      if (typeof opts.onToggle === 'function') {
        opts.onToggle(expanded, trigger, panel);
      }
    }

    var initialExpanded =
      typeof opts.initialExpanded === 'boolean' ? opts.initialExpanded : readExpanded();
    syncDisclosure(trigger, panel, initialExpanded);

    trigger.addEventListener('click', function () {
      applyExpanded(!readExpanded());
    });
  }

  /**
   * Synchronize ARIA tab attributes and roving tabindex across a list of tabs.
   */
  function syncTabs(tabs, activeTab, panelEl) {
    var list = toArray(tabs);
    list.forEach(function (tab) {
      var isSelected = tab === activeTab;
      tab.setAttribute('role', 'tab');
      tab.setAttribute('aria-selected', isSelected ? 'true' : 'false');
      tab.setAttribute('tabindex', isSelected ? '0' : '-1');
      if (panelEl && panelEl.id) {
        tab.setAttribute('aria-controls', panelEl.id);
      }
    });
    if (panelEl && activeTab && activeTab.id) {
      panelEl.setAttribute('aria-labelledby', activeTab.id);
    }
  }

  /**
   * Initialize a WAI-ARIA tablist with Left/Right/Home/End keyboard navigation.
   */
  function initTablist(tablistEl, tabs, options) {
    var list = toArray(tabs);
    var opts = options || {};
    if (!list.length) return;

    if (tablistEl) {
      tablistEl.setAttribute('role', 'tablist');
      if (opts.label && !tablistEl.getAttribute('aria-label')) {
        tablistEl.setAttribute('aria-label', opts.label);
      }
    }

    var panelEl = opts.panel || null;
    if (panelEl) {
      panelEl.setAttribute('role', 'tabpanel');
    }

    var activeIndex = list.findIndex(function (tab) {
      return tab.getAttribute('aria-selected') === 'true';
    });
    if (activeIndex === -1) {
      activeIndex = typeof opts.initialIndex === 'number' ? opts.initialIndex : 0;
    }

    function activate(index, shouldFocus) {
      var bounded = (index + list.length) % list.length;
      activeIndex = bounded;
      var target = list[bounded];
      syncTabs(list, target, panelEl);
      if (typeof opts.onSelect === 'function') {
        opts.onSelect(target, bounded);
      }
      if (shouldFocus) {
        target.focus();
      }
    }

    syncTabs(list, list[activeIndex], panelEl);

    list.forEach(function (tab, idx) {
      tab.addEventListener('click', function () {
        activate(idx, false);
      });

      tab.addEventListener('keydown', function (event) {
        if (event.key === 'ArrowRight') {
          event.preventDefault();
          activate(idx + 1, true);
        } else if (event.key === 'ArrowLeft') {
          event.preventDefault();
          activate(idx - 1, true);
        } else if (event.key === 'Home') {
          event.preventDefault();
          activate(0, true);
        } else if (event.key === 'End') {
          event.preventDefault();
          activate(list.length - 1, true);
        }
      });
    });
  }

  global.OrdA11y = {
    syncPressedGroup: syncPressedGroup,
    bindPressedGroup: bindPressedGroup,
    syncCurrentItem: syncCurrentItem,
    syncDisclosure: syncDisclosure,
    bindDisclosure: bindDisclosure,
    syncTabs: syncTabs,
    initTablist: initTablist
  };
})(window);
