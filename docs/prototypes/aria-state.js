/* Shared zero-dependency ARIA state synchronization helpers for Ordinality prototypes.
 * Keeps visual state classes and WCAG 2.2 SC 4.1.2 ARIA attributes in sync across
 * toggle groups, current-item selectors, disclosures, and range scrubbers.
 */
(function (global) {
  'use strict';

  var disclosureCounter = 0;

  function toElementList(controls) {
    if (!controls) {
      return [];
    }
    if (typeof controls === 'string') {
      if (!global.document) {
        return [];
      }
      return Array.prototype.slice.call(global.document.querySelectorAll(controls));
    }
    if (Array.isArray(controls)) {
      return controls.filter(Boolean);
    }
    if (typeof controls.length === 'number') {
      return Array.prototype.slice.call(controls).filter(Boolean);
    }
    return [];
  }

  function isMatch(el, activeControl) {
    if (typeof activeControl === 'function') {
      return Boolean(activeControl(el));
    }
    return Boolean(activeControl && el === activeControl);
  }

  function syncPressedGroup(controls, activeControl, options) {
    var list = toElementList(controls);
    var opts = options || {};
    var activeClass = typeof opts.activeClass === 'string' ? opts.activeClass : null;
    var activeClassName = typeof opts.activeClassName === 'string' ? opts.activeClassName : null;
    var inactiveClassName = typeof opts.inactiveClassName === 'string' ? opts.inactiveClassName : null;

    list.forEach(function (el) {
      var active = isMatch(el, activeControl);
      el.setAttribute('aria-pressed', active ? 'true' : 'false');
      if (activeClassName !== null && inactiveClassName !== null) {
        el.className = active ? activeClassName : inactiveClassName;
      } else if (activeClass) {
        el.classList.toggle(activeClass, active);
      }
    });

    return list;
  }

  function syncCurrentGroup(controls, activeControl, options) {
    var list = toElementList(controls);
    var opts = options || {};
    var token = typeof opts.token === 'string' && opts.token ? opts.token : 'true';
    var activeClass = typeof opts.activeClass === 'string' ? opts.activeClass : null;

    list.forEach(function (el) {
      var active = isMatch(el, activeControl);
      if (active) {
        el.setAttribute('aria-current', token);
      } else {
        el.removeAttribute('aria-current');
      }
      if (activeClass) {
        el.classList.toggle(activeClass, active);
      }
    });

    return list;
  }

  function syncDisclosure(trigger, panel, expanded, options) {
    if (!trigger || !panel) {
      return false;
    }
    var opts = options || {};
    var hiddenClass = typeof opts.hiddenClass === 'string' && opts.hiddenClass ? opts.hiddenClass : 'hidden';

    if (!panel.id) {
      if (typeof opts.panelId === 'string' && opts.panelId) {
        panel.id = opts.panelId;
      } else {
        disclosureCounter += 1;
        panel.id = 'ord-disclosure-panel-' + disclosureCounter;
      }
    }

    var isExpanded;
    if (typeof expanded === 'boolean') {
      isExpanded = expanded;
      panel.classList.toggle(hiddenClass, !isExpanded);
    } else {
      isExpanded = !panel.classList.contains(hiddenClass);
    }

    trigger.setAttribute('aria-controls', panel.id);
    trigger.setAttribute('aria-expanded', isExpanded ? 'true' : 'false');
    return isExpanded;
  }

  function syncRangeValueText(input, valueText, options) {
    if (!input) {
      return '';
    }
    var opts = options || {};
    if (opts.value !== undefined && opts.value !== null) {
      input.value = String(opts.value);
    }
    var normalized = String(valueText == null ? '' : valueText).replace(/\s+/g, ' ').trim();
    if (normalized) {
      input.setAttribute('aria-valuetext', normalized);
    } else {
      input.removeAttribute('aria-valuetext');
    }
    return normalized;
  }

  global.OrdAriaState = {
    syncPressedGroup: syncPressedGroup,
    syncCurrentGroup: syncCurrentGroup,
    syncDisclosure: syncDisclosure,
    syncRangeValueText: syncRangeValueText,
  };
})(window);
