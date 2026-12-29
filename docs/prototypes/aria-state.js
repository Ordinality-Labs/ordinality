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

  function resolveElement(target, fallbackSelector) {
    if (target && typeof target === 'object' && target.nodeType === 1) {
      return target;
    }
    if (!global.document) {
      return null;
    }
    if (typeof target === 'string' && target) {
      return global.document.querySelector(target);
    }
    if (typeof fallbackSelector === 'string' && fallbackSelector) {
      return global.document.querySelector(fallbackSelector);
    }
    return null;
  }

  function bindStickyMobileMenu(options) {
    if (!global.document) {
      return null;
    }
    var doc = global.document;
    var root = doc.documentElement;
    var opts = options || {};
    var trigger = resolveElement(opts.trigger, '#mobile-menu-btn');
    var panel = resolveElement(opts.panel, '#mobile-menu');
    if (!trigger || !panel) {
      return null;
    }
    var header = resolveElement(opts.header, '.ord-header');
    if (!header && typeof trigger.closest === 'function') {
      header = trigger.closest('header');
    }
    var hiddenClass = typeof opts.hiddenClass === 'string' && opts.hiddenClass ? opts.hiddenClass : 'hidden';
    var desktopBreakpoint = typeof opts.desktopBreakpoint === 'number' && opts.desktopBreakpoint > 0
      ? opts.desktopBreakpoint
      : 900;
    var offsetPadding = typeof opts.offsetPadding === 'number' && opts.offsetPadding >= 0
      ? opts.offsetPadding
      : 16;

    function isExpanded() {
      return !panel.classList.contains(hiddenClass);
    }

    function clearStickyOffset() {
      if (root && root.style) {
        root.style.removeProperty('--sticky-header-offset');
      }
    }

    function isHeaderSticky() {
      if (!header || typeof global.getComputedStyle !== 'function') {
        return false;
      }
      var position = global.getComputedStyle(header).position;
      return position === 'sticky' || position === 'fixed';
    }

    function syncStickyOffset() {
      if (!isExpanded() || !header || !root || !root.style) {
        clearStickyOffset();
        return;
      }
      if (typeof global.innerWidth === 'number' && global.innerWidth >= desktopBreakpoint) {
        clearStickyOffset();
        return;
      }
      if (!isHeaderSticky()) {
        clearStickyOffset();
        return;
      }
      var rect = header.getBoundingClientRect();
      var height = Math.ceil(rect ? rect.height : 0);
      if (height > 0) {
        root.style.setProperty('--sticky-header-offset', (height + offsetPadding) + 'px');
      } else {
        clearStickyOffset();
      }
    }

    function setExpanded(expanded) {
      var nextState = syncDisclosure(trigger, panel, Boolean(expanded), { hiddenClass: hiddenClass });
      syncStickyOffset();
      return nextState;
    }

    syncDisclosure(trigger, panel, undefined, { hiddenClass: hiddenClass });
    syncStickyOffset();

    function onTriggerClick() {
      setExpanded(!isExpanded());
    }

    function onDocumentKeydown(event) {
      if (event.key === 'Escape' && isExpanded()) {
        var focusInMenu = panel.contains(doc.activeElement);
        setExpanded(false);
        if (focusInMenu) {
          trigger.focus();
        }
      }
    }

    function onHeaderFocusout(event) {
      if (!isExpanded() || !header) {
        return;
      }
      var nextTarget = event.relatedTarget;
      if (nextTarget && typeof header.contains === 'function' && header.contains(nextTarget)) {
        return;
      }
      if (nextTarget) {
        setExpanded(false);
      }
    }

    function onDocumentFocusin(event) {
      if (!isExpanded() || !header) {
        return;
      }
      if (event.target && typeof header.contains === 'function' && !header.contains(event.target)) {
        setExpanded(false);
      }
    }

    function onWindowResize() {
      if (isExpanded() && typeof global.innerWidth === 'number' && global.innerWidth >= desktopBreakpoint) {
        setExpanded(false);
        return;
      }
      syncStickyOffset();
    }

    trigger.addEventListener('click', onTriggerClick);
    doc.addEventListener('keydown', onDocumentKeydown);
    doc.addEventListener('focusin', onDocumentFocusin);
    if (header) {
      header.addEventListener('focusout', onHeaderFocusout);
    }
    if (typeof global.addEventListener === 'function') {
      global.addEventListener('resize', onWindowResize);
    }

    return {
      isExpanded: isExpanded,
      setExpanded: setExpanded,
      syncOffset: syncStickyOffset,
      destroy: function () {
        trigger.removeEventListener('click', onTriggerClick);
        doc.removeEventListener('keydown', onDocumentKeydown);
        doc.removeEventListener('focusin', onDocumentFocusin);
        if (header) {
          header.removeEventListener('focusout', onHeaderFocusout);
        }
        if (typeof global.removeEventListener === 'function') {
          global.removeEventListener('resize', onWindowResize);
        }
        clearStickyOffset();
      },
    };
  }

  var overlayStack = [];
  var overlayKeydownBound = false;

  function moveFocusWithFallback(target) {
    if (!target) {
      return null;
    }
    if (global.OrdFocusManager && typeof global.OrdFocusManager.moveFocusSafely === 'function') {
      var moved = global.OrdFocusManager.moveFocusSafely([target]);
      if (moved) {
        return moved;
      }
    }
    if (typeof target.focus === 'function') {
      try {
        target.focus();
        return target;
      } catch (_err) {
        return null;
      }
    }
    return null;
  }

  function findOverlayIndex(id) {
    for (var i = 0; i < overlayStack.length; i += 1) {
      if (overlayStack[i].id === id) {
        return i;
      }
    }
    return -1;
  }

  function removeOverlay(id) {
    var idx = findOverlayIndex(id);
    if (idx !== -1) {
      overlayStack.splice(idx, 1);
      return true;
    }
    return false;
  }

  function handleOverlayEscape(event) {
    if (event.key !== 'Escape' || overlayStack.length === 0) {
      return;
    }
    for (var i = overlayStack.length - 1; i >= 0; i -= 1) {
      var entry = overlayStack[i];
      var currentlyOpen = typeof entry.isOpen === 'function' ? Boolean(entry.isOpen()) : true;
      if (!currentlyOpen) {
        overlayStack.splice(i, 1);
        continue;
      }
      event.preventDefault();
      if (typeof event.stopImmediatePropagation === 'function') {
        event.stopImmediatePropagation();
      }
      overlayStack.splice(i, 1);
      var doc = global.document;
      var activeEl = doc ? doc.activeElement : null;
      var panelEl = resolveElement(entry.panel);
      var returnFocusEl = resolveElement(entry.returnFocusEl);
      var wasFocusInside = Boolean(panelEl && activeEl && panelEl.contains(activeEl));
      var shouldRestore =
        entry.restoreFocus === 'always' ||
        (entry.restoreFocus !== false && (!panelEl || wasFocusInside));
      if (typeof entry.close === 'function') {
        entry.close({ reason: 'escape', restoreFocus: shouldRestore });
      }
      if (shouldRestore && returnFocusEl) {
        moveFocusWithFallback(returnFocusEl);
      }
      return;
    }
  }

  function ensureOverlayEscapeListener() {
    if (overlayKeydownBound || !global.document) {
      return;
    }
    global.document.addEventListener('keydown', handleOverlayEscape);
    overlayKeydownBound = true;
  }

  function pushOverlay(entry) {
    if (!entry || !entry.id) {
      return null;
    }
    ensureOverlayEscapeListener();
    removeOverlay(entry.id);
    overlayStack.push(entry);
    return entry;
  }

  function syncOverlay(id, isOpen, entry) {
    if (!id) {
      return false;
    }
    if (isOpen) {
      var opts = entry ? Object.assign({ id: id }, entry) : { id: id };
      pushOverlay(opts);
      return true;
    }
    return removeOverlay(id);
  }

  function bindDetailsOverlay(detailsEl, summaryEl, closeFn, overlayId) {
    var details = resolveElement(detailsEl);
    var summary = resolveElement(summaryEl);
    if (!details) {
      return null;
    }
    var id = typeof overlayId === 'string' && overlayId ? overlayId : details.id || 'details-overlay';
    function entry() {
      return {
        panel: details,
        returnFocusEl: summary,
        isOpen: function () {
          return Boolean(details.open);
        },
        close: function () {
          if (typeof closeFn === 'function') {
            closeFn(false);
          } else {
            details.open = false;
          }
        },
      };
    }
    function syncNow() {
      syncOverlay(id, Boolean(details.open), entry());
    }
    function onSummaryClick() {
      if (typeof Promise === 'function') {
        Promise.resolve().then(syncNow);
      } else {
        setTimeout(syncNow, 0);
      }
    }
    function onFocusIn() {
      if (details.open && findOverlayIndex(id) === -1) {
        syncNow();
      }
    }
    details.addEventListener('toggle', syncNow);
    details.addEventListener('focusin', onFocusIn);
    if (summary) {
      summary.addEventListener('click', onSummaryClick);
    }
    if (details.open) {
      syncNow();
    }
    return {
      remove: function () {
        details.removeEventListener('toggle', syncNow);
        details.removeEventListener('focusin', onFocusIn);
        if (summary) {
          summary.removeEventListener('click', onSummaryClick);
        }
        removeOverlay(id);
      },
    };
  }

  function getOverlayStack() {
    return overlayStack.map(function (entry) {
      return entry.id;
    });
  }

  function dispatchOverlayClose(id) {
    if (!global.document || typeof global.CustomEvent !== 'function') {
      return;
    }
    global.document.dispatchEvent(
      new global.CustomEvent('ord:overlay-close', { detail: { id: id } })
    );
  }

  function bindMobileNavDrawer(options) {
    var opts = options || {};
    var trigger = resolveElement(opts.trigger);
    var panel = resolveElement(opts.panel);
    var initialFocusEl = resolveElement(opts.initialFocusEl);
    var toolsContainer = resolveElement(opts.toolsContainer);
    var desktopAnchor = resolveElement(opts.desktopAnchor);
    var desktopParent = desktopAnchor ? desktopAnchor.parentNode : null;
    var setOverlayOpen = opts.setOverlayOpen;
    var overlayId = typeof opts.overlayId === 'string' && opts.overlayId ? opts.overlayId : 'mobile-nav-drawer';
    var desktopBreakpoint =
      typeof opts.desktopBreakpoint === 'number' && opts.desktopBreakpoint > 0
        ? opts.desktopBreakpoint
        : 960;
    if (!trigger || !panel || typeof setOverlayOpen !== 'function') {
      return { close: function () {} };
    }
    var doc = trigger.ownerDocument || document;
    var hadFocusInTools = false;
    doc.addEventListener('focusin', function (e) {
      hadFocusInTools = Boolean(toolsContainer && toolsContainer.contains(e.target));
    });
    function isOpen() {
      return panel.classList.contains('is-open');
    }
    function open() {
      setOverlayOpen(panel, trigger, true, { initialFocusEl: initialFocusEl });
      pushOverlay({
        id: overlayId,
        panel: panel,
        returnFocusEl: trigger,
        isOpen: isOpen,
        close: close,
      });
    }
    function close() {
      removeOverlay(overlayId);
      if (!isOpen()) return;
      dispatchOverlayClose(overlayId);
      setOverlayOpen(panel, trigger, false);
    }
    function closeNestedOverlays(container) {
      if (!container) return null;
      var restoredTrigger = null;
      var expandedControls = container.querySelectorAll('[aria-expanded="true"][aria-controls]');
      for (var i = 0; i < expandedControls.length; i++) {
        var btn = expandedControls[i];
        var controlledId = btn.getAttribute('aria-controls');
        var controlled = controlledId ? doc.getElementById(controlledId) : null;
        if (!controlled || controlled.hidden) continue;
        var hadFocus = controlled.contains(doc.activeElement);
        var closeBtn = controlled.querySelector('[id$="-close-btn"]');
        if (closeBtn && typeof closeBtn.click === 'function') {
          closeBtn.click();
        }
        if (!controlled.hidden) {
          controlled.hidden = true;
          btn.setAttribute('aria-expanded', 'false');
        }
        if (hadFocus) {
          restoredTrigger = btn;
        }
      }
      return restoredTrigger;
    }
    trigger.addEventListener('click', function () {
      if (isOpen()) {
        close();
      } else {
        open();
      }
    });
    var desktopMql =
      typeof global.matchMedia === 'function'
        ? global.matchMedia('(min-width: ' + (desktopBreakpoint + 1) + 'px)')
        : null;
    function syncViewport() {
      var isDesktop = desktopMql
        ? desktopMql.matches
        : global.innerWidth > desktopBreakpoint;
      if (toolsContainer && desktopParent && desktopAnchor) {
        if (isDesktop) {
          var needsDesktopSlot =
            toolsContainer.parentNode !== desktopParent ||
            toolsContainer.nextElementSibling !== desktopAnchor;
          if (needsDesktopSlot) {
            var activeBeforeDesktop = doc.activeElement;
            var wasFocusInTools = Boolean(activeBeforeDesktop && toolsContainer.contains(activeBeforeDesktop));
            var restoredBtn = closeNestedOverlays(toolsContainer);
            desktopParent.insertBefore(toolsContainer, desktopAnchor);
            if (isOpen()) {
              close();
            }
            if (wasFocusInTools) {
              var focusTarget = restoredBtn || activeBeforeDesktop;
              if (
                focusTarget &&
                typeof focusTarget.focus === 'function' &&
                doc.activeElement !== focusTarget
              ) {
                focusTarget.focus();
              }
            }
          } else if (isOpen()) {
            close();
          }
        } else {
          var needsMobileSlot =
            toolsContainer.parentNode !== panel || panel.firstElementChild !== toolsContainer;
          if (needsMobileSlot) {
            var activeBeforeMobile = doc.activeElement;
            var wasFocusInDesktopTools = Boolean(
              (activeBeforeMobile && toolsContainer.contains(activeBeforeMobile)) ||
                (hadFocusInTools && (!activeBeforeMobile || activeBeforeMobile === doc.body))
            );
            closeNestedOverlays(toolsContainer);
            panel.insertBefore(toolsContainer, panel.firstChild);
            if (wasFocusInDesktopTools && !isOpen() && typeof trigger.focus === 'function') {
              trigger.focus();
              hadFocusInTools = false;
            }
          }
        }
      } else if (isDesktop && isOpen()) {
        close();
      }
    }
    syncViewport();
    if (desktopMql && typeof desktopMql.addEventListener === 'function') {
      desktopMql.addEventListener('change', syncViewport);
    }
    if (typeof global.addEventListener === 'function') {
      global.addEventListener('resize', syncViewport);
    }
    return { isOpen: isOpen, open: open, close: close, syncViewport: syncViewport };
  }

  function diffLineStatusLabel(type) {
    if (type === 'add') return 'Added line ';
    if (type === 'del') return 'Removed line ';
    return '';
  }

  global.OrdAriaState = {
    syncPressedGroup: syncPressedGroup,
    syncCurrentGroup: syncCurrentGroup,
    syncDisclosure: syncDisclosure,
    syncRangeValueText: syncRangeValueText,
    bindStickyMobileMenu: bindStickyMobileMenu,
    bindMobileNavDrawer: bindMobileNavDrawer,
    pushOverlay: pushOverlay,
    removeOverlay: removeOverlay,
    syncOverlay: syncOverlay,
    bindDetailsOverlay: bindDetailsOverlay,
    getOverlayStack: getOverlayStack,
    diffLineStatusLabel: diffLineStatusLabel,
  };
})(window);
