/* Shared keyboard focus-preservation and dismissible-panel helpers for Ordinality prototypes.
 * Zero-build browser module exposing window.OrdinalityA11y across all static workbenches.
 */
(function (global) {
  'use strict';

  function isElementFocusable(el) {
    if (!el || !el.isConnected) {
      return false;
    }
    if (el.disabled || el.getAttribute('aria-disabled') === 'true') {
      return false;
    }
    if (el.hidden || el.closest('[hidden], .is-hidden')) {
      return false;
    }
    return typeof el.focus === 'function';
  }

  function findByFocusKey(container, focusKey) {
    if (!container || !focusKey) {
      return null;
    }
    var candidates = container.querySelectorAll('[data-focus-key]');
    for (var i = 0; i < candidates.length; i += 1) {
      if (candidates[i].getAttribute('data-focus-key') === focusKey) {
        return candidates[i];
      }
    }
    return null;
  }

  function resolveFallback(container, focusKey, fallbackSelector) {
    if (!fallbackSelector) {
      return null;
    }
    var resolved =
      typeof fallbackSelector === 'function'
        ? fallbackSelector(focusKey, container)
        : fallbackSelector;
    if (!resolved) {
      return null;
    }
    if (typeof resolved === 'string') {
      return (container && container.querySelector(resolved)) || document.querySelector(resolved);
    }
    return resolved;
  }

  function preserveFocus(container, renderFn, fallbackSelector) {
    var active = document.activeElement;
    var hadFocus = Boolean(container && active && container.contains(active));
    var focusKey = hadFocus ? active.getAttribute('data-focus-key') : null;

    var result = renderFn();

    if (!hadFocus) {
      return result;
    }

    var target = focusKey ? findByFocusKey(container, focusKey) : null;
    if (isElementFocusable(target)) {
      target.focus({ preventScroll: true });
      return result;
    }

    var fallback = resolveFallback(container, focusKey, fallbackSelector);
    if (isElementFocusable(fallback)) {
      fallback.focus({ preventScroll: true });
    }

    return result;
  }

  function wireDismissiblePanel(options) {
    var panel = options && options.panel;
    var trigger = options && options.trigger;
    var openClass = (options && options.openClass) || 'is-open';
    var closeButtons = [];

    if (options && options.closeButton) {
      closeButtons.push(options.closeButton);
    }
    if (options && Array.isArray(options.closeButtons)) {
      closeButtons = closeButtons.concat(options.closeButtons);
    }

    function isOpen() {
      return Boolean(panel && panel.classList.contains(openClass));
    }

    function setExpanded(expanded) {
      if (trigger) {
        trigger.setAttribute('aria-expanded', String(Boolean(expanded)));
      }
    }

    function open() {
      if (!panel) return false;
      panel.classList.add(openClass);
      setExpanded(true);
      return true;
    }

    function close(closeOptions) {
      if (!panel || !isOpen()) return false;
      panel.classList.remove(openClass);
      setExpanded(false);
      if (closeOptions && closeOptions.returnFocus && isElementFocusable(trigger)) {
        trigger.focus({ preventScroll: true });
      }
      return true;
    }

    function toggle() {
      if (isOpen()) {
        close({ returnFocus: false });
        return false;
      }
      open();
      return true;
    }

    if (trigger && panel) {
      trigger.addEventListener('click', function () {
        toggle();
      });
    }

    closeButtons.forEach(function (btn) {
      if (!btn) return;
      btn.addEventListener('click', function () {
        close({ returnFocus: true });
      });
    });

    if (panel) {
      document.addEventListener('keydown', function (e) {
        if (e.key !== 'Escape' || !isOpen()) {
          return;
        }
        var active = document.activeElement;
        var focusInPanel = Boolean(
          active && (panel.contains(active) || active === trigger)
        );
        e.preventDefault();
        if (focusInPanel) {
          e.stopImmediatePropagation();
        }
        close({ returnFocus: true });
      });
    }

    return {
      open: open,
      close: close,
      toggle: toggle,
      isOpen: isOpen,
    };
  }

  global.OrdinalityA11y = {
    preserveFocus: preserveFocus,
    wireDismissiblePanel: wireDismissiblePanel,
  };
})(window);
