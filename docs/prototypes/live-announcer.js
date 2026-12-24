/* Shared zero-dependency ARIA live-region announcer for Ordinality prototypes.
 * Mounts persistent visually hidden polite (role="status", ARIA22) and
 * assertive (role="alert", ARIA19) regions on document.body at page load.
 */
(function (global) {
  'use strict';

  var STATUS_ID = 'ord-live-status';
  var ALERT_ID = 'ord-live-alert';
  var rafIds = { status: null, alert: null };
  var timerIds = { status: null, alert: null };
  var lastMessage = { status: '', alert: '' };
  var repeatToggle = { status: false, alert: false };

  function applyVisuallyHiddenStyles(el) {
    el.style.position = 'fixed';
    el.style.top = '0';
    el.style.left = '0';
    el.style.width = '1px';
    el.style.height = '1px';
    el.style.padding = '0';
    el.style.margin = '-1px';
    el.style.overflow = 'hidden';
    el.style.clip = 'rect(0, 0, 0, 0)';
    el.style.clipPath = 'inset(50%)';
    el.style.whiteSpace = 'nowrap';
    el.style.border = '0';
    el.style.pointerEvents = 'none';
  }

  function ensureRegion(id, role, liveMode) {
    if (!global.document || !global.document.body) {
      return null;
    }
    var existing = global.document.getElementById(id);
    if (existing) {
      return existing;
    }
    var el = global.document.createElement('div');
    el.id = id;
    el.setAttribute('role', role);
    el.setAttribute('aria-live', liveMode);
    el.setAttribute('aria-atomic', 'true');
    el.setAttribute('data-ord-live-region', role);
    applyVisuallyHiddenStyles(el);
    global.document.body.appendChild(el);
    return el;
  }

  function mountRegions() {
    ensureRegion(STATUS_ID, 'status', 'polite');
    ensureRegion(ALERT_ID, 'alert', 'assertive');
  }

  function scheduleWrite(channel, id, role, liveMode, message) {
    var text = String(message == null ? '' : message).replace(/\s+/g, ' ').trim();
    if (!text) {
      return;
    }
    var region = ensureRegion(id, role, liveMode);
    if (!region) {
      return;
    }

    var cancelFrame =
      typeof global.cancelAnimationFrame === 'function'
        ? global.cancelAnimationFrame.bind(global)
        : global.clearTimeout.bind(global);
    var requestFrame =
      typeof global.requestAnimationFrame === 'function'
        ? global.requestAnimationFrame.bind(global)
        : function (cb) {
            return global.setTimeout(cb, 0);
          };

    if (rafIds[channel] !== null) {
      cancelFrame(rafIds[channel]);
      rafIds[channel] = null;
    }
    if (timerIds[channel] !== null) {
      global.clearTimeout(timerIds[channel]);
      timerIds[channel] = null;
    }

    if (text === lastMessage[channel]) {
      repeatToggle[channel] = !repeatToggle[channel];
    } else {
      lastMessage[channel] = text;
      repeatToggle[channel] = false;
    }
    var spokenText = repeatToggle[channel] ? text + '\u200B' : text;

    region.textContent = '';
    rafIds[channel] = requestFrame(function () {
      rafIds[channel] = null;
      timerIds[channel] = global.setTimeout(function () {
        timerIds[channel] = null;
        region.textContent = spokenText;
      }, 16);
    });
  }

  function announceStatus(message) {
    scheduleWrite('status', STATUS_ID, 'status', 'polite', message);
  }

  function announceAlert(message) {
    scheduleWrite('alert', ALERT_ID, 'alert', 'assertive', message);
  }

  if (global.document) {
    if (global.document.body) {
      mountRegions();
    } else {
      global.document.addEventListener('DOMContentLoaded', mountRegions, { once: true });
    }
  }

  global.OrdLiveAnnouncer = {
    statusRegionId: STATUS_ID,
    alertRegionId: ALERT_ID,
    announceStatus: announceStatus,
    announceAlert: announceAlert,
    mountRegions: mountRegions,
  };
})(window);
