/* Mobile masthead sticky-offset observer and workbench mobile context pill helper. */
(function () {
  'use strict';

  function formatShortRepoLabel(repoId) {
    var raw = String(repoId || '').trim();
    if (!raw) return 'app-repo@main';
    var slashIdx = raw.indexOf('/');
    var atIdx = raw.indexOf('@');
    if (slashIdx !== -1 && (atIdx === -1 || slashIdx < atIdx)) {
      return raw.slice(slashIdx + 1);
    }
    return raw;
  }

  function syncMobileContextPill(state, viewLabels) {
    var viewEl = document.getElementById('workbench-context-view');
    var repoEl = document.getElementById('workbench-context-repo');
    var activeView = state && state.activeView ? state.activeView : 'working-copy';
    var viewLabel = (viewLabels && viewLabels[activeView]) || activeView || 'Working Copy';
    var repoId = state && state.repoId ? state.repoId : '';
    var shortRepo = formatShortRepoLabel(repoId);
    if (viewEl) viewEl.textContent = viewLabel;
    if (repoEl) {
      repoEl.textContent = shortRepo;
      repoEl.title = repoId || shortRepo;
    }
  }

  function readEntryHeight(entry) {
    if (!entry) return NaN;
    var box = Array.isArray(entry.borderBoxSize) ? entry.borderBoxSize[0] : entry.borderBoxSize;
    if (box && typeof box.blockSize === 'number') return box.blockSize;
    if (entry.contentRect && typeof entry.contentRect.height === 'number') return entry.contentRect.height;
    return NaN;
  }

  function initStickyMastheadObserver() {
    if (typeof window === 'undefined' || typeof window.getComputedStyle !== 'function') return;
    var masthead = document.querySelector('header.masthead');
    var subbar = document.querySelector('.workbench-subbar.unified-header');
    var footer = document.querySelector('footer.shell-footer-disclosure');
    if (!masthead && !footer) return;
    var root = document.documentElement;
    if (!root || !root.style) return;

    var heights = { footer: null, masthead: null, subbar: null };

    var syncMetrics = function (forceMeasure) {
      var footerPx = 0;
      var isSticky = false;
      var mastheadPx = 0;
      var subbarPx = 0;

      if (footer) {
        if ((forceMeasure || heights.footer === null) && typeof footer.getBoundingClientRect === 'function') {
          heights.footer = footer.getBoundingClientRect().height;
        }
        if (typeof heights.footer === 'number' && isFinite(heights.footer)) {
          footerPx = Math.ceil(heights.footer);
        }
      }

      if (masthead && typeof masthead.getBoundingClientRect === 'function') {
        var pos = window.getComputedStyle(masthead).position;
        isSticky = pos === 'sticky' || pos === 'fixed';
        if (isSticky) {
          if (forceMeasure || heights.masthead === null) {
            heights.masthead = masthead.getBoundingClientRect().height;
          }
          if (typeof heights.masthead === 'number' && isFinite(heights.masthead)) {
            mastheadPx = Math.ceil(heights.masthead);
          }
          if (subbar && typeof subbar.getBoundingClientRect === 'function') {
            if (forceMeasure || heights.subbar === null) {
              heights.subbar = subbar.getBoundingClientRect().height;
            }
            if (typeof heights.subbar === 'number' && isFinite(heights.subbar)) {
              subbarPx = Math.ceil(heights.subbar);
            }
          }
        }
      }

      if (footer) {
        var nextFooter = footerPx > 0 ? footerPx + 'px' : '';
        if (root.style.getPropertyValue('--shell-footer-h').trim() !== nextFooter) {
          if (nextFooter) root.style.setProperty('--shell-footer-h', nextFooter);
          else root.style.removeProperty('--shell-footer-h');
        }
      }
      if (!masthead || typeof masthead.getBoundingClientRect !== 'function') return;
      if (!isSticky) {
        if (root.style.getPropertyValue('--sticky-header-offset').trim()) root.style.removeProperty('--sticky-header-offset');
        if (root.style.getPropertyValue('--masthead-height').trim()) root.style.removeProperty('--masthead-height');
        if (root.style.getPropertyValue('--workbench-subbar-height').trim()) root.style.removeProperty('--workbench-subbar-height');
        return;
      }
      if (mastheadPx > 0) {
        var nextMasthead = mastheadPx + 'px';
        var nextOffset = (mastheadPx + 15) + 'px';
        if (root.style.getPropertyValue('--masthead-height').trim() !== nextMasthead) {
          root.style.setProperty('--masthead-height', nextMasthead);
        }
        if (root.style.getPropertyValue('--sticky-header-offset').trim() !== nextOffset) {
          root.style.setProperty('--sticky-header-offset', nextOffset);
        }
      }
      var nextSubbar = subbarPx > 0 ? subbarPx + 'px' : '';
      if (root.style.getPropertyValue('--workbench-subbar-height').trim() !== nextSubbar) {
        if (nextSubbar) root.style.setProperty('--workbench-subbar-height', nextSubbar);
        else root.style.removeProperty('--workbench-subbar-height');
      }
    };

    var hasResizeObserver = typeof ResizeObserver === 'function';
    var raf = typeof window.requestAnimationFrame === 'function' ? window.requestAnimationFrame.bind(window) : null;
    var queued = false;
    var scheduleSync = function () {
      if (!raf) {
        syncMetrics(!hasResizeObserver);
        return;
      }
      if (queued) return;
      queued = true;
      raf(function () {
        queued = false;
        syncMetrics(!hasResizeObserver);
      });
    };

    if (hasResizeObserver) {
      var observer = new ResizeObserver(function (entries) {
        if (Array.isArray(entries)) {
          for (var i = 0; i < entries.length; i += 1) {
            var entry = entries[i];
            var h = readEntryHeight(entry);
            if (!isFinite(h)) continue;
            if (entry.target === footer) heights.footer = h;
            else if (entry.target === masthead) heights.masthead = h;
            else if (entry.target === subbar) heights.subbar = h;
          }
        }
        syncMetrics(false);
      });
      if (masthead) observer.observe(masthead);
      if (subbar) observer.observe(subbar);
      if (footer) observer.observe(footer);
    } else {
      scheduleSync();
    }

    if (typeof window.addEventListener === 'function') {
      window.addEventListener('resize', scheduleSync);
    }
  }

  window.OrdMobileChrome = {
    formatShortRepoLabel: formatShortRepoLabel,
    syncMobileContextPill: syncMobileContextPill,
    initStickyMastheadObserver: initStickyMastheadObserver
  };
})();
