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

  function initStickyMastheadObserver() {
    if (typeof window === 'undefined' || typeof window.getComputedStyle !== 'function') return;
    var masthead = document.querySelector('header.masthead');
    var subbar = document.querySelector('.workbench-subbar.unified-header');
    var footer = document.querySelector('footer.shell-footer-disclosure');
    if (!masthead && !footer) return;
    var root = document.documentElement;
    var syncFooterMetrics = function () {
      if (!root || !root.style) return;
      if (footer && typeof footer.getBoundingClientRect === 'function') {
        var footerHeight = Math.ceil(footer.getBoundingClientRect().height);
        if (footerHeight > 0) {
          root.style.setProperty('--shell-footer-h', footerHeight + 'px');
        } else {
          root.style.removeProperty('--shell-footer-h');
        }
      }
    };
    var syncMastheadMetrics = function () {
      if (!root || !root.style) return;
      syncFooterMetrics();
      if (!masthead || typeof masthead.getBoundingClientRect !== 'function') return;
      var pos = window.getComputedStyle(masthead).position;
      if (pos !== 'sticky' && pos !== 'fixed') {
        root.style.removeProperty('--sticky-header-offset');
        root.style.removeProperty('--masthead-height');
        root.style.removeProperty('--workbench-subbar-height');
        return;
      }
      var height = Math.ceil(masthead.getBoundingClientRect().height);
      if (height > 0) {
        root.style.setProperty('--masthead-height', height + 'px');
        root.style.setProperty('--sticky-header-offset', (height + 15) + 'px');
      }
      if (subbar && typeof subbar.getBoundingClientRect === 'function') {
        var subbarHeight = Math.ceil(subbar.getBoundingClientRect().height);
        if (subbarHeight > 0) {
          root.style.setProperty('--workbench-subbar-height', subbarHeight + 'px');
        } else {
          root.style.removeProperty('--workbench-subbar-height');
        }
      } else {
        root.style.removeProperty('--workbench-subbar-height');
      }
    };
    syncMastheadMetrics();
    if (typeof ResizeObserver === 'function') {
      var observer = new ResizeObserver(syncMastheadMetrics);
      if (masthead) observer.observe(masthead);
      if (subbar) observer.observe(subbar);
      if (footer) observer.observe(footer);
    }
    if (typeof window.addEventListener === 'function') {
      window.addEventListener('resize', syncMastheadMetrics);
    }
  }

  window.OrdMobileChrome = {
    formatShortRepoLabel: formatShortRepoLabel,
    syncMobileContextPill: syncMobileContextPill,
    initStickyMastheadObserver: initStickyMastheadObserver
  };
})();
