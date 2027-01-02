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

  function parseHashRoute(rawHash, rawSearch, allViews) {
    var cleaned = String(rawHash || '').replace(/^#/, '');
    var searchStr = rawSearch !== undefined ? String(rawSearch || '') : String((window.location && window.location.search) || '');
    var cleanSearch = searchStr.replace(/^\?/, '');
    if (!cleaned && !cleanSearch) return { view: null, repo: null, rev: null, cli: false, unknownView: null, search: '' };
    var parts = cleaned ? cleaned.split('?') : ['', ''], rawView = parts[0] || null;
    var unknownView = rawView && allViews.indexOf(rawView) === -1 ? rawView : null;
    var hashParams = parts[1] ? new URLSearchParams(parts[1]) : null;
    var searchParams = cleanSearch ? new URLSearchParams(cleanSearch) : null;
    var repo = (hashParams && hashParams.has('repo') ? hashParams.get('repo') : null) || (searchParams ? searchParams.get('repo') : null);
    var rev = (hashParams && hashParams.has('rev') ? hashParams.get('rev') : null) || (searchParams ? searchParams.get('rev') : null);
    var rawCli = hashParams && hashParams.has('cli') ? hashParams.get('cli') : (searchParams ? searchParams.get('cli') : null);
    var cli = rawCli === '1' || (rawCli !== null && rawCli.toLowerCase() === 'true');
    return { view: unknownView ? 'working-copy' : rawView, repo: repo, rev: rev, cli: cli, unknownView: unknownView, search: parts[1] || '' };
  }

  function stripCliQueryFromUrl(hashUrl) {
    var nextUrl = hashUrl;
    if (window.location && window.location.search) {
      var searchParams = new URLSearchParams(window.location.search);
      if (searchParams.has('cli')) {
        searchParams.delete('cli');
        var qs = searchParams.toString();
        nextUrl = window.location.pathname + (qs ? '?' + qs : '') + hashUrl;
      }
    }
    return nextUrl;
  }

  function isEditableTarget(el) {
    if (!el || el.nodeType !== 1) return false;
    var tag = el.tagName ? el.tagName.toLowerCase() : '';
    if (tag === 'input' || tag === 'textarea' || tag === 'select') return true;
    if (el.isContentEditable) return true;
    return Boolean(el.closest && el.closest('[contenteditable=""], [contenteditable="true"], [contenteditable="plaintext-only"]'));
  }

  function bindCommandPalette(opts) {
    var paletteAcController = null;
    var paletteAcLoading = false;
    function ensurePaletteAutocomplete() {
      if (paletteAcController) return paletteAcController;
      if (window.OrdCliDrawerAutocomplete && typeof window.OrdCliDrawerAutocomplete.create === 'function') {
        paletteAcController = window.OrdCliDrawerAutocomplete.create({
          containerId: 'command-palette-input-shell',
          formId: 'command-palette-form',
          inputId: 'command-palette-input',
          popoverId: 'command-palette-autocomplete-popover',
          placement: 'bottom',
          overlayId: 'command-palette-autocomplete',
          maxSuggestions: 5,
          getState: opts.getState,
          escapeHtml: opts.escapeHtml,
          announceStatus: opts.announceStatus,
          onExecute: opts.onExecute
        });
        paletteAcController.ensureAutocompleteElements();
        return paletteAcController;
      }
      return null;
    }
    function loadPaletteAutocompleteIfNeeded(refreshAfterLoad) {
      if (ensurePaletteAutocomplete() || paletteAcLoading || !window.OrdWorkbenchLoader || !opts.coreHelpers) return;
      paletteAcLoading = true;
      opts.coreHelpers.loadChunkWithRecovery(['command-router', 'cli-drawer'], {
        styles: ['cli-drawer'],
        errorKey: 'cli-drawer',
        container: opts.coreHelpers.getCliChunkErrorContainer,
        label: 'command palette autocomplete',
        onLoaded: function () {
          paletteAcLoading = false;
          var ctrl = ensurePaletteAutocomplete();
          var inputEl = document.getElementById('command-palette-input');
          if (ctrl && refreshAfterLoad && inputEl && document.activeElement === inputEl) {
            ctrl.updateAutocomplete(inputEl.value);
          }
        },
        onRetry: function () { paletteAcLoading = false; loadPaletteAutocompleteIfNeeded(refreshAfterLoad); }
      });
    }
    function focusCommandPalette() {
      var paletteInput = document.getElementById('command-palette-input');
      if (!paletteInput) return;
      if (opts.mobileNavCtrl && typeof opts.mobileNavCtrl.isExpanded === 'function' && !opts.mobileNavCtrl.isExpanded() && window.innerWidth <= 960) {
        opts.mobileNavCtrl.setExpanded(true);
      }
      paletteInput.focus();
      if (typeof paletteInput.select === 'function') paletteInput.select();
      loadPaletteAutocompleteIfNeeded(false);
    }

    ensurePaletteAutocomplete();
    var paletteInputEl = document.getElementById('command-palette-input');
    if (paletteInputEl) {
      paletteInputEl.addEventListener('focus', function () { loadPaletteAutocompleteIfNeeded(false); });
      paletteInputEl.addEventListener('input', function () {
        if (!ensurePaletteAutocomplete()) loadPaletteAutocompleteIfNeeded(true);
      });
    }
    document.addEventListener('keydown', function (e) {
      if (e.defaultPrevented) return;
      var key = String(e.key || '').toLowerCase();
      if ((e.metaKey || e.ctrlKey) && !e.altKey && !e.shiftKey && key === 'k') {
        e.preventDefault();
        focusCommandPalette();
        return;
      }
      if (!e.metaKey && !e.ctrlKey && !e.altKey && e.key === '/' && !isEditableTarget(e.target || document.activeElement)) {
        e.preventDefault();
        focusCommandPalette();
      }
    });
    return {
      closeAutocomplete: function () {
        if (paletteAcController) paletteAcController.closeAutocomplete();
      }
    };
  }

  window.OrdMobileChrome = {
    formatShortRepoLabel: formatShortRepoLabel,
    syncMobileContextPill: syncMobileContextPill,
    initStickyMastheadObserver: initStickyMastheadObserver
  };
  window.OrdCommandPalette = {
    parseHashRoute: parseHashRoute,
    stripCliQueryFromUrl: stripCliQueryFromUrl,
    bindCommandPalette: bindCommandPalette
  };
})();
