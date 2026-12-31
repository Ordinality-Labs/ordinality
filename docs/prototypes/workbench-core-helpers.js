(function (global) {
  'use strict';

  function writeClipboardText(text) {
    if (global.OrdCliDrawer && typeof global.OrdCliDrawer.writeClipboardText === 'function') {
      return global.OrdCliDrawer.writeClipboardText(text);
    }
    if (!navigator.clipboard || typeof navigator.clipboard.writeText !== 'function') {
      return Promise.reject(new Error('Clipboard API unavailable'));
    }
    try {
      return Promise.resolve(navigator.clipboard.writeText(text));
    } catch (err) {
      return Promise.reject(err);
    }
  }

  function flashCopyButton(btn, nextLabel, durationMs) {
    if (global.OrdCliDrawer && typeof global.OrdCliDrawer.flashCopyButton === 'function') {
      return global.OrdCliDrawer.flashCopyButton(btn, nextLabel, durationMs);
    }
    if (!btn) return;
    if (!btn.hasAttribute('data-copy-orig-label')) {
      btn.setAttribute('data-copy-orig-label', btn.textContent || '');
    }
    var orig = btn.getAttribute('data-copy-orig-label') || '';
    if (btn._ordCopyResetTimer) {
      global.clearTimeout(btn._ordCopyResetTimer);
    }
    btn.textContent = nextLabel;
    btn._ordCopyResetTimer = global.setTimeout(function () {
      btn._ordCopyResetTimer = null;
      if (btn.isConnected) btn.textContent = orig;
    }, durationMs || 1200);
  }

  function announceAlertMessage(msg, announceFn) {
    if (typeof announceFn === 'function') {
      announceFn(msg);
    } else if (global.OrdAppBridge && typeof global.OrdAppBridge.announceAlert === 'function') {
      global.OrdAppBridge.announceAlert(msg);
    } else if (global.OrdLiveAnnouncer && typeof global.OrdLiveAnnouncer.announceAlert === 'function') {
      global.OrdLiveAnnouncer.announceAlert(msg);
    }
  }

  function clearChunkLoadError(chunkName) {
    var selector = chunkName
      ? '.chunk-load-error[data-chunk-error="' + chunkName + '"]'
      : '.chunk-load-error';
    document.querySelectorAll(selector).forEach(function (el) {
      if (el.parentNode) el.parentNode.removeChild(el);
    });
  }

  function showChunkLoadError(options) {
    var opts = options || {};
    var chunkName = String(opts.chunkName || 'workbench');
    var label = String(opts.label || chunkName);
    var container = typeof opts.container === 'function' ? opts.container() : (opts.container || document.getElementById('main-content'));
    var onRetry = typeof opts.onRetry === 'function' ? opts.onRetry : null;
    var msg = 'Failed to load ' + label + ' (' + chunkName + '). Check your connection and retry.';

    clearChunkLoadError(chunkName);
    announceAlertMessage(msg, opts.announceAlert);

    if (!container) return null;
    var banner = document.createElement('div');
    banner.className = 'notice-bar chunk-load-error';
    banner.setAttribute('role', 'alert');
    banner.setAttribute('data-chunk-error', chunkName);

    var textEl = document.createElement('span');
    textEl.className = 'chunk-load-error-msg';
    textEl.textContent = msg;
    banner.appendChild(textEl);

    if (onRetry) {
      var retryBtn = document.createElement('button');
      retryBtn.type = 'button';
      retryBtn.className = 'btn btn-sm btn-primary chunk-load-retry-btn';
      retryBtn.setAttribute('data-chunk-retry', chunkName);
      retryBtn.textContent = 'Retry';
      retryBtn.addEventListener('click', function () {
        retryBtn.disabled = true;
        retryBtn.textContent = 'Retrying...';
        clearChunkLoadError(chunkName);
        onRetry();
      });
      banner.appendChild(retryBtn);
    }

    container.insertBefore(banner, container.firstChild);
    return banner;
  }

  function getCliChunkErrorContainer() {
    var drawerEl = document.getElementById('cli-drawer');
    if (drawerEl && drawerEl.classList.contains('is-open')) {
      return document.getElementById('cli-log-entries') || drawerEl;
    }
    return document.getElementById('main-content');
  }

  function loadChunkWithRecovery(chunkName, options) {
    var opts = options || {};
    if (!global.OrdWorkbenchLoader) return Promise.resolve();
    return global.OrdWorkbenchLoader.loadChunk(chunkName).then(function () {
      clearChunkLoadError(chunkName);
      if (typeof opts.onLoaded === 'function') opts.onLoaded();
    }).catch(function () {
      if (typeof opts.isStale === 'function' && opts.isStale()) return;
      if (typeof opts.onError === 'function') opts.onError();
      showChunkLoadError({
        container: opts.container || document.getElementById('main-content'),
        chunkName: chunkName,
        label: opts.label || chunkName,
        onRetry: opts.onRetry,
        announceAlert: opts.announceAlert
      });
    });
  }

  function wireDoctorBootstrap(toggleDoctorBtn) {
    if (!toggleDoctorBtn || global.OrdRepoDoctor || !global.OrdWorkbenchLoader) return;
    var loadAndOpenDoctor = function () {
      if (global.OrdRepoDoctor) {
        toggleDoctorBtn.removeEventListener('click', handleDoctorBootstrapClick);
        return;
      }
      if (toggleDoctorBtn.getAttribute('data-doctor-loading') === 'true') return;
      toggleDoctorBtn.setAttribute('data-doctor-loading', 'true');
      global.OrdWorkbenchLoader.loadChunk('workbench-controls-cmds').then(function () {
        toggleDoctorBtn.removeAttribute('data-doctor-loading');
        toggleDoctorBtn.removeEventListener('click', handleDoctorBootstrapClick);
        clearChunkLoadError('workbench-controls-cmds');
        if (global.OrdRepoDoctor && typeof global.OrdRepoDoctor.setOpen === 'function') {
          global.OrdRepoDoctor.setOpen(true);
        }
      }).catch(function () {
        toggleDoctorBtn.removeAttribute('data-doctor-loading');
        var doctorDrawer = document.getElementById('repo-doctor-drawer');
        if (doctorDrawer) {
          doctorDrawer.classList.add('is-open');
          toggleDoctorBtn.setAttribute('aria-expanded', 'true');
          document.documentElement.classList.add('doctor-drawer-open');
        }
        showChunkLoadError({
          container: doctorDrawer || document.getElementById('main-content'),
          chunkName: 'workbench-controls-cmds',
          label: 'Repo Doctor diagnostics',
          onRetry: loadAndOpenDoctor
        });
      });
    };
    var handleDoctorBootstrapClick = function () {
      if (global.OrdRepoDoctor) {
        toggleDoctorBtn.removeEventListener('click', handleDoctorBootstrapClick);
        return;
      }
      var doctorDrawer = document.getElementById('repo-doctor-drawer');
      if (doctorDrawer && doctorDrawer.classList.contains('is-open') && doctorDrawer.querySelector('.chunk-load-error')) {
        doctorDrawer.classList.remove('is-open');
        toggleDoctorBtn.setAttribute('aria-expanded', 'false');
        document.documentElement.classList.remove('doctor-drawer-open');
        return;
      }
      loadAndOpenDoctor();
    };
    toggleDoctorBtn.addEventListener('click', handleDoctorBootstrapClick);
  }

  global.OrdWorkbenchCoreHelpers = {
    writeClipboardText: writeClipboardText,
    flashCopyButton: flashCopyButton,
    clearChunkLoadError: clearChunkLoadError,
    showChunkLoadError: showChunkLoadError,
    getCliChunkErrorContainer: getCliChunkErrorContainer,
    loadChunkWithRecovery: loadChunkWithRecovery,
    wireDoctorBootstrap: wireDoctorBootstrap
  };
})(window);
