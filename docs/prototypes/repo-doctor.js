/* Right-side Repo Doctor diagnostics drawer modeled on `ord doctor`
 * (`crates/pqvcs-cli-inspect/src/commands/doctor.rs`, `ordinality.doctor.v1`).
 * Supports `ord doctor`, `ord doctor --strict`, `ord doctor --fix --dry-run`,
 * and `ord doctor --fix --yes` on local static fixtures with ARIA announcements.
 */
(function (global) {
  'use strict';

  function createInitialChecks() {
    return [
      {
        id: 'stale-op-lock',
        name: 'Stale .ord/op.lock',
        status: 'warn',
        badge: 'WARN · safe fix',
        safeFix: true,
        detail: 'Stale writer lock .ord/op.lock owned by dead PID 48192 (safe to remove).'
      },
      {
        id: 'git-colocation-sync',
        name: '.git colocation sync',
        status: 'ok',
        badge: 'OK',
        safeFix: false,
        detail: 'Colocated .ord <-> .git refs and HEAD mapping are in sync.'
      },
      {
        id: 'stranded-wc-edits',
        name: 'Stranded working-copy edits',
        status: 'ok',
        badge: 'OK',
        safeFix: false,
        detail: '0 stranded orphan items across all 7 orphan classes.'
      }
    ];
  }

  var state = {
    checks: createInitialChecks(),
    lastCommand: 'ord doctor',
    lastExitCode: 0,
    lastPreview: 'Planned fix: remove stale .ord/op.lock (no repo changes made)'
  };

  function announceStatus(message) {
    if (global.OrdLiveAnnouncer && typeof global.OrdLiveAnnouncer.announceStatus === 'function') {
      global.OrdLiveAnnouncer.announceStatus(message);
    }
  }

  function announceAlert(message) {
    if (global.OrdLiveAnnouncer && typeof global.OrdLiveAnnouncer.announceAlert === 'function') {
      global.OrdLiveAnnouncer.announceAlert(message);
    }
  }

  function hasUnresolvedIssues() {
    return state.checks.some(function (c) {
      return c.status !== 'ok';
    });
  }

  function formatDoctorEnvelope(options) {
    var opts = options || {};
    var unresolved = state.checks.filter(function (c) {
      return c.status !== 'ok';
    });
    var orphans = unresolved.map(function (c) {
      return {
        class: 'stale_lock_or_root',
        id: '.ord/op.lock',
        summary: c.detail,
        reachable_elsewhere: false,
        reachability_locations: [],
        recovery_command: 'ord doctor --fix --yes',
        recovery_guidance: 'Run ord doctor --fix --dry-run to preview removal of stale .ord/op.lock.',
        blocks_gc: true
      };
    });
    var payload = {
      healthy: unresolved.length === 0,
      in_repository: true,
      blocking_gc: orphans.some(function (item) {
        return item.blocks_gc;
      }),
      root: '/workspace/ordinality-demo',
      colocated: true,
      counts: {
        dead_agent_run: 0,
        unsaved_files: 0,
        unpublished_revision: 0,
        interrupted_checkout: 0,
        interrupted_git_export: 0,
        parked_git_commit: 0,
        stale_lock_or_root: orphans.length,
        stale_git_tracking: 0
      },
      orphans: orphans,
      checks: state.checks.map(function (c) {
        return {
          name: c.name,
          status: c.status,
          message: c.detail
        };
      }),
      git_version: 'git version 2.45.0'
    };
    if (opts.fix) {
      var repairItem = {
        id: '.ord/op.lock',
        kind: 'stale_agent_run_lock',
        action: 'remove stale .ord/op.lock'
      };
      var planned =
        opts.dryRun
          ? (unresolved.length > 0 ? [repairItem] : [])
          : (opts.repairedCount > 0 ? [repairItem] : []);
      var repaired =
        !opts.dryRun && opts.repairedCount > 0 ? [repairItem] : [];
      payload.repair = {
        dry_run: Boolean(opts.dryRun),
        cancelled: false,
        planned: planned,
        repaired: repaired,
        skipped: []
      };
    }
    return global.OrdCliEnvelope.buildDoctor(payload, { pretty: true });
  }

  function mountDrawerShell() {
    var drawer = document.getElementById('repo-doctor-drawer');
    if (!drawer || drawer.dataset.mounted === 'true') return;
    drawer.dataset.mounted = 'true';
    drawer.innerHTML =
      '<div class="doctor-drawer-head">' +
        '<h2 class="section-label">REPO DOCTOR</h2>' +
        '<button type="button" class="btn btn-sm" id="close-doctor-btn" aria-label="Close Repo Doctor drawer">Close</button>' +
      '</div>' +
      '<div class="doctor-drawer-actions" role="group" aria-label="Repo Doctor commands">' +
        '<button type="button" class="btn btn-primary btn-full doctor-cmd-btn" id="doctor-fix-dry-run-btn" data-doctor-cmd="ord doctor --fix --dry-run">ord doctor --fix --dry-run</button>' +
        '<button type="button" class="btn btn-full doctor-cmd-btn" id="doctor-fix-yes-btn" data-doctor-cmd="ord doctor --fix --yes">ord doctor --fix --yes</button>' +
        '<div class="doctor-secondary-actions">' +
          '<button type="button" class="btn btn-sm doctor-cmd-btn" id="doctor-run-btn" data-doctor-cmd="ord doctor">ord doctor</button>' +
          '<button type="button" class="btn btn-sm doctor-cmd-btn" id="doctor-strict-btn" data-doctor-cmd="ord doctor --strict">ord doctor --strict</button>' +
          '<button type="button" class="btn btn-sm doctor-cmd-btn" id="doctor-verify-btn" data-doctor-cmd="ord verify --json">ord verify</button>' +
        '</div>' +
      '</div>' +
      '<div class="doctor-checks-list" id="doctor-checks-list" role="region" aria-label="Repository health checks"></div>' +
      '<div class="doctor-drawer-footer">' +
        '<div class="doctor-preview-head">' +
          '<h3 class="section-label">DOCTOR OUTPUT</h3>' +
          '<span class="cmd-status-code" id="doctor-exit-code">exit 0</span>' +
        '</div>' +
        '<pre class="doctor-preview-box" id="doctor-preview-box" tabindex="0" role="region" aria-label="Repo Doctor output preview"></pre>' +
      '</div>';
  }

  function renderDrawer() {
    mountDrawerShell();
    var listEl = document.getElementById('doctor-checks-list');
    var previewEl = document.getElementById('doctor-preview-box');
    var exitEl = document.getElementById('doctor-exit-code');

    if (listEl) {
      listEl.innerHTML = '';
      state.checks.forEach(function (chk) {
        var row = document.createElement('div');
        row.className = 'doctor-check-row';
        row.dataset.checkId = chk.id;
        row.dataset.checkStatus = chk.status;

        var label = document.createElement('span');
        label.className = 'doctor-check-name';
        label.textContent = chk.name;

        var badge = document.createElement('span');
        badge.className =
          'badge badge-mono ' + (chk.status === 'ok' ? 'badge-ok' : 'badge-warn');
        badge.textContent = chk.badge;

        row.appendChild(label);
        row.appendChild(badge);
        listEl.appendChild(row);
      });
    }

    if (previewEl) {
      previewEl.textContent = state.lastPreview;
    }

    if (exitEl) {
      exitEl.textContent = 'exit ' + state.lastExitCode;
      exitEl.classList.toggle('is-error', state.lastExitCode !== 0);
    }
  }

  function runDoctorCommand(rawCmd) {
    var cleaned = String(rawCmd || 'ord doctor').replace(/^\$\s*/, '').trim();
    var tokens = cleaned.split(/\s+/);
    var hasFix = tokens.indexOf('--fix') !== -1;
    var hasDryRun = tokens.indexOf('--dry-run') !== -1 || tokens.indexOf('-n') !== -1;
    var hasYes = tokens.indexOf('--yes') !== -1;
    var hasStrict = tokens.indexOf('--strict') !== -1;
    var isVerify = tokens[0] === 'ord' && tokens[1] === 'verify';

    var unresolved = state.checks.filter(function (c) {
      return c.status !== 'ok';
    });
    var exitCode = 0;
    var previewText = '';
    var announcement = '';

    if (isVerify) {
      previewText =
        'verify: all signed operations, SHA-384 object digests, and local trust anchors verified (0 errors).\n' +
        global.OrdCliEnvelope.buildVerify(
          {
            operations: 14,
            signers: [
              {
                key_id: '7f05f2e8812c4a91d0e8f3b2',
                kind: 'device',
                label: 'dan@local-workstation',
                trusted: true,
                revoked: false,
                revocation_reason: null
              }
            ]
          },
          { pretty: true }
        );
      announcement = 'Repository integrity verified via ord verify (0 errors).';
    } else if (hasFix && hasDryRun) {
      if (unresolved.length > 0) {
        previewText =
          'Planned fix: remove stale .ord/op.lock (no repo changes made)\n' +
          formatDoctorEnvelope({ fix: true, dryRun: true, strict: hasStrict, repairedCount: 0 });
        announcement =
          'Repo Doctor dry-run previewed 1 safe fix: remove stale .ord/op.lock. No repository changes made.';
      } else {
        previewText =
          'No planned fixes: repository is already healthy (0 warnings, 0 orphan items).\n' +
          formatDoctorEnvelope({ fix: true, dryRun: true, strict: hasStrict, repairedCount: 0 });
        announcement = 'Repo Doctor dry-run found no issues to repair.';
      }
    } else if (hasFix && hasYes) {
      var repaired = 0;
      state.checks.forEach(function (chk) {
        if (chk.status !== 'ok' && chk.safeFix) {
          chk.status = 'ok';
          chk.badge = 'OK';
          chk.detail = 'Removed stale .ord/op.lock; repository lock state is clean.';
          repaired += 1;
        }
      });
      previewText =
        (repaired > 0
          ? 'Applied safe fix: removed stale .ord/op.lock (' + repaired + ' issue repaired).\n'
          : 'Repository already healthy (0 repairs needed).\n') +
        formatDoctorEnvelope({ fix: true, dryRun: false, strict: hasStrict, repairedCount: repaired });
      announcement =
        repaired > 0
          ? 'Repo Doctor repaired ' + repaired + ' issue. All repository health checks are now OK.'
          : 'Repo Doctor completed: all repository health checks are OK.';
    } else if (hasStrict) {
      if (unresolved.length > 0) {
        exitCode = 1;
        previewText =
          'doctor --strict failed (exit 1): ' +
          unresolved.length +
          ' warning/orphan item found (Stale .ord/op.lock).\n' +
          formatDoctorEnvelope({ strict: true });
        announcement =
          'Repo Doctor strict check exited 1: ' +
          unresolved.length +
          ' unresolved check (Stale .ord/op.lock).';
      } else {
        exitCode = 0;
        previewText =
          'doctor --strict healthy (exit 0): 0 warnings, 0 orphan items.\n' +
          formatDoctorEnvelope({ strict: true });
        announcement = 'Repo Doctor strict check exited 0: repository is healthy.';
      }
    } else {
      previewText =
        (unresolved.length > 0
          ? 'doctor: 1 warning found (Stale .ord/op.lock; safe fix available).\n'
          : 'doctor: healthy (0 warnings, 0 orphan items).\n') +
        formatDoctorEnvelope({});
      announcement =
        unresolved.length > 0
          ? 'Repo Doctor exited 0: 1 warning found (Stale .ord/op.lock).'
          : 'Repo Doctor exited 0: all repository health checks are OK.';
    }

    state.lastCommand = cleaned;
    state.lastExitCode = exitCode;
    state.lastPreview = previewText;
    renderDrawer();

    if (exitCode !== 0) {
      announceAlert(announcement);
    } else {
      announceStatus(announcement);
    }

    if (global.OrdAppBridge && typeof global.OrdAppBridge.appendCliLog === 'function') {
      global.OrdAppBridge.appendCliLog('$ ' + cleaned, previewText.split('\n')[0]);
    }

    return {
      exitCode: exitCode,
      output: previewText,
      announcement: announcement
    };
  }

  function syncDrawerTopOffset() {
    var masthead = document.querySelector('header.masthead.sticky');
    if (masthead && typeof global.matchMedia === 'function' && global.matchMedia('(max-width: 960px)').matches) {
      var mastRect = masthead.getBoundingClientRect();
      if (mastRect.height > 0) {
        document.documentElement.style.setProperty(
          '--shell-header-h',
          Math.ceil(mastRect.height) + 'px'
        );
      }
      if (mastRect.bottom > 0) {
        document.documentElement.style.setProperty(
          '--doctor-drawer-top',
          Math.round(mastRect.bottom) + 'px'
        );
      }
      return;
    }

    var header = document.querySelector('header.topbar, .workbench-subbar.unified-header');
    if (header) {
      var rect = header.getBoundingClientRect();
      if (rect.height > 0) {
        document.documentElement.style.setProperty(
          '--shell-header-h',
          Math.ceil(rect.height) + 'px'
        );
      }
      if (rect.bottom > 0) {
        document.documentElement.style.setProperty(
          '--doctor-drawer-top',
          Math.round(rect.bottom) + 'px'
        );
      }
      return;
    }

    var masthead = document.querySelector('header.masthead');
    var subbar = document.querySelector('.workbench-subbar');
    if (masthead || subbar) {
      var mastRect = masthead ? masthead.getBoundingClientRect() : null;
      var subRect = subbar ? subbar.getBoundingClientRect() : null;
      if (mastRect && mastRect.height > 0) {
        document.documentElement.style.setProperty(
          '--shell-header-h',
          Math.ceil(mastRect.height) + 'px'
        );
      }
      var isDesktop =
        typeof global.matchMedia === 'function' &&
        global.matchMedia('(min-width: 961px)').matches;
      var mastBottom = mastRect ? Math.round(mastRect.bottom) : 0;
      var subBottom = subRect ? Math.round(subRect.bottom) : 0;
      var drawerTop = isDesktop ? mastBottom : Math.max(mastBottom, subBottom);
      if (drawerTop > 0) {
        document.documentElement.style.setProperty(
          '--doctor-drawer-top',
          drawerTop + 'px'
        );
      }
    }
  }

  function setDrawerOpen(isOpen) {
    var drawer = document.getElementById('repo-doctor-drawer');
    var toggleBtn = document.getElementById('toggle-doctor-btn');
    if (!drawer || !toggleBtn) return;
    mountDrawerShell();
    var closeBtn = document.getElementById('close-doctor-btn');
    var wasFocusInside = drawer.contains(document.activeElement);
    if (!isOpen && wasFocusInside) {
      toggleBtn.focus();
    }
    if (isOpen) {
      syncDrawerTopOffset();
    }
    drawer.classList.toggle('is-open', isOpen);
    toggleBtn.setAttribute('aria-expanded', String(isOpen));
    document.documentElement.classList.toggle('doctor-drawer-open', isOpen);
    if (global.OrdAriaState) {
      if (isOpen && typeof global.OrdAriaState.pushOverlay === 'function') {
        global.OrdAriaState.pushOverlay({
          id: 'repo-doctor-drawer',
          panel: drawer,
          returnFocusEl: toggleBtn,
          isOpen: function () {
            return drawer.classList.contains('is-open');
          },
          close: function () {
            setDrawerOpen(false);
          },
        });
      } else if (!isOpen && typeof global.OrdAriaState.removeOverlay === 'function') {
        global.OrdAriaState.removeOverlay('repo-doctor-drawer');
      }
    }
    if (isOpen) {
      runDoctorCommand('ord doctor');
      if (closeBtn) closeBtn.focus();
    }
  }

  function reset() {
    state.checks = createInitialChecks();
    state.lastCommand = 'ord doctor';
    state.lastExitCode = 0;
    state.lastPreview = 'Planned fix: remove stale .ord/op.lock (no repo changes made)';
    renderDrawer();
  }

  function bindDrawerControls() {
    mountDrawerShell();
    renderDrawer();
    var drawer = document.getElementById('repo-doctor-drawer');
    var toggleBtn = document.getElementById('toggle-doctor-btn');
    var closeBtn = document.getElementById('close-doctor-btn');
    var resetBtn = document.getElementById('reset-fixtures-btn');

    if (toggleBtn && drawer && toggleBtn.getAttribute('data-doctor-bound') !== 'true') {
      toggleBtn.setAttribute('data-doctor-bound', 'true');
      toggleBtn.addEventListener('click', function () {
        setDrawerOpen(!drawer.classList.contains('is-open'));
      });
    }
    if (closeBtn) {
      closeBtn.addEventListener('click', function () {
        setDrawerOpen(false);
      });
    }
    if (resetBtn) {
      resetBtn.addEventListener('click', function () {
        reset();
      });
    }
    document.querySelectorAll('.doctor-cmd-btn').forEach(function (btn) {
      btn.addEventListener('click', function () {
        runDoctorCommand(btn.getAttribute('data-doctor-cmd') || 'ord doctor');
      });
    });

    syncDrawerTopOffset();
    if (typeof global.addEventListener === 'function') {
      global.addEventListener('resize', syncDrawerTopOffset);
      global.addEventListener('load', syncDrawerTopOffset);
      global.addEventListener('hashchange', syncDrawerTopOffset);
    }
    var headerEl = document.querySelector('header.topbar');
    if (typeof global.ResizeObserver === 'function') {
      var headerObserver = new global.ResizeObserver(function () {
        syncDrawerTopOffset();
      });
      if (headerEl) {
        headerObserver.observe(headerEl);
      } else {
        var mastheadEl = document.querySelector('header.masthead');
        var subbarEl = document.querySelector('.workbench-subbar');
        if (mastheadEl) headerObserver.observe(mastheadEl);
        if (subbarEl) headerObserver.observe(subbarEl);
      }
    }
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', bindDrawerControls);
  } else {
    bindDrawerControls();
  }

  global.OrdRepoDoctor = {
    runCommand: runDoctorCommand,
    render: renderDrawer,
    reset: reset,
    setOpen: setDrawerOpen,
    syncDrawerTopOffset: syncDrawerTopOffset,
    hasUnresolvedIssues: hasUnresolvedIssues,
    getState: function () {
      return {
        checks: state.checks.slice(),
        lastCommand: state.lastCommand,
        lastExitCode: state.lastExitCode,
        lastPreview: state.lastPreview
      };
    }
  };
})(window);
