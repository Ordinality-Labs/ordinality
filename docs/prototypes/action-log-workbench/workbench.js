(function () {
  'use strict';

  const ACTIONS = {
    '4092': {
      id: '4092',
      title: 'Human Checkpoint',
      actor: 'human',
      node: 'human:dan',
      subtitle: 'actor: human:dan · device-signed checkpoint · 1 file in src/auth/',
      proof: {
        pccHash: 'sha384:4d19a7c2...e14f',
        sigStatus: 'Valid (Local Keyring)',
        verifiedAt: '2025-05-12T14:25:18Z',
        cliCmd: 'ord proof verify .ord/proofs/4092.ocp --json',
        rootHash: '0x4092bc81e7f09a33d5c1',
        parent: '#4091 (Agent Run #8f2a)',
      },
      warrant: {
        title: 'Direct Human Device Key',
        desc: 'Human checkpoints are signed directly by the local device key without a delegated agent warrant.',
        delegatedBy: 'Local Device Owner (dan)',
        assignee: 'human:dan',
        paths: 'repo-wide (direct checkpoint)',
        ttl: 'n/a (device key)',
      },
      files: [
        {
          path: 'src/auth/cookie.rs',
          stats: '+2 -1',
          lines: [
            { kind: 'ctx', oldNo: '18', newNo: '18', code: '  pub fn is_cookie_expired(now: u64, expires_at: u64) -> bool {' },
            { kind: 'del', oldNo: '19', newNo: '', code: '-     now > expires_at' },
            { kind: 'add', oldNo: '', newNo: '19', code: '+     // Fail closed at the exact expiry boundary.' },
            { kind: 'add', oldNo: '', newNo: '20', code: '+     now >= expires_at' },
            { kind: 'ctx', oldNo: '20', newNo: '21', code: '  }' },
          ],
        },
      ],
    },
    '4091': {
      id: '4091',
      title: 'Agent Run #8f2a',
      actor: 'agent',
      node: 'agent:refactor-bot',
      subtitle: 'actor: agent:refactor-bot · warrant: #w-92 · 4 files in src/auth/',
      proof: {
        pccHash: 'sha384:9f82c1e4...7b0a',
        sigStatus: 'Valid (Local Keyring)',
        verifiedAt: '2025-05-12T14:22:09Z',
        cliCmd: 'ord proof verify .ord/proofs/4091.ocp --json',
        rootHash: '0x8f2a99c01b4e7d22a10f',
        parent: '#4090 (.git Bridge)',
      },
      warrant: {
        title: 'Warrant #w-92',
        desc: 'Explicit scoped authorization binding agent mutations to declared paths.',
        delegatedBy: 'Human: dan',
        assignee: 'agent:refactor-bot',
        paths: 'src/auth/*',
        ttl: '42m',
      },
      files: [
        {
          path: 'src/auth/token.rs',
          stats: '+3 -2',
          lines: [
            { kind: 'ctx', oldNo: '42', newNo: '42', code: '  pub fn verify_session(&self, token: &str) -> Result<Claims, AuthError> {' },
            { kind: 'del', oldNo: '43', newNo: '', code: '-     if token.is_legacy() { return Ok(Claims::default()); }' },
            { kind: 'del', oldNo: '44', newNo: '', code: '-     let ttl = self.config.max_age;' },
            { kind: 'add', oldNo: '', newNo: '43', code: '+     if token.is_legacy() { return Err(AuthError::LegacyTokenRejected); }' },
            { kind: 'add', oldNo: '', newNo: '44', code: '+     let ttl = self.config.sliding_refresh_window();' },
            { kind: 'add', oldNo: '', newNo: '45', code: '+     self.audit_log.record_check(token.kid());' },
            { kind: 'ctx', oldNo: '45', newNo: '46', code: '      self.decode_with_ttl(token, ttl)' },
          ],
        },
        {
          path: 'src/auth/session.rs',
          stats: '+2 -1',
          lines: [
            { kind: 'ctx', oldNo: '11', newNo: '11', code: '  pub fn sliding_refresh_window(&self) -> u64 {' },
            { kind: 'del', oldNo: '12', newNo: '', code: '-     self.max_age' },
            { kind: 'add', oldNo: '', newNo: '12', code: '+     self.max_age.min(self.refresh_cap)' },
            { kind: 'add', oldNo: '', newNo: '13', code: '+     // Bounded by warrant-reviewed auth policy.' },
            { kind: 'ctx', oldNo: '13', newNo: '14', code: '  }' },
          ],
        },
      ],
    },
    '4090': {
      id: '4090',
      title: '.git Bridge Synced',
      actor: 'human',
      node: 'root',
      subtitle: 'actor: repo-root · git bridge import · 1 ref synchronized',
      proof: {
        pccHash: 'sha384:2a71e09b...c318',
        sigStatus: 'Valid (Local Keyring)',
        verifiedAt: '2025-05-12T14:13:02Z',
        cliCmd: 'ord proof verify .ord/proofs/4090.ocp --json',
        rootHash: '0x409077a4d2c91b00e821',
        parent: 'Git HEAD (refs/heads/main)',
      },
      warrant: {
        title: 'Local .git Bridge Record',
        desc: 'Bridge records attest the imported Git tree state; Git author fields remain unverified claims.',
        delegatedBy: 'Repo Root (colocated .git)',
        assignee: 'git-bridge',
        paths: 'refs/ord/bridge/main',
        ttl: 'n/a (bridge sync)',
      },
      files: [
        {
          path: '.ord/bridge/refs.json',
          stats: '+2 -0',
          lines: [
            { kind: 'ctx', oldNo: '1', newNo: '1', code: '  {' },
            { kind: 'add', oldNo: '', newNo: '2', code: '+   "ref": "refs/heads/main",' },
            { kind: 'add', oldNo: '', newNo: '3', code: '+   "ord_change": "4090"' },
            { kind: 'ctx', oldNo: '2', newNo: '4', code: '  }' },
          ],
        },
      ],
    },
  };

  const state = {
    filter: 'all',
    node: 'all',
    selectedId: '4091',
    tab: 'diffs',
    fileIndex: 0,
    dryRunOpen: false,
    undoConfirmed: false,
    verifyCount: 0,
  };

  const el = {
    filterPills: Array.from(document.querySelectorAll('.filter-pill')),
    treeNodes: Array.from(document.querySelectorAll('.tree-node')),
    cards: Array.from(document.querySelectorAll('.action-card')),
    streamCount: document.getElementById('stream-count'),
    emptyStream: document.getElementById('empty-stream'),
    resetFiltersBtn: document.getElementById('reset-filters-btn'),
    topbarVerifyBtn: document.getElementById('topbar-verify-btn'),
    topbarVerifyLabel: document.getElementById('topbar-verify-label'),
    previewUndoBtn: document.getElementById('preview-undo-btn'),
    dryRunPanel: document.getElementById('dry-run-panel'),
    dryRunStatus: document.getElementById('dry-run-status'),
    confirmUndoBtn: document.getElementById('confirm-undo-btn'),
    cancelUndoBtn: document.getElementById('cancel-undo-btn'),
    undoFeedback: document.getElementById('undo-feedback'),
    card4091Badge: document.getElementById('card-4091-badge'),
    inspectorId: document.getElementById('inspector-action-id'),
    inspectorTitle: document.getElementById('inspector-action-title'),
    inspectorSubtitle: document.getElementById('inspector-action-subtitle'),
    tablist: document.querySelector('.inspector-tabs'),
    tabs: Array.from(document.querySelectorAll('.inspector-tab')),
    tabPanels: Array.from(document.querySelectorAll('.tab-panel')),
    tabBtnDiffs: document.getElementById('tab-btn-diffs'),
    tabBtnProof: document.getElementById('tab-btn-proof'),
    diffFileSwitcher: document.getElementById('diff-file-switcher'),
    diffFilename: document.getElementById('diff-filename'),
    diffStats: document.getElementById('diff-stats'),
    diffLines: document.getElementById('diff-lines'),
    summaryPccHash: document.getElementById('summary-pcc-hash'),
    summarySigStatus: document.getElementById('summary-sig-status'),
    summaryVerifiedAt: document.getElementById('summary-verified-at'),
    proofTitle: document.getElementById('proof-title'),
    proofPccHash: document.getElementById('proof-pcc-hash'),
    proofSigStatus: document.getElementById('proof-sig-status'),
    proofVerifiedAt: document.getElementById('proof-verified-at'),
    proofCliCmd: document.getElementById('proof-cli-cmd'),
    proofRootHash: document.getElementById('proof-root-hash'),
    proofParent: document.getElementById('proof-parent'),
    proofRunStatus: document.getElementById('proof-run-status'),
    reverifyProofBtn: document.getElementById('reverify-proof-btn'),
    warrantTitle: document.getElementById('warrant-title'),
    warrantDesc: document.getElementById('warrant-desc'),
    warrantDelegatedBy: document.getElementById('warrant-delegated-by'),
    warrantAssignee: document.getElementById('warrant-assignee'),
    warrantPaths: document.getElementById('warrant-paths'),
    warrantTtl: document.getElementById('warrant-ttl'),
    filterByWarrantBtn: document.getElementById('filter-by-warrant-btn'),
  };

  function announceStatus(message) {
    if (window.OrdLiveAnnouncer && typeof window.OrdLiveAnnouncer.announceStatus === 'function') {
      window.OrdLiveAnnouncer.announceStatus(message);
    }
  }

  function formatStreamAnnouncement(visibleCount) {
    if (visibleCount === 0) {
      return 'No action log events match the current filter.';
    }
    return `Showing ${visibleCount} action log event${visibleCount === 1 ? '' : 's'}.`;
  }

  function preserveFocus(container, renderFn, options) {
    if (window.OrdFocusManager && typeof window.OrdFocusManager.preserveFocus === 'function') {
      return window.OrdFocusManager.preserveFocus(container, renderFn, options);
    }
    renderFn();
    return null;
  }

  function moveFocusSafely(candidates, options) {
    if (window.OrdFocusManager && typeof window.OrdFocusManager.moveFocusSafely === 'function') {
      return window.OrdFocusManager.moveFocusSafely(candidates, options);
    }
    return null;
  }

  function renderFilters() {
    el.filterPills.forEach((pill) => {
      const active = pill.dataset.filter === state.filter;
      pill.classList.toggle('is-active', active);
      pill.setAttribute('aria-pressed', String(active));
    });

    el.treeNodes.forEach((nodeBtn) => {
      const active = state.node !== 'all' && nodeBtn.dataset.node === state.node;
      nodeBtn.classList.toggle('is-active', active);
      nodeBtn.setAttribute('aria-pressed', String(active));
    });
  }

  function renderStream() {
    let visibleIds = [];
    el.cards.forEach((card) => {
      const matchesActor = state.filter === 'all' || card.dataset.actor === state.filter;
      const matchesNode =
        state.node === 'all' || state.node === 'root' || card.dataset.node === state.node;
      const visible = matchesActor && matchesNode;
      card.classList.toggle('is-hidden', !visible);
      if (visible) visibleIds.push(card.dataset.id);
    });

    el.streamCount.textContent = `${visibleIds.length} event${visibleIds.length === 1 ? '' : 's'}`;
    if (visibleIds.length > 0 && el.emptyStream.contains(document.activeElement)) {
      moveFocusSafely(() => document.querySelectorAll('.action-card:not(.is-hidden) .action-card-select'));
    }
    el.emptyStream.classList.toggle('is-hidden', visibleIds.length > 0);

    if (visibleIds.length > 0 && !visibleIds.includes(state.selectedId)) {
      state.selectedId = visibleIds[0];
      state.fileIndex = 0;
    }

    el.cards.forEach((card) => {
      const selected = card.dataset.id === state.selectedId;
      card.classList.toggle('is-selected', selected);
      const selectBtn = card.querySelector('.action-card-select');
      if (selectBtn) {
        selectBtn.setAttribute('aria-pressed', String(selected));
      }
    });

    return visibleIds.length;
  }

  function renderUndoPanel() {
    if (!state.dryRunOpen && el.dryRunPanel.contains(document.activeElement)) {
      moveFocusSafely([el.previewUndoBtn]);
    }
    el.dryRunPanel.classList.toggle('is-hidden', !state.dryRunOpen);
    el.previewUndoBtn.setAttribute('aria-expanded', String(state.dryRunOpen));
    el.undoFeedback.classList.toggle('is-hidden', !state.undoConfirmed);

    if (state.undoConfirmed) {
      el.dryRunStatus.textContent = 'Undo applied';
      if (document.activeElement === el.confirmUndoBtn) {
        moveFocusSafely([el.cancelUndoBtn, el.previewUndoBtn]);
      }
      el.confirmUndoBtn.disabled = true;
      el.confirmUndoBtn.textContent = 'Undo Confirmed';
      el.card4091Badge.textContent = 'Agent Run #8f2a (Reverted)';
      el.card4091Badge.classList.add('card-kind-reverted');
    } else {
      el.dryRunStatus.textContent = 'Dry-run ready';
      el.confirmUndoBtn.disabled = false;
      el.confirmUndoBtn.textContent = 'Confirm ord undo --run 8f2a';
      el.card4091Badge.textContent = 'Agent Run #8f2a';
      el.card4091Badge.classList.remove('card-kind-reverted');
    }
  }

  function renderInspector() {
    const action = ACTIONS[state.selectedId];
    if (!action) return;

    const titleSuffix = state.selectedId === '4091' && state.undoConfirmed ? ' (Reverted)' : '';
    el.inspectorId.textContent = `#${action.id}`;
    el.inspectorTitle.textContent = `${action.title}${titleSuffix}`;
    el.inspectorSubtitle.textContent = action.subtitle;
    el.tabBtnDiffs.textContent = `File Diffs (${action.files.length})`;
    if (el.topbarVerifyLabel) {
      el.topbarVerifyLabel.textContent = `Offline Verified · #${action.id}`;
    }

    // File switcher
    preserveFocus(el.diffFileSwitcher, () => {
      el.diffFileSwitcher.innerHTML = '';
      action.files.forEach((file, idx) => {
        const btn = document.createElement('button');
        btn.type = 'button';
        btn.className = `diff-file-btn${idx === state.fileIndex ? ' is-active' : ''}`;
        btn.dataset.filePath = file.path;
        btn.textContent = file.path;
        btn.setAttribute('aria-pressed', String(idx === state.fileIndex));
        btn.addEventListener('click', () => {
          state.fileIndex = idx;
          renderInspector();
        });
        el.diffFileSwitcher.appendChild(btn);
      });
    });

    // Active diff
    const activeFile = action.files[state.fileIndex] || action.files[0];
    el.diffFilename.textContent = activeFile.path;
    el.diffStats.textContent = activeFile.stats;
    el.diffLines.setAttribute('aria-label', `File diff code for ${activeFile.path}`);
    el.diffLines.innerHTML = '';

    activeFile.lines.forEach((line) => {
      const row = document.createElement('div');
      row.className = `diff-line diff-line-${line.kind}`;

      const oldSpan = document.createElement('span');
      oldSpan.className = 'diff-ln';
      oldSpan.textContent = line.oldNo;

      const newSpan = document.createElement('span');
      newSpan.className = 'diff-ln';
      newSpan.textContent = line.newNo;

      const codeSpan = document.createElement('span');
      codeSpan.className = 'diff-code';
      codeSpan.textContent = line.code;

      row.append(oldSpan, newSpan, codeSpan);
      el.diffLines.appendChild(row);
    });

    // Offline verification summary + tab
    el.summaryPccHash.textContent = action.proof.pccHash;
    el.summarySigStatus.textContent = action.proof.sigStatus;
    el.summaryVerifiedAt.textContent = action.proof.verifiedAt;

    el.proofTitle.textContent = `Cryptographic Receipt (#${action.id})`;
    el.proofPccHash.textContent = action.proof.pccHash;
    el.proofSigStatus.textContent = action.proof.sigStatus;
    el.proofVerifiedAt.textContent = action.proof.verifiedAt;
    el.proofCliCmd.textContent = action.proof.cliCmd;
    el.proofRootHash.textContent = action.proof.rootHash;
    el.proofParent.textContent = action.proof.parent;

    // Warrant tab
    el.warrantTitle.textContent = action.warrant.title;
    el.warrantDesc.textContent = action.warrant.desc;
    el.warrantDelegatedBy.textContent = action.warrant.delegatedBy;
    el.warrantAssignee.textContent = action.warrant.assignee;
    el.warrantPaths.textContent = action.warrant.paths;
    el.warrantTtl.textContent = action.warrant.ttl;

    // Tabs
    if (inspectorTablist) {
      inspectorTablist.sync(state.tab);
    }
    el.tabs.forEach((tab) => {
      const active = tab.dataset.tab === state.tab;
      tab.classList.toggle('is-active', active);
      tab.setAttribute('aria-selected', String(active));
      tab.setAttribute('tabindex', active ? '0' : '-1');
    });
    el.tabPanels.forEach((panel) => {
      panel.classList.toggle('is-hidden', panel.id !== `tab-${state.tab}`);
    });
  }

  function renderAll() {
    renderFilters();
    const visibleCount = renderStream();
    renderUndoPanel();
    renderInspector();
    return visibleCount;
  }

  // Event bindings
  el.filterPills.forEach((pill) => {
    pill.addEventListener('click', () => {
      state.filter = pill.dataset.filter;
      const visibleCount = renderAll();
      announceStatus(formatStreamAnnouncement(visibleCount));
    });
  });

  el.treeNodes.forEach((nodeBtn) => {
    nodeBtn.addEventListener('click', () => {
      const targetNode = nodeBtn.dataset.node;
      state.node = state.node === targetNode ? 'all' : targetNode;
      const visibleCount = renderAll();
      announceStatus(formatStreamAnnouncement(visibleCount));
    });
  });

  el.cards.forEach((card) => {
    const selectCard = () => {
      state.selectedId = card.dataset.id;
      state.fileIndex = 0;
      el.proofRunStatus.classList.add('is-hidden');
      renderAll();
    };
    const selectBtn = card.querySelector('.action-card-select');
    if (selectBtn) {
      selectBtn.addEventListener('click', selectCard);
    }
    card.addEventListener('click', (event) => {
      if (event.target.closest('button')) return;
      selectCard();
    });
  });

  const inspectorTablist =
    window.OrdKeyboardWidgets &&
    typeof window.OrdKeyboardWidgets.bindTablist === 'function' &&
    el.tablist
      ? window.OrdKeyboardWidgets.bindTablist(el.tablist, {
          activeId: state.tab,
          onSelect: (tabId) => {
            if (!tabId) return;
            state.tab = tabId;
            renderInspector();
          },
        })
      : null;

  if (!inspectorTablist) {
    el.tabs.forEach((tab) => {
      tab.addEventListener('click', () => {
        state.tab = tab.dataset.tab;
        renderInspector();
      });
    });
  }

  el.topbarVerifyBtn.addEventListener('click', () => {
    state.tab = 'proof';
    renderInspector();
    if (el.tabBtnProof) {
      el.tabBtnProof.focus();
    }
  });

  el.previewUndoBtn.addEventListener('click', () => {
    state.selectedId = '4091';
    state.dryRunOpen = !state.dryRunOpen;
    renderAll();
  });

  el.cancelUndoBtn.addEventListener('click', () => {
    state.dryRunOpen = false;
    renderUndoPanel();
  });

  el.confirmUndoBtn.addEventListener('click', () => {
    state.undoConfirmed = true;
    state.dryRunOpen = true;
    renderAll();
    announceStatus(el.undoFeedback.textContent.trim());
  });

  el.reverifyProofBtn.addEventListener('click', () => {
    state.verifyCount += 1;
    const action = ACTIONS[state.selectedId];
    const msg = `✓ Local check #${state.verifyCount} passed: ${action.proof.cliCmd} -> VERIFIED (0 network calls)`;
    el.proofRunStatus.textContent = msg;
    el.proofRunStatus.classList.remove('is-hidden');
    announceStatus(msg);
  });

  el.filterByWarrantBtn.addEventListener('click', () => {
    const action = ACTIONS[state.selectedId];
    state.node = action.node;
    state.filter = 'all';
    const visibleCount = renderAll();
    announceStatus(formatStreamAnnouncement(visibleCount));
  });

  el.resetFiltersBtn.addEventListener('click', () => {
    state.filter = 'all';
    state.node = 'all';
    const visibleCount = renderAll();
    announceStatus(`Filters reset. ${formatStreamAnnouncement(visibleCount)}`);
  });

  renderAll();
})();
