(function () {
  'use strict';
  function cloneFixtures() {
    return JSON.parse(JSON.stringify(window.ORD_FIXTURES));
  }
  var ALL_VIEWS = [
    'working-copy',
    'action-log',
    'conflict-resolver',
    'offline-proofs',
    'git-bridge',
    'pr-workbench',
    'rehearsal-matrix',
    'agent-guardrails',
    'op-diff-evolog',
    'key-trust-blame',
    'hosted-policy-gates'
  ];
  var MORE_VIEWS = [
    'rehearsal-matrix',
    'agent-guardrails',
    'op-diff-evolog',
    'key-trust-blame',
    'hosted-policy-gates'
  ];
  var VIEW_TITLES = {
    'working-copy': 'Working Copy — Ordinality Prototype Suite',
    'action-log': 'Action Log — Ordinality Prototype Suite',
    'conflict-resolver': 'Conflict Resolver — Ordinality Prototype Suite',
    'offline-proofs': 'Offline Proofs — Ordinality Prototype Suite',
    'git-bridge': 'Git Bridge — Ordinality Prototype Suite',
    'pr-workbench': 'Pull Requests — Ordinality Prototype Suite',
    'rehearsal-matrix': 'Rehearsal Matrix — Ordinality Prototype Suite',
    'agent-guardrails': 'Agent Guardrails — Ordinality Prototype Suite',
    'op-diff-evolog': 'Op Diff & Evolog — Ordinality Prototype Suite',
    'key-trust-blame': 'Key Trust & Blame — Ordinality Prototype Suite',
    'hosted-policy-gates': 'Hosted Policy — Ordinality Prototype Suite'
  };
  function createInitialActionLogSeed() {
    return [
      {
        id: '4092',
        opId: 'op_91f3a8',
        runId: null,
        changeId: 'ord-change-4b20',
        title: 'Human Checkpoint',
        actor: 'human',
        actorType: 'human',
        node: 'human:dan',
        delegationNode: 'human:dan',
        timeLabel: '2m ago',
        summaryHtml:
          '<span class="actor-human">dan</span> saved <span class="summary-strong">"Fix session cookie expiry check"</span>',
        summaryMuted: false,
        summary: 'dan saved "Fix session cookie expiry check"',
        proofId: 'pcc_1b049a12',
        bridgeId: 'ord-change-4b20',
        conflictId: 'session-rs',
        warrantTag: null,
        reversible: true,
        reverted: false,
        preservedLabel: 'prior checkpoints',
        paths: ['src/auth/cookie.rs'],
        subtitle: 'actor: human:dan · device-signed checkpoint · 1 file in src/auth/',
        proof: {
          pccHash: 'sha384:4d19a7c2...e14f',
          sigStatus: 'Valid (Local Keyring)',
          verifiedAt: '2025-05-12T14:25:18Z',
          cliCmd: 'ord proof verify .ord/proofs/pcc_1b049a12.ocp --json',
          rootHash: '0x4092bc81e7f09a33d5c1',
          parent: '#4091 (Agent Run #8f2a)'
        },
        warrant: {
          title: 'Direct Human Device Key',
          desc: 'Human checkpoints are signed directly by the local device key without a delegated agent warrant.',
          delegatedBy: 'Local Device Owner (dan)',
          assignee: 'human:dan',
          paths: 'repo-wide (direct checkpoint)',
          ttl: 'n/a (device key)'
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
              { kind: 'ctx', oldNo: '20', newNo: '21', code: '  }' }
            ]
          }
        ]
      },
      {
        id: '4091',
        opId: 'op_91f4c2',
        runId: '8f2a',
        changeId: 'ord-change-3e90',
        title: 'Agent Run #8f2a',
        actor: 'agent',
        actorType: 'agent',
        node: 'agent:refactor-bot',
        delegationNode: 'agent:refactor-bot',
        timeLabel: '5m ago',
        summaryHtml:
          '<span class="actor-agent">agent:refactor-bot</span> modified <span class="summary-mono">4 files in src/auth/</span>',
        summaryMuted: false,
        summary: 'agent:refactor-bot modified 4 files in src/auth/',
        proofId: 'pcc_8f2a9c41',
        bridgeId: 'ord-change-3e90',
        conflictId: 'token-rs',
        warrantTag: 'Warrant #w-92',
        reversible: true,
        reverted: false,
        preservedLabel: '#4092',
        paths: ['src/auth/token.rs', 'src/auth/session.rs'],
        subtitle: 'actor: agent:refactor-bot · warrant: #w-92 · 4 files in src/auth/',
        proof: {
          pccHash: 'sha384:9f82c1e4...7b0a',
          sigStatus: 'Valid (Local Keyring)',
          verifiedAt: '2025-05-12T14:22:09Z',
          cliCmd: 'ord proof verify .ord/proofs/pcc_8f2a9c41.ocp --json',
          rootHash: '0x8f2a99c01b4e7d22a10f',
          parent: '#4090 (.git Bridge)'
        },
        warrant: {
          title: 'Warrant #w-92',
          desc: 'Explicit scoped authorization binding agent mutations to declared paths.',
          delegatedBy: 'Human: dan',
          assignee: 'agent:refactor-bot',
          paths: 'src/auth/*',
          ttl: '42m'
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
              { kind: 'ctx', oldNo: '45', newNo: '46', code: '      self.decode_with_ttl(token, ttl)' }
            ]
          },
          {
            path: 'src/auth/session.rs',
            stats: '+2 -1',
            lines: [
              { kind: 'ctx', oldNo: '11', newNo: '11', code: '  pub fn sliding_refresh_window(&self) -> u64 {' },
              { kind: 'del', oldNo: '12', newNo: '', code: '-     self.max_age' },
              { kind: 'add', oldNo: '', newNo: '12', code: '+     self.max_age.min(self.refresh_cap)' },
              { kind: 'add', oldNo: '', newNo: '13', code: '+     // Bounded by warrant-reviewed auth policy.' },
              { kind: 'ctx', oldNo: '13', newNo: '14', code: '  }' }
            ]
          }
        ]
      },
      {
        id: '4090',
        opId: 'op_91f1d0',
        runId: null,
        changeId: 'ord-change-7c1b',
        title: '.git Bridge Synced',
        actor: 'bridge',
        actorType: 'bridge',
        node: 'root',
        delegationNode: 'root',
        timeLabel: '14m ago',
        summaryHtml: 'Imported existing Git history alongside <span class="summary-mono-ink">.git</span>',
        summaryMuted: true,
        summary: 'Imported existing Git history alongside .git',
        proofId: 'pcc_7c1b02e8',
        bridgeId: 'ord-change-7c1b',
        conflictId: 'token-rs',
        warrantTag: null,
        reversible: true,
        reverted: false,
        preservedLabel: '.git HEAD',
        paths: ['.ord/bridge/refs.json'],
        subtitle: 'actor: repo-root · git bridge import · 1 ref synchronized',
        proof: {
          pccHash: 'sha384:2a71e09b...c318',
          sigStatus: 'Valid (Local Keyring)',
          verifiedAt: '2025-05-12T14:13:02Z',
          cliCmd: 'ord proof verify .ord/proofs/pcc_7c1b02e8.ocp --json',
          rootHash: '0x409077a4d2c91b00e821',
          parent: 'Git HEAD (refs/heads/main)'
        },
        warrant: {
          title: 'Local .git Bridge Record',
          desc: 'Bridge records attest the imported Git tree state; Git author fields remain unverified claims.',
          delegatedBy: 'Repo Root (colocated .git)',
          assignee: 'git-bridge',
          paths: 'refs/ord/bridge/main',
          ttl: 'n/a (bridge sync)'
        },
        files: [
          {
            path: '.ord/bridge/refs.json',
            stats: '+2 -0',
            lines: [
              { kind: 'ctx', oldNo: '1', newNo: '1', code: '  {' },
              { kind: 'add', oldNo: '', newNo: '2', code: '+   "ref": "refs/heads/main",' },
              { kind: 'add', oldNo: '', newNo: '3', code: '+   "ord_change": "4090"' },
              { kind: 'ctx', oldNo: '2', newNo: '4', code: '  }' }
            ]
          }
        ]
      }
    ];
  }

  var CHANGE_TO_ACTION_ID = {
    'ord-change-4b20': '4092',
    'ord-change-1b04': '4092',
    'ord-change-3e90': '4091',
    'ord-change-7c1b': '4090'
  };

  var actionLogTablist = null;

  function createInitialProofState(data) {
    var trusted = {};
    if (data.trustedSigners) {
      Object.keys(data.trustedSigners).forEach(function (k) {
        trusted[k] = Boolean(data.trustedSigners[k]);
      });
    }
    var faults = {};
    var scopeInputs = {};
    var dirty = {};
    (data.proofBundles || []).forEach(function (b) {
      faults[b.bundleId] = { digest: false, signer: false, scope: false, parent: false };
      scopeInputs[b.bundleId] = '';
      dirty[b.bundleId] = false;
    });
    return {
      trustedSigners: trusted,
      proofFaults: faults,
      proofScopeInputs: scopeInputs,
      proofDirty: dirty,
      proofVerifications: {},
      proofHighlightKey: null
    };
  }

  function createInitialState() {
    var initialData = cloneFixtures();
    initialData.actionLog = createInitialActionLogSeed();
    var initialProofState = createInitialProofState(initialData);
    return {
      activeView: 'working-copy',
      repoId: 'my-team/app-repo@main',
      activeRevId: '4091',
      data: initialData,
      nextActionLogId: 4093,
      selectedConflictId: 'token-rs',
      selectedHunkIndex: 0,
      proofRailCollapsed: false,
      diffSyncScroll: true,
      diffWrap: false,
      resolverProofStatus: {},
      selectedBridgeId: 'ord-change-7c1b',
      selectedBridgeRefFilter: null,
      selectedBridgeFilePath: 'src/git/bridge.rs',
      selectedTreeSide: 'ord',
      bridgeInspectorMode: 'dry-run',
      selectedProofId: 'pcc_8f2a9c41',
      trustedSigners: initialProofState.trustedSigners,
      proofFaults: initialProofState.proofFaults,
      proofScopeInputs: initialProofState.proofScopeInputs,
      proofDirty: initialProofState.proofDirty,
      proofVerifications: initialProofState.proofVerifications,
      proofHighlightKey: initialProofState.proofHighlightKey,
      selectedLogActor: 'all',
      selectedDelegationNode: 'all',
      selectedOpId: 'op_91f4c2',
      actionLogFilter: 'all',
      actionLogNode: 'all',
      actionLogSelectedId: '4091',
      actionLogTab: 'diffs',
      actionLogFileIndex: 0,
      actionLogDryRunOpen: false,
      actionLogUndoConfirmed: false,
      actionLogVerifyCount: 0,
      cliFilterOpen: false,
      cliFilterQuery: '',
      rehearsalSelectedPair: '#4091|#4093',
      rehearsalLastCmd: '$ ord rehearse pairs --base main --json',
      rehearsalLastJson: '',
      rehearsalJsonExpanded: false,
      revealedFields: {},
      agentStatusFilter: 'all',
      selectedAgentRun: 'dc1b867b',
      agentPaneMode: 'diff',
      agentScopeFilter: '',
      selectedAgentProfile: 'default',
      selectedOpLogId: 'op_91f4c2',
      selectedOpDiffRange: 'op_91f1d0..op_91f4c2',
      opDiffReversed: false,
      opDiffBranchFilter: '',
      selectedEvologRev: '@',
      evologWcFilter: '',
      focusedEvologRev: '',
      selectedBlameFile: 'src/auth/token.rs',
      selectedBlameRev: '',
      blameSignerFilter: '',
      selectedProvenanceRevset: 'main..@',
      selectedHostedPreset: 'strict-evidence',
      selectedHostedRelease: 'policy-release-v4-draft.rec',
      hostedDisabledItems: { grants: {}, transfers: {}, evidence: {} },
      cliLogNextId: 2,
      cliLog: [
        {
          id: 'cli-1',
          cmd: '$ ord status',
          out: 'colocated .ord <-> .git (synced) | 2 conflicted files | 1 parked revision | 0 uncommitted drift'
        }
      ]
    };
  }

  let state = createInitialState();

  function cliEnvelope(command, data) {
    return JSON.stringify({
      schema: 'ordinality.cli.v1',
      command: command,
      ok: true,
      data: data
    });
  }

  function formatCliJson(raw) {
    if (!raw) return '';
    try {
      return JSON.stringify(JSON.parse(raw), null, 2);
    } catch (_err) {
      return String(raw);
    }
  }

  function globMatchesPath(pattern, filePath) {
    var pat = String(pattern || '').trim();
    var target = String(filePath || '').trim();
    if (!pat || !target) return false;
    if (pat === target) return true;
    if (pat.endsWith('/**')) {
      var prefix = pat.slice(0, -3);
      return target === prefix || target.indexOf(prefix + '/') === 0;
    }
    var escaped = pat
      .replace(/[.+^${}()|[\]\\]/g, '\\$&')
      .replace(/\*\*/g, '.*')
      .replace(/\*/g, '[^/]*');
    return new RegExp('^' + escaped + '$').test(target);
  }

  function conflictIdForPath(filePath) {
    if (filePath === 'src/session/store.rs') return 'store-rs';
    return 'token-rs';
  }

  function findOpForBlameRev(rev) {
    var data = state.data.opDiffEvolog;
    var evoKeys = Object.keys(data.evologByRev || {});
    for (var i = 0; i < evoKeys.length; i += 1) {
      var evoKey = evoKeys[i];
      var entries = (data.evologByRev[evoKey] && data.evologByRev[evoKey].entries) || [];
      for (var j = 0; j < entries.length; j += 1) {
        if (entries[j].revision && entries[j].revision.indexOf(rev) !== -1) {
          return { opId: entries[j].op_id, evoRev: evoKey, entry: entries[j] };
        }
      }
    }
    var fallbackOp = data.operations && data.operations[0] ? data.operations[0].op_id : 'op_91f4c2';
    return { opId: fallbackOp, evoRev: '@', entry: null };
  }

  function computeHostedPreviewDigest(preset, disabled) {
    var activeGrants = preset.grants.filter(function (g) {
      return !(disabled.grants && disabled.grants[g]);
    });
    var activeTransfers = preset.transfers.filter(function (t) {
      return !(disabled.transfers && disabled.transfers[t]);
    });
    var activeEvidence = preset.evidence.filter(function (e) {
      return !(disabled.evidence && disabled.evidence[e]);
    });
    var seed = [
      preset.target,
      String(preset.retention_days),
      String(preset.cancellation_export_days),
      activeGrants.join(','),
      activeTransfers.join(','),
      activeEvidence.join(',')
    ].join('|');
    var h1 = 0x811c9dc5;
    var h2 = 0x9e3779b9;
    for (var i = 0; i < seed.length; i += 1) {
      var ch = seed.charCodeAt(i);
      h1 = Math.imul(h1 ^ ch, 0x01000193) >>> 0;
      h2 = Math.imul(h2 ^ (ch + i), 0x85ebca6b) >>> 0;
    }
    var hex = (
      h1.toString(16).padStart(8, '0') +
      h2.toString(16).padStart(8, '0') +
      ((h1 ^ h2) >>> 0).toString(16).padStart(8, '0') +
      ((h1 + h2) >>> 0).toString(16).padStart(8, '0')
    );
    return (hex + hex).slice(0, 64);
  }

  function copyValueText(label, text, feedbackEl) {
    var done = function () {
      var msg = 'Copied ' + label + ': ' + text;
      if (feedbackEl) {
        feedbackEl.textContent = msg;
      }
      announceStatus(msg);
    };
    if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
      navigator.clipboard.writeText(text).then(done, done);
    } else {
      done();
    }
  }

  function escapeHtml(str) {
    return String(str)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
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

  function appendCliLog(cmd, out) {
    var entryId = 'cli-' + state.cliLogNextId;
    state.cliLogNextId += 1;
    state.cliLog.unshift({ id: entryId, cmd: cmd, out: out });
    renderCliDrawer();
  }

  function announceStatus(message) {
    if (window.OrdLiveAnnouncer && typeof window.OrdLiveAnnouncer.announceStatus === 'function') {
      window.OrdLiveAnnouncer.announceStatus(message);
    }
  }

  function announceAlert(message) {
    if (window.OrdLiveAnnouncer && typeof window.OrdLiveAnnouncer.announceAlert === 'function') {
      window.OrdLiveAnnouncer.announceAlert(message);
    }
  }

  function getParkedCount() {
    return state.data.bridgeRevisions.filter(function (r) {
      return r.status === 'Parked';
    }).length;
  }

  function parseHashRoute(rawHash) {
    var cleaned = String(rawHash || '').replace(/^#/, '');
    if (!cleaned) {
      return { view: null, repo: null, rev: null };
    }
    var parts = cleaned.split('?');
    var view = parts[0] || null;
    var repo = null;
    var rev = null;
    if (parts[1]) {
      var params = new URLSearchParams(parts[1]);
      repo = params.get('repo');
      rev = params.get('rev');
    }
    return { view: view, repo: repo, rev: rev };
  }

  function serializeHashRoute(viewName) {
    var params = new URLSearchParams();
    if (state.repoId) {
      params.set('repo', state.repoId);
    }
    if (state.activeRevId) {
      params.set('rev', state.activeRevId);
    }
    var qs = params.toString();
    return '#' + viewName + (qs ? '?' + qs : '');
  }

  function findActionLogEntryById(id) {
    var clean = String(id || '').replace(/^#/, '');
    if (!clean) return null;
    return (
      (state.data.actionLog || []).find(function (entry) {
        return entry.id === clean || entry.opId === clean || entry.changeId === clean;
      }) || null
    );
  }

  function getSelectedActionLogEntry() {
    return (
      findActionLogEntryById(state.actionLogSelectedId) ||
      findActionLogEntryById('4091') ||
      (state.data.actionLog && state.data.actionLog[0]) ||
      null
    );
  }

  function recordActionLogEntry(partial) {
    var id = partial.id ? String(partial.id).replace(/^#/, '') : String(state.nextActionLogId++);
    var opId = partial.opId || 'op_91f' + String(id).slice(-3);
    var actor = partial.actor || partial.actorType || 'human';
    var node =
      partial.node ||
      partial.delegationNode ||
      (actor === 'agent' ? 'agent:refactor-bot' : actor === 'bridge' ? 'root' : 'human:dan');
    var paths = Array.isArray(partial.paths) && partial.paths.length > 0 ? partial.paths : ['src/auth/token.rs'];
    var proofId = partial.proofId || (actor === 'bridge' ? 'pcc_7c1b02e8' : 'pcc_8f2a9c41');
    var linkedBundle = (state.data.proofBundles || []).find(function (b) {
      return b.bundleId === proofId;
    });
    var files =
      Array.isArray(partial.files) && partial.files.length > 0
        ? partial.files
        : [
            {
              path: paths[0],
              stats: partial.stats || '+1 -0',
              lines: [
                { kind: 'ctx', oldNo: '1', newNo: '1', code: '  // Recorded local operation #' + id },
                { kind: 'add', oldNo: '', newNo: '2', code: '+ ' + (partial.summary || partial.title || 'Local operation recorded') }
              ]
            }
          ];
    var normalized = {
      id: id,
      opId: opId,
      runId: partial.runId || null,
      changeId: partial.changeId || 'ord-change-' + id,
      title: partial.title || 'Local Operation',
      actor: actor,
      actorType: actor,
      node: node,
      delegationNode: node,
      timeLabel: partial.timeLabel || 'just now',
      summaryHtml: partial.summaryHtml || escapeHtml(partial.summary || partial.title || 'Local operation'),
      summaryMuted: Boolean(partial.summaryMuted),
      summary: partial.summary || partial.title || 'Local operation',
      proofId: proofId,
      bridgeId: partial.bridgeId || partial.changeId || 'ord-change-7c1b',
      conflictId: partial.conflictId || 'token-rs',
      warrantTag: partial.warrantTag || null,
      reversible: partial.reversible !== false,
      reverted: Boolean(partial.reverted),
      preservedLabel: partial.preservedLabel || 'prior checkpoints',
      paths: paths,
      subtitle:
        partial.subtitle ||
        'actor: ' + node + ' · ' + (actor === 'bridge' ? 'git bridge sync' : 'local signed operation') + ' · ' + paths.length + (paths.length === 1 ? ' file' : ' files'),
      proof: partial.proof || {
        pccHash: linkedBundle ? linkedBundle.treeDigest : 'sha384:9f82c1e4...7b0a',
        sigStatus: 'Valid (Local Keyring)',
        verifiedAt: new Date().toISOString().replace(/\.\d{3}Z$/, 'Z'),
        cliCmd:
          'ord proof verify ' +
          (linkedBundle ? linkedBundle.filePath : '.ord/proofs/' + proofId + '.ocp') +
          ' --json',
        rootHash: '0x' + id + 'a9c4e7f01b22d810',
        parent: '#4092 (Human Checkpoint)'
      },
      warrant: partial.warrant || {
        title: actor === 'bridge' ? 'Local .git Bridge Record' : 'Direct Human Device Key',
        desc:
          actor === 'bridge'
            ? 'Bridge records attest the synchronized Git tree state; Git author fields remain unverified claims.'
            : 'Human checkpoints and conflict resolutions are signed directly by the local device key.',
        delegatedBy: actor === 'bridge' ? 'Repo Root (colocated .git)' : 'Local Device Owner (dan)',
        assignee: actor === 'bridge' ? 'git-bridge' : node,
        paths: paths.join(', '),
        ttl: actor === 'bridge' ? 'n/a (bridge sync)' : 'n/a (device key)'
      },
      files: files
    };
    state.data.actionLog.unshift(normalized);
    renderActionLog();
    return normalized;
  }

  function mapRevToActionId(revId, revIndex) {
    var clean = String(revId || '').replace(/^#/, '');
    var direct = findActionLogEntryById(clean);
    if (direct) return direct.id;
    if (CHANGE_TO_ACTION_ID[clean]) return CHANGE_TO_ACTION_ID[clean];
    var entries = state.data.actionLog || [];
    if (typeof revIndex === 'number' && revIndex >= 0 && entries.length > 0) {
      return entries[revIndex % entries.length].id;
    }
    return '4091';
  }

  function syncSharedRevisionContext(revId, options) {
    var opts = options || {};
    var cleanRev = String(revId || '').replace(/^#/, '');
    if (!cleanRev) return;
    state.activeRevId = cleanRev;

    var actionId = mapRevToActionId(cleanRev, opts.revIndex);
    var action = findActionLogEntryById(actionId);
    if (action) {
      state.actionLogSelectedId = action.id;
      state.selectedOpId = action.opId;
      state.actionLogFileIndex = 0;
      if (action.proofId) {
        state.selectedProofId = action.proofId;
      }
      if (action.bridgeId) {
        state.selectedBridgeId = action.bridgeId;
      }
      if (action.conflictId) {
        state.selectedConflictId = action.conflictId;
        state.selectedHunkIndex = 0;
      }
    }

    if (
      !opts.fromWorkingCopy &&
      window.OrdWorkingCopy &&
      typeof window.OrdWorkingCopy.selectRevisionById === 'function'
    ) {
      window.OrdWorkingCopy.selectRevisionById(cleanRev, { silent: true });
    }
  }

  function switchView(viewName, updateHash) {
    if (ALL_VIEWS.indexOf(viewName) === -1) {
      viewName = 'working-copy';
    }
    state.activeView = viewName;
    document.querySelectorAll('.nav-tab').forEach(function (tab) {
      if (tab.getAttribute('data-view') === viewName) {
        tab.setAttribute('aria-current', 'page');
      } else {
        tab.removeAttribute('aria-current');
      }
    });
    var moreMenu = document.getElementById('more-views-menu');
    if (moreMenu) {
      moreMenu.open = false;
      moreMenu.classList.toggle('has-active', MORE_VIEWS.indexOf(viewName) !== -1);
    }
    document.querySelectorAll('.view-panel').forEach(function (panel) {
      if (panel.getAttribute('data-view-panel') === viewName) {
        panel.classList.add('is-active');
      } else {
        panel.classList.remove('is-active');
      }
    });
    if (viewName === 'conflict-resolver') {
      renderConflictResolver();
    } else if (viewName === 'action-log') {
      renderActionLog();
    } else if (viewName === 'offline-proofs') {
      renderOfflineProofs();
    } else if (viewName === 'git-bridge') {
      renderGitBridge();
    }
    if (VIEW_TITLES[viewName]) {
      document.title = VIEW_TITLES[viewName];
    }
    if (updateHash !== false) {
      window.history.replaceState(null, '', serializeHashRoute(viewName));
    }
  }

  function applyHashRoute(rawHash) {
    var parsed = parseHashRoute(rawHash);
    if (parsed.repo) {
      state.repoId = parsed.repo;
      if (window.OrdWorkingCopy && typeof window.OrdWorkingCopy.setRepo === 'function') {
        window.OrdWorkingCopy.setRepo(parsed.repo, { silent: true });
      }
    }
    if (parsed.rev) {
      syncSharedRevisionContext(parsed.rev, {});
      renderConflictResolver();
      renderGitBridge();
      renderOfflineProofs();
      renderActionLog();
    }
    if (parsed.view) {
      switchView(parsed.view, false);
    }
  }

  /* ── Conflict Resolver Rendering ──────────────────────────────────────── */

  function getSelectedConflict() {
    return (
      state.data.conflicts.find(function (c) {
        return c.id === state.selectedConflictId;
      }) || state.data.conflicts[0]
    );
  }

  function renderConflictQueue() {
    var list = document.getElementById('conflict-queue-list');
    var unresolvedCount = state.data.conflicts.filter(function (c) {
      return !c.saved;
    }).length;
    document.getElementById('conflict-queue-count').textContent = String(unresolvedCount);

    preserveFocus(list, function () {
      list.innerHTML = state.data.conflicts
        .map(function (file) {
          var resolved = file.hunks.filter(function (h) {
            return h.status === 'resolved';
          }).length;
          var total = file.hunks.length;
          var isSelected = file.id === state.selectedConflictId;
          var hunkLabel = total === 1 ? '1 hunk' : total + ' hunks';
          var metaClass = isSelected ? 'queue-hunks-active' : 'queue-hunks-muted';
          var rightLabel = file.saved ? 'saved' : resolved + '/' + total;
          return (
            '<li>' +
            '<button type="button" class="queue-item-btn' +
            (isSelected ? ' is-selected' : '') +
            '" data-conflict-id="' +
            escapeHtml(file.id) +
            '">' +
            '<div class="queue-path">' +
            escapeHtml(file.path) +
            '</div>' +
            '<div class="queue-meta">' +
            '<span class="' +
            metaClass +
            '">' +
            escapeHtml(hunkLabel) +
            '</span>' +
            '<span class="mono text-muted">' +
            escapeHtml(rightLabel) +
            '</span>' +
            '</div>' +
            '</button>' +
            '</li>'
          );
        })
        .join('');

      var queueButtons = list.querySelectorAll('.queue-item-btn');
      if (window.OrdAriaState && typeof window.OrdAriaState.syncCurrentGroup === 'function') {
        window.OrdAriaState.syncCurrentGroup(
          queueButtons,
          function (btn) {
            return btn.getAttribute('data-conflict-id') === state.selectedConflictId;
          },
          { activeClass: 'is-selected', token: 'true' }
        );
      }
      queueButtons.forEach(function (btn) {
        btn.addEventListener('click', function () {
          state.selectedConflictId = btn.getAttribute('data-conflict-id');
          state.selectedHunkIndex = 0;
          document.getElementById('resolver-save-feedback').textContent = '';
          renderConflictResolver();
        });
      });
    });

    var parked = getParkedCount();
    document.getElementById('resolver-bridge-status').textContent =
      parked === 0 ? '0 parked, .git synced' : parked + ' parked, .git synced';
  }

  function ensureHunkLineSelections(hunk) {
    if (typeof hunk.initialResolvedText !== 'string') {
      hunk.initialResolvedText = String(hunk.resolvedText || '');
    }
    if (hunk.selectedLines && hunk.selectedLines.ours && hunk.selectedLines.theirs) {
      return hunk.selectedLines;
    }
    var selected = { ours: {}, theirs: {} };
    if (hunk.choice === 'ours' || hunk.choice === 'both') {
      (hunk.oursLines || []).forEach(function (line, idx) {
        if (line.diff) {
          selected.ours[idx] = true;
        }
      });
    }
    if (hunk.choice === 'theirs' || hunk.choice === 'both') {
      (hunk.theirsLines || []).forEach(function (line, idx) {
        if (line.diff) {
          selected.theirs[idx] = true;
        }
      });
    }
    hunk.selectedLines = selected;
    return selected;
  }

  function syncHunkLineSelectionsFromChoice(hunk, choice) {
    var selected = { ours: {}, theirs: {} };
    if (choice === 'ours' || choice === 'both') {
      (hunk.oursLines || []).forEach(function (line, idx) {
        if (line.diff) {
          selected.ours[idx] = true;
        }
      });
    }
    if (choice === 'theirs' || choice === 'both') {
      (hunk.theirsLines || []).forEach(function (line, idx) {
        if (line.diff) {
          selected.theirs[idx] = true;
        }
      });
    }
    hunk.selectedLines = selected;
  }

  function applyLinePickerSelection(hunk) {
    var selected = ensureHunkLineSelections(hunk);
    var oursDiffIndices = [];
    var theirsDiffIndices = [];
    var pickedOurs = [];
    var pickedTheirs = [];

    (hunk.oursLines || []).forEach(function (line, idx) {
      if (line.diff) {
        oursDiffIndices.push(idx);
        if (selected.ours[idx]) {
          pickedOurs.push(line.text);
        }
      }
    });
    (hunk.theirsLines || []).forEach(function (line, idx) {
      if (line.diff) {
        theirsDiffIndices.push(idx);
        if (selected.theirs[idx]) {
          pickedTheirs.push(line.text);
        }
      }
    });

    var pickedLines = pickedOurs.concat(pickedTheirs);
    if (pickedLines.length === 0) {
      if (hunk.initialResolvedText && hunk.initialResolvedText.indexOf('<<<<<<<') !== -1) {
        hunk.resolvedText = hunk.initialResolvedText;
        hunk.status = 'pending';
        hunk.choice = null;
      } else {
        hunk.resolvedText = '';
        hunk.status = 'pending';
        hunk.choice = null;
      }
      return;
    }

    var allOurs = oursDiffIndices.length > 0 && pickedOurs.length === oursDiffIndices.length;
    var noneOurs = pickedOurs.length === 0;
    var allTheirs = theirsDiffIndices.length > 0 && pickedTheirs.length === theirsDiffIndices.length;
    var noneTheirs = pickedTheirs.length === 0;

    var baseLines = hunk.baseLines || [];
    var firstDiffIdx = baseLines.findIndex(function (l) {
      return Boolean(l.diff);
    });
    var lastDiffIdx = -1;
    baseLines.forEach(function (l, idx) {
      if (l.diff) {
        lastDiffIdx = idx;
      }
    });
    var leadingContext = firstDiffIdx > 0 ? baseLines.slice(0, firstDiffIdx).map(function (l) { return l.text; }) : [];
    var trailingContext =
      lastDiffIdx !== -1 && lastDiffIdx < baseLines.length - 1
        ? baseLines.slice(lastDiffIdx + 1).map(function (l) { return l.text; })
        : [];
    var wrapsContext =
      leadingContext.length > 0 &&
      hunk.snippets &&
      typeof hunk.snippets.ours === 'string' &&
      hunk.snippets.ours.indexOf(leadingContext[0]) === 0;

    var formattedPicked = pickedLines.map(function (text) {
      return text.charAt(0) === ' ' ? text : '    ' + text;
    });
    var combined = wrapsContext
      ? leadingContext.concat(formattedPicked, trailingContext)
      : formattedPicked;

    hunk.resolvedText = combined.join('\n');
    hunk.status = hunk.resolvedText.indexOf('<<<<<<<') === -1 ? 'resolved' : 'pending';
    if (allOurs && noneTheirs) {
      hunk.choice = 'ours';
    } else if (noneOurs && allTheirs) {
      hunk.choice = 'theirs';
    } else if (allOurs && allTheirs) {
      hunk.choice = 'both';
    } else {
      hunk.choice = 'custom';
    }
  }

  function renderDiffColumn(title, badge, headClass, lines, sideType, hunk) {
    var selectedLines = hunk ? ensureHunkLineSelections(hunk) : { ours: {}, theirs: {} };
    var hasPickerCol = sideType === 'ours' || sideType === 'theirs';
    var sideLabel = sideType === 'ours' ? 'Ours' : 'Theirs';
    var linesHtml = lines
      .map(function (line, idx) {
        var rowClass = 'code-line';
        var prefix = '';
        var pickerHtml = '';
        var displayText = line.text;
        if (hasPickerCol) {
          if (line.diff) {
            var isChecked = Boolean(selectedLines[sideType] && selectedLines[sideType][idx]);
            pickerHtml =
              '<label class="code-line-picker">' +
              '<input type="checkbox" class="diff-line-checkbox" data-picker-side="' +
              sideType +
              '" data-picker-index="' +
              idx +
              '" aria-label="Select ' +
              sideLabel +
              ' line ' +
              escapeHtml(line.num) +
              '"' +
              (isChecked ? ' checked' : '') +
              '>' +
              '</label>';
          } else {
            pickerHtml = '<span class="code-line-picker" aria-hidden="true"></span>';
          }
        }
        if (line.diff) {
          if (sideType === 'base') {
            rowClass += ' is-base-diff';
            prefix =
              '<span class="diff-marker-base"><span class="sr-only">Changed base line </span><span aria-hidden="true">~</span></span>';
            if (displayText.charAt(0) === ' ') {
              displayText = displayText.slice(1);
            } else {
              prefix += ' ';
            }
          } else if (sideType === 'ours') {
            rowClass += ' is-ours-diff';
            prefix = '<span class="diff-marker-ours">+</span> ';
          } else if (sideType === 'theirs') {
            rowClass += ' is-theirs-diff';
            prefix = '<span class="diff-marker-theirs">+</span> ';
          }
        }
        return (
          '<div class="' +
          rowClass +
          '">' +
          '<span class="code-line-num">' +
          escapeHtml(line.num) +
          '</span>' +
          pickerHtml +
          '<span class="code-line-text">' +
          prefix +
          escapeHtml(displayText) +
          '</span>' +
          '</div>'
        );
      })
      .join('');

    return (
      '<div class="diff-col">' +
      '<div class="diff-col-head ' +
      headClass +
      '">' +
      '<span>' +
      escapeHtml(title) +
      '</span>' +
      '<span class="mono">' +
      escapeHtml(badge) +
      '</span>' +
      '</div>' +
      '<div class="diff-code" tabindex="0" role="region" aria-label="' +
      escapeHtml(title + ' diff code') +
      '">' +
      linesHtml +
      '</div>' +
      '</div>'
    );
  }

  function bindDiffScrollSync(diffGrid) {
    var panes = Array.prototype.slice.call(diffGrid.querySelectorAll('.diff-code'));
    var isSyncing = false;
    var rafId = null;

    panes.forEach(function (pane) {
      pane.addEventListener('scroll', function () {
        if (!state.diffSyncScroll || isSyncing) return;
        isSyncing = true;
        var left = pane.scrollLeft;
        panes.forEach(function (other) {
          if (other !== pane && other.scrollLeft !== left) {
            other.scrollLeft = left;
          }
        });
        if (rafId !== null && typeof window.cancelAnimationFrame === 'function') {
          window.cancelAnimationFrame(rafId);
        }
        if (typeof window.requestAnimationFrame === 'function') {
          rafId = window.requestAnimationFrame(function () {
            isSyncing = false;
            rafId = null;
          });
        } else {
          isSyncing = false;
        }
      });
    });
  }

  function renderConflictResolver() {
    renderConflictQueue();
    var file = getSelectedConflict();
    if (state.selectedHunkIndex >= file.hunks.length) {
      state.selectedHunkIndex = 0;
    }
    var activeHunk = file.hunks[state.selectedHunkIndex];
    ensureHunkLineSelections(activeHunk);

    var workbenchEl = document.getElementById('resolver-workbench');
    if (workbenchEl) {
      workbenchEl.classList.toggle('is-proof-collapsed', Boolean(state.proofRailCollapsed));
    }
    var collapseBtn = document.getElementById('collapse-proof-rail-btn');
    var expandBtn = document.getElementById('expand-proof-rail-btn');
    if (collapseBtn) {
      collapseBtn.setAttribute('aria-expanded', String(!state.proofRailCollapsed));
    }
    if (expandBtn) {
      expandBtn.hidden = !state.proofRailCollapsed;
      expandBtn.setAttribute('aria-expanded', String(!state.proofRailCollapsed));
    }

    var syncScrollBtn = document.getElementById('diff-sync-scroll-btn');
    if (syncScrollBtn) {
      syncScrollBtn.classList.toggle('is-active', Boolean(state.diffSyncScroll));
      syncScrollBtn.setAttribute('aria-pressed', String(Boolean(state.diffSyncScroll)));
    }
    var wrapBtn = document.getElementById('diff-wrap-btn');
    if (wrapBtn) {
      wrapBtn.classList.toggle('is-active', Boolean(state.diffWrap));
      wrapBtn.setAttribute('aria-pressed', String(Boolean(state.diffWrap)));
    }

    document.getElementById('resolver-file-path').textContent = file.path;
    document.getElementById('resolver-hunk-indicator').textContent =
      'Hunk ' + (state.selectedHunkIndex + 1) + ' of ' + file.hunks.length;
    document.getElementById('resolver-hunk-lines').textContent = activeHunk.range;
    document.getElementById('hunk-toolbar-label').textContent =
      'Hunk ' + activeHunk.index + ' Resolution:';

    var diffGrid = document.getElementById('resolver-diff-grid');
    diffGrid.classList.toggle('is-wrapped', Boolean(state.diffWrap));
    preserveFocus(diffGrid, function () {
      diffGrid.innerHTML =
        renderDiffColumn('Base', activeHunk.baseVersion, 'diff-head-base', activeHunk.baseLines, 'base', activeHunk) +
        renderDiffColumn(activeHunk.oursLabel, activeHunk.oursStats, 'diff-head-ours', activeHunk.oursLines, 'ours', activeHunk) +
        renderDiffColumn(activeHunk.theirsLabel, activeHunk.theirsStats, 'diff-head-theirs', activeHunk.theirsLines, 'theirs', activeHunk);

      bindDiffScrollSync(diffGrid);

      diffGrid.querySelectorAll('.diff-line-checkbox').forEach(function (cb) {
        cb.addEventListener('change', function () {
          var side = cb.getAttribute('data-picker-side');
          var lineIdx = Number(cb.getAttribute('data-picker-index'));
          var selected = ensureHunkLineSelections(activeHunk);
          selected[side][lineIdx] = cb.checked;
          applyLinePickerSelection(activeHunk);
          renderConflictResolver();
          var targetSelector =
            '.diff-line-checkbox[data-picker-side="' + side + '"][data-picker-index="' + lineIdx + '"]';
          var nextCb = diffGrid.querySelector(targetSelector);
          if (nextCb) {
            nextCb.focus();
          }
          announceStatus(
            (cb.checked ? 'Selected ' : 'Unselected ') +
              (cb.getAttribute('aria-label') || side + ' line') +
              ' in ' +
              file.path +
              '.'
          );
        });
      });
    });

    var hunkActionBtns = document.querySelectorAll('#hunk-actions button');
    if (window.OrdAriaState && typeof window.OrdAriaState.syncPressedGroup === 'function') {
      window.OrdAriaState.syncPressedGroup(
        hunkActionBtns,
        function (btn) {
          return btn.getAttribute('data-choice') === activeHunk.choice;
        },
        { activeClassName: 'btn btn-primary', inactiveClassName: 'btn' }
      );
    } else {
      hunkActionBtns.forEach(function (btn) {
        var isActive = activeHunk.choice === btn.getAttribute('data-choice');
        btn.className = isActive ? 'btn btn-primary' : 'btn';
        btn.setAttribute('aria-pressed', isActive ? 'true' : 'false');
      });
    }

    var badgesEl = document.getElementById('resolved-status-badges');
    badgesEl.innerHTML = file.hunks
      .map(function (h) {
        var cls = h.status === 'resolved' ? 'badge badge-accent' : 'badge badge-warn';
        var label = 'Hunk ' + h.index + ': ' + (h.status === 'resolved' ? 'Resolved' : 'Pending');
        return '<span class="' + cls + '">' + escapeHtml(label) + '</span>';
      })
      .join('');

    var hunksContainer = document.getElementById('resolved-hunks-container');
    preserveFocus(hunksContainer, function () {
      hunksContainer.innerHTML = file.hunks
        .map(function (h, idx) {
          var isResolved = h.status === 'resolved';
          var cardCls = isResolved ? 'hunk-card is-resolved' : 'hunk-card is-pending';
          var choiceTitle = 'Pending Selection';
          if (h.choice === 'ours') {
            choiceTitle = h.oursLabel;
          } else if (h.choice === 'theirs') {
            choiceTitle = h.theirsLabel;
          } else if (h.choice === 'both') {
            choiceTitle = 'Combined (Ours + Theirs)';
          } else if (h.choice === 'custom') {
            choiceTitle = 'Custom Line Selection';
          } else if (h.choice === 'manual') {
            choiceTitle = 'Manual Edit';
          }
          var headId = 'hunk-card-head-' + idx;
          var resolvedStr = String(h.resolvedText || '');
          var rows = Math.max(3, resolvedStr.split('\n').length);
          return (
            '<div class="' +
            cardCls +
            '" data-hunk-card-index="' +
            idx +
            '">' +
            '<div class="hunk-card-head" id="' +
            headId +
            '">' +
            '<span>Hunk ' +
            h.index +
            ' — ' +
            escapeHtml(choiceTitle) +
            '</span>' +
            '<span class="mono">' +
            escapeHtml(h.previewRange) +
            '</span>' +
            '</div>' +
            '<textarea class="hunk-card-editor" data-hunk-editor="' +
            idx +
            '" aria-labelledby="' +
            headId +
            '" rows="' +
            rows +
            '" spellcheck="false">' +
            escapeHtml(resolvedStr) +
            '</textarea>' +
            '</div>'
          );
        })
        .join('');

      hunksContainer.querySelectorAll('.hunk-card').forEach(function (card) {
        card.addEventListener('click', function () {
          var idx = Number(card.getAttribute('data-hunk-card-index'));
          if (idx !== state.selectedHunkIndex) {
            state.selectedHunkIndex = idx;
            renderConflictResolver();
            var nextHunk = file.hunks[state.selectedHunkIndex];
            announceStatus(
              'Selected Hunk ' +
                (state.selectedHunkIndex + 1) +
                ' of ' +
                file.hunks.length +
                ' in ' +
                file.path +
                ' (' +
                nextHunk.range +
                ').'
            );
          }
        });
      });

      hunksContainer.querySelectorAll('[data-hunk-editor]').forEach(function (editor) {
        editor.addEventListener('click', function (e) {
          e.stopPropagation();
        });
        editor.addEventListener('input', function () {
          var idx = Number(editor.getAttribute('data-hunk-editor'));
          var targetHunk = file.hunks[idx];
          var nextValue = editor.value || '';
          editor.rows = Math.max(3, nextValue.split('\n').length);
          targetHunk.resolvedText = nextValue;
          if (targetHunk.resolvedText.indexOf('<<<<<<<') === -1) {
            targetHunk.status = 'resolved';
            targetHunk.choice = 'manual';
            renderConflictQueue();
          }
        });
      });
    });

    /* Right Offline Proof & Receipt Pane */
    var proofCmdEl = document.getElementById('resolver-proof-cmd');
    if (proofCmdEl) {
      proofCmdEl.textContent = 'ord proof verify ' + file.proof.filePath;
    }
    var proofBundle = (state.data.proofBundles || []).find(function (b) {
      return b.bundleId === file.proof.bundleId;
    });
    var proofVerification = proofBundle
      ? evaluateLiveProofBundle(proofBundle)
      : state.proofVerifications[file.proof.bundleId];
    var sigStatus = file.proof.signatureCheck;
    var hashStatus = file.proof.sha384TreeMatch;
    if (proofVerification && Array.isArray(proofVerification.checks)) {
      var sigCheck = proofVerification.checks.find(function (c) { return c.key === 'signature'; });
      var hashCheck = proofVerification.checks.find(function (c) { return c.key === 'treeHash'; });
      if (sigCheck) sigStatus = sigCheck.status;
      if (hashCheck) hashStatus = hashCheck.status;
    }
    document.getElementById('resolver-proof-id').textContent = file.proof.bundleId;
    var sigEl = document.getElementById('resolver-proof-sig');
    sigEl.textContent = sigStatus;
    sigEl.className = checkBadgeClass(sigStatus);
    var hashEl = document.getElementById('resolver-proof-hash');
    hashEl.textContent = hashStatus;
    hashEl.className = checkBadgeClass(hashStatus);
    document.getElementById('resolver-proof-scope').textContent = file.proof.warrantScope;
    document.getElementById('resolver-proof-signer').textContent = file.proof.signer;
    document.getElementById('resolver-proof-parent').textContent = file.proof.parent;
    document.getElementById('resolver-proof-mode').textContent = file.proof.mode;

    var statusEl = document.getElementById('resolver-proof-verify-status');
    if (statusEl) {
      var customStatus = state.resolverProofStatus[file.proof.bundleId];
      if (customStatus) {
        statusEl.textContent = customStatus.text;
        statusEl.classList.toggle('is-warn', customStatus.verdict !== 'accepted');
      } else if (proofVerification) {
        statusEl.textContent =
          proofVerification.verdict === 'accepted'
            ? 'Verified offline: PASS'
            : 'Verified offline: ' + proofVerification.badgeText;
        statusEl.classList.toggle('is-warn', proofVerification.verdict !== 'accepted');
      } else {
        statusEl.textContent = 'Verified offline: PASS';
        statusEl.classList.remove('is-warn');
      }
    }
  }

  /* ── Git Bridge Rendering ─────────────────────────────────────────────── */

  function getFilteredBridgeRevisions() {
    if (!state.selectedBridgeRefFilter) {
      return state.data.bridgeRevisions;
    }
    return state.data.bridgeRevisions.filter(function (r) {
      return r.ordRef === state.selectedBridgeRefFilter;
    });
  }

  function getSelectedBridgeRevision() {
    var visible = getFilteredBridgeRevisions();
    var match = visible.find(function (r) {
      return r.changeId === state.selectedBridgeId;
    });
    if (match) {
      return match;
    }
    if (visible.length > 0) {
      state.selectedBridgeId = visible[0].changeId;
      return visible[0];
    }
    return (
      state.data.bridgeRevisions.find(function (r) {
        return r.changeId === state.selectedBridgeId;
      }) || state.data.bridgeRevisions[0]
    );
  }

  function formatMappingJsonOutput() {
    var entries = state.data.bridgeRevisions
      .filter(function (r) {
        return !state.selectedBridgeRefFilter || r.ordRef === state.selectedBridgeRefFilter;
      })
      .map(function (r) {
        return { git: r.gitSha, revision: r.changeId, ref: r.ordRef };
      });
    return JSON.stringify({
      ok: true,
      command: 'git mapping',
      data: { entries: entries }
    });
  }

  function statusBadgeClass(status) {
    if (status === 'Parked') return 'badge badge-warn';
    if (status === 'Ahead by 1') return 'badge badge-accent';
    return 'badge';
  }

  function renderUnifiedDiffLines(hunks) {
    return hunks
      .map(function (hunk) {
        var linesHtml = hunk.lines
          .map(function (line) {
            var rowCls = 'udiff-line udiff-line-ctx';
            var sign = ' ';
            var num = line.newNum !== null && line.newNum !== undefined ? line.newNum : line.oldNum;
            if (line.type === 'del') {
              rowCls = 'udiff-line udiff-line-del';
              sign = '-';
              num = line.oldNum;
            } else if (line.type === 'add') {
              rowCls = 'udiff-line udiff-line-add';
              sign = '+';
              num = line.newNum;
            }
            return (
              '<div class="' +
              rowCls +
              '">' +
              '<span class="udiff-num">' +
              escapeHtml(num !== null && num !== undefined ? num : '') +
              '</span>' +
              '<span class="udiff-sign" aria-hidden="true">' +
              escapeHtml(sign) +
              '</span>' +
              '<span class="udiff-text">' +
              escapeHtml(line.text) +
              '</span>' +
              '</div>'
            );
          })
          .join('');
        return (
          '<div class="udiff-hunk-head">' +
          escapeHtml(hunk.header) +
          '</div>' +
          linesHtml
        );
      })
      .join('');
  }

  function renderBridgeUnifiedDiff(selected) {
    var activeFile =
      selected.files.find(function (f) {
        return f.path === state.selectedBridgeFilePath;
      }) || selected.files[0];
    if (activeFile) {
      state.selectedBridgeFilePath = activeFile.path;
    }

    document.getElementById('bridge-diff-meta').textContent =
      'ord diff \u00b7 ' + selected.changeId;

    var activeTabId = null;
    var tabsEl = document.getElementById('bridge-diff-tabs');
    preserveFocus(tabsEl, function () {
      tabsEl.innerHTML = selected.files
        .map(function (f, idx) {
          var isSelected = Boolean(activeFile && f.path === activeFile.path);
          var tabId = 'bridge-diff-tab-' + idx;
          if (isSelected) {
            activeTabId = tabId;
          }
          return (
            '<button type="button" class="bridge-diff-tab" id="' +
            tabId +
            '" role="tab" aria-selected="' +
            String(isSelected) +
            '" aria-controls="bridge-diff-body" tabindex="' +
            (isSelected ? '0' : '-1') +
            '" data-diff-file-path="' +
            escapeHtml(f.path) +
            '">' +
            '<span class="text-accent">' +
            escapeHtml(f.status) +
            '</span>' +
            '<span>' +
            escapeHtml(f.path) +
            '</span>' +
            '<span class="text-muted">(' +
            escapeHtml(f.delta) +
            ')</span>' +
            '</button>'
          );
        })
        .join('');

      function selectDiffFile(filePath) {
        if (!filePath) return;
        state.selectedBridgeFilePath = filePath;
        appendCliLog(
          '$ ord diff',
          'Showing unified diff for ' +
            state.selectedBridgeFilePath +
            ' in ' +
            selected.changeId
        );
        renderGitBridge();
      }

      if (
        window.OrdKeyboardWidgets &&
        typeof window.OrdKeyboardWidgets.bindTablist === 'function'
      ) {
        window.OrdKeyboardWidgets.bindTablist(tabsEl, {
          activeId: activeFile ? activeFile.path : null,
          getTabId: function (tab) {
            return tab.getAttribute('data-diff-file-path');
          },
          onSelect: function (filePath) {
            selectDiffFile(filePath);
          },
        });
      } else {
        tabsEl.querySelectorAll('[data-diff-file-path]').forEach(function (tab) {
          tab.addEventListener('click', function () {
            selectDiffFile(tab.getAttribute('data-diff-file-path'));
          });
        });
      }
    });

    var driftCount = state.data.repo.uncommittedDrift;
    var driftBanner = document.getElementById('bridge-diff-drift-banner');
    var driftedFile =
      driftCount > 0 && activeFile && state.data.repo.driftedFiles
        ? state.data.repo.driftedFiles.find(function (df) {
            return df.path === activeFile.path;
          })
        : null;

    if (driftCount > 0) {
      driftBanner.hidden = false;
      driftBanner.textContent = driftedFile
        ? 'Uncommitted working-copy drift active (' +
          driftCount +
          ' drifted files) \u2014 showing uncommitted hunk for ' +
          driftedFile.path +
          ' (' +
          driftedFile.delta +
          ')'
        : 'Uncommitted working-copy drift active (' +
          driftCount +
          ' drifted files) \u2014 run ord git sync or Resolve Drift to clear.';
    } else {
      driftBanner.hidden = true;
      driftBanner.textContent = '';
    }

    var gitLabel = document.getElementById('bridge-diff-git-label');
    var ordLabel = document.getElementById('bridge-diff-ord-label');
    gitLabel.textContent = '--- .git ' + selected.gitTree;
    ordLabel.textContent = '+++ .ord ' + selected.ordTree;
    gitLabel.classList.toggle('is-focused-tree', state.selectedTreeSide === 'git');
    ordLabel.classList.toggle('is-focused-tree', state.selectedTreeSide === 'ord');

    var diffBody = document.getElementById('bridge-diff-body');
    diffBody.setAttribute('data-focus-side', state.selectedTreeSide);
    if (activeTabId) {
      diffBody.setAttribute('aria-labelledby', activeTabId);
      diffBody.removeAttribute('aria-label');
    } else {
      diffBody.removeAttribute('aria-labelledby');
      diffBody.setAttribute('aria-label', 'Unified tree diff');
    }
    var hunksToRender = activeFile && activeFile.hunks ? activeFile.hunks.slice() : [];
    if (driftedFile && driftedFile.hunk) {
      hunksToRender.push(driftedFile.hunk);
    }
    diffBody.innerHTML = renderUnifiedDiffLines(hunksToRender);
  }

  function renderGitBridge() {
    var parkedCount = getParkedCount();
    var driftCount = state.data.repo.uncommittedDrift;
    var isDrifted = driftCount > 0;

    document.getElementById('bridge-parked-count').textContent =
      parkedCount === 1 ? '1 revision' : parkedCount + ' revisions';

    var driftValEl = document.getElementById('bridge-drift-count');
    driftValEl.textContent = isDrifted
      ? driftCount + (driftCount === 1 ? ' drifted file' : ' drifted files')
      : '0 drift';
    driftValEl.classList.toggle('is-warn', isDrifted);

    var colocationBadge = document.getElementById('bridge-colocation-badge');
    if (isDrifted) {
      colocationBadge.textContent = 'drift detected';
      colocationBadge.className = 'badge badge-warn';
    } else {
      colocationBadge.textContent = 'synced';
      colocationBadge.className = 'badge badge-accent';
    }

    var simDriftBtn = document.getElementById('simulate-drift-btn');
    if (simDriftBtn) {
      simDriftBtn.setAttribute('aria-pressed', String(isDrifted));
      simDriftBtn.classList.toggle('is-active', isDrifted);
    }

    var refList = document.getElementById('bridge-ref-list');
    document.getElementById('bridge-ref-count').textContent =
      state.data.repo.refMappings.length + ' active';
    preserveFocus(refList, function () {
      refList.innerHTML = state.data.repo.refMappings
        .map(function (ref) {
          var isFiltered = state.selectedBridgeRefFilter === ref.ordRef;
          var filteredTag = isFiltered
            ? '<span class="ref-filtered-tag">Filtered</span>'
            : '';
          if (ref.kind === 'branch') {
            return (
              '<button type="button" class="ref-card' +
              (isFiltered ? ' is-active' : '') +
              '" data-ord-ref="' +
              escapeHtml(ref.ordRef) +
              '" aria-pressed="' +
              String(isFiltered) +
              '">' +
              '<div class="ref-card-head">' +
              '<span class="ref-name">' +
              escapeHtml(ref.ordRef) +
              '</span>' +
              filteredTag +
              '</div>' +
              '<div class="ref-target">' +
              '<span class="text-accent">-&gt; ' +
              escapeHtml(ref.gitRef) +
              '</span>' +
              '</div>' +
              '</button>'
            );
          }
          return (
            '<button type="button" class="ref-card' +
            (isFiltered ? ' is-active' : '') +
            '" data-ord-ref="' +
            escapeHtml(ref.ordRef) +
            '" aria-pressed="' +
            String(isFiltered) +
            '">' +
            '<div class="ref-card-head">' +
            '<span class="ref-name">' +
            escapeHtml(ref.ordRef) +
            '</span>' +
            filteredTag +
            '</div>' +
            '<div class="ref-target">' +
            '<span>' +
            escapeHtml(ref.detail) +
            '</span>' +
            '<span>' +
            escapeHtml(ref.gitRef) +
            '</span>' +
            '</div>' +
            '</button>'
          );
        })
        .join('');

      refList.querySelectorAll('.ref-card').forEach(function (btn) {
        btn.addEventListener('click', function () {
          var ordRef = btn.getAttribute('data-ord-ref');
          state.selectedBridgeRefFilter =
            state.selectedBridgeRefFilter === ordRef ? null : ordRef;
          appendCliLog('$ ord git mapping --json', formatMappingJsonOutput());
          renderGitBridge();
          var count = getFilteredBridgeRevisions().length;
          announceStatus(
            state.selectedBridgeRefFilter
              ? 'Filtered Git Bridge to ' +
                  state.selectedBridgeRefFilter +
                  ': showing ' +
                  count +
                  (count === 1 ? ' revision.' : ' revisions.')
              : 'Cleared ref filter: showing ' + count + (count === 1 ? ' revision.' : ' revisions.')
          );
        });
      });
    });

    var filteredRevisions = getFilteredBridgeRevisions();
    var totalRevisions = state.data.bridgeRevisions.length;
    var selected = getSelectedBridgeRevision();

    document.getElementById('bridge-revisions-count').textContent =
      filteredRevisions.length +
      (filteredRevisions.length === 1 ? ' revision' : ' revisions');
    document.getElementById('bridge-table-summary').textContent =
      'Showing ' +
      filteredRevisions.length +
      ' of ' +
      totalRevisions +
      ' tracked bridge revisions';

    var filterSlot = document.getElementById('bridge-filter-slot');
    if (state.selectedBridgeRefFilter) {
      filterSlot.innerHTML =
        '<button type="button" class="filter-chip-btn" id="bridge-clear-filter-btn" aria-label="Clear ref filter ' +
        escapeHtml(state.selectedBridgeRefFilter) +
        '">Filter: ' +
        escapeHtml(state.selectedBridgeRefFilter) +
        ' &times;</button>';
      document
        .getElementById('bridge-clear-filter-btn')
        .addEventListener('click', function () {
          state.selectedBridgeRefFilter = null;
          appendCliLog('$ ord git mapping --json', formatMappingJsonOutput());
          renderGitBridge();
          var count = getFilteredBridgeRevisions().length;
          announceStatus(
            'Cleared ref filter: showing ' + count + (count === 1 ? ' revision.' : ' revisions.')
          );
        });
    } else {
      filterSlot.innerHTML =
        '<span class="mono text-muted" style="font-size: 11px;">ord git mapping</span>';
    }

    var tbody = document.getElementById('bridge-revisions-tbody');
    preserveFocus(
      tbody,
      function () {
        tbody.innerHTML = filteredRevisions
          .map(function (rev) {
            var isSelected = selected && rev.changeId === selected.changeId;
            var primaryAction = '';
            if (rev.status === 'Parked') {
              primaryAction =
                '<button type="button" class="btn btn-sm" data-row-action="preview-import" data-change-id="' +
                escapeHtml(rev.changeId) +
                '">Preview Import</button>';
            } else if (rev.status === 'Ahead by 1') {
              primaryAction =
                '<button type="button" class="btn btn-sm" data-row-action="re-park" data-change-id="' +
                escapeHtml(rev.changeId) +
                '">Re-park</button>';
            }
            return (
              '<tr class="' +
              (isSelected ? 'is-selected' : '') +
              '" data-change-id="' +
              escapeHtml(rev.changeId) +
              '">' +
              '<td class="mono" style="font-size: 12px; font-weight: ' +
              (isSelected ? '600' : '400') +
              ';">' +
              escapeHtml(rev.changeId) +
              '</td>' +
              '<td class="mono text-muted" style="font-size: 12px;">' +
              escapeHtml(rev.gitSha) +
              '</td>' +
              '<td><span class="' +
              statusBadgeClass(rev.status) +
              '">' +
              escapeHtml(rev.status) +
              '</span></td>' +
              '<td class="text-right"><div class="table-actions">' +
              primaryAction +
              '<button type="button" class="btn btn-sm" data-row-action="inspect-diff" data-change-id="' +
              escapeHtml(rev.changeId) +
              '">Inspect Diff</button>' +
              '</div></td>' +
              '</tr>'
            );
          })
          .join('');

        if (window.OrdKeyboardWidgets && typeof window.OrdKeyboardWidgets.bindSelectableTable === 'function') {
          window.OrdKeyboardWidgets.bindSelectableTable(tbody, {
            rowIdAttr: 'data-change-id',
            selectedId: selected ? selected.changeId : null,
            onSelect: function (changeId) {
              state.selectedBridgeId = changeId;
              renderGitBridge();
            },
            getAnnouncement: function (changeId) {
              var rev = state.data.bridgeRevisions.find(function (r) {
                return r.changeId === changeId;
              });
              return rev
                ? 'Selected bridge revision ' + rev.changeId + ', status ' + rev.status + '.'
                : 'Selected bridge revision ' + changeId + '.';
            }
          });
        } else {
          tbody.querySelectorAll('tr').forEach(function (row) {
            row.addEventListener('click', function (e) {
              if (e.target.closest('button')) return;
              state.selectedBridgeId = row.getAttribute('data-change-id');
              renderGitBridge();
            });
          });
        }

        tbody.querySelectorAll('[data-row-action]').forEach(function (btn) {
          btn.addEventListener('click', function (e) {
            e.stopPropagation();
            var action = btn.getAttribute('data-row-action');
            var changeId = btn.getAttribute('data-change-id');
            var rev = state.data.bridgeRevisions.find(function (r) {
              return r.changeId === changeId;
            });
            if (!rev) return;
            state.selectedBridgeId = changeId;

            if (action === 'preview-import') {
              appendCliLog('$ ord git push --dry-run origin main', rev.dryRunOutput);
              announceStatus('Loaded import dry-run preview for ' + rev.changeId + '.');
            } else if (action === 're-park') {
              rev.status = 'Parked';
              rev.dryRunOutput =
                '+ parked ' +
                rev.changeId +
                ' (' +
                rev.gitSha +
                ') in local preview\n~ awaiting explicit ord git sync to align ' +
                rev.ordRef +
                ' -> ' +
                rev.gitRef;
              recordActionLogEntry({
                title: '.git Bridge Re-parked',
                actor: 'bridge',
                node: 'root',
                changeId: rev.changeId,
                bridgeId: rev.changeId,
                proofId: 'pcc_7c1b02e8',
                paths: (rev.files || []).map(function (f) { return f.path; }),
                summaryHtml:
                  'Re-parked <span class="summary-mono-ink">' +
                  escapeHtml(rev.changeId) +
                  '</span> (' +
                  escapeHtml(rev.gitSha) +
                  ') in local preview',
                summaryMuted: true,
                summary: 'Re-parked ' + rev.changeId + ' (' + rev.gitSha + ') in local preview'
              });
              appendCliLog('$ ord git mapping --json', formatMappingJsonOutput());
              announceStatus('Re-parked ' + rev.changeId + ' in local preview.');
            } else if (action === 'inspect-diff') {
              if (rev.files && rev.files.length > 0) {
                state.selectedBridgeFilePath = rev.files[0].path;
              }
              appendCliLog(
                '$ ord diff',
                'Inspecting ' +
                  rev.changeId +
                  ' (' +
                  rev.files.length +
                  (rev.files.length === 1 ? ' file' : ' files') +
                  ') in Unified Tree Diff'
              );
              announceStatus(
                'Inspecting unified diff for ' +
                  rev.changeId +
                  ' (' +
                  rev.files.length +
                  (rev.files.length === 1 ? ' file' : ' files') +
                  ').'
              );
            }
            renderGitBridge();
            renderConflictQueue();
          });
        });
      },
      {
        resolveFallback: function (container, snapshot) {
          var changeId = snapshot.attrs['data-change-id'];
          if (!changeId) {
            return container.querySelector('button[data-row-action]');
          }
          var escapedId = String(changeId).replace(/\\/g, '\\\\').replace(/"/g, '\\"');
          var row = container.querySelector('tr[data-change-id="' + escapedId + '"]');
          if (!row) {
            return container.querySelector('button[data-row-action]');
          }
          return [
            row.querySelector('button[data-row-action="preview-import"]'),
            row.querySelector('button[data-row-action="re-park"]'),
            row.querySelector('button[data-row-action]'),
          ];
        },
      }
    );

    /* Center Unified Tree Diff Panel */
    renderBridgeUnifiedDiff(selected);

    /* Right Ref & Tree Inspector */
    document.getElementById('inspector-subtitle').textContent =
      selected.changeId + ' (' + selected.gitSha + ')';
    var badgeEl = document.getElementById('inspector-badge');
    badgeEl.textContent = selected.status;
    badgeEl.className = statusBadgeClass(selected.status);

    document.getElementById('git-tree-hash').textContent = selected.gitTree;
    document.getElementById('git-tree-ref').textContent = selected.gitRef;
    document.getElementById('ord-tree-hash').textContent = selected.ordTree;
    document.getElementById('ord-tree-ref').textContent = selected.ordRef;

    var gitTreeBtn = document.getElementById('tree-card-git');
    var ordTreeBtn = document.getElementById('tree-card-ord');
    if (gitTreeBtn && ordTreeBtn) {
      gitTreeBtn.classList.toggle('is-active', state.selectedTreeSide === 'git');
      gitTreeBtn.setAttribute('aria-pressed', String(state.selectedTreeSide === 'git'));
      ordTreeBtn.classList.toggle('is-active', state.selectedTreeSide === 'ord');
      ordTreeBtn.setAttribute('aria-pressed', String(state.selectedTreeSide === 'ord'));
    }

    document.getElementById('affected-files-count').textContent =
      selected.files.length + (selected.files.length === 1 ? ' file' : ' files');
    var affectedFilesEl = document.getElementById('affected-files-list');
    preserveFocus(affectedFilesEl, function () {
      affectedFilesEl.innerHTML = selected.files
        .map(function (f) {
          var isActive = f.path === state.selectedBridgeFilePath;
          return (
            '<button type="button" class="affected-file-row affected-file-btn' +
            (isActive ? ' is-active' : '') +
            '" data-file-path="' +
            escapeHtml(f.path) +
            '" aria-pressed="' +
            String(isActive) +
            '">' +
            '<span class="file-header-left" style="gap: 6px;">' +
            '<span class="mono text-accent" style="font-size: 11px; font-weight: 600;">' +
            escapeHtml(f.status) +
            '</span>' +
            '<span class="mono" style="font-size: 12px;">' +
            escapeHtml(f.path) +
            '</span>' +
            '</span>' +
            '<span class="mono text-muted" style="font-size: 11px;">' +
            escapeHtml(f.delta) +
            '</span>' +
            '</button>'
          );
        })
        .join('');

      affectedFilesEl.querySelectorAll('.affected-file-btn').forEach(function (btn) {
        btn.addEventListener('click', function () {
          state.selectedBridgeFilePath = btn.getAttribute('data-file-path');
          appendCliLog(
            '$ ord diff',
            'Opened unified diff for ' +
              state.selectedBridgeFilePath +
              ' (' +
              selected.changeId +
              ')'
          );
          renderGitBridge();
        });
      });
    });

    /* Dedicated CLI Sync Preview (never overwritten by Inspect Diff) */
    document.getElementById('inspector-preview-label').textContent = 'CLI SYNC PREVIEW';
    document.getElementById('dry-run-cmd').textContent = '$ ord git push --dry-run origin main';
    document.getElementById('dry-run-output').textContent = selected.dryRunOutput;
  }

  /* ── Offline Proofs Engine & Rendering ────────────────────────────────── */

  function getSelectedProofBundle() {
    var bundles = state.data.proofBundles;
    return (
      bundles.find(function (b) {
        return b.bundleId === state.selectedProofId;
      }) || bundles[0]
    );
  }

  function getBundleFaults(bundleId) {
    if (!state.proofFaults[bundleId]) {
      state.proofFaults[bundleId] = { digest: false, signer: false, scope: false, parent: false };
    }
    return state.proofFaults[bundleId];
  }

  function isSignerTrusted(signer) {
    if (Object.prototype.hasOwnProperty.call(state.trustedSigners, signer)) {
      return Boolean(state.trustedSigners[signer]);
    }
    return true;
  }

  function normalizeRepoPath(raw) {
    return String(raw || '')
      .trim()
      .replace(/^\.\/+/, '')
      .replace(/^\/+/, '');
  }

  function globToRegex(pattern) {
    var norm = normalizeRepoPath(pattern);
    var escaped = norm.replace(/[.+^${}()|[\]\\]/g, '\\$&');
    var regexStr = escaped
      .replace(/\*\*/g, '__DOUBLE_STAR__')
      .replace(/\*/g, '[^/]+')
      .replace(/__DOUBLE_STAR__/g, '.*');
    return new RegExp('^' + regexStr + '$');
  }

  function matchesWarrantScope(candidatePath, patterns) {
    var norm = normalizeRepoPath(candidatePath);
    if (!norm) return false;
    var list = Array.isArray(patterns) ? patterns : [patterns];
    return list.some(function (pat) {
      return globToRegex(pat).test(norm);
    });
  }

  function evaluateProofBundle(bundle) {
    var faults = getBundleFaults(bundle.bundleId);
    var trusted = isSignerTrusted(bundle.signer);
    var scopePatterns = bundle.warrantScopePaths || [bundle.warrantScope];
    var candidateInput = normalizeRepoPath(state.proofScopeInputs[bundle.bundleId] || '');
    var offendingPath =
      candidateInput && !matchesWarrantScope(candidateInput, scopePatterns)
        ? candidateInput
        : bundle.defaultOutOfScopePath || 'src/billing/charge.rs';

    var envelopeOk = bundle.envelopeBytes <= 1048576;
    var checks = [];

    checks.push({
      key: 'envelope',
      name: 'Canonical .ocp envelope bounds',
      status: envelopeOk ? 'PASS' : 'REFUSED',
      detail:
        bundle.envelopeBytes.toLocaleString('en-US') + ' bytes <= 1,048,576 limit',
      refusal: envelopeOk
        ? null
        : {
            source: 'offline_verifier',
            code: 'ENVELOPE_SIZE_EXCEEDED',
            field: 'evidenceStatuses.envelope'
          }
    });

    var sigFailed = Boolean(faults.signer || !trusted);
    checks.push({
      key: 'signature',
      name: 'ML-DSA-87 + ECDSA P-384 signature check',
      status: sigFailed ? 'REFUSED' : 'PASS',
      detail: !trusted
        ? 'signer ' + bundle.signer + ' untrusted (run ord key trust ' + bundle.signer + ')'
        : faults.signer
          ? 'simulated untrusted signer key ' + bundle.signer
          : 'device key ' + bundle.signer + ' (trusted)',
      refusal: sigFailed
        ? {
            source: 'offline_verifier',
            code: 'UNTRUSTED_SIGNER_KEY',
            field: 'signerDevice',
            signer: bundle.signer
          }
        : null
    });

    var digestFailed = Boolean(faults.digest);
    checks.push({
      key: 'treeHash',
      name: 'SHA-384 tree hash match',
      status: digestFailed ? 'REFUSED' : 'PASS',
      detail: digestFailed
        ? 'digest mismatch: got ' + (bundle.corruptedDigest || 'sha384:deadbeef')
        : 'matches working-copy snapshot',
      refusal: digestFailed
        ? {
            source: 'offline_verifier',
            code: 'SHA384_TREE_HASH_MISMATCH',
            field: 'treeHash',
            expected: bundle.treeDigest,
            actual: bundle.corruptedDigest || 'sha384:deadbeef'
          }
        : null
    });

    var scopeFailed = Boolean(faults.scope);
    checks.push({
      key: 'warrantScope',
      name: 'Local ACW warrant scope',
      status: scopeFailed ? 'REFUSED' : 'PASS',
      detail: scopeFailed
        ? 'touched path ' + offendingPath + ' outside ' + bundle.warrantScope
        : 'all touched paths within ' + bundle.warrantScope,
      refusal: scopeFailed
        ? {
            source: 'offline_verifier',
            code: 'WARRANT_SCOPE_VIOLATION',
            field: 'warrantScope.paths',
            touchedPath: offendingPath
          }
        : null
    });

    var parentMissing = Boolean(faults.parent);
    var parentShort = String(bundle.parent || '').split('..')[0] || 'parent';
    var missingObjects = parentMissing ? [bundle.parentObjectId || 'obj_parent_' + parentShort] : [];
    checks.push({
      key: 'parentChain',
      name: 'Parent chain continuity',
      status: parentMissing ? 'INCOMPLETE' : 'PASS',
      detail: parentMissing
        ? 'missing object ' + missingObjects[0] + ' in .ord/objects'
        : 'parent ' + parentShort + ' present in .ord/objects',
      refusal: null
    });

    var firstRefusedCheck = checks.find(function (c) {
      return c.status === 'REFUSED';
    });

    if (firstRefusedCheck) {
      return {
        verdict: 'refused',
        exitCode: 1,
        badgeText: 'REFUSED (EXIT 1)',
        shortLabel: 'REFUSED',
        checks: checks,
        firstRefusal: firstRefusedCheck.refusal,
        missingObjects: missingObjects,
        failingKey: firstRefusedCheck.key,
        evaluatedTreeHash: digestFailed
          ? bundle.corruptedDigest || 'sha384:deadbeef'
          : bundle.treeDigest
      };
    }

    if (parentMissing) {
      return {
        verdict: 'incomplete',
        exitCode: 2,
        badgeText: 'INCOMPLETE (EXIT 2)',
        shortLabel: 'INCOMPLETE',
        checks: checks,
        firstRefusal: null,
        missingObjects: missingObjects,
        failingKey: 'parentChain',
        evaluatedTreeHash: bundle.treeDigest
      };
    }

    return {
      verdict: 'accepted',
      exitCode: 0,
      badgeText: 'ACCEPTED (EXIT 0)',
      shortLabel: 'ACCEPTED',
      checks: checks,
      firstRefusal: null,
      missingObjects: [],
      failingKey: null,
      evaluatedTreeHash: bundle.treeDigest
    };
  }

  function getBundleVerification(bundle) {
    if (!state.proofVerifications[bundle.bundleId]) {
      state.proofVerifications[bundle.bundleId] = evaluateProofBundle(bundle);
    }
    return state.proofVerifications[bundle.bundleId];
  }

  function evaluateLiveProofBundle(bundle) {
    if (!bundle) return null;
    if (state.proofDirty[bundle.bundleId]) {
      return evaluateProofBundle(bundle);
    }
    return getBundleVerification(bundle);
  }

  function getProofContextForAction(action) {
    if (!action || !action.proofId) return null;
    var bundle = (state.data.proofBundles || []).find(function (b) {
      return b.bundleId === action.proofId;
    });
    if (!bundle) return null;
    return {
      bundle: bundle,
      verification: evaluateLiveProofBundle(bundle)
    };
  }

  function verdictBadgeClass(verdict) {
    if (verdict === 'refused') return 'badge badge-refused badge-mono';
    if (verdict === 'incomplete') return 'badge badge-incomplete badge-mono';
    return 'badge badge-accent badge-mono';
  }

  function checkBadgeClass(status) {
    if (status === 'REFUSED') return 'badge badge-refused badge-mono';
    if (status === 'INCOMPLETE') return 'badge badge-incomplete badge-mono';
    return 'badge badge-accent badge-mono';
  }

  function buildDiagnosticProjectionEntries(bundle, verification, isDirty) {
    var scopePatterns = bundle.warrantScopePaths || [bundle.warrantScope];
    var entries = [
      { key: 'schema', checkKey: 'envelope', value: 'ord/proof-show/v1-draft' },
      { key: 'diagnosticOnly', checkKey: 'envelope', value: true },
      { key: 'bundleId', checkKey: 'envelope', value: bundle.bundleId },
      { key: 'changeId', checkKey: 'envelope', value: bundle.changeId },
      { key: 'signerDevice', checkKey: 'signature', value: bundle.signer },
      { key: 'verificationMode', checkKey: 'envelope', value: 'local_offline' },
      {
        key: 'evidenceStatuses',
        checkKey: 'envelope',
        value: {
          envelope: 'present_unverified',
          signature: 'present_unverified',
          treeHash: 'present_unverified',
          warrant: 'present_unverified',
          parentChain: 'present_unverified'
        }
      },
      {
        key: 'warrantScope',
        checkKey: 'warrantScope',
        value: {
          present: true,
          paths: scopePatterns
        }
      },
      {
        key: 'treeHash',
        checkKey: 'treeHash',
        value: verification.evaluatedTreeHash || bundle.treeDigest
      },
      {
        key: 'signatureAlgorithm',
        checkKey: 'signature',
        value: (bundle.showJson && bundle.showJson.signatureAlgorithm) || 'id-MLDSA87-ECDSA-P384-SHA512'
      },
      {
        key: 'parentObject',
        checkKey: 'parentChain',
        value: bundle.parentObjectId || bundle.parent
      },
      {
        key: 'firstRefusal',
        checkKey: verification.failingKey || 'warrantScope',
        value: isDirty ? null : verification.firstRefusal
      }
    ];

    if (!isDirty && verification.missingObjects && verification.missingObjects.length > 0) {
      entries.push({
        key: 'missingObjects',
        checkKey: 'parentChain',
        value: verification.missingObjects
      });
    }

    entries.push({
      key: 'offlineVerdict',
      checkKey: verification.failingKey || 'envelope',
      value: isDirty ? 'unverified' : verification.verdict
    });
    entries.push({
      key: 'exitCode',
      checkKey: verification.failingKey || 'envelope',
      value: isDirty ? null : verification.exitCode
    });

    return entries;
  }

  function formatJsonEntry(key, value, isLast) {
    var serialized = JSON.stringify(value, null, 2);
    var indented = serialized
      .split('\n')
      .map(function (line, idx) {
        return idx === 0 ? line : '  ' + line;
      })
      .join('\n');
    return '  ' + JSON.stringify(key) + ': ' + indented + (isLast ? '' : ',');
  }

  function isJsonFieldHighlighted(entry, highlightKey, verification) {
    if (!highlightKey) return false;
    if (highlightKey === entry.key) return true;
    if (highlightKey === 'envelope' && (entry.key === 'evidenceStatuses' || entry.key === 'bundleId')) {
      return true;
    }
    if (highlightKey === 'signature' && entry.key === 'signerDevice') {
      return true;
    }
    if (highlightKey === 'treeHash' && entry.key === 'treeHash') {
      return true;
    }
    if (highlightKey === 'warrantScope' && entry.key === 'warrantScope') {
      return true;
    }
    if (
      highlightKey === 'parentChain' &&
      (entry.key === 'parentObject' || entry.key === 'missingObjects')
    ) {
      return true;
    }
    if (
      entry.key === 'firstRefusal' &&
      verification.firstRefusal &&
      highlightKey === verification.failingKey
    ) {
      return true;
    }
    return false;
  }

  function scrollHighlightedJsonIntoView() {
    var viewer = document.getElementById('proof-json-viewer');
    if (!viewer) return;
    var highlighted = viewer.querySelector(
      '.json-field-btn.is-highlighted, .json-field-btn.is-highlighted-refused, .json-field-btn.is-highlighted-incomplete'
    );
    if (highlighted && typeof highlighted.scrollIntoView === 'function') {
      highlighted.scrollIntoView({ block: 'nearest' });
    }
  }

  function updateWarrantTesterFeedback(bundle, shouldHighlight) {
    var input = document.getElementById('scope-path-input');
    var resultEl = document.getElementById('scope-test-result');
    if (!input || !resultEl) return;

    var raw = input.value;
    var norm = normalizeRepoPath(raw);
    state.proofScopeInputs[bundle.bundleId] = raw;

    if (!norm) {
      resultEl.textContent = 'Enter a repository path to test against ' + bundle.warrantScope;
      resultEl.className = 'warrant-result';
      return;
    }

    var patterns = bundle.warrantScopePaths || [bundle.warrantScope];
    var allowed = matchesWarrantScope(norm, patterns);
    if (allowed) {
      resultEl.textContent = 'IN SCOPE (matches ' + bundle.warrantScope + ')';
      resultEl.className = 'warrant-result is-in-scope';
    } else {
      resultEl.textContent =
        'OUT OF SCOPE (expected ' + bundle.warrantScope + ') — WARRANT_SCOPE_VIOLATION';
      resultEl.className = 'warrant-result is-out-of-scope';
    }

    if (shouldHighlight) {
      announceStatus(resultEl.textContent);
      state.proofHighlightKey = 'warrantScope';
      renderProofDiagnosticJson(bundle, getBundleVerification(bundle));
      renderProofChecks(bundle, getBundleVerification(bundle));
      scrollHighlightedJsonIntoView();
    }
  }

  function renderProofChecks(bundle, verification) {
    var listEl = document.getElementById('proof-checks-list');
    if (!listEl) return;
    preserveFocus(listEl, function () {
      listEl.innerHTML = verification.checks
        .map(function (chk) {
          var isSelected = state.proofHighlightKey === chk.key;
          var rowCls = 'proof-check-row';
          if (chk.status === 'REFUSED') {
            rowCls += ' is-refused';
          } else if (chk.status === 'INCOMPLETE') {
            rowCls += ' is-incomplete';
          } else if (isSelected) {
            rowCls += ' is-selected';
          }
          return (
            '<button type="button" class="' +
            rowCls +
            '" data-check-key="' +
            escapeHtml(chk.key) +
            '" aria-pressed="' +
            String(isSelected) +
            '">' +
            '<div>' +
            '<div class="proof-check-title">' +
            escapeHtml(chk.name) +
            '</div>' +
            '<div class="proof-check-detail">' +
            escapeHtml(chk.detail) +
            '</div>' +
            '</div>' +
            '<span class="' +
            checkBadgeClass(chk.status) +
            '">' +
            escapeHtml(chk.status) +
            '</span>' +
            '</button>'
          );
        })
        .join('');

      listEl.querySelectorAll('.proof-check-row').forEach(function (btn) {
        btn.addEventListener('click', function () {
          var key = btn.getAttribute('data-check-key');
          state.proofHighlightKey = key;
          renderProofChecks(bundle, verification);
          renderProofDiagnosticJson(bundle, verification);
          scrollHighlightedJsonIntoView();
        });
      });
    });
  }

  function renderProofDiagnosticJson(bundle, verification) {
    var viewer = document.getElementById('proof-json-viewer');
    if (!viewer) return;
    var isDirty = Boolean(state.proofDirty[bundle.bundleId]);
    var entries = buildDiagnosticProjectionEntries(bundle, verification, isDirty);
    var highlightKey = state.proofHighlightKey;

    var banner = document.getElementById('proof-diagnostic-banner');
    if (banner) {
      if (isDirty) {
        banner.innerHTML =
          '<span class="mono">diagnosticOnly: true</span>' +
          '<span>Pending re-verification — run <code class="mono">ord proof verify</code></span>';
      } else {
        banner.innerHTML =
          '<span class="mono">diagnosticOnly: true</span>' +
          '<span>Evidence stays <code class="mono">present_unverified</code> in <code class="mono">proof show</code></span>';
      }
    }

    var html = '<span class="json-brace">{</span>';
    html += entries
      .map(function (entry, idx) {
        var isLast = idx === entries.length - 1;
        var highlighted = isJsonFieldHighlighted(entry, highlightKey, verification);
        var cls = 'json-field-btn';
        if (highlighted) {
          if (
            !isDirty &&
            verification.verdict === 'refused' &&
            (entry.key === 'firstRefusal' || entry.checkKey === verification.failingKey)
          ) {
            cls += ' is-highlighted-refused';
          } else if (
            !isDirty &&
            verification.verdict === 'incomplete' &&
            entry.checkKey === 'parentChain'
          ) {
            cls += ' is-highlighted-incomplete';
          } else {
            cls += ' is-highlighted';
          }
        }
        return (
          '<button type="button" class="' +
          cls +
          '" data-json-key="' +
          escapeHtml(entry.key) +
          '" data-check-key="' +
          escapeHtml(entry.checkKey) +
          '" aria-pressed="' +
          (highlighted ? 'true' : 'false') +
          '">' +
          escapeHtml(formatJsonEntry(entry.key, entry.value, isLast)) +
          '</button>'
        );
      })
      .join('');
    html += '<span class="json-brace">}</span>';

    preserveFocus(viewer, function () {
      viewer.innerHTML = html;

      var jsonFieldBtns = viewer.querySelectorAll('.json-field-btn');
      if (window.OrdAriaState && typeof window.OrdAriaState.syncPressedGroup === 'function') {
        window.OrdAriaState.syncPressedGroup(jsonFieldBtns, function (btn) {
          return (
            btn.classList.contains('is-highlighted') ||
            btn.classList.contains('is-highlighted-refused') ||
            btn.classList.contains('is-highlighted-incomplete')
          );
        });
      }
      jsonFieldBtns.forEach(function (btn) {
        btn.addEventListener('click', function () {
          var checkKey = btn.getAttribute('data-check-key');
          state.proofHighlightKey = checkKey;
          renderProofChecks(bundle, verification);
          renderProofDiagnosticJson(bundle, verification);
        });
      });
    });
  }

  function navigateToActionLogByChangeId(changeId) {
    state.actionLogFilter = 'all';
    state.actionLogNode = 'all';
    var actionId = mapRevToActionId(changeId);
    syncSharedRevisionContext(actionId, {});
    renderActionLog();
    switchView('action-log');
  }

  function navigateToGitBridgeByChangeId(changeId) {
    var match = state.data.bridgeRevisions.find(function (rev) {
      return rev.changeId === changeId;
    });
    if (match) {
      state.selectedBridgeId = match.changeId;
      state.bridgeInspectorMode = 'dry-run';
    }
    renderGitBridge();
    switchView('git-bridge');
  }

  function runOfflineProofVerification(bundle, options) {
    var verification = evaluateProofBundle(bundle);
    state.proofVerifications[bundle.bundleId] = verification;
    state.proofDirty[bundle.bundleId] = false;
    delete state.resolverProofStatus[bundle.bundleId];
    if (verification.failingKey) {
      state.proofHighlightKey = verification.failingKey;
    }

    var cliOut = '';
    if (verification.verdict === 'accepted') {
      cliOut =
        'ACCEPTED (exit 0) for ' +
        bundle.bundleId +
        ' (ML-DSA-87 + ECDSA P-384 + SHA-384 + ACW ' +
        bundle.warrantScope +
        ').';
    } else if (verification.verdict === 'refused') {
      cliOut =
        'REFUSED (exit 1) for ' +
        bundle.bundleId +
        ': ' +
        verification.firstRefusal.code +
        ' on ' +
        verification.firstRefusal.field +
        '.';
    } else {
      cliOut =
        'INCOMPLETE (exit 2) for ' +
        bundle.bundleId +
        ': missing objects [' +
        verification.missingObjects.join(', ') +
        '].';
    }

    var feedbackEl = document.getElementById('proof-verify-feedback');
    if (feedbackEl) {
      feedbackEl.textContent = cliOut;
    }

    if (!options || options.log !== false) {
      appendCliLog('$ ord proof verify ' + bundle.filePath + ' --json', cliOut);
      if (window.OrdLiveAnnouncer && typeof window.OrdLiveAnnouncer.announceStatus === 'function') {
        window.OrdLiveAnnouncer.announceStatus(cliOut);
      }
    }

    renderOfflineProofs();
    renderConflictResolver();
    renderActionLog();
    if (verification.failingKey) {
      scrollHighlightedJsonIntoView();
    }
  }

  function renderOfflineProofs() {
    var bundles = state.data.proofBundles;
    document.getElementById('proof-bundles-count').textContent = String(bundles.length);
    var selected = getSelectedProofBundle();
    var verification = getBundleVerification(selected);
    var faults = getBundleFaults(selected.bundleId);
    var trusted = isSignerTrusted(selected.signer);
    var isDirty = Boolean(state.proofDirty[selected.bundleId]);

    var list = document.getElementById('proof-bundles-list');
    preserveFocus(list, function () {
      list.innerHTML = bundles
        .map(function (b) {
          var isSelected = b.bundleId === selected.bundleId;
          var bVer = getBundleVerification(b);
          var verdictCls =
            bVer.verdict === 'refused'
              ? 'queue-verdict-refused'
              : bVer.verdict === 'incomplete'
                ? 'queue-verdict-incomplete'
                : 'queue-verdict-accepted';
          return (
            '<li>' +
            '<button type="button" class="queue-item-btn' +
            (isSelected ? ' is-selected' : '') +
            '" data-proof-id="' +
            escapeHtml(b.bundleId) +
            '">' +
            '<div class="queue-path">' +
            escapeHtml(b.bundleId) +
            '</div>' +
            '<div class="queue-meta">' +
            '<span class="' +
            (isSelected ? 'queue-hunks-active' : 'queue-hunks-muted') +
            '">' +
            escapeHtml(b.warrantScope) +
            '</span>' +
            '<span class="mono ' +
            verdictCls +
            '">' +
            escapeHtml(bVer.shortLabel) +
            '</span>' +
            '</div>' +
            '</button>' +
            '</li>'
          );
        })
        .join('');

      var proofQueueButtons = list.querySelectorAll('.queue-item-btn');
      if (window.OrdAriaState && typeof window.OrdAriaState.syncCurrentGroup === 'function') {
        window.OrdAriaState.syncCurrentGroup(
          proofQueueButtons,
          function (btn) {
            return btn.getAttribute('data-proof-id') === selected.bundleId;
          },
          { activeClass: 'is-selected', token: 'true' }
        );
      }
      proofQueueButtons.forEach(function (btn) {
        btn.addEventListener('click', function () {
          state.selectedProofId = btn.getAttribute('data-proof-id');
          state.proofHighlightKey = null;
          document.getElementById('proof-verify-feedback').textContent = '';
          renderOfflineProofs();
        });
      });
    });

    document.getElementById('proof-detail-title').textContent = selected.bundleId;
    document.getElementById('proof-detail-cmd').textContent =
      'ord proof verify ' + selected.filePath + ' --json';
    var verdictEl = document.getElementById('proof-detail-verdict');
    if (isDirty) {
      verdictEl.textContent = 'RE-VERIFY REQUIRED';
      verdictEl.className = 'badge badge-incomplete badge-mono';
    } else {
      verdictEl.textContent = verification.badgeText;
      verdictEl.className = verdictBadgeClass(verification.verdict);
    }

    var trustBadgeCls = trusted ? 'badge badge-ok' : 'badge badge-refused';
    var trustBadgeText = trusted ? 'Trusted' : 'Untrusted';
    var trustBtnText = trusted ? 'Untrust Key' : 'Trust Key';
    var activeTreeHash = verification.evaluatedTreeHash || selected.treeDigest;

    var metaEl = document.getElementById('proof-detail-meta');
    preserveFocus(metaEl, function () {
      metaEl.innerHTML =
        '<div class="kv-row">' +
        '<span class="kv-label">Bundle file</span>' +
        '<button type="button" class="meta-value-btn" id="proof-meta-file-btn" title="Highlight bundleId in Diagnostic Projection">' +
        escapeHtml(selected.filePath) +
        '</button>' +
        '</div>' +
        '<div class="kv-row">' +
        '<span class="kv-label">Change ID</span>' +
        '<div class="meta-inline-actions">' +
        '<a href="#action-log" class="meta-link mono" id="proof-link-change-id">' +
        escapeHtml(selected.changeId) +
        '</a>' +
        '<span class="meta-sep" aria-hidden="true">|</span>' +
        '<a href="#action-log" class="meta-link meta-link-secondary" id="proof-link-action-log">Action Log</a>' +
        '<a href="#git-bridge" class="meta-link meta-link-secondary" id="proof-link-git-bridge">Git Bridge</a>' +
        '</div>' +
        '</div>' +
        '<div class="kv-row">' +
        '<span class="kv-label">Signer device</span>' +
        '<div class="meta-inline-actions">' +
        '<span class="kv-val">' +
        escapeHtml(selected.signer) +
        '</span>' +
        '<span class="' +
        trustBadgeCls +
        '" id="proof-signer-trust-badge">' +
        trustBadgeText +
        '</span>' +
        '<button type="button" class="btn btn-sm" id="toggle-signer-trust-btn">' +
        trustBtnText +
        '</button>' +
        '</div>' +
        '</div>' +
        '<div class="kv-row">' +
        '<span class="kv-label">Local warrant scope</span>' +
        '<button type="button" class="meta-value-btn" id="proof-meta-scope-btn" title="Focus Warrant Scope Tester and highlight warrantScope">' +
        escapeHtml(selected.warrantScope) +
        '</button>' +
        '</div>' +
        '<div class="kv-row">' +
        '<span class="kv-label">Tree hash</span>' +
        '<button type="button" class="meta-value-btn" id="proof-meta-hash-btn" title="Highlight treeHash in Diagnostic Projection">' +
        escapeHtml(activeTreeHash) +
        '</button>' +
        '</div>';

      document.getElementById('proof-meta-file-btn').addEventListener('click', function () {
        state.proofHighlightKey = 'bundleId';
        renderProofChecks(selected, verification);
        renderProofDiagnosticJson(selected, verification);
        scrollHighlightedJsonIntoView();
      });

      document.getElementById('proof-link-change-id').addEventListener('click', function (e) {
        e.preventDefault();
        navigateToActionLogByChangeId(selected.changeId);
      });

      document.getElementById('proof-link-action-log').addEventListener('click', function (e) {
        e.preventDefault();
        navigateToActionLogByChangeId(selected.changeId);
      });

      document.getElementById('proof-link-git-bridge').addEventListener('click', function (e) {
        e.preventDefault();
        navigateToGitBridgeByChangeId(selected.changeId);
      });

      document.getElementById('toggle-signer-trust-btn').addEventListener('click', function () {
        var nextTrusted = !isSignerTrusted(selected.signer);
        state.trustedSigners[selected.signer] = nextTrusted;
        var cmd = nextTrusted
          ? '$ ord key trust ' + selected.signer
          : '$ ord key untrust ' + selected.signer;
        var out = nextTrusted
          ? 'Marked signer ' + selected.signer + ' as locally trusted in .ord/trust.'
          : 'Cleared local trust for signer ' + selected.signer + ' (subsequent verification will refuse).';
        appendCliLog(cmd, out);
        if (window.OrdLiveAnnouncer && typeof window.OrdLiveAnnouncer.announceStatus === 'function') {
          window.OrdLiveAnnouncer.announceStatus(out);
        }
        state.data.proofBundles.forEach(function (b) {
          if (b.signer === selected.signer) {
            state.proofDirty[b.bundleId] = true;
            delete state.resolverProofStatus[b.bundleId];
          }
        });
        var feedbackEl = document.getElementById('proof-verify-feedback');
        if (feedbackEl) {
          feedbackEl.textContent = out + ' Click Re-verify Offline to evaluate.';
        }
        renderOfflineProofs();
      });

      document.getElementById('proof-meta-scope-btn').addEventListener('click', function () {
        var input = document.getElementById('scope-path-input');
        if (input) {
          input.focus();
        }
        state.proofHighlightKey = 'warrantScope';
        renderProofChecks(selected, verification);
        renderProofDiagnosticJson(selected, verification);
        scrollHighlightedJsonIntoView();
      });

      document.getElementById('proof-meta-hash-btn').addEventListener('click', function () {
        state.proofHighlightKey = 'treeHash';
        renderProofChecks(selected, verification);
        renderProofDiagnosticJson(selected, verification);
        scrollHighlightedJsonIntoView();
      });
    });

    /* Sync Fault Simulator toggle chips */
    document.querySelectorAll('#proof-fault-simulator .fault-chip').forEach(function (chip) {
      var faultKey = chip.getAttribute('data-fault');
      var active = Boolean(faults[faultKey]);
      chip.classList.toggle('is-active', active);
      chip.setAttribute('aria-pressed', String(active));
    });

    /* Sync Warrant Scope Tester input & feedback */
    var scopeInput = document.getElementById('scope-path-input');
    if (scopeInput) {
      var desiredVal = state.proofScopeInputs[selected.bundleId] || '';
      if (scopeInput.value !== desiredVal) {
        scopeInput.value = desiredVal;
      }
      scopeInput.placeholder =
        'e.g. ' + ((selected.touchedPaths && selected.touchedPaths[0]) || selected.warrantScope);
      updateWarrantTesterFeedback(selected, false);
    }

    renderProofChecks(selected, verification);
    renderProofDiagnosticJson(selected, verification);
  }

  /* ── Action Log Rendering ─────────────────────────────────────────────── */

  function formatActionStreamAnnouncement(visibleCount) {
    if (visibleCount === 0) {
      return 'No action log events match the current filter.';
    }
    return 'Showing ' + visibleCount + ' action log event' + (visibleCount === 1 ? '' : 's') + '.';
  }

  function renderActionLogFilters() {
    var panel = document.getElementById('view-action-log');
    if (!panel) return;
    panel.querySelectorAll('.filter-pill').forEach(function (pill) {
      var active = pill.dataset.filter === state.actionLogFilter;
      pill.classList.toggle('is-active', active);
      pill.setAttribute('aria-pressed', String(active));
    });
    panel.querySelectorAll('.tree-node').forEach(function (nodeBtn) {
      var active = state.actionLogNode !== 'all' && nodeBtn.dataset.node === state.actionLogNode;
      nodeBtn.classList.toggle('is-active', active);
      nodeBtn.setAttribute('aria-pressed', String(active));
    });
  }

  function matchesActionLogFilters(entry) {
    var actor = entry.actor || entry.actorType || 'human';
    var node = entry.node || entry.delegationNode || 'root';
    var matchesActor = state.actionLogFilter === 'all' || actor === state.actionLogFilter;
    var matchesNode =
      state.actionLogNode === 'all' ||
      state.actionLogNode === 'root' ||
      node === state.actionLogNode;
    return matchesActor && matchesNode;
  }

  function renderActionLogStream() {
    var panel = document.getElementById('view-action-log');
    var cardsContainer = document.getElementById('action-cards');
    if (!panel || !cardsContainer) return 0;
    var streamCount = document.getElementById('stream-count');
    var emptyStream = document.getElementById('empty-stream');
    var entries = state.data.actionLog || [];
    var visibleIds = [];

    entries.forEach(function (entry) {
      if (matchesActionLogFilters(entry)) {
        visibleIds.push(entry.id);
      }
    });

    if (visibleIds.length > 0 && visibleIds.indexOf(state.actionLogSelectedId) === -1) {
      state.actionLogSelectedId = visibleIds[0];
      var selectedEntry = findActionLogEntryById(state.actionLogSelectedId);
      if (selectedEntry) {
        state.selectedOpId = selectedEntry.opId;
      }
      state.actionLogFileIndex = 0;
    }

    preserveFocus(cardsContainer, function () {
      cardsContainer.innerHTML = entries
        .map(function (entry) {
          var actor = entry.actor || entry.actorType || 'human';
          var node = entry.node || entry.delegationNode || 'root';
          var visible = matchesActionLogFilters(entry);
          var selected = entry.id === state.actionLogSelectedId;
          var isAgent = actor === 'agent';
          var isReverted = Boolean(entry.reverted);
          var badgeTitle = entry.title + (isReverted ? ' (Reverted)' : '');
          var kindBadgeCls =
            'card-kind-badge' +
            (isAgent ? ' card-kind-agent' : '') +
            (isReverted ? ' card-kind-reverted' : '');
          var badgeIdAttr = entry.id === '4091' ? ' id="card-4091-badge"' : '';

          var proofCtx = getProofContextForAction(entry);
          var proofBadgeHtml = '';
          if (proofCtx && proofCtx.verification && proofCtx.verification.verdict === 'refused') {
            proofBadgeHtml =
              '<span class="badge badge-refused badge-mono card-proof-badge">REFUSED</span>';
          } else if (
            proofCtx &&
            proofCtx.verification &&
            proofCtx.verification.verdict === 'incomplete'
          ) {
            proofBadgeHtml =
              '<span class="badge badge-incomplete badge-mono card-proof-badge">INCOMPLETE</span>';
          }

          var cardActionsHtml = '';
          if (entry.id === '4091') {
            cardActionsHtml =
              '<div class="card-actions">' +
              '<div class="card-actions-row">' +
              '<button class="al-btn-primary" id="preview-undo-btn" type="button" aria-expanded="' +
              String(state.actionLogDryRunOpen) +
              '" aria-controls="dry-run-panel">Preview Undo Run #8f2a</button>' +
              '<span class="warrant-tag">' +
              escapeHtml(entry.warrantTag || 'Warrant #w-92') +
              '</span>' +
              '</div>' +
              '<div class="dry-run-panel' +
              (state.actionLogDryRunOpen ? '' : ' is-hidden') +
              '" id="dry-run-panel" role="region" aria-label="Undo dry-run preview">' +
              '<div class="dry-run-header">' +
              '<span class="dry-run-status" id="dry-run-status">' +
              (isReverted ? 'Undo applied' : 'Dry-run ready') +
              '</span>' +
              '<span class="dry-run-impact">2 files restored, #4092 preserved</span>' +
              '</div>' +
              '<ul class="dry-run-files" aria-label="Planned file operations">' +
              '<li><span class="dry-run-op">revert</span><span>src/auth/token.rs</span></li>' +
              '<li><span class="dry-run-op">revert</span><span>src/auth/session.rs</span></li>' +
              '<li><span class="dry-run-op dry-run-op-keep">preserve</span><span>#4092 Human Checkpoint (untouched)</span></li>' +
              '</ul>' +
              '<div class="dry-run-controls">' +
              '<button class="btn-confirm" id="confirm-undo-btn" type="button"' +
              (isReverted ? ' disabled' : '') +
              '>' +
              (isReverted ? 'Undo Confirmed' : 'Confirm ord undo --run 8f2a') +
              '</button>' +
              '<button class="btn-ghost" id="cancel-undo-btn" type="button">Dismiss</button>' +
              '</div>' +
              '<div class="undo-feedback' +
              (isReverted ? '' : ' is-hidden') +
              '" id="undo-feedback">OK: Executed ord undo --run 8f2a (2 files restored, #4092 preserved)</div>' +
              '</div>' +
              '</div>';
          }

          return (
            '<article class="action-card' +
            (selected ? ' is-selected' : '') +
            (visible ? '' : ' is-hidden') +
            '" data-id="' +
            escapeHtml(entry.id) +
            '" data-op-id="' +
            escapeHtml(entry.opId) +
            '" data-actor="' +
            escapeHtml(actor) +
            '" data-node="' +
            escapeHtml(node) +
            '">' +
            '<button class="action-card-select" type="button" aria-pressed="' +
            String(selected) +
            '">' +
            '<span class="card-top">' +
            '<span class="card-badges">' +
            '<span class="card-id">#' +
            escapeHtml(entry.id) +
            '</span>' +
            '<span class="' +
            kindBadgeCls +
            '"' +
            badgeIdAttr +
            '>' +
            escapeHtml(badgeTitle) +
            '</span>' +
            '</span>' +
            '<span class="card-top-meta">' +
            proofBadgeHtml +
            '<span class="card-time tabular-nums">' +
            escapeHtml(entry.timeLabel || 'just now') +
            '</span>' +
            '</span>' +
            '</span>' +
            '<span class="card-summary' +
            (entry.summaryMuted ? ' card-summary-muted' : '') +
            '">' +
            (entry.summaryHtml || escapeHtml(entry.summary || entry.title)) +
            '</span>' +
            '</button>' +
            cardActionsHtml +
            '</article>'
          );
        })
        .join('');
    });

    if (streamCount) {
      streamCount.textContent =
        visibleIds.length + ' event' + (visibleIds.length === 1 ? '' : 's');
    }
    if (emptyStream) {
      if (visibleIds.length > 0 && emptyStream.contains(document.activeElement)) {
        moveFocusSafely(function () {
          return panel.querySelectorAll('.action-card:not(.is-hidden) .action-card-select');
        });
      }
      emptyStream.classList.toggle('is-hidden', visibleIds.length > 0);
    }

    return visibleIds.length;
  }

  function renderActionLogUndoPanel() {
    var previewUndoBtn = document.getElementById('preview-undo-btn');
    var dryRunPanel = document.getElementById('dry-run-panel');
    var dryRunStatus = document.getElementById('dry-run-status');
    var confirmUndoBtn = document.getElementById('confirm-undo-btn');
    var cancelUndoBtn = document.getElementById('cancel-undo-btn');
    var undoFeedback = document.getElementById('undo-feedback');
    var card4091Badge = document.getElementById('card-4091-badge');
    if (!previewUndoBtn || !dryRunPanel) return;

    var op4091 = findActionLogEntryById('4091');
    var undoConfirmed = Boolean(state.actionLogUndoConfirmed || (op4091 && op4091.reverted));

    if (!state.actionLogDryRunOpen && dryRunPanel.contains(document.activeElement)) {
      moveFocusSafely([previewUndoBtn]);
    }
    dryRunPanel.classList.toggle('is-hidden', !state.actionLogDryRunOpen);
    previewUndoBtn.setAttribute('aria-expanded', String(state.actionLogDryRunOpen));
    if (undoFeedback) {
      undoFeedback.classList.toggle('is-hidden', !undoConfirmed);
    }

    if (undoConfirmed) {
      if (dryRunStatus) dryRunStatus.textContent = 'Undo applied';
      if (confirmUndoBtn && document.activeElement === confirmUndoBtn) {
        moveFocusSafely([cancelUndoBtn, previewUndoBtn]);
      }
      if (confirmUndoBtn) {
        confirmUndoBtn.disabled = true;
        confirmUndoBtn.textContent = 'Undo Confirmed';
      }
      if (card4091Badge) {
        card4091Badge.textContent = 'Agent Run #8f2a (Reverted)';
        card4091Badge.classList.add('card-kind-reverted');
      }
    } else {
      if (dryRunStatus) dryRunStatus.textContent = 'Dry-run ready';
      if (confirmUndoBtn) {
        confirmUndoBtn.disabled = false;
        confirmUndoBtn.textContent = 'Confirm ord undo --run 8f2a';
      }
      if (card4091Badge) {
        card4091Badge.textContent = 'Agent Run #8f2a';
        card4091Badge.classList.remove('card-kind-reverted');
      }
    }
  }

  function renderActionLogInspector() {
    var panel = document.getElementById('view-action-log');
    var action = getSelectedActionLogEntry();
    if (!panel || !action) return;

    var titleSuffix = action.reverted ? ' (Reverted)' : '';
    var inspectorId = document.getElementById('inspector-action-id');
    var inspectorTitle = document.getElementById('inspector-action-title');
    var inspectorSubtitle = document.getElementById('inspector-action-subtitle');
    var tabBtnDiffs = document.getElementById('tab-btn-diffs');
    if (inspectorId) inspectorId.textContent = '#' + action.id;
    if (inspectorTitle) inspectorTitle.textContent = action.title + titleSuffix;
    if (inspectorSubtitle) inspectorSubtitle.textContent = action.subtitle;
    if (tabBtnDiffs) tabBtnDiffs.textContent = 'File Diffs (' + action.files.length + ')';

    var diffFileSwitcher = document.getElementById('diff-file-switcher');
    if (diffFileSwitcher) {
      preserveFocus(diffFileSwitcher, function () {
        diffFileSwitcher.innerHTML = '';
        action.files.forEach(function (file, idx) {
          var btn = document.createElement('button');
          btn.type = 'button';
          btn.className = 'diff-file-btn' + (idx === state.actionLogFileIndex ? ' is-active' : '');
          btn.dataset.filePath = file.path;
          btn.textContent = file.path;
          btn.setAttribute('aria-pressed', String(idx === state.actionLogFileIndex));
          btn.addEventListener('click', function () {
            state.actionLogFileIndex = idx;
            renderActionLogInspector();
          });
          diffFileSwitcher.appendChild(btn);
        });
      });
    }

    var activeFile = action.files[state.actionLogFileIndex] || action.files[0];
    var diffFilename = panel.querySelector('#diff-filename');
    var diffStats = panel.querySelector('#diff-stats');
    var diffLines = panel.querySelector('#diff-lines');
    if (diffFilename && activeFile) diffFilename.textContent = activeFile.path;
    if (diffStats && activeFile) diffStats.textContent = activeFile.stats;
    if (diffLines && activeFile) {
      diffLines.setAttribute('aria-label', 'File diff code for ' + activeFile.path);
      diffLines.innerHTML = '';
      activeFile.lines.forEach(function (line) {
        var row = document.createElement('div');
        row.className = 'diff-line diff-line-' + line.kind;

        var oldSpan = document.createElement('span');
        oldSpan.className = 'diff-ln';
        oldSpan.textContent = line.oldNo;

        var newSpan = document.createElement('span');
        newSpan.className = 'diff-ln';
        newSpan.textContent = line.newNo;

        var codeSpan = document.createElement('span');
        codeSpan.className = 'diff-code';
        codeSpan.textContent = line.code;

        row.append(oldSpan, newSpan, codeSpan);
        diffLines.appendChild(row);
      });
    }

    var proofCtx = getProofContextForAction(action);
    var liveVer = proofCtx ? proofCtx.verification : null;
    var liveBundle = proofCtx ? proofCtx.bundle : null;
    var pccHashText =
      (liveVer && liveVer.evaluatedTreeHash) || (action.proof && action.proof.pccHash) || '';
    var sigStatusText = (action.proof && action.proof.sigStatus) || 'Valid (Local Keyring)';
    var sigVerdict = 'accepted';
    if (liveVer && liveVer.verdict === 'refused') {
      sigVerdict = 'refused';
      var refusalCode =
        liveVer.firstRefusal && liveVer.firstRefusal.code
          ? liveVer.firstRefusal.code
          : 'PROOF_REFUSED';
      sigStatusText = liveVer.badgeText + ' · ' + refusalCode;
    } else if (liveVer && liveVer.verdict === 'incomplete') {
      sigVerdict = 'incomplete';
      sigStatusText = liveVer.badgeText + ' · MISSING_PARENT_OBJECT';
    }
    var proofCliCmd = liveBundle
      ? 'ord proof verify ' + liveBundle.filePath + ' --json'
      : action.proof.cliCmd;

    var setText = function (id, val) {
      var node = document.getElementById(id);
      if (node) node.textContent = val;
    };
    var applySigStatusStyle = function (id) {
      var node = document.getElementById(id);
      if (!node) return;
      node.textContent = sigStatusText;
      node.classList.toggle('text-cobalt', sigVerdict === 'accepted');
      node.classList.toggle('text-refused', sigVerdict === 'refused');
      node.classList.toggle('text-incomplete', sigVerdict === 'incomplete');
      var row = node.closest('.checklist-row');
      if (row) {
        row.classList.toggle('is-refused', sigVerdict === 'refused');
        row.classList.toggle('is-incomplete', sigVerdict === 'incomplete');
      }
    };

    setText('summary-pcc-hash', pccHashText);
    applySigStatusStyle('summary-sig-status');
    setText('summary-verified-at', action.proof.verifiedAt);
    setText('proof-title', 'Cryptographic Receipt (#' + action.id + ')');
    setText('proof-pcc-hash', pccHashText);
    applySigStatusStyle('proof-sig-status');
    setText('proof-verified-at', action.proof.verifiedAt);
    setText('proof-cli-cmd', proofCliCmd);
    setText('proof-root-hash', action.proof.rootHash);
    setText('proof-parent', action.proof.parent);
    setText('warrant-title', action.warrant.title);
    setText('warrant-desc', action.warrant.desc);
    setText('warrant-delegated-by', action.warrant.delegatedBy);
    setText('warrant-assignee', action.warrant.assignee);
    setText('warrant-paths', action.warrant.paths);
    setText('warrant-ttl', action.warrant.ttl);

    if (actionLogTablist) {
      actionLogTablist.sync(state.actionLogTab);
    }
    panel.querySelectorAll('.inspector-tab').forEach(function (tab) {
      var active = tab.dataset.tab === state.actionLogTab;
      tab.classList.toggle('is-active', active);
      tab.setAttribute('aria-selected', String(active));
      tab.setAttribute('tabindex', active ? '0' : '-1');
    });
    panel.querySelectorAll('.tab-panel').forEach(function (tabPanel) {
      tabPanel.classList.toggle('is-hidden', tabPanel.id !== 'tab-' + state.actionLogTab);
    });
  }

  function renderActionLog() {
    renderActionLogFilters();
    var visibleCount = renderActionLogStream();
    renderActionLogUndoPanel();
    renderActionLogInspector();
    return visibleCount;
  }

  /* ── View 5: Rehearsal Matrix Rendering ───────────────────────────────── */

  function pairKey(aId, bId) {
    return aId < bId ? aId + '|' + bId : bId + '|' + aId;
  }

  function buildRehearsalPairsPayload() {
    var reh = state.data.rehearsal;
    var active = reh.candidates.filter(function (c) {
      return c.availability === 'available' && c.selected;
    });
    var pairs = [];
    for (var i = 0; i < active.length; i++) {
      for (var j = i + 1; j < active.length; j++) {
        var key = pairKey(active[i].id, active[j].id);
        var entry = reh.pairMatrix[key] || {
          a: active[i].id,
          b: active[j].id,
          class: 'clean_disjoint',
          shared_paths: [],
          conflicts: [],
          error: null
        };
        pairs.push({
          a: i,
          b: j,
          pair_ids: [active[i].id, active[j].id],
          class: entry.class,
          shared_paths: entry.shared_paths,
          conflicts: entry.conflicts.map(function (c) {
            return { path: c.path, kind: c.kind };
          }),
          error: entry.error
        });
      }
    }
    return {
      schema: 'pqvcs/rehearsal/v1',
      stage: 'pairs',
      base: Object.assign({ name: reh.base }, reh.bases[reh.base] || reh.bases.main),
      complete: true,
      overlay_cap_mib: reh.overlayCapMib,
      overlay_used_mib: active.reduce(function (acc, c) {
        return acc + c.overlayMib;
      }, 0),
      candidates: active.map(function (c, idx) {
        return {
          index: idx,
          source: c.source,
          name: c.id + ' ' + c.name,
          head: c.head,
          availability: c.availability,
          state: 'rehearsed'
        };
      }),
      pairs: pairs
    };
  }

  function buildRehearsalInventoryPayload() {
    var reh = state.data.rehearsal;
    return {
      schema: 'pqvcs/rehearsal-inventory/v1',
      limit: 256,
      total: reh.candidates.length,
      truncated: false,
      omitted: 0,
      candidates: reh.candidates.map(function (c) {
        return {
          source: c.source,
          name: c.id + ' ' + c.name,
          head: c.head,
          base: reh.base,
          state: c.state,
          reason: c.reason,
          next_step: c.next_step
        };
      })
    };
  }

  function renderRehearsalMatrix() {
    var reh = state.data.rehearsal;
    var active = reh.candidates.filter(function (c) {
      return c.availability === 'available' && c.selected;
    });
    var usedMib = active.reduce(function (acc, c) {
      return acc + c.overlayMib;
    }, 0);

    document.getElementById('rehearsal-candidates-heading').textContent =
      'CANDIDATES \u00b7 ' + reh.candidates.length + ' local';
    document.getElementById('rehearsal-base-select').value = reh.base;
    document.getElementById('rehearsal-cap-summary').textContent =
      'Base: ' + reh.base + ' \u00b7 Cap: ' + usedMib + ' / ' + reh.overlayCapMib + ' MiB';
    document.getElementById('rehearsal-matrix-dims').textContent =
      active.length + ' \u00d7 ' + active.length + ' active';

    var listEl = document.getElementById('rehearsal-candidate-list');
    preserveFocus(listEl, function () {
      listEl.innerHTML = reh.candidates
        .map(function (c) {
          var isAvail = c.availability === 'available';
          var rowCls = 'candidate-row' + (isAvail && c.selected ? ' is-checked' : '') + (!isAvail ? ' is-disabled' : '');
          return (
            '<li class="' +
            rowCls +
            '">' +
            '<label class="candidate-label">' +
            '<input type="checkbox" data-rehearse-candidate="' +
            escapeHtml(c.id) +
            '"' +
            (c.selected ? ' checked' : '') +
            (!isAvail ? ' disabled' : '') +
            '>' +
            '<span>' +
            escapeHtml(c.id + ' ' + c.name) +
            '</span>' +
            '</label>' +
            '<span class="code-chip">(' +
            escapeHtml(c.state) +
            ')</span>' +
            '</li>'
          );
        })
        .join('');

      listEl.querySelectorAll('[data-rehearse-candidate]').forEach(function (cb) {
        cb.addEventListener('change', function () {
          var cid = cb.getAttribute('data-rehearse-candidate');
          var target = reh.candidates.find(function (item) {
            return item.id === cid;
          });
          if (!target || target.availability !== 'available') return;
          target.selected = cb.checked;
          var nextActive = reh.candidates.filter(function (item) {
            return item.availability === 'available' && item.selected;
          });
          if (nextActive.length >= 2) {
            state.rehearsalSelectedPair = pairKey(nextActive[0].id, nextActive[1].id);
          } else {
            state.rehearsalSelectedPair = '';
          }
          var cmd = '$ ord rehearse pairs --base ' + reh.base + ' --json';
          var jsonOut = cliEnvelope('rehearse pairs', buildRehearsalPairsPayload());
          state.rehearsalLastCmd = cmd;
          state.rehearsalLastJson = jsonOut;
          appendCliLog(cmd, jsonOut);
          var toggleAction = target.selected ? 'Included' : 'Excluded';
          var matrixSummary =
            nextActive.length >= 2
              ? nextActive.length + ' \u00d7 ' + nextActive.length + ' active matrix.'
              : 'Select at least two ready candidates to rehearse pairwise merges.';
          announceStatus(toggleAction + ' ' + target.id + ' (' + target.name + '); ' + matrixSummary);
          renderRehearsalMatrix();
        });
      });
    }, {
      getKey: function (el) {
        return el && el.getAttribute ? el.getAttribute('data-rehearse-candidate') : null;
      }
    });

    /* Matrix Table */
    var tableEl = document.getElementById('rehearsal-matrix-table');
    preserveFocus(tableEl, function () {
      var tableCaption =
        '<caption class="sr-only">Pairwise merge rehearsal compatibility matrix</caption>';
      if (active.length < 2) {
        tableEl.innerHTML =
          tableCaption +
          '<tbody><tr><td style="padding: 20px;" class="text-muted">Select at least two ready candidates to rehearse pairwise merges.</td></tr></tbody>';
      } else {
        var headRow =
          '<thead><tr><th scope="col">Pair</th>' +
          active
            .map(function (c) {
              return '<th scope="col">' + escapeHtml(c.id) + '</th>';
            })
            .join('') +
          '</tr></thead>';
        var bodyRows = active
          .map(function (rowCand) {
            var cells = active
              .map(function (colCand) {
                if (rowCand.id === colCand.id) {
                  return '<td class="matrix-cell-diag">\u2014</td>';
                }
                var k = pairKey(rowCand.id, colCand.id);
                var cellKey = rowCand.id + '|' + colCand.id;
                var pair = reh.pairMatrix[k] || {
                  class: 'clean_disjoint',
                  conflicts: [],
                  shared_paths: []
                };
                var isSel = state.rehearsalSelectedPair === k;
                var btnCls = 'matrix-cell-btn';
                var label = 'Clean';
                if (pair.class === 'conflict') {
                  btnCls += ' is-conflict';
                  label = 'Conflict (' + pair.conflicts.length + ')';
                } else if (pair.class === 'clean_overlap') {
                  btnCls += ' is-overlap';
                  label = 'Clean (overlap)';
                } else {
                  btnCls += ' is-clean';
                }
                if (isSel) {
                  btnCls += ' is-selected';
                }
                var pairAriaLabel =
                  'Rehearse pair ' + rowCand.id + ' and ' + colCand.id + ': ' + label;
                return (
                  '<td><button type="button" class="' +
                  btnCls +
                  '" data-rehearse-pair="' +
                  escapeHtml(k) +
                  '" data-rehearse-cell="' +
                  escapeHtml(cellKey) +
                  '" aria-label="' +
                  escapeHtml(pairAriaLabel) +
                  '" aria-pressed="' +
                  String(isSel) +
                  '">' +
                  escapeHtml(label) +
                  '</button></td>'
                );
              })
              .join('');
            return '<tr><th scope="row">' + escapeHtml(rowCand.id) + '</th>' + cells + '</tr>';
          })
          .join('');
        tableEl.innerHTML = tableCaption + headRow + '<tbody>' + bodyRows + '</tbody>';

        tableEl.querySelectorAll('[data-rehearse-pair]').forEach(function (btn) {
          btn.addEventListener('click', function () {
            state.rehearsalSelectedPair = btn.getAttribute('data-rehearse-pair');
            var parts = state.rehearsalSelectedPair.split('|');
            var cmd =
              '$ ord rehearse pairs --base ' +
              reh.base +
              ' --candidate ' +
              parts[0] +
              ' --candidate ' +
              parts[1] +
              ' --json';
            var jsonOut = cliEnvelope('rehearse pairs', buildRehearsalPairsPayload());
            state.rehearsalLastCmd = cmd;
            state.rehearsalLastJson = jsonOut;
            document.getElementById('rehearsal-feedback').textContent = '';
            appendCliLog(cmd, jsonOut);
            renderRehearsalMatrix();
          });
        });
      }
    });

    /* Right Pair Inspector */
    var inspectorTitle = document.getElementById('rehearsal-inspector-title');
    var inspectorBadge = document.getElementById('rehearsal-inspector-badge');
    var inspectorBody = document.getElementById('rehearsal-inspector-body');
    var selectedPair = reh.pairMatrix[state.rehearsalSelectedPair];
    if (!selectedPair && active.length >= 2) {
      state.rehearsalSelectedPair = pairKey(active[0].id, active[1].id);
      selectedPair = reh.pairMatrix[state.rehearsalSelectedPair];
    }

    if (!selectedPair) {
      inspectorTitle.textContent = 'PAIR INSPECTOR';
      inspectorBadge.textContent = 'no pair';
      inspectorBadge.className = 'badge';
      inspectorBody.innerHTML =
        '<div class="notice-bar">Select two ready candidates in the left rail to inspect pairwise merge conflicts.</div>';
    } else {
      inspectorTitle.textContent =
        'PAIR INSPECTOR \u00b7 ' + selectedPair.a + ' \u00d7 ' + selectedPair.b;
      if (selectedPair.class === 'conflict') {
        var c0 = selectedPair.conflicts[0];
        inspectorBadge.textContent = selectedPair.conflicts.length + ' conflict';
        inspectorBadge.className = 'badge badge-danger';
        inspectorBody.innerHTML =
          '<button type="button" class="affected-file-row affected-file-btn mb-2" data-rehearsal-open-file="' +
          escapeHtml(c0.path) +
          '" aria-label="Open ' +
          escapeHtml(c0.path) +
          ' line ' +
          escapeHtml(c0.line) +
          ' in Conflict Resolver">' +
          '<span class="mono" style="font-size: 12px; font-weight: 600;">' +
          escapeHtml(c0.path) +
          '</span>' +
          '<span class="mono text-muted" style="font-size: 11px;">line ' +
          escapeHtml(c0.line) +
          ' \u2192</span>' +
          '</button>' +
          '<div class="conflict-preview-box" tabindex="0" role="region" aria-label="Conflict preview">' +
          '<div class="conflict-marker-row">&lt;&lt;&lt;&lt;&lt;&lt;&lt; ' +
          escapeHtml(c0.leftLabel) +
          '</div>' +
          '<div class="conflict-del-row">' +
          escapeHtml(c0.leftCode) +
          '</div>' +
          '<div class="conflict-marker-row">=======</div>' +
          '<div class="conflict-add-row">' +
          escapeHtml(c0.rightCode) +
          '</div>' +
          '<div class="conflict-marker-row">&gt;&gt;&gt;&gt;&gt;&gt;&gt; ' +
          escapeHtml(c0.rightLabel) +
          '</div>' +
          '</div>';
      } else if (selectedPair.class === 'clean_overlap') {
        inspectorBadge.textContent = 'clean overlap';
        inspectorBadge.className = 'badge badge-accent';
        inspectorBody.innerHTML =
          '<div class="notice-bar mb-2">Same file touched without conflicting hunks.</div>' +
          selectedPair.shared_paths
            .map(function (p) {
              return (
                '<button type="button" class="affected-file-row affected-file-btn" data-rehearsal-open-file="' +
                escapeHtml(p) +
                '" aria-label="Inspect ' +
                escapeHtml(p) +
                ' in Conflict Resolver">' +
                '<span class="mono" style="font-size: 12px;">' +
                escapeHtml(p) +
                '</span><span class="badge badge-ok">clean \u2192</span></button>'
              );
            })
            .join('');
      } else {
        inspectorBadge.textContent = 'clean disjoint';
        inspectorBadge.className = 'badge badge-ok';
        inspectorBody.innerHTML =
          '<div class="notice-bar">Disjoint file sets; merges cleanly onto <code class="mono">' +
          escapeHtml(reh.base) +
          '</code> with zero conflicts.</div>';
      }

      inspectorBody.querySelectorAll('[data-rehearsal-open-file]').forEach(function (btn) {
        btn.addEventListener('click', function () {
          var filePath = btn.getAttribute('data-rehearsal-open-file');
          state.selectedConflictId = conflictIdForPath(filePath);
          var cmd =
            '$ ord rehearse pairs --base ' +
            reh.base +
            ' --candidate ' +
            selectedPair.a +
            ' --candidate ' +
            selectedPair.b +
            ' --json';
          var jsonOut = cliEnvelope('rehearse pairs', buildRehearsalPairsPayload());
          state.rehearsalLastCmd = cmd;
          state.rehearsalLastJson = jsonOut;
          appendCliLog(cmd, jsonOut);
          announceStatus('Opened ' + filePath + ' in Conflict Resolver.');
          renderConflictResolver();
          switchView('conflict-resolver');
        });
      });
    }

    var capBudgets = [32, 64, 128];
    var capIdx = capBudgets.indexOf(reh.overlayCapMib);
    if (capIdx === -1) capIdx = 1;
    var overlayStatsEl = document.getElementById('rehearsal-overlay-stats');
    preserveFocus(overlayStatsEl, function () {
      overlayStatsEl.innerHTML =
        '<div class="kv-row kv-row-control">' +
        '<label class="kv-label" for="rehearsal-inspector-base-select">Base revision</label>' +
        '<select id="rehearsal-inspector-base-select" class="compact-select" aria-label="Base revision">' +
        '<option value="main"' +
        (reh.base === 'main' ? ' selected' : '') +
        '>main</option>' +
        '<option value="release/1.4"' +
        (reh.base === 'release/1.4' ? ' selected' : '') +
        '>release/1.4</option>' +
        '</select>' +
        '</div>' +
        '<div class="kv-row kv-row-control">' +
        '<span class="kv-label">Overlay cap usage</span>' +
        '<div class="kv-control-group">' +
        '<span class="kv-val">' +
        usedMib +
        ' / ' +
        reh.overlayCapMib +
        ' MiB</span>' +
        '<div class="inline-stepper">' +
        '<button type="button" class="stepper-btn" data-cap-step="-1" aria-label="Decrease overlay cap budget"' +
        (capIdx <= 0 ? ' disabled' : '') +
        '>-</button>' +
        '<button type="button" class="stepper-btn" data-cap-step="1" aria-label="Increase overlay cap budget"' +
        (capIdx >= capBudgets.length - 1 ? ' disabled' : '') +
        '>+</button>' +
        '</div>' +
        '</div>' +
        '</div>' +
        '<div class="kv-row kv-row-control">' +
        '<span class="kv-label">Mutations written</span>' +
        '<button type="button" class="inline-link-btn" id="rehearsal-view-audit-log-btn">0 (read-only) \u00b7 View log</button>' +
        '</div>';

      var inspBaseSel = document.getElementById('rehearsal-inspector-base-select');
      if (inspBaseSel) {
        inspBaseSel.addEventListener('change', function (e) {
          reh.base = e.target.value;
          var cmd = '$ ord rehearse pairs --base ' + reh.base + ' --json';
          var payload = buildRehearsalPairsPayload();
          var jsonOut = cliEnvelope('rehearse pairs', payload);
          state.rehearsalLastCmd = cmd;
          state.rehearsalLastJson = jsonOut;
          document.getElementById('rehearsal-feedback').textContent =
            'Base revision updated to ' + reh.base + '.';
          appendCliLog(cmd, jsonOut);
          announceStatus('Rehearsal base set to ' + reh.base + '.');
          renderRehearsalMatrix();
        });
      }

      overlayStatsEl.querySelectorAll('[data-cap-step]').forEach(function (stepBtn) {
        stepBtn.addEventListener('click', function () {
          var delta = parseInt(stepBtn.getAttribute('data-cap-step'), 10);
          var nextIdx = Math.max(0, Math.min(capBudgets.length - 1, capIdx + delta));
          if (nextIdx === capIdx) return;
          reh.overlayCapMib = capBudgets[nextIdx];
          var cmd = '$ ord rehearse pairs --base ' + reh.base + ' --json';
          var jsonOut = cliEnvelope('rehearse pairs', buildRehearsalPairsPayload());
          state.rehearsalLastCmd = cmd;
          state.rehearsalLastJson = jsonOut;
          var capMsg = 'Overlay cap budget set to ' + reh.overlayCapMib + ' MiB.';
          document.getElementById('rehearsal-feedback').textContent = capMsg;
          appendCliLog(cmd, jsonOut);
          announceStatus(capMsg);
          renderRehearsalMatrix();
        });
      });

      var auditLogBtn = document.getElementById('rehearsal-view-audit-log-btn');
      if (auditLogBtn) {
        auditLogBtn.addEventListener('click', function () {
          appendCliLog(
            '$ ord op log --json',
            cliEnvelope('op log', {
              mutations_written: 0,
              read_only: true,
              recent_ops: state.data.opDiffEvolog.operations.length
            })
          );
          announceStatus('Opened Action Log (0 rehearsal mutations written).');
          switchView('action-log');
        });
      }
    }, {
      getKey: function (el) {
        if (!el || !el.getAttribute) return null;
        return el.id || el.getAttribute('data-cap-step');
      }
    });

    if (!state.rehearsalLastJson) {
      state.rehearsalLastJson = cliEnvelope('rehearse pairs', buildRehearsalPairsPayload());
    }
    document.getElementById('rehearsal-cli-cmd').textContent = state.rehearsalLastCmd;
    var jsonPreEl = document.getElementById('rehearsal-cli-json');
    var toggleJsonBtn = document.getElementById('rehearsal-toggle-json-btn');
    if (jsonPreEl) {
      jsonPreEl.textContent = formatCliJson(state.rehearsalLastJson);
      jsonPreEl.classList.toggle('is-collapsed', !state.rehearsalJsonExpanded);
    }
    if (toggleJsonBtn) {
      toggleJsonBtn.setAttribute('aria-expanded', state.rehearsalJsonExpanded ? 'true' : 'false');
      toggleJsonBtn.textContent = state.rehearsalJsonExpanded ? 'Collapse JSON' : 'Expand JSON';
    }
  }

  /* ── View 6: Agent Guardrails Rendering ───────────────────────────────── */

  function runStatusBadgeClass(status) {
    if (status === 'active') return 'badge badge-accent';
    if (status === 'ended') return 'badge badge-ok';
    if (status === 'dead') return 'badge badge-danger';
    return 'badge badge-warn';
  }

  function renderAgentGuardrails() {
    var ag = state.data.agentGuardrails;
    var filtered =
      state.agentStatusFilter === 'all'
        ? ag.runs
        : ag.runs.filter(function (r) {
            return r.status === state.agentStatusFilter;
          });

    var agentFilterBtns = document.querySelectorAll('#agent-status-filters .status-chip-btn');
    if (window.OrdAriaState && typeof window.OrdAriaState.syncPressedGroup === 'function') {
      window.OrdAriaState.syncPressedGroup(
        agentFilterBtns,
        function (btn) {
          return btn.getAttribute('data-run-status') === state.agentStatusFilter;
        },
        { activeClass: 'is-active' }
      );
    } else {
      agentFilterBtns.forEach(function (btn) {
        var isActive = btn.getAttribute('data-run-status') === state.agentStatusFilter;
        btn.classList.toggle('is-active', isActive);
        btn.setAttribute('aria-pressed', isActive ? 'true' : 'false');
      });
    }

    document.getElementById('agent-run-count').textContent =
      filtered.length + (filtered.length === 1 ? ' run' : ' runs');

    var selected =
      filtered.find(function (r) {
        return r.prefix === state.selectedAgentRun;
      }) || filtered[0] || ag.runs[0];
    if (selected) {
      state.selectedAgentRun = selected.prefix;
    }

    var listEl = document.getElementById('agent-run-list');
    preserveFocus(listEl, function () {
      listEl.innerHTML = filtered
        .map(function (r) {
          var isSel = selected && r.prefix === selected.prefix;
          return (
            '<li><button type="button" class="queue-item-btn' +
            (isSel ? ' is-selected' : '') +
            '" data-agent-run="' +
            escapeHtml(r.prefix) +
            '">' +
            '<div class="queue-meta">' +
            '<span class="queue-path">' +
            escapeHtml(r.prefix) +
            '</span>' +
            '<span class="' +
            runStatusBadgeClass(r.status) +
            '">' +
            escapeHtml(r.status) +
            '</span>' +
            '</div>' +
            '<div class="queue-meta">' +
            '<span class="mono text-muted">' +
            escapeHtml(r.workload) +
            '</span>' +
            '<span class="mono text-muted">' +
            r.ops +
            ' ops</span>' +
            '</div>' +
            '</button></li>'
          );
        })
        .join('');

      var agentRunBtns = listEl.querySelectorAll('[data-agent-run]');
      if (window.OrdAriaState && typeof window.OrdAriaState.syncCurrentGroup === 'function') {
        window.OrdAriaState.syncCurrentGroup(
          agentRunBtns,
          function (btn) {
            return selected && btn.getAttribute('data-agent-run') === selected.prefix;
          },
          { activeClass: 'is-selected', token: 'true' }
        );
      } else {
        agentRunBtns.forEach(function (btn) {
          var isSel = Boolean(selected && btn.getAttribute('data-agent-run') === selected.prefix);
          btn.classList.toggle('is-selected', isSel);
          if (isSel) {
            btn.setAttribute('aria-current', 'true');
          } else {
            btn.removeAttribute('aria-current');
          }
        });
      }

      agentRunBtns.forEach(function (btn) {
        btn.addEventListener('click', function () {
          state.selectedAgentRun = btn.getAttribute('data-agent-run');
          var run = ag.runs.find(function (item) {
            return item.prefix === state.selectedAgentRun;
          });
          document.getElementById('agent-action-feedback').textContent = '';
          if (run) {
            appendCliLog(
              '$ ord agent show ' + run.prefix + ' --stat --json',
              cliEnvelope('agent show', {
                run_id: run.run_id,
                workload: run.workload,
                status: run.status,
                ops: run.ops,
                files: run.files
              })
            );
          }
          renderAgentGuardrails();
        });
      });
    });

    if (selected) {
      document.getElementById('agent-detail-heading').textContent =
        selected.prefix + ' \u00b7 ' + selected.workload;
      var statusBadge = document.getElementById('agent-detail-status');
      statusBadge.textContent = selected.status;
      statusBadge.className = runStatusBadgeClass(selected.status);

      var runIdRevealed = Boolean(state.revealedFields['agent-run-id']);
      var msgRevealed = Boolean(state.revealedFields['agent-message']);
      var agentMetaEl = document.getElementById('agent-detail-meta');
      preserveFocus(agentMetaEl, function () {
        agentMetaEl.innerHTML =
          '<div class="kv-row kv-row-control">' +
          '<span class="kv-label">Run ID</span>' +
          '<button type="button" class="inline-copy-btn' +
          (runIdRevealed ? ' is-revealed' : '') +
          '" data-copy-reveal="agent-run-id" aria-expanded="' +
          String(runIdRevealed) +
          '" title="Click to copy and reveal full Run ID">' +
          escapeHtml(runIdRevealed ? selected.run_id : selected.run_id.slice(0, 16) + '...') +
          ' \u00b7 Copy</button>' +
          '</div>' +
          '<div class="kv-row kv-row-control">' +
          '<span class="kv-label">Message</span>' +
          '<button type="button" class="inline-copy-btn' +
          (msgRevealed ? ' is-revealed' : '') +
          '" data-copy-reveal="agent-message" aria-expanded="' +
          String(msgRevealed) +
          '" title="Click to copy run message">' +
          escapeHtml(
            msgRevealed || selected.message.length <= 36
              ? selected.message
              : selected.message.slice(0, 36) + '...'
          ) +
          ' \u00b7 Copy</button>' +
          '</div>' +
          '<div class="kv-row kv-row-control">' +
          '<span class="kv-label">Scope</span>' +
          '<div class="kv-control-group">' +
          selected.scope
            .map(function (glob) {
              var isOn = state.agentScopeFilter === glob;
              return (
                '<button type="button" class="scope-chip-btn' +
                (isOn ? ' is-active' : '') +
                '" data-agent-scope-filter="' +
                escapeHtml(glob) +
                '" aria-pressed="' +
                String(isOn) +
                '">' +
                escapeHtml(glob) +
                '</button>'
              );
            })
            .join('') +
          '</div>' +
          '</div>';

        agentMetaEl.querySelectorAll('[data-copy-reveal]').forEach(function (btn) {
          btn.addEventListener('click', function () {
            var key = btn.getAttribute('data-copy-reveal');
            state.revealedFields[key] = !state.revealedFields[key];
            var val = key === 'agent-run-id' ? selected.run_id : selected.message;
            var lbl = key === 'agent-run-id' ? 'Run ID' : 'run message';
            copyValueText(lbl, val, document.getElementById('agent-action-feedback'));
            appendCliLog(
              '$ ord agent show ' + selected.prefix + ' --stat --json',
              cliEnvelope('agent show', { run_id: selected.run_id, message: selected.message })
            );
            renderAgentGuardrails();
          });
        });

        agentMetaEl.querySelectorAll('[data-agent-scope-filter]').forEach(function (btn) {
          btn.addEventListener('click', function () {
            var glob = btn.getAttribute('data-agent-scope-filter');
            state.agentScopeFilter = state.agentScopeFilter === glob ? '' : glob;
            var msg = state.agentScopeFilter
              ? 'Filtered run files to scope ' + state.agentScopeFilter + '.'
              : 'Cleared scope glob filter.';
            document.getElementById('agent-action-feedback').textContent = msg;
            appendCliLog(
              '$ ord agent diff ' + selected.prefix + ' --stat --json',
              cliEnvelope('agent diff', {
                run_id: selected.run_id,
                scope_filter: state.agentScopeFilter || 'all'
              })
            );
            announceStatus(msg);
            renderAgentGuardrails();
          });
        });
      }, {
        getKey: function (el) {
          if (!el || !el.getAttribute) return null;
          return el.getAttribute('data-copy-reveal') || el.getAttribute('data-agent-scope-filter');
        }
      });

      var isDiff = state.agentPaneMode === 'diff';
      var agentDiffBtn = document.getElementById('agent-mode-diff-btn');
      var agentStatBtn = document.getElementById('agent-mode-stat-btn');
      if (window.OrdAriaState && typeof window.OrdAriaState.syncPressedGroup === 'function') {
        window.OrdAriaState.syncPressedGroup(
          [agentDiffBtn, agentStatBtn],
          isDiff ? agentDiffBtn : agentStatBtn,
          { activeClassName: 'btn btn-sm btn-primary', inactiveClassName: 'btn btn-sm' }
        );
      } else {
        agentDiffBtn.className = isDiff ? 'btn btn-sm btn-primary' : 'btn btn-sm';
        agentDiffBtn.setAttribute('aria-pressed', isDiff ? 'true' : 'false');
        agentStatBtn.className = !isDiff ? 'btn btn-sm btn-primary' : 'btn btn-sm';
        agentStatBtn.setAttribute('aria-pressed', !isDiff ? 'true' : 'false');
      }
      document.getElementById('agent-pane-label').textContent =
        (isDiff ? 'UNIFIED DIFF' : 'FILE STAT') +
        (state.agentScopeFilter ? ' \u00b7 ' + state.agentScopeFilter : '');
      document.getElementById('agent-pane-cmd').textContent = isDiff
        ? 'ord agent diff ' + selected.prefix + ' --json'
        : 'ord agent diff ' + selected.prefix + ' --stat --json';

      var filteredFiles = state.agentScopeFilter
        ? selected.files.filter(function (f) {
            return globMatchesPath(state.agentScopeFilter, f.path);
          })
        : selected.files;

      var bodyEl = document.getElementById('agent-pane-body');
      if (isDiff) {
        bodyEl.innerHTML =
          '<div class="unified-diff-box" tabindex="0" role="region" aria-label="Agent run unified diff">' +
          selected.diff
            .map(function (line) {
              var cls = 'udiff-line';
              if (line.type === 'meta') cls += ' udiff-meta';
              else if (line.type === 'hunk') cls += ' udiff-hunk';
              else if (line.type === 'add') cls += ' udiff-add';
              else if (line.type === 'del') cls += ' udiff-del';
              return '<div class="' + cls + '">' + escapeHtml(line.text) + '</div>';
            })
            .join('') +
          '</div>';
      } else if (filteredFiles.length === 0) {
        bodyEl.innerHTML =
          '<div class="notice-bar">No files in this run match scope <code class="mono">' +
          escapeHtml(state.agentScopeFilter) +
          '</code>.</div>';
      } else {
        bodyEl.innerHTML = filteredFiles
          .map(function (f) {
            return (
              '<button type="button" class="affected-file-row affected-file-btn" data-agent-stat-file="' +
              escapeHtml(f.path) +
              '">' +
              '<span class="mono" style="font-size: 12px;">' +
              escapeHtml(f.path) +
              '</span>' +
              '<span class="mono text-muted" style="font-size: 11px;">' +
              escapeHtml(f.kind + ' (+' + f.added + ' -' + f.removed + ')') +
              ' \u2192</span>' +
              '</button>'
            );
          })
          .join('');
        bodyEl.querySelectorAll('[data-agent-stat-file]').forEach(function (btn) {
          btn.addEventListener('click', function () {
            var filePath = btn.getAttribute('data-agent-stat-file');
            state.agentPaneMode = 'diff';
            appendCliLog(
              '$ ord agent diff ' + selected.prefix + ' --json',
              cliEnvelope('agent diff', { run_id: selected.run_id, focus_path: filePath })
            );
            announceStatus('Viewing Unified Diff for ' + filePath + '.');
            renderAgentGuardrails();
          });
        });
      }

      var closeBtn = document.getElementById('agent-close-dead-btn');
      var shouldDisableClose = selected.status !== 'dead';
      if (shouldDisableClose && closeBtn && document.activeElement === closeBtn) {
        moveFocusSafely([
          '#agent-run-list [data-agent-run].is-selected',
          '#agent-profile-select'
        ]);
      }
      closeBtn.disabled = shouldDisableClose;
      closeBtn.textContent =
        selected.status === 'dead'
          ? 'Close Dead Run (ord agent close ' + selected.prefix + ')'
          : 'Run "' + selected.prefix + '" is ' + selected.status + ' (close dead only)';
    }

    /* Layered Policy Inspector */
    var policy = ag.policies[state.selectedAgentProfile] || ag.policies.default;
    document.getElementById('agent-profile-select').value = state.selectedAgentProfile;
    var ttlSteps = [2, 4, 8, 24];
    var ttlIdx = ttlSteps.indexOf(policy.hours);
    if (ttlIdx === -1) ttlIdx = 2;
    var workloadOpts = ['coder', 'auth-bot', 'lint-fix', 'test-gen'];
    if (workloadOpts.indexOf(policy.name) === -1) workloadOpts.unshift(policy.name);

    var policyMetaEl = document.getElementById('agent-policy-meta');
    preserveFocus(policyMetaEl, function () {
      policyMetaEl.innerHTML =
        '<div class="kv-row kv-row-control">' +
        '<label class="kv-label" for="agent-workload-select">Workload name</label>' +
        '<div class="kv-control-group">' +
        '<select id="agent-workload-select" class="compact-select" aria-label="Workload name">' +
        workloadOpts
          .map(function (w) {
            return (
              '<option value="' +
              escapeHtml(w) +
              '"' +
              (policy.name === w ? ' selected' : '') +
              '>' +
              escapeHtml(w) +
              '</option>'
            );
          })
          .join('') +
        '</select>' +
        '<span class="code-chip">' +
        escapeHtml(policy.name_source) +
        '</span>' +
        '</div>' +
        '</div>' +
        '<div class="kv-row kv-row-control">' +
        '<span class="kv-label">Delegation TTL</span>' +
        '<div class="kv-control-group">' +
        '<span class="kv-val">' +
        policy.hours +
        'h</span>' +
        '<div class="inline-stepper">' +
        '<button type="button" class="stepper-btn" data-ttl-step="-1" aria-label="Decrease delegation TTL"' +
        (ttlIdx <= 0 ? ' disabled' : '') +
        '>-</button>' +
        '<button type="button" class="stepper-btn" data-ttl-step="1" aria-label="Increase delegation TTL"' +
        (ttlIdx >= ttlSteps.length - 1 ? ' disabled' : '') +
        '>+</button>' +
        '</div>' +
        '<span class="code-chip">' +
        escapeHtml(policy.hours_source) +
        '</span>' +
        '</div>' +
        '</div>' +
        '<div class="kv-row kv-row-control">' +
        '<span class="kv-label">Allowed scope</span>' +
        '<div class="kv-control-group">' +
        policy.scope
          .map(function (glob) {
            var isOn = state.agentScopeFilter === glob;
            return (
              '<button type="button" class="scope-chip-btn' +
              (isOn ? ' is-active' : '') +
              '" data-policy-scope-filter="' +
              escapeHtml(glob) +
              '" aria-pressed="' +
              String(isOn) +
              '">' +
              escapeHtml(glob) +
              '</button>'
            );
          })
          .join('') +
        '</div>' +
        '</div>';

      var workloadSel = document.getElementById('agent-workload-select');
      if (workloadSel) {
        workloadSel.addEventListener('change', function (e) {
          policy.name = e.target.value;
          policy.name_source = 'local';
          var flag =
            state.selectedAgentProfile === 'default' ? '' : ' --profile ' + state.selectedAgentProfile;
          appendCliLog('$ ord agent policy' + flag + ' --json', cliEnvelope('agent policy', policy));
          var msg = 'Switched workload name to ' + policy.name + '.';
          document.getElementById('agent-action-feedback').textContent = msg;
          announceStatus(msg);
          renderAgentGuardrails();
        });
      }

      policyMetaEl.querySelectorAll('[data-ttl-step]').forEach(function (stepBtn) {
        stepBtn.addEventListener('click', function () {
          var delta = parseInt(stepBtn.getAttribute('data-ttl-step'), 10);
          var nextIdx = Math.max(0, Math.min(ttlSteps.length - 1, ttlIdx + delta));
          if (nextIdx === ttlIdx) return;
          policy.hours = ttlSteps[nextIdx];
          policy.hours_source = 'local';
          var flag =
            state.selectedAgentProfile === 'default' ? '' : ' --profile ' + state.selectedAgentProfile;
          appendCliLog('$ ord agent policy' + flag + ' --json', cliEnvelope('agent policy', policy));
          var msg = 'Set delegation TTL to ' + policy.hours + 'h.';
          document.getElementById('agent-action-feedback').textContent = msg;
          announceStatus(msg);
          renderAgentGuardrails();
        });
      });

      policyMetaEl.querySelectorAll('[data-policy-scope-filter]').forEach(function (btn) {
        btn.addEventListener('click', function () {
          var glob = btn.getAttribute('data-policy-scope-filter');
          state.agentScopeFilter = state.agentScopeFilter === glob ? '' : glob;
          var flag =
            state.selectedAgentProfile === 'default' ? '' : ' --profile ' + state.selectedAgentProfile;
          appendCliLog(
            '$ ord agent policy' + flag + ' --json',
            cliEnvelope('agent policy', { scope_filter: state.agentScopeFilter || 'all', policy: policy })
          );
          var msg = state.agentScopeFilter
            ? 'Filtered run files by policy scope ' + state.agentScopeFilter + '.'
            : 'Cleared policy scope filter.';
          document.getElementById('agent-action-feedback').textContent = msg;
          announceStatus(msg);
          renderAgentGuardrails();
        });
      });
    }, {
      getKey: function (el) {
        if (!el || !el.getAttribute) return null;
        return el.id || el.getAttribute('data-ttl-step') || el.getAttribute('data-policy-scope-filter');
      }
    });

    var deniesEl = document.getElementById('agent-policy-denies');
    preserveFocus(deniesEl, function () {
      deniesEl.innerHTML = policy.deny_rules
        .map(function (rule, idx) {
          var isEnabled = rule.enabled !== false;
          var hits =
            isEnabled && selected
              ? selected.files.filter(function (f) {
                  return globMatchesPath(rule.pattern, f.path);
                }).length
              : 0;
          var statusBadge = !isEnabled
            ? '<span class="badge badge-warn">off</span>'
            : hits > 0
              ? '<span class="badge badge-danger">' + hits + ' hit</span>'
              : '<span class="badge badge-ok">on \u00b7 0 hits</span>';
          return (
            '<button type="button" class="affected-file-row affected-file-btn deny-rule-btn' +
            (isEnabled ? '' : ' is-disabled-rule') +
            '" data-deny-rule-idx="' +
            idx +
            '" aria-pressed="' +
            String(isEnabled) +
            '">' +
            '<span class="mono" style="font-size: 12px;">' +
            escapeHtml(rule.pattern) +
            '</span>' +
            '<span class="kv-control-group">' +
            '<span class="code-chip">' +
            escapeHtml(rule.source) +
            '</span>' +
            statusBadge +
            '</span>' +
            '</button>'
          );
        })
        .join('');

      deniesEl.querySelectorAll('[data-deny-rule-idx]').forEach(function (btn) {
        btn.addEventListener('click', function () {
          var idx = parseInt(btn.getAttribute('data-deny-rule-idx'), 10);
          var rule = policy.deny_rules[idx];
          if (!rule) return;
          rule.enabled = rule.enabled === false;
          var activeBlocked = selected
            ? selected.files.filter(function (f) {
                return policy.deny_rules.some(function (r) {
                  return r.enabled !== false && globMatchesPath(r.pattern, f.path);
                });
              }).length
            : 0;
          var flag =
            state.selectedAgentProfile === 'default' ? '' : ' --profile ' + state.selectedAgentProfile;
          appendCliLog(
            '$ ord agent policy' + flag + ' --json',
            cliEnvelope('agent policy', {
              toggled_rule: rule.pattern,
              enabled: rule.enabled,
              blocked_files: activeBlocked
            })
          );
          var msg =
            (rule.enabled ? 'Enabled' : 'Disabled') +
            ' deny rule ' +
            rule.pattern +
            ' (' +
            activeBlocked +
            ' matching files in ' +
            (selected ? selected.prefix : 'run') +
            ').';
          document.getElementById('agent-action-feedback').textContent = msg;
          announceStatus(msg);
          renderAgentGuardrails();
        });
      });
    }, {
      getKey: function (el) {
        return el && el.getAttribute ? el.getAttribute('data-deny-rule-idx') : null;
      }
    });
  }

  /* ── View 7: Op Diff & Evolog Rendering ───────────────────────────────── */

  function renderOpDiffEvolog() {
    var data = state.data.opDiffEvolog;
    var visibleOps = state.opDiffBranchFilter
      ? data.operations.filter(function (op) {
          var hay = (op.description + ' ' + op.op_type + ' ' + op.working_copy).toLowerCase();
          return (
            hay.indexOf(state.opDiffBranchFilter.toLowerCase()) !== -1 ||
            (state.opDiffBranchFilter === 'main' && op.op_type !== 'undo')
          );
        })
      : data.operations;
    if (visibleOps.length === 0) visibleOps = data.operations;

    var opList = document.getElementById('opdiff-op-list');
    preserveFocus(opList, function () {
      opList.innerHTML = visibleOps
        .map(function (op) {
          var isSel = op.op_id === state.selectedOpLogId;
          return (
            '<li><button type="button" class="queue-item-btn' +
            (isSel ? ' is-selected' : '') +
            '" data-oplog-id="' +
            escapeHtml(op.op_id) +
            '">' +
            '<div class="queue-meta">' +
            '<span class="queue-path">' +
            escapeHtml(op.op_id) +
            '</span>' +
            '<span class="code-chip">' +
            escapeHtml(op.op_type) +
            '</span>' +
            '</div>' +
            '<div class="queue-meta">' +
            '<span class="mono text-muted">' +
            escapeHtml(op.working_copy) +
            '</span>' +
            '<span class="mono text-muted">' +
            escapeHtml(op.signer) +
            '</span>' +
            '</div>' +
            '</button></li>'
          );
        })
        .join('');

      var opLogBtns = opList.querySelectorAll('[data-oplog-id]');
      if (window.OrdAriaState && typeof window.OrdAriaState.syncCurrentGroup === 'function') {
        window.OrdAriaState.syncCurrentGroup(
          opLogBtns,
          function (btn) {
            return btn.getAttribute('data-oplog-id') === state.selectedOpLogId;
          },
          { activeClass: 'is-selected', token: 'true' }
        );
      } else {
        opLogBtns.forEach(function (btn) {
          var isSel = btn.getAttribute('data-oplog-id') === state.selectedOpLogId;
          btn.classList.toggle('is-selected', isSel);
          if (isSel) {
            btn.setAttribute('aria-current', 'true');
          } else {
            btn.removeAttribute('aria-current');
          }
        });
      }

      opLogBtns.forEach(function (btn) {
        btn.addEventListener('click', function () {
          state.selectedOpLogId = btn.getAttribute('data-oplog-id');
          var op = data.operations.find(function (item) {
            return item.op_id === state.selectedOpLogId;
          });
          if (op) {
            appendCliLog(
              '$ ord op show ' + op.op_id + ' --stat --json',
              cliEnvelope('op show', op)
            );
          }
          renderOpDiffEvolog();
        });
      });
    });

    /* Center Op Diff */
    var diff = data.diffs[state.selectedOpDiffRange] || data.diffs['op_91f1d0..op_91f4c2'];
    var displayFrom = state.opDiffReversed ? diff.to : diff.from;
    var displayTo = state.opDiffReversed ? diff.from : diff.to;
    var displayBeforeWc = state.opDiffReversed ? diff.after_wc : diff.before_wc;
    var displayAfterWc = state.opDiffReversed ? diff.before_wc : diff.after_wc;
    document.getElementById('opdiff-range-select').value = state.selectedOpDiffRange;

    var summaryMetaEl = document.getElementById('opdiff-summary-meta');
    preserveFocus(summaryMetaEl, function () {
      summaryMetaEl.innerHTML =
        '<div class="kv-row kv-row-control">' +
        '<span class="kv-label">From -> To</span>' +
        '<div class="kv-control-group">' +
        '<span class="kv-val">' +
        escapeHtml(displayFrom + ' -> ' + displayTo) +
        '</span>' +
        '<button type="button" class="btn btn-sm" id="opdiff-swap-range-btn" aria-pressed="' +
        String(state.opDiffReversed) +
        '">Swap</button>' +
        '</div>' +
        '</div>' +
        '<div class="kv-row kv-row-control">' +
        '<span class="kv-label">Working copy</span>' +
        '<div class="kv-control-group">' +
        '<button type="button" class="inline-chip-btn' +
        (state.evologWcFilter === displayBeforeWc ? ' is-active' : '') +
        '" data-evolog-filter-wc="' +
        escapeHtml(displayBeforeWc) +
        '" aria-pressed="' +
        String(state.evologWcFilter === displayBeforeWc) +
        '">' +
        escapeHtml(displayBeforeWc) +
        '</button>' +
        '<span class="mono text-muted">-&gt;</span>' +
        '<button type="button" class="inline-chip-btn' +
        (state.evologWcFilter === displayAfterWc ? ' is-active' : '') +
        '" data-evolog-filter-wc="' +
        escapeHtml(displayAfterWc) +
        '" aria-pressed="' +
        String(state.evologWcFilter === displayAfterWc) +
        '">' +
        escapeHtml(displayAfterWc) +
        '</button>' +
        '</div>' +
        '</div>';

      var swapBtn = document.getElementById('opdiff-swap-range-btn');
      if (swapBtn) {
        swapBtn.addEventListener('click', function () {
          state.opDiffReversed = !state.opDiffReversed;
          var nextFrom = state.opDiffReversed ? diff.to : diff.from;
          var nextTo = state.opDiffReversed ? diff.from : diff.to;
          appendCliLog(
            '$ ord op diff --from ' + nextFrom + ' --to ' + nextTo + ' --stat --json',
            cliEnvelope('op diff', { from: nextFrom, to: nextTo, reversed: state.opDiffReversed })
          );
          var msg = 'Swapped diff range to ' + nextFrom + ' -> ' + nextTo + '.';
          document.getElementById('opdiff-feedback').textContent = msg;
          announceStatus(msg);
          renderOpDiffEvolog();
        });
      }

      summaryMetaEl.querySelectorAll('[data-evolog-filter-wc]').forEach(function (btn) {
        btn.addEventListener('click', function () {
          var wc = btn.getAttribute('data-evolog-filter-wc');
          state.evologWcFilter = state.evologWcFilter === wc ? '' : wc;
          if (state.evologWcFilter === 'ord-change-4092' && data.evologByRev['ord-change-4092']) {
            state.selectedEvologRev = 'ord-change-4092';
          } else if (state.evologWcFilter === 'ord-change-3e90') {
            state.selectedEvologRev = '@';
          }
          appendCliLog(
            '$ ord evolog -r ' + state.selectedEvologRev + ' --stat --json',
            cliEnvelope('evolog', {
              rev: state.selectedEvologRev,
              filter_change: state.evologWcFilter || 'all'
            })
          );
          var msg = state.evologWcFilter
            ? 'Filtered Change Evolution to ' + state.evologWcFilter + '.'
            : 'Cleared Change Evolution filter.';
          document.getElementById('opdiff-feedback').textContent = msg;
          announceStatus(msg);
          renderOpDiffEvolog();
        });
      });
    }, {
      getKey: function (el) {
        if (!el || !el.getAttribute) return null;
        return el.id || el.getAttribute('data-evolog-filter-wc');
      }
    });

    var branchDeltasEl = document.getElementById('opdiff-branch-deltas');
    preserveFocus(branchDeltasEl, function () {
      branchDeltasEl.innerHTML = diff.branches
        .map(function (b) {
          var isActive = state.opDiffBranchFilter === b.name;
          return (
            '<button type="button" class="affected-file-row affected-file-btn' +
            (isActive ? ' is-active' : '') +
            '" data-opdiff-branch-filter="' +
            escapeHtml(b.name) +
            '" aria-pressed="' +
            String(isActive) +
            '">' +
            '<span class="mono" style="font-size: 12px;">' +
            escapeHtml(b.name) +
            '</span>' +
            '<span class="badge badge-accent">' +
            escapeHtml(isActive ? b.kind + ' \u00b7 filtered' : b.kind) +
            '</span>' +
            '</button>'
          );
        })
        .join('');

      branchDeltasEl.querySelectorAll('[data-opdiff-branch-filter]').forEach(function (btn) {
        btn.addEventListener('click', function () {
          var branchName = btn.getAttribute('data-opdiff-branch-filter');
          state.opDiffBranchFilter = state.opDiffBranchFilter === branchName ? '' : branchName;
          appendCliLog(
            '$ ord op log --json',
            cliEnvelope('op log', { branch_filter: state.opDiffBranchFilter || 'all' })
          );
          var msg = state.opDiffBranchFilter
            ? 'Filtered Operation Log by branch ' + state.opDiffBranchFilter + '.'
            : 'Cleared Operation Log branch filter.';
          document.getElementById('opdiff-feedback').textContent = msg;
          announceStatus(msg);
          renderOpDiffEvolog();
        });
      });
    }, {
      getKey: function (el) {
        return el && el.getAttribute ? el.getAttribute('data-opdiff-branch-filter') : null;
      }
    });

    var pathStatsEl = document.getElementById('opdiff-path-stats');
    pathStatsEl.innerHTML = diff.stat
      .map(function (s) {
        return (
          '<button type="button" class="affected-file-row affected-file-btn" data-opdiff-blame-path="' +
          escapeHtml(s.path) +
          '">' +
          '<span class="mono" style="font-size: 12px;"><strong class="text-accent">' +
          escapeHtml(s.code) +
          '</strong> ' +
          escapeHtml(s.path) +
          '</span>' +
          '<span class="mono text-muted" style="font-size: 11px;">' +
          escapeHtml(s.status) +
          ' \u2192</span>' +
          '</button>'
        );
      })
      .join('');

    pathStatsEl.querySelectorAll('[data-opdiff-blame-path]').forEach(function (btn) {
      btn.addEventListener('click', function () {
        var filePath = btn.getAttribute('data-opdiff-blame-path');
        var kt = state.data.keyTrustBlame;
        var targetFile = kt.blameFiles[filePath] ? filePath : 'src/auth/token.rs';
        state.selectedBlameFile = targetFile;
        appendCliLog(
          '$ ord blame ' + targetFile + ' --json',
          cliEnvelope('blame', { path: targetFile, lines: kt.blameFiles[targetFile] || [] })
        );
        announceStatus('Opened Line Blame for ' + targetFile + '.');
        renderKeyTrustBlame();
        switchView('key-trust-blame');
      });
    });

    /* Right Evolog */
    var evo = data.evologByRev[state.selectedEvologRev] || data.evologByRev['@'];
    var evoEntries = state.evologWcFilter
      ? evo.entries.filter(function (entry) {
          return entry.change_id === state.evologWcFilter;
        })
      : evo.entries;
    if (evoEntries.length === 0) evoEntries = evo.entries;
    document.getElementById('evolog-rev-select').value = state.selectedEvologRev;
    document.getElementById('evolog-count-label').textContent =
      evoEntries.length +
      (evoEntries.length === 1 ? ' predecessor snapshot' : ' predecessor snapshots');
    document.getElementById('evolog-timeline-list').innerHTML = evoEntries
      .map(function (entry) {
        var isFocused =
          Boolean(state.focusedEvologRev) &&
          entry.revision.indexOf(state.focusedEvologRev) !== -1;
        return (
          '<div class="evolog-item' +
          (isFocused ? ' is-focused' : '') +
          '"' +
          (isFocused ? ' aria-current="true"' : '') +
          '>' +
          '<div class="evolog-head">' +
          '<span class="mono" style="font-size: 11px; font-weight: 600;">' +
          escapeHtml(entry.revision) +
          '</span>' +
          '<span class="code-chip">' +
          escapeHtml(entry.op_type) +
          '</span>' +
          '</div>' +
          '<div style="font-size: 12px; margin-bottom: 4px;">' +
          escapeHtml(entry.description) +
          '</div>' +
          '<div class="mono text-muted" style="font-size: 11px; margin-bottom: 4px;">' +
          escapeHtml(entry.signer + ' \u00b7 ' + entry.op_id) +
          '</div>' +
          '<div class="tag-list">' +
          entry.stat
            .map(function (st) {
              return (
                '<span class="code-chip">' +
                escapeHtml(st.status + ': ' + st.path) +
                '</span>'
              );
            })
            .join('') +
          '</div>' +
          '</div>'
        );
      })
      .join('');
  }

  /* ── View 8: Key Trust & Blame Rendering ──────────────────────────────── */

  function renderKeyTrustBlame() {
    var kt = state.data.keyTrustBlame;
    var keyListEl = document.getElementById('key-trust-list');
    preserveFocus(keyListEl, function () {
      keyListEl.innerHTML = kt.keys
        .map(function (k) {
          var trustBadge = k.trusted
            ? '<span class="badge badge-ok">trusted (' + escapeHtml(k.scope) + ')</span>'
            : '<span class="badge badge-warn">untrusted</span>';
          var actionLabel = k.trusted ? 'Untrust' : 'Trust';
          var actionAriaLabel = actionLabel + ' ' + k.label + ' (' + k.short_id + ')';
          var actionBtn = k.active_device
            ? '<span class="code-chip">active device</span>'
            : '<button type="button" class="btn btn-sm" data-toggle-key-trust="' +
              escapeHtml(k.short_id) +
              '" aria-label="' +
              escapeHtml(actionAriaLabel) +
              '">' +
              actionLabel +
              '</button>';
          return (
            '<div class="evolog-item">' +
            '<div class="evolog-head">' +
            '<strong style="font-size: 12px;">' +
            escapeHtml(k.label) +
            '</strong>' +
            trustBadge +
            '</div>' +
            '<div class="evolog-head" style="margin-bottom: 0;">' +
            '<span class="mono text-muted" style="font-size: 11px;">' +
            escapeHtml(k.short_id) +
            '...</span>' +
            actionBtn +
            '</div>' +
            '</div>'
          );
        })
        .join('');

      keyListEl.querySelectorAll('[data-toggle-key-trust]').forEach(function (btn) {
        btn.addEventListener('click', function () {
          var shortId = btn.getAttribute('data-toggle-key-trust');
          var target = kt.keys.find(function (item) {
            return item.short_id === shortId;
          });
          if (!target || target.active_device) return;
          var useLocal = document.getElementById('key-local-scope-checkbox').checked;
          var scopeFlag = useLocal ? ' --local' : '';
          if (target.trusted) {
            target.trusted = false;
            target.scope = 'none';
            appendCliLog(
              '$ ord key untrust ' + target.short_id + scopeFlag,
              cliEnvelope('key list', {
                updated: target.short_id,
                trusted: false,
                scope: 'none'
              })
            );
            var untrustMsg =
              'Cleared local trust for ' + target.label + ' (' + target.short_id + ').';
            document.getElementById('key-trust-feedback').textContent = untrustMsg;
            announceStatus(untrustMsg);
          } else {
            target.trusted = true;
            target.scope = useLocal ? 'local' : 'global';
            appendCliLog(
              '$ ord key trust ' + target.short_id + ' --label ' + target.label + scopeFlag,
              cliEnvelope('key list', {
                updated: target.short_id,
                trusted: true,
                scope: target.scope
              })
            );
            var trustMsg = 'Trusted ' + target.label + ' in ' + target.scope + ' trust store.';
            document.getElementById('key-trust-feedback').textContent = trustMsg;
            announceStatus(trustMsg);
          }
          renderKeyTrustBlame();
        });
      });
    });

    /* Blame Table */
    var lines = kt.blameFiles[state.selectedBlameFile] || kt.blameFiles['src/auth/token.rs'];
    document.getElementById('blame-file-select').value = state.selectedBlameFile;
    document.getElementById('blame-file-summary').textContent =
      state.selectedBlameFile +
      ' \u00b7 ' +
      lines.length +
      ' annotated lines' +
      (state.blameSignerFilter ? ' \u00b7 signer: ' + state.blameSignerFilter : '');
    var blameTbody = document.getElementById('blame-tbody');
    preserveFocus(blameTbody, function () {
      blameTbody.innerHTML = lines
        .map(function (row) {
          var isRevSelected = state.selectedBlameRev === row.rev;
          var isSignerMatch =
            Boolean(state.blameSignerFilter) && row.signer === state.blameSignerFilter;
          var rowCls = isRevSelected || isSignerMatch ? ' class="is-blame-highlighted"' : '';
          return (
            '<tr' +
            rowCls +
            ' data-blame-row-rev="' +
            escapeHtml(row.rev) +
            '">' +
            '<td class="text-muted">' +
            row.line +
            '</td>' +
            '<td>' +
            '<button type="button" class="blame-rev-btn' +
            (isRevSelected ? ' is-active' : '') +
            '" data-blame-rev="' +
            escapeHtml(row.rev) +
            '" aria-pressed="' +
            String(isRevSelected) +
            '" aria-label="Inspect revision ' +
            escapeHtml(row.rev) +
            ' for line ' +
            row.line +
            '">' +
            escapeHtml(row.rev) +
            '</button>' +
            '</td>' +
            '<td>' +
            escapeHtml(row.signer) +
            '</td>' +
            '<td class="blame-code">' +
            escapeHtml(row.code) +
            '</td>' +
            '</tr>'
          );
        })
        .join('');

      blameTbody.querySelectorAll('.blame-rev-btn').forEach(function (btn) {
        btn.addEventListener('click', function () {
          var rev = btn.getAttribute('data-blame-rev');
          state.selectedBlameRev = rev;
          var match = findOpForBlameRev(rev);
          state.selectedOpLogId = match.opId;
          state.selectedEvologRev = match.evoRev;
          state.focusedEvologRev = rev;
          state.evologWcFilter = '';
          appendCliLog(
            '$ ord op show ' + match.opId + ' --stat --json',
            cliEnvelope('op show', {
              op_id: match.opId,
              revision: rev,
              file: state.selectedBlameFile
            })
          );
          var msg =
            'Highlighted revision ' +
            rev +
            ' and focused ' +
            match.opId +
            ' in Op Diff & Evolog.';
          document.getElementById('key-trust-feedback').textContent = msg;
          announceStatus(msg);
          renderKeyTrustBlame();
          renderOpDiffEvolog();
          switchView('op-diff-evolog');
        });
      });
    }, {
      getKey: function (el) {
        return el && el.getAttribute ? el.getAttribute('data-blame-rev') : null;
      }
    });

    /* Provenance Summary */
    var prov =
      kt.provenanceByRevset[state.selectedProvenanceRevset] ||
      kt.provenanceByRevset['main..@'];
    document.getElementById('provenance-revset-select').value = state.selectedProvenanceRevset;
    var provBody = document.getElementById('provenance-summary-body');
    preserveFocus(provBody, function () {
      provBody.innerHTML =
        '<h3 class="section-label mb-2">VERIFIED HUMAN SIGNERS</h3>' +
        prov.human_signers
          .map(function (h) {
            var isActive = state.blameSignerFilter === h.label;
            return (
              '<button type="button" class="affected-file-row affected-file-btn' +
              (isActive ? ' is-active' : '') +
              '" data-prov-signer="' +
              escapeHtml(h.label) +
              '" aria-pressed="' +
              String(isActive) +
              '">' +
              '<span class="mono" style="font-size: 12px;">' +
              escapeHtml(h.label) +
              '</span>' +
              '<span class="badge badge-ok">' +
              h.revisions +
              ' rev</span>' +
              '</button>'
            );
          })
          .join('') +
        '<h3 class="section-label mt-2 mb-2">VERIFIED AGENT RUNS</h3>' +
        prov.agent_runs
          .map(function (a) {
            return (
              '<button type="button" class="affected-file-row affected-file-btn" data-prov-agent-run="' +
              escapeHtml(a.run_prefix) +
              '">' +
              '<span class="mono" style="font-size: 12px;">' +
              escapeHtml(a.run_prefix + ' (' + a.workload + ')') +
              '</span>' +
              '<span class="badge badge-accent">' +
              a.revisions +
              ' rev \u2192</span>' +
              '</button>'
            );
          })
          .join('');

      provBody.querySelectorAll('[data-prov-signer]').forEach(function (btn) {
        btn.addEventListener('click', function () {
          var signer = btn.getAttribute('data-prov-signer');
          state.blameSignerFilter = state.blameSignerFilter === signer ? '' : signer;
          appendCliLog(
            '$ ord provenance ' + state.selectedProvenanceRevset + ' --format json',
            cliEnvelope('provenance', {
              revset: state.selectedProvenanceRevset,
              signer_filter: state.blameSignerFilter || 'all'
            })
          );
          var msg = state.blameSignerFilter
            ? 'Highlighted lines signed by ' + state.blameSignerFilter + '.'
            : 'Cleared signer highlight filter.';
          document.getElementById('key-trust-feedback').textContent = msg;
          announceStatus(msg);
          renderKeyTrustBlame();
        });
      });

      provBody.querySelectorAll('[data-prov-agent-run]').forEach(function (btn) {
        btn.addEventListener('click', function () {
          var runPrefix = btn.getAttribute('data-prov-agent-run');
          state.agentStatusFilter = 'all';
          state.selectedAgentRun = runPrefix;
          var run = state.data.agentGuardrails.runs.find(function (r) {
            return r.prefix === runPrefix;
          });
          appendCliLog(
            '$ ord agent show ' + runPrefix + ' --stat --json',
            cliEnvelope('agent show', run || { run_prefix: runPrefix })
          );
          announceStatus('Opened Agent Guardrails for run ' + runPrefix + '.');
          renderAgentGuardrails();
          switchView('agent-guardrails');
        });
      });
    }, {
      getKey: function (el) {
        if (!el || !el.getAttribute) return null;
        return el.getAttribute('data-prov-signer') || el.getAttribute('data-prov-agent-run');
      }
    });
    document.getElementById('provenance-advisory-note').textContent = prov.advisory_note;
  }

  /* ── View 9: Hosted Policy Gates Rendering ────────────────────────────── */

  function renderHostedPolicy() {
    var hp = state.data.hostedPolicy;
    var st = hp.status;
    var preset = hp.previewPresets[state.selectedHostedPreset] || hp.previewPresets['strict-evidence'];
    var release =
      hp.policyReleases.find(function (r) {
        return r.id === state.selectedHostedRelease;
      }) || hp.policyReleases[0];

    var syncBadge = document.getElementById('hosted-sync-badge');
    syncBadge.textContent = st.sync_enabled ? 'sync enabled' : 'sync disabled';
    syncBadge.className = st.sync_enabled ? 'badge badge-ok' : 'badge badge-warn';

    var targetOpts = ['refs/heads/main', 'refs/heads/release/1.4', 'refs/heads/staging'];
    if (targetOpts.indexOf(st.target) === -1) targetOpts.unshift(st.target);

    var teamRevealed = Boolean(state.revealedFields['hosted-team']);
    var pubRevealed = Boolean(state.revealedFields['hosted-publisher']);
    var statusMetaEl = document.getElementById('hosted-status-meta');
    preserveFocus(statusMetaEl, function () {
      statusMetaEl.innerHTML =
        '<div class="kv-row kv-row-control">' +
        '<label class="kv-label" for="hosted-target-select">Target ref</label>' +
        '<select id="hosted-target-select" class="compact-select" aria-label="Target ref">' +
        targetOpts
          .map(function (t) {
            return (
              '<option value="' +
              escapeHtml(t) +
              '"' +
              (st.target === t ? ' selected' : '') +
              '>' +
              escapeHtml(t) +
              '</option>'
            );
          })
          .join('') +
        '</select>' +
        '</div>' +
        '<div class="kv-row kv-row-control">' +
        '<span class="kv-label">Team ID</span>' +
        '<button type="button" class="inline-copy-btn' +
        (teamRevealed ? ' is-revealed' : '') +
        '" data-copy-reveal="hosted-team" aria-expanded="' +
        String(teamRevealed) +
        '">' +
        escapeHtml(teamRevealed ? st.team : st.team.slice(0, 12) + '...') +
        ' \u00b7 Copy</button>' +
        '</div>' +
        '<div class="kv-row kv-row-control">' +
        '<span class="kv-label">Publisher key</span>' +
        '<button type="button" class="inline-copy-btn' +
        (pubRevealed ? ' is-revealed' : '') +
        '" data-copy-reveal="hosted-publisher" aria-expanded="' +
        String(pubRevealed) +
        '">' +
        escapeHtml(
          pubRevealed
            ? st.trusted_policy_publisher
            : st.trusted_policy_publisher.slice(0, 12) + '...'
        ) +
        ' \u00b7 Copy</button>' +
        '</div>' +
        '<div class="kv-row kv-row-control">' +
        '<span class="kv-label">Active policy</span>' +
        '<button type="button" class="inline-link-btn" id="hosted-active-policy-btn">v' +
        st.active_policy_version +
        ' \u00b7 Inspect</button>' +
        '</div>';

      var targetSel = document.getElementById('hosted-target-select');
      if (targetSel) {
        targetSel.addEventListener('change', function (e) {
          st.target = e.target.value;
          preset.target = e.target.value;
          preset.preview_digest = computeHostedPreviewDigest(preset, state.hostedDisabledItems);
          appendCliLog('$ ord hosted status --json', cliEnvelope('hosted status', st));
          var msg = 'Updated target ref to ' + st.target + '.';
          document.getElementById('hosted-sync-feedback').textContent = msg;
          announceStatus(msg);
          renderHostedPolicy();
        });
      }

      statusMetaEl.querySelectorAll('[data-copy-reveal]').forEach(function (btn) {
        btn.addEventListener('click', function () {
          var key = btn.getAttribute('data-copy-reveal');
          state.revealedFields[key] = !state.revealedFields[key];
          var val = key === 'hosted-team' ? st.team : st.trusted_policy_publisher;
          var lbl = key === 'hosted-team' ? 'Team ID' : 'Publisher key';
          copyValueText(lbl, val, document.getElementById('hosted-sync-feedback'));
          appendCliLog('$ ord hosted status --json', cliEnvelope('hosted status', st));
          renderHostedPolicy();
        });
      });

      var activePolicyBtn = document.getElementById('hosted-active-policy-btn');
      if (activePolicyBtn) {
        activePolicyBtn.addEventListener('click', function () {
          var activeRel =
            hp.policyReleases.find(function (r) {
              return r.version === st.active_policy_version;
            }) || hp.policyReleases[0];
          if (activeRel) {
            state.selectedHostedRelease = activeRel.id;
          }
          appendCliLog('$ ord hosted status --json', cliEnvelope('hosted status', st));
          var msg = 'Focused active policy release v' + st.active_policy_version + '.';
          document.getElementById('hosted-sync-feedback').textContent = msg;
          announceStatus(msg);
          renderHostedPolicy();
        });
      }
    }, {
      getKey: function (el) {
        if (!el || !el.getAttribute) return null;
        return el.id || el.getAttribute('data-copy-reveal');
      }
    });

    var toggleBtn = document.getElementById('hosted-toggle-sync-btn');
    toggleBtn.textContent = st.sync_enabled
      ? 'Disable Sync (disable-sync)'
      : 'Enable Sync (enable-sync)';

    /* Preview Pane */
    document.getElementById('hosted-preset-select').value = state.selectedHostedPreset;
    var retSteps = [30, 90, 180, 365];
    var retIdx = retSteps.indexOf(preset.retention_days);
    if (retIdx === -1) retIdx = 1;
    var expSteps = [14, 30, 60, 90];
    var expIdx = expSteps.indexOf(preset.cancellation_export_days);
    if (expIdx === -1) expIdx = 1;
    var digestRevealed = Boolean(state.revealedFields['hosted-digest']);

    var previewMetaEl = document.getElementById('hosted-preview-meta');
    preserveFocus(previewMetaEl, function () {
      previewMetaEl.innerHTML =
        '<div class="kv-row kv-row-control">' +
        '<label class="kv-label" for="hosted-preview-target-select">Target</label>' +
        '<select id="hosted-preview-target-select" class="compact-select" aria-label="Preview target ref">' +
        targetOpts
          .map(function (t) {
            return (
              '<option value="' +
              escapeHtml(t) +
              '"' +
              (preset.target === t ? ' selected' : '') +
              '>' +
              escapeHtml(t) +
              '</option>'
            );
          })
          .join('') +
        '</select>' +
        '</div>' +
        '<div class="kv-row kv-row-control">' +
        '<span class="kv-label">Retention</span>' +
        '<div class="kv-control-group">' +
        '<span class="kv-val">' +
        preset.retention_days +
        'd</span>' +
        '<div class="inline-stepper">' +
        '<button type="button" class="stepper-btn" data-hosted-ret-step="-1" aria-label="Decrease retention days"' +
        (retIdx <= 0 ? ' disabled' : '') +
        '>-</button>' +
        '<button type="button" class="stepper-btn" data-hosted-ret-step="1" aria-label="Increase retention days"' +
        (retIdx >= retSteps.length - 1 ? ' disabled' : '') +
        '>+</button>' +
        '</div>' +
        '<span class="mono text-muted" style="font-size: 11px;">exp ' +
        preset.cancellation_export_days +
        'd</span>' +
        '<div class="inline-stepper">' +
        '<button type="button" class="stepper-btn" data-hosted-exp-step="-1" aria-label="Decrease export window days"' +
        (expIdx <= 0 ? ' disabled' : '') +
        '>-</button>' +
        '<button type="button" class="stepper-btn" data-hosted-exp-step="1" aria-label="Increase export window days"' +
        (expIdx >= expSteps.length - 1 ? ' disabled' : '') +
        '>+</button>' +
        '</div>' +
        '</div>' +
        '</div>' +
        '<div class="kv-row kv-row-control">' +
        '<span class="kv-label">Preview digest</span>' +
        '<button type="button" class="inline-copy-btn' +
        (digestRevealed ? ' is-revealed' : '') +
        '" data-copy-reveal="hosted-digest" aria-expanded="' +
        String(digestRevealed) +
        '">' +
        escapeHtml(
          digestRevealed ? preset.preview_digest : preset.preview_digest.slice(0, 16) + '...'
        ) +
        ' \u00b7 Copy</button>' +
        '</div>';

      var previewTargetSel = document.getElementById('hosted-preview-target-select');
      if (previewTargetSel) {
        previewTargetSel.addEventListener('change', function (e) {
          preset.target = e.target.value;
          st.target = e.target.value;
          preset.preview_digest = computeHostedPreviewDigest(preset, state.hostedDisabledItems);
          appendCliLog(
            '$ ord hosted preview --target ' + preset.target + ' --json',
            cliEnvelope('hosted preview', preset)
          );
          announceStatus('Preview target set to ' + preset.target + '.');
          renderHostedPolicy();
        });
      }

      previewMetaEl.querySelectorAll('[data-hosted-ret-step]').forEach(function (stepBtn) {
        stepBtn.addEventListener('click', function () {
          var delta = parseInt(stepBtn.getAttribute('data-hosted-ret-step'), 10);
          var nextIdx = Math.max(0, Math.min(retSteps.length - 1, retIdx + delta));
          if (nextIdx === retIdx) return;
          preset.retention_days = retSteps[nextIdx];
          preset.preview_digest = computeHostedPreviewDigest(preset, state.hostedDisabledItems);
          appendCliLog(
            '$ ord hosted preview --target ' + preset.target + ' --json',
            cliEnvelope('hosted preview', preset)
          );
          announceStatus('Retention updated to ' + preset.retention_days + 'd.');
          renderHostedPolicy();
        });
      });

      previewMetaEl.querySelectorAll('[data-hosted-exp-step]').forEach(function (stepBtn) {
        stepBtn.addEventListener('click', function () {
          var delta = parseInt(stepBtn.getAttribute('data-hosted-exp-step'), 10);
          var nextIdx = Math.max(0, Math.min(expSteps.length - 1, expIdx + delta));
          if (nextIdx === expIdx) return;
          preset.cancellation_export_days = expSteps[nextIdx];
          preset.preview_digest = computeHostedPreviewDigest(preset, state.hostedDisabledItems);
          appendCliLog(
            '$ ord hosted preview --target ' + preset.target + ' --json',
            cliEnvelope('hosted preview', preset)
          );
          announceStatus('Export window updated to ' + preset.cancellation_export_days + 'd.');
          renderHostedPolicy();
        });
      });

      previewMetaEl.querySelectorAll('[data-copy-reveal]').forEach(function (btn) {
        btn.addEventListener('click', function () {
          var key = btn.getAttribute('data-copy-reveal');
          state.revealedFields[key] = !state.revealedFields[key];
          copyValueText(
            'Preview digest',
            preset.preview_digest,
            document.getElementById('hosted-policy-feedback')
          );
          appendCliLog(
            '$ ord hosted preview --target ' + preset.target + ' --json',
            cliEnvelope('hosted preview', preset)
          );
          renderHostedPolicy();
        });
      });
    }, {
      getKey: function (el) {
        if (!el || !el.getAttribute) return null;
        return (
          el.id ||
          el.getAttribute('data-hosted-ret-step') ||
          el.getAttribute('data-hosted-exp-step') ||
          el.getAttribute('data-copy-reveal')
        );
      }
    });

    var previewListsEl = document.getElementById('hosted-preview-lists');
    preserveFocus(previewListsEl, function () {
      var renderToggleChips = function (kind, items) {
        return items
          .map(function (val) {
            var isOff = Boolean(
              state.hostedDisabledItems[kind] && state.hostedDisabledItems[kind][val]
            );
            return (
              '<button type="button" class="policy-toggle-chip' +
              (isOff ? ' is-off' : ' is-active') +
              '" data-hosted-toggle-kind="' +
              kind +
              '" data-hosted-toggle-val="' +
              escapeHtml(val) +
              '" aria-pressed="' +
              String(!isOff) +
              '">' +
              escapeHtml(val) +
              '</button>'
            );
          })
          .join('');
      };
      previewListsEl.innerHTML =
        '<h3 class="section-label mb-2">GRANTS</h3>' +
        '<div class="tag-list mb-2">' +
        renderToggleChips('grants', preset.grants) +
        '</div>' +
        '<h3 class="section-label mb-2">TRANSFERS</h3>' +
        '<div class="tag-list mb-2">' +
        renderToggleChips('transfers', preset.transfers) +
        '</div>' +
        '<h3 class="section-label mb-2">APPROVED EVIDENCE CLASSES</h3>' +
        '<div class="tag-list">' +
        renderToggleChips('evidence', preset.evidence) +
        '</div>';

      previewListsEl.querySelectorAll('[data-hosted-toggle-kind]').forEach(function (btn) {
        btn.addEventListener('click', function () {
          var kind = btn.getAttribute('data-hosted-toggle-kind');
          var val = btn.getAttribute('data-hosted-toggle-val');
          if (!state.hostedDisabledItems[kind]) state.hostedDisabledItems[kind] = {};
          state.hostedDisabledItems[kind][val] = !state.hostedDisabledItems[kind][val];
          var isEnabled = !state.hostedDisabledItems[kind][val];
          preset.preview_digest = computeHostedPreviewDigest(preset, state.hostedDisabledItems);
          appendCliLog(
            '$ ord hosted preview --target ' + preset.target + ' --json',
            cliEnvelope('hosted preview', {
              target: preset.target,
              toggled: kind + ':' + val,
              enabled: isEnabled,
              preview_digest: preset.preview_digest
            })
          );
          announceStatus(
            (isEnabled ? 'Enabled ' : 'Disabled ') + val + ' in enrollment preview.'
          );
          renderHostedPolicy();
        });
      });
    }, {
      getKey: function (el) {
        if (!el || !el.getAttribute) return null;
        return (
          (el.getAttribute('data-hosted-toggle-kind') || '') +
          ':' +
          (el.getAttribute('data-hosted-toggle-val') || '')
        );
      }
    });

    /* Policy Release Import Pane */
    document.getElementById('hosted-release-select').value = release.id;
    var releaseMetaEl = document.getElementById('hosted-release-meta');
    preserveFocus(releaseMetaEl, function () {
      releaseMetaEl.innerHTML =
        '<div class="kv-row kv-row-control">' +
        '<span class="kv-label">Release version</span>' +
        '<button type="button" class="inline-link-btn" id="hosted-cycle-release-btn">v' +
        release.version +
        ' \u00b7 Switch</button>' +
        '</div>' +
        '<div class="kv-row kv-row-control">' +
        '<span class="kv-label">Publisher signature</span>' +
        '<button type="button" class="badge badge-ok badge-mono badge-btn" id="hosted-sig-jump-btn">PASS \u00b7 Verify key \u2192</button>' +
        '</div>' +
        '<div class="kv-row kv-row-control">' +
        '<span class="kv-label">Activation state</span>' +
        '<button type="button" class="badge ' +
        (release.activated ? 'badge-ok' : 'badge-warn') +
        ' badge-btn" id="hosted-state-dryrun-btn">' +
        (release.activated ? 'active \u00b7 Re-verify' : 'staged \u00b7 Dry-run') +
        '</button>' +
        '</div>';

      var cycleRelBtn = document.getElementById('hosted-cycle-release-btn');
      if (cycleRelBtn) {
        cycleRelBtn.addEventListener('click', function () {
          var curIdx = hp.policyReleases.findIndex(function (r) {
            return r.id === release.id;
          });
          var nextRel = hp.policyReleases[(curIdx + 1) % hp.policyReleases.length];
          if (nextRel) {
            state.selectedHostedRelease = nextRel.id;
            appendCliLog(
              '$ ord hosted policy-import ' + nextRel.id + ' --dry-run --json',
              cliEnvelope('hosted policy-import', Object.assign({ dry_run: true }, nextRel))
            );
            announceStatus('Switched policy release to v' + nextRel.version + '.');
            renderHostedPolicy();
          }
        });
      }

      var sigJumpBtn = document.getElementById('hosted-sig-jump-btn');
      if (sigJumpBtn) {
        sigJumpBtn.addEventListener('click', function () {
          appendCliLog('$ ord key list --json', cliEnvelope('key list', state.data.keyTrustBlame.keys));
          announceStatus('Opened Key Trust & Blame to inspect publisher signing key.');
          renderKeyTrustBlame();
          switchView('key-trust-blame');
        });
      }

      var stateDryRunBtn = document.getElementById('hosted-state-dryrun-btn');
      if (stateDryRunBtn) {
        stateDryRunBtn.addEventListener('click', function () {
          var dryRunMsg =
            'Dry-run PASS for ' + release.id + ' (signature & chain verified; not activated).';
          document.getElementById('hosted-policy-feedback').textContent = dryRunMsg;
          announceStatus(dryRunMsg);
          appendCliLog(
            '$ ord hosted policy-import ' + release.id + ' --dry-run --json',
            cliEnvelope('hosted policy-import', Object.assign({ dry_run: true }, release))
          );
        });
      }
    }, {
      getKey: function (el) {
        return el ? el.id : null;
      }
    });

    document.getElementById('hosted-release-cmd').textContent =
      '$ ord hosted policy-import ' + release.id + ' --dry-run --json';
    document.getElementById('hosted-release-deltas').textContent = release.rule_deltas.join('\n');
    var activateBtn = document.getElementById('hosted-activate-policy-btn');
    if (release.activated && activateBtn && document.activeElement === activateBtn) {
      moveFocusSafely(['#hosted-dry-run-btn', '#hosted-release-select']);
    }
    if (activateBtn) {
      activateBtn.disabled = release.activated;
    }
  }

  /* ── CLI Drawer Rendering & Local Command Execution ───────────────────── */

  function copyCliText(text, btn) {
    var done = function () {
      if (btn) {
        var orig = btn.textContent;
        btn.textContent = 'Copied';
        setTimeout(function () {
          if (btn.isConnected) btn.textContent = orig;
        }, 1200);
      }
      announceStatus('Copied command: ' + text);
    };
    if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
      navigator.clipboard.writeText(text).then(done, done);
    } else {
      done();
    }
  }

  function findActionLogOpByTarget(token) {
    if (!token) {
      return (
        getSelectedActionLogEntry() ||
        state.data.actionLog.find(function (o) {
          return o.opId === state.selectedOpId;
        }) ||
        state.data.actionLog[0]
      );
    }
    var clean = String(token).replace(/^#/, '');
    return (
      state.data.actionLog.find(function (o) {
        return (
          o.id === clean ||
          o.opId === clean ||
          (o.opId && o.opId.indexOf(clean) === 0) ||
          (o.runId && o.runId === clean) ||
          o.changeId === clean
        );
      }) || null
    );
  }

  function extractUndoTargetToken(args) {
    for (var i = 0; i < args.length; i += 1) {
      var arg = args[i];
      if (arg === '--dry-run' || arg === '-n') {
        continue;
      }
      if (arg === '--op' || arg === '--run') {
        return args[i + 1] || null;
      }
      if (arg.indexOf('--op=') === 0) {
        return arg.slice(5);
      }
      if (arg.indexOf('--run=') === 0) {
        return arg.slice(6);
      }
      if (arg.indexOf('-') !== 0) {
        return arg;
      }
    }
    return null;
  }

  function executeCliCommand(rawInput) {
    var trimmed = String(rawInput || '').trim().replace(/^\$\s*/, '');
    if (!trimmed) return;

    var tokens = trimmed.split(/\s+/);
    var cmdHead = tokens[0] === 'ord' ? tokens[1] || '' : tokens[0];
    var args = tokens[0] === 'ord' ? tokens.slice(2) : tokens.slice(1);
    var displayCmd = '$ ' + (tokens[0] === 'ord' ? trimmed : 'ord ' + trimmed);

    if (cmdHead === 'status') {
      var unresolvedConflicts = state.data.conflicts.filter(function (c) {
        return !c.saved;
      }).length;
      var parked = getParkedCount();
      var drift = state.data.repo.uncommittedDrift || 0;
      var out =
        'colocated .ord <-> .git (' +
        (drift > 0 ? 'drift detected' : 'synced') +
        ') | ' +
        unresolvedConflicts +
        ' conflicted ' +
        (unresolvedConflicts === 1 ? 'file' : 'files') +
        ' | ' +
        parked +
        ' parked ' +
        (parked === 1 ? 'revision' : 'revisions') +
        ' | ' +
        drift +
        ' uncommitted drift | ' +
        state.data.actionLog.length +
        ' operations';
      appendCliLog(displayCmd, out);
      announceStatus(out);
      return;
    }

    if (cmdHead === 'log') {
      var authorIdx = args.indexOf('--author');
      if (authorIdx === -1) {
        authorIdx = args.indexOf('--actor');
      }
      var nodeIdx = args.indexOf('--node');
      if (authorIdx !== -1 && args[authorIdx + 1]) {
        var reqAuthor = args[authorIdx + 1].toLowerCase();
        if (['all', 'human', 'agent', 'bridge'].indexOf(reqAuthor) !== -1) {
          state.actionLogFilter = reqAuthor;
          state.actionLogNode = 'all';
        }
      } else if (nodeIdx !== -1 && args[nodeIdx + 1]) {
        state.actionLogNode = args[nodeIdx + 1];
        state.actionLogFilter = 'all';
      } else if (args.length === 0) {
        state.actionLogFilter = 'all';
        state.actionLogNode = 'all';
      }
      var visibleCount = renderActionLog();
      var matchingItems = (state.data.actionLog || []).filter(matchesActionLogFilters);
      var logOut =
        matchingItems.length === 0
          ? '0 matching action log events.'
          : matchingItems
              .map(function (item) {
                return (
                  '#' +
                  item.id +
                  '  ' +
                  (item.node || item.delegationNode) +
                  '  ' +
                  item.title +
                  (item.reverted ? ' (Reverted)' : '')
                );
              })
              .join('\n');
      appendCliLog(displayCmd, logOut);
      announceStatus(formatActionStreamAnnouncement(visibleCount));
      return;
    }

    if (cmdHead === 'undo') {
      var isDryRun = args.indexOf('--dry-run') !== -1 || args.indexOf('-n') !== -1;
      var targetToken = extractUndoTargetToken(args);
      var targetOp = findActionLogOpByTarget(targetToken);
      if (!targetOp) {
        var notFoundMsg = 'error: no action log operation matched target "' + targetToken + '".';
        appendCliLog(displayCmd, notFoundMsg);
        announceAlert(notFoundMsg);
        return;
      }
      syncSharedRevisionContext(targetOp.id, {});
      if (targetOp.id === '4091') {
        state.actionLogDryRunOpen = true;
      }
      var pathsList = (targetOp.paths && targetOp.paths.length > 0 ? targetOp.paths : ['working-copy']).join(', ');
      var fileCount = targetOp.paths ? targetOp.paths.length : 1;
      var fileWord = fileCount === 1 ? 'file' : 'files';
      var preserved = targetOp.preservedLabel || 'prior checkpoints';
      if (isDryRun) {
        renderActionLog();
        var dryMsg =
          'Dry-run ready for #' +
          targetOp.id +
          ' (' +
          targetOp.opId +
          '): ' +
          fileCount +
          ' ' +
          fileWord +
          ' restored (' +
          pathsList +
          '), ' +
          preserved +
          ' preserved.';
        appendCliLog(displayCmd, dryMsg);
        announceStatus(dryMsg);
      } else {
        targetOp.reverted = true;
        if (targetOp.id === '4091') {
          state.actionLogUndoConfirmed = true;
        }
        renderActionLog();
        var undoMsg =
          'Executed undo for #' +
          targetOp.id +
          ' (' +
          targetOp.opId +
          '): ' +
          fileCount +
          ' ' +
          fileWord +
          ' restored (' +
          pathsList +
          '), ' +
          preserved +
          ' preserved.';
        appendCliLog(displayCmd, undoMsg);
        announceStatus(undoMsg);
      }
      return;
    }

    if (cmdHead === 'proof') {
      var requestedBundle = null;
      args.forEach(function (arg) {
        if (requestedBundle || arg.indexOf('-') === 0) return;
        var match = (state.data.proofBundles || []).find(function (b) {
          return b.bundleId === arg || b.filePath === arg || arg.indexOf(b.bundleId) !== -1;
        });
        if (match) requestedBundle = match;
      });
      var selectedAction = getSelectedActionLogEntry();
      var bundleId =
        (requestedBundle && requestedBundle.bundleId) ||
        (selectedAction && selectedAction.proofId) ||
        state.selectedProofId ||
        'pcc_8f2a9c41';
      var bundle =
        requestedBundle ||
        state.data.proofBundles.find(function (b) {
          return b.bundleId === bundleId;
        }) ||
        state.data.proofBundles[0];
      var proofOut = 'ACCEPTED (EXIT 0) | 0 network calls';
      if (bundle) {
        var verification = evaluateProofBundle(bundle);
        state.proofVerifications[bundle.bundleId] = verification;
        state.proofDirty[bundle.bundleId] = false;
        delete state.resolverProofStatus[bundle.bundleId];
        renderOfflineProofs();
        renderConflictResolver();
        renderActionLog();
        var sigCheck = verification.checks.find(function (c) { return c.key === 'signature'; });
        var hashCheck = verification.checks.find(function (c) { return c.key === 'treeHash'; });
        var sigStatus = sigCheck ? sigCheck.status : 'PASS';
        var hashStatus = hashCheck ? hashCheck.status : 'PASS';
        if (verification.verdict === 'refused') {
          var code =
            verification.firstRefusal && verification.firstRefusal.code
              ? verification.firstRefusal.code
              : 'PROOF_REFUSED';
          proofOut =
            bundle.bundleId +
            ' (' +
            bundle.changeId +
            '): ' +
            verification.badgeText +
            ' | ' +
            code +
            ' | ML-DSA-87 + ECDSA P-384 ' +
            sigStatus +
            ' | SHA-384 ' +
            hashStatus +
            ' | 0 network calls';
        } else if (verification.verdict === 'incomplete') {
          proofOut =
            bundle.bundleId +
            ' (' +
            bundle.changeId +
            '): ' +
            verification.badgeText +
            ' | missing [' +
            verification.missingObjects.join(', ') +
            '] | 0 network calls';
        } else {
          proofOut =
            bundle.bundleId +
            ' (' +
            bundle.changeId +
            '): ' +
            verification.badgeText +
            ' | ML-DSA-87 + ECDSA P-384 ' +
            sigStatus +
            ' | SHA-384 ' +
            hashStatus +
            ' | 0 network calls';
        }
      }
      appendCliLog(displayCmd, proofOut);
      announceStatus(proofOut);
      return;
    }

    var helpOut =
      'Local prototype commands: ord status | ord log [--author all|human|agent|bridge] | ord undo [--dry-run] [--op <op_id>|--run <run_id>] | ord proof verify .ord/proofs/pcc_8f2a9c41.ocp';
    appendCliLog(displayCmd, helpOut);
    announceStatus(helpOut);
  }

  function renderCliDrawer() {
    var container = document.getElementById('cli-log-entries');
    var filterBar = document.getElementById('cli-filter-bar');
    var filterBtn = document.getElementById('cli-filter-btn');
    var filterInput = document.getElementById('cli-filter-input');

    if (filterBar && filterBtn) {
      filterBar.classList.toggle('is-hidden', !state.cliFilterOpen);
      filterBtn.setAttribute('aria-pressed', String(state.cliFilterOpen));
    }
    if (filterInput && filterInput.value !== state.cliFilterQuery) {
      filterInput.value = state.cliFilterQuery;
    }

    if (window.OrdKeyboardWidgets && typeof window.OrdKeyboardWidgets.enhanceScrollRegion === 'function') {
      window.OrdKeyboardWidgets.enhanceScrollRegion(container, 'ord CLI command log output');
    }

    var query = (state.cliFilterQuery || '').trim().toLowerCase();
    var visibleEntries = query
      ? state.cliLog.filter(function (entry) {
          return (
            entry.cmd.toLowerCase().indexOf(query) !== -1 ||
            entry.out.toLowerCase().indexOf(query) !== -1
          );
        })
      : state.cliLog;

    preserveFocus(container, function () {
      if (visibleEntries.length === 0) {
        container.innerHTML =
          '<div class="cli-empty">' +
          (state.cliLog.length === 0
            ? 'CLI command log cleared. Run an ord command below or click a quick-command chip.'
            : 'No logged commands match "' + escapeHtml(state.cliFilterQuery) + '".') +
          '</div>';
        return;
      }

      container.innerHTML = visibleEntries
        .map(function (entry, idx) {
          var rawCmd = entry.cmd.replace(/^\$\s*/, '');
          var entryId = entry.id || 'cli-idx-' + idx;
          return (
            '<div class="cli-entry">' +
            '<div class="cli-entry-head">' +
            '<span class="cli-entry-cmd">' +
            escapeHtml(entry.cmd) +
            '</span>' +
            '<div class="cli-entry-actions">' +
            '<button type="button" class="btn btn-xs cli-replay-btn" data-cli-entry-id="' +
            escapeHtml(entryId) +
            '" data-cli-action="replay" data-cli-cmd="' +
            escapeHtml(rawCmd) +
            '">Replay</button>' +
            '<button type="button" class="btn btn-xs cli-copy-btn" data-cli-entry-id="' +
            escapeHtml(entryId) +
            '" data-cli-action="copy" data-cli-cmd="' +
            escapeHtml(rawCmd) +
            '">Copy</button>' +
            '</div>' +
            '</div>' +
            '<div class="cli-entry-out">' +
            escapeHtml(entry.out) +
            '</div>' +
            '</div>'
          );
        })
        .join('');

      container.querySelectorAll('.cli-replay-btn').forEach(function (btn) {
        btn.addEventListener('click', function () {
          executeCliCommand(btn.getAttribute('data-cli-cmd'));
        });
      });

      container.querySelectorAll('.cli-copy-btn').forEach(function (btn) {
        btn.addEventListener('click', function () {
          copyCliText(btn.getAttribute('data-cli-cmd'), btn);
        });
      });
    });
  }

  /* ── Event Wiring ─────────────────────────────────────────────────────── */

  function wireEvents() {
    var navTabs = Array.prototype.slice.call(document.querySelectorAll('.nav-tab'));
    navTabs.forEach(function (tab, idx) {
      tab.addEventListener('click', function () {
        switchView(tab.getAttribute('data-view'));
        if (mobileNavCtrl) mobileNavCtrl.close();
      });
      tab.addEventListener('keydown', function (e) {
        if (e.key === 'ArrowRight' || e.key === 'ArrowLeft') {
          e.preventDefault();
          var dir = e.key === 'ArrowRight' ? 1 : -1;
          var next = navTabs[(idx + dir + navTabs.length) % navTabs.length];
          next.focus();
          switchView(next.getAttribute('data-view'));
        }
      });
    });

    document.querySelector('.brand').addEventListener('click', function (e) {
      e.preventDefault();
      switchView('working-copy');
      if (mobileNavCtrl) mobileNavCtrl.close();
    });

    document.addEventListener('ord:working-copy-change', function (e) {
      var detail = e.detail || {};
      if (detail.repoId) {
        state.repoId = detail.repoId;
      }
      if (detail.revId) {
        syncSharedRevisionContext(detail.revId, {
          fromWorkingCopy: true,
          revIndex: detail.revIndex
        });
        renderConflictResolver();
        renderGitBridge();
        renderOfflineProofs();
        renderActionLog();
      }
      if (detail.source !== 'init') {
        window.history.replaceState(null, '', serializeHashRoute(state.activeView));
      }
    });

    document.getElementById('prev-hunk-btn').addEventListener('click', function () {
      var file = getSelectedConflict();
      state.selectedHunkIndex =
        (state.selectedHunkIndex - 1 + file.hunks.length) % file.hunks.length;
      renderConflictResolver();
      var hunk = file.hunks[state.selectedHunkIndex];
      announceStatus(
        'Selected Hunk ' +
          (state.selectedHunkIndex + 1) +
          ' of ' +
          file.hunks.length +
          ' in ' +
          file.path +
          ' (' +
          hunk.range +
          ').'
      );
    });

    document.getElementById('next-hunk-btn').addEventListener('click', function () {
      var file = getSelectedConflict();
      state.selectedHunkIndex = (state.selectedHunkIndex + 1) % file.hunks.length;
      renderConflictResolver();
      var hunk = file.hunks[state.selectedHunkIndex];
      announceStatus(
        'Selected Hunk ' +
          (state.selectedHunkIndex + 1) +
          ' of ' +
          file.hunks.length +
          ' in ' +
          file.path +
          ' (' +
          hunk.range +
          ').'
      );
    });

    document.querySelectorAll('#hunk-actions button').forEach(function (btn) {
      btn.addEventListener('click', function () {
        var file = getSelectedConflict();
        var hunk = file.hunks[state.selectedHunkIndex];
        var choice = btn.getAttribute('data-choice');
        hunk.choice = choice;
        hunk.status = 'resolved';
        hunk.resolvedText = hunk.snippets[choice];
        syncHunkLineSelectionsFromChoice(hunk, choice);
        var resolveCmd =
          choice === 'both'
            ? '$ ord resolve --mark-resolved ' + file.path + ' # combined hunk ' + hunk.index
            : '$ ord resolve --take ' + choice + ' ' + file.path + ' # hunk ' + hunk.index;
        appendCliLog(
          resolveCmd,
          'Applied ' + choice + ' to ' + file.path + ' (Hunk ' + hunk.index + ')'
        );
        renderConflictResolver();
        var choiceLabel =
          choice === 'ours' ? 'Keep Ours' : choice === 'theirs' ? 'Keep Theirs' : 'Combine Both';
        announceStatus('Resolved Hunk ' + hunk.index + ' in ' + file.path + ' using ' + choiceLabel + '.');
      });
    });

    var diffSyncScrollBtn = document.getElementById('diff-sync-scroll-btn');
    if (diffSyncScrollBtn) {
      diffSyncScrollBtn.addEventListener('click', function () {
        state.diffSyncScroll = !state.diffSyncScroll;
        diffSyncScrollBtn.classList.toggle('is-active', state.diffSyncScroll);
        diffSyncScrollBtn.setAttribute('aria-pressed', String(state.diffSyncScroll));
        announceStatus(
          state.diffSyncScroll
            ? 'Synchronized horizontal scroll enabled across all three diff columns.'
            : 'Synchronized horizontal scroll disabled.'
        );
      });
    }

    var diffWrapBtn = document.getElementById('diff-wrap-btn');
    if (diffWrapBtn) {
      diffWrapBtn.addEventListener('click', function () {
        state.diffWrap = !state.diffWrap;
        diffWrapBtn.classList.toggle('is-active', state.diffWrap);
        diffWrapBtn.setAttribute('aria-pressed', String(state.diffWrap));
        var diffGrid = document.getElementById('resolver-diff-grid');
        if (diffGrid) {
          diffGrid.classList.toggle('is-wrapped', state.diffWrap);
        }
        announceStatus(
          state.diffWrap ? 'Soft line wrap enabled for 3-way diff.' : 'Soft line wrap disabled.'
        );
      });
    }

    var collapseProofRailBtn = document.getElementById('collapse-proof-rail-btn');
    var expandProofRailBtn = document.getElementById('expand-proof-rail-btn');
    if (collapseProofRailBtn) {
      collapseProofRailBtn.addEventListener('click', function () {
        state.proofRailCollapsed = true;
        renderConflictResolver();
        if (expandProofRailBtn && !moveFocusSafely([expandProofRailBtn])) {
          expandProofRailBtn.focus();
        }
        announceStatus('Collapsed Offline Proof rail to widen the 3-way diff.');
      });
    }
    if (expandProofRailBtn) {
      expandProofRailBtn.addEventListener('click', function () {
        state.proofRailCollapsed = false;
        renderConflictResolver();
        if (collapseProofRailBtn && !moveFocusSafely([collapseProofRailBtn])) {
          collapseProofRailBtn.focus();
        }
        announceStatus('Expanded Offline Proof rail.');
      });
    }

    var resolverReverifyBtn = document.getElementById('resolver-reverify-proof-btn');
    if (resolverReverifyBtn) {
      resolverReverifyBtn.addEventListener('click', function () {
        var file = getSelectedConflict();
        var bundleId = file.proof.bundleId;
        var bundle = (state.data.proofBundles || []).find(function (b) {
          return b.bundleId === bundleId;
        });
        if (bundle) {
          runOfflineProofVerification(bundle, { log: true });
          var verification = state.proofVerifications[bundleId];
          state.resolverProofStatus[bundleId] = {
            verdict: verification ? verification.verdict : 'accepted',
            text:
              verification && verification.verdict !== 'accepted'
                ? 'Re-verified offline: ' + verification.badgeText
                : 'Re-verified offline: PASS (' + bundleId + ')'
          };
        } else {
          var fallbackOut =
            'ACCEPTED (exit 0) for ' +
            bundleId +
            ' (ML-DSA-87 + ECDSA P-384 + SHA-384 + ACW ' +
            file.proof.warrantScope +
            ').';
          appendCliLog('$ ord proof verify .ord/proofs/' + bundleId + '.ocp', fallbackOut);
          announceStatus(fallbackOut);
          state.resolverProofStatus[bundleId] = {
            verdict: 'accepted',
            text: 'Re-verified offline: PASS (' + bundleId + ')'
          };
        }
        renderConflictResolver();
      });
    }

    var resolverOpenProofsBtn = document.getElementById('resolver-open-proofs-btn');
    if (resolverOpenProofsBtn) {
      resolverOpenProofsBtn.addEventListener('click', function () {
        var file = getSelectedConflict();
        if (file && file.proof && file.proof.bundleId) {
          state.selectedProofId = file.proof.bundleId;
          renderOfflineProofs();
          announceStatus('Opened Offline Proofs for ' + file.proof.bundleId + '.');
        }
        switchView('offline-proofs');
      });
    }

    document.getElementById('mark-resolved-save-btn').addEventListener('click', function () {
      var file = getSelectedConflict();
      var pending = file.hunks.filter(function (h) {
        return h.status !== 'resolved';
      });
      var feedback = document.getElementById('resolver-save-feedback');
      if (pending.length > 0) {
        var refusalMsg =
          'Refused: ' + pending.length + ' pending hunk(s) still contain conflict markers.';
        feedback.textContent = refusalMsg;
        announceAlert(refusalMsg);
        appendCliLog(
          '$ ord resolve --mark-resolved ' + file.path,
          'error: unresolved conflict markers remain in ' + file.path
        );
        return;
      }
      file.saved = true;
      var opId = 'op_91f' + Math.floor(100 + Math.random() * 899);
      var savedMsg = 'Saved ' + file.path + ' via ord save (' + opId + ').';
      feedback.textContent = savedMsg;
      announceStatus(savedMsg);
      var resolvedDiffLines = [];
      var lineCursor = 1;
      (file.hunks || []).forEach(function (h) {
        String(h.resolvedText || '')
          .split('\n')
          .forEach(function (ln) {
            resolvedDiffLines.push({
              kind: 'add',
              oldNo: '',
              newNo: String(lineCursor++),
              code: '+ ' + ln
            });
          });
      });
      recordActionLogEntry({
        opId: opId,
        title: 'Conflict Resolved',
        actor: 'human',
        node: 'human:dan',
        changeId: 'ord-change-4093',
        conflictId: file.id,
        proofId: file.proof.bundleId,
        paths: [file.path],
        summaryHtml:
          '<span class="actor-human">dan</span> resolved and saved <span class="summary-mono-ink">' +
          escapeHtml(file.path) +
          '</span>',
        summary: 'Resolved all hunks in ' + file.path + ' and saved signed snapshot to .ord/objects.',
        files: [
          {
            path: file.path,
            stats: '+' + resolvedDiffLines.length + ' -0',
            lines: resolvedDiffLines
          }
        ]
      });
      appendCliLog(
        '$ ord resolve --mark-resolved ' + file.path + ' && ord save',
        'Marked ' + file.path + ' resolved and recorded signed operation ' + opId
      );
      renderConflictResolver();
    });

    function announceSyncFeedback(spokenMessage) {
      var feedback = document.getElementById('sync-rail-feedback');
      if (feedback) {
        feedback.innerHTML = 'Synced just now via <code class="mono">ord git sync</code>';
      }
      announceStatus(spokenMessage);
    }

    document.querySelectorAll('.tree-card-btn').forEach(function (btn) {
      btn.addEventListener('click', function () {
        var side = btn.getAttribute('data-tree-side');
        state.selectedTreeSide = side === 'git' ? 'git' : 'ord';
        var selected = getSelectedBridgeRevision();
        appendCliLog(
          '$ ord diff',
          'Focused ' +
            (state.selectedTreeSide === 'git' ? '.git tree (' + selected.gitTree + ')' : '.ord tree (' + selected.ordTree + ')') +
            ' in Unified Tree Diff'
        );
        renderGitBridge();
        var diffBody = document.getElementById('bridge-diff-body');
        if (diffBody) {
          diffBody.focus({ preventScroll: false });
        }
      });
    });

    document.getElementById('simulate-drift-btn').addEventListener('click', function () {
      if (state.data.repo.uncommittedDrift > 0) {
        state.data.repo.uncommittedDrift = 0;
        var clearFeedback = document.getElementById('sync-rail-feedback');
        if (clearFeedback) {
          clearFeedback.innerHTML = 'Working copy clean via <code class="mono">ord status</code>';
        }
        announceStatus('Working copy clean via ord status. 0 drift.');
        appendCliLog(
          '$ ord status',
          'colocated .ord <-> .git (synced) | 0 uncommitted drift'
        );
      } else {
        state.data.repo.uncommittedDrift = state.data.repo.driftedFiles
          ? state.data.repo.driftedFiles.length
          : 2;
        var driftFeedback = document.getElementById('sync-rail-feedback');
        if (driftFeedback) {
          driftFeedback.innerHTML =
            'Detected ' +
            state.data.repo.uncommittedDrift +
            ' drifted files via <code class="mono">ord status</code>';
        }
        announceStatus(
          'Detected ' + state.data.repo.uncommittedDrift + ' drifted files via ord status.'
        );
        appendCliLog(
          '$ ord status',
          'colocated .ord <-> .git (drift detected) | ' +
            state.data.repo.uncommittedDrift +
            ' drifted files (src/git/bridge.rs, Cargo.toml)'
        );
      }
      renderGitBridge();
      renderConflictQueue();
    });

    document.getElementById('resolve-drift-btn').addEventListener('click', function () {
      var hadDrift = state.data.repo.uncommittedDrift > 0;
      state.data.repo.uncommittedDrift = 0;
      recordActionLogEntry({
        title: '.git Drift Resolved',
        actor: 'bridge',
        node: 'root',
        changeId: 'ord-change-7c1b',
        bridgeId: 'ord-change-7c1b',
        proofId: 'pcc_7c1b02e8',
        paths: ['src/git/bridge.rs', 'Cargo.toml'],
        summaryHtml: hadDrift
          ? 'Resolved working-copy drift via <span class="summary-mono-ink">ord git sync</span>'
          : 'Verified clean colocated working copy via <span class="summary-mono-ink">ord git sync</span>',
        summaryMuted: true,
        summary: hadDrift
          ? 'Resolved uncommitted working-copy drift via ord git sync'
          : 'Verified clean colocated working copy via ord git sync'
      });
      announceSyncFeedback(
        hadDrift
          ? 'Resolved uncommitted drift via ord git sync.'
          : 'Working copy already clean via ord git sync.'
      );
      appendCliLog(
        '$ ord git sync',
        hadDrift
          ? 'Resolved uncommitted working-copy drift; colocated .ord <-> .git synced (0 drift).'
          : 'No uncommitted drift detected; colocated .ord <-> .git synced (0 drift).'
      );
      renderGitBridge();
      renderConflictQueue();
    });

    document.getElementById('apply-sync-btn').addEventListener('click', function () {
      var selected = getSelectedBridgeRevision();
      selected.status = 'Synced';
      selected.ordTree = selected.gitTree;
      state.data.repo.uncommittedDrift = 0;
      selected.dryRunOutput =
        'Applied: ord git sync completed (0 errors).\n= ' +
        selected.changeId +
        ' (' +
        selected.gitSha +
        ') synced\n~ ' +
        selected.ordRef +
        ' == ' +
        selected.gitRef;
      recordActionLogEntry({
        title: '.git Bridge Synced',
        actor: 'bridge',
        node: 'root',
        changeId: selected.changeId,
        bridgeId: selected.changeId,
        proofId: 'pcc_7c1b02e8',
        paths: (selected.files || []).map(function (f) { return f.path; }),
        summaryHtml:
          'Synchronized <span class="summary-mono-ink">' +
          escapeHtml(selected.changeId) +
          '</span> (' +
          escapeHtml(selected.ordRef) +
          ' → ' +
          escapeHtml(selected.gitRef) +
          ')',
        summaryMuted: true,
        summary: 'Synchronized ' + selected.changeId + ' via ord git sync'
      });
      announceSyncFeedback('Synced ' + selected.changeId + ' via ord git sync.');
      appendCliLog(
        '$ ord git sync',
        'Synchronized ' +
          selected.changeId +
          ' and aligned ' +
          selected.ordRef +
          ' -> ' +
          selected.gitRef +
          ' (0 conflicts, 0 drift)'
      );
      renderGitBridge();
      renderConflictQueue();
    });

    document.getElementById('refresh-dry-run-btn').addEventListener('click', function () {
      var selected = getSelectedBridgeRevision();
      appendCliLog('$ ord git push --dry-run origin main', selected.dryRunOutput);
      renderGitBridge();
      announceStatus('Refreshed dry-run preview for ' + selected.changeId + '.');
    });

    document.getElementById('run-sync-btn').addEventListener('click', function () {
      state.data.repo.uncommittedDrift = 0;
      state.data.bridgeRevisions.forEach(function (rev) {
        rev.status = 'Synced';
        rev.ordTree = rev.gitTree;
        rev.dryRunOutput =
          '= ' +
          rev.changeId +
          ' (' +
          rev.gitSha +
          ') synced\n~ ' +
          rev.ordRef +
          ' == ' +
          rev.gitRef +
          '\nNo changes required.';
      });
      recordActionLogEntry({
        title: '.git Bridge Synced',
        actor: 'bridge',
        node: 'root',
        changeId: 'ord-change-7c1b',
        bridgeId: 'ord-change-7c1b',
        proofId: 'pcc_7c1b02e8',
        paths: ['.ord/bridge/refs.json'],
        summaryHtml: 'Synchronized all colocated revisions alongside <span class="summary-mono-ink">.git</span>',
        summaryMuted: true,
        summary: 'Synchronized all colocated revisions via ord git sync'
      });
      announceSyncFeedback('Synced just now via ord git sync.');
      appendCliLog(
        '$ ord git sync',
        'Synchronized all colocated revisions; 0 parked, 0 drift.'
      );
      renderGitBridge();
      renderConflictQueue();
    });

    document.getElementById('rerun-proof-verify-btn').addEventListener('click', function () {
      var bundle = getSelectedProofBundle();
      runOfflineProofVerification(bundle, { log: true });
    });

    document.querySelectorAll('#proof-fault-simulator .fault-chip').forEach(function (chip) {
      chip.addEventListener('click', function () {
        var bundle = getSelectedProofBundle();
        var faults = getBundleFaults(bundle.bundleId);
        var faultKey = chip.getAttribute('data-fault');
        faults[faultKey] = !faults[faultKey];

        if (faultKey === 'scope' && faults.scope) {
          var currentPath = normalizeRepoPath(state.proofScopeInputs[bundle.bundleId] || '');
          var patterns = bundle.warrantScopePaths || [bundle.warrantScope];
          if (!currentPath || matchesWarrantScope(currentPath, patterns)) {
            state.proofScopeInputs[bundle.bundleId] =
              bundle.defaultOutOfScopePath || 'src/billing/charge.rs';
          }
        }

        state.proofDirty[bundle.bundleId] = true;
        delete state.resolverProofStatus[bundle.bundleId];
        var faultMsg =
          'Fault configuration updated for ' +
          bundle.bundleId +
          '. Click Re-verify Offline to evaluate.';
        var feedbackEl = document.getElementById('proof-verify-feedback');
        if (feedbackEl) {
          feedbackEl.textContent = faultMsg;
        }
        announceStatus(faultMsg);
        renderOfflineProofs();
      });
    });

    document.getElementById('reset-faults-btn').addEventListener('click', function () {
      var bundle = getSelectedProofBundle();
      state.proofFaults[bundle.bundleId] = {
        digest: false,
        signer: false,
        scope: false,
        parent: false
      };
      state.proofScopeInputs[bundle.bundleId] = '';
      state.proofHighlightKey = null;
      runOfflineProofVerification(bundle, { log: true });
    });

    var scopePathInput = document.getElementById('scope-path-input');
    if (scopePathInput) {
      scopePathInput.addEventListener('input', function () {
        var bundle = getSelectedProofBundle();
        updateWarrantTesterFeedback(bundle, true);
      });
      scopePathInput.addEventListener('keydown', function (e) {
        if (e.key === 'Enter') {
          e.preventDefault();
          var bundle = getSelectedProofBundle();
          updateWarrantTesterFeedback(bundle, true);
        }
      });
    }

    var testPathBtn = document.getElementById('test-path-btn');
    if (testPathBtn) {
      testPathBtn.addEventListener('click', function () {
        var bundle = getSelectedProofBundle();
        updateWarrantTesterFeedback(bundle, true);
      });
    }

    /* Action Log Workbench Events */
    var actionLogPanel = document.getElementById('view-action-log');
    if (actionLogPanel) {
      actionLogPanel.querySelectorAll('.filter-pill').forEach(function (pill) {
        pill.addEventListener('click', function () {
          state.actionLogFilter = pill.dataset.filter;
          var visibleCount = renderActionLog();
          announceStatus(formatActionStreamAnnouncement(visibleCount));
        });
      });

      actionLogPanel.querySelectorAll('.tree-node').forEach(function (nodeBtn) {
        nodeBtn.addEventListener('click', function () {
          var targetNode = nodeBtn.dataset.node;
          state.actionLogNode = state.actionLogNode === targetNode ? 'all' : targetNode;
          var visibleCount = renderActionLog();
          announceStatus(formatActionStreamAnnouncement(visibleCount));
        });
      });

      var actionCardsEl = document.getElementById('action-cards');
      if (actionCardsEl) {
        actionCardsEl.addEventListener('click', function (event) {
          var target = event.target;
          if (target.closest('#preview-undo-btn')) {
            syncSharedRevisionContext('4091', {});
            state.actionLogDryRunOpen = !state.actionLogDryRunOpen;
            renderActionLog();
            appendCliLog(
              '$ ord undo --run 8f2a --dry-run',
              'Dry-run ready: 2 files restored (src/auth/token.rs, src/auth/session.rs), #4092 preserved.'
            );
            return;
          }
          if (target.closest('#cancel-undo-btn')) {
            state.actionLogDryRunOpen = false;
            renderActionLogUndoPanel();
            return;
          }
          if (target.closest('#confirm-undo-btn')) {
            var op4091 = findActionLogEntryById('4091');
            if (op4091) {
              op4091.reverted = true;
            }
            state.actionLogUndoConfirmed = true;
            state.actionLogDryRunOpen = true;
            renderActionLog();
            var feedbackEl = document.getElementById('undo-feedback');
            var msg = feedbackEl
              ? feedbackEl.textContent.trim()
              : 'Executed: ord undo --run 8f2a (2 files restored, #4092 preserved)';
            announceStatus(msg);
            appendCliLog('$ ord undo --run 8f2a', msg);
            return;
          }
          var card = target.closest('.action-card');
          if (!card) return;
          if (target.closest('button') && !target.closest('.action-card-select')) return;
          var cardId = card.dataset.id;
          syncSharedRevisionContext(cardId, {});
          var proofRunStatus = document.getElementById('proof-run-status');
          if (proofRunStatus) proofRunStatus.classList.add('is-hidden');
          renderActionLog();
          renderConflictResolver();
          renderGitBridge();
          renderOfflineProofs();
          window.history.replaceState(null, '', serializeHashRoute(state.activeView));
        });
      }

      var tablistEl = actionLogPanel.querySelector('.inspector-tabs');
      if (
        window.OrdKeyboardWidgets &&
        typeof window.OrdKeyboardWidgets.bindTablist === 'function' &&
        tablistEl
      ) {
        actionLogTablist = window.OrdKeyboardWidgets.bindTablist(tablistEl, {
          activeId: state.actionLogTab,
          onSelect: function (tabId) {
            if (!tabId) return;
            state.actionLogTab = tabId;
            renderActionLogInspector();
          }
        });
      } else {
        actionLogPanel.querySelectorAll('.inspector-tab').forEach(function (tab) {
          tab.addEventListener('click', function () {
            state.actionLogTab = tab.dataset.tab;
            renderActionLogInspector();
          });
        });
      }

      var reverifyProofBtn = document.getElementById('reverify-proof-btn');
      if (reverifyProofBtn) {
        reverifyProofBtn.addEventListener('click', function () {
          state.actionLogVerifyCount += 1;
          var action = getSelectedActionLogEntry();
          if (!action) return;
          var proofCtx = getProofContextForAction(action);
          var bundle = proofCtx ? proofCtx.bundle : null;
          var cliCmd = bundle
            ? 'ord proof verify ' + bundle.filePath + ' --json'
            : action.proof.cliCmd;
          var verification = bundle ? evaluateProofBundle(bundle) : null;
          if (bundle && verification) {
            state.proofVerifications[bundle.bundleId] = verification;
            state.proofDirty[bundle.bundleId] = false;
            delete state.resolverProofStatus[bundle.bundleId];
          }
          var msg = '';
          var verdictKind = verification ? verification.verdict : 'accepted';
          if (verdictKind === 'refused') {
            var code =
              verification.firstRefusal && verification.firstRefusal.code
                ? verification.firstRefusal.code
                : 'PROOF_REFUSED';
            msg =
              'REFUSED (EXIT 1): Local check #' +
              state.actionLogVerifyCount +
              ' failed: ' +
              cliCmd +
              ' -> ' +
              code +
              ' (0 network calls)';
          } else if (verdictKind === 'incomplete') {
            msg =
              'INCOMPLETE (EXIT 2): Local check #' +
              state.actionLogVerifyCount +
              ': ' +
              cliCmd +
              ' -> missing [' +
              verification.missingObjects.join(', ') +
              '] (0 network calls)';
          } else {
            msg =
              'OK: Local check #' +
              state.actionLogVerifyCount +
              ' passed: ' +
              cliCmd +
              ' -> ACCEPTED (EXIT 0) (0 network calls)';
          }
          renderActionLog();
          renderConflictResolver();
          renderOfflineProofs();
          var proofRunStatus = document.getElementById('proof-run-status');
          if (proofRunStatus) {
            proofRunStatus.textContent = msg;
            proofRunStatus.classList.remove('is-hidden');
            proofRunStatus.classList.toggle('is-refused', verdictKind === 'refused');
            proofRunStatus.classList.toggle('is-incomplete', verdictKind === 'incomplete');
          }
          announceStatus(msg);
          appendCliLog('$ ' + cliCmd, msg);
        });
      }

      var openOfflineProofsBtn = document.getElementById('al-open-offline-proofs-btn');
      if (openOfflineProofsBtn) {
        openOfflineProofsBtn.addEventListener('click', function () {
          var action = getSelectedActionLogEntry();
          if (action && action.proofId) {
            state.selectedProofId = action.proofId;
            renderOfflineProofs();
          }
          switchView('offline-proofs');
        });
      }

      var filterByWarrantBtn = document.getElementById('filter-by-warrant-btn');
      if (filterByWarrantBtn) {
        filterByWarrantBtn.addEventListener('click', function () {
          var action = getSelectedActionLogEntry();
          if (!action) return;
          state.actionLogNode = action.node || action.delegationNode || 'all';
          state.actionLogFilter = 'all';
          var visibleCount = renderActionLog();
          announceStatus(formatActionStreamAnnouncement(visibleCount));
        });
      }

      var resetFiltersBtn = document.getElementById('reset-filters-btn');
      if (resetFiltersBtn) {
        resetFiltersBtn.addEventListener('click', function () {
          state.actionLogFilter = 'all';
          state.actionLogNode = 'all';
          var visibleCount = renderActionLog();
          announceStatus('Filters reset. ' + formatActionStreamAnnouncement(visibleCount));
        });
      }
    }

    /* View 5: Rehearsal Matrix Events */
    document.getElementById('rehearsal-refresh-inventory-btn').addEventListener('click', function () {
      var cmd = '$ ord rehearse inventory --json';
      var jsonOut = cliEnvelope('rehearse inventory', buildRehearsalInventoryPayload());
      state.rehearsalLastCmd = cmd;
      state.rehearsalLastJson = jsonOut;
      var invMsg = 'Refreshed candidate inventory (4 listed, 3 ready, 1 missing head).';
      document.getElementById('rehearsal-feedback').textContent = invMsg;
      announceStatus(invMsg);
      appendCliLog(cmd, jsonOut);
      renderRehearsalMatrix();
    });

    document.getElementById('rehearsal-base-select').addEventListener('change', function (e) {
      state.data.rehearsal.base = e.target.value;
      var cmd = '$ ord rehearse pairs --base ' + state.data.rehearsal.base + ' --json';
      var payload = buildRehearsalPairsPayload();
      var jsonOut = cliEnvelope('rehearse pairs', payload);
      state.rehearsalLastCmd = cmd;
      state.rehearsalLastJson = jsonOut;
      appendCliLog(cmd, jsonOut);
      var pairCount = payload.pairs.length;
      announceStatus(
        'Rehearsal base set to ' +
          state.data.rehearsal.base +
          ' (' +
          pairCount +
          (pairCount === 1 ? ' pair' : ' pairs') +
          ').'
      );
      renderRehearsalMatrix();
    });

    document.getElementById('rehearsal-open-resolver-btn').addEventListener('click', function () {
      state.selectedConflictId = 'token-rs';
      renderConflictResolver();
      switchView('conflict-resolver');
    });

    document.getElementById('rehearsal-copy-cmd-btn').addEventListener('click', function () {
      var cmd = '$ ord rehearse pairs --base ' + state.data.rehearsal.base + ' --json';
      var jsonOut = cliEnvelope('rehearse pairs', buildRehearsalPairsPayload());
      state.rehearsalLastCmd = cmd;
      state.rehearsalLastJson = jsonOut;
      var copyMsg = 'Logged command: ' + cmd;
      document.getElementById('rehearsal-feedback').textContent = copyMsg;
      announceStatus(copyMsg);
      appendCliLog(cmd, jsonOut);
      renderRehearsalMatrix();
    });

    var rehearsalCopyJsonBtn = document.getElementById('rehearsal-copy-json-btn');
    if (rehearsalCopyJsonBtn) {
      rehearsalCopyJsonBtn.addEventListener('click', function () {
        var formatted = formatCliJson(
          state.rehearsalLastJson || cliEnvelope('rehearse pairs', buildRehearsalPairsPayload())
        );
        copyCliText(formatted, rehearsalCopyJsonBtn);
        var copyJsonMsg = 'Copied formatted rehearsal JSON payload.';
        document.getElementById('rehearsal-feedback').textContent = copyJsonMsg;
        announceStatus(copyJsonMsg);
      });
    }

    var rehearsalToggleJsonBtn = document.getElementById('rehearsal-toggle-json-btn');
    if (rehearsalToggleJsonBtn) {
      rehearsalToggleJsonBtn.addEventListener('click', function () {
        state.rehearsalJsonExpanded = !state.rehearsalJsonExpanded;
        renderRehearsalMatrix();
        announceStatus(
          state.rehearsalJsonExpanded
            ? 'Expanded rehearsal CLI JSON output.'
            : 'Collapsed rehearsal CLI JSON output.'
        );
      });
    }

    /* View 6: Agent Guardrails Events */
    document.querySelectorAll('#agent-status-filters .status-chip-btn').forEach(function (btn) {
      btn.addEventListener('click', function () {
        state.agentStatusFilter = btn.getAttribute('data-run-status');
        var flag =
          state.agentStatusFilter === 'all' ? '' : ' --status ' + state.agentStatusFilter;
        var matching =
          state.agentStatusFilter === 'all'
            ? state.data.agentGuardrails.runs
            : state.data.agentGuardrails.runs.filter(function (r) {
                return r.status === state.agentStatusFilter;
              });
        appendCliLog(
          '$ ord agent list' + flag + ' --json',
          cliEnvelope('agent list', {
            status_filter: state.agentStatusFilter,
            runs: matching.map(function (r) {
              return { prefix: r.prefix, status: r.status, workload: r.workload, ops: r.ops };
            })
          })
        );
        var filterLabel = (btn.textContent || state.agentStatusFilter || '').trim();
        announceStatus(
          'Showing ' +
            matching.length +
            (matching.length === 1 ? ' run' : ' runs') +
            ' for ' +
            filterLabel +
            ' filter.'
        );
        renderAgentGuardrails();
      });
    });

    document.getElementById('agent-mode-diff-btn').addEventListener('click', function () {
      state.agentPaneMode = 'diff';
      var run = state.data.agentGuardrails.runs.find(function (r) {
        return r.prefix === state.selectedAgentRun;
      });
      if (run) {
        appendCliLog(
          '$ ord agent diff ' + run.prefix + ' --json',
          cliEnvelope('agent diff', { run_id: run.run_id, files: run.files.length })
        );
      }
      announceStatus(
        run ? 'Showing Unified Diff for ' + run.prefix + '.' : 'Showing Unified Diff.'
      );
      renderAgentGuardrails();
    });

    document.getElementById('agent-mode-stat-btn').addEventListener('click', function () {
      state.agentPaneMode = 'stat';
      var run = state.data.agentGuardrails.runs.find(function (r) {
        return r.prefix === state.selectedAgentRun;
      });
      if (run) {
        appendCliLog(
          '$ ord agent diff ' + run.prefix + ' --stat --json',
          cliEnvelope('agent diff', { run_id: run.run_id, stat: run.files })
        );
      }
      announceStatus(
        run ? 'Showing File Stat for ' + run.prefix + '.' : 'Showing File Stat.'
      );
      renderAgentGuardrails();
    });

    document.getElementById('agent-profile-select').addEventListener('change', function (e) {
      state.selectedAgentProfile = e.target.value;
      var policy =
        state.data.agentGuardrails.policies[state.selectedAgentProfile] ||
        state.data.agentGuardrails.policies.default;
      var flag =
        state.selectedAgentProfile === 'default' ? '' : ' --profile ' + state.selectedAgentProfile;
      appendCliLog('$ ord agent policy' + flag + ' --json', cliEnvelope('agent policy', policy));
      var profileLabel =
        state.selectedAgentProfile === 'default' ? 'default' : state.selectedAgentProfile;
      announceStatus('Loaded ' + profileLabel + ' guardrail profile (' + policy.name + ').');
      renderAgentGuardrails();
    });

    document.getElementById('agent-close-dead-btn').addEventListener('click', function () {
      var run = state.data.agentGuardrails.runs.find(function (r) {
        return r.prefix === state.selectedAgentRun;
      });
      if (!run || run.status !== 'dead') return;
      run.status = 'closed';
      run.ended_at = '2026-12-23T16:00:00Z';
      var closeMsg =
        'Closed dead run ' + run.prefix + ' via Device-signed RUN_CLOSED operation.';
      document.getElementById('agent-action-feedback').textContent = closeMsg;
      announceStatus(closeMsg);
      appendCliLog(
        '$ ord agent close ' + run.prefix + ' --json',
        cliEnvelope('agent close', {
          closed_runs: [run.run_id],
          status: 'closed'
        })
      );
      renderAgentGuardrails();
    });

    /* View 7: Op Diff & Evolog Events */
    document.getElementById('opdiff-range-select').addEventListener('change', function (e) {
      state.selectedOpDiffRange = e.target.value;
      var diff = state.data.opDiffEvolog.diffs[state.selectedOpDiffRange];
      if (diff) {
        appendCliLog(
          '$ ord op diff --from ' + diff.from + ' --to ' + diff.to + ' --stat --json',
          cliEnvelope('op diff', diff)
        );
        var branchCount = diff.branches ? diff.branches.length : 0;
        var pathCount = diff.stat ? diff.stat.length : 0;
        announceStatus(
          'Loaded operation diff ' +
            diff.from +
            ' to ' +
            diff.to +
            ' (' +
            branchCount +
            (branchCount === 1 ? ' branch delta, ' : ' branch deltas, ') +
            pathCount +
            (pathCount === 1 ? ' changed path).' : ' changed paths).')
        );
      }
      renderOpDiffEvolog();
    });

    document.getElementById('opdiff-redo-btn').addEventListener('click', function () {
      var redo = state.data.opDiffEvolog.redoResult;
      var exists = state.data.opDiffEvolog.operations.some(function (op) {
        return op.op_id === redo.new_op_id;
      });
      if (!exists) {
        state.data.opDiffEvolog.operations.unshift({
          op_id: redo.new_op_id,
          op_type: 'redo',
          timestamp: '2026-12-23T16:02:00Z',
          signer: 'human-local-4092',
          working_copy: redo.restored_working_copy,
          description: 'redo ' + redo.redone_op
        });
      }
      state.selectedOpLogId = redo.new_op_id;
      var redoMsg = 'Redone ' + redo.redone_op + ' as ' + redo.new_op_id + '.';
      document.getElementById('opdiff-feedback').textContent = redoMsg;
      announceStatus(redoMsg);
      appendCliLog('$ ord redo --json', cliEnvelope('redo', redo));
      renderOpDiffEvolog();
    });

    document.getElementById('evolog-rev-select').addEventListener('change', function (e) {
      state.selectedEvologRev = e.target.value;
      var evo = state.data.opDiffEvolog.evologByRev[state.selectedEvologRev];
      if (evo) {
        appendCliLog(
          '$ ord evolog -r ' + state.selectedEvologRev + ' --stat --json',
          cliEnvelope('evolog', evo)
        );
        var snapCount = evo.entries ? evo.entries.length : 0;
        announceStatus(
          'Loaded evolution log for ' +
            state.selectedEvologRev +
            ' (' +
            snapCount +
            (snapCount === 1 ? ' predecessor snapshot).' : ' predecessor snapshots).')
        );
      }
      renderOpDiffEvolog();
    });

    /* View 8: Key Trust & Blame Events */
    document.getElementById('blame-file-select').addEventListener('change', function (e) {
      state.selectedBlameFile = e.target.value;
      var lines = state.data.keyTrustBlame.blameFiles[state.selectedBlameFile] || [];
      appendCliLog(
        '$ ord blame ' + state.selectedBlameFile + ' --json',
        cliEnvelope('blame', { path: state.selectedBlameFile, lines: lines })
      );
      announceStatus(
        'Loaded blame for ' +
          state.selectedBlameFile +
          ' (' +
          lines.length +
          (lines.length === 1 ? ' annotated line).' : ' annotated lines).')
      );
      renderKeyTrustBlame();
    });

    document.getElementById('provenance-revset-select').addEventListener('change', function (e) {
      state.selectedProvenanceRevset = e.target.value;
      var prov = state.data.keyTrustBlame.provenanceByRevset[state.selectedProvenanceRevset];
      if (prov) {
        appendCliLog(
          '$ ord provenance ' + state.selectedProvenanceRevset + ' --format json',
          cliEnvelope('provenance', prov)
        );
        var humanCount = prov.human_signers ? prov.human_signers.length : 0;
        var agentCount = prov.agent_runs ? prov.agent_runs.length : 0;
        announceStatus(
          'Loaded provenance for ' +
            state.selectedProvenanceRevset +
            ' (' +
            humanCount +
            (humanCount === 1 ? ' human signer, ' : ' human signers, ') +
            agentCount +
            (agentCount === 1 ? ' agent run).' : ' agent runs).')
        );
      }
      renderKeyTrustBlame();
    });

    /* View 9: Hosted Policy Gates Events */
    document.getElementById('hosted-toggle-sync-btn').addEventListener('click', function () {
      var st = state.data.hostedPolicy.status;
      st.sync_enabled = !st.sync_enabled;
      var subcmd = st.sync_enabled ? 'enable-sync' : 'disable-sync';
      var syncMsg = st.sync_enabled
        ? 'Local transfer gate enabled (offline pin unchanged).'
        : 'Local transfer gate disabled; proofs and active policy unchanged.';
      document.getElementById('hosted-sync-feedback').textContent = syncMsg;
      announceStatus(syncMsg);
      appendCliLog(
        '$ ord hosted ' + subcmd + ' && ord hosted status --json',
        cliEnvelope('hosted status', st)
      );
      renderHostedPolicy();
    });

    document.getElementById('hosted-preset-select').addEventListener('change', function (e) {
      state.selectedHostedPreset = e.target.value;
      var preset = state.data.hostedPolicy.previewPresets[state.selectedHostedPreset];
      if (preset) {
        appendCliLog(
          '$ ord hosted preview --target ' + preset.target + ' --json',
          cliEnvelope('hosted preview', preset)
        );
        announceStatus(
          'Loaded enrollment preview for ' +
            preset.target +
            ' (' +
            preset.retention_days +
            'd retention).'
        );
      }
      renderHostedPolicy();
    });

    document.getElementById('hosted-release-select').addEventListener('change', function (e) {
      state.selectedHostedRelease = e.target.value;
      document.getElementById('hosted-policy-feedback').textContent = '';
      var rel = state.data.hostedPolicy.policyReleases.find(function (r) {
        return r.id === state.selectedHostedRelease;
      });
      announceStatus(
        rel
          ? 'Selected policy release ' +
              rel.id +
              ' (v' +
              rel.version +
              ', ' +
              (rel.activated ? 'active' : 'staged') +
              ').'
          : 'Selected policy release ' + state.selectedHostedRelease + '.'
      );
      renderHostedPolicy();
    });

    document.getElementById('hosted-dry-run-btn').addEventListener('click', function () {
      var rel = state.data.hostedPolicy.policyReleases.find(function (r) {
        return r.id === state.selectedHostedRelease;
      });
      if (!rel) return;
      var dryRunMsg =
        'Dry-run PASS for ' + rel.id + ' (signature & chain verified; not activated).';
      document.getElementById('hosted-policy-feedback').textContent = dryRunMsg;
      announceStatus(dryRunMsg);
      appendCliLog(
        '$ ord hosted policy-import ' + rel.id + ' --dry-run --json',
        cliEnvelope('hosted policy-import', Object.assign({ dry_run: true }, rel))
      );
    });

    document.getElementById('hosted-activate-policy-btn').addEventListener('click', function () {
      var rel = state.data.hostedPolicy.policyReleases.find(function (r) {
        return r.id === state.selectedHostedRelease;
      });
      if (!rel || rel.activated) return;
      rel.activated = true;
      state.data.hostedPolicy.status.active_policy_version = rel.version;
      var activateMsg = 'Activated signed policy v' + rel.version + ' from ' + rel.id + '.';
      document.getElementById('hosted-policy-feedback').textContent = activateMsg;
      announceStatus(activateMsg);
      appendCliLog(
        '$ ord hosted policy-import ' + rel.id + ' --json',
        cliEnvelope('hosted policy-import', Object.assign({ dry_run: false }, rel))
      );
      renderHostedPolicy();
    });

    /* CLI Drawer, Settings Popover & Mobile Navigation Drawer */
    var cliDrawer = document.getElementById('cli-drawer');
    var toggleCliBtn = document.getElementById('toggle-cli-btn');
    var closeCliBtn = document.getElementById('close-cli-btn');
    var settingsPopover = document.getElementById('settings-popover');
    var toggleSettingsBtn = document.getElementById('toggle-settings-btn');
    var closeSettingsBtn = document.getElementById('close-settings-btn');
    var resetFixturesBtn = document.getElementById('reset-fixtures-btn');

    function setOverlayOpen(overlay, triggerBtn, isOpen, options) {
      var opts = options || {};
      var wasFocusInside = overlay.contains(document.activeElement);
      if (!isOpen && wasFocusInside) {
        if (!moveFocusSafely([triggerBtn])) {
          triggerBtn.focus();
        }
      }
      overlay.classList.toggle('is-open', isOpen);
      triggerBtn.setAttribute('aria-expanded', String(isOpen));
      if (opts.rootClass) {
        document.documentElement.classList.toggle(opts.rootClass, isOpen);
      }
      if (isOpen && opts.initialFocusEl) {
        if (!moveFocusSafely([opts.initialFocusEl])) {
          opts.initialFocusEl.focus();
        }
      }
    }

    function openCliDrawer() {
      setOverlayOpen(cliDrawer, toggleCliBtn, true, { rootClass: 'cli-drawer-open', initialFocusEl: closeCliBtn });
    }
    function closeCliDrawer() {
      setOverlayOpen(cliDrawer, toggleCliBtn, false, { rootClass: 'cli-drawer-open' });
    }
    function openSettingsPopover() {
      setOverlayOpen(settingsPopover, toggleSettingsBtn, true, { initialFocusEl: resetFixturesBtn });
    }
    function closeSettingsPopover() {
      setOverlayOpen(settingsPopover, toggleSettingsBtn, false);
    }

    var mobileNavCtrl =
      window.OrdAriaState && typeof window.OrdAriaState.bindMobileNavDrawer === 'function'
        ? window.OrdAriaState.bindMobileNavDrawer({
            trigger: '#toggle-mobile-nav-btn',
            panel: '#mobile-nav-drawer',
            initialFocusEl: '#repo-selector',
            setOverlayOpen: setOverlayOpen
          })
        : null;

    toggleCliBtn.addEventListener('click', function () {
      if (cliDrawer.classList.contains('is-open')) {
        closeCliDrawer();
      } else {
        openCliDrawer();
      }
    });
    closeCliBtn.addEventListener('click', function () {
      closeCliDrawer();
    });

    var cliFilterBtn = document.getElementById('cli-filter-btn');
    var cliFilterInput = document.getElementById('cli-filter-input');
    var cliFilterClearBtn = document.getElementById('cli-filter-clear-btn');
    var cliClearBtn = document.getElementById('cli-clear-btn');
    var cliCommandForm = document.getElementById('cli-command-form');
    var cliCommandInput = document.getElementById('cli-command-input');

    if (cliFilterBtn) {
      cliFilterBtn.addEventListener('click', function () {
        state.cliFilterOpen = !state.cliFilterOpen;
        renderCliDrawer();
        if (state.cliFilterOpen && cliFilterInput) {
          cliFilterInput.focus();
        }
      });
    }
    if (cliFilterInput) {
      cliFilterInput.addEventListener('input', function () {
        state.cliFilterQuery = cliFilterInput.value;
        renderCliDrawer();
      });
    }
    if (cliFilterClearBtn) {
      cliFilterClearBtn.addEventListener('click', function () {
        state.cliFilterQuery = '';
        renderCliDrawer();
        if (cliFilterInput) cliFilterInput.focus();
      });
    }
    if (cliClearBtn) {
      cliClearBtn.addEventListener('click', function () {
        state.cliLog = [];
        renderCliDrawer();
        announceStatus('Cleared ord CLI command log.');
      });
    }
    document.querySelectorAll('#cli-quick-chips .cli-chip-btn').forEach(function (chip) {
      chip.addEventListener('click', function () {
        var cmd = chip.getAttribute('data-quick-cmd');
        if (cliCommandInput) {
          cliCommandInput.value = cmd;
        }
        executeCliCommand(cmd);
      });
    });
    if (cliCommandForm && cliCommandInput) {
      cliCommandForm.addEventListener('submit', function (e) {
        e.preventDefault();
        var raw = cliCommandInput.value.trim();
        if (!raw) return;
        cliCommandInput.value = '';
        executeCliCommand(raw);
      });
    }

    toggleSettingsBtn.addEventListener('click', function () {
      if (settingsPopover.classList.contains('is-open')) {
        closeSettingsPopover();
      } else {
        openSettingsPopover();
      }
    });
    closeSettingsBtn.addEventListener('click', function () {
      closeSettingsPopover();
    });
    resetFixturesBtn.addEventListener('click', function () {
      var currentView = state.activeView;
      state = createInitialState();
      state.activeView = currentView;
      if (window.OrdWorkingCopy && typeof window.OrdWorkingCopy.reset === 'function') {
        window.OrdWorkingCopy.reset();
      }
      if (window.OrdPrWorkbench && typeof window.OrdPrWorkbench.reset === 'function') {
        window.OrdPrWorkbench.reset();
      }
      [
        'resolver-save-feedback',
        'proof-verify-feedback',
        'rehearsal-feedback',
        'agent-action-feedback',
        'opdiff-feedback',
        'key-trust-feedback',
        'hosted-sync-feedback',
        'hosted-policy-feedback'
      ].forEach(function (id) {
        var el = document.getElementById(id);
        if (el) el.textContent = '';
      });
      var proofRunStatus = document.getElementById('proof-run-status');
      if (proofRunStatus) {
        proofRunStatus.textContent = '';
        proofRunStatus.classList.add('is-hidden');
      }
      moveFocusSafely([toggleSettingsBtn]);
      renderAll();
      closeSettingsPopover();
      announceStatus('Prototype fixtures reset to initial state.');
    });

    document.addEventListener('keydown', function (e) {
      if (e.key !== 'Escape') return;
      var moreMenu = document.getElementById('more-views-menu');
      if (moreMenu && moreMenu.open) {
        e.preventDefault();
        moreMenu.open = false;
        var summary = moreMenu.querySelector('summary');
        if (summary) summary.focus();
        return;
      }
      if (settingsPopover.classList.contains('is-open')) {
        e.preventDefault();
        closeSettingsPopover();
        return;
      }
      if (cliDrawer.classList.contains('is-open')) { e.preventDefault(); closeCliDrawer(); return; }
      if (mobileNavCtrl && mobileNavCtrl.isOpen()) { e.preventDefault(); mobileNavCtrl.close(); }
    });

    window.addEventListener('hashchange', function () {
      if (window.location.hash) {
        applyHashRoute(window.location.hash);
      }
    });
  }

  function renderAll() {
    renderConflictResolver();
    renderGitBridge();
    renderOfflineProofs();
    renderActionLog();
    renderRehearsalMatrix();
    renderAgentGuardrails();
    renderOpDiffEvolog();
    renderKeyTrustBlame();
    renderHostedPolicy();
    renderCliDrawer();
  }

  window.OrdAppBridge = { appendCliLog: appendCliLog, announceStatus: announceStatus, announceAlert: announceAlert };
  wireEvents();
  renderAll();
  if (window.location.hash) {
    applyHashRoute(window.location.hash);
  } else if (VIEW_TITLES[state.activeView]) {
    document.title = VIEW_TITLES[state.activeView];
  }
})();
