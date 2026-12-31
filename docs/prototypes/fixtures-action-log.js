/* Action Log local JSON fixtures (lazy-loaded). */
(function (global) {
  'use strict';
  var patch = {
  delegationTree: [
    {
      id: 'root',
      label: 'Repo Root',
      indent: 0,
      meta: null,
      scope: null
    },
    {
      id: 'human:dan',
      label: 'Human: dan',
      indent: 1,
      meta: 'Local device key (#4092)',
      scope: null
    },
    {
      id: 'agent:refactor-bot',
      label: 'agent:refactor-bot',
      indent: 2,
      meta: 'Warrant acw_4092_8f2a · TTL 42m',
      scope: 'scope: src/auth/*'
    }
  ],

  actionLog: [
    {
      opId: 'op_91f4c2',
      command: 'ord agent --scope "src/auth/*" -- claude "update ttl clock"',
      changeId: 'ord-change-3e90',
      actorType: 'agent',
      actorLabel: 'Agent Run #8f2a',
      delegationNode: 'agent:refactor-bot',
      runId: '8f2a',
      timestamp: '15:52:10',
      status: '2 conflicts',
      reversible: true,
      reverted: false,
      preservedLabel: '#4092',
      paths: ['src/auth/token.rs', 'src/session/store.rs'],
      files: [
        {
          path: 'src/auth/token.rs',
          stats: '+3 -2',
          conflicted: true,
          conflictId: 'token-rs',
          lines: [
            { kind: 'ctx', num: '41', text: '  pub fn refresh_token(&self, session: &Session) -> Duration {' },
            { kind: 'del', num: '42', text: '-   if token.is_legacy() { return Duration::from_secs(0); }' },
            { kind: 'del', num: '43', text: '-   let ttl = self.config.max_age;' },
            { kind: 'add', num: '42', text: '+   if token.is_legacy() { return self.reject_legacy_ttl(); }' },
            { kind: 'add', num: '43', text: '+   let ttl = self.config.sliding_refresh_window();' },
            { kind: 'add', num: '44', text: '+   self.audit_log.record_check(session.id());' },
            { kind: 'ctx', num: '45', text: '    session.extend_expiry(ttl)' }
          ]
        },
        {
          path: 'src/session/store.rs',
          stats: '+2 -1',
          conflicted: true,
          conflictId: 'store-rs',
          lines: [
            { kind: 'ctx', num: '88', text: '  pub fn evict_expired(&mut self, now: Instant) {' },
            { kind: 'del', num: '89', text: '-   self.entries.retain(|_, s| s.expires_at > now);' },
            { kind: 'add', num: '89', text: '+   let cutoff = self.sliding_deadline(now);' },
            { kind: 'add', num: '90', text: '+   self.entries.retain(|_, s| s.expires_at > cutoff);' },
            { kind: 'ctx', num: '91', text: '  }' }
          ]
        }
      ],
      summary: 'Agent run updated token TTL clock and session eviction; 2 files marked conflicted against Human #4092 working copy.',
      proofId: 'pcc_8f2a9c41'
    },
    {
      opId: 'op_91f3a8',
      command: 'ord save -m "add 30s clock skew to verify_ttl"',
      changeId: 'ord-change-4092',
      actorType: 'human',
      actorLabel: 'Human #4092',
      delegationNode: 'human:dan',
      runId: null,
      timestamp: '15:49:22',
      status: 'Signed',
      reversible: true,
      reverted: false,
      preservedLabel: 'prior checkpoints',
      paths: ['src/auth/token.rs', 'src/session/store.rs'],
      files: [
        {
          path: 'src/auth/token.rs',
          stats: '+2 -1',
          conflicted: false,
          conflictId: 'token-rs',
          lines: [
            { kind: 'ctx', num: '42', text: '  pub fn verify_ttl(claims: &Claims) -> bool {' },
            { kind: 'del', num: '43', text: '-   claims.exp > SystemTime::now().as_secs()' },
            { kind: 'add', num: '43', text: '+   let skew = Duration::from_secs(30);' },
            { kind: 'add', num: '44', text: '+   claims.exp + skew > now_utc()' },
            { kind: 'ctx', num: '45', text: '  }' }
          ]
        },
        {
          path: 'src/session/store.rs',
          stats: '+1 -1',
          conflicted: false,
          conflictId: 'store-rs',
          lines: [
            { kind: 'ctx', num: '114', text: '  pub fn evict_expired(&mut self, cutoff: u64) {' },
            { kind: 'del', num: '115', text: '-   self.entries.retain(|_, v| v.expires_at > cutoff);' },
            { kind: 'add', num: '115', text: '+   self.entries.retain(|_, v| v.expires_at >= cutoff);' },
            { kind: 'ctx', num: '116', text: '  }' }
          ]
        }
      ],
      summary: 'Saved local working-copy snapshot with ML-DSA-87 + ECDSA P-384 operation signature to .ord/objects.',
      proofId: 'pcc_7c1b02e8'
    },
    {
      opId: 'op_91f1d0',
      command: 'ord git sync',
      changeId: 'ord-change-7c1b',
      actorType: 'bridge',
      actorLabel: 'Git Bridge',
      delegationNode: 'root',
      runId: null,
      timestamp: '15:41:05',
      status: '1 parked',
      reversible: true,
      reverted: false,
      preservedLabel: '.git HEAD',
      paths: ['src/git/bridge.rs', 'Cargo.toml'],
      files: [
        {
          path: 'src/git/bridge.rs',
          stats: '+2 -1',
          conflicted: false,
          conflictId: null,
          lines: [
            { kind: 'ctx', num: '41', text: '  let head_ref = ctx.resolve_git_head()?;' },
            { kind: 'del', num: '42', text: '- export_ref("refs/heads/main", "refs/heads/main")?;' },
            { kind: 'add', num: '42', text: '+ export_ref("refs/ord/heads/main", "refs/heads/main")?;' },
            { kind: 'add', num: '43', text: '+ record_parked_revision("ord-change-7c1b")?;' },
            { kind: 'ctx', num: '44', text: '  ctx.verify_colocation_trees()?;' }
          ]
        },
        {
          path: 'Cargo.toml',
          stats: '+2 -0',
          conflicted: false,
          conflictId: null,
          lines: [
            { kind: 'ctx', num: '20', text: '  pqvcs-keystore = { path = "../pqvcs-keystore" }' },
            { kind: 'add', num: '21', text: '+ gix-ref = { version = "0.49", default-features = false }' },
            { kind: 'add', num: '22', text: '+ thiserror = "2.0"' },
            { kind: 'ctx', num: '23', text: '  aws-lc-rs = "1.19"' }
          ]
        }
      ],
      summary: 'Imported colocated .git commit a4f9d21 and parked ord-change-7c1b pending explicit bridge apply.',
      proofId: 'pcc_7c1b02e8'
    },
    {
      opId: 'op_91e902',
      command: 'ord git sync',
      changeId: 'ord-change-1b04',
      actorType: 'bridge',
      actorLabel: 'Git Bridge',
      delegationNode: 'root',
      runId: null,
      timestamp: '15:20:41',
      status: 'Synced',
      reversible: true,
      reverted: false,
      preservedLabel: '.git refs',
      paths: ['README.md'],
      files: [
        {
          path: 'README.md',
          stats: '+2 -1',
          conflicted: false,
          conflictId: null,
          lines: [
            { kind: 'ctx', num: '38', text: '  Run `ord git sync` to synchronize colocated `.ord` and `.git` refs.' },
            { kind: 'del', num: '39', text: '- Mappings are stored internally in `.ord/bridge.log`.' },
            { kind: 'add', num: '39', text: '+ Inspect mappings offline with `ord git mapping --json`.' },
            { kind: 'add', num: '40', text: '+ Preview remote ref updates with `ord git push --dry-run origin main`.' },
            { kind: 'ctx', num: '41', text: '  Trees match identically (tree 72b09f3e55c0).' }
          ]
        }
      ],
      summary: 'Synchronized refs/ord/heads/main -> refs/heads/main (tree 72b09f3e55c0).',
      proofId: 'pcc_1b049a12'
    }
  ]
  };
  patch.actionLogOrder = ['4092', '4091', '4090'];
  patch.actionLogTree = [
    { id: 'root', label: 'Repo Root', indent: 0, kind: 'root' },
    { id: 'human:dan', label: '├─ Human: dan', indent: 1, kind: 'human' },
    {
      id: 'agent:refactor-bot',
      label: 'agent:refactor-bot',
      indent: 2,
      kind: 'agent',
      meta: 'Warrant #w-92 · TTL 42m',
      scope: 'scope: src/auth/*'
    }
  ];
  patch.actionLogUndo = {
    targetRevId: '4091',
    runId: '8f2a',
    badgeId: 'card-4091-badge',
    badgeLabel: 'Agent Run #8f2a',
    confirmButtonLabel: 'Confirm ord undo --run 8f2a',
    warrantTag: 'Warrant #w-92',
    impactSummary: '2 files restored, #4092 preserved',
    dryRunMessage: 'Dry-run ready: 2 files restored (src/auth/token.rs, src/auth/session.rs), #4092 preserved.',
    confirmMessage: 'Executed: ' + (global.OrdCliBuilders ? global.OrdCliBuilders.buildUndoRunCommand({ runId: '8f2a', yes: true }) : 'ord undo --run 8f2a --yes') + ' (2 files restored, #4092 preserved)',
    feedbackMessage: 'OK: Executed ' + (global.OrdCliBuilders ? global.OrdCliBuilders.buildUndoRunCommand({ runId: '8f2a', yes: true }) : 'ord undo --run 8f2a --yes') + ' (2 files restored, #4092 preserved)',
    files: [
      { op: 'revert', label: 'src/auth/token.rs', keep: false },
      { op: 'revert', label: 'src/auth/session.rs', keep: false },
      { op: 'preserve', label: '#4092 Human Checkpoint (untouched)', keep: true }
    ]
  };
  patch.actionLogItems = {
    '4092': {
      id: '4092',
      opId: 'op_91f3a8',
      runId: null,
      changeId: 'ord-change-4b20',
      title: 'Human Checkpoint',
      cardTime: '2m ago',
      cardActorLabel: 'dan',
      cardVerb: 'saved',
      cardSummaryTarget: '"Fix session cookie expiry check"',
      cardSummaryStyle: 'strong',
      actor: 'human',
      node: 'human:dan',
      proofId: 'pcc_1b049a12',
      bridgeId: 'ord-change-4b20',
      conflictId: 'session-rs',
      preservedLabel: 'prior checkpoints',
      paths: ['src/auth/cookie.rs'],
      subtitle: 'actor: human:dan · device-signed checkpoint · 1 file in src/auth/',
      proof: {
        pccHash: 'sha384:4d19a7c2...e14f',
        sigStatus: 'Valid (Local Keyring)',
        verifiedAt: '2025-05-12T14:25:18Z',
        cliCmd: global.OrdCliBuilders ? global.OrdCliBuilders.buildProofVerifyCommand({ path: '.ord/proofs/4092.ocp', warranted: false, json: true }) : 'ord proof verify --trust-anchors .ord/signers .ord/proofs/4092.ocp --json',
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
    '4091': {
      id: '4091',
      opId: 'op_91f4c2',
      runId: '8f2a',
      changeId: 'ord-change-3e90',
      title: 'Agent Run #8f2a',
      cardTime: '5m ago',
      cardActorLabel: 'agent:refactor-bot',
      cardVerb: 'modified',
      cardSummaryTarget: '4 files in src/auth/',
      cardSummaryStyle: 'mono',
      actor: 'agent',
      node: 'agent:refactor-bot',
      proofId: 'pcc_8f2a9c41',
      bridgeId: 'ord-change-3e90',
      conflictId: 'token-rs',
      warrantTag: 'Warrant #w-92',
      preservedLabel: '#4092',
      paths: ['src/auth/token.rs', 'src/auth/session.rs'],
      subtitle: 'actor: agent:refactor-bot · warrant: #w-92 · 4 files in src/auth/',
      proof: {
        pccHash: 'sha384:9f82c1e4...7b0a',
        sigStatus: 'Valid (Local Keyring)',
        verifiedAt: '2025-05-12T14:22:09Z',
        cliCmd: global.OrdCliBuilders ? global.OrdCliBuilders.buildProofVerifyCommand({ path: '.ord/proofs/4091.ocp', warranted: true, json: true }) : 'ord proof verify --trust-anchors .ord/signers --evaluation-time 1766332330 .ord/proofs/4091.ocp --json',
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
    '4090': {
      id: '4090',
      opId: 'op_91f1d0',
      runId: null,
      changeId: 'ord-change-7c1b',
      title: '.git Bridge Synced',
      cardTime: '14m ago',
      cardSummaryMuted: true,
      cardSummaryPrefix: 'Imported existing Git history alongside',
      cardSummaryTarget: '.git',
      actor: 'bridge',
      node: 'root',
      proofId: 'pcc_7c1b02e8',
      bridgeId: 'ord-change-7c1b',
      conflictId: 'token-rs',
      preservedLabel: '.git HEAD',
      paths: ['.ord/bridge/refs.json'],
      subtitle: 'actor: repo-root · git bridge import · 1 ref synchronized',
      proof: {
        pccHash: 'sha384:2a71e09b...c318',
        sigStatus: 'Valid (Local Keyring)',
        verifiedAt: '2025-05-12T14:13:02Z',
        cliCmd: global.OrdCliBuilders ? global.OrdCliBuilders.buildProofVerifyCommand({ path: '.ord/proofs/4090.ocp', warranted: false, json: true }) : 'ord proof verify --trust-anchors .ord/signers .ord/proofs/4090.ocp --json',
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
  };

  if (typeof global.ORD_REGISTER_BASE_FIXTURE === 'function') {
    global.ORD_REGISTER_BASE_FIXTURE(patch);
  } else if (global.ORD_FIXTURES) {
    Object.assign(global.ORD_FIXTURES, patch);
  }
})(window);
