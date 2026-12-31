/* Repository-scoped local JSON fixture sets for the 10-view Ordinality desktop workbench.
 * Covers `my-team/app-repo@main`, `my-team/app-repo@feat/auth-v2`, and `my-team/core-sdk@main`
 * across all 9 views managed by `app.js`.
 * Strictly uses post-migration `ord` / `.ord` / `refs/ord/` / `ord-change` naming,
 * shipped ML-DSA-87 + ECDSA P-384 + SHA-384 primitives, and local-first preview honesty.
 */
(function (global) {
  'use strict';

  var base = global.ORD_FIXTURES;
  if (!base) return;

  function makeProofBundle(cfg) {
    return {
      bundleId: cfg.bundleId,
      filePath: '.ord/proofs/' + cfg.bundleId + '.ocp',
      changeId: cfg.changeId,
      verdict: 'ACCEPTED (EXIT 0)',
      signatureCheck: 'PASS',
      sha384TreeMatch: 'PASS',
      warrantScope: cfg.warrantScope,
      warrantScopePaths: [cfg.warrantScope],
      touchedPaths: cfg.touchedPaths,
      defaultOutOfScopePath: cfg.outOfScopePath,
      signer: cfg.signer,
      parent: cfg.parent,
      parentObjectId: cfg.parentObjectId,
      mode: 'airgapped / offline',
      treeDigest: cfg.treeDigest,
      corruptedDigest: cfg.corruptedDigest,
      envelopeBytes: cfg.envelopeBytes || 2420,
      recordedAt: cfg.recordedAt || '2026-12-23T15:52:10Z',
      acwId: cfg.acwId,
      checks: [
        { key: 'envelope', name: 'Canonical .ocp envelope bounds', status: 'PASS', detail: (global.OrdCliBuilders ? global.OrdCliBuilders.formatEnvelopeBoundsDetail(cfg.envelopeBytes || 2420) : (cfg.envelopeBytes || 2420) + ' bytes <= 268,435,456 limit (256 MiB)') },
        { key: 'signature', name: 'ML-DSA-87 + ECDSA P-384 signature check', status: 'PASS', detail: 'device key ' + cfg.signer },
        { key: 'treeHash', name: 'SHA-384 tree hash match', status: 'PASS', detail: 'matches working-copy snapshot' },
        { key: 'warrantScope', name: 'Local ACW warrant scope', status: 'PASS', detail: 'all touched paths within ' + cfg.warrantScope },
        { key: 'parentChain', name: 'Parent chain continuity', status: 'PASS', detail: 'parent ' + cfg.parent.split('..')[0] + ' present in .ord/objects' }
      ],
      showJson: {
        diagnostic_only: true,
        schema: 'pqvcs/change-proof/v1',
        ids: {
          bundle_id: cfg.bundleId,
          proof_digest: cfg.treeDigest,
          repository_id: '9a40f1c8e2b74d3a1c92f8015a3b6e2d',
          change_id: cfg.changeId,
          proposal_digest: cfg.treeDigest,
          warrant_id: cfg.acwId || null
        },
        evidence_statuses: {
          repository: 'present_unverified',
          proposal: 'present_unverified',
          policy: 'present_unverified',
          warrant: 'present_unverified',
          authorization: 'present_unverified',
          integration: 'present_unverified',
          durability: 'present_unverified',
          publication: 'present_unverified'
        },
        producer_status_claim: 'accepted',
        warrant_scope: { present: true, paths: [cfg.warrantScope] },
        publication: { kind: 'git_colocated', target_ref: 'refs/heads/main', git_tree: cfg.treeDigest, ordinal_head: cfg.parentObjectId, reread: true, producer_status: 'published' },
        first_refusal: null
      }
    };
  }

  /* ── 1. my-team/app-repo@main Action Log metadata (attaches to base) ── */
  base.defaultRevId = '4091';
  base.actionLogOrder = ['4092', '4091', '4090'];
  base.changeToActionId = {
    'ord-change-4b20': '4092',
    'ord-change-1b04': '4092',
    'ord-change-4092': '4092',
    'ord-change-3e90': '4091',
    'ord-change-4091': '4091',
    'ord-change-7c1b': '4090',
    'ord-change-4090': '4090'
  };
  base.actionLogTree = [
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
  base.actionLogUndo = {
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
  base.actionLogItems = {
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

  global.ORD_FIXTURES_HELPERS = { makeProofBundle: makeProofBundle };
  global.ORD_FIXTURES_BY_REPO = {
    'my-team/app-repo@main': base
  };
})(window);
