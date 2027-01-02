/* Repository-scoped local JSON fixtures for my-team/app-repo@feat/auth-v2. */
(function (global) {
  'use strict';
  if (!global.ORD_FIXTURES_BY_REPO || !global.ORD_FIXTURES_HELPERS) return;
  var makeProofBundle = global.ORD_FIXTURES_HELPERS.makeProofBundle;
  /* ── 2. my-team/app-repo@feat/auth-v2 ── */
  var AUTH_V2_FIXTURES = {
    defaultRevId: '5103',
    actionLogOrder: ['5103', '5102', '5101'],
    changeToActionId: {
      'ord-change-5103': '5103',
      'ord-change-5102': '5102',
      'ord-change-5101': '5101'
    },
    actionLogTree: [
      { id: 'root', label: 'Repo Root', indent: 0, kind: 'root' },
      { id: 'human:maya', label: '├─ Human: maya', indent: 1, kind: 'human' },
      {
        id: 'agent:oauth-bot',
        label: 'agent:oauth-bot',
        indent: 2,
        kind: 'agent',
        meta: 'Warrant #w-51 · TTL 35m',
        scope: 'scope: src/auth/*'
      }
    ],
    actionLogUndo: {
      targetRevId: '5103',
      runId: 'b41c',
      badgeId: 'card-5103-badge',
      badgeLabel: 'Agent Run #b41c',
      confirmButtonLabel: 'Confirm ord undo --run b41c',
      warrantTag: 'Warrant #w-51',
      impactSummary: '2 files restored, #5102 preserved',
      dryRunMessage: 'Dry-run ready: 2 files restored (src/auth/oauth2.rs, src/auth/pkce.rs), #5102 preserved.',
      confirmMessage: 'Executed: ' + (global.OrdCliBuilders ? global.OrdCliBuilders.buildUndoRunCommand({ runId: 'b41c', yes: true }) : 'ord undo --run b41c --yes') + ' (2 files restored, #5102 preserved)',
      feedbackMessage: 'OK: Executed ' + (global.OrdCliBuilders ? global.OrdCliBuilders.buildUndoRunCommand({ runId: 'b41c', yes: true }) : 'ord undo --run b41c --yes') + ' (2 files restored, #5102 preserved)',
      files: [
        { op: 'revert', label: 'src/auth/oauth2.rs', keep: false },
        { op: 'revert', label: 'src/auth/pkce.rs', keep: false },
        { op: 'preserve', label: '#5102 PKCE Verifier (untouched)', keep: true }
      ]
    },
    actionLogItems: {
      '5103': {
        id: '5103',
        title: 'OAuth Callback',
        cardTime: '3m ago',
        cardActorLabel: 'agent:oauth-bot',
        cardVerb: 'modified',
        cardSummaryTarget: '2 files in src/auth/',
        cardSummaryStyle: 'mono',
        actor: 'agent',
        node: 'agent:oauth-bot',
        proofId: 'pcc_5103f0a1',
        bridgeId: 'ord-change-5103',
        conflictId: 'oauth2-rs',
        subtitle: 'actor: agent:oauth-bot · warrant: #w-51 · 2 files in src/auth/',
        proof: {
          pccHash: 'sha384:5103e8a4...9c2b',
          sigStatus: 'Valid (Local Keyring)',
          verifiedAt: '2026-12-23T16:12:04Z',
          cliCmd: global.OrdCliBuilders ? global.OrdCliBuilders.buildProofVerifyCommand({ path: '.ord/proofs/5103.ocp', warranted: true, json: true }) : 'ord proof verify --trust-anchors .ord/signers --evaluation-time 1766332330 .ord/proofs/5103.ocp --json',
          rootHash: '0x5103f0a1b8e24d91c770',
          parent: '#5102 (PKCE Verifier)'
        },
        warrant: {
          title: 'Warrant #w-51',
          desc: 'Scoped OAuth2 callback delegation for feat/auth-v2.',
          delegatedBy: 'Human: maya',
          assignee: 'agent:oauth-bot',
          paths: 'src/auth/*',
          ttl: '35m'
        },
        files: [
          {
            path: 'src/auth/oauth2.rs',
            stats: '+3 -1',
            lines: [
              { kind: 'ctx', oldNo: '18', newNo: '18', code: '  pub fn exchange_code(code: &str, verifier: &str) -> Result<Token> {' },
              { kind: 'del', oldNo: '19', newNo: '', code: '-     verify_state_optional(code)?;' },
              { kind: 'add', oldNo: '', newNo: '19', code: '+     verify_pkce_challenge(code, verifier)?;' },
              { kind: 'add', oldNo: '', newNo: '20', code: '+     enforce_single_use_nonce(code)?;' },
              { kind: 'ctx', oldNo: '20', newNo: '21', code: '      mint_session_token(code)' }
            ]
          },
          {
            path: 'src/auth/pkce.rs',
            stats: '+2 -1',
            lines: [
              { kind: 'ctx', oldNo: '9', newNo: '9', code: '  pub fn verify_pkce_challenge(code: &str, verifier: &str) -> Result<()> {' },
              { kind: 'del', oldNo: '10', newNo: '', code: '-     ensure!(verifier.len() >= 32);' },
              { kind: 'add', oldNo: '', newNo: '10', code: '+     ensure!(verifier.len() >= 43 && verifier.len() <= 128);' },
              { kind: 'ctx', oldNo: '11', newNo: '11', code: '      compare_sha384_challenge(code, verifier)' }
            ]
          }
        ]
      },
      '5102': {
        id: '5102',
        title: 'PKCE Verifier',
        cardTime: '11m ago',
        cardActorLabel: 'maya',
        cardVerb: 'saved',
        cardSummaryTarget: '"Enforce PKCE verifier length bounds"',
        cardSummaryStyle: 'strong',
        actor: 'human',
        node: 'human:maya',
        proofId: 'pcc_5102d8b4',
        bridgeId: 'ord-change-5102',
        conflictId: 'pkce-rs',
        subtitle: 'actor: human:maya · device-signed checkpoint · 2 files in src/auth/',
        proof: {
          pccHash: 'sha384:5102d8b4...1a7e',
          sigStatus: 'Valid (Local Keyring)',
          verifiedAt: '2026-12-23T16:04:19Z',
          cliCmd: global.OrdCliBuilders ? global.OrdCliBuilders.buildProofVerifyCommand({ path: '.ord/proofs/5102.ocp', warranted: false, json: true }) : 'ord proof verify --trust-anchors .ord/signers .ord/proofs/5102.ocp --json',
          rootHash: '0x5102d8b4c1f90e33a412',
          parent: '#5101 (Branch Fork)'
        },
        warrant: {
          title: 'Direct Human Device Key',
          desc: 'Signed directly by maya local device key on feat/auth-v2.',
          delegatedBy: 'Local Device Owner (maya)',
          assignee: 'human:maya',
          paths: 'repo-wide (direct checkpoint)',
          ttl: 'n/a (device key)'
        },
        files: [
          {
            path: 'src/auth/pkce.rs',
            stats: '+2 -0',
            lines: [
              { kind: 'ctx', oldNo: '1', newNo: '1', code: '  pub const MIN_VERIFIER_LEN: usize = 43;' },
              { kind: 'add', oldNo: '', newNo: '2', code: '+ pub const MAX_VERIFIER_LEN: usize = 128;' }
            ]
          }
        ]
      },
      '5101': {
        id: '5101',
        title: 'Branch Fork',
        cardTime: '26m ago',
        cardSummaryMuted: true,
        cardSummaryPrefix: 'Forked colocated feature ref',
        cardSummaryTarget: 'refs/ord/heads/feat/auth-v2',
        actor: 'human',
        node: 'root',
        proofId: 'pcc_5101a2c9',
        bridgeId: 'ord-change-5101',
        conflictId: 'oauth2-rs',
        subtitle: 'actor: repo-root · branch fork · feat/auth-v2 initialized',
        proof: {
          pccHash: 'sha384:5101a2c9...4f01',
          sigStatus: 'Valid (Local Keyring)',
          verifiedAt: '2026-12-23T15:48:00Z',
          cliCmd: global.OrdCliBuilders ? global.OrdCliBuilders.buildProofVerifyCommand({ path: '.ord/proofs/5101.ocp', warranted: false, json: true }) : 'ord proof verify --trust-anchors .ord/signers .ord/proofs/5101.ocp --json',
          rootHash: '0x5101a2c99d04e771b508',
          parent: 'Git HEAD (refs/heads/feat/auth-v2)'
        },
        warrant: {
          title: 'Local .git Bridge Record',
          desc: 'Bridge records attest the forked feat/auth-v2 tree state.',
          delegatedBy: 'Repo Root (colocated .git)',
          assignee: 'git-bridge',
          paths: 'refs/ord/heads/feat/auth-v2',
          ttl: 'n/a (bridge sync)'
        },
        files: [
          {
            path: 'Cargo.toml',
            stats: '+1 -0',
            lines: [
              { kind: 'ctx', oldNo: '1', newNo: '1', code: '  [package]' },
              { kind: 'add', oldNo: '', newNo: '2', code: '+ version = "0.4.0-auth-v2"' }
            ]
          }
        ]
      }
    },
    repo: {
      name: 'my-team/app-repo',
      branch: 'feat/auth-v2',
      colocated: true,
      uncommittedDrift: 0,
      lastVerified: '8s ago via ord status',
      refMappings: [
        { ordRef: 'refs/ord/heads/feat/auth-v2', gitRef: 'refs/heads/feat/auth-v2', kind: 'branch', detail: 'synced' },
        { ordRef: 'refs/ord/runs/b41c', gitRef: 'HEAD~1', kind: 'ephemeral', detail: 'OAuth callback run ref' }
      ],
      driftedFiles: [
        {
          path: 'src/auth/oauth2.rs',
          delta: '+2 -1',
          hunk: {
            header: '@@ -18,4 +18,5 @@ pub fn exchange_code(code: &str, verifier: &str) -> Result<Token> {',
            lines: [
              { type: 'context', oldNum: 18, newNum: 18, text: '    verify_pkce_challenge(code, verifier)?;' },
              { type: 'del', oldNum: 19, newNum: null, text: '    mint_session_token(code)' },
              { type: 'add', oldNum: null, newNum: 19, text: '    enforce_single_use_nonce(code)?;' },
              { type: 'add', oldNum: null, newNum: 20, text: '    mint_session_token(code)' }
            ]
          }
        }
      ]
    },
    conflicts: [
      {
        id: 'oauth2-rs',
        path: 'src/auth/oauth2.rs',
        saved: false,
        proof: {
          bundleId: 'pcc_5103f0a1',
          filePath: '.ord/proofs/pcc_5103f0a1.ocp',
          signatureCheck: 'PASS',
          sha384TreeMatch: 'PASS',
          warrantScope: 'src/auth/*',
          signer: 'agent-oauth-02',
          parent: '5101a2c..5103',
          mode: 'airgapped / offline'
        },
        hunks: [
          {
            id: 'hunk-1',
            index: 1,
            range: 'Lines 18–26',
            previewRange: 'Lines 18–22',
            baseVersion: 'feat/auth-v2',
            oursLabel: 'Ours (Human #5102)',
            oursStats: '+2 -1',
            theirsLabel: 'Theirs (Agent Run #b41c)',
            theirsStats: '+2 -1',
            status: 'unresolved',
            choice: null,
            baseLines: [
              { num: 18, text: 'pub fn exchange_code(code: &str) -> Result<Token> {', diff: false },
              { num: 19, text: '    verify_state_optional(code)?;', diff: true },
              { num: 20, text: '    mint_session_token(code)', diff: false }
            ],
            oursLines: [
              { num: 18, text: 'pub fn exchange_code(code: &str, verifier: &str) -> Result<Token> {', diff: false },
              { num: 19, text: '    verify_pkce_challenge(code, verifier)?;', diff: true, sign: '+' },
              { num: 20, text: '    mint_session_token(code)', diff: false }
            ],
            theirsLines: [
              { num: 18, text: 'pub fn exchange_code(code: &str, verifier: &str) -> Result<Token> {', diff: false },
              { num: 19, text: '    enforce_single_use_nonce(code)?;', diff: true, sign: '+' },
              { num: 20, text: '    mint_session_token(code)', diff: false }
            ],
            snippets: {
              ours: '    verify_pkce_challenge(code, verifier)?;',
              theirs: '    enforce_single_use_nonce(code)?;',
              both: '    verify_pkce_challenge(code, verifier)?;\n    enforce_single_use_nonce(code)?;'
            },
            resolvedText: ''
          }
        ]
      },
      {
        id: 'pkce-rs',
        path: 'src/auth/pkce.rs',
        saved: false,
        proof: {
          bundleId: 'pcc_5102d8b4',
          filePath: '.ord/proofs/pcc_5102d8b4.ocp',
          signatureCheck: 'PASS',
          sha384TreeMatch: 'PASS',
          warrantScope: 'src/auth/*',
          signer: 'human-local-5102',
          parent: '5101a2c..5102',
          mode: 'airgapped / offline'
        },
        hunks: [
          {
            id: 'hunk-1',
            index: 1,
            range: 'Lines 9–14',
            previewRange: 'Lines 9–12',
            baseVersion: 'feat/auth-v2',
            oursLabel: 'Ours (Human #5102)',
            oursStats: '+1 -1',
            theirsLabel: 'Theirs (Agent Run #b41c)',
            theirsStats: '+1 -1',
            status: 'resolved',
            choice: 'ours',
            baseLines: [
              { num: 9, text: 'ensure!(verifier.len() >= 32);', diff: true }
            ],
            oursLines: [
              { num: 9, text: 'ensure!(verifier.len() >= 43 && verifier.len() <= 128);', diff: true, sign: '+' }
            ],
            theirsLines: [
              { num: 9, text: 'ensure!(verifier.len() >= 64);', diff: true, sign: '+' }
            ],
            snippets: {
              ours: 'ensure!(verifier.len() >= 43 && verifier.len() <= 128);',
              theirs: 'ensure!(verifier.len() >= 64);',
              both: 'ensure!(verifier.len() >= 64 && verifier.len() <= 128);'
            },
            resolvedText: 'ensure!(verifier.len() >= 43 && verifier.len() <= 128);'
          }
        ]
      }
    ],
    bridgeRevisions: [
      {
        changeId: 'ord-change-5103',
        gitSha: 'e5103a9',
        status: 'Parked',
        gitTree: 'tree 5103e8a4b2c1',
        ordTree: 'tree 5103f0a1c9d4',
        gitRef: 'refs/heads/feat/auth-v2',
        ordRef: 'refs/ord/heads/feat/auth-v2',
        files: [
          {
            status: 'M',
            path: 'src/auth/oauth2.rs',
            delta: '+14 -3',
            hunks: [
              {
                header: '@@ -18,4 +18,6 @@ pub fn exchange_code(code: &str, verifier: &str) -> Result<Token> {',
                lines: [
                  { type: 'context', oldNum: 18, newNum: 18, text: '    verify_pkce_challenge(code, verifier)?;' },
                  { type: 'add', oldNum: null, newNum: 19, text: '    enforce_single_use_nonce(code)?;' },
                  { type: 'context', oldNum: 19, newNum: 20, text: '    mint_session_token(code)' }
                ]
              }
            ]
          }
        ],
        dryRunOutput: '+ import ord-change-5103 (e5103a9)\n~ update refs/ord/heads/feat/auth-v2 -> refs/heads/feat/auth-v2\n0 conflicts detected. Ready to apply.',
        diffSummary: '--- a/.git/tree/5103e8a4b2c1\n+++ b/.ord/tree/5103f0a1c9d4\n+ enforce_single_use_nonce(code)?;'
      },
      {
        changeId: 'ord-change-5102',
        gitSha: 'd5102c4',
        status: 'Synced',
        gitTree: 'tree 5102d8b41a7e',
        ordTree: 'tree 5102d8b41a7e',
        gitRef: 'refs/heads/feat/auth-v2',
        ordRef: 'refs/ord/heads/feat/auth-v2',
        files: [
          {
            status: 'M',
            path: 'src/auth/pkce.rs',
            delta: '+8 -2',
            hunks: [
              {
                header: '@@ -9,3 +9,4 @@ pub fn verify_pkce_challenge(code: &str, verifier: &str) -> Result<()> {',
                lines: [
                  { type: 'add', oldNum: null, newNum: 10, text: '    ensure!(verifier.len() >= 43 && verifier.len() <= 128);' }
                ]
              }
            ]
          }
        ],
        dryRunOutput: '= ord-change-5102 (d5102c4) already in sync\n~ refs/ord/heads/feat/auth-v2 == refs/heads/feat/auth-v2',
        diffSummary: 'Trees match identically (tree 5102d8b41a7e). No working-copy drift.'
      }
    ],
    trustedSigners: { 'agent-oauth-02': true, 'human-local-5102': true },
    proofBundles: [
      makeProofBundle({
        bundleId: 'pcc_5103f0a1',
        changeId: 'ord-change-5103',
        warrantScope: 'src/auth/*',
        touchedPaths: ['src/auth/oauth2.rs', 'src/auth/pkce.rs'],
        outOfScopePath: 'src/billing/charge.rs',
        signer: 'agent-oauth-02',
        parent: '5102d8b..5103',
        parentObjectId: 'obj_parent_5102d8b',
        treeDigest: 'sha384:5103f0a1c9d48821b7e04a91',
        corruptedDigest: 'sha384:bad05103c9d48821b7e04a91',
        acwId: 'acw_5102_b41c'
      }),
      makeProofBundle({
        bundleId: 'pcc_5102d8b4',
        changeId: 'ord-change-5102',
        warrantScope: 'src/auth/*',
        touchedPaths: ['src/auth/pkce.rs'],
        outOfScopePath: 'src/billing/charge.rs',
        signer: 'human-local-5102',
        parent: '5101a2c..5102',
        parentObjectId: 'obj_parent_5101a2c',
        treeDigest: 'sha384:5102d8b41a7e903c4d118b22',
        corruptedDigest: 'sha384:bad051021a7e903c4d118b22',
        acwId: 'human-direct-sign'
      })
    ],
    delegationTree: [
      { id: 'root', label: 'Repo Root', indent: 0, meta: null, scope: null },
      { id: 'human:maya', label: 'Human: maya', indent: 1, meta: 'Local device key (#5102)', scope: null },
      { id: 'agent:oauth-bot', label: 'agent:oauth-bot', indent: 2, meta: 'Warrant acw_5102_b41c · TTL 35m', scope: 'scope: src/auth/*' }
    ],
    actionLog: [
      {
        opId: 'op_51f4a0',
        command: 'ord agent --scope "src/auth/*" -- claude "harden oauth2 callback"',
        changeId: 'ord-change-5103',
        actorType: 'agent',
        actorLabel: 'Agent Run #b41c',
        delegationNode: 'agent:oauth-bot',
        runId: 'b41c',
        timestamp: '16:12:04',
        status: '1 conflict',
        reversible: true,
        reverted: false,
        preservedLabel: '#5102',
        paths: ['src/auth/oauth2.rs', 'src/auth/pkce.rs'],
        files: [],
        summary: 'Agent run hardened OAuth2 callback nonce verification on feat/auth-v2.',
        proofId: 'pcc_5103f0a1'
      },
      {
        opId: 'op_51f2b8',
        command: 'ord save -m "enforce PKCE verifier length bounds"',
        changeId: 'ord-change-5102',
        actorType: 'human',
        actorLabel: 'Human #5102',
        delegationNode: 'human:maya',
        runId: null,
        timestamp: '16:04:19',
        status: 'Signed',
        reversible: true,
        reverted: false,
        preservedLabel: '#5101',
        paths: ['src/auth/pkce.rs'],
        files: [],
        summary: 'Saved PKCE verifier checkpoint on feat/auth-v2.',
        proofId: 'pcc_5102d8b4'
      }
    ],
    rehearsal: {
      base: 'feat/auth-v2',
      bases: {
        'feat/auth-v2': { head: 'sha384:5102d8b41a7e903c4d118b22', tree: 'sha384:5102d8b41a7e903c4d118b22' },
        main: { head: 'sha384:4a91e0c8f2a1d3b0917e44c2', tree: 'sha384:9f2e10a4c8b133e2801f55a9' }
      },
      overlayCapMib: 64,
      candidates: [
        { id: '#5103', name: 'oauth-callback', source: 'local', head: 'sha384:5103f0a1c9d48821b7e04a91', base: 'feat/auth-v2', state: 'ready', availability: 'available', overlayMib: 4, selected: true, reason: null, next_step: null },
        { id: '#5104', name: 'pkce-s256', source: 'local', head: 'sha384:5104a8e2f3c190b7d411c20e', base: 'feat/auth-v2', state: 'ready', availability: 'available', overlayMib: 5, selected: true, reason: null, next_step: null },
        { id: '#5105', name: 'token-refresh', source: 'local', head: 'sha384:5105c4e8b2d392f6a133e420', base: 'feat/auth-v2', state: 'ready', availability: 'available', overlayMib: 3, selected: true, reason: null, next_step: null }
      ],
      pairMatrix: {
        '#5103|#5104': {
          a: '#5103',
          b: '#5104',
          class: 'conflict',
          shared_paths: ['src/auth/oauth2.rs'],
          conflicts: [
            {
              path: 'src/auth/oauth2.rs',
              kind: 'content',
              line: 19,
              leftLabel: '#5103 (oauth-callback)',
              leftCode: 'enforce_single_use_nonce(code)?;',
              rightLabel: '#5104 (pkce-s256)',
              rightCode: 'require_strict_pkce_state(code)?;'
            }
          ],
          error: null
        },
        '#5103|#5105': { a: '#5103', b: '#5105', class: 'clean_disjoint', shared_paths: [], conflicts: [], error: null },
        '#5104|#5105': { a: '#5104', b: '#5105', class: 'clean_overlap', shared_paths: ['src/auth/pkce.rs'], conflicts: [], error: null }
      }
    },
    agentGuardrails: {
      activeProfile: 'default',
      runs: [
        {
          run_id: 'b41c920e08551005a822c134434a93e6',
          prefix: 'b41c920e',
          workload: 'local:oauth-bot',
          status: 'active',
          exit_code: null,
          ops: 4,
          started_at: '2026-12-23T16:10:02Z',
          ended_at: null,
          message: 'harden OAuth2 callback and PKCE verifier bounds',
          scope: ['src/auth/**'],
          deny_paths: ['.ord/**', 'Cargo.lock'],
          files: [
            { path: 'src/auth/oauth2.rs', kind: 'modified', added: 12, removed: 2 },
            { path: 'src/auth/pkce.rs', kind: 'modified', added: 6, removed: 1 }
          ],
          diff: [
            { type: 'meta', text: '--- a/src/auth/oauth2.rs' },
            { type: 'meta', text: '+++ b/src/auth/oauth2.rs' },
            { type: 'hunk', text: '@@ -18,4 +18,6 @@ pub fn exchange_code(code: &str, verifier: &str) -> Result<Token> {' },
            { type: 'add', text: '+   enforce_single_use_nonce(code)?;' }
          ]
        },
        {
          run_id: 'a18f3d427e3041b9d204a6c8e910f3b2',
          prefix: 'a18f3d42',
          workload: 'local:pkce-audit',
          status: 'dead',
          exit_code: null,
          ops: 2,
          started_at: '2026-12-23T15:55:11Z',
          ended_at: null,
          message: 'verify PKCE verifier length regression tests',
          scope: ['tests/auth/**'],
          deny_paths: ['.ord/**'],
          files: [{ path: 'tests/auth/pkce.rs', kind: 'added', added: 18, removed: 0 }],
          diff: [
            { type: 'meta', text: '--- /dev/null' },
            { type: 'meta', text: '+++ b/tests/auth/pkce.rs' },
            { type: 'add', text: '+fn rejects_short_pkce_verifier() {}' }
          ]
        }
      ],
      policies: {
        default: {
          profile: null,
          name: 'oauth-bot',
          name_source: 'local',
          hours: 4,
          hours_source: 'local',
          scope: ['src/auth/**', 'tests/auth/**'],
          scope_source: 'local',
          deny_rules: [
            { pattern: '.ord/**', source: 'default' },
            { pattern: 'Cargo.lock', source: 'local' }
          ],
          profiles: ['strict-oauth']
        },
        'strict-oauth': {
          profile: 'strict-oauth',
          name: 'oauth-strict',
          name_source: 'profile:strict-oauth (local)',
          hours: 1,
          hours_source: 'profile:strict-oauth (local)',
          scope: ['src/auth/oauth2.rs', 'src/auth/pkce.rs'],
          scope_source: 'profile:strict-oauth (local)',
          deny_rules: [
            { pattern: '.ord/**', source: 'default' },
            { pattern: 'src/billing/**', source: 'profile:strict-oauth (local)' }
          ],
          profiles: ['strict-oauth']
        }
      }
    },
    opDiffEvolog: {
      operations: [
        { op_id: 'op_51f4a0', op_type: 'run_end', timestamp: '2026-12-23T16:12:04Z', signer: 'local:oauth-bot', working_copy: 'ord-change-5103', description: 'oauth2 callback nonce enforcement' },
        { op_id: 'op_51f2b8', op_type: 'save', timestamp: '2026-12-23T16:04:19Z', signer: 'human-local-5102', working_copy: 'ord-change-5102', description: 'enforce PKCE verifier length bounds' },
        { op_id: 'op_51e8c4', op_type: 'branch', timestamp: '2026-12-23T15:48:00Z', signer: 'human-local-5102', working_copy: 'ord-change-5101', description: 'fork feat/auth-v2 from main' }
      ],
      diffs: {
        'op_51f2b8..op_51f4a0': {
          from: 'op_51f2b8',
          to: 'op_51f4a0',
          working_copy_changed: true,
          before_wc: 'ord-change-5102',
          after_wc: 'ord-change-5103',
          branches: [{ name: 'feat/auth-v2', kind: 'moved', before: 'sha384:5102d8b41a7e', after: 'sha384:5103f0a1c9d4' }],
          stat: [
            { status: 'modified', code: 'M', path: 'src/auth/oauth2.rs' },
            { status: 'modified', code: 'M', path: 'src/auth/pkce.rs' }
          ]
        },
        'op_51e8c4..op_51f2b8': {
          from: 'op_51e8c4',
          to: 'op_51f2b8',
          working_copy_changed: true,
          before_wc: 'ord-change-5101',
          after_wc: 'ord-change-5102',
          branches: [{ name: 'feat/auth-v2', kind: 'added', before: null, after: 'sha384:5102d8b41a7e' }],
          stat: [{ status: 'modified', code: 'M', path: 'src/auth/pkce.rs' }]
        }
      },
      redoResult: {
        redone_op: 'op_51f2b8',
        new_op_id: 'op_51f5e2',
        restored_working_copy: 'ord-change-5103',
        paths: ['src/auth/oauth2.rs', 'src/auth/pkce.rs']
      },
      evologByRev: {
        '@': {
          revision: 'sha384:5103f0a1c9d48821b7e04a91',
          entries: [
            {
              change_id: 'ord-change-5103',
              revision: 'sha384:5103f0a1c9d4',
              timestamp: '2026-12-23T16:12:04Z',
              signer: 'local:oauth-bot',
              op_id: 'op_51f4a0',
              op_type: 'save',
              description: 'enforce single-use OAuth2 callback nonce',
              predecessors: ['sha384:5102d8b41a7e'],
              is_working_copy: true,
              stat: [{ status: 'modified', path: 'src/auth/oauth2.rs' }]
            },
            {
              change_id: 'ord-change-5103',
              revision: 'sha384:5102d8b41a7e',
              timestamp: '2026-12-23T16:04:19Z',
              signer: 'human-local-5102',
              op_id: 'op_51f2b8',
              op_type: 'save',
              description: 'PKCE verifier length bounds',
              predecessors: [],
              is_working_copy: false,
              stat: [{ status: 'modified', path: 'src/auth/pkce.rs' }]
            }
          ]
        },
        'ord-change-5103': {
          revision: 'sha384:5103f0a1c9d48821b7e04a91',
          entries: [
            {
              change_id: 'ord-change-5103',
              revision: 'sha384:5103f0a1c9d4',
              timestamp: '2026-12-23T16:12:04Z',
              signer: 'local:oauth-bot',
              op_id: 'op_51f4a0',
              op_type: 'save',
              description: 'OAuth2 callback nonce enforcement',
              predecessors: ['sha384:5102d8b41a7e'],
              is_working_copy: true,
              stat: [{ status: 'modified', path: 'src/auth/oauth2.rs' }]
            }
          ]
        }
      }
    },
    keyTrustBlame: {
      keys: [
        { key_id: '5102a1b2c3d4e5f60718293a4b5c6d7e8f90112233445566778899aabbccddeeff', short_id: '5102a1b2c3d4', label: 'maya-workstation', trusted: true, scope: 'global', active_device: true, in_repository: true, revoked: false, revocation_reason: null, archived: false },
        { key_id: 'b41c920e08551005a822c134434a93e611223344556677889900aabbccddeeff', short_id: 'b41c920e0855', label: 'agent-oauth-02', trusted: true, scope: 'local', active_device: false, in_repository: true, revoked: false, revocation_reason: null, archived: false }
      ],
      archivedKeys: [],
      manifest: {
        file: 'team-signers.manifest',
        last_exported: null,
        pending_import: [
          { key_id: '5109f4c1a8b2e3d709182736455463728190aabbccddeeff0011223344556677', short_id: '5109f4c1a8b2', label: 'oauth-release-bot', trusted: true, scope: 'local', active_device: false, in_repository: true, revoked: false, revocation_reason: null, archived: false }
        ],
        imported_count: 0,
        dry_run_summary: null
      },
      blameFiles: {
        'src/auth/oauth2.rs': [
          { line: 18, rev: '5102d8b4', signer: 'maya-workstation', key_short: '5102a1b2c3d4', code: 'pub fn exchange_code(code: &str, verifier: &str) -> Result<Token> {' },
          { line: 19, rev: '5103f0a1', signer: 'agent-oauth-02', key_short: 'b41c920e0855', code: '    verify_pkce_challenge(code, verifier)?;' },
          { line: 20, rev: '5103f0a1', signer: 'agent-oauth-02', key_short: 'b41c920e0855', code: '    enforce_single_use_nonce(code)?;' }
        ],
        'src/auth/pkce.rs': [
          { line: 9, rev: '5102d8b4', signer: 'maya-workstation', key_short: '5102a1b2c3d4', code: 'ensure!(verifier.len() >= 43 && verifier.len() <= 128);' }
        ]
      },
      provenanceByRevset: {
        'main..@': {
          revset: 'main..@',
          verified_offline: true,
          advisory_note: "Git author fields and Git trailers are advisory claims until verified offline by 'ord verify' or 'ord proof verify'.",
          human_signers: [{ key_short: '5102a1b2c3d4', label: 'maya-workstation', revisions: 2, files: ['src/auth/pkce.rs'] }],
          agent_runs: [{ run_prefix: 'b41c920e', workload: 'local:oauth-bot', revisions: 1, files: ['src/auth/oauth2.rs'] }]
        }
      }
    },
    hostedPolicy: {
      status: {
        enrolled: true,
        sync_enabled: true,
        team: '5102aabbccddeeff0011223344556677',
        repository: '510211223344556677889900aabbccdd',
        target: 'refs/heads/feat/auth-v2',
        authority_journal: 'bb22cc33dd44ee55ff6677889900aa11',
        target_log: 'cc33dd44ee55ff6677889900aa11bb22',
        trusted_policy_publisher: '5102e2d3c4b5a69788796a5b4c3d2e1f5102e2d3c4b5a69788796a5b4c3d2e1f5102e2d3c4b5a69788796a5b4c3d2e1f',
        witness_roster_digest: '9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d',
        active_policy_version: 2
      },
      enrollment: {
        preview_file: 'enrollment-preview.bin',
        publisher_key_file: 'policy-publisher-auth-v2.pub',
        pin_digest: '510391a20b8f34d65e12a9c0f8b7d6e5432109fedcba8765432109fedcba8765510391a20b8f34d65e12a9c0f8b7d6e5',
        publisher_trusted: true,
        enrolled_at: '2026-12-23T15:45:00Z'
      },
      tlsSession: {
        endpoint: 'https://appliance.local:8448/v1/oidc/exchange',
        credentials_file: '.ord/hosted-credentials.conf',
        proof_file: '.ord/proofs/pcc_5103f0a1.ocp',
        authenticated: false,
        subject: null,
        remote_policy_version: 3,
        last_sync: 'not synced (offline default)',
        pushed_proofs: 0
      },
      previewPresets: {
        'strict-evidence': {
          label: 'Strict Evidence Only',
          target: 'refs/heads/feat/auth-v2',
          grants: ['enrolled-reader', 'policy-publisher', 'evidence-writer'],
          transfers: ['policy-distribution', 'evidence-retention'],
          evidence: ['enrollment-metadata', 'policy-releases', 'accepted-proof-bytes'],
          retention_days: 90,
          cancellation_export_days: 30,
          preview_digest: '510391a20b8f34d65e12a9c0f8b7d6e5432109fedcba8765432109fedcba8765510391a20b8f34d65e12a9c0f8b7d6e5'
        },
        'full-audit': {
          label: 'Full Team Audit',
          target: 'refs/heads/feat/auth-v2',
          grants: ['enrolled-reader', 'policy-publisher', 'witness-submitter', 'audit-reader'],
          transfers: ['policy-distribution', 'witness-operations', 'evidence-retention'],
          evidence: ['enrollment-metadata', 'policy-releases', 'accepted-proof-bytes', 'acw-evidence'],
          retention_days: 365,
          cancellation_export_days: 60,
          preview_digest: '510244c81e0d73b56c21f8a9e7d6c5b4321098abcdef7654321098abcdef7654510244c81e0d73b56c21f8a9e7d6c5b4'
        }
      },
      policyReleases: [
        {
          id: 'policy-auth-v2-draft.rec',
          version: 3,
          policy_id: '51025e6f7a8b9c0d1e2f3a4b5c6d7e8f51025e6f7a8b9c0d1e2f3a4b5c6d7e8f51025e6f7a8b9c0d1e2f3a4b5c6d7e8f',
          digest: '5103c3d4e5f60718293a4b5c6d7e8f905103c3d4e5f60718293a4b5c6d7e8f905103c3d4e5f60718293a4b5c6d7e8f90',
          publisher: '5102e2d3c4b5a69788796a5b4c3d2e1f5102e2d3c4b5a69788796a5b4c3d2e1f5102e2d3c4b5a69788796a5b4c3d2e1f',
          signature_valid: true,
          chain_continuous: true,
          activated: false,
          rule_deltas: ['+ require PKCE proof on refs/heads/feat/auth-v2', '+ deny_paths += src/billing/**']
        },
        {
          id: 'policy-auth-v1.rec',
          version: 2,
          policy_id: '51025e6f7a8b9c0d1e2f3a4b5c6d7e8f51025e6f7a8b9c0d1e2f3a4b5c6d7e8f51025e6f7a8b9c0d1e2f3a4b5c6d7e8f',
          digest: '5102b2c3d4e5f60718293a4b5c6d7e8f5102b2c3d4e5f60718293a4b5c6d7e8f5102b2c3d4e5f60718293a4b5c6d7e8f',
          publisher: '5102e2d3c4b5a69788796a5b4c3d2e1f5102e2d3c4b5a69788796a5b4c3d2e1f5102e2d3c4b5a69788796a5b4c3d2e1f',
          signature_valid: true,
          chain_continuous: true,
          activated: true,
          rule_deltas: ['+ require offline .ocp proof on refs/heads/feat/auth-v2']
        }
      ]
    }
  };

  global.ORD_FIXTURES_BY_REPO['my-team/app-repo@feat/auth-v2'] = AUTH_V2_FIXTURES;
})(window);
