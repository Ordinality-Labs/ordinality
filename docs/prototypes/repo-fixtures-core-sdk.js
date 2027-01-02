/* Repository-scoped local JSON fixtures for my-team/core-sdk@main. */
(function (global) {
  'use strict';
  if (!global.ORD_FIXTURES_BY_REPO || !global.ORD_FIXTURES_HELPERS) return;
  var makeProofBundle = global.ORD_FIXTURES_HELPERS.makeProofBundle;
  /* ── 3. my-team/core-sdk@main (matches approved Stitch mockup for Rehearsal Matrix & CLI drawer) ── */
  var CORE_SDK_FIXTURES = {
    defaultRevId: '2203',
    actionLogOrder: ['2203', '2202', '2201'],
    changeToActionId: {
      'ord-change-2203': '2203',
      'ord-change-2202': '2202',
      'ord-change-2201': '2201'
    },
    actionLogTree: [
      { id: 'root', label: 'Repo Root', indent: 0, kind: 'root' },
      { id: 'human:elena', label: '├─ Human: elena', indent: 1, kind: 'human' },
      {
        id: 'agent:sdk-bot',
        label: 'agent:sdk-bot',
        indent: 2,
        kind: 'agent',
        meta: 'Warrant #w-22 · TTL 50m',
        scope: 'scope: crates/sdk/src/*'
      }
    ],
    actionLogUndo: {
      targetRevId: '2203',
      runId: '2203',
      badgeId: 'card-2203-badge',
      badgeLabel: 'Agent Run #2203',
      confirmButtonLabel: 'Confirm ord undo --run 2203',
      warrantTag: 'Warrant #w-22',
      impactSummary: '2 files restored, #2202 preserved',
      dryRunMessage: 'Dry-run ready: 2 files restored (crates/sdk/src/signer.rs, crates/sdk/src/verify.rs), #2202 preserved.',
      confirmMessage: 'Executed: ' + (global.OrdCliBuilders ? global.OrdCliBuilders.buildUndoRunCommand({ runId: '2203', yes: true }) : 'ord undo --run 2203 --yes') + ' (2 files restored, #2202 preserved)',
      feedbackMessage: 'OK: Executed ' + (global.OrdCliBuilders ? global.OrdCliBuilders.buildUndoRunCommand({ runId: '2203', yes: true }) : 'ord undo --run 2203 --yes') + ' (2 files restored, #2202 preserved)',
      files: [
        { op: 'revert', label: 'crates/sdk/src/signer.rs', keep: false },
        { op: 'revert', label: 'crates/sdk/src/verify.rs', keep: false },
        { op: 'preserve', label: '#2202 SHA-384 Streamer (untouched)', keep: true }
      ]
    },
    actionLogItems: {
      '2203': {
        id: '2203',
        title: 'ML-DSA-87 Policy',
        cardTime: '4m ago',
        cardActorLabel: 'agent:sdk-bot',
        cardVerb: 'modified',
        cardSummaryTarget: '2 files in crates/sdk/src/',
        cardSummaryStyle: 'mono',
        actor: 'agent',
        node: 'agent:sdk-bot',
        proofId: 'pcc_2203c9e1',
        bridgeId: 'ord-change-2203',
        conflictId: 'signer-rs',
        subtitle: 'actor: agent:sdk-bot · warrant: #w-22 · 2 files in crates/sdk/src/',
        proof: {
          pccHash: 'sha384:2203c9e1...8a4f',
          sigStatus: 'Valid (Local Keyring)',
          verifiedAt: '2026-12-23T16:18:10Z',
          cliCmd: global.OrdCliBuilders ? global.OrdCliBuilders.buildProofVerifyCommand({ path: '.ord/proofs/2203.ocp', warranted: true, json: true }) : 'ord proof verify --trust-anchors .ord/signers --evaluation-time 1766332330 .ord/proofs/2203.ocp --json',
          rootHash: '0x2203c9e14a7b8012d9e0',
          parent: '#2202 (SHA-384 Streamer)'
        },
        warrant: {
          title: 'Warrant #w-22',
          desc: 'Scoped SDK signer policy delegation for my-team/core-sdk.',
          delegatedBy: 'Human: elena',
          assignee: 'agent:sdk-bot',
          paths: 'crates/sdk/src/*',
          ttl: '50m'
        },
        files: [
          {
            path: 'crates/sdk/src/signer.rs',
            stats: '+3 -1',
            lines: [
              { kind: 'ctx', oldNo: '24', newNo: '24', code: '  pub fn sign_composite(payload: &[u8]) -> Result<CompositeSig> {' },
              { kind: 'del', oldNo: '25', newNo: '', code: '-     sign_with_default_profile(payload)' },
              { kind: 'add', oldNo: '', newNo: '25', code: '+     enforce_mldsa87_ecdsa_p384_policy()?;' },
              { kind: 'add', oldNo: '', newNo: '26', code: '+     sign_mldsa87_p384_sha384(payload)' },
              { kind: 'ctx', oldNo: '26', newNo: '27', code: '  }' }
            ]
          },
          {
            path: 'crates/sdk/src/verify.rs',
            stats: '+2 -1',
            lines: [
              { kind: 'ctx', oldNo: '38', newNo: '38', code: '  pub fn verify_offline(sig: &CompositeSig, digest: &[u8; 48]) -> Result<()> {' },
              { kind: 'del', oldNo: '39', newNo: '', code: '-     verify_single_layer(sig, digest)' },
              { kind: 'add', oldNo: '', newNo: '39', code: '+     verify_mldsa87_and_p384(sig, digest)' },
              { kind: 'ctx', oldNo: '40', newNo: '40', code: '  }' }
            ]
          }
        ]
      },
      '2202': {
        id: '2202',
        title: 'SHA-384 Streamer',
        cardTime: '18m ago',
        cardActorLabel: 'elena',
        cardVerb: 'saved',
        cardSummaryTarget: '"Stream SHA-384 digests across chunks"',
        cardSummaryStyle: 'strong',
        actor: 'human',
        node: 'human:elena',
        proofId: 'pcc_2202a7f4',
        bridgeId: 'ord-change-2202',
        conflictId: 'verify-rs',
        subtitle: 'actor: human:elena · device-signed checkpoint · 2 files in crates/sdk/src/',
        proof: {
          pccHash: 'sha384:2202a7f4...3c11',
          sigStatus: 'Valid (Local Keyring)',
          verifiedAt: '2026-12-23T16:00:42Z',
          cliCmd: global.OrdCliBuilders ? global.OrdCliBuilders.buildProofVerifyCommand({ path: '.ord/proofs/2202.ocp', warranted: false, json: true }) : 'ord proof verify --trust-anchors .ord/signers .ord/proofs/2202.ocp --json',
          rootHash: '0x2202a7f491e0bc44d218',
          parent: '#2201 (SDK Init)'
        },
        warrant: {
          title: 'Direct Human Device Key',
          desc: 'Signed directly by elena local device key on core-sdk@main.',
          delegatedBy: 'Local Device Owner (elena)',
          assignee: 'human:elena',
          paths: 'repo-wide (direct checkpoint)',
          ttl: 'n/a (device key)'
        },
        files: [
          {
            path: 'crates/sdk/src/verify.rs',
            stats: '+2 -0',
            lines: [
              { kind: 'ctx', oldNo: '12', newNo: '12', code: '  pub fn hash_tree_stream(chunks: &[&[u8]]) -> [u8; 48] {' },
              { kind: 'add', oldNo: '', newNo: '13', code: '+     sha384_accumulate(chunks)' },
              { kind: 'ctx', oldNo: '13', newNo: '14', code: '  }' }
            ]
          }
        ]
      },
      '2201': {
        id: '2201',
        title: 'SDK Init',
        cardTime: '41m ago',
        cardSummaryMuted: true,
        cardSummaryPrefix: 'Initialized colocated core-sdk tree alongside',
        cardSummaryTarget: '.git',
        actor: 'human',
        node: 'root',
        proofId: 'pcc_2201e3b8',
        bridgeId: 'ord-change-2201',
        conflictId: 'signer-rs',
        subtitle: 'actor: repo-root · git bridge import · core-sdk@main',
        proof: {
          pccHash: 'sha384:2201e3b8...6d20',
          sigStatus: 'Valid (Local Keyring)',
          verifiedAt: '2026-12-23T15:37:15Z',
          cliCmd: global.OrdCliBuilders ? global.OrdCliBuilders.buildProofVerifyCommand({ path: '.ord/proofs/2201.ocp', warranted: false, json: true }) : 'ord proof verify --trust-anchors .ord/signers .ord/proofs/2201.ocp --json',
          rootHash: '0x2201e3b877a4d2c91b00',
          parent: 'Git HEAD (refs/heads/main)'
        },
        warrant: {
          title: 'Local .git Bridge Record',
          desc: 'Bridge records attest the imported core-sdk Git tree state.',
          delegatedBy: 'Repo Root (colocated .git)',
          assignee: 'git-bridge',
          paths: 'refs/ord/heads/main',
          ttl: 'n/a (bridge sync)'
        },
        files: [
          {
            path: 'crates/sdk/Cargo.toml',
            stats: '+2 -0',
            lines: [
              { kind: 'ctx', oldNo: '1', newNo: '1', code: '  [package]' },
              { kind: 'add', oldNo: '', newNo: '2', code: '+ name = "core-sdk"' },
              { kind: 'add', oldNo: '', newNo: '3', code: '+ version = "0.2.0"' }
            ]
          }
        ]
      }
    },
    repo: {
      name: 'my-team/core-sdk',
      branch: 'main',
      colocated: true,
      uncommittedDrift: 0,
      lastVerified: '6s ago via ord status',
      refMappings: [
        { ordRef: 'refs/ord/heads/main', gitRef: 'refs/heads/main', kind: 'branch', detail: 'synced' },
        { ordRef: 'refs/ord/runs/2203', gitRef: 'HEAD~1', kind: 'ephemeral', detail: 'ML-DSA-87 policy run ref' }
      ],
      driftedFiles: [
        {
          path: 'crates/sdk/src/signer.rs',
          delta: '+2 -1',
          hunk: {
            header: '@@ -24,3 +24,4 @@ pub fn sign_composite(payload: &[u8]) -> Result<CompositeSig> {',
            lines: [
              { type: 'del', oldNum: 25, newNum: null, text: '    sign_with_default_profile(payload)' },
              { type: 'add', oldNum: null, newNum: 25, text: '    enforce_mldsa87_ecdsa_p384_policy()?;' },
              { type: 'add', oldNum: null, newNum: 26, text: '    sign_mldsa87_p384_sha384(payload)' }
            ]
          }
        }
      ]
    },
    conflicts: [
      {
        id: 'signer-rs',
        path: 'crates/sdk/src/signer.rs',
        saved: false,
        proof: {
          bundleId: 'pcc_2203c9e1',
          filePath: '.ord/proofs/pcc_2203c9e1.ocp',
          signatureCheck: 'PASS',
          sha384TreeMatch: 'PASS',
          warrantScope: 'crates/sdk/src/*',
          signer: 'agent-sdk-01',
          parent: '2202a7f..2203',
          mode: 'airgapped / offline'
        },
        hunks: [
          {
            id: 'hunk-1',
            index: 1,
            range: 'Lines 24–31',
            previewRange: 'Lines 24–28',
            baseVersion: 'v0.2.0',
            oursLabel: 'Ours (Human #2202)',
            oursStats: '+2 -1',
            theirsLabel: 'Theirs (Agent Run #2203)',
            theirsStats: '+2 -1',
            status: 'unresolved',
            choice: null,
            baseLines: [
              { num: 24, text: 'pub fn sign_composite(payload: &[u8]) -> Result<CompositeSig> {', diff: false },
              { num: 25, text: '    sign_with_default_profile(payload)', diff: true },
              { num: 26, text: '}', diff: false }
            ],
            oursLines: [
              { num: 24, text: 'pub fn sign_composite(payload: &[u8]) -> Result<CompositeSig> {', diff: false },
              { num: 25, text: '    let digest = sha384_digest(payload);', diff: true, sign: '+' },
              { num: 26, text: '    sign_mldsa87_p384_digest(&digest)', diff: true, sign: '+' }
            ],
            theirsLines: [
              { num: 24, text: 'pub fn sign_composite(payload: &[u8]) -> Result<CompositeSig> {', diff: false },
              { num: 25, text: '    enforce_mldsa87_ecdsa_p384_policy()?;', diff: true, sign: '+' },
              { num: 26, text: '    sign_mldsa87_p384_sha384(payload)', diff: true, sign: '+' }
            ],
            snippets: {
              ours: '    let digest = sha384_digest(payload);\n    sign_mldsa87_p384_digest(&digest)',
              theirs: '    enforce_mldsa87_ecdsa_p384_policy()?;\n    sign_mldsa87_p384_sha384(payload)',
              both: '    enforce_mldsa87_ecdsa_p384_policy()?;\n    let digest = sha384_digest(payload);\n    sign_mldsa87_p384_digest(&digest)'
            },
            resolvedText: ''
          }
        ]
      },
      {
        id: 'verify-rs',
        path: 'crates/sdk/src/verify.rs',
        saved: false,
        proof: {
          bundleId: 'pcc_2202a7f4',
          filePath: '.ord/proofs/pcc_2202a7f4.ocp',
          signatureCheck: 'PASS',
          sha384TreeMatch: 'PASS',
          warrantScope: 'crates/sdk/src/*',
          signer: 'human-local-2202',
          parent: '2201e3b..2202',
          mode: 'airgapped / offline'
        },
        hunks: [
          {
            id: 'hunk-1',
            index: 1,
            range: 'Lines 38–42',
            previewRange: 'Lines 38–41',
            baseVersion: 'v0.2.0',
            oursLabel: 'Ours (Human #2202)',
            oursStats: '+1 -1',
            theirsLabel: 'Theirs (Agent Run #2203)',
            theirsStats: '+1 -1',
            status: 'resolved',
            choice: 'ours',
            baseLines: [{ num: 39, text: 'verify_single_layer(sig, digest)', diff: true }],
            oursLines: [{ num: 39, text: 'verify_mldsa87_and_p384(sig, digest)', diff: true, sign: '+' }],
            theirsLines: [{ num: 39, text: 'verify_composite_strict(sig, digest)', diff: true, sign: '+' }],
            snippets: {
              ours: 'verify_mldsa87_and_p384(sig, digest)',
              theirs: 'verify_composite_strict(sig, digest)',
              both: 'verify_mldsa87_and_p384(sig, digest)'
            },
            resolvedText: 'verify_mldsa87_and_p384(sig, digest)'
          }
        ]
      }
    ],
    bridgeRevisions: [
      {
        changeId: 'ord-change-2203',
        gitSha: 'c2203f1',
        status: 'Parked',
        gitTree: 'tree 2203a1c8e4b0',
        ordTree: 'tree 2203c9e14a7b',
        gitRef: 'refs/heads/main',
        ordRef: 'refs/ord/heads/main',
        files: [
          {
            status: 'M',
            path: 'crates/sdk/src/signer.rs',
            delta: '+12 -3',
            hunks: [
              {
                header: '@@ -24,3 +24,5 @@ pub fn sign_composite(payload: &[u8]) -> Result<CompositeSig> {',
                lines: [
                  { type: 'add', oldNum: null, newNum: 25, text: '    enforce_mldsa87_ecdsa_p384_policy()?;' },
                  { type: 'add', oldNum: null, newNum: 26, text: '    sign_mldsa87_p384_sha384(payload)' }
                ]
              }
            ]
          }
        ],
        dryRunOutput: '+ import ord-change-2203 (c2203f1)\n~ update refs/ord/heads/main -> refs/heads/main\n0 conflicts detected. Ready to apply.',
        diffSummary: '--- a/.git/tree/2203a1c8e4b0\n+++ b/.ord/tree/2203c9e14a7b\n+ enforce_mldsa87_ecdsa_p384_policy()?;'
      },
      {
        changeId: 'ord-change-2202',
        gitSha: 'a2202d8',
        status: 'Synced',
        gitTree: 'tree 2202a7f491e0',
        ordTree: 'tree 2202a7f491e0',
        gitRef: 'refs/heads/main',
        ordRef: 'refs/ord/heads/main',
        files: [
          {
            status: 'M',
            path: 'crates/sdk/src/verify.rs',
            delta: '+9 -1',
            hunks: [
              {
                header: '@@ -12,3 +12,4 @@ pub fn hash_tree_stream(chunks: &[&[u8]]) -> [u8; 48] {',
                lines: [{ type: 'add', oldNum: null, newNum: 13, text: '    sha384_accumulate(chunks)' }]
              }
            ]
          }
        ],
        dryRunOutput: '= ord-change-2202 (a2202d8) already in sync\n~ refs/ord/heads/main == refs/heads/main',
        diffSummary: 'Trees match identically (tree 2202a7f491e0). No working-copy drift.'
      }
    ],
    trustedSigners: { 'agent-sdk-01': true, 'human-local-2202': true },
    proofBundles: [
      makeProofBundle({
        bundleId: 'pcc_2203c9e1',
        changeId: 'ord-change-2203',
        warrantScope: 'crates/sdk/src/*',
        touchedPaths: ['crates/sdk/src/signer.rs', 'crates/sdk/src/verify.rs'],
        outOfScopePath: 'crates/sdk/Cargo.toml',
        signer: 'agent-sdk-01',
        parent: '2202a7f..2203',
        parentObjectId: 'obj_parent_2202a7f',
        treeDigest: 'sha384:2203c9e14a7b8012d9e055a1',
        corruptedDigest: 'sha384:bad022034a7b8012d9e055a1',
        acwId: 'acw_2202_2203'
      }),
      makeProofBundle({
        bundleId: 'pcc_2202a7f4',
        changeId: 'ord-change-2202',
        warrantScope: 'crates/sdk/src/*',
        touchedPaths: ['crates/sdk/src/verify.rs'],
        outOfScopePath: 'crates/sdk/Cargo.toml',
        signer: 'human-local-2202',
        parent: '2201e3b..2202',
        parentObjectId: 'obj_parent_2201e3b',
        treeDigest: 'sha384:2202a7f491e0bc44d21877b3',
        corruptedDigest: 'sha384:bad0220291e0bc44d21877b3',
        acwId: 'human-direct-sign'
      })
    ],
    delegationTree: [
      { id: 'root', label: 'Repo Root', indent: 0, meta: null, scope: null },
      { id: 'human:elena', label: 'Human: elena', indent: 1, meta: 'Local device key (#2202)', scope: null },
      { id: 'agent:sdk-bot', label: 'agent:sdk-bot', indent: 2, meta: 'Warrant acw_2202_2203 · TTL 50m', scope: 'scope: crates/sdk/src/*' }
    ],
    actionLog: [
      {
        opId: 'op_22f8c1',
        command: 'ord agent --scope "crates/sdk/src/*" -- claude "enforce ML-DSA-87 policy"',
        changeId: 'ord-change-2203',
        actorType: 'agent',
        actorLabel: 'Agent Run #2203',
        delegationNode: 'agent:sdk-bot',
        runId: '2203',
        timestamp: '16:18:10',
        status: '1 conflict',
        reversible: true,
        reverted: false,
        preservedLabel: '#2202',
        paths: ['crates/sdk/src/signer.rs', 'crates/sdk/src/verify.rs'],
        files: [],
        summary: 'Agent run enforced ML-DSA-87 + ECDSA P-384 composite signing policy in core-sdk.',
        proofId: 'pcc_2203c9e1'
      },
      {
        opId: 'op_22f4a9',
        command: 'ord save -m "stream SHA-384 digests"',
        changeId: 'ord-change-2202',
        actorType: 'human',
        actorLabel: 'Human #2202',
        delegationNode: 'human:elena',
        runId: null,
        timestamp: '16:00:42',
        status: 'Signed',
        reversible: true,
        reverted: false,
        preservedLabel: '#2201',
        paths: ['crates/sdk/src/verify.rs'],
        files: [],
        summary: 'Saved SHA-384 streaming digest helper in core-sdk.',
        proofId: 'pcc_2202a7f4'
      }
    ],
    rehearsal: {
      base: 'main',
      bases: {
        main: { head: 'sha384:4a91e0c8f2a1d3b0917e44c2', tree: 'sha384:2202a7f491e0bc44d21877b3' }
      },
      overlayCapMib: 64,
      candidates: [
        { id: '#2203', name: 'signer-mldsa', source: 'local', head: 'sha384:2203c9e14a7b8012d9e055a1', base: 'main', state: 'ready', availability: 'available', overlayMib: 4, selected: true, reason: null, next_step: null },
        { id: '#2204', name: 'pr-42-verify', source: 'local', head: 'sha384:2204b7c2f3e190b7d411c20e', base: 'main', state: 'ready', availability: 'available', overlayMib: 5, selected: true, reason: null, next_step: null },
        { id: '#2205', name: 'pr-48-digest', source: 'local', head: 'sha384:2205d4e8b2d392f6a133e420', base: 'main', state: 'ready', availability: 'available', overlayMib: 3, selected: true, reason: null, next_step: null }
      ],
      pairMatrix: {
        '#2203|#2204': {
          a: '#2203',
          b: '#2204',
          class: 'conflict',
          shared_paths: ['crates/sdk/src/signer.rs'],
          conflicts: [
            {
              path: 'crates/sdk/src/signer.rs',
              kind: 'content',
              line: 25,
              leftLabel: '#2203 (signer-mldsa)',
              leftCode: 'enforce_mldsa87_ecdsa_p384_policy()?;',
              rightLabel: '#2204 (pr-42-verify)',
              rightCode: 'verify_composite_bounds(payload)?;'
            }
          ],
          error: null
        },
        '#2203|#2205': { a: '#2203', b: '#2205', class: 'clean_disjoint', shared_paths: [], conflicts: [], error: null },
        '#2204|#2205': { a: '#2204', b: '#2205', class: 'clean_disjoint', shared_paths: [], conflicts: [], error: null }
      }
    },
    agentGuardrails: {
      activeProfile: 'default',
      runs: [
        {
          run_id: '2203f91a08551005a822c134434a93e6',
          prefix: '2203f91a',
          workload: 'local:sdk-bot',
          status: 'active',
          exit_code: null,
          ops: 3,
          started_at: '2026-12-23T16:15:00Z',
          ended_at: null,
          message: 'enforce ML-DSA-87 + ECDSA P-384 policy in signer.rs',
          scope: ['crates/sdk/src/**'],
          deny_paths: ['.ord/**', 'crates/sdk/Cargo.toml'],
          files: [
            { path: 'crates/sdk/src/signer.rs', kind: 'modified', added: 11, removed: 2 },
            { path: 'crates/sdk/src/verify.rs', kind: 'modified', added: 5, removed: 1 }
          ],
          diff: [
            { type: 'meta', text: '--- a/crates/sdk/src/signer.rs' },
            { type: 'meta', text: '+++ b/crates/sdk/src/signer.rs' },
            { type: 'hunk', text: '@@ -24,3 +24,5 @@ pub fn sign_composite(payload: &[u8]) -> Result<CompositeSig> {' },
            { type: 'add', text: '+   enforce_mldsa87_ecdsa_p384_policy()?;' }
          ]
        },
        {
          run_id: '2204b7c27e3041b9d204a6c8e910f3b2',
          prefix: '2204b7c2',
          workload: 'local:verify-check',
          status: 'ended',
          exit_code: 0,
          ops: 2,
          started_at: '2026-12-23T15:50:11Z',
          ended_at: '2026-12-23T15:51:04Z',
          message: 'offline composite verification unit tests',
          scope: ['crates/sdk/tests/**'],
          deny_paths: ['.ord/**'],
          files: [{ path: 'crates/sdk/tests/verify.rs', kind: 'added', added: 22, removed: 0 }],
          diff: [
            { type: 'meta', text: '--- /dev/null' },
            { type: 'meta', text: '+++ b/crates/sdk/tests/verify.rs' },
            { type: 'add', text: '+fn verifies_mldsa87_p384_offline() {}' }
          ]
        }
      ],
      policies: {
        default: {
          profile: null,
          name: 'sdk-bot',
          name_source: 'local',
          hours: 6,
          hours_source: 'local',
          scope: ['crates/sdk/src/**', 'crates/sdk/tests/**'],
          scope_source: 'local',
          deny_rules: [
            { pattern: '.ord/**', source: 'default' },
            { pattern: 'crates/sdk/Cargo.toml', source: 'local' }
          ],
          profiles: ['strict-sdk']
        },
        'strict-sdk': {
          profile: 'strict-sdk',
          name: 'sdk-strict',
          name_source: 'profile:strict-sdk (local)',
          hours: 2,
          hours_source: 'profile:strict-sdk (local)',
          scope: ['crates/sdk/src/verify.rs'],
          scope_source: 'profile:strict-sdk (local)',
          deny_rules: [
            { pattern: '.ord/**', source: 'default' },
            { pattern: 'crates/sdk/src/signer.rs', source: 'profile:strict-sdk (local)' }
          ],
          profiles: ['strict-sdk']
        }
      }
    },
    opDiffEvolog: {
      operations: [
        { op_id: 'op_22f8c1', op_type: 'run_end', timestamp: '2026-12-23T16:18:10Z', signer: 'local:sdk-bot', working_copy: 'ord-change-2203', description: 'enforce ML-DSA-87 composite policy' },
        { op_id: 'op_22f4a9', op_type: 'save', timestamp: '2026-12-23T16:00:42Z', signer: 'human-local-2202', working_copy: 'ord-change-2202', description: 'stream SHA-384 digests across chunks' },
        { op_id: 'op_22e9d0', op_type: 'init', timestamp: '2026-12-23T15:37:15Z', signer: 'human-local-2202', working_copy: 'ord-change-2201', description: 'initialize colocated core-sdk tree' }
      ],
      diffs: {
        'op_22f4a9..op_22f8c1': {
          from: 'op_22f4a9',
          to: 'op_22f8c1',
          working_copy_changed: true,
          before_wc: 'ord-change-2202',
          after_wc: 'ord-change-2203',
          branches: [{ name: 'main', kind: 'moved', before: 'sha384:2202a7f491e0', after: 'sha384:2203c9e14a7b' }],
          stat: [
            { status: 'modified', code: 'M', path: 'crates/sdk/src/signer.rs' },
            { status: 'modified', code: 'M', path: 'crates/sdk/src/verify.rs' }
          ]
        },
        'op_22e9d0..op_22f4a9': {
          from: 'op_22e9d0',
          to: 'op_22f4a9',
          working_copy_changed: true,
          before_wc: 'ord-change-2201',
          after_wc: 'ord-change-2202',
          branches: [{ name: 'main', kind: 'moved', before: 'sha384:2201e3b877a4', after: 'sha384:2202a7f491e0' }],
          stat: [{ status: 'modified', code: 'M', path: 'crates/sdk/src/verify.rs' }]
        }
      },
      redoResult: {
        redone_op: 'op_22f4a9',
        new_op_id: 'op_22f9d4',
        restored_working_copy: 'ord-change-2203',
        paths: ['crates/sdk/src/signer.rs', 'crates/sdk/src/verify.rs']
      },
      evologByRev: {
        '@': {
          revision: 'sha384:2203c9e14a7b8012d9e055a1',
          entries: [
            {
              change_id: 'ord-change-2203',
              revision: 'sha384:2203c9e14a7b',
              timestamp: '2026-12-23T16:18:10Z',
              signer: 'local:sdk-bot',
              op_id: 'op_22f8c1',
              op_type: 'save',
              description: 'enforce ML-DSA-87 + ECDSA P-384 policy',
              predecessors: ['sha384:2202a7f491e0'],
              is_working_copy: true,
              stat: [{ status: 'modified', path: 'crates/sdk/src/signer.rs' }]
            },
            {
              change_id: 'ord-change-2203',
              revision: 'sha384:2202a7f491e0',
              timestamp: '2026-12-23T16:00:42Z',
              signer: 'human-local-2202',
              op_id: 'op_22f4a9',
              op_type: 'save',
              description: 'SHA-384 streaming digest helper',
              predecessors: [],
              is_working_copy: false,
              stat: [{ status: 'modified', path: 'crates/sdk/src/verify.rs' }]
            }
          ]
        },
        'ord-change-2203': {
          revision: 'sha384:2203c9e14a7b8012d9e055a1',
          entries: [
            {
              change_id: 'ord-change-2203',
              revision: 'sha384:2203c9e14a7b',
              timestamp: '2026-12-23T16:18:10Z',
              signer: 'local:sdk-bot',
              op_id: 'op_22f8c1',
              op_type: 'save',
              description: 'ML-DSA-87 composite signer policy',
              predecessors: ['sha384:2202a7f491e0'],
              is_working_copy: true,
              stat: [{ status: 'modified', path: 'crates/sdk/src/signer.rs' }]
            }
          ]
        }
      }
    },
    keyTrustBlame: {
      keys: [
        { key_id: '2202a7f491e0bc44d21877b38810ab34cd56ef78901234567890abcdef123456', short_id: '2202a7f491e0', label: 'elena-workstation', trusted: true, scope: 'global', active_device: true, in_repository: true, revoked: false, revocation_reason: null, archived: false },
        { key_id: '2203c9e14a7b8012d9e055a111223344556677889900aabbccddeeff11223344', short_id: '2203c9e14a7b', label: 'agent-sdk-01', trusted: true, scope: 'local', active_device: false, in_repository: true, revoked: false, revocation_reason: null, archived: false }
      ],
      archivedKeys: [],
      manifest: {
        file: 'team-signers.manifest',
        last_exported: null,
        pending_import: [
          { key_id: '2209d3e8b1a4f7c609182736455463728190aabbccddeeff0011223344556677', short_id: '2209d3e8b1a4', label: 'sdk-release-auditor', trusted: true, scope: 'local', active_device: false, in_repository: true, revoked: false, revocation_reason: null, archived: false }
        ],
        imported_count: 0,
        dry_run_summary: null
      },
      blameFiles: {
        'crates/sdk/src/signer.rs': [
          { line: 24, rev: '2202a7f4', signer: 'elena-workstation', key_short: '2202a7f491e0', code: 'pub fn sign_composite(payload: &[u8]) -> Result<CompositeSig> {' },
          { line: 25, rev: '2203c9e1', signer: 'agent-sdk-01', key_short: '2203c9e14a7b', code: '    enforce_mldsa87_ecdsa_p384_policy()?;' },
          { line: 26, rev: '2203c9e1', signer: 'agent-sdk-01', key_short: '2203c9e14a7b', code: '    sign_mldsa87_p384_sha384(payload)' }
        ],
        'crates/sdk/src/verify.rs': [
          { line: 38, rev: '2202a7f4', signer: 'elena-workstation', key_short: '2202a7f491e0', code: 'pub fn verify_offline(sig: &CompositeSig, digest: &[u8; 48]) -> Result<()> {' },
          { line: 39, rev: '2203c9e1', signer: 'agent-sdk-01', key_short: '2203c9e14a7b', code: '    verify_mldsa87_and_p384(sig, digest)' }
        ]
      },
      provenanceByRevset: {
        'main..@': {
          revset: 'main..@',
          verified_offline: true,
          advisory_note: "Git author fields and Git trailers are advisory claims until verified offline by 'ord verify' or 'ord proof verify'.",
          human_signers: [{ key_short: '2202a7f491e0', label: 'elena-workstation', revisions: 2, files: ['crates/sdk/src/verify.rs'] }],
          agent_runs: [{ run_prefix: '2203f91a', workload: 'local:sdk-bot', revisions: 1, files: ['crates/sdk/src/signer.rs'] }]
        }
      }
    },
    hostedPolicy: {
      status: {
        enrolled: true,
        sync_enabled: true,
        team: '2203ccddeeff00112233445566778899',
        repository: '220311223344556677889900aabbccdd',
        target: 'refs/heads/main',
        authority_journal: 'cc33dd44ee55ff6677889900aa11bb22',
        target_log: 'dd44ee55ff6677889900aa11bb22cc33',
        trusted_policy_publisher: '2203e2d3c4b5a69788796a5b4c3d2e1f2203e2d3c4b5a69788796a5b4c3d2e1f2203e2d3c4b5a69788796a5b4c3d2e1f',
        witness_roster_digest: '22037c6d5e4f3a2b1c0d9e8f7a6b5c4d22037c6d5e4f3a2b1c0d9e8f7a6b5c4d22037c6d5e4f3a2b1c0d9e8f7a6b5c4d',
        active_policy_version: 2
      },
      enrollment: {
        preview_file: 'enrollment-preview.bin',
        publisher_key_file: 'policy-publisher-core-sdk.pub',
        pin_digest: '220391a20b8f34d65e12a9c0f8b7d6e5432109fedcba8765432109fedcba8765220391a20b8f34d65e12a9c0f8b7d6e5',
        publisher_trusted: true,
        enrolled_at: '2026-12-23T15:30:00Z'
      },
      tlsSession: {
        endpoint: 'https://appliance.local:8448/v1/oidc/exchange',
        credentials_file: '.ord/hosted-credentials.conf',
        proof_file: '.ord/proofs/pcc_2203c9e1.ocp',
        authenticated: false,
        subject: null,
        remote_policy_version: 3,
        last_sync: 'not synced (offline default)',
        pushed_proofs: 0
      },
      previewPresets: {
        'strict-evidence': {
          label: 'Strict Evidence Only',
          target: 'refs/heads/main',
          grants: ['enrolled-reader', 'policy-publisher', 'evidence-writer'],
          transfers: ['policy-distribution', 'evidence-retention'],
          evidence: ['enrollment-metadata', 'policy-releases', 'accepted-proof-bytes'],
          retention_days: 90,
          cancellation_export_days: 30,
          preview_digest: '220391a20b8f34d65e12a9c0f8b7d6e5432109fedcba8765432109fedcba8765220391a20b8f34d65e12a9c0f8b7d6e5'
        },
        'full-audit': {
          label: 'Full Team Audit',
          target: 'refs/heads/main',
          grants: ['enrolled-reader', 'policy-publisher', 'witness-submitter', 'audit-reader'],
          transfers: ['policy-distribution', 'witness-operations', 'evidence-retention'],
          evidence: ['enrollment-metadata', 'policy-releases', 'accepted-proof-bytes', 'acw-evidence'],
          retention_days: 365,
          cancellation_export_days: 60,
          preview_digest: '220244c81e0d73b56c21f8a9e7d6c5b4321098abcdef7654321098abcdef7654220244c81e0d73b56c21f8a9e7d6c5b4'
        }
      },
      policyReleases: [
        {
          id: 'policy-sdk-v2-draft.rec',
          version: 3,
          policy_id: '22035e6f7a8b9c0d1e2f3a4b5c6d7e8f22035e6f7a8b9c0d1e2f3a4b5c6d7e8f22035e6f7a8b9c0d1e2f3a4b5c6d7e8f',
          digest: '2203c3d4e5f60718293a4b5c6d7e8f902203c3d4e5f60718293a4b5c6d7e8f902203c3d4e5f60718293a4b5c6d7e8f90',
          publisher: '2203e2d3c4b5a69788796a5b4c3d2e1f2203e2d3c4b5a69788796a5b4c3d2e1f2203e2d3c4b5a69788796a5b4c3d2e1f',
          signature_valid: true,
          chain_continuous: true,
          activated: false,
          rule_deltas: ['+ require ML-DSA-87 + ECDSA P-384 on refs/heads/main', '+ deny_paths += crates/sdk/Cargo.toml']
        },
        {
          id: 'policy-sdk-v1.rec',
          version: 2,
          policy_id: '22035e6f7a8b9c0d1e2f3a4b5c6d7e8f22035e6f7a8b9c0d1e2f3a4b5c6d7e8f22035e6f7a8b9c0d1e2f3a4b5c6d7e8f',
          digest: '2202b2c3d4e5f60718293a4b5c6d7e8f2202b2c3d4e5f60718293a4b5c6d7e8f2202b2c3d4e5f60718293a4b5c6d7e8f',
          publisher: '2203e2d3c4b5a69788796a5b4c3d2e1f2203e2d3c4b5a69788796a5b4c3d2e1f2203e2d3c4b5a69788796a5b4c3d2e1f',
          signature_valid: true,
          chain_continuous: true,
          activated: true,
          rule_deltas: ['+ require offline .ocp proof on crates/sdk/src/**']
        }
      ]
    }
  };

  global.ORD_FIXTURES_BY_REPO['my-team/core-sdk@main'] = CORE_SDK_FIXTURES;
})(window);
