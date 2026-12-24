/* Realistic local JSON fixtures modeled on `ord resolve`, `ord proof show`,
 * `ord proof verify`, `ord git sync`, `ord git mapping`, and `ord log`.
 * Strictly uses post-migration `ord` / `.ord` / `refs/ord/` / `ord-change` naming
 * and local-first preview honesty (no unshipped compliance or daemon claims).
 */

window.ORD_FIXTURES = {
  repo: {
    name: 'my-team/app-repo',
    branch: 'main',
    colocated: true,
    uncommittedDrift: 0,
    lastVerified: '14s ago via ord status',
    refMappings: [
      {
        ordRef: 'refs/ord/heads/main',
        gitRef: 'refs/heads/main',
        kind: 'branch',
        detail: 'synced'
      },
      {
        ordRef: 'refs/ord/runs/8f2a',
        gitRef: 'HEAD~1',
        kind: 'ephemeral',
        detail: 'Ephemeral run ref'
      }
    ],
    driftedFiles: [
      {
        path: 'src/git/bridge.rs',
        delta: '+3 -1',
        hunk: {
          header: '@@ -68,5 +68,7 @@ pub fn verify_working_copy_drift(repo: &Repo) -> Result<()> {',
          lines: [
            { type: 'context', oldNum: 68, newNum: 68, text: '    let git_status = repo.git_working_tree_digest()?;' },
            { type: 'del', oldNum: 69, newNum: null, text: '    debug_assert_eq!(git_status, repo.ord_tree_digest()?);' },
            { type: 'add', oldNum: null, newNum: 69, text: '    if git_status != repo.ord_tree_digest()? {' },
            { type: 'add', oldNum: null, newNum: 70, text: '        return Err(BridgeError::UncommittedDrift(2));' },
            { type: 'add', oldNum: null, newNum: 71, text: '    }' },
            { type: 'context', oldNum: 70, newNum: 72, text: '    Ok(())' }
          ]
        }
      },
      {
        path: 'Cargo.toml',
        delta: '+1 -0',
        hunk: {
          header: '@@ -24,3 +24,4 @@ [dependencies]',
          lines: [
            { type: 'context', oldNum: 24, newNum: 24, text: 'serde_json = "1.0"' },
            { type: 'add', oldNum: null, newNum: 25, text: 'hex = "0.4" # uncommitted working-copy edit' },
            { type: 'context', oldNum: 25, newNum: 26, text: 'serde = { version = "1.0", features = ["derive"] }' }
          ]
        }
      }
    ]
  },

  conflicts: [
    {
      id: 'token-rs',
      path: 'src/auth/token.rs',
      saved: false,
      proof: {
        bundleId: 'pcc_8f2a9c41',
        filePath: '.ord/proofs/pcc_8f2a9c41.ocp',
        signatureCheck: 'PASS',
        sha384TreeMatch: 'PASS',
        warrantScope: 'src/auth/*',
        signer: 'agent-runner-04',
        parent: '4a91e0c..8f2a',
        mode: 'airgapped / offline'
      },
      hunks: [
        {
          id: 'hunk-1',
          index: 1,
          range: 'Lines 42–56',
          previewRange: 'Lines 42–45',
          baseVersion: 'v1.4.0',
          oursLabel: 'Ours (Human #4092)',
          oursStats: '+2 -1',
          theirsLabel: 'Theirs (Agent Run #8f2a)',
          theirsStats: '+2 -1',
          status: 'resolved',
          choice: 'ours',
          baseLines: [
            { num: 42, text: 'pub fn verify_ttl(claims: &Claims) -> bool {', diff: false },
            { num: 43, text: '    let now = SystemTime::now();', diff: true },
            { num: 44, text: '    claims.exp > now.as_secs()', diff: true },
            { num: 45, text: '}', diff: false }
          ],
          oursLines: [
            { num: 42, text: 'pub fn verify_ttl(claims: &Claims) -> bool {', diff: false },
            { num: 43, text: 'let skew = Duration::from_secs(30);', diff: true, sign: '+' },
            { num: 44, text: 'claims.exp + skew > now_utc()', diff: true, sign: '+' },
            { num: 45, text: '}', diff: false }
          ],
          theirsLines: [
            { num: 42, text: 'pub fn verify_ttl(claims: &Claims) -> bool {', diff: false },
            { num: 43, text: 'let now = monotonic_clock_secs();', diff: true, sign: '+' },
            { num: 44, text: 'claims.exp >= now', diff: true, sign: '+' },
            { num: 45, text: '}', diff: false }
          ],
          snippets: {
            ours: 'pub fn verify_ttl(claims: &Claims) -> bool {\n    let skew = Duration::from_secs(30);\n    claims.exp + skew > now_utc()\n}',
            theirs: 'pub fn verify_ttl(claims: &Claims) -> bool {\n    let now = monotonic_clock_secs();\n    claims.exp >= now\n}',
            both: 'pub fn verify_ttl(claims: &Claims) -> bool {\n    let skew = Duration::from_secs(30);\n    let now = monotonic_clock_secs();\n    claims.exp + skew >= now\n}'
          },
          resolvedText: 'pub fn verify_ttl(claims: &Claims) -> bool {\n    let skew = Duration::from_secs(30);\n    claims.exp + skew > now_utc()\n}'
        },
        {
          id: 'hunk-2',
          index: 2,
          range: 'Lines 78–84',
          previewRange: 'Lines 78–84',
          baseVersion: 'v1.4.0',
          oursLabel: 'Ours (Human #4092)',
          oursStats: '+1 -1',
          theirsLabel: 'Theirs (Agent Run #8f2a)',
          theirsStats: '+1 -1',
          status: 'pending',
          choice: null,
          baseLines: [
            { num: 78, text: 'fn on_claim_mismatch(claims: &Claims) -> Result<()> {', diff: false },
            { num: 79, text: '    Err(AuthError::InvalidClaims)', diff: true },
            { num: 80, text: '}', diff: false }
          ],
          oursLines: [
            { num: 78, text: 'fn on_claim_mismatch(claims: &Claims) -> Result<()> {', diff: false },
            { num: 79, text: 'revoke_token_on_mismatch(&claims.jti)?;', diff: true, sign: '+' },
            { num: 80, text: '}', diff: false }
          ],
          theirsLines: [
            { num: 78, text: 'fn on_claim_mismatch(claims: &Claims) -> Result<()> {', diff: false },
            { num: 79, text: 'audit_log_mismatch(&claims.jti, AgentRun::Id("8f2a"));', diff: true, sign: '+' },
            { num: 80, text: '}', diff: false }
          ],
          snippets: {
            ours: '    revoke_token_on_mismatch(&claims.jti)?;',
            theirs: '    audit_log_mismatch(&claims.jti, AgentRun::Id("8f2a"));',
            both: '    audit_log_mismatch(&claims.jti, AgentRun::Id("8f2a"));\n    revoke_token_on_mismatch(&claims.jti)?;'
          },
          resolvedText: '<<<<<<< Ours (Human #4092)\n    revoke_token_on_mismatch(&claims.jti)?;\n=======\n    audit_log_mismatch(&claims.jti, AgentRun::Id("8f2a"));\n>>>>>>> Theirs (Agent Run #8f2a)'
        }
      ]
    },
    {
      id: 'store-rs',
      path: 'src/session/store.rs',
      saved: false,
      proof: {
        bundleId: 'pcc_7c1b02e8',
        filePath: '.ord/proofs/pcc_7c1b02e8.ocp',
        signatureCheck: 'PASS',
        sha384TreeMatch: 'PASS',
        warrantScope: 'src/session/*',
        signer: 'agent-runner-04',
        parent: '4a91e0c..8f2a',
        mode: 'airgapped / offline'
      },
      hunks: [
        {
          id: 'store-hunk-1',
          index: 1,
          range: 'Lines 114–121',
          previewRange: 'Lines 114–121',
          baseVersion: 'v1.4.0',
          oursLabel: 'Ours (Human #4092)',
          oursStats: '+1 -1',
          theirsLabel: 'Theirs (Agent Run #8f2a)',
          theirsStats: '+2 -1',
          status: 'pending',
          choice: null,
          baseLines: [
            { num: 114, text: 'pub fn evict_expired(&mut self, cutoff: u64) {', diff: false },
            { num: 115, text: '    self.entries.retain(|_, v| v.expires_at > cutoff);', diff: true },
            { num: 116, text: '}', diff: false }
          ],
          oursLines: [
            { num: 114, text: 'pub fn evict_expired(&mut self, cutoff: u64) {', diff: false },
            { num: 115, text: 'self.entries.retain(|_, v| v.expires_at >= cutoff);', diff: true, sign: '+' },
            { num: 116, text: '}', diff: false }
          ],
          theirsLines: [
            { num: 114, text: 'pub fn evict_expired(&mut self, cutoff: u64) {', diff: false },
            { num: 115, text: 'let before = self.entries.len();', diff: true, sign: '+' },
            { num: 116, text: 'self.entries.retain(|_, v| v.expires_at > cutoff);', diff: true, sign: '+' },
            { num: 117, text: '}', diff: false }
          ],
          snippets: {
            ours: 'pub fn evict_expired(&mut self, cutoff: u64) {\n    self.entries.retain(|_, v| v.expires_at >= cutoff);\n}',
            theirs: 'pub fn evict_expired(&mut self, cutoff: u64) {\n    let before = self.entries.len();\n    self.entries.retain(|_, v| v.expires_at > cutoff);\n}',
            both: 'pub fn evict_expired(&mut self, cutoff: u64) {\n    let before = self.entries.len();\n    self.entries.retain(|_, v| v.expires_at >= cutoff);\n}'
          },
          resolvedText: '<<<<<<< Ours (Human #4092)\n    self.entries.retain(|_, v| v.expires_at >= cutoff);\n=======\n    let before = self.entries.len();\n    self.entries.retain(|_, v| v.expires_at > cutoff);\n>>>>>>> Theirs (Agent Run #8f2a)'
        }
      ]
    }
  ],

  bridgeRevisions: [
    {
      changeId: 'ord-change-7c1b',
      gitSha: 'a4f9d21',
      status: 'Parked',
      gitTree: 'tree 9f2e10a4c8b1',
      ordTree: 'tree 4c8b19f2e10a',
      gitRef: 'refs/heads/main',
      ordRef: 'refs/ord/heads/main',
      files: [
        {
          status: 'M',
          path: 'src/git/bridge.rs',
          delta: '+18 -4',
          hunks: [
            {
              header: '@@ -41,6 +41,8 @@ pub fn sync_bridge_state(ctx: &BridgeCtx) -> Result<()> {',
              lines: [
                { type: 'context', oldNum: 41, newNum: 41, text: '    let head_ref = ctx.resolve_git_head()?;' },
                { type: 'del', oldNum: 42, newNum: null, text: '    export_ref("refs/heads/main", "refs/heads/main")?;' },
                { type: 'add', oldNum: null, newNum: 42, text: '    export_ref("refs/ord/heads/main", "refs/heads/main")?;' },
                { type: 'add', oldNum: null, newNum: 43, text: '    record_parked_revision("ord-change-7c1b")?;' },
                { type: 'context', oldNum: 43, newNum: 44, text: '    ctx.verify_colocation_trees()?;' }
              ]
            },
            {
              header: '@@ -58,4 +60,6 @@ fn record_parked_revision(change_id: &str) -> Result<()> {',
              lines: [
                { type: 'context', oldNum: 58, newNum: 60, text: '    let digest = store.write_bridge_marker(change_id)?; ' },
                { type: 'add', oldNum: null, newNum: 61, text: '    mapping.insert_pending(change_id, digest);' },
                { type: 'add', oldNum: null, newNum: 62, text: '    Ok(())' },
                { type: 'context', oldNum: 59, newNum: 63, text: '}' }
              ]
            }
          ]
        },
        {
          status: 'M',
          path: 'Cargo.toml',
          delta: '+2 -0',
          hunks: [
            {
              header: '@@ -19,5 +19,7 @@ [dependencies]',
              lines: [
                { type: 'context', oldNum: 19, newNum: 19, text: 'pqvcs-kernel = { path = "../pqvcs-kernel" }' },
                { type: 'context', oldNum: 20, newNum: 20, text: 'pqvcs-keystore = { path = "../pqvcs-keystore" }' },
                { type: 'add', oldNum: null, newNum: 21, text: 'gix-ref = { version = "0.49", default-features = false }' },
                { type: 'add', oldNum: null, newNum: 22, text: 'thiserror = "2.0"' },
                { type: 'context', oldNum: 21, newNum: 23, text: 'serde_json = "1.0"' }
              ]
            }
          ]
        }
      ],
      dryRunOutput: '+ import ord-change-7c1b (a4f9d21)\n~ update refs/ord/heads/main -> refs/heads/main\n0 conflicts detected. Ready to apply.',
      diffSummary: '--- a/.git/tree/9f2e10a4c8b1\n+++ b/.ord/tree/4c8b19f2e10a\n@@ -41,6 +41,8 @@ src/git/bridge.rs\n-  export_ref("refs/heads/main", "refs/heads/main")?;\n+  export_ref("refs/ord/heads/main", "refs/heads/main")?;\n+  record_parked_revision("ord-change-7c1b")?;'
    },
    {
      changeId: 'ord-change-3e90',
      gitSha: '88c1e04',
      status: 'Ahead by 1',
      gitTree: 'tree 88c1e04d71a2',
      ordTree: 'tree d71a288c1e04',
      gitRef: 'HEAD~1',
      ordRef: 'refs/ord/runs/8f2a',
      files: [
        {
          status: 'M',
          path: 'src/auth/token.rs',
          delta: '+11 -3',
          hunks: [
            {
              header: '@@ -12,6 +12,9 @@ use crate::auth::Claims;',
              lines: [
                { type: 'context', oldNum: 12, newNum: 12, text: 'use std::time::Duration;' },
                { type: 'del', oldNum: 13, newNum: null, text: 'use std::time::SystemTime;' },
                { type: 'add', oldNum: null, newNum: 13, text: 'use crate::auth::clock::monotonic_clock_secs;' },
                { type: 'context', oldNum: 14, newNum: 14, text: '' },
                { type: 'context', oldNum: 15, newNum: 15, text: 'pub fn verify_ttl(claims: &Claims) -> bool {' },
                { type: 'del', oldNum: 16, newNum: null, text: '    let now = SystemTime::now();' },
                { type: 'add', oldNum: null, newNum: 16, text: '    let now = monotonic_clock_secs();' },
                { type: 'add', oldNum: null, newNum: 17, text: '    claims.exp >= now' },
                { type: 'context', oldNum: 17, newNum: 18, text: '}' }
              ]
            }
          ]
        },
        {
          status: 'A',
          path: 'src/auth/clock.rs',
          delta: '+42 -0',
          hunks: [
            {
              header: '@@ -0,0 +1,11 @@ new file mode 100644',
              lines: [
                { type: 'add', oldNum: null, newNum: 1, text: 'use std::sync::OnceLock;' },
                { type: 'add', oldNum: null, newNum: 2, text: 'use std::time::{Instant, SystemTime, UNIX_EPOCH};' },
                { type: 'add', oldNum: null, newNum: 3, text: '' },
                { type: 'add', oldNum: null, newNum: 4, text: 'static CLOCK_ORIGIN: OnceLock<(Instant, u64)> = OnceLock::new();' },
                { type: 'add', oldNum: null, newNum: 5, text: '' },
                { type: 'add', oldNum: null, newNum: 6, text: 'pub fn monotonic_clock_secs() -> u64 {' },
                { type: 'add', oldNum: null, newNum: 7, text: '    let (start, base) = CLOCK_ORIGIN.get_or_init(|| {' },
                { type: 'add', oldNum: null, newNum: 8, text: '        let secs = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();' },
                { type: 'add', oldNum: null, newNum: 9, text: '        (Instant::now(), secs)' },
                { type: 'add', oldNum: null, newNum: 10, text: '    });' },
                { type: 'add', oldNum: null, newNum: 11, text: '    base.saturating_add(start.elapsed().as_secs())' },
                { type: 'add', oldNum: null, newNum: 12, text: '}' }
              ]
            }
          ]
        }
      ],
      dryRunOutput: '+ export ord-change-3e90 (88c1e04)\n~ fast-forward refs/ord/runs/8f2a -> HEAD~1 (+1)\n0 conflicts detected. Ready to apply.',
      diffSummary: '--- a/.git/tree/88c1e04d71a2\n+++ b/.ord/tree/d71a288c1e04\n@@ -12,6 +12,9 @@ src/auth/token.rs\n+  use crate::auth::clock::monotonic_clock_secs;\n+  let now = monotonic_clock_secs();'
    },
    {
      changeId: 'ord-change-1b04',
      gitSha: '72b09f3',
      status: 'Synced',
      gitTree: 'tree 72b09f3e55c0',
      ordTree: 'tree 72b09f3e55c0',
      gitRef: 'refs/heads/main',
      ordRef: 'refs/ord/heads/main',
      files: [
        {
          status: 'M',
          path: 'README.md',
          delta: '+6 -2',
          hunks: [
            {
              header: '@@ -38,5 +38,7 @@ ## Git Colocation Bridge',
              lines: [
                { type: 'context', oldNum: 38, newNum: 38, text: 'Run `ord git sync` to synchronize colocated `.ord` and `.git` refs.' },
                { type: 'del', oldNum: 39, newNum: null, text: 'Mappings are stored internally in `.ord/bridge.log`.' },
                { type: 'add', oldNum: null, newNum: 39, text: 'Inspect mappings offline with `ord git mapping --json`.' },
                { type: 'add', oldNum: null, newNum: 40, text: 'Preview remote ref updates with `ord git push --dry-run origin main`.' },
                { type: 'context', oldNum: 40, newNum: 41, text: 'Trees match identically (tree 72b09f3e55c0).' }
              ]
            }
          ]
        }
      ],
      dryRunOutput: '= ord-change-1b04 (72b09f3) already in sync\n~ refs/ord/heads/main == refs/heads/main\nNo changes required.',
      diffSummary: 'Trees match identically (tree 72b09f3e55c0). No working-copy drift.'
    }
  ],

  trustedSigners: {
    'agent-runner-04': true,
    'human-local-4092': true
  },

  proofBundles: [
    {
      bundleId: 'pcc_8f2a9c41',
      filePath: '.ord/proofs/pcc_8f2a9c41.ocp',
      changeId: 'ord-change-3e90',
      verdict: 'ACCEPTED (EXIT 0)',
      signatureCheck: 'PASS',
      sha384TreeMatch: 'PASS',
      warrantScope: 'src/auth/*',
      warrantScopePaths: ['src/auth/*'],
      touchedPaths: ['src/auth/token.rs', 'src/auth/clock.rs'],
      defaultOutOfScopePath: 'src/billing/charge.rs',
      signer: 'agent-runner-04',
      parent: '4a91e0c..8f2a',
      parentObjectId: 'obj_parent_4a91e0c',
      mode: 'airgapped / offline',
      treeDigest: 'sha384:4c8b19f2e10a77d4910e22b38c1a5f90',
      corruptedDigest: 'sha384:deadbeef991077d4910e22b38c1a5f90',
      envelopeBytes: 2840,
      recordedAt: '2026-12-21T15:52:10Z',
      acwId: 'acw_4092_8f2a',
      checks: [
        { key: 'envelope', name: 'Canonical .ocp envelope bounds', status: 'PASS', detail: '2,840 bytes <= 1,048,576 limit' },
        { key: 'signature', name: 'ML-DSA-87 + ECDSA P-384 signature check', status: 'PASS', detail: 'device key agent-runner-04' },
        { key: 'treeHash', name: 'SHA-384 tree hash match', status: 'PASS', detail: 'matches working-copy snapshot' },
        { key: 'warrantScope', name: 'Local ACW warrant scope', status: 'PASS', detail: 'all touched paths within src/auth/*' },
        { key: 'parentChain', name: 'Parent chain continuity', status: 'PASS', detail: 'parent 4a91e0c present in .ord/objects' }
      ],
      showJson: {
        schema: 'ord/proof-show/v1-draft',
        diagnosticOnly: true,
        bundleId: 'pcc_8f2a9c41',
        changeId: 'ord-change-3e90',
        signerDevice: 'agent-runner-04',
        verificationMode: 'local_offline',
        evidenceStatuses: {
          envelope: 'present_unverified',
          signature: 'present_unverified',
          treeHash: 'present_unverified',
          warrant: 'present_unverified',
          parentChain: 'present_unverified'
        },
        warrantScope: {
          present: true,
          paths: ['src/auth/*']
        },
        treeHash: 'sha384:4c8b19f2e10a77d4910e22b38c1a5f90',
        parentObject: 'obj_parent_4a91e0c',
        firstRefusal: null
      }
    },
    {
      bundleId: 'pcc_7c1b02e8',
      filePath: '.ord/proofs/pcc_7c1b02e8.ocp',
      changeId: 'ord-change-7c1b',
      verdict: 'ACCEPTED (EXIT 0)',
      signatureCheck: 'PASS',
      sha384TreeMatch: 'PASS',
      warrantScope: 'src/session/*',
      warrantScopePaths: ['src/session/*'],
      touchedPaths: ['src/session/store.rs'],
      defaultOutOfScopePath: 'src/billing/charge.rs',
      signer: 'agent-runner-04',
      parent: '4a91e0c..8f2a',
      parentObjectId: 'obj_parent_4a91e0c',
      mode: 'airgapped / offline',
      treeDigest: 'sha384:9f2e10a4c8b133e2801f55a91d2c7e04',
      corruptedDigest: 'sha384:bad0c0de881133e2801f55a91d2c7e04',
      envelopeBytes: 2412,
      recordedAt: '2026-12-21T15:48:03Z',
      acwId: 'acw_4092_7c1b',
      checks: [
        { key: 'envelope', name: 'Canonical .ocp envelope bounds', status: 'PASS', detail: '2,412 bytes <= 1,048,576 limit' },
        { key: 'signature', name: 'ML-DSA-87 + ECDSA P-384 signature check', status: 'PASS', detail: 'device key agent-runner-04' },
        { key: 'treeHash', name: 'SHA-384 tree hash match', status: 'PASS', detail: 'matches session snapshot' },
        { key: 'warrantScope', name: 'Local ACW warrant scope', status: 'PASS', detail: 'all touched paths within src/session/*' },
        { key: 'parentChain', name: 'Parent chain continuity', status: 'PASS', detail: 'parent 4a91e0c present in .ord/objects' }
      ],
      showJson: {
        schema: 'ord/proof-show/v1-draft',
        diagnosticOnly: true,
        bundleId: 'pcc_7c1b02e8',
        changeId: 'ord-change-7c1b',
        signerDevice: 'agent-runner-04',
        verificationMode: 'local_offline',
        evidenceStatuses: {
          envelope: 'present_unverified',
          signature: 'present_unverified',
          treeHash: 'present_unverified',
          warrant: 'present_unverified',
          parentChain: 'present_unverified'
        },
        warrantScope: {
          present: true,
          paths: ['src/session/*']
        },
        treeHash: 'sha384:9f2e10a4c8b133e2801f55a91d2c7e04',
        parentObject: 'obj_parent_4a91e0c',
        firstRefusal: null
      }
    },
    {
      bundleId: 'pcc_1b049a12',
      filePath: '.ord/proofs/pcc_1b049a12.ocp',
      changeId: 'ord-change-1b04',
      verdict: 'ACCEPTED (EXIT 0)',
      signatureCheck: 'PASS',
      sha384TreeMatch: 'PASS',
      warrantScope: 'README.md',
      warrantScopePaths: ['README.md'],
      touchedPaths: ['README.md'],
      defaultOutOfScopePath: 'src/billing/charge.rs',
      signer: 'human-local-4092',
      parent: '72b09f3..1b04',
      parentObjectId: 'obj_parent_72b09f3',
      mode: 'airgapped / offline',
      treeDigest: 'sha384:72b09f3e55c08a19b2d04e67c1f33a88',
      corruptedDigest: 'sha384:00ff11ee55c08a19b2d04e67c1f33a88',
      envelopeBytes: 1980,
      recordedAt: '2026-12-21T15:20:41Z',
      acwId: 'human-direct-sign',
      checks: [
        { key: 'envelope', name: 'Canonical .ocp envelope bounds', status: 'PASS', detail: '1,980 bytes <= 1,048,576 limit' },
        { key: 'signature', name: 'ML-DSA-87 + ECDSA P-384 signature check', status: 'PASS', detail: 'local device key human-local-4092' },
        { key: 'treeHash', name: 'SHA-384 tree hash match', status: 'PASS', detail: 'matches synced tree 72b09f3e55c0' },
        { key: 'warrantScope', name: 'Local ACW warrant scope', status: 'PASS', detail: 'human direct operation within README.md' },
        { key: 'parentChain', name: 'Parent chain continuity', status: 'PASS', detail: 'parent 72b09f3 present in .ord/objects' }
      ],
      showJson: {
        schema: 'ord/proof-show/v1-draft',
        diagnosticOnly: true,
        bundleId: 'pcc_1b049a12',
        changeId: 'ord-change-1b04',
        signerDevice: 'human-local-4092',
        verificationMode: 'local_offline',
        evidenceStatuses: {
          envelope: 'present_unverified',
          signature: 'present_unverified',
          treeHash: 'present_unverified',
          warrant: 'present_unverified',
          parentChain: 'present_unverified'
        },
        warrantScope: {
          present: true,
          paths: ['README.md']
        },
        treeHash: 'sha384:72b09f3e55c08a19b2d04e67c1f33a88',
        parentObject: 'obj_parent_72b09f3',
        firstRefusal: null
      }
    }
  ],

  actionLog: [
    {
      opId: 'op_91f4c2',
      command: 'ord agent --scope "src/auth/*" -- claude "update ttl clock"',
      changeId: 'ord-change-3e90',
      actorType: 'agent',
      actorLabel: 'Agent Run #8f2a',
      timestamp: '15:52:10',
      status: '2 conflicts',
      paths: ['src/auth/token.rs', 'src/session/store.rs'],
      summary: 'Agent run updated token TTL clock and session eviction; 2 files marked conflicted against Human #4092 working copy.',
      proofId: 'pcc_8f2a9c41'
    },
    {
      opId: 'op_91f3a8',
      command: 'ord save -m "add 30s clock skew to verify_ttl"',
      changeId: 'ord-change-4092',
      actorType: 'human',
      actorLabel: 'Human #4092',
      timestamp: '15:49:22',
      status: 'Signed',
      paths: ['src/auth/token.rs', 'src/session/store.rs'],
      summary: 'Saved local working-copy snapshot with ML-DSA-87 + ECDSA P-384 operation signature to .ord/objects.',
      proofId: 'pcc_7c1b02e8'
    },
    {
      opId: 'op_91f1d0',
      command: 'ord git sync',
      changeId: 'ord-change-7c1b',
      actorType: 'bridge',
      actorLabel: 'Git Bridge',
      timestamp: '15:41:05',
      status: '1 parked',
      paths: ['src/git/bridge.rs', 'Cargo.toml'],
      summary: 'Imported colocated .git commit a4f9d21 and parked ord-change-7c1b pending explicit bridge apply.',
      proofId: 'pcc_7c1b02e8'
    },
    {
      opId: 'op_91e902',
      command: 'ord git sync',
      changeId: 'ord-change-1b04',
      actorType: 'bridge',
      actorLabel: 'Git Bridge',
      timestamp: '15:20:41',
      status: 'Synced',
      paths: ['README.md'],
      summary: 'Synchronized refs/ord/heads/main -> refs/heads/main (tree 72b09f3e55c0).',
      proofId: 'pcc_1b049a12'
    }
  ]
};
