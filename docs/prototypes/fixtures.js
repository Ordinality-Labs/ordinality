/* Realistic local JSON fixtures modeled on `ord resolve`, `ord proof show <bundle>`,
 * `ord proof verify <bundle>`, `ord git sync`, `ord git mapping`, and `ord log`.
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
            { type: 'context', oldNum: 24, newNum: 24, text: 'aws-lc-rs = "1.19"' },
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
                { type: 'context', oldNum: 21, newNum: 23, text: 'aws-lc-rs = "1.19"' }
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
        { key: 'envelope', name: 'Canonical .ocp envelope bounds', status: 'PASS', detail: (window.OrdCliBuilders ? window.OrdCliBuilders.formatEnvelopeBoundsDetail(2840) : '2,840 bytes <= 268,435,456 limit (256 MiB)') },
        { key: 'signature', name: 'ML-DSA-87 + ECDSA P-384 signature check', status: 'PASS', detail: 'device key agent-runner-04' },
        { key: 'treeHash', name: 'SHA-384 tree hash match', status: 'PASS', detail: 'matches working-copy snapshot' },
        { key: 'warrantScope', name: 'Local ACW warrant scope', status: 'PASS', detail: 'all touched paths within src/auth/*' },
        { key: 'parentChain', name: 'Parent chain continuity', status: 'PASS', detail: 'parent 4a91e0c present in .ord/objects' }
      ],
      showJson: {
        diagnostic_only: true,
        schema: 'pqvcs/change-proof/v1',
        ids: { bundle_id: 'pcc_8f2a9c41', proof_digest: 'sha384:4c8b19f2e10a77d4910e22b38c1a5f90', repository_id: '9a40f1c8e2b74d3a1c92f8015a3b6e2d', change_id: 'ord-change-3e90', proposal_digest: 'sha384:4c8b19f2e10a77d4910e22b38c1a5f90', warrant_id: 'acw_4092_8f2a' },
        evidence_statuses: { repository: 'present_unverified', proposal: 'present_unverified', policy: 'present_unverified', warrant: 'present_unverified', authorization: 'present_unverified', integration: 'present_unverified', durability: 'present_unverified', publication: 'present_unverified' },
        producer_status_claim: 'accepted',
        warrant_scope: { present: true, paths: ['src/auth/*'] },
        publication: { kind: 'git_colocated', target_ref: 'refs/heads/main', git_tree: 'sha384:4c8b19f2e10a77d4910e22b38c1a5f90', ordinal_head: 'obj_parent_4a91e0c', reread: true, producer_status: 'published' },
        first_refusal: null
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
        { key: 'envelope', name: 'Canonical .ocp envelope bounds', status: 'PASS', detail: (window.OrdCliBuilders ? window.OrdCliBuilders.formatEnvelopeBoundsDetail(2412) : '2,412 bytes <= 268,435,456 limit (256 MiB)') },
        { key: 'signature', name: 'ML-DSA-87 + ECDSA P-384 signature check', status: 'PASS', detail: 'device key agent-runner-04' },
        { key: 'treeHash', name: 'SHA-384 tree hash match', status: 'PASS', detail: 'matches session snapshot' },
        { key: 'warrantScope', name: 'Local ACW warrant scope', status: 'PASS', detail: 'all touched paths within src/session/*' },
        { key: 'parentChain', name: 'Parent chain continuity', status: 'PASS', detail: 'parent 4a91e0c present in .ord/objects' }
      ],
      showJson: {
        diagnostic_only: true,
        schema: 'pqvcs/change-proof/v1',
        ids: { bundle_id: 'pcc_7c1b02e8', proof_digest: 'sha384:9f2e10a4c8b133e2801f55a91d2c7e04', repository_id: '9a40f1c8e2b74d3a1c92f8015a3b6e2d', change_id: 'ord-change-7c1b', proposal_digest: 'sha384:9f2e10a4c8b133e2801f55a91d2c7e04', warrant_id: 'acw_4092_7c1b' },
        evidence_statuses: { repository: 'present_unverified', proposal: 'present_unverified', policy: 'present_unverified', warrant: 'present_unverified', authorization: 'present_unverified', integration: 'present_unverified', durability: 'present_unverified', publication: 'present_unverified' },
        producer_status_claim: 'accepted',
        warrant_scope: { present: true, paths: ['src/session/*'] },
        publication: { kind: 'git_colocated', target_ref: 'refs/heads/main', git_tree: 'sha384:9f2e10a4c8b133e2801f55a91d2c7e04', ordinal_head: 'obj_parent_4a91e0c', reread: true, producer_status: 'published' },
        first_refusal: null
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
        { key: 'envelope', name: 'Canonical .ocp envelope bounds', status: 'PASS', detail: (window.OrdCliBuilders ? window.OrdCliBuilders.formatEnvelopeBoundsDetail(1980) : '1,980 bytes <= 268,435,456 limit (256 MiB)') },
        { key: 'signature', name: 'ML-DSA-87 + ECDSA P-384 signature check', status: 'PASS', detail: 'local device key human-local-4092' },
        { key: 'treeHash', name: 'SHA-384 tree hash match', status: 'PASS', detail: 'matches synced tree 72b09f3e55c0' },
        { key: 'warrantScope', name: 'Local ACW warrant scope', status: 'PASS', detail: 'human direct operation within README.md' },
        { key: 'parentChain', name: 'Parent chain continuity', status: 'PASS', detail: 'parent 72b09f3 present in .ord/objects' }
      ],
      showJson: {
        diagnostic_only: true,
        schema: 'pqvcs/change-proof/v1',
        ids: { bundle_id: 'pcc_1b049a12', proof_digest: 'sha384:72b09f3e55c08a19b2d04e67c1f33a88', repository_id: '9a40f1c8e2b74d3a1c92f8015a3b6e2d', change_id: 'ord-change-1b04', proposal_digest: 'sha384:72b09f3e55c08a19b2d04e67c1f33a88', warrant_id: null },
        evidence_statuses: { repository: 'present_unverified', proposal: 'present_unverified', policy: 'present_unverified', warrant: 'present_unverified', authorization: 'present_unverified', integration: 'present_unverified', durability: 'present_unverified', publication: 'present_unverified' },
        producer_status_claim: 'accepted',
        warrant_scope: { present: true, paths: ['README.md'] },
        publication: { kind: 'git_colocated', target_ref: 'refs/heads/main', git_tree: 'sha384:72b09f3e55c08a19b2d04e67c1f33a88', ordinal_head: 'obj_parent_72b09f3', reread: true, producer_status: 'published' },
        first_refusal: null
      }
    }
  ],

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
  ],

  rehearsal: {
    base: 'main',
    bases: {
      main: {
        head: 'sha384:4a91e0c8f2a1d3b0917e44c2',
        tree: 'sha384:9f2e10a4c8b133e2801f55a9'
      },
      'release/1.4': {
        head: 'sha384:72b09f3e55c08a19b2d04e67',
        tree: 'sha384:72b09f3e55c08a19b2d04e67'
      }
    },
    overlayCapMib: 64,
    candidates: [
      {
        id: '#4091',
        name: 'auth-leeway',
        source: 'local',
        head: 'sha384:4091a8c2f3e190b7d411c20e',
        base: 'main',
        state: 'ready',
        availability: 'available',
        overlayMib: 4,
        selected: true,
        reason: null,
        next_step: null
      },
      {
        id: '#4093',
        name: 'pr-118-oauth',
        source: 'local',
        head: 'sha384:4093b1d7a9c281e5f022d31f',
        base: 'main',
        state: 'ready',
        availability: 'available',
        overlayMib: 5,
        selected: true,
        reason: null,
        next_step: null
      },
      {
        id: '#4094',
        name: 'pr-121-audit',
        source: 'local',
        head: 'sha384:4094c4e8b2d392f6a133e420',
        base: 'main',
        state: 'ready',
        availability: 'available',
        overlayMib: 3,
        selected: true,
        reason: null,
        next_step: null
      },
      {
        id: '#4095',
        name: 'pr-124-sync',
        source: 'github',
        head: null,
        base: 'main',
        state: 'missing head',
        availability: 'unavailable',
        overlayMib: 0,
        selected: false,
        reason: 'head commit is not present in local .git or .ord object store',
        next_step: 'git fetch origin pull/124/head'
      }
    ],
    pairMatrix: {
      '#4091|#4093': {
        a: '#4091',
        b: '#4093',
        class: 'conflict',
        shared_paths: ['src/auth/token.rs'],
        conflicts: [
          {
            path: 'src/auth/token.rs',
            kind: 'content',
            line: 15,
            leftLabel: '#4091 (auth-leeway)',
            leftCode: 'let leeway = Duration::seconds(15);',
            rightLabel: '#4093 (pr-118-oauth)',
            rightCode: 'let leeway = Duration::seconds(30);'
          }
        ],
        error: null
      },
      '#4091|#4094': {
        a: '#4091',
        b: '#4094',
        class: 'clean_disjoint',
        shared_paths: [],
        conflicts: [],
        error: null
      },
      '#4093|#4094': {
        a: '#4093',
        b: '#4094',
        class: 'clean_overlap',
        shared_paths: ['src/audit/events.rs'],
        conflicts: [],
        error: null
      }
    }
  },

  agentGuardrails: {
    activeProfile: 'default',
    runs: [
      {
        run_id: 'dc1b867b08551005a822c134434a93e6',
        prefix: 'dc1b867b',
        workload: 'local:coder',
        status: 'active',
        exit_code: null,
        ops: 5,
        started_at: '2026-12-23T14:12:04Z',
        ended_at: null,
        message: 'add token leeway helper and unit coverage',
        scope: ['src/auth/**', 'tests/auth/**'],
        deny_paths: ['.ord/**', '.github/workflows/**'],
        files: [
          { path: 'src/auth/token.rs', kind: 'modified', added: 14, removed: 3 },
          { path: 'tests/auth/ttl.rs', kind: 'added', added: 28, removed: 0 }
        ],
        diff: [
          { type: 'meta', text: '--- a/src/auth/token.rs' },
          { type: 'meta', text: '+++ b/src/auth/token.rs' },
          { type: 'hunk', text: '@@ -12,6 +12,9 @@ pub fn check_expiry(claims: &Claims) -> bool {' },
          { type: 'ctx', text: '    let now = monotonic_clock_secs();' },
          { type: 'del', text: '-   claims.exp > now' },
          { type: 'add', text: '+   let leeway = Duration::seconds(15);' },
          { type: 'add', text: '+   claims.exp.saturating_add(leeway.as_secs()) >= now' },
          { type: 'ctx', text: '}' }
        ]
      },
      {
        run_id: '8f2a9c417e3041b9d204a6c8e910f3b2',
        prefix: '8f2a9c41',
        workload: 'local:auth-bot',
        status: 'dead',
        exit_code: null,
        ops: 3,
        started_at: '2026-12-23T13:40:11Z',
        ended_at: null,
        message: 'oauth session store cleanup (wrapper interrupted)',
        scope: ['src/session/**'],
        deny_paths: ['.ord/**', 'Cargo.lock'],
        files: [
          { path: 'src/session/store.rs', kind: 'modified', added: 9, removed: 2 }
        ],
        diff: [
          { type: 'meta', text: '--- a/src/session/store.rs' },
          { type: 'meta', text: '+++ b/src/session/store.rs' },
          { type: 'hunk', text: '@@ -112,5 +112,8 @@ pub fn evict_expired(&mut self, cutoff: u64) {' },
          { type: 'del', text: '-   self.entries.retain(|_, v| v.expires_at > cutoff);' },
          { type: 'add', text: '+   let before = self.entries.len();' },
          { type: 'add', text: '+   self.entries.retain(|_, v| v.expires_at >= cutoff);' },
          { type: 'add', text: '+   self.evicted_total += before.saturating_sub(self.entries.len());' },
          { type: 'ctx', text: '}' }
        ]
      },
      {
        run_id: '4e10a7b29c0142d8e511b3a0f728c901',
        prefix: '4e10a7b2',
        workload: 'local:lint-fix',
        status: 'ended',
        exit_code: 0,
        ops: 2,
        started_at: '2026-12-23T12:18:30Z',
        ended_at: '2026-12-23T12:19:02Z',
        message: 'format docs and clippy cleanups',
        scope: ['src/**', 'docs/**'],
        deny_paths: ['.ord/**'],
        files: [
          { path: 'src/git/bridge.rs', kind: 'modified', added: 4, removed: 4 }
        ],
        diff: [
          { type: 'meta', text: '--- a/src/git/bridge.rs' },
          { type: 'meta', text: '+++ b/src/git/bridge.rs' },
          { type: 'hunk', text: '@@ -64,4 +64,4 @@ pub fn map_ref(name: &str) -> String {' },
          { type: 'del', text: '-   format!("refs/ord/heads/{}", name.to_string())' },
          { type: 'add', text: '+   format!("refs/ord/heads/{name}")' },
          { type: 'ctx', text: '}' }
        ]
      },
      {
        run_id: '9c3f11d05a6249c1b802e4d1a093f847',
        prefix: '9c3f11d0',
        workload: 'local:test-gen',
        status: 'closed',
        exit_code: 137,
        ops: 4,
        started_at: '2026-12-23T11:02:19Z',
        ended_at: '2026-12-23T11:15:00Z',
        message: 'closed dead run after runner timeout',
        scope: ['tests/**'],
        deny_paths: ['.ord/**', 'src/**'],
        files: [
          { path: 'tests/rehearse/pairs.rs', kind: 'added', added: 19, removed: 0 }
        ],
        diff: [
          { type: 'meta', text: '--- /dev/null' },
          { type: 'meta', text: '+++ b/tests/rehearse/pairs.rs' },
          { type: 'hunk', text: '@@ -0,0 +1,5 @@' },
          { type: 'add', text: '+#[test]' },
          { type: 'add', text: '+fn pairs_is_read_only() {' },
          { type: 'add', text: '+    assert!(rehearse_pairs_writes_zero_objects());' },
          { type: 'add', text: '+}' }
        ]
      }
    ],
    policies: {
      default: {
        profile: null,
        name: 'coder',
        name_source: 'local',
        hours: 8,
        hours_source: 'default',
        scope: ['src/**', 'tests/**'],
        scope_source: 'local',
        deny_rules: [
          { pattern: '.ord/**', source: 'default' },
          { pattern: '.github/workflows/**', source: 'global' },
          { pattern: 'Cargo.lock', source: 'local' }
        ],
        profiles: ['strict-auth']
      },
      'strict-auth': {
        profile: 'strict-auth',
        name: 'auth-bot',
        name_source: 'profile:strict-auth (local)',
        hours: 2,
        hours_source: 'profile:strict-auth (local)',
        scope: ['src/auth/**', 'tests/auth/**'],
        scope_source: 'profile:strict-auth (local)',
        deny_rules: [
          { pattern: '.ord/**', source: 'default' },
          { pattern: '.github/workflows/**', source: 'global' },
          { pattern: 'Cargo.lock', source: 'local' },
          { pattern: 'src/crypto/**', source: 'profile:strict-auth (local)' }
        ],
        profiles: ['strict-auth']
      }
    }
  },

  opDiffEvolog: {
    operations: [
      {
        op_id: 'op_91f4c2',
        op_type: 'run_end',
        timestamp: '2026-12-23T15:52:10Z',
        signer: 'local:coder',
        working_copy: 'ord-change-3e90',
        description: 'agent run ended with 2 modified files'
      },
      {
        op_id: 'op_91f3a8',
        op_type: 'save',
        timestamp: '2026-12-23T15:49:22Z',
        signer: 'human-local-4092',
        working_copy: 'ord-change-4092',
        description: 'add 30s clock skew to verify_ttl'
      },
      {
        op_id: 'op_91f1d0',
        op_type: 'undo',
        timestamp: '2026-12-23T15:41:05Z',
        signer: 'human-local-4092',
        working_copy: 'ord-change-7c1b',
        description: 'undo experimental token cache rewrite'
      },
      {
        op_id: 'op_91e902',
        op_type: 'rebase',
        timestamp: '2026-12-23T15:20:41Z',
        signer: 'human-local-4092',
        working_copy: 'ord-change-1b04',
        description: 'rebase auth-leeway onto main'
      }
    ],
    diffs: {
      'op_91f1d0..op_91f4c2': {
        from: 'op_91f1d0',
        to: 'op_91f4c2',
        working_copy_changed: true,
        before_wc: 'ord-change-7c1b',
        after_wc: 'ord-change-3e90',
        branches: [
          { name: 'main', kind: 'moved', before: 'sha384:72b09f3e55c0', after: 'sha384:4a91e0c8f2a1' },
          { name: 'auth-leeway', kind: 'added', before: null, after: 'sha384:4091a8c2f3e1' }
        ],
        stat: [
          { status: 'modified', code: 'M', path: 'src/auth/token.rs' },
          { status: 'added', code: 'A', path: 'src/auth/clock.rs' },
          { status: 'modified', code: 'M', path: 'src/session/store.rs' }
        ]
      },
      'op_91e902..op_91f3a8': {
        from: 'op_91e902',
        to: 'op_91f3a8',
        working_copy_changed: true,
        before_wc: 'ord-change-1b04',
        after_wc: 'ord-change-4092',
        branches: [
          { name: 'main', kind: 'moved', before: 'sha384:72b09f3e55c0', after: 'sha384:88c1e04d71a2' }
        ],
        stat: [
          { status: 'modified', code: 'M', path: 'src/auth/token.rs' },
          { status: 'deleted', code: 'D', path: 'src/auth/legacy_skew.rs' }
        ]
      }
    },
    redoResult: {
      redone_op: 'op_91f1d0',
      new_op_id: 'op_91f5d9',
      restored_working_copy: 'ord-change-3e90',
      paths: ['src/auth/token.rs', 'src/auth/clock.rs']
    },
    evologByRev: {
      '@': {
        revision: 'sha384:4091a8c2f3e190b7d411c20e',
        entries: [
          {
            change_id: 'ord-change-3e90',
            revision: 'sha384:4091a8c2f3e1',
            timestamp: '2026-12-23T15:52:10Z',
            signer: 'local:coder',
            op_id: 'op_91f4c2',
            op_type: 'save',
            description: 'tighten leeway bounds with monotonic clock',
            predecessors: ['sha384:88c1e04d71a2'],
            is_working_copy: true,
            stat: [
              { status: 'modified', path: 'src/auth/token.rs' },
              { status: 'added', path: 'src/auth/clock.rs' }
            ]
          },
          {
            change_id: 'ord-change-3e90',
            revision: 'sha384:88c1e04d71a2',
            timestamp: '2026-12-23T15:49:22Z',
            signer: 'human-local-4092',
            op_id: 'op_91f3a8',
            op_type: 'rebase',
            description: 'rebase onto main after bridge sync',
            predecessors: ['sha384:72b09f3e55c0'],
            is_working_copy: false,
            stat: [
              { status: 'modified', path: 'src/auth/token.rs' }
            ]
          },
          {
            change_id: 'ord-change-3e90',
            revision: 'sha384:72b09f3e55c0',
            timestamp: '2026-12-23T15:20:41Z',
            signer: 'human-local-4092',
            op_id: 'op_91e902',
            op_type: 'save',
            description: 'initial verify_ttl draft',
            predecessors: [],
            is_working_copy: false,
            stat: [
              { status: 'added', path: 'src/auth/token.rs' }
            ]
          }
        ]
      },
      'ord-change-4092': {
        revision: 'sha384:88c1e04d71a277c3e901a4b5',
        entries: [
          {
            change_id: 'ord-change-4092',
            revision: 'sha384:88c1e04d71a2',
            timestamp: '2026-12-23T15:49:22Z',
            signer: 'human-local-4092',
            op_id: 'op_91f3a8',
            op_type: 'save',
            description: 'add 30s clock skew to verify_ttl',
            predecessors: ['sha384:4c8b19f2e10a'],
            is_working_copy: false,
            stat: [
              { status: 'modified', path: 'src/auth/token.rs' },
              { status: 'modified', path: 'src/session/store.rs' }
            ]
          },
          {
            change_id: 'ord-change-4092',
            revision: 'sha384:4c8b19f2e10a',
            timestamp: '2026-12-23T15:10:09Z',
            signer: 'human-local-4092',
            op_id: 'op_91e7a1',
            op_type: 'restore',
            description: 'restore token.rs from v1.4.0 baseline',
            predecessors: [],
            is_working_copy: false,
            stat: [
              { status: 'modified', path: 'src/auth/token.rs' }
            ]
          }
        ]
      }
    }
  },

  keyTrustBlame: {
    keys: [
      { key_id: '4a91e0c8f2a1d3b0917e44c28810ab34cd56ef78901234567890abcdef1234567890abcdef1234567890abcdef123456', short_id: '4a91e0c8f2a1', label: 'workstation-primary', trusted: true, scope: 'global', active_device: true, in_repository: true, revoked: false, revocation_reason: null, archived: false },
      { key_id: '8f2a9c8f2a3041b9d204a6c8e910f3b211223344556677889900aabbccddeeff11223344556677889900aabbccddeeff', short_id: '8f2a9c8f2a30', label: 'ci-release-signer', trusted: true, scope: 'local', active_device: false, in_repository: true, revoked: false, revocation_reason: null, archived: false },
      { key_id: '9c3f11d05a6249c1b802e4d1a093f847aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899', short_id: '9c3f11d05a62', label: 'teammate-laptop', trusted: false, scope: 'none', active_device: false, in_repository: true, revoked: false, revocation_reason: null, archived: false }
    ],
    archivedKeys: [],
    manifest: {
      file: 'team-signers.manifest',
      last_exported: null,
      pending_import: [
        {
          key_id: 'd7e42a19c08b31f54a6c9e0b1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef12345678',
          short_id: 'd7e42a19c08b',
          label: 'secops-auditor',
          trusted: true,
          scope: 'local',
          active_device: false,
          in_repository: true,
          revoked: false,
          revocation_reason: null,
          archived: false
        }
      ],
      imported_count: 0,
      dry_run_summary: null,
      note: 'Plain-text team signer manifest for offline key distribution.',
      format: 'ordinality/signer-manifest/v1', export_mode: 'all', include_public_key: true
    },
    blameFiles: {
      'src/auth/token.rs': [
        { line: 42, rev: '72b09f3e', signer: 'workstation-primary', key_short: '4a91e0c8f2a1', code: 'pub fn verify_ttl(claims: &Claims) -> bool {' },
        { line: 43, rev: '4091a8c2', signer: 'local:coder', key_short: '8f2a9c8f2a30', code: '    let skew = Duration::from_secs(30);' },
        { line: 44, rev: '4091a8c2', signer: 'local:coder', key_short: '8f2a9c8f2a30', code: '    claims.exp + skew > now_utc()' },
        { line: 45, rev: '72b09f3e', signer: 'workstation-primary', key_short: '4a91e0c8f2a1', code: '}' },
        { line: 78, rev: '88c1e04d', signer: 'teammate-laptop', key_short: '9c3f11d05a62', code: 'fn on_claim_mismatch(claims: &Claims) -> Result<()> {' },
        { line: 79, rev: '88c1e04d', signer: 'teammate-laptop', key_short: '9c3f11d05a62', code: '    revoke_token_on_mismatch(&claims.jti)?;' }
      ],
      'src/session/store.rs': [
        { line: 114, rev: '72b09f3e', signer: 'workstation-primary', key_short: '4a91e0c8f2a1', code: 'pub fn evict_expired(&mut self, cutoff: u64) {' },
        { line: 115, rev: '4093b1d7', signer: 'local:auth-bot', key_short: '8f2a9c8f2a30', code: '    let before = self.entries.len();' },
        { line: 116, rev: '4093b1d7', signer: 'local:auth-bot', key_short: '8f2a9c8f2a30', code: '    self.entries.retain(|_, v| v.expires_at >= cutoff);' },
        { line: 117, rev: '72b09f3e', signer: 'workstation-primary', key_short: '4a91e0c8f2a1', code: '}' }
      ],
      'src/git/bridge.rs': [
        { line: 41, rev: '9f2e10a4', signer: 'workstation-primary', key_short: '4a91e0c8f2a1', code: 'export_ref("refs/ord/heads/main", "refs/heads/main")?;' },
        { line: 42, rev: '4e10a7b2', signer: 'local:lint-fix', key_short: '8f2a9c8f2a30', code: 'record_parked_revision("ord-change-7c1b")?;' }
      ]
    },
    provenanceByRevset: {
      'main..@': {
        revset: 'main..@',
        verified_offline: true,
        advisory_note: "Git author fields and Git trailers are advisory claims until verified offline by 'ord verify' or 'ord proof verify'.",
        human_signers: [
          { key_short: '4a91e0c8f2a1', label: 'workstation-primary', revisions: 2, files: ['src/auth/token.rs', 'src/session/store.rs'] }
        ],
        agent_runs: [
          { run_prefix: 'dc1b867b', workload: 'local:coder', revisions: 1, files: ['src/auth/token.rs', 'tests/auth/ttl.rs'] }
        ]
      },
      'HEAD~3..@': {
        revset: 'HEAD~3..@',
        verified_offline: true,
        advisory_note: "Git author fields and Git trailers are advisory claims until verified offline by 'ord verify' or 'ord proof verify'.",
        human_signers: [
          { key_short: '4a91e0c8f2a1', label: 'workstation-primary', revisions: 3, files: ['src/auth/token.rs', 'src/git/bridge.rs'] },
          { key_short: '9c3f11d05a62', label: 'teammate-laptop', revisions: 1, files: ['src/auth/token.rs'] }
        ],
        agent_runs: [
          { run_prefix: 'dc1b867b', workload: 'local:coder', revisions: 1, files: ['src/auth/token.rs', 'tests/auth/ttl.rs'] },
          { run_prefix: '4e10a7b2', workload: 'local:lint-fix', revisions: 1, files: ['src/git/bridge.rs'] }
        ]
      }
    }
  },

  hostedPolicy: {
    status: {
      enrolled: true, sync_enabled: true, team: '00112233445566778899aabbccddeeff',
      target: 'refs/heads/main', authority_journal: 'aa11bb22cc33dd44ee55ff6677889900',
      trusted_policy_publisher: '5f1e2d3c4b5a69788796a5b4c3d2e1f0',
      witness_roster_digest: '9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d', active_policy_version: 3
    },
    enrollment: {
      preview_file: 'enrollment-preview.bin',
      publisher_key_file: 'policy-publisher.pub',
      pin_digest: '7c4e91a20b8f34d65e12a9c0f8b7d6e5432109fedcba8765432109fedcba8765',
      publisher_trusted: true,
      enrolled_at: '2026-12-23T15:00:00Z'
    },
    tlsSession: {
      endpoint: 'https://appliance.local:8448/v1/oidc/exchange',
      credentials_file: '.ord/hosted-credentials.conf',
      proof_file: '.ord/proofs/pcc_8f2a9c41.ocp',
      authenticated: false,
      subject: null,
      remote_policy_version: 4,
      last_sync: 'not synced (offline default)',
      pushed_proofs: 0
    },
    previewPresets: {
      'strict-evidence': {
        label: 'Strict Evidence Only', target: 'refs/heads/main',
        grants: ['enrolled_reader', 'policy_publisher', 'evidence_writer'],
        transfers: ['policy_distribution', 'evidence_retention'],
        evidence: ['enrollment_metadata', 'policy_releases', 'accepted_proof_bytes'],
        retention_days: 90, cancellation_export_days: 30,
        preview_digest: '7c4e91a20b8f34d65e12a9c0f8b7d6e5432109fedcba8765432109fedcba8765'
      },
      'full-audit': {
        label: 'Full Team Audit', target: 'refs/heads/main',
        grants: ['enrolled_reader', 'policy_publisher', 'witness_submitter', 'evidence_writer', 'audit_reader'],
        transfers: ['policy_distribution', 'witness_operations', 'evidence_retention', 'review_sharing'],
        evidence: ['enrollment_metadata', 'policy_releases', 'accepted_proof_bytes', 'acw_evidence', 'witness_evidence'],
        retention_days: 365, cancellation_export_days: 60,
        preview_digest: '2a9f44c81e0d73b56c21f8a9e7d6c5b4321098abcdef7654321098abcdef7654'
      }
    },
    policyReleases: [
      {
        id: 'policy-release-v3.rec', version: 3, publisher: '5f1e2d3c4b5a6978',
        signature_valid: true, chain_continuous: true, activated: true,
        rule_deltas: [
          '+ require offline .ocp proof on refs/heads/main',
          '~ deny_paths += .github/workflows/**'
        ]
      },
      {
        id: 'policy-release-v4-draft.rec', version: 4, publisher: '5f1e2d3c4b5a6978',
        signature_valid: true, chain_continuous: true, activated: false,
        rule_deltas: [
          '+ require max agent delegation <= 8h on release/*',
          '+ deny_paths += src/crypto/**',
          '~ witness_quorum: 2 of 3 pinned witnesses'
        ]
      }
    ]
  },
  prWorkbench: window.ORD_PR_FIXTURES || null
};
