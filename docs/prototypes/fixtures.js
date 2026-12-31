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

  trustedSigners: {
    'agent-runner-04': true,
    'human-local-4092': true
  },

  prWorkbench: window.ORD_PR_FIXTURES || null
};

window.ORD_REGISTER_BASE_FIXTURE = function (patch) {
  if (!patch || typeof patch !== 'object') return;
  if (window.ORD_FIXTURES) {
    Object.assign(window.ORD_FIXTURES, patch);
  }
  if (window.OrdAppBridge && typeof window.OrdAppBridge.mergeBaseFixture === 'function') {
    window.OrdAppBridge.mergeBaseFixture(patch);
  }
};
