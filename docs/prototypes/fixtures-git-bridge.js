/* Git Bridge local JSON fixtures (lazy-loaded). */
(function (global) {
  'use strict';
  var patch = {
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
  ]
  };
  if (typeof global.ORD_REGISTER_BASE_FIXTURE === 'function') {
    global.ORD_REGISTER_BASE_FIXTURE(patch);
  } else if (global.ORD_FIXTURES) {
    Object.assign(global.ORD_FIXTURES, patch);
  }
})(window);
