/* Agent Guardrails and Op Diff / Evolog local JSON fixtures (lazy-loaded). */
(function (global) {
  'use strict';
  var patch = {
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
            ],
            patch: [
              {
                code: 'M',
                path: 'src/auth/token.rs',
                added: 4,
                removed: 2,
                hunk: '@@ -42,8 +42,10 @@ pub fn verify_ttl(claims: &Claims, now: Instant) -> Result<(), AuthError> {',
                lines: [
                  { type: 'ctx', text: '     let elapsed = now.duration_since(claims.issued_at);' },
                  { type: 'del', text: '-    let max_ttl = claims.ttl_secs + 30;' },
                  { type: 'del', text: '-    if elapsed.as_secs() > max_ttl {' },
                  { type: 'add', text: '+    let leeway = crate::auth::clock::monotonic_leeway(claims.issuer);' },
                  { type: 'add', text: '+    let max_ttl = claims.ttl_secs.saturating_add(leeway);' },
                  { type: 'add', text: '+    if elapsed.as_secs() > max_ttl {' },
                  { type: 'ctx', text: '         return Err(AuthError::TokenExpired);' },
                  { type: 'ctx', text: '     }' }
                ]
              },
              {
                code: 'A',
                path: 'src/auth/clock.rs',
                added: 5,
                removed: 0,
                hunk: '@@ -0,0 +1,5 @@',
                lines: [
                  { type: 'add', text: '+pub const DEFAULT_LEEWAY_SECS: u64 = 15;' },
                  { type: 'add', text: '+' },
                  { type: 'add', text: '+pub fn monotonic_leeway(issuer: &str) -> u64 {' },
                  { type: 'add', text: '+    if issuer.ends_with(".internal") { 5 } else { DEFAULT_LEEWAY_SECS }' },
                  { type: 'add', text: '+}' }
                ]
              }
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
            ],
            patch: [
              {
                code: 'M',
                path: 'src/auth/token.rs',
                added: 2,
                removed: 1,
                hunk: '@@ -40,6 +40,7 @@ pub fn verify_ttl(claims: &Claims, now: Instant) -> Result<(), AuthError> {',
                lines: [
                  { type: 'ctx', text: '     let elapsed = now.duration_since(claims.issued_at);' },
                  { type: 'del', text: '-    if elapsed.as_secs() > claims.ttl_secs {' },
                  { type: 'add', text: '+    let max_ttl = claims.ttl_secs + 30;' },
                  { type: 'add', text: '+    if elapsed.as_secs() > max_ttl {' },
                  { type: 'ctx', text: '         return Err(AuthError::TokenExpired);' },
                  { type: 'ctx', text: '     }' }
                ]
              }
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
            ],
            patch: [
              {
                code: 'A',
                path: 'src/auth/token.rs',
                added: 6,
                removed: 0,
                hunk: '@@ -0,0 +1,6 @@',
                lines: [
                  { type: 'add', text: '+pub fn verify_ttl(claims: &Claims, now: Instant) -> Result<(), AuthError> {' },
                  { type: 'add', text: '+    let elapsed = now.duration_since(claims.issued_at);' },
                  { type: 'add', text: '+    if elapsed.as_secs() > claims.ttl_secs {' },
                  { type: 'add', text: '+        return Err(AuthError::TokenExpired);' },
                  { type: 'add', text: '+    }' },
                  { type: 'add', text: '+    Ok(())' }
                ]
              }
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
            ],
            patch: [
              {
                code: 'M',
                path: 'src/auth/token.rs',
                added: 2,
                removed: 1,
                hunk: '@@ -40,5 +40,6 @@ pub fn verify_ttl(claims: &Claims, now: Instant) -> Result<(), AuthError> {',
                lines: [
                  { type: 'del', text: '-    if elapsed.as_secs() > claims.ttl_secs {' },
                  { type: 'add', text: '+    let max_ttl = claims.ttl_secs.saturating_add(30);' },
                  { type: 'add', text: '+    if elapsed.as_secs() > max_ttl {' }
                ]
              },
              {
                code: 'M',
                path: 'src/session/store.rs',
                added: 2,
                removed: 1,
                hunk: '@@ -108,4 +108,5 @@ pub fn validate_session(s: &Session, now: u64) -> bool {',
                lines: [
                  { type: 'del', text: '-    s.expires_at > now' },
                  { type: 'add', text: '+    s.expires_at.saturating_add(30) >= now' }
                ]
              }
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
            ],
            patch: [
              {
                code: 'M',
                path: 'src/auth/token.rs',
                added: 1,
                removed: 2,
                hunk: '@@ -38,5 +38,4 @@ pub fn verify_ttl(claims: &Claims, now: Instant) -> Result<(), AuthError> {',
                lines: [
                  { type: 'del', text: '-    let skew = legacy_skew_secs();' },
                  { type: 'del', text: '-    if elapsed.as_secs() > claims.ttl_secs + skew {' },
                  { type: 'add', text: '+    if elapsed.as_secs() > claims.ttl_secs {' }
                ]
              }
            ]
          }
        ]
      }
    },
    interdiffs: {
      'sha384:88c1e04d71a2..sha384:4091a8c2f3e1': [
        {
          code: 'M',
          path: 'src/auth/token.rs',
          added: 4,
          removed: 2,
          hunk: '@@ -42,8 +42,10 @@ pub fn verify_ttl(claims: &Claims, now: Instant) -> Result<(), AuthError> {',
          lines: [
            { type: 'ctx', text: '     let elapsed = now.duration_since(claims.issued_at);' },
            { type: 'del', text: '-    let max_ttl = claims.ttl_secs + 30;' },
            { type: 'del', text: '-    if elapsed.as_secs() > max_ttl {' },
            { type: 'add', text: '+    let leeway = crate::auth::clock::monotonic_leeway(claims.issuer);' },
            { type: 'add', text: '+    let max_ttl = claims.ttl_secs.saturating_add(leeway);' },
            { type: 'add', text: '+    if elapsed.as_secs() > max_ttl {' },
            { type: 'ctx', text: '         return Err(AuthError::TokenExpired);' },
            { type: 'ctx', text: '     }' }
          ]
        },
        {
          code: 'A',
          path: 'src/auth/clock.rs',
          added: 5,
          removed: 0,
          hunk: '@@ -0,0 +1,5 @@',
          lines: [
            { type: 'add', text: '+pub const DEFAULT_LEEWAY_SECS: u64 = 15;' },
            { type: 'add', text: '+' },
            { type: 'add', text: '+pub fn monotonic_leeway(issuer: &str) -> u64 {' },
            { type: 'add', text: '+    if issuer.ends_with(".internal") { 5 } else { DEFAULT_LEEWAY_SECS }' },
            { type: 'add', text: '+}' }
          ]
        }
      ],
      'sha384:72b09f3e55c0..sha384:4091a8c2f3e1': [
        {
          code: 'M',
          path: 'src/auth/token.rs',
          added: 3,
          removed: 1,
          hunk: '@@ -40,6 +40,8 @@ pub fn verify_ttl(claims: &Claims, now: Instant) -> Result<(), AuthError> {',
          lines: [
            { type: 'ctx', text: '     let elapsed = now.duration_since(claims.issued_at);' },
            { type: 'del', text: '-    if elapsed.as_secs() > claims.ttl_secs {' },
            { type: 'add', text: '+    let leeway = crate::auth::clock::monotonic_leeway(claims.issuer);' },
            { type: 'add', text: '+    let max_ttl = claims.ttl_secs.saturating_add(leeway);' },
            { type: 'add', text: '+    if elapsed.as_secs() > max_ttl {' },
            { type: 'ctx', text: '         return Err(AuthError::TokenExpired);' }
          ]
        },
        {
          code: 'A',
          path: 'src/auth/clock.rs',
          added: 5,
          removed: 0,
          hunk: '@@ -0,0 +1,5 @@',
          lines: [
            { type: 'add', text: '+pub const DEFAULT_LEEWAY_SECS: u64 = 15;' },
            { type: 'add', text: '+' },
            { type: 'add', text: '+pub fn monotonic_leeway(issuer: &str) -> u64 {' },
            { type: 'add', text: '+    if issuer.ends_with(".internal") { 5 } else { DEFAULT_LEEWAY_SECS }' },
            { type: 'add', text: '+}' }
          ]
        }
      ]
    }
  }
  };
  if (typeof global.ORD_REGISTER_BASE_FIXTURE === 'function') {
    global.ORD_REGISTER_BASE_FIXTURE(patch);
  } else if (global.ORD_FIXTURES) {
    Object.assign(global.ORD_FIXTURES, patch);
  }
})(window);
