/* Conflict Resolver local JSON fixtures (lazy-loaded). */
(function (global) {
  'use strict';
  var patch = {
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
  ]
  };
  if (typeof global.ORD_REGISTER_BASE_FIXTURE === 'function') {
    global.ORD_REGISTER_BASE_FIXTURE(patch);
  } else if (global.ORD_FIXTURES) {
    Object.assign(global.ORD_FIXTURES, patch);
  }
})(window);
