/* Key Trust & Blame and Hosted Policy local JSON fixtures (lazy-loaded). */
(function (global) {
  'use strict';
  var patch = {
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
      repository: '11223344556677889900aabbccddeeff',
      target: 'refs/heads/main', authority_journal: 'aa11bb22cc33dd44ee55ff6677889900',
      target_log: 'bb22cc33dd44ee55ff6677889900aa11',
      trusted_policy_publisher: '5f1e2d3c4b5a69788796a5b4c3d2e1f05f1e2d3c4b5a69788796a5b4c3d2e1f05f1e2d3c4b5a69788796a5b4c3d2e1f0',
      witness_roster_digest: '9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d',
      active_policy_version: 3
    },
    enrollment: {
      preview_file: 'enrollment-preview.bin',
      publisher_key_file: 'policy-publisher.pub',
      pin_digest: '7c4e91a20b8f34d65e12a9c0f8b7d6e5432109fedcba8765432109fedcba87657c4e91a20b8f34d65e12a9c0f8b7d6e5',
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
        grants: ['enrolled-reader', 'policy-publisher', 'evidence-writer'],
        transfers: ['policy-distribution', 'evidence-retention'],
        evidence: ['enrollment-metadata', 'policy-releases', 'accepted-proof-bytes'],
        retention_days: 90, cancellation_export_days: 30,
        preview_digest: '7c4e91a20b8f34d65e12a9c0f8b7d6e5432109fedcba8765432109fedcba87657c4e91a20b8f34d65e12a9c0f8b7d6e5'
      },
      'full-audit': {
        label: 'Full Team Audit', target: 'refs/heads/main',
        grants: ['enrolled-reader', 'policy-publisher', 'witness-submitter', 'evidence-writer', 'audit-reader'],
        transfers: ['policy-distribution', 'witness-operations', 'evidence-retention', 'review-sharing'],
        evidence: ['enrollment-metadata', 'policy-releases', 'accepted-proof-bytes', 'acw-evidence', 'witness-evidence'],
        retention_days: 365, cancellation_export_days: 60,
        preview_digest: '2a9f44c81e0d73b56c21f8a9e7d6c5b4321098abcdef7654321098abcdef76542a9f44c81e0d73b56c21f8a9e7d6c5b4'
      }
    },
    policyReleases: [
      {
        id: 'policy-release-v3.rec', version: 3,
        policy_id: '3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f',
        digest: 'a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90',
        publisher: '5f1e2d3c4b5a69788796a5b4c3d2e1f05f1e2d3c4b5a69788796a5b4c3d2e1f05f1e2d3c4b5a69788796a5b4c3d2e1f0',
        signature_valid: true, chain_continuous: true, activated: true,
        rule_deltas: [
          '+ require offline .ocp proof on refs/heads/main',
          '~ deny_paths += .github/workflows/**'
        ]
      },
      {
        id: 'policy-release-v4-draft.rec', version: 4,
        policy_id: '3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f',
        digest: 'b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90a1',
        publisher: '5f1e2d3c4b5a69788796a5b4c3d2e1f05f1e2d3c4b5a69788796a5b4c3d2e1f05f1e2d3c4b5a69788796a5b4c3d2e1f0',
        signature_valid: true, chain_continuous: true, activated: false,
        rule_deltas: [
          '+ require max agent delegation <= 8h on release/*',
          '+ deny_paths += src/crypto/**',
          '~ witness_quorum: 2 of 3 pinned witnesses'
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
