/* Lazy Working Copy fixtures for my-team/core-sdk@main.
 * Bundled into the repo-fixtures-core-sdk chunk on /workbench/.
 */
(function (global) {
  'use strict';

  const fixtures = global.HOME_WORKBENCH_FIXTURES;
  if (!fixtures || !fixtures.repoWorkspaces) return;

  const CORE_SDK_MAIN_REVISIONS = [
    {
      index: 0,
      id: '#2201',
      changeId: 'ord-change-2201',
      label: 'SDK Init',
      actor: 'human:alex',
      parents: [],
      changedFilesLabel: '1 changed file',
      tooltipStatus: 'verified',
      proofDigest: 'sha384:10f8a2c5d7e49b30',
      reverted: false,
      defaultFile: 'crates/sdk/Cargo.toml',
      files: {
        'crates/sdk/src/signer.rs': {
          status: 'CLEAN',
          hunks: [],
          cleanLines: [
            { num: 1, text: '//! Offline ML-DSA-87 + ECDSA P-384 signing helpers.' },
            { num: 2, text: 'pub struct LocalSigner;' },
          ],
        },
        'crates/sdk/src/verify.rs': {
          status: 'CLEAN',
          hunks: [],
          cleanLines: [
            { num: 1, text: '//! Deterministic proof verifier.' },
            { num: 2, text: 'pub struct ProofVerifier;' },
          ],
        },
        'crates/sdk/Cargo.toml': {
          status: 'M',
          hunks: [
            {
              id: 'hunk-2201-cargo-1',
              header: '@@ -1,3 +1,5 @@ [package]',
              status: 'modified',
              lines: [
                { type: 'ctx', oldLine: 1, newLine: 1, text: '  [package]' },
                { type: 'add', oldLine: null, newLine: 2, text: '+ name = "core-sdk"' },
                { type: 'add', oldLine: null, newLine: 3, text: '+ version = "0.2.0"' },
              ],
            },
          ],
          cleanLines: [],
        },
      },
    },
    {
      index: 1,
      id: '#2202',
      changeId: 'ord-change-2202',
      label: 'SHA-384 Streamer',
      actor: 'agent:sdk-bot',
      parents: ['#2201'],
      changedFilesLabel: '2 changed files',
      tooltipStatus: 'verified',
      proofDigest: 'sha384:3b7c9d12e4f68a01',
      reverted: false,
      defaultFile: 'crates/sdk/src/signer.rs',
      files: {
        'crates/sdk/src/signer.rs': {
          status: 'M',
          hunks: [
            {
              id: 'hunk-2202-signer-1',
              header: '@@ -18,5 +18,7 @@ impl LocalSigner {',
              status: 'modified',
              lines: [
                { type: 'ctx', oldLine: 18, newLine: 18, text: '  pub fn digest_tree(&self, reader: &mut dyn Read) -> io::Result<[u8; 48]> {' },
                { type: 'del', oldLine: 19, newLine: null, text: '-     let mut buf = Vec::new();' },
                { type: 'add', oldLine: null, newLine: 19, text: '+     let mut ctx = digest::Context::new(&digest::SHA384);' },
                { type: 'add', oldLine: null, newLine: 20, text: '+     stream_into_context(reader, &mut ctx)?;' },
                { type: 'ctx', oldLine: 20, newLine: 21, text: '      Ok(ctx.finish().as_ref().try_into().unwrap())' },
              ],
            },
          ],
          cleanLines: [],
        },
        'crates/sdk/src/verify.rs': {
          status: 'M',
          hunks: [
            {
              id: 'hunk-2202-verify-1',
              header: '@@ -27,4 +27,5 @@ impl ProofVerifier {',
              status: 'modified',
              lines: [
                { type: 'ctx', oldLine: 27, newLine: 27, text: '  pub fn check_digest(&self, expected: &[u8; 48], actual: &[u8; 48]) -> bool {' },
                { type: 'add', oldLine: null, newLine: 28, text: '+     constant_time_eq(expected, actual)' },
                { type: 'ctx', oldLine: 28, newLine: 29, text: '  }' },
              ],
            },
          ],
          cleanLines: [],
        },
        'crates/sdk/Cargo.toml': {
          status: 'CLEAN',
          hunks: [],
          cleanLines: [
            { num: 1, text: '  [package]' },
            { num: 2, text: '  name = "core-sdk"' },
            { num: 3, text: '  version = "0.2.0"' },
          ],
        },
      },
    },
    {
      index: 2,
      id: '#2203',
      changeId: 'ord-change-2203',
      runId: '2203',
      label: 'ML-DSA-87 Policy',
      actor: 'human:alex',
      parents: ['#2202'],
      changedFilesLabel: '2 changed files',
      tooltipStatus: 'verified',
      proofDigest: 'sha384:6f4e2a89c1d37b22',
      reverted: false,
      defaultFile: 'crates/sdk/src/verify.rs',
      files: {
        'crates/sdk/src/signer.rs': {
          status: 'M',
          hunks: [
            {
              id: 'hunk-2203-signer-1',
              header: '@@ -31,4 +31,5 @@ impl LocalSigner {',
              status: 'modified',
              lines: [
                { type: 'ctx', oldLine: 31, newLine: 31, text: '  pub fn sign_receipt(&self, payload: &[u8]) -> Signature {' },
                { type: 'add', oldLine: null, newLine: 32, text: '+     self.keypair.sign_strict(payload)' },
                { type: 'ctx', oldLine: 32, newLine: 33, text: '  }' },
              ],
            },
          ],
          cleanLines: [],
        },
        'crates/sdk/src/verify.rs': {
          status: 'M',
          hunks: [
            {
              id: 'hunk-2203-verify-1',
              header: '@@ -40,5 +40,7 @@ impl ProofVerifier {',
              status: 'modified',
              lines: [
                { type: 'ctx', oldLine: 40, newLine: 40, text: '  pub fn verify_bundle(&self, bundle: &ProofBundle) -> Result<(), VerifyError> {' },
                { type: 'del', oldLine: 41, newLine: null, text: '-     self.verify_key.verify(bundle.payload(), bundle.sig())' },
                { type: 'add', oldLine: null, newLine: 41, text: '+     bundle.check_domain_tag("ord-proof-v0")?;' },
                { type: 'add', oldLine: null, newLine: 42, text: '+     self.verify_key.verify_strict(bundle.payload(), bundle.sig())' },
                { type: 'ctx', oldLine: 42, newLine: 43, text: '  }' },
              ],
            },
          ],
          cleanLines: [],
        },
        'crates/sdk/Cargo.toml': {
          status: 'CLEAN',
          hunks: [],
          cleanLines: [
            { num: 1, text: '  [package]' },
            { num: 2, text: '  name = "core-sdk"' },
            { num: 3, text: '  version = "0.2.0"' },
          ],
        },
      },
    },
  ];

  fixtures.repoWorkspaces['my-team/core-sdk@main'] = {
    fileOrder: ['crates/sdk/src/signer.rs', 'crates/sdk/src/verify.rs', 'crates/sdk/Cargo.toml'],
    defaultRevisionIndex: 2,
    nextSnapshotNumber: 2204,
    revisions: CORE_SDK_MAIN_REVISIONS,
    workspaces: [
      { name: 'default', root: '/workspace/core-sdk', rev: '#2203', stale: false, isDefault: true },
      { name: 'verify-bench', root: '/workspace/core-sdk-bench', rev: '#2202', stale: true, isDefault: false },
    ],
    activeWorkspaceName: 'default',
    sparse: {
      enabled: false,
      cone: false,
      patterns: [],
    },
    patchShelf: [
      {
        id: 'shelf-domain-tag',
        kind: 'shelve',
        ref: 'shelf/domain-tag-check',
        name: 'domain-tag-check',
        message: 'Domain tag strict verifier',
        files: ['crates/sdk/src/verify.rs'],
        diff:
          'diff --ord a/crates/sdk/src/verify.rs b/crates/sdk/src/verify.rs\n@@ -40,2 +40,3 @@ impl ProofVerifier {\n+ bundle.check_domain_tag("ord-proof-v0")?;',
      },
    ],
    bisect: {
      active: false,
      good: [],
      bad: [],
      skipped: [],
      midpointId: null,
      stepsLeft: 0,
      culpritId: null,
    },
  };
})(window);
