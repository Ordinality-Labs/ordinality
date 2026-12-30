/* Structured local repository & revision fixtures for the 1280px Ordinality Home Workbench.
 * Draft early-preview fixtures modeled on `ord status`, `ord diff`, `ord log`, and `ord proof verify <bundle>`.
 */
(function (global) {
  'use strict';

  const REPOSITORIES = [
    {
      id: 'my-team/app-repo@main',
      label: 'my-team/app-repo @ main',
      repo: 'my-team/app-repo',
      branch: 'main',
    },
    {
      id: 'my-team/app-repo@feat/auth-v2',
      label: 'my-team/app-repo @ feat/auth-v2',
      repo: 'my-team/app-repo',
      branch: 'feat/auth-v2',
    },
    {
      id: 'my-team/core-sdk@main',
      label: 'my-team/core-sdk @ main',
      repo: 'my-team/core-sdk',
      branch: 'main',
    },
  ];

  const APP_REPO_MAIN_REVISIONS = [
    {
      index: 0,
      id: '#4089',
      changeId: 'ord-change-4089',
      label: 'Init',
      actor: 'human:dan',
      parents: [],
      changedFilesLabel: '1 changed file',
      tooltipStatus: 'verified',
      proofDigest: 'sha384:9a1c4f02e8d1a7b6',
      reverted: false,
      defaultFile: 'Cargo.toml',
      files: {
        'src/auth/token.rs': {
          status: 'CLEAN',
          hunks: [],
          cleanLines: [
            { num: 1, text: '//! Token verification module (initialized).' },
            { num: 2, text: 'pub struct TokenValidator;' },
          ],
        },
        'src/auth/session.rs': {
          status: 'CLEAN',
          hunks: [],
          cleanLines: [
            { num: 1, text: '//! Session rotation module (initialized).' },
            { num: 2, text: 'pub struct SessionStore;' },
          ],
        },
        'Cargo.toml': {
          status: 'M',
          hunks: [
            {
              id: 'hunk-4089-cargo-1',
              header: '@@ -1,3 +1,6 @@ [package]',
              status: 'modified',
              lines: [
                { type: 'ctx', oldLine: 1, newLine: 1, text: '  [package]' },
                { type: 'add', oldLine: null, newLine: 2, text: '+ name = "app-repo"' },
                { type: 'add', oldLine: null, newLine: 3, text: '+ version = "0.4.0"' },
                { type: 'add', oldLine: null, newLine: 4, text: '+ edition = "2021"' },
              ],
            },
          ],
          cleanLines: [],
        },
      },
    },
    {
      index: 1,
      id: '#4090',
      changeId: 'ord-change-4090',
      label: '.git Sync',
      actor: 'bridge:git-sync',
      parents: ['#4089'],
      changedFilesLabel: '3 changed files',
      tooltipStatus: 'verified',
      proofDigest: 'sha384:4d8e2c71f9a03b12',
      reverted: false,
      defaultFile: 'src/auth/token.rs',
      files: {
        'src/auth/token.rs': {
          status: 'M',
          hunks: [
            {
              id: 'hunk-4090-token-1',
              header: '@@ -10,5 +10,7 @@ impl TokenValidator {',
              status: 'modified',
              lines: [
                { type: 'ctx', oldLine: 10, newLine: 10, text: '  pub fn new(decoding_key: DecodingKey) -> Self {' },
                { type: 'del', oldLine: 11, newLine: null, text: '-     Self { decoding_key }' },
                { type: 'add', oldLine: null, newLine: 11, text: '+     let config = ValidatorConfig::default();' },
                { type: 'add', oldLine: null, newLine: 12, text: '+     Self { decoding_key, config }' },
                { type: 'ctx', oldLine: 12, newLine: 13, text: '  }' },
              ],
            },
          ],
          cleanLines: [],
        },
        'src/auth/session.rs': {
          status: 'M',
          hunks: [
            {
              id: 'hunk-4090-session-1',
              header: '@@ -38,4 +38,5 @@ impl SessionStore {',
              status: 'modified',
              lines: [
                { type: 'ctx', oldLine: 38, newLine: 38, text: '  pub fn default_ttl() -> Duration {' },
                { type: 'add', oldLine: null, newLine: 39, text: '+     Duration::hours(24)' },
                { type: 'ctx', oldLine: 39, newLine: 40, text: '  }' },
              ],
            },
          ],
          cleanLines: [],
        },
        'Cargo.toml': {
          status: 'M',
          hunks: [
            {
              id: 'hunk-4090-cargo-1',
              header: '@@ -1,4 +1,4 @@ [package]',
              status: 'modified',
              lines: [
                { type: 'ctx', oldLine: 1, newLine: 1, text: '  [package]' },
                { type: 'ctx', oldLine: 2, newLine: 2, text: '  name = "app-repo"' },
                { type: 'del', oldLine: 3, newLine: null, text: '- version = "0.4.0"' },
                { type: 'add', oldLine: null, newLine: 3, text: '+ version = "0.4.2"' },
              ],
            },
          ],
          cleanLines: [],
        },
      },
    },
    {
      index: 2,
      id: '#4091',
      changeId: 'ord-change-4091',
      runId: '8f2a',
      label: 'Agent Run #8f2a',
      actor: 'agent:refactor-bot',
      parents: ['#4090'],
      changedFilesLabel: '2 changed files',
      tooltipStatus: 'verified',
      proofDigest: 'sha384:8f2a9c41d0e76a55',
      reverted: false,
      defaultFile: 'src/auth/token.rs',
      files: {
        'src/auth/token.rs': {
          status: 'M',
          hunks: [
            {
              id: 'hunk-4091-token-1',
              header: '@@ -14,7 +14,9 @@ impl TokenValidator {',
              status: 'modified',
              lines: [
                { type: 'ctx', oldLine: 14, newLine: 14, text: '  pub fn verify(&self, token: &str) -> Result<Claims, AuthError> {' },
                { type: 'del', oldLine: 15, newLine: null, text: '-     let leeway = Duration::seconds(60);' },
                { type: 'add', oldLine: null, newLine: 15, text: '+     let leeway = Duration::seconds(15);' },
                { type: 'add', oldLine: null, newLine: 16, text: '+     let strict_aud = self.config.enforce_audience;' },
                { type: 'ctx', oldLine: 16, newLine: 17, text: '      let mut validation = Validation::new(Algorithm::EdDSA);' },
                { type: 'del', oldLine: 17, newLine: null, text: '-     validation.validate_aud = false;' },
                { type: 'add', oldLine: null, newLine: 18, text: '+     validation.validate_aud = strict_aud;' },
                { type: 'ctx', oldLine: 18, newLine: 19, text: '      decode::<Claims>(token, &self.decoding_key, &validation)' },
              ],
            },
          ],
          cleanLines: [],
        },
        'src/auth/session.rs': {
          status: 'M',
          hunks: [
            {
              id: 'hunk-4091-session-1',
              header: '@@ -42,4 +42,4 @@ impl SessionStore {',
              status: 'modified',
              lines: [
                { type: 'ctx', oldLine: 42, newLine: 42, text: '  pub fn rotate(&mut self) -> SessionId {' },
                { type: 'del', oldLine: 43, newLine: null, text: '-     self.ttl = Duration::hours(24);' },
                { type: 'add', oldLine: null, newLine: 43, text: '+     self.ttl = Duration::hours(12);' },
                { type: 'ctx', oldLine: 44, newLine: 44, text: '      SessionId::generate()' },
              ],
            },
          ],
          cleanLines: [],
        },
        'Cargo.toml': {
          status: 'CLEAN',
          hunks: [],
          cleanLines: [
            { num: 1, text: '  [package]' },
            { num: 2, text: '  name = "app-repo"' },
            { num: 3, text: '  version = "0.4.2"' },
          ],
        },
      },
    },
    {
      index: 3,
      id: '#4092',
      changeId: 'ord-change-4092',
      label: 'Human Checkpoint',
      actor: 'human:dan',
      parents: ['#4091'],
      changedFilesLabel: '1 changed file',
      tooltipStatus: 'verified',
      proofDigest: 'sha384:c71e30ab55f29d04',
      reverted: false,
      defaultFile: 'src/auth/session.rs',
      files: {
        'src/auth/token.rs': {
          status: 'CLEAN',
          hunks: [],
          cleanLines: [
            { num: 14, text: '  pub fn verify(&self, token: &str) -> Result<Claims, AuthError> {' },
            { num: 15, text: '      let leeway = Duration::seconds(15);' },
            { num: 16, text: '      let strict_aud = self.config.enforce_audience;' },
            { num: 17, text: '      let mut validation = Validation::new(Algorithm::EdDSA);' },
            { num: 18, text: '      validation.validate_aud = strict_aud;' },
            { num: 19, text: '      decode::<Claims>(token, &self.decoding_key, &validation)' },
          ],
        },
        'src/auth/session.rs': {
          status: 'M',
          hunks: [
            {
              id: 'hunk-4092-session-1',
              header: '@@ -41,5 +41,7 @@ impl SessionStore {',
              status: 'modified',
              lines: [
                { type: 'ctx', oldLine: 41, newLine: 41, text: '  pub fn rotate(&mut self) -> SessionId {' },
                { type: 'ctx', oldLine: 42, newLine: 42, text: '      self.ttl = Duration::hours(12);' },
                { type: 'add', oldLine: null, newLine: 43, text: '+     self.require_same_site_strict = true;' },
                { type: 'add', oldLine: null, newLine: 44, text: '+     self.emit_rotation_receipt();' },
                { type: 'ctx', oldLine: 43, newLine: 45, text: '      SessionId::generate()' },
              ],
            },
          ],
          cleanLines: [],
        },
        'Cargo.toml': {
          status: 'CLEAN',
          hunks: [],
          cleanLines: [
            { num: 1, text: '  [package]' },
            { num: 2, text: '  name = "app-repo"' },
            { num: 3, text: '  version = "0.4.2"' },
          ],
        },
      },
    },
  ];

  const APP_REPO_AUTH_V2_REVISIONS = [
    {
      index: 0,
      id: '#5101',
      changeId: 'ord-change-5101',
      label: 'Branch Fork',
      actor: 'human:maya',
      parents: [],
      changedFilesLabel: '1 changed file',
      tooltipStatus: 'verified',
      proofDigest: 'sha384:51a0c3e4f8290b11',
      reverted: false,
      defaultFile: 'Cargo.toml',
      files: {
        'src/auth/oauth2.rs': {
          status: 'CLEAN',
          hunks: [],
          cleanLines: [
            { num: 1, text: '//! OAuth2 authorization code flow scaffold.' },
            { num: 2, text: 'pub struct OAuthClient;' },
          ],
        },
        'src/auth/pkce.rs': {
          status: 'CLEAN',
          hunks: [],
          cleanLines: [
            { num: 1, text: '//! PKCE S256 challenge helpers.' },
            { num: 2, text: 'pub struct CodeVerifier([u8; 32]);' },
          ],
        },
        'Cargo.toml': {
          status: 'M',
          hunks: [
            {
              id: 'hunk-5101-cargo-1',
              header: '@@ -8,3 +8,5 @@ [dependencies]',
              status: 'modified',
              lines: [
                { type: 'ctx', oldLine: 8, newLine: 8, text: '  [dependencies]' },
                { type: 'add', oldLine: null, newLine: 9, text: '+ base64 = "0.22"' },
                { type: 'add', oldLine: null, newLine: 10, text: '+ aws-lc-rs = "1.19"' },
              ],
            },
          ],
          cleanLines: [],
        },
      },
    },
    {
      index: 1,
      id: '#5102',
      changeId: 'ord-change-5102',
      runId: 'b41c',
      label: 'PKCE Verifier',
      actor: 'agent:auth-bot',
      parents: ['#5101'],
      changedFilesLabel: '2 changed files',
      tooltipStatus: 'verified',
      proofDigest: 'sha384:72b81f90d4c3e2a7',
      reverted: false,
      defaultFile: 'src/auth/pkce.rs',
      files: {
        'src/auth/oauth2.rs': {
          status: 'M',
          hunks: [
            {
              id: 'hunk-5102-oauth-1',
              header: '@@ -12,4 +12,6 @@ impl OAuthClient {',
              status: 'modified',
              lines: [
                { type: 'ctx', oldLine: 12, newLine: 12, text: '  pub fn authorize_url(&self, state: &str) -> Url {' },
                { type: 'add', oldLine: null, newLine: 13, text: '+     let challenge = self.pkce.s256_challenge();' },
                { type: 'add', oldLine: null, newLine: 14, text: '+     self.build_url(state, &challenge)' },
                { type: 'ctx', oldLine: 13, newLine: 15, text: '  }' },
              ],
            },
          ],
          cleanLines: [],
        },
        'src/auth/pkce.rs': {
          status: 'M',
          hunks: [
            {
              id: 'hunk-5102-pkce-1',
              header: '@@ -4,4 +4,7 @@ impl CodeVerifier {',
              status: 'modified',
              lines: [
                { type: 'ctx', oldLine: 4, newLine: 4, text: '  pub fn s256_challenge(&self) -> String {' },
                { type: 'del', oldLine: 5, newLine: null, text: '-     todo!("implement S256")' },
                { type: 'add', oldLine: null, newLine: 5, text: '+     let digest = digest::digest(&digest::SHA256, &self.0);' },
                { type: 'add', oldLine: null, newLine: 6, text: '+     URL_SAFE_NO_PAD.encode(digest.as_ref())' },
                { type: 'ctx', oldLine: 6, newLine: 7, text: '  }' },
              ],
            },
          ],
          cleanLines: [],
        },
        'Cargo.toml': {
          status: 'CLEAN',
          hunks: [],
          cleanLines: [
            { num: 8, text: '  [dependencies]' },
            { num: 9, text: '  base64 = "0.22"' },
            { num: 10, text: '  aws-lc-rs = "1.19"' },
          ],
        },
      },
    },
    {
      index: 2,
      id: '#5103',
      changeId: 'ord-change-5103',
      label: 'OAuth Callback',
      actor: 'human:maya',
      parents: ['#5102'],
      changedFilesLabel: '2 changed files',
      tooltipStatus: 'verified',
      proofDigest: 'sha384:9e3d1a4c60f28b51',
      reverted: false,
      defaultFile: 'src/auth/oauth2.rs',
      files: {
        'src/auth/oauth2.rs': {
          status: 'M',
          hunks: [
            {
              id: 'hunk-5103-oauth-1',
              header: '@@ -22,5 +22,8 @@ impl OAuthClient {',
              status: 'modified',
              lines: [
                { type: 'ctx', oldLine: 22, newLine: 22, text: '  pub fn exchange_code(&self, code: &str) -> Result<TokenSet, AuthError> {' },
                { type: 'del', oldLine: 23, newLine: null, text: '-     self.post_token(code, None)' },
                { type: 'add', oldLine: null, newLine: 23, text: '+     let verifier = self.pkce.consume_verifier()?;' },
                { type: 'add', oldLine: null, newLine: 24, text: '+     self.post_token(code, Some(&verifier))' },
                { type: 'ctx', oldLine: 24, newLine: 25, text: '  }' },
              ],
            },
          ],
          cleanLines: [],
        },
        'src/auth/pkce.rs': {
          status: 'M',
          hunks: [
            {
              id: 'hunk-5103-pkce-1',
              header: '@@ -12,3 +12,6 @@ impl CodeVerifier {',
              status: 'modified',
              lines: [
                { type: 'ctx', oldLine: 12, newLine: 12, text: '  pub fn consume_verifier(&mut self) -> Result<String, AuthError> {' },
                { type: 'add', oldLine: null, newLine: 13, text: '+     self.0.zeroize_after_read()' },
                { type: 'ctx', oldLine: 13, newLine: 14, text: '  }' },
              ],
            },
          ],
          cleanLines: [],
        },
        'Cargo.toml': {
          status: 'CLEAN',
          hunks: [],
          cleanLines: [
            { num: 8, text: '  [dependencies]' },
            { num: 9, text: '  base64 = "0.22"' },
            { num: 10, text: '  aws-lc-rs = "1.19"' },
          ],
        },
      },
    },
  ];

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

  const REPO_WORKSPACES = {
    'my-team/app-repo@main': {
      fileOrder: ['src/auth/token.rs', 'src/auth/session.rs', 'Cargo.toml'],
      defaultRevisionIndex: 2,
      nextSnapshotNumber: 4093,
      revisions: APP_REPO_MAIN_REVISIONS,
      workspaces: [
        { name: 'default', root: '/workspace/app-repo', rev: '#4091', stale: false, isDefault: true },
        { name: 'review-wt', root: '/workspace/app-repo-review', rev: '#4090', stale: false, isDefault: false },
        { name: 'ci-stale', root: '/workspace/app-repo-ci-stale', rev: '#4089', stale: true, isDefault: false },
      ],
      activeWorkspaceName: 'default',
      sparse: {
        enabled: true,
        cone: false,
        patterns: ['src/auth/**'],
      },
      patchShelf: [
        {
          id: 'stash-0',
          kind: 'stash',
          ref: 'stash@{0}',
          name: 'token-leeway-wip',
          message: 'WIP token leeway clamp',
          files: ['src/auth/token.rs'],
          diff:
            'diff --ord a/src/auth/token.rs b/src/auth/token.rs\n@@ -14,3 +14,4 @@ impl TokenValidator {\n- let leeway = Duration::seconds(60);\n+ let leeway = Duration::seconds(15);',
        },
        {
          id: 'shelf-session-guard',
          kind: 'shelve',
          ref: 'shelf/session-guard',
          name: 'session-guard',
          message: 'Strict SameSite session guard',
          files: ['src/auth/session.rs'],
          diff:
            'diff --ord a/src/auth/session.rs b/src/auth/session.rs\n@@ -42,3 +42,4 @@ impl SessionStore {\n+ self.require_same_site_strict = true;',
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
    },
    'my-team/app-repo@feat/auth-v2': {
      fileOrder: ['src/auth/oauth2.rs', 'src/auth/pkce.rs', 'Cargo.toml'],
      defaultRevisionIndex: 2,
      nextSnapshotNumber: 5104,
      revisions: APP_REPO_AUTH_V2_REVISIONS,
      workspaces: [
        { name: 'default', root: '/workspace/app-repo-auth-v2', rev: '#5103', stale: false, isDefault: true },
        { name: 'pkce-lab', root: '/workspace/app-repo-pkce-lab', rev: '#5102', stale: false, isDefault: false },
      ],
      activeWorkspaceName: 'default',
      sparse: {
        enabled: false,
        cone: false,
        patterns: [],
      },
      patchShelf: [
        {
          id: 'stash-auth-0',
          kind: 'stash',
          ref: 'stash@{0}',
          name: 'pkce-zeroize-wip',
          message: 'WIP zeroize verifier buffer',
          files: ['src/auth/pkce.rs'],
          diff:
            'diff --ord a/src/auth/pkce.rs b/src/auth/pkce.rs\n@@ -12,2 +12,3 @@ impl CodeVerifier {\n+ self.0.zeroize_after_read()',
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
    },
    'my-team/core-sdk@main': {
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
    },
  };

  global.HOME_WORKBENCH_FIXTURES = {
    repositories: REPOSITORIES,
    repoWorkspaces: REPO_WORKSPACES,
    revisions: APP_REPO_MAIN_REVISIONS,
    defaultRepoId: 'my-team/app-repo@main',
    defaultRevisionIndex: 2,
    fileOrder: ['src/auth/token.rs', 'src/auth/session.rs', 'Cargo.toml'],
  };
})(window);
