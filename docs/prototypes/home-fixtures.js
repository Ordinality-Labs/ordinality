/* Structured local repository & revision fixtures for the 1280px Ordinality Home Workbench.
 * Draft early-preview fixtures modeled on `ord status`, `ord diff`, `ord log`, and `ord proof verify`.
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

  const REVISIONS = [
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
          staged: false,
          hunks: [],
          cleanLines: [
            { num: 1, text: '//! Token verification module (initialized).' },
            { num: 2, text: 'pub struct TokenValidator;' },
          ],
        },
        'src/auth/session.rs': {
          status: 'CLEAN',
          staged: false,
          hunks: [],
          cleanLines: [
            { num: 1, text: '//! Session rotation module (initialized).' },
            { num: 2, text: 'pub struct SessionStore;' },
          ],
        },
        'Cargo.toml': {
          status: 'M',
          staged: true,
          hunks: [
            {
              id: 'hunk-4089-cargo-1',
              header: '@@ -1,3 +1,6 @@ [package]',
              status: 'unstaged',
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
          staged: true,
          hunks: [
            {
              id: 'hunk-4090-token-1',
              header: '@@ -10,5 +10,7 @@ impl TokenValidator {',
              status: 'staged',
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
          staged: true,
          hunks: [
            {
              id: 'hunk-4090-session-1',
              header: '@@ -38,4 +38,5 @@ impl SessionStore {',
              status: 'staged',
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
          staged: false,
          hunks: [
            {
              id: 'hunk-4090-cargo-1',
              header: '@@ -1,4 +1,4 @@ [package]',
              status: 'unstaged',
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
          staged: true,
          hunks: [
            {
              id: 'hunk-4091-token-1',
              header: '@@ -14,7 +14,9 @@ impl TokenValidator {',
              status: 'unstaged',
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
          staged: false,
          hunks: [
            {
              id: 'hunk-4091-session-1',
              header: '@@ -42,4 +42,4 @@ impl SessionStore {',
              status: 'unstaged',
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
          staged: false,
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
          staged: false,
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
          staged: true,
          hunks: [
            {
              id: 'hunk-4092-session-1',
              header: '@@ -41,5 +41,7 @@ impl SessionStore {',
              status: 'unstaged',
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
          staged: false,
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

  global.HOME_WORKBENCH_FIXTURES = {
    repositories: REPOSITORIES,
    revisions: REVISIONS,
    defaultRepoId: 'my-team/app-repo@main',
    defaultRevisionIndex: 2,
    fileOrder: ['src/auth/token.rs', 'src/auth/session.rs', 'Cargo.toml'],
  };
})(window);
