/* Lazy Working Copy fixtures for my-team/app-repo@feat/auth-v2.
 * Bundled into the repo-fixtures-auth-v2 chunk on /workbench/.
 */
(function (global) {
  'use strict';

  const fixtures = global.HOME_WORKBENCH_FIXTURES;
  if (!fixtures || !fixtures.repoWorkspaces) return;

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

  fixtures.repoWorkspaces['my-team/app-repo@feat/auth-v2'] = {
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
  };
})(window);
