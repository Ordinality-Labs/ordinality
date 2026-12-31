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
  };

  const HOME_REPO_CHUNKS = {
    'my-team/app-repo@feat/auth-v2': 'repo-fixtures-auth-v2',
    'my-team/core-sdk@main': 'repo-fixtures-core-sdk',
  };
  let pendingRepoSwitchToken = 0;

  function ensureRepoWorkspace(repoId, onReady) {
    const repoChunk = HOME_REPO_CHUNKS[repoId];
    if (
      !repoChunk ||
      REPO_WORKSPACES[repoId] ||
      !global.OrdWorkbenchLoader ||
      typeof global.OrdWorkbenchLoader.loadChunk !== 'function'
    ) {
      pendingRepoSwitchToken += 1;
      return false;
    }
    const token = ++pendingRepoSwitchToken;
    const finish = function () {
      if (token !== pendingRepoSwitchToken) return;
      if (REPO_WORKSPACES[repoId] && typeof onReady === 'function') onReady();
    };
    if (global.OrdWorkbenchCoreHelpers && typeof global.OrdWorkbenchCoreHelpers.loadChunkWithRecovery === 'function') {
      global.OrdWorkbenchCoreHelpers.loadChunkWithRecovery(repoChunk, {
        label: 'repository fixtures for ' + repoId,
        isStale: function () { return token !== pendingRepoSwitchToken; },
        onLoaded: finish,
        onRetry: function () { ensureRepoWorkspace(repoId, onReady); },
      });
    } else {
      global.OrdWorkbenchLoader.loadChunk(repoChunk).then(finish).catch(function () {});
    }
    return true;
  }

  function removeLazyBranchesHistoryPlaceholders() {
    const phSec = document.getElementById('wc-branches-tags-section');
    if (phSec && phSec.getAttribute('data-lazy-shell') === 'true') phSec.remove();
    const phHist = document.getElementById('wc-history-actions-toggle');
    if (phHist && phHist.parentNode && phHist.parentNode.getAttribute('data-lazy-shell') === 'true') {
      phHist.parentNode.remove();
    }
  }

  function mountLazyBranchesHistoryShell(host) {
    if (global.OrdBranchesHistory && typeof global.OrdBranchesHistory.mountWorkingCopyControls === 'function') {
      removeLazyBranchesHistoryPlaceholders();
      global.OrdBranchesHistory.mountWorkingCopyControls(host);
      return;
    }
    if (!global.OrdWorkbenchLoader) return;
    const loadBranchesChunk = function (onReady) {
      const upgrade = function () {
        removeLazyBranchesHistoryPlaceholders();
        if (global.OrdBranchesHistory && typeof global.OrdBranchesHistory.mountWorkingCopyControls === 'function') {
          global.OrdBranchesHistory.mountWorkingCopyControls(host);
        }
        if (typeof onReady === 'function') onReady();
      };
      if (global.OrdBranchesHistory) { upgrade(); return; }
      if (global.OrdWorkbenchCoreHelpers && typeof global.OrdWorkbenchCoreHelpers.loadChunkWithRecovery === 'function') {
        global.OrdWorkbenchCoreHelpers.loadChunkWithRecovery('workbench-controls-cmds', {
          label: 'branches and history controls',
          onLoaded: upgrade,
          onRetry: function () { loadBranchesChunk(onReady); },
        });
      } else {
        global.OrdWorkbenchLoader.loadChunk('workbench-controls-cmds').then(upgrade);
      }
    };

    const shelfSection = document.getElementById('patch-shelf-section');
    if (shelfSection && !document.getElementById('wc-branches-tags-section')) {
      const sec = document.createElement('div');
      sec.className = 'wc-branches-section';
      sec.id = 'wc-branches-tags-section';
      sec.setAttribute('data-lazy-shell', 'true');
      sec.innerHTML =
        '<div class="wc-branches-header">' +
          '<button type="button" class="wc-branches-toggle" id="wc-branches-toggle" aria-expanded="false" aria-controls="wc-branches-body"><span id="wc-branches-title">BRANCHES &amp; TAGS (2 / 1)</span></button>' +
          '<button type="button" class="wb-link-btn" id="wc-verify-btn" title="ord verify">Verify</button>' +
        '</div>' +
        '<div class="wc-branches-body" id="wc-branches-body" hidden></div>';
      shelfSection.parentNode.insertBefore(sec, shelfSection.nextSibling);
      const bToggle = document.getElementById('wc-branches-toggle');
      if (bToggle) bToggle.addEventListener('click', function () {
        loadBranchesChunk(function () {
          const realToggle = document.getElementById('wc-branches-toggle');
          if (realToggle) realToggle.click();
        });
      });
      const vBtn = document.getElementById('wc-verify-btn');
      if (vBtn) vBtn.addEventListener('click', function () {
        loadBranchesChunk(function () { host.executeCommand('ord verify --json'); });
      });
    }

    const graphActions = document.querySelector('#view-working-copy .graph-header-actions');
    if (graphActions && !document.getElementById('wc-history-actions-toggle')) {
      const wrap = document.createElement('div');
      wrap.className = 'wc-history-popover-wrap';
      wrap.setAttribute('data-lazy-shell', 'true');
      wrap.innerHTML =
        '<button type="button" class="btn-graph-cmd" id="wc-history-actions-toggle" aria-expanded="false" aria-controls="wc-history-actions-panel">History &#9662;</button>' +
        '<div class="wc-history-popover" id="wc-history-actions-panel" role="region" aria-label="Revision history actions" hidden></div>';
      graphActions.appendChild(wrap);
      const hToggle = document.getElementById('wc-history-actions-toggle');
      if (hToggle) hToggle.addEventListener('click', function () {
        loadBranchesChunk(function () {
          const realToggle = document.getElementById('wc-history-actions-toggle');
          if (realToggle) realToggle.click();
        });
      });
    }
  }

  global.HOME_WORKBENCH_FIXTURES = {
    repositories: REPOSITORIES,
    repoWorkspaces: REPO_WORKSPACES,
    revisions: APP_REPO_MAIN_REVISIONS,
    defaultRepoId: 'my-team/app-repo@main',
    defaultRevisionIndex: 2,
    fileOrder: ['src/auth/token.rs', 'src/auth/session.rs', 'Cargo.toml'],
    ensureRepoWorkspace: ensureRepoWorkspace,
    mountLazyBranchesHistoryShell: mountLazyBranchesHistoryShell,
  };
})(window);
