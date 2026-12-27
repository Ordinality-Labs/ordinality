/* Local static fixtures for the dedicated Pull Requests Workbench (#view-pr-workbench).
 * Models multi-forge GitHub (gh) and GitLab (glab) stacked PR/MR workflows,
 * `.ocp` proof bundles, and read-only `ord rehearse pr` merge rehearsal output.
 */
(function (global) {
  'use strict';

  var PR_WORKBENCH_FIXTURES = {
    defaultForge: 'github',
    forges: {
      github: {
        id: 'github',
        label: 'GitHub (gh)',
        cli: 'gh',
        repo: 'my-team/app-repo',
        itemPrefix: '#',
        itemTerm: 'PR',
        defaultId: 1786,
        items: [
          {
            number: 1786,
            branch: 'feat/pr-workflow',
            base: 'feat/hunk-select',
            title: 'Multi-forge PR workflow',
            stackLabel: 'Stack 2/2',
            stackKind: 'primary',
            draft: false,
            state: 'open',
            reviewState: 'pending',
            proofFile: 'pcc_8f2a9c41.ocp',
            proofPath: '.ord/proofs/pcc_8f2a9c41.ocp',
            proofVerified: true,
            proofSummary: 'ML-DSA-87 + ECDSA P-384 valid',
            rehearsal: {
              clean: true,
              summary: 'Clean merge into main (0 conflicts, 0 objects written)',
              conflicts: 0,
              objectsWritten: 0
            },
            diffFile: 'M src/auth/token.rs',
            diffStat: '+12 -4',
            hunkHeader: '@@ -24,9 +24,11 @@ pub fn verify_pr_token(ctx: &ForgeCtx, raw: &str) -> Result<Claims> {',
            diffLines: [
              { num: 24, sign: ' ', type: 'ctx', text: '  let parsed = TokenHeader::decode(raw)?;' },
              { num: 25, sign: '-', type: 'del', text: '  let forge = ctx.github_only_client()?;' },
              { num: 25, sign: '+', type: 'add', text: '  let forge = ctx.resolve_forge_adapter(parsed.forge)?;' },
              { num: 26, sign: '+', type: 'add', text: '  ctx.verify_ocp_binding(&parsed.proof_digest)?;' },
              { num: 27, sign: ' ', type: 'ctx', text: '  forge.validate_claims(&parsed)' },
              { num: 28, sign: ' ', type: 'ctx', text: '}' }
            ]
          },
          {
            number: 1785,
            branch: 'feat/hunk-select',
            base: 'main',
            title: 'Lock-free interactive hunk selection (-p)',
            stackLabel: 'Stack 1/2',
            stackKind: 'secondary',
            draft: false,
            state: 'open',
            reviewState: 'approved',
            proofFile: 'pcc_4c10e7b2.ocp',
            proofPath: '.ord/proofs/pcc_4c10e7b2.ocp',
            proofVerified: true,
            proofSummary: 'ML-DSA-87 + ECDSA P-384 valid',
            rehearsal: {
              clean: true,
              summary: 'Clean merge into main (0 conflicts, 0 objects written)',
              conflicts: 0,
              objectsWritten: 0
            },
            diffFile: 'M src/diff/hunk_select.rs',
            diffStat: '+18 -3',
            hunkHeader: '@@ -12,6 +12,9 @@ pub fn filter_selected_hunks(hunks: &[Hunk], picks: &[usize]) -> Patch {',
            diffLines: [
              { num: 12, sign: ' ', type: 'ctx', text: '  let mut selected = Vec::new();' },
              { num: 13, sign: '-', type: 'del', text: '  return Patch::from_all(hunks);' },
              { num: 13, sign: '+', type: 'add', text: '  for idx in picks { selected.push(hunks[*idx].clone()); }' },
              { num: 14, sign: '+', type: 'add', text: '  Patch::from_selected(selected)' },
              { num: 15, sign: ' ', type: 'ctx', text: '}' }
            ]
          },
          {
            number: 1782,
            branch: 'fix/session-ttl',
            base: 'main',
            title: 'Tighten session rotation TTL window',
            stackLabel: 'Draft',
            stackKind: 'draft',
            draft: true,
            state: 'draft',
            reviewState: 'pending',
            proofFile: null,
            proofPath: null,
            proofVerified: false,
            proofSummary: 'No .ocp proof attached yet',
            rehearsal: {
              clean: false,
              summary: '1 candidate overlap in src/auth/session.rs (0 objects written)',
              conflicts: 1,
              objectsWritten: 0
            },
            diffFile: 'M src/auth/session.rs',
            diffStat: '+4 -2',
            hunkHeader: '@@ -40,5 +40,6 @@ impl SessionStore {',
            diffLines: [
              { num: 40, sign: ' ', type: 'ctx', text: '  pub fn rotate(&mut self) -> SessionId {' },
              { num: 41, sign: '-', type: 'del', text: '      self.ttl = Duration::hours(24);' },
              { num: 41, sign: '+', type: 'add', text: '      self.ttl = Duration::hours(12);' },
              { num: 42, sign: '+', type: 'add', text: '      self.require_same_site_strict = true;' },
              { num: 43, sign: ' ', type: 'ctx', text: '      SessionId::generate()' }
            ]
          }
        ]
      },
      gitlab: {
        id: 'gitlab',
        label: 'GitLab (glab)',
        cli: 'glab',
        repo: 'my-team/platform/app-repo',
        itemPrefix: '!',
        itemTerm: 'MR',
        defaultId: 412,
        items: [
          {
            number: 412,
            branch: 'feat/gitlab-adapter',
            base: 'feat/forge-detect',
            title: 'GitLab glab adapter & stacked MR sync',
            stackLabel: 'Stack 2/2',
            stackKind: 'primary',
            draft: false,
            state: 'open',
            reviewState: 'pending',
            proofFile: 'pcc_9d3b1e08.ocp',
            proofPath: '.ord/proofs/pcc_9d3b1e08.ocp',
            proofVerified: true,
            proofSummary: 'ML-DSA-87 + ECDSA P-384 valid',
            rehearsal: {
              clean: true,
              summary: 'Clean merge into main (0 conflicts, 0 objects written)',
              conflicts: 0,
              objectsWritten: 0
            },
            diffFile: 'M src/forge/gitlab.rs',
            diffStat: '+21 -5',
            hunkHeader: '@@ -55,6 +55,9 @@ impl ForgeAdapter for GitLabAdapter {',
            diffLines: [
              { num: 55, sign: ' ', type: 'ctx', text: '  fn list_requests(&self, state: &str) -> Result<Vec<ChangeRequest>> {' },
              { num: 56, sign: '-', type: 'del', text: '      Err(ForgeError::Unsupported("gitlab"))' },
              { num: 56, sign: '+', type: 'add', text: '      let raw = self.run_glab(&["mr", "list", "--output", "json"])?;' },
              { num: 57, sign: '+', type: 'add', text: '      parse_gitlab_mr_list(&raw, state)' },
              { num: 58, sign: ' ', type: 'ctx', text: '  }' }
            ]
          },
          {
            number: 411,
            branch: 'feat/forge-detect',
            base: 'main',
            title: 'Auto-detect GitHub and GitLab remotes',
            stackLabel: 'Stack 1/2',
            stackKind: 'secondary',
            draft: false,
            state: 'open',
            reviewState: 'approved',
            proofFile: 'pcc_6a71c2f4.ocp',
            proofPath: '.ord/proofs/pcc_6a71c2f4.ocp',
            proofVerified: true,
            proofSummary: 'ML-DSA-87 + ECDSA P-384 valid',
            rehearsal: {
              clean: true,
              summary: 'Clean merge into main (0 conflicts, 0 objects written)',
              conflicts: 0,
              objectsWritten: 0
            },
            diffFile: 'M src/forge/remote.rs',
            diffStat: '+14 -2',
            hunkHeader: '@@ -18,5 +18,7 @@ pub fn detect_forge_kind(remote_url: &str) -> ForgeKind {',
            diffLines: [
              { num: 18, sign: ' ', type: 'ctx', text: '  if remote_url.contains("gitlab") {' },
              { num: 19, sign: '+', type: 'add', text: '      return ForgeKind::GitLab;' },
              { num: 20, sign: ' ', type: 'ctx', text: '  }' },
              { num: 21, sign: ' ', type: 'ctx', text: '  ForgeKind::GitHub' }
            ]
          },
          {
            number: 408,
            branch: 'fix/glab-json-parse',
            base: 'main',
            title: 'Handle empty MR note payloads in glab JSON',
            stackLabel: 'Draft',
            stackKind: 'draft',
            draft: true,
            state: 'draft',
            reviewState: 'pending',
            proofFile: null,
            proofPath: null,
            proofVerified: false,
            proofSummary: 'No .ocp proof attached yet',
            rehearsal: {
              clean: true,
              summary: 'Clean merge into main (0 conflicts, 0 objects written)',
              conflicts: 0,
              objectsWritten: 0
            },
            diffFile: 'M src/forge/gitlab_json.rs',
            diffStat: '+5 -1',
            hunkHeader: '@@ -88,4 +88,5 @@ pub fn parse_mr_notes(raw: &str) -> Result<Vec<Note>> {',
            diffLines: [
              { num: 88, sign: ' ', type: 'ctx', text: '  if raw.trim().is_empty() {' },
              { num: 89, sign: '+', type: 'add', text: '      return Ok(Vec::new());' },
              { num: 90, sign: ' ', type: 'ctx', text: '  }' }
            ]
          }
        ]
      }
    }
  };

  global.ORD_PR_FIXTURES = PR_WORKBENCH_FIXTURES;
})(window);
