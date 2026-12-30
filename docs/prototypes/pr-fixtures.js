/* Local static fixtures for the dedicated Pull Requests Workbench (#view-pr-workbench).
 * Keyed by all 3 shell repository IDs (`my-team/app-repo@main`,
 * `my-team/app-repo@feat/auth-v2`, `my-team/core-sdk@main`) with multi-forge
 * GitHub (gh) and GitLab (glab) stacked PR/MR workflows, CI check runs,
 * `.ocp` proof bundles, and read-only `ord rehearse pr <number>` merge rehearsal output.
 */
(function (global) {
  'use strict';

  function makeChecks(items) {
    return items.map(function (c) {
      return { name: c[0], status: c[1], duration: c[2] };
    });
  }

  var APP_REPO_MAIN = {
    repoId: 'my-team/app-repo@main',
    repoName: 'my-team/app-repo',
    branch: 'main',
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
            checks: makeChecks([
              ['cargo test', 'pass', '18s'],
              ['clippy', 'pass', '9s'],
              ['ocp-verify', 'pass', '2s']
            ]),
            inlineComments: [],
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
            checks: makeChecks([
              ['cargo test', 'pass', '15s'],
              ['clippy', 'pass', '8s'],
              ['ocp-verify', 'pass', '2s']
            ]),
            inlineComments: [],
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
            checks: makeChecks([
              ['cargo test', 'pass', '14s'],
              ['clippy', 'pass', '7s'],
              ['ocp-verify', 'fail', '1s']
            ]),
            inlineComments: [],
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
            checks: makeChecks([
              ['cargo test', 'pass', '19s'],
              ['clippy', 'pass', '9s'],
              ['ocp-verify', 'pass', '2s']
            ]),
            inlineComments: [],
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
            checks: makeChecks([
              ['cargo test', 'pass', '16s'],
              ['clippy', 'pass', '8s'],
              ['ocp-verify', 'pass', '2s']
            ]),
            inlineComments: [],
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
            checks: makeChecks([
              ['cargo test', 'pass', '11s'],
              ['ocp-verify', 'fail', '1s']
            ]),
            inlineComments: [],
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

  var APP_REPO_AUTH_V2 = {
    repoId: 'my-team/app-repo@feat/auth-v2',
    repoName: 'my-team/app-repo',
    branch: 'feat/auth-v2',
    defaultForge: 'github',
    forges: {
      github: {
        id: 'github',
        label: 'GitHub (gh)',
        cli: 'gh',
        repo: 'my-team/app-repo',
        itemPrefix: '#',
        itemTerm: 'PR',
        defaultId: 1804,
        items: [
          {
            number: 1804,
            branch: 'feat/auth-v2-pkce',
            base: 'feat/auth-v2',
            title: 'Enforce S256 PKCE verifier on OAuth2 callback',
            stackLabel: 'Stack 2/2',
            stackKind: 'primary',
            draft: false,
            state: 'open',
            reviewState: 'pending',
            proofFile: 'pcc_5103f0a1.ocp',
            proofPath: '.ord/proofs/pcc_5103f0a1.ocp',
            proofVerified: true,
            proofSummary: 'ML-DSA-87 + ECDSA P-384 valid',
            checks: makeChecks([
              ['cargo test', 'pass', '21s'],
              ['oauth-conformance', 'fail', '6s'],
              ['ocp-verify', 'pass', '2s']
            ]),
            inlineComments: [],
            rehearsal: {
              clean: true,
              summary: 'Clean merge into feat/auth-v2 (0 conflicts, 0 objects written)',
              conflicts: 0,
              objectsWritten: 0
            },
            diffFile: 'M src/auth/pkce.rs',
            diffStat: '+19 -5',
            hunkHeader: '@@ -31,5 +31,7 @@ pub fn verify_pkce_challenge(verifier: &str, expected: &str) -> Result<()> {',
            diffLines: [
              { num: 31, sign: ' ', type: 'ctx', text: '  ensure!(verifier.len() >= 43, AuthError::ShortVerifier);' },
              { num: 32, sign: '-', type: 'del', text: '  let digest = plain_fallback_digest(verifier);' },
              { num: 32, sign: '+', type: 'add', text: '  let digest = sha384_pkce_binding(verifier.as_bytes());' },
              { num: 33, sign: '+', type: 'add', text: '  constant_time_eq(&digest, expected.as_bytes())?;' },
              { num: 34, sign: ' ', type: 'ctx', text: '  Ok(())' }
            ]
          },
          {
            number: 1803,
            branch: 'feat/auth-v2-callback',
            base: 'feat/auth-v2',
            title: 'Bind OAuth2 callback state nonce to warrant scope',
            stackLabel: 'Stack 1/2',
            stackKind: 'secondary',
            draft: false,
            state: 'open',
            reviewState: 'approved',
            proofFile: 'pcc_5102b8d4.ocp',
            proofPath: '.ord/proofs/pcc_5102b8d4.ocp',
            proofVerified: true,
            proofSummary: 'ML-DSA-87 + ECDSA P-384 valid',
            checks: makeChecks([
              ['cargo test', 'pass', '17s'],
              ['clippy', 'pass', '8s'],
              ['ocp-verify', 'pass', '2s']
            ]),
            inlineComments: [],
            rehearsal: {
              clean: true,
              summary: 'Clean merge into feat/auth-v2 (0 conflicts, 0 objects written)',
              conflicts: 0,
              objectsWritten: 0
            },
            diffFile: 'M src/auth/oauth2.rs',
            diffStat: '+14 -2',
            hunkHeader: '@@ -64,5 +64,6 @@ pub fn handle_callback(req: &CallbackReq) -> Result<Grant> {',
            diffLines: [
              { num: 64, sign: ' ', type: 'ctx', text: '  let nonce = req.state_nonce()?;' },
              { num: 65, sign: '+', type: 'add', text: '  nonce.verify_warrant_scope(&req.warrant_id)?;' },
              { num: 66, sign: ' ', type: 'ctx', text: '  exchange_code(req.code(), nonce)' }
            ]
          },
          {
            number: 1801,
            branch: 'fix/nonce-replay',
            base: 'feat/auth-v2',
            title: 'Reject replayed callback nonces in memory cache',
            stackLabel: 'Draft',
            stackKind: 'draft',
            draft: true,
            state: 'draft',
            reviewState: 'pending',
            proofFile: null,
            proofPath: null,
            proofVerified: false,
            proofSummary: 'No .ocp proof attached yet',
            checks: makeChecks([
              ['cargo test', 'pass', '12s'],
              ['ocp-verify', 'fail', '1s']
            ]),
            inlineComments: [],
            rehearsal: {
              clean: false,
              summary: '1 candidate overlap in src/auth/oauth2.rs (0 objects written)',
              conflicts: 1,
              objectsWritten: 0
            },
            diffFile: 'M src/auth/nonce_cache.rs',
            diffStat: '+8 -1',
            hunkHeader: '@@ -14,4 +14,6 @@ impl NonceCache {',
            diffLines: [
              { num: 14, sign: ' ', type: 'ctx', text: '  pub fn consume(&mut self, nonce: &str) -> Result<()> {' },
              { num: 15, sign: '+', type: 'add', text: '      ensure!(self.seen.insert(nonce.to_owned()), AuthError::Replay);' },
              { num: 16, sign: ' ', type: 'ctx', text: '      Ok(())' }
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
        defaultId: 430,
        items: [
          {
            number: 430,
            branch: 'feat/auth-v2-glab',
            base: 'feat/auth-v2',
            title: 'Propagate auth-v2 PKCE claims in GitLab MR runner',
            stackLabel: 'Stack 1/1',
            stackKind: 'primary',
            draft: false,
            state: 'open',
            reviewState: 'pending',
            proofFile: 'pcc_5103f0a1.ocp',
            proofPath: '.ord/proofs/pcc_5103f0a1.ocp',
            proofVerified: true,
            proofSummary: 'ML-DSA-87 + ECDSA P-384 valid',
            checks: makeChecks([
              ['cargo test', 'pass', '19s'],
              ['ocp-verify', 'pass', '2s']
            ]),
            inlineComments: [],
            rehearsal: {
              clean: true,
              summary: 'Clean merge into feat/auth-v2 (0 conflicts, 0 objects written)',
              conflicts: 0,
              objectsWritten: 0
            },
            diffFile: 'M src/auth/gitlab_pkce.rs',
            diffStat: '+11 -2',
            hunkHeader: '@@ -19,4 +19,6 @@ pub fn attach_pkce_claim(mr: &mut MergeReq) {',
            diffLines: [
              { num: 19, sign: ' ', type: 'ctx', text: '  mr.headers.insert("x-ord-branch", "feat/auth-v2");' },
              { num: 20, sign: '+', type: 'add', text: '  mr.require_pkce_s256 = true;' },
              { num: 21, sign: ' ', type: 'ctx', text: '}' }
            ]
          }
        ]
      }
    }
  };

  var CORE_SDK_MAIN = {
    repoId: 'my-team/core-sdk@main',
    repoName: 'my-team/core-sdk',
    branch: 'main',
    defaultForge: 'github',
    forges: {
      github: {
        id: 'github',
        label: 'GitHub (gh)',
        cli: 'gh',
        repo: 'my-team/core-sdk',
        itemPrefix: '#',
        itemTerm: 'PR',
        defaultId: 204,
        items: [
          {
            number: 204,
            branch: 'feat/proof-stream',
            base: 'feat/zero-copy-io',
            title: 'Zero-copy proof stream parser',
            stackLabel: 'Stack 2/2',
            stackKind: 'primary',
            draft: false,
            state: 'open',
            reviewState: 'pending',
            proofFile: 'pcc_3b7e2a19.ocp',
            proofPath: '.ord/proofs/pcc_3b7e2a19.ocp',
            proofVerified: true,
            proofSummary: 'ML-DSA-87 + ECDSA P-384 valid',
            checks: makeChecks([
              ['cargo test', 'pass', '14s'],
              ['clippy', 'pass', '6s'],
              ['ocp-verify', 'pass', '1s']
            ]),
            inlineComments: [],
            rehearsal: {
              clean: true,
              summary: 'Clean merge into main (0 conflicts, 0 objects written)',
              conflicts: 0,
              objectsWritten: 0
            },
            diffFile: 'M src/stream/parser.rs',
            diffStat: '+24 -6',
            hunkHeader: '@@ -39,5 +39,6 @@ pub fn parse_proof_stream(buf: &[u8]) -> Result<ProofFrame> {',
            diffLines: [
              { num: 39, sign: ' ', type: 'ctx', text: '  let header = FrameHeader::read_unaligned(buf)?;' },
              { num: 40, sign: '-', type: 'del', text: '  let payload = buf[header.len()..].to_vec();' },
              { num: 41, sign: '+', type: 'add', text: '  let payload = &buf[header.len()..];' },
              { num: 42, sign: '+', type: 'add', text: '  let slice = payload.get(..header.payload_len)?;' },
              { num: 43, sign: ' ', type: 'ctx', text: '  Ok(ProofFrame::from_slice(header, slice))' }
            ]
          },
          {
            number: 203,
            branch: 'feat/zero-copy-io',
            base: 'main',
            title: 'Borrow frame slices from ring buffer without cloning',
            stackLabel: 'Stack 1/2',
            stackKind: 'secondary',
            draft: false,
            state: 'open',
            reviewState: 'approved',
            proofFile: 'pcc_2203c9e1.ocp',
            proofPath: '.ord/proofs/pcc_2203c9e1.ocp',
            proofVerified: true,
            proofSummary: 'ML-DSA-87 + ECDSA P-384 valid',
            checks: makeChecks([
              ['cargo test', 'pass', '13s'],
              ['clippy', 'pass', '6s'],
              ['ocp-verify', 'pass', '1s']
            ]),
            inlineComments: [],
            rehearsal: {
              clean: true,
              summary: 'Clean merge into main (0 conflicts, 0 objects written)',
              conflicts: 0,
              objectsWritten: 0
            },
            diffFile: 'M crates/sdk/src/signer.rs',
            diffStat: '+16 -4',
            hunkHeader: '@@ -22,5 +22,7 @@ pub fn sign_stream_frame(frame: &[u8], key: &HybridKey) -> Result<Sig> {',
            diffLines: [
              { num: 22, sign: ' ', type: 'ctx', text: '  let digest = sha384_digest(frame);' },
              { num: 23, sign: '-', type: 'del', text: '  key.sign_copy(digest.to_vec())' },
              { num: 23, sign: '+', type: 'add', text: '  key.sign_slice(&digest)' },
              { num: 24, sign: ' ', type: 'ctx', text: '}' }
            ]
          },
          {
            number: 199,
            branch: 'fix/buffer-bounds',
            base: 'main',
            title: 'Guard truncated frame headers in stream decoder',
            stackLabel: 'Draft',
            stackKind: 'draft',
            draft: true,
            state: 'draft',
            reviewState: 'pending',
            proofFile: null,
            proofPath: null,
            proofVerified: false,
            proofSummary: 'No .ocp proof attached yet',
            checks: makeChecks([
              ['cargo test', 'pass', '12s'],
              ['clippy', 'pass', '5s'],
              ['ocp-verify', 'fail', '1s']
            ]),
            inlineComments: [],
            rehearsal: {
              clean: false,
              summary: '1 candidate overlap in src/stream/parser.rs (0 objects written)',
              conflicts: 1,
              objectsWritten: 0
            },
            diffFile: 'M src/stream/bounds.rs',
            diffStat: '+7 -1',
            hunkHeader: '@@ -10,4 +10,6 @@ pub fn check_frame_len(buf: &[u8], min: usize) -> Result<()> {',
            diffLines: [
              { num: 10, sign: ' ', type: 'ctx', text: '  if buf.len() < min {' },
              { num: 11, sign: '+', type: 'add', text: '      return Err(StreamError::TruncatedHeader(buf.len()));' },
              { num: 12, sign: ' ', type: 'ctx', text: '  }' }
            ]
          }
        ]
      },
      gitlab: {
        id: 'gitlab',
        label: 'GitLab (glab)',
        cli: 'glab',
        repo: 'my-team/sdk/core-sdk',
        itemPrefix: '!',
        itemTerm: 'MR',
        defaultId: 84,
        items: [
          {
            number: 84,
            branch: 'feat/sdk-glab-proof',
            base: 'main',
            title: 'Verify SDK proof stream receipts in GitLab CI',
            stackLabel: 'Stack 1/1',
            stackKind: 'primary',
            draft: false,
            state: 'open',
            reviewState: 'pending',
            proofFile: 'pcc_3b7e2a19.ocp',
            proofPath: '.ord/proofs/pcc_3b7e2a19.ocp',
            proofVerified: true,
            proofSummary: 'ML-DSA-87 + ECDSA P-384 valid',
            checks: makeChecks([
              ['cargo test', 'pass', '15s'],
              ['ocp-verify', 'pass', '2s']
            ]),
            inlineComments: [],
            rehearsal: {
              clean: true,
              summary: 'Clean merge into main (0 conflicts, 0 objects written)',
              conflicts: 0,
              objectsWritten: 0
            },
            diffFile: 'M src/stream/ci_verify.rs',
            diffStat: '+12 -2',
            hunkHeader: '@@ -14,4 +14,6 @@ pub fn verify_ci_receipt(path: &Path) -> Result<()> {',
            diffLines: [
              { num: 14, sign: ' ', type: 'ctx', text: '  let bytes = std::fs::read(path)?;' },
              { num: 15, sign: '+', type: 'add', text: '  parse_proof_stream(&bytes)?.verify_hybrid()?;' },
              { num: 16, sign: ' ', type: 'ctx', text: '  Ok(())' }
            ]
          }
        ]
      }
    }
  };

  var PR_WORKBENCH_FIXTURES = {
    defaultRepo: 'my-team/app-repo@main',
    defaultForge: 'github',
    forges: APP_REPO_MAIN.forges,
    byRepo: {
      'my-team/app-repo@main': APP_REPO_MAIN,
      'my-team/app-repo@feat/auth-v2': APP_REPO_AUTH_V2,
      'my-team/core-sdk@main': CORE_SDK_MAIN
    }
  };

  global.ORD_PR_FIXTURES = PR_WORKBENCH_FIXTURES;
  global.ORD_PR_FIXTURES_BY_REPO = PR_WORKBENCH_FIXTURES.byRepo;
})(window);
