/* Shared `ordinality.cli.v1` JSON envelope & typed payload builders for Ordinality prototypes.
 * Mirrors:
 *   - `crates/pqvcs-cli-runtime/src/json.rs` (`SCHEMA = "ordinality.cli.v1"`)
 *   - `crates/pqvcs-kernel/src/json/mod.rs` (success & error envelopes)
 *   - `crates/pqvcs-cli/src/cli/metadata.rs` (`supports_json`)
 * Zero-build plain browser JS (works over `file://` and `/workbench/`).
 */
(function (root) {
  'use strict';

  var SCHEMA = 'ordinality.cli.v1';
  var MIB_BYTES = 1024 * 1024;

  var UNSUPPORTED_JSON_COMMANDS = {
    'split -p': true, 'split --patch': true,
    completions: true,
    'git lfs': true, 'git submodule': true
  };
  var HOSTED_INNER_SCHEMAS = {
    'hosted preview': 'ordinality.hosted-enrollment-preview.v1',
    'hosted policy-import': 'ordinality.hosted-policy-import.v1',
    'hosted login': 'ordinality.hosted-login.v1',
    'hosted policy-pull': 'ordinality.hosted-policy-import.v1',
    'hosted proof-push': 'ordinality.hosted-proof-push.v1',
    'hosted sync-status': 'ordinality.hosted-sync-status.v1'
  };
  function normalizeCommand(command) { return String(command || '').trim().replace(/^\$\s*/, '').replace(/^ord\s+/, '').replace(/\s+/g, ' '); }
  function supportsJson(command) { var cmd = normalizeCommand(command); return Boolean(cmd && !UNSUPPORTED_JSON_COMMANDS[cmd]); }
  function serialize(obj, options) { var pretty = options && (options === true || options.pretty); return pretty ? JSON.stringify(obj, null, 2) : JSON.stringify(obj); }
  function cliErrorEnvelope(command, kind, message, hint, options) {
    var cmd = normalizeCommand(command) || String(command || ''), errObj = { kind: String(kind || 'cli_error'), message: String(message || 'command failed') };
    if (typeof hint === 'string' && hint.length > 0) errObj.hint = hint;
    return serialize({ schema: SCHEMA, command: cmd, ok: false, error: errObj }, options);
  }
  function cliEnvelope(command, data, options) {
    var cmd = normalizeCommand(command);
    if (!supportsJson(cmd)) {
      var label = cmd || String(command || '');
      return cliErrorEnvelope(label, 'json_unsupported', "'ord " + label + "' does not support --json output", "Run 'ord " + label + "' without --json for human-readable output.", options);
    }
    return serialize({ schema: SCHEMA, command: cmd, ok: true, data: data === undefined ? null : data }, options);
  }
  function prettyEnvelope(raw) {
    if (!raw) return '';
    try { return JSON.stringify(JSON.parse(raw), null, 2); } catch (_err) { return String(raw); }
  }
  function shortPrefix(value, len) { if (value === null || value === undefined) return null; var s = String(value); return s.length <= len ? s : s.slice(0, len); }
  function arrVal(v) { return Array.isArray(v) ? v : []; }
  function strArr(v) { return Array.isArray(v) ? v.map(String) : []; }
  function optVal(v) { return v !== undefined ? v : null; }
  function buildCheckout(c) { var o = c || {}; return { written: Number(o.written) || 0, removed: Number(o.removed) || 0, rescued: Number(o.rescued) || 0, unmaterialized: Number(o.unmaterialized) || 0, pending: Number(o.pending) || 0 }; }

  /* ── Typed Builders matching Rust CLI serializers ───────────────────────── */

  function buildStatusData(input) {
    var src = input || {}, wc = String(src.working_copy || 'ord-change-4091'), parent = optVal(src.parent);
    var changes = arrVal(src.changes).map(function (c) { var item = { path: String(c.path || ''), kind: String(c.kind || 'modified') }; if (item.kind === 'modified') item.line_endings = c.line_endings || 'none'; return item; });
    var conflicts = arrVal(src.conflicts).map(function (c) { return { path: String(c.path || ''), kind: String(c.kind || 'content'), origin: optVal(c.origin), current: String(c.current || 'file'), base: String(c.base || 'file'), other: String(c.other || 'file') }; });
    var git = src.git === null ? null : src.git || { status: 'active', head: { state: 'attached', branch: String(src.branch || 'main'), oid: src.head_oid || '8f2a9c41e0b74d3a1c92f8015a3b6e2d9041c7f2', oid_prefix: shortPrefix(src.head_oid || '8f2a9c41e0b74d3a1c92f8015a3b6e2d9041c7f2', 12) }, parked_branches: arrVal(src.parked_branches), pending_index: Boolean(src.pending_index), operation: optVal(src.operation), sparse_paths: arrVal(src.sparse_paths) };
    return {
      working_copy: wc, working_copy_prefix: src.working_copy_prefix || shortPrefix(wc, 12), parent: parent,
      parent_prefix: src.parent_prefix !== undefined ? src.parent_prefix : shortPrefix(parent, 12),
      changes: changes, conflicts: conflicts, unmaterialized_paths: arrVal(src.unmaterialized_paths), pending_paths: arrVal(src.pending_paths),
      too_large: arrVal(src.too_large), rescues: arrVal(src.rescues), portability_warnings: arrVal(src.portability_warnings),
      git: git, bisect: optVal(src.bisect), rebase: optVal(src.rebase), warnings: arrVal(src.warnings)
    };
  }
  function buildStatus(input, options) { return cliEnvelope('status', buildStatusData(input), options); }

  /* @cli-envelope-builders-start */
  function buildProofShowData(input) {
    var src = input || {}, idsSrc = src.ids || {}, pubSrc = src.publication || {};
    var paths = Array.isArray(src.warrant_paths) ? src.warrant_paths : (src.warrant_scope && arrVal(src.warrant_scope.paths)) || [];
    var evStatuses = {};
    EVIDENCE_CATEGORIES.forEach(function (c) { evStatuses[c] = 'present_unverified'; });
    return {
      diagnostic_only: true, schema: 'pqvcs/change-proof/v1',
      ids: { bundle_id: idsSrc.bundle_id || src.bundle_id || null, proof_digest: idsSrc.proof_digest || src.proof_digest || 'sha384:4c8b19f2e10a77d4910e22b38c1a5f90', repository_id: idsSrc.repository_id || src.repository_id || '9a40f1c8e2b74d3a1c92f8015a3b6e2d', change_id: idsSrc.change_id || src.change_id || null, proposal_digest: idsSrc.proposal_digest || src.proposal_digest || null, warrant_id: idsSrc.warrant_id !== undefined ? idsSrc.warrant_id : (src.warrant_id || null) },
      evidence_statuses: evStatuses, producer_status_claim: src.producer_status_claim || 'accepted',
      warrant_scope: { present: src.warrant_present !== undefined ? Boolean(src.warrant_present) : true, paths: paths },
      publication: { kind: pubSrc.kind || 'git_colocated', target_ref: pubSrc.target_ref || 'refs/heads/main', before_git_head: pubSrc.before_git_head || null, after_git_commit: pubSrc.after_git_commit || null, git_tree: pubSrc.git_tree || null, ordinal_head: pubSrc.ordinal_head || null, mapping_record: pubSrc.mapping_record || null, receipt: pubSrc.receipt || null, reread: pubSrc.reread !== undefined ? Boolean(pubSrc.reread) : true, producer_status: pubSrc.producer_status || 'published' },
      first_refusal: src.first_refusal || null
    };
  }
  function buildProofShow(input, options) { return cliEnvelope('proof show', buildProofShowData(input), options); }

  var PROOF_VERIFY_CONTRACT = 'pqvcs/read-only-verifier-contract/v1';
  var EVIDENCE_CATEGORIES = ['repository', 'proposal', 'policy', 'warrant', 'authorization', 'integration', 'durability', 'publication'];
  var PROOF_BUDGET_DEFAULTS = { max_bytes: 268435456, max_framed_items: 65536, max_paths: 4096, max_objects: 4096, max_path_bytes: 4096, max_path_segment_bytes: 255, max_nesting: 32, max_proof_path_nodes: 64, max_proof_work: 65536 };
  function buildProofResourceBudget(override) {
    var b = override && typeof override === 'object' ? override : {}, out = {};
    Object.keys(PROOF_BUDGET_DEFAULTS).forEach(function (k) { out[k] = typeof b[k] === 'number' ? b[k] : PROOF_BUDGET_DEFAULTS[k]; });
    return out;
  }
  function buildProofInput(src) {
    var inp = src.input && typeof src.input === 'object' ? src.input : {}, isV2 = src.version === 'v2' || inp.format === 'pqvcs/change-proof/v2';
    return { format: typeof inp.format === 'string' ? inp.format : (isV2 ? 'pqvcs/change-proof/v2' : 'pqvcs/change-proof/v1'), canonical: inp.canonical !== undefined ? Boolean(inp.canonical) : true, digest_basis: typeof inp.digest_basis === 'string' ? inp.digest_basis : (isV2 ? 'pqvcs/change-proof/envelope-digest/v2' : 'pqvcs/change-proof/envelope-transport-digest/v1') };
  }
  function refusalEvidenceStatuses(field) {
    var f = String(field || '');
    if (f.indexOf('header.') === 0 || f.indexOf('envelope.') === 0) return EVIDENCE_CATEGORIES.map(function () { return 'not_checked'; });
    if (f.indexOf('capsule.') === 0 || f.indexOf('result.') === 0) return EVIDENCE_CATEGORIES.map(function () { return 'verified'; });
    var idx = EVIDENCE_CATEGORIES.findIndex(function (cat) { return f.indexOf(cat + '.') === 0; });
    return EVIDENCE_CATEGORIES.map(function (_cat, i) { return idx === -1 ? 'not_checked' : (i < idx ? 'verified' : (i === idx ? 'refused' : 'not_checked')); });
  }
  function buildProofEvidence(override, defaultStatuses) {
    var evSrc = override && typeof override === 'object' ? override : {}, out = {};
    EVIDENCE_CATEGORIES.forEach(function (cat, i) { var val = evSrc[cat]; out[cat] = { status: (val && typeof val === 'object' && typeof val.status === 'string') ? val.status : (typeof val === 'string' ? val : defaultStatuses[i]) }; });
    return out;
  }

  function buildProofVerifyData(input) {
    var src = input || {}, accepted = src.accepted !== undefined ? Boolean(src.accepted) : true;
    var budget = buildProofResourceBudget(src.resource_budget), inputMeta = buildProofInput(src);
    var evalTime = optVal(src.evaluation_time), missingDeps = arrVal(src.missing_dependencies);
    if (!accepted) {
      var code = typeof src.code === 'string' && /^ERR_(?:PCC|ACW)_[A-Z0-9_]+$/.test(src.code) ? src.code : 'ERR_PCC_ACTION_SIGNATURE_INVALID';
      var field = typeof src.field === 'string' && src.field.length > 0 ? src.field : 'authorization.signature';
      var refusal = { contract: PROOF_VERIFY_CONTRACT, accepted: false, status: 'refused', code: code, field: field, path: optVal(src.path) };
      if (code === 'ERR_ACW_SCOPE') {
        refusal.rule = 'canonical-path-coverage';
        refusal.expected_scope = arrVal(src.expected_scope).slice().sort();
      }
      refusal.next_action = typeof src.next_action === 'string' && src.next_action.length > 0 ? src.next_action : 'resign-action';
      if (typeof src.next_action_detail === 'string' && src.next_action_detail.length > 0) refusal.next_action_detail = src.next_action_detail;
      refusal.evidence = buildProofEvidence(src.evidence, refusalEvidenceStatuses(field));
      refusal.missing_dependencies = missingDeps; refusal.resource_budget = budget; refusal.evaluation_time = evalTime;
      refusal.input = inputMeta; refusal.offset = typeof src.offset === 'number' ? src.offset : null; refusal.cause = optVal(src.cause);
      return refusal;
    }
    return {
      contract: PROOF_VERIFY_CONTRACT, accepted: true, status: 'accepted', code: src.code || 'OK',
      proof_digest: src.proof_digest || 'sha384:4c8b19f2e10a77d4910e22b38c1a5f90',
      capsule_digest: src.capsule_digest || 'sha384:7a91c4e0b82d33e2801f55a91d2c7e04',
      evidence: buildProofEvidence(src.evidence, EVIDENCE_CATEGORIES.map(function () { return 'verified'; })),
      verifier_status: src.verifier_status || { integrity: 'verified', authorization: 'verified', witness_quorum: src.witness_quorum || 'not_required' },
      missing_dependencies: missingDeps, resource_budget: budget, evaluation_time: evalTime, input: inputMeta
    };
  }

  function buildProofVerify(input, options) {
    var src = input || {};
    var data = buildProofVerifyData(src);
    if (!data.accepted) {
      var message = src.message || ('proof refused: ' + data.code + ' at ' + data.field +
        (typeof data.path === 'string' && data.path.length > 0 ? ' (path: ' + data.path + ')' : '') +
        (typeof data.next_action_detail === 'string' && data.next_action_detail.length > 0 ? ' (' + data.next_action_detail + ')' : ''));
      return serialize({ schema: SCHEMA, command: 'proof verify', ok: false, error: Object.assign({ kind: 'proof_refused', message: message }, data) }, options);
    }
    return cliEnvelope('proof verify', data, options);
  }

  function buildProofCreateData(input) {
    var src = input || {};
    var proofPath = src.proof_path || '.ord/proofs/pcc_local_01.ocp';
    return {
      accepted: src.accepted !== undefined ? Boolean(src.accepted) : true,
      code: src.code || 'OK',
      warrant_id: src.warrant_id !== undefined ? src.warrant_id : 'acw_4092_8f2a',
      warrant_path: src.warrant_path !== undefined ? src.warrant_path : '.ord/proofs/warrants/acw_4092_8f2a.acw',
      proof_path: proofPath,
      proof_digest: src.proof_digest || 'sha384:7a91c4e0b82d33e2801f55a91d2c7e04',
      capsule_digest: src.capsule_digest || 'sha384:4c8b19f2e10a77d4910e22b38c1a5f90',
      durable_receipt: src.durable_receipt || { operation_id: src.operation_id || 'op_91f4c2', position: typeof src.position === 'number' ? src.position : 14 },
      git_mapping: src.git_mapping || { present: true, branch: src.branch || 'main' },
      evidence: buildProofEvidence(src.evidence, EVIDENCE_CATEGORIES.map(function () { return 'verified'; }))
    };
  }

  function buildProofCreate(input, options) { return cliEnvelope('proof create', buildProofCreateData(input), options); }

  function normPairClass(cls) {
    var v = String(cls || 'clean-disjoint').replace(/_/g, '-');
    return (v === 'clean-disjoint' || v === 'clean-overlap' || v === 'conflict' || v === 'error') ? v : 'clean-disjoint';
  }
  function normConflict(c) { return { path: String(c && c.path || ''), kind: String(c && c.kind || 'content') }; }
  function normPair(pair) {
    var p = pair && typeof pair === 'object' ? pair : {};
    return { a: Number(p.a) || 0, b: Number(p.b) || 0, class: normPairClass(p.class), shared_paths: arrVal(p.shared_paths).map(String), conflicts: arrVal(p.conflicts).map(normConflict), error: optVal(p.error) };
  }
  function computeRehearseTotals(candidates, pairs) {
    var cd = 0, co = 0, cf = 0, er = 0;
    (pairs || []).forEach(function (pair) {
      var cls = normPairClass(pair && pair.class);
      if (cls === 'clean-disjoint') cd += 1; else if (cls === 'clean-overlap') co += 1; else if (cls === 'conflict') cf += 1; else if (cls === 'error') er += 1;
    });
    return { candidates: (candidates || []).length, pairs: (pairs || []).length, clean_disjoint: cd, clean_overlap: co, conflict: cf, error: er };
  }
  function buildRehearsePairsData(input) {
    var src = input || {}, baseSrc = src.base || {}, candidates = arrVal(src.candidates), pairs = arrVal(src.pairs).map(normPair);
    var capBytes = typeof src.overlay_cap_bytes === 'number' ? src.overlay_cap_bytes : Math.round((Number(src.overlay_cap_mib) || 64) * MIB_BYTES);
    return {
      schema: 'pqvcs/rehearsal/v1', stage: 'pairs',
      base: { head: String(baseSrc.head || 'sha384:0123456789abcdef'), tree: String(baseSrc.tree || 'sha384:fedcba9876543210') },
      complete: src.complete !== undefined ? Boolean(src.complete) : true, incomplete_reason: optVal(src.incomplete_reason),
      overlay_cap_bytes: capBytes, candidates: candidates, pairs: pairs, totals: src.totals || computeRehearseTotals(candidates, pairs)
    };
  }
  function buildRehearsePairs(input, options) { return cliEnvelope('rehearse pairs', buildRehearsePairsData(input), options); }
  function normWavePlan(wp) {
    var waveRows = (Array.isArray(wp) ? wp : arrVal(wp.waves)).map(function (w, idx) {
      var r = w && typeof w === 'object' ? w : {};
      return { wave: Number(r.wave) || (idx + 1), members: arrVal(r.members).map(function (m) { return { index: Number(m && m.index) || 0, explanation: String(m && m.explanation || '') }; }), verified: Boolean(r.verified), tree: optVal(r.tree) };
    });
    var splits = arrVal(wp.splits).map(function (s) { return { original_wave: Number(s && s.original_wave) || 0, moved_candidate: Number(s && s.moved_candidate) || 0, into_wave: Number(s && s.into_wave) || 0, reason: String(s && s.reason || ''), conflicts: arrVal(s && s.conflicts).map(normConflict) }; });
    var excluded = arrVal(wp.excluded).map(function (ex) { return { index: Number(ex && ex.index) || 0, state: String(ex && ex.state || 'unavailable'), reason: optVal(ex && ex.reason) }; });
    return {
      rule: String((wp && wp.rule) || 'deterministic-greedy'), note: String((wp && wp.note) || 'The greedy wave rule is deterministic, not globally optimal.'),
      real_conflict_waves: typeof (wp && wp.real_conflict_waves) === 'number' ? wp.real_conflict_waves : waveRows.length,
      file_overlap_waves: typeof (wp && wp.file_overlap_waves) === 'number' ? wp.file_overlap_waves : waveRows.length,
      waves: waveRows, splits: splits, excluded: excluded
    };
  }
  function buildRehearsePlanData(input) {
    var src = input || {}, pairsData = buildRehearsePairsData(src);
    pairsData.stage = 'plan';
    if (src.waves && typeof src.waves === 'object') pairsData.waves = normWavePlan(src.waves);
    return pairsData;
  }
  function buildRehearsePlan(input, options) { return cliEnvelope('rehearse plan', buildRehearsePlanData(input), options); }

  var REHEARSE_PR_DEPRECATION_WARNING = '`' + ['ord', 'rehearse', 'pr'].join(' ') + '` is deprecated; use `ord pr view` instead.';
  function buildPrPlannedCommand(forge, sub, opts) {
    var isGl = forge === 'gitlab', cmd = isGl ? ['glab', 'mr', sub, String(opts.number || 0)] : ['gh', 'pr', sub, String(opts.number || 0)];
    if (opts.repo) cmd.push('--repo', String(opts.repo));
    if (sub === 'merge') {
      if (isGl) { if (opts.method === 'squash') cmd.push('--squash'); else if (opts.method === 'rebase') cmd.push('--rebase'); if (opts.delete_branch) cmd.push('--remove-source-branch'); if (opts.auto) cmd.push('--auto-merge'); }
      else { cmd.push('--' + String(opts.method || 'merge')); if (opts.delete_branch) cmd.push('--delete-branch'); if (opts.auto) cmd.push('--auto'); }
    }
    return cmd;
  }
  function buildPrListData(input) {
    var s = input || {};
    return {
      forge: String(s.forge || 'github'), repo: String(s.repo || ''), state: String(s.state || 'open'),
      requests: arrVal(s.requests).map(function (it) {
        var r = it || {};
        return { number: Number(r.number) || 0, title: String(r.title || ''), state: String(r.state || 'open'), author: String(r.author || ''), base_ref: String(r.base_ref || r.base || ''), head_ref: String(r.head_ref || r.branch || ''), head_oid: String(r.head_oid || ''), url: String(r.url || '') };
      })
    };
  }
  function buildPrViewData(input) {
    var s = input || {}, out = {
      forge: String(s.forge || 'github'), repo: String(s.repo || ''), number: Number(s.number) || 0,
      title: String(s.title || ''), state: String(s.state || 'open'), author: String(s.author || ''),
      base_ref: String(s.base_ref || s.base || ''), head_ref: String(s.head_ref || s.head || s.branch || ''),
      head_oid: String(s.head_oid || ''), url: String(s.url || ''), body: String(s.body || ''),
      draft: Boolean(s.draft), diff: s.diff !== undefined && s.diff !== null ? String(s.diff) : null
    };
    var warnings = strArr(s.warnings);
    if (warnings.length > 0) out.warnings = warnings;
    return out;
  }
  function buildRehearsePrData(input) {
    var data = buildPrViewData(input), warnings = arrVal(data.warnings).slice();
    if (warnings.indexOf(REHEARSE_PR_DEPRECATION_WARNING) === -1) warnings.unshift(REHEARSE_PR_DEPRECATION_WARNING);
    data.warnings = warnings;
    return data;
  }
  function buildRehearsePr(input, options) { return cliEnvelope('rehearse pr', buildRehearsePrData(input), options); }
  function normalizeCheckBucket(raw) {
    var b = String(raw || '').trim().toLowerCase();
    if (b === 'pass' || b === 'passed' || b === 'success') return 'pass';
    if (b === 'fail' || b === 'failed' || b === 'failure' || b === 'error' || b === 'timed_out' || b === 'action_required') return 'fail';
    if (b === 'skipping' || b === 'skipped' || b === 'neutral') return 'skipping';
    if (b === 'cancel' || b === 'canceled' || b === 'cancelled') return 'cancel';
    return 'pending';
  }
  function buildPrChecksData(input) {
    var s = input || {}, counts = { pass: 0, fail: 0, pending: 0, skipping: 0, cancel: 0 };
    var checks = arrVal(s.checks).map(function (c) {
      var it = c || {}, bucket = normalizeCheckBucket(it.bucket || it.state || it.status);
      counts[bucket] += 1;
      var row = { name: String(it.name || ''), state: String(it.state || it.status || bucket), bucket: bucket, url: String(it.url || ''), job_id: optVal(it.job_id), run_id: optVal(it.run_id) };
      if (it.failed_log && typeof it.failed_log === 'object') { var fl = it.failed_log; row.failed_log = { content: String(fl.content || ''), truncated: Boolean(fl.truncated), original_bytes: Number(fl.original_bytes) || 0, returned_bytes: Number(fl.returned_bytes) || 0, error: optVal(fl.error) }; }
      return row;
    });
    var total = checks.length, overall = total === 0 ? 'none' : (counts.fail > 0 || counts.cancel > 0 ? 'fail' : (counts.pending > 0 ? 'pending' : 'pass'));
    var out = { forge: String(s.forge || 'github'), repo: String(s.repo || ''), number: Number(s.number) || 0, summary: { summary: overall, total: total, pass: counts.pass, fail: counts.fail, pending: counts.pending, skipping: counts.skipping, cancel: counts.cancel }, checks: checks };
    if (s.watched) { out.watched = true; out.timed_out = Boolean(s.timed_out); out.polls = Number(s.polls) || 1; }
    return out;
  }
  function buildPrMergeData(input) {
    var s = input || {}, dryRun = Boolean(s.dry_run);
    var out = { forge: String(s.forge || 'github'), repo: String(s.repo || ''), number: Number(s.number) || 0, method: String(s.method || 'merge'), delete_branch: Boolean(s.delete_branch), auto: Boolean(s.auto), queue: Boolean(s.queue), dry_run: dryRun };
    if (typeof s.outcome === 'string' && s.outcome.length > 0) out.outcome = s.outcome;
    if (dryRun) out.command = Array.isArray(s.command) ? s.command.map(String) : buildPrPlannedCommand(out.forge, 'merge', out);
    return out;
  }
  function buildPrCheckoutData(input) {
    var s = input || {}, dryRun = Boolean(s.dry_run);
    var out = { forge: String(s.forge || 'github'), repo: String(s.repo || ''), number: Number(s.number) || 0, dry_run: dryRun, isolated: Boolean(s.isolated), workspace: s.workspace !== undefined && s.workspace !== null ? String(s.workspace) : null, workspace_path: s.workspace_path !== undefined && s.workspace_path !== null ? String(s.workspace_path) : null, colocated_synced: Boolean(s.colocated_synced), warnings: strArr(s.warnings) };
    if (dryRun) out.command = Array.isArray(s.command) ? s.command.map(String) : buildPrPlannedCommand(out.forge, 'checkout', out);
    return out;
  }
  function buildPrData(subcommand, input) {
    var sub = String(subcommand || 'list').trim();
    if (sub === 'list') return buildPrListData(input);
    if (sub === 'view') return buildPrViewData(input);
    if (sub === 'checks') return buildPrChecksData(input);
    if (sub === 'merge') return buildPrMergeData(input);
    if (sub === 'checkout') return buildPrCheckoutData(input);
    return input && typeof input === 'object' ? Object.assign({}, input) : {};
  }
  function buildPr(subcommand, input, options) { var sub = String(subcommand || 'list').trim(); return cliEnvelope('pr ' + sub, buildPrData(sub, input), options); }

  function buildDoctorCounts(counts) {
    var c = counts && typeof counts === 'object' ? counts : {};
    return {
      dead_agent_run: Number(c.dead_agent_run) || 0, unsaved_files: Number(c.unsaved_files) || 0,
      unpublished_revision: Number(c.unpublished_revision) || 0, interrupted_checkout: Number(c.interrupted_checkout) || 0,
      interrupted_git_export: Number(c.interrupted_git_export) || 0, parked_git_commit: Number(c.parked_git_commit) || 0,
      stale_lock_or_root: Number(c.stale_lock_or_root) || 0, stale_git_tracking: Number(c.stale_git_tracking) || 0
    };
  }

  function buildDoctorData(input) {
    var src = input || {}, inRepo = src.in_repository !== undefined ? Boolean(src.in_repository) : true;
    var orphans = arrVal(src.orphans);
    var blockingGc = src.blocking_gc !== undefined ? Boolean(src.blocking_gc) : orphans.some(function (item) { return Boolean(item && item.blocks_gc); });
    var out = { schema: 'ordinality.doctor.v1', healthy: Boolean(src.healthy), in_repository: inRepo, blocking_gc: blockingGc };
    if (inRepo && src.root !== undefined && src.root !== null) out.root = String(src.root);
    if (inRepo && src.colocated !== undefined) out.colocated = Boolean(src.colocated);
    if (inRepo && src.counts && typeof src.counts === 'object') out.counts = buildDoctorCounts(src.counts);
    out.orphans = orphans; out.checks = arrVal(src.checks); out.git_version = optVal(src.git_version);
    if (src.repair && typeof src.repair === 'object') {
      out.repair = { dry_run: Boolean(src.repair.dry_run), cancelled: Boolean(src.repair.cancelled), planned: arrVal(src.repair.planned), repaired: arrVal(src.repair.repaired), skipped: arrVal(src.repair.skipped) };
    }
    return out;
  }

  function buildDoctor(input, options) { return cliEnvelope('doctor', buildDoctorData(input), options); }

  function buildVerifyData(input) { var src = input || {}; return { operations: Number(src.operations) || 0, signers: arrVal(src.signers) }; }
  function buildVerify(input, options) { return cliEnvelope('verify', buildVerifyData(input), options); }
  function buildWhoData(input) {
    var s = input || {};
    return { schema: 'pqvcs/who/v1', mode: s.mode || 'key', key_id: s.key_id !== undefined ? s.key_id : '7f05f2e8812c4a91d0e8f3b2', label: s.label !== undefined ? s.label : 'dan@local-workstation', profile: s.profile || 'default', algorithm: s.algorithm || 'id-MLDSA87-ECDSA-P384-SHA512', key_store: s.key_store || 'local-keyring', agent_run_id: s.agent_run_id !== undefined ? s.agent_run_id : null };
  }
  function buildWho(input, options) { return cliEnvelope('who', buildWhoData(input), options); }
  function buildVersionData(input) { var s = input || {}; return { product: 'Ordinality', binary: 'ord', version: s.version || '0.1.0-preview', package: 'pqvcs-cli', commit: s.commit || 'local-preview' }; }
  function buildVersion(input, options) { return cliEnvelope('version', buildVersionData(input), options); }
  function buildInitData(input) {
    var s = input || {};
    return { schema: 'pqvcs/init/v1', root: s.root || '.', op_id: s.op_id || 'op_0001_init', colocated: s.colocated !== undefined ? Boolean(s.colocated) : true, git_colocation: s.git_colocation || 'active', signing_profile: s.signing_profile || 'strict', hash: s.hash || 'sha384', device_key_id: s.device_key_id || '7f05f2e8812c4a91d0e8f3b2', tracked_files: Number(s.tracked_files) || 0 };
  }
  function buildInit(input, options) { return cliEnvelope('init', buildInitData(input), options); }
  function buildGitColocateData(input) { var s = input || {}; return { schema: 'pqvcs/git-colocate/v1', already_colocated: Boolean(s.already_colocated), colocated: s.colocated !== undefined ? Boolean(s.colocated) : true }; }
  function buildGitColocate(input, options) { return cliEnvelope('git colocate', buildGitColocateData(input), options); }
  function buildGitMappingData(input) {
    var s = input || {}, out = { entries: Array.isArray(s.entries) ? s.entries.map(function (e) { return { git: String(e.git || ''), revision: String(e.revision || '') }; }) : [] };
    if (Array.isArray(s.warnings) && s.warnings.length > 0) out.warnings = s.warnings;
    return out;
  }
  function buildGitMapping(input, options) { return cliEnvelope('git mapping', buildGitMappingData(input), options); }
  function buildSparseData(input) { var s = input || {}, out = { schema: 'pqvcs/sparse/v1', enabled: Boolean(s.enabled), patterns: arrVal(s.patterns) }; if (s.cone !== undefined) out.cone = Boolean(s.cone); return out; }
  function buildSparse(subcommand, input, options) { return cliEnvelope('sparse ' + String(subcommand || 'list').trim(), buildSparseData(input), options); }
  function buildBisectStatusData(input) { var s = input || {}; return { active: Boolean(s.active), good: arrVal(s.good), bad: arrVal(s.bad), skipped: arrVal(s.skipped), midpoint: optVal(s.midpoint), steps_left: Number(s.steps_left) || 0, culprit: optVal(s.culprit) }; }
  function buildBisectStatus(input, options) { return cliEnvelope('bisect status', buildBisectStatusData(input), options); }
  function buildAbsorbData(input) {
    var s = input || {};
    return { schema: 'pqvcs/absorb/v1', dry_run: Boolean(s.dry_run), noop: Boolean(s.noop), op_id: optVal(s.op_id), source_revision: s.source_revision || '', source_change_id: s.source_change_id || '', absorbed_hunk_count: Number(s.absorbed_hunk_count) || 0, skipped_hunk_count: Number(s.skipped_hunk_count) || 0, rewritten_count: Number(s.rewritten_count) || 0, absorbed_hunks: arrVal(s.absorbed_hunks), rewritten_revisions: arrVal(s.rewritten_revisions), skipped_hunks: arrVal(s.skipped_hunks), conflicts: arrVal(s.conflicts) };
  }
  function buildAbsorb(input, options) { return cliEnvelope('absorb', buildAbsorbData(input), options); }
  function buildRebaseData(input) {
    var s = input || {};
    return { schema: 'pqvcs/rebase/v1', dry_run: Boolean(s.dry_run), source_revision: s.source_revision || '', source_change_id: s.source_change_id || '', destination_revision: s.destination_revision || '', destination_change_id: s.destination_change_id || '', previous_parents: arrVal(s.previous_parents), planned_parents: arrVal(s.planned_parents), conflicts: arrVal(s.conflicts) };
  }
  function buildRebase(input, options) { return cliEnvelope('rebase', buildRebaseData(input), options); }

  function buildKeyListData(keys) { return { keys: Array.isArray(keys) ? keys : (keys && Array.isArray(keys.keys) ? keys.keys : []) }; }
  function buildKeyList(keys, options) { return cliEnvelope('key list', buildKeyListData(keys), options); }

  var PROVENANCE_ADVISORY_NOTE = "Git author fields and Git trailers are advisory claims until verified offline by 'ord verify' or 'ord proof verify'.";

  function provenanceTrustStatus(trusted, revoked, explicit) {
    return typeof explicit === 'string' && explicit.length > 0 ? explicit : (revoked ? 'revoked' : (trusted ? 'trusted' : 'untrusted'));
  }

  function normalizeProvenanceRevisions(revs, seed, label) {
    if (Array.isArray(revs)) {
      return revs.map(function (r, idx) {
        var it = r && typeof r === 'object' ? r : {}, revId = String(it.revision_id || (seed + '0000' + (idx + 1)));
        return { change_id_prefix: String(it.change_id_prefix || shortPrefix(it.change_id || ('chg' + seed + (idx + 1)), 8)), revision_prefix: String(it.revision_prefix || shortPrefix(revId, 8)), revision_id: revId, description: String(it.description || '') };
      });
    }
    var count = typeof revs === 'number' && revs > 0 ? Math.floor(revs) : 0, out = [];
    for (var i = 0; i < count; i += 1) {
      var seq = String(i + 1), revHex = String(seed || 'rev00000').slice(0, 8) + '0000000' + seq;
      out.push({ change_id_prefix: ('chg' + String(seed || '00000').slice(0, 4) + seq).slice(0, 8), revision_prefix: shortPrefix(revHex, 8), revision_id: revHex, description: label ? ('signed by ' + label + ' (#' + seq + ')') : ('revision #' + seq) });
    }
    return out;
  }

  function findProvenanceKey(keys, item) {
    if (!Array.isArray(keys) || !item) return null;
    for (var i = 0; i < keys.length; i += 1) {
      var k = keys[i];
      if (k && ((item.key_id && k.key_id === item.key_id) || (item.key_short && k.short_id === item.key_short) || (item.key_id_prefix && (k.short_id === item.key_id_prefix || (k.key_id && k.key_id.indexOf(item.key_id_prefix) === 0))) || (item.label && k.label === item.label))) return k;
    }
    return null;
  }

  function buildProvenanceData(input) {
    var src = input || {}, keys = Array.isArray(src.keys) ? src.keys : [], activeKey = null;
    for (var ki = 0; ki < keys.length; ki += 1) { if (keys[ki] && keys[ki].active_device) { activeKey = keys[ki]; break; } }
    var humanSigners = arrVal(src.human_signers).map(function (h) {
      var it = h || {}, m = findProvenanceKey(keys, it);
      var keyId = String(it.key_id || (m && m.key_id) || it.key_short || ''), pfx = String(it.key_id_prefix || it.key_short || shortPrefix(keyId, 12) || '');
      var label = it.label !== undefined ? it.label : (m ? optVal(m.label) : null);
      var revoked = it.revoked !== undefined ? Boolean(it.revoked) : Boolean(m && m.revoked);
      var trusted = it.trusted !== undefined ? Boolean(it.trusted) : (m ? Boolean(m.trusted) : !revoked);
      var revs = normalizeProvenanceRevisions(it.revisions, pfx || 'human000', label || pfx);
      return {
        key_id: keyId, key_id_prefix: pfx,
        is_local_device: it.is_local_device !== undefined ? Boolean(it.is_local_device) : Boolean(m && m.active_device),
        label: label, trusted: trusted, revoked: revoked,
        revocation_reason: it.revocation_reason !== undefined ? it.revocation_reason : (m ? optVal(m.revocation_reason) : null),
        trust_status: provenanceTrustStatus(trusted, revoked, it.trust_status),
        revision_count: typeof it.revision_count === 'number' ? it.revision_count : revs.length,
        changed_files: Array.isArray(it.changed_files) ? it.changed_files.map(String) : strArr(it.files), revisions: revs
      };
    });
    var agentRuns = arrVal(src.agent_runs).map(function (a) {
      var it = a || {}, runId = String(it.run_id || it.run_prefix || ''), runPfx = String(it.run_id_prefix || it.run_prefix || shortPrefix(runId, 8) || '');
      var agentKeyId = String(it.key_id || ('agent_' + (runPfx || '00000000'))), ds = it.delegator && typeof it.delegator === 'object' ? it.delegator : null;
      var dk = ds ? optVal(ds.key_id) : (activeKey ? optVal(activeKey.key_id) : null);
      var dRev = ds ? Boolean(ds.revoked) : Boolean(activeKey && activeKey.revoked);
      var dTr = ds && ds.trusted !== undefined ? Boolean(ds.trusted) : (activeKey ? Boolean(activeKey.trusted) : !dRev);
      var revs = normalizeProvenanceRevisions(it.revisions, runPfx || 'agent000', it.workload || runPfx);
      return {
        run_id: runId, run_id_prefix: runPfx, key_id: agentKeyId, key_id_prefix: String(it.key_id_prefix || shortPrefix(agentKeyId, 12) || ''),
        workload: optVal(it.workload),
        delegator: {
          key_id: dk, key_id_prefix: ds ? (ds.key_id_prefix !== undefined ? ds.key_id_prefix : shortPrefix(dk, 12)) : (activeKey ? optVal(activeKey.short_id || shortPrefix(activeKey.key_id, 12)) : null),
          label: ds ? optVal(ds.label) : (activeKey ? optVal(activeKey.label) : null), trusted: dTr, revoked: dRev,
          revocation_reason: ds ? optVal(ds.revocation_reason) : (activeKey ? optVal(activeKey.revocation_reason) : null),
          trust_status: provenanceTrustStatus(dTr, dRev, ds && ds.trust_status)
        },
        revision_count: typeof it.revision_count === 'number' ? it.revision_count : revs.length,
        changed_files: Array.isArray(it.changed_files) ? it.changed_files.map(String) : strArr(it.files), revisions: revs
      };
    });
    var hRevs = humanSigners.reduce(function (a, g) { return a + (Number(g.revision_count) || 0); }, 0);
    var aRevs = agentRuns.reduce(function (a, g) { return a + (Number(g.revision_count) || 0); }, 0);
    var tRevs = hRevs + aRevs, vs = src.verification && typeof src.verification === 'object' ? src.verification : {}, ss = src.summary && typeof src.summary === 'object' ? src.summary : {};
    return {
      revset: String(src.revset || 'main..@'),
      verification: {
        status: String(vs.status || 'verified'),
        operations: typeof vs.operations === 'number' ? vs.operations : tRevs,
        signers: typeof vs.signers === 'number' ? vs.signers : (humanSigners.length + agentRuns.length),
        objects: typeof vs.objects === 'number' ? vs.objects : (tRevs * 3),
        unknown_kind_objects: typeof vs.unknown_kind_objects === 'number' ? vs.unknown_kind_objects : 0,
        unrecovered_tail_bytes: typeof vs.unrecovered_tail_bytes === 'number' ? vs.unrecovered_tail_bytes : 0
      },
      warnings: strArr(src.warnings), advisory_note: String(src.advisory_note || PROVENANCE_ADVISORY_NOTE),
      summary: {
        total_revisions: typeof ss.total_revisions === 'number' ? ss.total_revisions : tRevs,
        human_revisions: typeof ss.human_revisions === 'number' ? ss.human_revisions : hRevs,
        agent_revisions: typeof ss.agent_revisions === 'number' ? ss.agent_revisions : aRevs,
        human_signers: typeof ss.human_signers === 'number' ? ss.human_signers : humanSigners.length,
        agent_runs: typeof ss.agent_runs === 'number' ? ss.agent_runs : agentRuns.length
      },
      human_signers: humanSigners, agent_runs: agentRuns
    };
  }
  function buildProvenance(input, options) { return cliEnvelope('provenance', buildProvenanceData(input), options); }

  function buildKeyTrustData(input) {
    var s = input || {};
    var installed = s.installed_in_repository !== undefined ? Boolean(s.installed_in_repository) : (s.in_repository !== undefined ? Boolean(s.in_repository) : true);
    return { key_id: String(s.key_id || ''), scope: String(s.scope || 'global'), trusted: true, label: optVal(s.label), installed_in_repository: installed };
  }
  function buildKeyTrust(input, options) { return cliEnvelope('key trust', buildKeyTrustData(input), options); }

  function buildKeyUntrustData(input) {
    var s = input || {};
    return { key_id: String(s.key_id || ''), scope: String(s.scope || 'global'), trusted: false };
  }
  function buildKeyUntrust(input, options) { return cliEnvelope('key untrust', buildKeyUntrustData(input), options); }

  function buildKeyRotateData(input) {
    var s = input || {};
    var installed = s.installed_in_repository !== undefined ? Boolean(s.installed_in_repository) : (s.in_repository !== undefined ? Boolean(s.in_repository) : true);
    return { key_id: String(s.key_id || ''), previous_key_id: optVal(s.previous_key_id), archive_entry: optVal(s.archive_entry), label: optVal(s.label), scope: optVal(s.scope), installed_in_repository: installed, key_store_dir: String(s.key_store_dir || '~/.config/ordinality/keys') };
  }
  function buildKeyRotate(input, options) { return cliEnvelope('key rotate', buildKeyRotateData(input), options); }

  function buildKeyRevokeData(input) {
    var s = input || {};
    return { key_id: String(s.key_id || ''), scope: String(s.scope || 'global'), revoked: s.revoked !== undefined ? Boolean(s.revoked) : true, reason: optVal(s.reason) };
  }
  function buildKeyRevoke(input, options) { return cliEnvelope('key revoke', buildKeyRevokeData(input), options); }

  function buildKeyLabelData(input) {
    var s = input || {};
    return { key_id: String(s.key_id || ''), label: String(s.label || ''), scope: String(s.scope || 'global') };
  }
  function buildKeyLabel(input, options) { return cliEnvelope('key label', buildKeyLabelData(input), options); }

  var H32_TEAM = '00112233445566778899aabbccddeeff', H32_REPO = '11223344556677889900aabbccddeeff';
  var H32_AUTH = 'aa11bb22cc33dd44ee55ff6677889900', H32_LOG = 'bb22cc33dd44ee55ff6677889900aa11';
  var H96_PREV = '7c4e91a20b8f34d65e12a9c0f8b7d6e5432109fedcba8765432109fedcba8765432109fedcba8765432109fedcba8765';
  var H96_PUB = '5f1e2d3c4b5a69788796a5b4c3d2e1f05f1e2d3c4b5a69788796a5b4c3d2e1f05f1e2d3c4b5a69788796a5b4c3d2e1f0';
  var H96_WIT = '9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d';
  var H96_POL = '3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f';
  var H96_DIG = 'a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90';
  var HOSTED_SYNC_HEALTH = { 'never-synced': true, synced: true, unavailable: true };
  function hostedHex(val, len, fb) {
    var clean = String(val || '').trim().replace(/^sha384:/i, '').toLowerCase().replace(/[^0-9a-f]/g, '');
    if (!clean) return fb;
    while (clean.length < len) clean += clean;
    return clean.slice(0, len);
  }
  function hostedKebabList(list, fb) {
    return Array.isArray(list) ? list.map(function (v) { return String(v || '').trim().toLowerCase().replace(/_/g, '-'); }).filter(Boolean) : fb.slice();
  }
  function hostedActivePolicy(src) {
    var ap = src && src.active_policy;
    return ap && typeof ap === 'object' ? { policy_id: hostedHex(ap.policy_id, 96, H96_POL), epoch: Number(ap.epoch) || 0, digest: hostedHex(ap.digest, 96, H96_DIG) } : null;
  }
  function hostedLastSync(val) {
    var k = String(val || '').trim().toLowerCase().replace(/_/g, '-');
    return HOSTED_SYNC_HEALTH[k] ? k : 'never-synced';
  }
  function hostedBaseStatus(src, syncOverride) {
    var s = src || {};
    return { enrolled: true, preview_digest: hostedHex(s.preview_digest, 96, H96_PREV), team: hostedHex(s.team, 32, H32_TEAM), repository: hostedHex(s.repository, 32, H32_REPO), sync_enabled: syncOverride !== undefined ? Boolean(syncOverride) : (s.sync_enabled !== undefined ? Boolean(s.sync_enabled) : true), active_policy: hostedActivePolicy(s), last_sync: hostedLastSync(s.last_sync) };
  }
  function hostedCredsFields(src) {
    var s = src || {}, expMs = typeof s.expires_at_ms === 'number' ? s.expires_at_ms : null;
    var expAt = expMs !== null ? (typeof s.expires_at === 'string' ? s.expires_at : new Date(expMs).toISOString()) : null;
    return { credentials_present: Boolean(s.credentials_present), identity: s.identity != null ? String(s.identity) : null, expires_at_ms: expMs, expires_at: expAt, expired: typeof s.expired === 'boolean' ? s.expired : null, credentials_error: s.credentials_error != null ? String(s.credentials_error) : null };
  }
  function buildHostedStatusData(input) {
    var s = input || {};
    if (s.enrolled === false) return Object.assign({ enrolled: false, next_step: 'run `ord hosted preview --help` to see preview options before enrolling' }, hostedCredsFields(s));
    return Object.assign(hostedBaseStatus(s), hostedCredsFields(s));
  }
  function buildHostedPreviewData(input) {
    var s = input || {}, ret = s.retention && typeof s.retention === 'object' ? s.retention : {}, dayMs = 86400000;
    var retMs = typeof ret.retention_ms === 'number' ? ret.retention_ms : (typeof s.retention_ms === 'number' ? s.retention_ms : (Number(s.retention_days) || 90) * dayMs);
    var expMs = typeof ret.cancellation_export_ms === 'number' ? ret.cancellation_export_ms : (typeof s.cancellation_export_ms === 'number' ? s.cancellation_export_ms : (Number(s.cancellation_export_days) || 30) * dayMs);
    return {
      schema: HOSTED_INNER_SCHEMAS['hosted preview'], preview_digest: hostedHex(s.preview_digest, 96, H96_PREV),
      team: hostedHex(s.team, 32, H32_TEAM), repository: hostedHex(s.repository, 32, H32_REPO),
      repository_format: typeof s.repository_format === 'number' ? s.repository_format : 1,
      hash_algorithm: String(s.hash_algorithm || 'sha384'), signature_profile: String(s.signature_profile || 'pqvcs-profile-default-v1'),
      authority_journal: hostedHex(s.authority_journal, 32, H32_AUTH), target_log: hostedHex(s.target_log, 32, H32_LOG),
      target: String(s.target || 'refs/heads/main'), trusted_policy_publisher: hostedHex(s.trusted_policy_publisher, 96, H96_PUB),
      requested_grants: hostedKebabList(s.requested_grants || s.grants, ['enrolled-reader', 'policy-publisher', 'evidence-writer']),
      transfer_choices: hostedKebabList(s.transfer_choices || s.transfers, ['policy-distribution', 'evidence-retention']),
      evidence_classes: hostedKebabList(s.evidence_classes || s.evidence, ['enrollment-metadata', 'policy-releases', 'accepted-proof-bytes']),
      retention: { retention_ms: retMs, cancellation_export_ms: expMs }, witness_roster_digest: hostedHex(s.witness_roster_digest, 96, H96_WIT)
    };
  }
  function buildHostedPolicyImportData(input) {
    var s = input || {}, dry = Boolean(s.dry_run);
    var preview = typeof s.rule_preview === 'string' ? s.rule_preview : (Array.isArray(s.rule_deltas) ? s.rule_deltas.join('; ') : 'no rule changes');
    return { schema: HOSTED_INNER_SCHEMAS['hosted policy-import'], activated: dry ? false : (s.activated !== undefined ? Boolean(s.activated) : true), dry_run: dry, policy_id: hostedHex(s.policy_id, 96, H96_POL), epoch: typeof s.epoch === 'number' ? s.epoch : (Number(s.version) || 1), digest: hostedHex(s.digest, 96, H96_DIG), rule_preview: preview };
  }
  function buildHostedPolicyPullData(input) { return buildHostedPolicyImportData(input); }
  function buildHostedLoginData(input) {
    var s = input || {};
    return { schema: HOSTED_INNER_SCHEMAS['hosted login'], identity: String(s.identity || 'operator@team.local'), subject: String(s.subject || 'oidc:operator@team.local'), expires_at_ms: typeof s.expires_at_ms === 'number' ? s.expires_at_ms : 1798300800000, credentials_path: String(s.credentials_path || '.ord/hosted-credentials.conf'), exchange_endpoint: String(s.exchange_endpoint || 'https://appliance.local:8448/v1/oidc/exchange') };
  }
  function buildHostedProofPushData(input) {
    var s = input || {};
    return { schema: HOSTED_INNER_SCHEMAS['hosted proof-push'], outcome: String(s.outcome || 'host-accepted'), proof_name: String(s.proof_name || 'change.ocp'), proof_id: hostedHex(s.proof_id, 96, H96_DIG), receipt_digest: hostedHex(s.receipt_digest, 96, H96_WIT) };
  }
  function buildHostedSyncStatusData(input) {
    var s = input || {}, loc = typeof s.local_policy_epoch === 'number' ? s.local_policy_epoch : null, rem = typeof s.remote_policy_epoch === 'number' ? s.remote_policy_epoch : null;
    var ps = typeof s.policy_sync === 'string' ? s.policy_sync : (loc !== null && rem !== null ? (loc === rem ? 'in-sync' : 'update-available') : (rem !== null ? 'update-available' : (loc !== null ? 'local-only' : 'no-policy-published')));
    return { schema: HOSTED_INNER_SCHEMAS['hosted sync-status'], sync_enabled: s.sync_enabled !== undefined ? Boolean(s.sync_enabled) : true, remote_reachable: s.remote_reachable !== undefined ? Boolean(s.remote_reachable) : true, remote_outcome: String(s.remote_outcome || 'host-accepted'), policy_sync: ps, local_policy_epoch: loc, remote_policy_epoch: rem };
  }
  function buildHostedEnableSyncData(input) { return hostedBaseStatus(input, true); }
  function buildHostedDisableSyncData(input) { return hostedBaseStatus(input, false); }
  function buildHostedEnrollData(input) { var s = input || {}; return Object.assign(hostedBaseStatus(s, s.sync_enabled !== undefined ? s.sync_enabled : true), { outcome: String(s.outcome || 'pinned') }); }
  function buildHostedUnenrollData(input) {
    var s = input || {};
    return { enrolled: false, preview_digest: hostedHex(s.preview_digest, 96, H96_PREV), team: hostedHex(s.team, 32, H32_TEAM), repository: hostedHex(s.repository, 32, H32_REPO), sync_enabled: false, removed_credentials: Boolean(s.removed_credentials), removed_transport_profile: Boolean(s.removed_transport_profile) };
  }
  function buildHostedTrustPublisherData(input) { var s = input || {}; return { key_id: hostedHex(s.key_id, 96, H96_PUB), installed: s.installed !== undefined ? Boolean(s.installed) : true }; }
  function buildHostedLogoutData(input) { var s = input || {}; return { logged_out: true, removed_credentials: Boolean(s.removed_credentials), cleared_transport_credentials_path: Boolean(s.cleared_transport_credentials_path) }; }
  var HOSTED_DATA_BUILDERS = { status: buildHostedStatusData, preview: buildHostedPreviewData, 'policy-import': buildHostedPolicyImportData, 'policy-pull': buildHostedPolicyPullData, login: buildHostedLoginData, 'proof-push': buildHostedProofPushData, 'sync-status': buildHostedSyncStatusData, 'enable-sync': buildHostedEnableSyncData, 'disable-sync': buildHostedDisableSyncData, enroll: buildHostedEnrollData, unenroll: buildHostedUnenrollData, 'trust-publisher': buildHostedTrustPublisherData, logout: buildHostedLogoutData };
  function buildHostedData(subcommand, input) {
    var sub = String(subcommand || 'status').trim().toLowerCase();
    return (HOSTED_DATA_BUILDERS[sub] || buildHostedStatusData)(input);
  }
  function buildHosted(subcommand, input, options) {
    var sub = String(subcommand || 'status').trim().toLowerCase();
    var cmd = 'hosted ' + sub;
    return cliEnvelope(cmd, supportsJson(cmd) ? buildHostedData(sub, input) : null, options);
  }

  function buildWcDiffFields(src) {
    var changes = arrVal(src.working_copy_changes).map(function (c) { return { action: String((c && c.action) || 'revert'), path: String((c && c.path) || '') }; });
    var sum = src.working_copy_summary || {}, counts = { revert: 0, remove: 0, restore: 0 };
    changes.forEach(function (c) { if (c.action in counts) counts[c.action] += 1; });
    return {
      working_copy_changes: changes,
      working_copy_summary: {
        total: typeof sum.total === 'number' ? sum.total : changes.length,
        revert: typeof sum.revert === 'number' ? sum.revert : counts.revert,
        remove: typeof sum.remove === 'number' ? sum.remove : counts.remove,
        restore: typeof sum.restore === 'number' ? sum.restore : counts.restore
      }
    };
  }
  function buildAgentCompareData(input) {
    var src = input || {}, ba = src.base_alignment || {}, ov = src.overlap || {};
    var runs = arrVal(src.runs).map(function (r) {
      var item = r || {}, runId = String(item.run_id || ''), pfx = shortPrefix(runId, 8) || 'run';
      var cps = arrVal(item.checkpoints).map(function (cp, i) {
        var c = cp || {};
        return { name: String(c.name || c.id || ('cp_' + (i + 1))), message: c.message !== undefined ? c.message : optVal(c.label), created_at: String(c.created_at || item.started_at || '2026-12-23T14:15:00Z'), op_id: String(c.op_id || ('op_' + pfx + '_cp_' + (i + 1))), view_id: String(c.view_id || ('view_' + pfx + '_cp_' + (i + 1))) };
      });
      var files = arrVal(item.files);
      var paths = Array.isArray(item.changed_paths) ? item.changed_paths.map(String) : files.map(function (f) { return String((f && f.path) || ''); });
      var added = typeof item.added_lines === 'number' ? item.added_lines : files.reduce(function (a, f) { return a + (Number(f && f.added) || 0); }, 0);
      var removed = typeof item.removed_lines === 'number' ? item.removed_lines : files.reduce(function (a, f) { return a + (Number(f && f.removed) || 0); }, 0);
      return {
        run_id: runId, workload: optVal(item.workload), status: String(item.status || 'ended'),
        started_at: String(item.started_at || '2026-12-23T14:00:00Z'), ended_at: optVal(item.ended_at),
        start_op: String(item.start_op || ('op_' + pfx + '_start')), end_op: item.end_op !== undefined ? item.end_op : ('op_' + pfx + '_end'),
        operations: typeof item.operations === 'number' ? item.operations : (Number(item.ops) || 0),
        undone: Boolean(item.undone), duration_secs: optVal(item.duration_secs),
        description: item.description !== undefined ? item.description : optVal(item.message),
        command: Array.isArray(item.command) ? item.command.map(String) : null, exit_code: optVal(item.exit_code),
        timed_out: Boolean(item.timed_out), timeout_ms: optVal(item.timeout_ms), discarded: Boolean(item.discarded),
        workspace: String(item.workspace || ('agent-' + pfx)), scope: strArr(item.scope), deny_paths: strArr(item.deny_paths),
        base_view_id: String(item.base_view_id || 'view_base_main_0001'), base_tree: String(item.base_tree || 'sha384:4a91e0c8f2a1d3b0917e44c2'),
        output_view_id: String(item.output_view_id || ('view_' + pfx + '_out')), output_tree: String(item.output_tree || ('sha384:' + pfx + '0000000000000000')),
        checkpoint_count: typeof item.checkpoint_count === 'number' ? item.checkpoint_count : cps.length, checkpoints: cps,
        changed_file_count: typeof item.changed_file_count === 'number' ? item.changed_file_count : paths.length,
        added_lines: added, removed_lines: removed, binary_files: Number(item.binary_files) || 0, changed_paths: paths
      };
    });
    var bases = (Array.isArray(ba.bases) ? ba.bases : runs).map(function (b) { return { run_id: String(b.run_id || ''), workspace: String(b.workspace || ''), base_view_id: String(b.base_view_id || ''), base_tree: String(b.base_tree || '') }; });
    var out = {
      runs: runs,
      base_alignment: { aligned: ba.aligned !== undefined ? Boolean(ba.aligned) : bases.every(function (b) { return b.base_tree === (bases[0] && bases[0].base_tree); }), same_base_view: ba.same_base_view !== undefined ? Boolean(ba.same_base_view) : bases.every(function (b) { return b.base_view_id === (bases[0] && bases[0].base_view_id); }), bases: bases },
      overlap: {
        shared_paths: arrVal(ov.shared_paths).map(function (s) { return { path: String(s.path || ''), runs: strArr(s.runs), outputs_match: Boolean(s.outputs_match) }; }),
        unique_paths: arrVal(ov.unique_paths).map(function (u) { return { run_id: String(u.run_id || ''), paths: strArr(u.paths) }; })
      }
    };
    if (Array.isArray(src.comparisons)) {
      out.comparisons = src.comparisons.map(function (p) {
        var pair = p || {}, sum = pair.summary || {};
        var files = arrVal(pair.files).map(function (f) {
          var e = { path: String((f && f.path) || ''), change: String((f && f.change) || 'modified'), before_kind: f && f.before_kind !== undefined ? f.before_kind : 'file', after_kind: f && f.after_kind !== undefined ? f.after_kind : 'file', binary: Boolean(f && f.binary), insertions: f && f.insertions !== undefined ? f.insertions : 0, deletions: f && f.deletions !== undefined ? f.deletions : 0 };
          if (f && f.old_path != null) e.old_path = String(f.old_path);
          if (f && typeof f.similarity === 'number') e.similarity = f.similarity;
          if (f && 'patch' in f) e.patch = optVal(f.patch);
          return e;
        });
        return {
          left_run_id: String(pair.left_run_id || ''), right_run_id: String(pair.right_run_id || ''), files: files,
          summary: { files: typeof sum.files === 'number' ? sum.files : files.length, insertions: typeof sum.insertions === 'number' ? sum.insertions : files.reduce(function (a, f) { return a + (Number(f.insertions) || 0); }, 0), deletions: typeof sum.deletions === 'number' ? sum.deletions : files.reduce(function (a, f) { return a + (Number(f.deletions) || 0); }, 0) }
        };
      });
    }
    return out;
  }
  function buildAgentCompare(input, options) { return cliEnvelope('agent compare', buildAgentCompareData(input), options); }
  function buildAgentPromoteData(input) {
    var src = input || {}, dryRun = Boolean(src.dry_run), runId = String(src.run_id || ''), pfx = shortPrefix(runId, 8) || 'run';
    var wsName = String(src.workspace || ('agent-' + pfx)), targetOp = String(src.target_op_id || ('op_' + pfx + '_end')), viewId = String(src.view_id || ('view_' + pfx + '_out'));
    var discarded = strArr(src.discarded_runs), keepWs = Boolean(src.keep_workspaces), rawWs = arrVal(src.removed_workspaces);
    if (dryRun) {
      var wc = buildWcDiffFields(src);
      return {
        dry_run: true, run_id: runId, workspace: wsName, target_op_id: targetOp, view_id: viewId, save: Boolean(src.save),
        discarded_runs: discarded, keep_workspaces: keepWs,
        removed_workspaces: rawWs.map(function (w) { var it = typeof w === 'string' ? { name: w } : (w || {}); return { name: String(it.name || ''), path: optVal(it.path) }; }),
        working_copy_changes: wc.working_copy_changes, working_copy_summary: wc.working_copy_summary
      };
    }
    return {
      dry_run: false, run_id: runId, workspace: wsName, op_id: String(src.op_id || ('op_promote_' + pfx)), target_op_id: targetOp, view_id: viewId,
      save_op_id: optVal(src.save_op_id), discarded_runs: discarded, keep_workspaces: keepWs,
      removed_workspaces: rawWs.map(function (w, i) { var it = typeof w === 'string' ? { name: w } : (w || {}); return { name: String(it.name || ''), path: optVal(it.path), removed_directory: it.removed_directory !== undefined ? Boolean(it.removed_directory) : true, git_worktree_removed: Boolean(it.git_worktree_removed), op_id: String(it.op_id || ('op_rm_ws_' + (i + 1))) }; }),
      checkout: buildCheckout(src.checkout)
    };
  }
  function buildAgentPromote(input, options) { return cliEnvelope('agent promote', buildAgentPromoteData(input), options); }
  function buildMergeData(input) {
    var src = input || {}, dryRun = Boolean(src.dry_run), upToDate = Boolean(src.up_to_date), autoResolved = strArr(src.auto_resolved), rawConflicts = arrVal(src.conflicts);
    if (dryRun) {
      if (upToDate) return { schema: 'pqvcs/merge/v1', dry_run: true, up_to_date: true, conflicts: [], auto_resolved: [] };
      var wc = buildWcDiffFields(src);
      return { schema: 'pqvcs/merge/v1', dry_run: true, up_to_date: false, summary: String(src.summary || '').replace(/\s+$/, ''), conflicts: rawConflicts.map(function (c) { return { revision: String((c && c.revision) || ''), paths: strArr(c && c.paths) }; }), auto_resolved: autoResolved, working_copy_changes: wc.working_copy_changes, working_copy_summary: wc.working_copy_summary };
    }
    var wcRev = String(src.working_copy || 'ord-change-4092');
    return {
      schema: 'pqvcs/merge/v1', dry_run: false, up_to_date: upToDate, op_id: String(src.op_id || 'op_merge_wave'),
      working_copy: wcRev, summary: String(src.summary || '').replace(/\s+$/, ''),
      created_revisions: Array.isArray(src.created_revisions) ? src.created_revisions.map(String) : [wcRev],
      conflicts: rawConflicts.map(function (c) { var it = c || {}; return { revision: String(it.revision || ''), is_working_copy: it.is_working_copy !== undefined ? Boolean(it.is_working_copy) : String(it.revision || '') === wcRev, paths: strArr(it.paths) }; }),
      auto_resolved: autoResolved
    };
  }
  function buildMerge(input, options) { return cliEnvelope('merge', buildMergeData(input), options); }

  function buildUndoData(input) {
    var s = input || {}, base = { schema: 'pqvcs/undo/v1', mode: String(s.mode || 'op'), dry_run: Boolean(s.dry_run), target_op_id: optVal(s.target_op_id), target_op_type: String(s.target_op_type || 'save') };
    if (base.dry_run) return Object.assign(base, buildWcDiffFields(s));
    return Object.assign(base, { op_id: String(s.op_id || 'op_undo_01'), working_copy: String(s.working_copy || 'ord-change-4091'), checkout: buildCheckout(s.checkout) });
  }
  function buildUndo(input, options) { return cliEnvelope('undo', buildUndoData(input), options); }

  function buildLogData(input) {
    var s = input || {};
    if (s.mode === 'revisions') return { schema: 'pqvcs/log/v1', mode: 'revisions', revisions: arrVal(s.revisions) };
    return {
      schema: 'pqvcs/log/v1', mode: 'operations',
      operations: arrVal(s.operations).map(function (o, i) {
        var it = o || {};
        return { op_id: String(it.op_id || ('op_' + (i + 1))), position: typeof it.position === 'number' ? it.position : i, time: Number(it.time) || 0, timestamp: String(it.timestamp || ''), op_type: String(it.op_type || 'save'), signer: String(it.signer || ''), signer_key_id: String(it.signer_key_id || ''), agent_run: optVal(it.agent_run), workload: optVal(it.workload), input_view: optVal(it.input_view), output_view: String(it.output_view || ''), second_input: optVal(it.second_input), created: strArr(it.created), undone: Boolean(it.undone) };
      })
    };
  }
  function buildLog(input, options) { return cliEnvelope('log', buildLogData(input), options); }
  /* @cli-envelope-builders-end */

  var api = {
    SCHEMA: SCHEMA, HOSTED_INNER_SCHEMAS: HOSTED_INNER_SCHEMAS, UNSUPPORTED_JSON_COMMANDS: UNSUPPORTED_JSON_COMMANDS,
    supportsJson: supportsJson, cliEnvelope: cliEnvelope, cliErrorEnvelope: cliErrorEnvelope, prettyEnvelope: prettyEnvelope,
    buildStatusData: buildStatusData, buildStatus: buildStatus,
    /* @cli-envelope-builders-exports-start */
    buildProofShowData: buildProofShowData, buildProofShow: buildProofShow,
    buildProofVerifyData: buildProofVerifyData, buildProofVerify: buildProofVerify,
    buildProofCreateData: buildProofCreateData, buildProofCreate: buildProofCreate,
    buildRehearsePairsData: buildRehearsePairsData, buildRehearsePairs: buildRehearsePairs,
    buildRehearsePlanData: buildRehearsePlanData, buildRehearsePlan: buildRehearsePlan,
    buildRehearsePrData: buildRehearsePrData, buildRehearsePr: buildRehearsePr,
    buildPrListData: buildPrListData, buildPrViewData: buildPrViewData, buildPrChecksData: buildPrChecksData,
    buildPrMergeData: buildPrMergeData, buildPrCheckoutData: buildPrCheckoutData, buildPrData: buildPrData, buildPr: buildPr,
    buildDoctorData: buildDoctorData, buildDoctor: buildDoctor,
    buildVerifyData: buildVerifyData, buildVerify: buildVerify,
    buildWhoData: buildWhoData, buildWho: buildWho,
    buildVersionData: buildVersionData, buildVersion: buildVersion,
    buildInitData: buildInitData, buildInit: buildInit,
    buildGitColocateData: buildGitColocateData, buildGitColocate: buildGitColocate,
    buildGitMappingData: buildGitMappingData, buildGitMapping: buildGitMapping,
    buildSparseData: buildSparseData, buildSparse: buildSparse,
    buildBisectStatusData: buildBisectStatusData, buildBisectStatus: buildBisectStatus,
    buildAbsorbData: buildAbsorbData, buildAbsorb: buildAbsorb,
    buildRebaseData: buildRebaseData, buildRebase: buildRebase,
    buildKeyListData: buildKeyListData, buildKeyList: buildKeyList,
    buildProvenanceData: buildProvenanceData, buildProvenance: buildProvenance,
    buildKeyTrustData: buildKeyTrustData, buildKeyTrust: buildKeyTrust,
    buildKeyUntrustData: buildKeyUntrustData, buildKeyUntrust: buildKeyUntrust,
    buildKeyRotateData: buildKeyRotateData, buildKeyRotate: buildKeyRotate,
    buildKeyRevokeData: buildKeyRevokeData, buildKeyRevoke: buildKeyRevoke,
    buildKeyLabelData: buildKeyLabelData, buildKeyLabel: buildKeyLabel,
    buildHostedData: buildHostedData, buildHosted: buildHosted,
    buildHostedStatusData: buildHostedStatusData, buildHostedPreviewData: buildHostedPreviewData,
    buildHostedPolicyImportData: buildHostedPolicyImportData, buildHostedPolicyPullData: buildHostedPolicyPullData,
    buildHostedLoginData: buildHostedLoginData, buildHostedProofPushData: buildHostedProofPushData,
    buildHostedSyncStatusData: buildHostedSyncStatusData, buildHostedEnableSyncData: buildHostedEnableSyncData,
    buildHostedDisableSyncData: buildHostedDisableSyncData, buildHostedEnrollData: buildHostedEnrollData,
    buildHostedUnenrollData: buildHostedUnenrollData, buildHostedTrustPublisherData: buildHostedTrustPublisherData,
    buildHostedLogoutData: buildHostedLogoutData,
    buildAgentCompareData: buildAgentCompareData, buildAgentCompare: buildAgentCompare,
    buildAgentPromoteData: buildAgentPromoteData, buildAgentPromote: buildAgentPromote,
    buildMergeData: buildMergeData, buildMerge: buildMerge,
    buildUndoData: buildUndoData, buildUndo: buildUndo,
    buildLogData: buildLogData, buildLog: buildLog
    /* @cli-envelope-builders-exports-end */
  };

  if (typeof module !== 'undefined' && module.exports) {
    module.exports = api;
  }
  if (root) {
    root.OrdCliEnvelope = api;
  }
})(typeof window !== 'undefined' ? window : globalThis);
