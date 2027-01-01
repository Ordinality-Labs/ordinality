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
    'split -p': true,
    'split --patch': true,
    completions: true,
    'git lfs': true,
    'git submodule': true
  };

  var HOSTED_INNER_SCHEMAS = {
    'hosted preview': 'ordinality.hosted-enrollment-preview.v1',
    'hosted policy-import': 'ordinality.hosted-policy-import.v1',
    'hosted login': 'ordinality.hosted-login.v1',
    'hosted policy-pull': 'ordinality.hosted-policy-pull.v1',
    'hosted proof-push': 'ordinality.hosted-proof-push.v1',
    'hosted sync-status': 'ordinality.hosted-sync-status.v1'
  };

  function normalizeCommand(command) {
    return String(command || '')
      .trim()
      .replace(/^\$\s*/, '')
      .replace(/^ord\s+/, '')
      .replace(/\s+/g, ' ');
  }

  function supportsJson(command) {
    var cmd = normalizeCommand(command);
    if (!cmd) return false;
    if (UNSUPPORTED_JSON_COMMANDS[cmd]) return false;
    return true;
  }

  function serialize(obj, options) {
    var pretty = options && (options === true || options.pretty);
    return pretty ? JSON.stringify(obj, null, 2) : JSON.stringify(obj);
  }

  function cliErrorEnvelope(command, kind, message, hint, options) {
    var cmd = normalizeCommand(command) || String(command || '');
    var errObj = { kind: String(kind || 'cli_error'), message: String(message || 'command failed') };
    if (typeof hint === 'string' && hint.length > 0) errObj.hint = hint;
    return serialize({ schema: SCHEMA, command: cmd, ok: false, error: errObj }, options);
  }

  function cliEnvelope(command, data, options) {
    var cmd = normalizeCommand(command);
    if (!supportsJson(cmd)) {
      var label = cmd || String(command || '');
      return cliErrorEnvelope(
        label,
        'json_unsupported',
        "'ord " + label + "' does not support --json output",
        "Run 'ord " + label + "' without --json for human-readable output.",
        options
      );
    }
    return serialize({ schema: SCHEMA, command: cmd, ok: true, data: data === undefined ? null : data }, options);
  }

  function prettyEnvelope(raw) {
    if (!raw) return '';
    try {
      return JSON.stringify(JSON.parse(raw), null, 2);
    } catch (_err) {
      return String(raw);
    }
  }

  function shortPrefix(value, len) {
    if (value === null || value === undefined) return null;
    var s = String(value);
    return s.length <= len ? s : s.slice(0, len);
  }
  function arrVal(v) { return Array.isArray(v) ? v : []; }
  function strArr(v) { return Array.isArray(v) ? v.map(String) : []; }
  function optVal(v) { return v !== undefined ? v : null; }
  function buildCheckout(c) {
    var o = c || {};
    return { written: Number(o.written) || 0, removed: Number(o.removed) || 0, rescued: Number(o.rescued) || 0, unmaterialized: Number(o.unmaterialized) || 0, pending: Number(o.pending) || 0 };
  }

  /* ── Typed Builders matching Rust CLI serializers ───────────────────────── */

  function buildStatusData(input) {
    var src = input || {};
    var wc = String(src.working_copy || 'ord-change-4091');
    var parent = optVal(src.parent);
    var changes = arrVal(src.changes).map(function (c) {
      var item = { path: String(c.path || ''), kind: String(c.kind || 'modified') };
      if (item.kind === 'modified') item.line_endings = c.line_endings || 'none';
      return item;
    });
    var conflicts = arrVal(src.conflicts).map(function (c) {
      return { path: String(c.path || ''), kind: String(c.kind || 'content'), origin: optVal(c.origin), current: String(c.current || 'file'), base: String(c.base || 'file'), other: String(c.other || 'file') };
    });
    var git = src.git === null
      ? null
      : src.git || {
          status: 'active',
          head: { state: 'attached', branch: String(src.branch || 'main'), oid: src.head_oid || '8f2a9c41e0b74d3a1c92f8015a3b6e2d9041c7f2', oid_prefix: shortPrefix(src.head_oid || '8f2a9c41e0b74d3a1c92f8015a3b6e2d9041c7f2', 12) },
          parked_branches: arrVal(src.parked_branches), pending_index: Boolean(src.pending_index),
          operation: optVal(src.operation), sparse_paths: arrVal(src.sparse_paths)
        };
    return {
      working_copy: wc, working_copy_prefix: src.working_copy_prefix || shortPrefix(wc, 12),
      parent: parent, parent_prefix: src.parent_prefix !== undefined ? src.parent_prefix : shortPrefix(parent, 12),
      changes: changes, conflicts: conflicts, unmaterialized_paths: arrVal(src.unmaterialized_paths),
      pending_paths: arrVal(src.pending_paths), too_large: arrVal(src.too_large), rescues: arrVal(src.rescues),
      portability_warnings: arrVal(src.portability_warnings), git: git, bisect: optVal(src.bisect),
      rebase: optVal(src.rebase), warnings: arrVal(src.warnings)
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
      ids: {
        bundle_id: idsSrc.bundle_id || src.bundle_id || null,
        proof_digest: idsSrc.proof_digest || src.proof_digest || 'sha384:4c8b19f2e10a77d4910e22b38c1a5f90',
        repository_id: idsSrc.repository_id || src.repository_id || '9a40f1c8e2b74d3a1c92f8015a3b6e2d',
        change_id: idsSrc.change_id || src.change_id || null,
        proposal_digest: idsSrc.proposal_digest || src.proposal_digest || null,
        warrant_id: idsSrc.warrant_id !== undefined ? idsSrc.warrant_id : (src.warrant_id || null)
      },
      evidence_statuses: evStatuses,
      producer_status_claim: src.producer_status_claim || 'accepted',
      warrant_scope: { present: src.warrant_present !== undefined ? Boolean(src.warrant_present) : true, paths: paths },
      publication: {
        kind: pubSrc.kind || 'git_colocated', target_ref: pubSrc.target_ref || 'refs/heads/main',
        before_git_head: pubSrc.before_git_head || null, after_git_commit: pubSrc.after_git_commit || null,
        git_tree: pubSrc.git_tree || null, ordinal_head: pubSrc.ordinal_head || null,
        mapping_record: pubSrc.mapping_record || null, receipt: pubSrc.receipt || null,
        reread: pubSrc.reread !== undefined ? Boolean(pubSrc.reread) : true,
        producer_status: pubSrc.producer_status || 'published'
      },
      first_refusal: src.first_refusal || null
    };
  }

  function buildProofShow(input, options) { return cliEnvelope('proof show', buildProofShowData(input), options); }

  var PROOF_VERIFY_CONTRACT = 'pqvcs/read-only-verifier-contract/v1';
  var EVIDENCE_CATEGORIES = ['repository', 'proposal', 'policy', 'warrant', 'authorization', 'integration', 'durability', 'publication'];
  var PROOF_BUDGET_DEFAULTS = {
    max_bytes: 268435456, max_framed_items: 65536, max_paths: 4096,
    max_objects: 4096, max_path_bytes: 4096, max_path_segment_bytes: 255,
    max_nesting: 32, max_proof_path_nodes: 64, max_proof_work: 65536
  };

  function buildProofResourceBudget(override) {
    var b = override && typeof override === 'object' ? override : {};
    var out = {};
    Object.keys(PROOF_BUDGET_DEFAULTS).forEach(function (k) {
      out[k] = typeof b[k] === 'number' ? b[k] : PROOF_BUDGET_DEFAULTS[k];
    });
    return out;
  }

  function buildProofInput(src) {
    var inp = src.input && typeof src.input === 'object' ? src.input : {};
    var isV2 = src.version === 'v2' || inp.format === 'pqvcs/change-proof/v2';
    return {
      format: typeof inp.format === 'string' ? inp.format : (isV2 ? 'pqvcs/change-proof/v2' : 'pqvcs/change-proof/v1'),
      canonical: inp.canonical !== undefined ? Boolean(inp.canonical) : true,
      digest_basis: typeof inp.digest_basis === 'string' ? inp.digest_basis : (isV2 ? 'pqvcs/change-proof/envelope-digest/v2' : 'pqvcs/change-proof/envelope-transport-digest/v1')
    };
  }

  function refusalEvidenceStatuses(field) {
    var f = String(field || '');
    if (f.indexOf('header.') === 0 || f.indexOf('envelope.') === 0) return EVIDENCE_CATEGORIES.map(function () { return 'not_checked'; });
    if (f.indexOf('capsule.') === 0 || f.indexOf('result.') === 0) return EVIDENCE_CATEGORIES.map(function () { return 'verified'; });
    var idx = EVIDENCE_CATEGORIES.findIndex(function (cat) { return f.indexOf(cat + '.') === 0; });
    return EVIDENCE_CATEGORIES.map(function (_cat, i) { return idx === -1 ? 'not_checked' : (i < idx ? 'verified' : (i === idx ? 'refused' : 'not_checked')); });
  }

  function buildProofEvidence(override, defaultStatuses) {
    var evSrc = override && typeof override === 'object' ? override : {};
    var out = {};
    EVIDENCE_CATEGORIES.forEach(function (cat, i) {
      var val = evSrc[cat];
      var status = (val && typeof val === 'object' && typeof val.status === 'string') ? val.status : (typeof val === 'string' ? val : defaultStatuses[i]);
      out[cat] = { status: status };
    });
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

  function computeRehearseTotals(candidates, pairs) {
    var cleanDisjoint = 0;
    var cleanOverlap = 0;
    var conflict = 0;
    var error = 0;
    (pairs || []).forEach(function (pair) {
      if (pair.class === 'clean-disjoint' || pair.class === 'clean_disjoint') cleanDisjoint += 1;
      else if (pair.class === 'clean-overlap' || pair.class === 'clean_overlap') cleanOverlap += 1;
      else if (pair.class === 'conflict') conflict += 1;
      else if (pair.class === 'error') error += 1;
    });
    return {
      candidates: (candidates || []).length,
      pairs: (pairs || []).length,
      clean_disjoint: cleanDisjoint,
      clean_overlap: cleanOverlap,
      conflict: conflict,
      error: error
    };
  }

  function buildRehearsePairsData(input) {
    var src = input || {};
    var baseSrc = src.base || {};
    var candidates = Array.isArray(src.candidates) ? src.candidates : [];
    var pairs = Array.isArray(src.pairs) ? src.pairs : [];
    var capBytes = typeof src.overlay_cap_bytes === 'number'
      ? src.overlay_cap_bytes
      : Math.round((Number(src.overlay_cap_mib) || 64) * MIB_BYTES);
    return {
      schema: 'pqvcs/rehearsal/v1',
      stage: 'pairs',
      base: {
        head: String(baseSrc.head || 'sha384:0123456789abcdef'),
        tree: String(baseSrc.tree || 'sha384:fedcba9876543210')
      },
      complete: src.complete !== undefined ? Boolean(src.complete) : true,
      incomplete_reason: src.incomplete_reason !== undefined ? src.incomplete_reason : null,
      overlay_cap_bytes: capBytes,
      candidates: candidates,
      pairs: pairs,
      totals: src.totals || computeRehearseTotals(candidates, pairs)
    };
  }

  function buildRehearsePairs(input, options) { return cliEnvelope('rehearse pairs', buildRehearsePairsData(input), options); }

  function buildRehearsePlanData(input) {
    var src = input || {}, pairsData = buildRehearsePairsData(src);
    pairsData.stage = 'plan';
    if (Array.isArray(src.waves)) pairsData.waves = src.waves;
    else if (Array.isArray(src.steps)) pairsData.waves = src.steps;
    return pairsData;
  }

  function buildRehearsePlan(input, options) { return cliEnvelope('rehearse plan', buildRehearsePlanData(input), options); }
  function buildRehearsePr(data, options) { return cliEnvelope('rehearse pr', data || {}, options); }
  function buildPr(subcommand, data, options) { return cliEnvelope('pr ' + String(subcommand || 'list').trim(), data || {}, options); }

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

  function buildVerifyData(input) {
    var src = input || {};
    return { operations: Number(src.operations) || 0, signers: Array.isArray(src.signers) ? src.signers : [] };
  }
  function buildVerify(input, options) { return cliEnvelope('verify', buildVerifyData(input), options); }

  function buildWhoData(input) {
    var src = input || {};
    return {
      schema: 'pqvcs/who/v1', mode: src.mode || 'key',
      key_id: src.key_id !== undefined ? src.key_id : '7f05f2e8812c4a91d0e8f3b2',
      label: src.label !== undefined ? src.label : 'dan@local-workstation',
      profile: src.profile || 'default', algorithm: src.algorithm || 'id-MLDSA87-ECDSA-P384-SHA512',
      key_store: src.key_store || 'local-keyring',
      agent_run_id: src.agent_run_id !== undefined ? src.agent_run_id : null
    };
  }
  function buildWho(input, options) { return cliEnvelope('who', buildWhoData(input), options); }

  function buildVersionData(input) {
    var src = input || {};
    return { product: 'Ordinality', binary: 'ord', version: src.version || '0.1.0-preview', package: 'pqvcs-cli', commit: src.commit || 'local-preview' };
  }
  function buildVersion(input, options) { return cliEnvelope('version', buildVersionData(input), options); }

  function buildInitData(input) {
    var src = input || {};
    return {
      schema: 'pqvcs/init/v1', root: src.root || '.', op_id: src.op_id || 'op_0001_init',
      colocated: src.colocated !== undefined ? Boolean(src.colocated) : true,
      git_colocation: src.git_colocation || 'active', signing_profile: src.signing_profile || 'strict',
      hash: src.hash || 'sha384', device_key_id: src.device_key_id || '7f05f2e8812c4a91d0e8f3b2',
      tracked_files: Number(src.tracked_files) || 0
    };
  }
  function buildInit(input, options) { return cliEnvelope('init', buildInitData(input), options); }

  function buildGitColocateData(input) {
    var src = input || {};
    return { schema: 'pqvcs/git-colocate/v1', already_colocated: Boolean(src.already_colocated), colocated: src.colocated !== undefined ? Boolean(src.colocated) : true };
  }
  function buildGitColocate(input, options) { return cliEnvelope('git colocate', buildGitColocateData(input), options); }

  function buildGitMappingData(input) {
    var src = input || {};
    var out = { entries: Array.isArray(src.entries) ? src.entries.map(function (e) { return { git: String(e.git || ''), revision: String(e.revision || '') }; }) : [] };
    if (Array.isArray(src.warnings) && src.warnings.length > 0) out.warnings = src.warnings;
    return out;
  }
  function buildGitMapping(input, options) { return cliEnvelope('git mapping', buildGitMappingData(input), options); }

  function buildSparseData(input) {
    var src = input || {};
    var out = { schema: 'pqvcs/sparse/v1', enabled: Boolean(src.enabled), patterns: Array.isArray(src.patterns) ? src.patterns : [] };
    if (src.cone !== undefined) out.cone = Boolean(src.cone);
    return out;
  }
  function buildSparse(subcommand, input, options) { return cliEnvelope('sparse ' + String(subcommand || 'list').trim(), buildSparseData(input), options); }

  function buildBisectStatusData(input) {
    var src = input || {};
    return {
      active: Boolean(src.active), good: arrVal(src.good), bad: arrVal(src.bad), skipped: arrVal(src.skipped),
      midpoint: optVal(src.midpoint), steps_left: Number(src.steps_left) || 0, culprit: optVal(src.culprit)
    };
  }
  function buildBisectStatus(input, options) { return cliEnvelope('bisect status', buildBisectStatusData(input), options); }

  function buildAbsorbData(input) {
    var src = input || {};
    return {
      schema: 'pqvcs/absorb/v1', dry_run: Boolean(src.dry_run), noop: Boolean(src.noop), op_id: optVal(src.op_id),
      source_revision: src.source_revision || '', source_change_id: src.source_change_id || '',
      absorbed_hunk_count: Number(src.absorbed_hunk_count) || 0, skipped_hunk_count: Number(src.skipped_hunk_count) || 0,
      rewritten_count: Number(src.rewritten_count) || 0, absorbed_hunks: arrVal(src.absorbed_hunks),
      rewritten_revisions: arrVal(src.rewritten_revisions), skipped_hunks: arrVal(src.skipped_hunks), conflicts: arrVal(src.conflicts)
    };
  }
  function buildAbsorb(input, options) { return cliEnvelope('absorb', buildAbsorbData(input), options); }

  function buildRebaseData(input) {
    var src = input || {};
    return {
      schema: 'pqvcs/rebase/v1', dry_run: Boolean(src.dry_run),
      source_revision: src.source_revision || '', source_change_id: src.source_change_id || '',
      destination_revision: src.destination_revision || '', destination_change_id: src.destination_change_id || '',
      previous_parents: arrVal(src.previous_parents), planned_parents: arrVal(src.planned_parents), conflicts: arrVal(src.conflicts)
    };
  }
  function buildRebase(input, options) { return cliEnvelope('rebase', buildRebaseData(input), options); }

  function buildKeyListData(keys) { return { keys: Array.isArray(keys) ? keys : (keys && Array.isArray(keys.keys) ? keys.keys : []) }; }
  function buildKeyList(keys, options) { return cliEnvelope('key list', buildKeyListData(keys), options); }

  function buildHostedData(subcommand, input) {
    var cmd = 'hosted ' + String(subcommand || 'status').trim();
    var src = input && typeof input === 'object' ? Object.assign({}, input) : {};
    var innerSchema = HOSTED_INNER_SCHEMAS[cmd];
    return innerSchema ? Object.assign({ schema: innerSchema }, src) : src;
  }

  function buildHosted(subcommand, input, options) {
    var cmd = 'hosted ' + String(subcommand || 'status').trim();
    return cliEnvelope(cmd, supportsJson(cmd) ? buildHostedData(subcommand, input) : null, options);
  }

  function buildWcDiffFields(src) {
    var changes = arrVal(src.working_copy_changes).map(function (c) {
      return { action: String((c && c.action) || 'revert'), path: String((c && c.path) || '') };
    });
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
        return {
          name: String(c.name || c.id || ('cp_' + (i + 1))),
          message: c.message !== undefined ? c.message : optVal(c.label),
          created_at: String(c.created_at || item.started_at || '2026-12-23T14:15:00Z'),
          op_id: String(c.op_id || ('op_' + pfx + '_cp_' + (i + 1))), view_id: String(c.view_id || ('view_' + pfx + '_cp_' + (i + 1)))
        };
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
        timed_out: Boolean(item.timed_out), timeout_ms: optVal(item.timeout_ms),
        discarded: Boolean(item.discarded), workspace: String(item.workspace || ('agent-' + pfx)),
        scope: strArr(item.scope), deny_paths: strArr(item.deny_paths),
        base_view_id: String(item.base_view_id || 'view_base_main_0001'), base_tree: String(item.base_tree || 'sha384:4a91e0c8f2a1d3b0917e44c2'),
        output_view_id: String(item.output_view_id || ('view_' + pfx + '_out')), output_tree: String(item.output_tree || ('sha384:' + pfx + '0000000000000000')),
        checkpoint_count: typeof item.checkpoint_count === 'number' ? item.checkpoint_count : cps.length, checkpoints: cps,
        changed_file_count: typeof item.changed_file_count === 'number' ? item.changed_file_count : paths.length,
        added_lines: added, removed_lines: removed, binary_files: Number(item.binary_files) || 0, changed_paths: paths
      };
    });
    var bases = (Array.isArray(ba.bases) ? ba.bases : runs).map(function (b) {
      return { run_id: String(b.run_id || ''), workspace: String(b.workspace || ''), base_view_id: String(b.base_view_id || ''), base_tree: String(b.base_tree || '') };
    });
    var out = {
      runs: runs,
      base_alignment: {
        aligned: ba.aligned !== undefined ? Boolean(ba.aligned) : bases.every(function (b) { return b.base_tree === (bases[0] && bases[0].base_tree); }),
        same_base_view: ba.same_base_view !== undefined ? Boolean(ba.same_base_view) : bases.every(function (b) { return b.base_view_id === (bases[0] && bases[0].base_view_id); }),
        bases: bases
      },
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
          summary: {
            files: typeof sum.files === 'number' ? sum.files : files.length,
            insertions: typeof sum.insertions === 'number' ? sum.insertions : files.reduce(function (a, f) { return a + (Number(f.insertions) || 0); }, 0),
            deletions: typeof sum.deletions === 'number' ? sum.deletions : files.reduce(function (a, f) { return a + (Number(f.deletions) || 0); }, 0)
          }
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
      removed_workspaces: rawWs.map(function (w, i) {
        var it = typeof w === 'string' ? { name: w } : (w || {});
        return { name: String(it.name || ''), path: optVal(it.path), removed_directory: it.removed_directory !== undefined ? Boolean(it.removed_directory) : true, git_worktree_removed: Boolean(it.git_worktree_removed), op_id: String(it.op_id || ('op_rm_ws_' + (i + 1))) };
      }),
      checkout: buildCheckout(src.checkout)
    };
  }

  function buildAgentPromote(input, options) { return cliEnvelope('agent promote', buildAgentPromoteData(input), options); }

  function buildMergeData(input) {
    var src = input || {}, dryRun = Boolean(src.dry_run), upToDate = Boolean(src.up_to_date);
    var autoResolved = strArr(src.auto_resolved), rawConflicts = arrVal(src.conflicts);
    if (dryRun) {
      if (upToDate) return { schema: 'pqvcs/merge/v1', dry_run: true, up_to_date: true, conflicts: [], auto_resolved: [] };
      var wc = buildWcDiffFields(src);
      return {
        schema: 'pqvcs/merge/v1', dry_run: true, up_to_date: false, summary: String(src.summary || '').replace(/\s+$/, ''),
        conflicts: rawConflicts.map(function (c) { return { revision: String((c && c.revision) || ''), paths: strArr(c && c.paths) }; }),
        auto_resolved: autoResolved, working_copy_changes: wc.working_copy_changes, working_copy_summary: wc.working_copy_summary
      };
    }
    var wcRev = String(src.working_copy || 'ord-change-4092');
    return {
      schema: 'pqvcs/merge/v1', dry_run: false, up_to_date: upToDate, op_id: String(src.op_id || 'op_merge_wave'),
      working_copy: wcRev, summary: String(src.summary || '').replace(/\s+$/, ''),
      created_revisions: Array.isArray(src.created_revisions) ? src.created_revisions.map(String) : [wcRev],
      conflicts: rawConflicts.map(function (c) {
        var it = c || {};
        return { revision: String(it.revision || ''), is_working_copy: it.is_working_copy !== undefined ? Boolean(it.is_working_copy) : String(it.revision || '') === wcRev, paths: strArr(it.paths) };
      }),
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

  function computeDurationSecs(startedAt, endedAt) {
    if (!startedAt || !endedAt) return null;
    var s = Date.parse(startedAt), e = Date.parse(endedAt);
    if (isNaN(s) || isNaN(e) || e < s) return null;
    return Math.round((e - s) / 1000);
  }

  function joinDiffLines(diff) {
    if (typeof diff === 'string') return diff;
    if (!Array.isArray(diff) || diff.length === 0) return null;
    return diff.map(function (d) { return typeof d === 'string' ? d : String((d && d.text) || ''); }).join('\n');
  }

  function buildRunSummaryFields(input) {
    var item = input || {}, runId = String(item.run_id || ''), pfx = shortPrefix(runId, 8) || 'run';
    var status = String(item.status || 'ended');
    var startedAt = String(item.started_at || '2026-12-23T14:00:00Z');
    var endedAt = optVal(item.ended_at);
    var defaultEndOp = (status === 'active' || status === 'dead') ? null : ('op_' + pfx + '_end');
    var dur = typeof item.duration_secs === 'number' ? item.duration_secs : (item.duration_secs === null ? null : computeDurationSecs(startedAt, endedAt));
    return {
      run_id: runId,
      workload: optVal(item.workload),
      status: status,
      started_at: startedAt,
      ended_at: endedAt,
      start_op: String(item.start_op || ('op_' + pfx + '_start')),
      end_op: item.end_op !== undefined ? item.end_op : defaultEndOp,
      operations: typeof item.operations === 'number' ? item.operations : (Number(item.ops) || 0),
      undone: Boolean(item.undone),
      duration_secs: dur,
      description: item.description !== undefined ? item.description : optVal(item.message),
      command: Array.isArray(item.command) ? item.command.map(String) : null,
      exit_code: typeof item.exit_code === 'number' ? item.exit_code : null,
      sandbox: item.sandbox !== undefined ? item.sandbox : optVal(item.sandbox_mode),
      sandbox_backend: optVal(item.sandbox_backend),
      network: item.network !== undefined ? item.network : optVal(item.network_policy)
    };
  }

  function buildDiffFiles(files, includePatch, defaultPatch) {
    return arrVal(files).map(function (f) {
      var it = f || {}, change = String(it.change || it.kind || 'modified'), binary = Boolean(it.binary);
      var entry = {
        path: String(it.path || ''),
        change: change,
        before_kind: it.before_kind !== undefined ? it.before_kind : (change === 'added' ? null : 'file'),
        after_kind: it.after_kind !== undefined ? it.after_kind : (change === 'deleted' ? null : 'file'),
        binary: binary,
        insertions: binary ? null : (typeof it.insertions === 'number' ? it.insertions : (typeof it.added === 'number' ? it.added : 0)),
        deletions: binary ? null : (typeof it.deletions === 'number' ? it.deletions : (typeof it.removed === 'number' ? it.removed : 0))
      };
      if (it.old_path != null) entry.old_path = String(it.old_path);
      if (typeof it.similarity === 'number') entry.similarity = it.similarity;
      if (includePatch) entry.patch = it.patch !== undefined ? optVal(it.patch) : optVal(defaultPatch);
      return entry;
    });
  }

  function buildDiffSummary(files, summaryOverride) {
    var sum = summaryOverride && typeof summaryOverride === 'object' ? summaryOverride : {};
    var list = arrVal(files);
    return {
      files: typeof sum.files === 'number' ? sum.files : list.length,
      insertions: typeof sum.insertions === 'number' ? sum.insertions : list.reduce(function (a, f) { return a + (Number(f && f.insertions) || 0); }, 0),
      deletions: typeof sum.deletions === 'number' ? sum.deletions : list.reduce(function (a, f) { return a + (Number(f && f.deletions) || 0); }, 0)
    };
  }

  function buildOpMetadataFields(input, idx) {
    var it = input || {}, pos = typeof idx === 'number' ? idx : 0;
    var opId = String(it.op_id || ('op_' + (pos + 1)));
    var timestamp = String(it.timestamp || '2026-12-23T15:52:10Z');
    var parsedTime = Date.parse(timestamp);
    var gitSync = it.git_sync && typeof it.git_sync === 'object'
      ? { commits: Number(it.git_sync.commits) || 0, refs_since_previous_sync: strArr(it.git_sync.refs_since_previous_sync) }
      : null;
    return {
      op_id: opId,
      position: typeof it.position === 'number' ? it.position : pos,
      time: typeof it.time === 'number' ? it.time : (isNaN(parsedTime) ? 0 : parsedTime),
      timestamp: timestamp,
      op_type: String(it.op_type || 'save'),
      signer: String(it.signer || 'human-local-4092'),
      signer_key_id: String(it.signer_key_id || '7f05f2e8812c4a91d0e8f3b2'),
      agent_run: optVal(it.agent_run),
      workload: optVal(it.workload),
      input_view: optVal(it.input_view),
      output_view: String(it.output_view || ('view_' + opId)),
      second_input: optVal(it.second_input),
      created: strArr(it.created),
      undone: Boolean(it.undone),
      git_sync: gitSync
    };
  }

  function buildAgentData(input) {
    var src = input || {}, summary = buildRunSummaryFields(src);
    var runPrefix = String(src.run_prefix || src.prefix || shortPrefix(summary.run_id, 8) || 'run');
    var isolated = Boolean(src.isolated || src.workspace);
    var workspace = isolated ? String(src.workspace || ('agent-' + runPrefix)) : null;
    var workspacePath = isolated ? String(src.workspace_path || ('.ord/workspaces/' + workspace)) : null;
    var next = src.next_commands && typeof src.next_commands === 'object' ? src.next_commands : {};
    return Object.assign(summary, {
      run_prefix: runPrefix,
      isolated: isolated,
      workspace: workspace,
      workspace_path: workspacePath,
      next_commands: {
        show: String(next.show || ('ord agent show ' + runPrefix)),
        diff: String(next.diff || ('ord agent diff ' + runPrefix)),
        undo: String(next.undo || ('ord undo --run ' + runPrefix)),
        promote: next.promote !== undefined ? next.promote : (isolated ? ('ord agent promote ' + runPrefix) : null)
      }
    });
  }
  function buildAgent(input, options) { return cliEnvelope('agent', buildAgentData(input), options); }

  function buildAgentListData(input) {
    var rawRuns = Array.isArray(input) ? input : (input && Array.isArray(input.runs) ? input.runs : []);
    return { runs: rawRuns.map(buildRunSummaryFields) };
  }
  function buildAgentList(input, options) { return cliEnvelope('agent list', buildAgentListData(input), options); }

  function buildAgentShowData(input) {
    var src = input || {}, summary = buildRunSummaryFields(src);
    var pfx = shortPrefix(summary.run_id, 8) || 'run';
    var rawFiles = arrVal(src.files);
    var changedPaths = Array.isArray(src.changed_paths)
      ? src.changed_paths.map(String)
      : rawFiles.map(function (f) { return String((f && f.path) || ''); });
    var changes = Array.isArray(src.changes)
      ? src.changes.map(function (c) {
          var it = c || {}, bin = Boolean(it.binary);
          return {
            path: String(it.path || ''),
            action: String(it.action || it.kind || it.change || 'modified'),
            added_lines: bin ? null : (typeof it.added_lines === 'number' ? it.added_lines : (typeof it.added === 'number' ? it.added : null)),
            removed_lines: bin ? null : (typeof it.removed_lines === 'number' ? it.removed_lines : (typeof it.removed === 'number' ? it.removed : null)),
            binary: bin
          };
        })
      : rawFiles.map(function (f) {
          var it = f || {}, bin = Boolean(it.binary);
          return {
            path: String(it.path || ''),
            action: String(it.action || it.kind || it.change || 'modified'),
            added_lines: bin ? null : (typeof it.added_lines === 'number' ? it.added_lines : (typeof it.added === 'number' ? it.added : (typeof it.insertions === 'number' ? it.insertions : 0))),
            removed_lines: bin ? null : (typeof it.removed_lines === 'number' ? it.removed_lines : (typeof it.removed === 'number' ? it.removed : (typeof it.deletions === 'number' ? it.deletions : 0))),
            binary: bin
          };
        });
    var checkpoints = arrVal(src.checkpoints).map(function (cp, i) {
      var c = cp || {};
      return {
        name: String(c.name || c.id || ('cp_' + (i + 1))),
        message: c.message !== undefined ? c.message : optVal(c.label),
        created_at: String(c.created_at || summary.started_at),
        op_id: String(c.op_id || ('op_' + pfx + '_cp_' + (i + 1))),
        view_id: String(c.view_id || ('view_' + pfx + '_cp_' + (i + 1)))
      };
    });
    var timeline = arrVal(src.timeline).map(function (t, i) {
      var it = t || {};
      return {
        op_id: String(it.op_id || ('op_' + pfx + '_' + (i + 1))),
        op_type: String(it.op_type || 'save'),
        time: String(it.time || it.timestamp || summary.started_at),
        revision: optVal(it.revision),
        description: optVal(it.description)
      };
    });
    var out = Object.assign(summary, {
      scope: strArr(src.scope),
      deny_paths: strArr(src.deny_paths),
      changed_paths: changedPaths,
      changes: changes,
      checkpoints: checkpoints,
      timeline: timeline
    });
    var includePatch = Boolean(src.include_patch || src.patch);
    var includeStat = Boolean(src.include_stat || src.stat || includePatch);
    if (includeStat) {
      var mappedFiles = buildDiffFiles(rawFiles, includePatch, joinDiffLines(src.diff));
      out.files = mappedFiles;
      out.summary = buildDiffSummary(mappedFiles, src.summary);
    }
    return out;
  }
  function buildAgentShow(input, options) { return cliEnvelope('agent show', buildAgentShowData(input), options); }

  function buildAgentDiffData(input) {
    var src = input || {};
    var includePatch = src.include_patch !== undefined ? Boolean(src.include_patch) : !Boolean(src.stat);
    var files = buildDiffFiles(src.files, includePatch, joinDiffLines(src.diff));
    return {
      run_id: String(src.run_id || ''),
      files: files,
      summary: buildDiffSummary(files, src.summary)
    };
  }
  function buildAgentDiff(input, options) { return cliEnvelope('agent diff', buildAgentDiffData(input), options); }

  function buildAgentPolicyData(input) {
    var src = input || {};
    var hours = typeof src.hours === 'number' ? src.hours : 8;
    var hoursSource = String(src.hours_source || 'default');
    var rawDenySources = Array.isArray(src.deny_path_sources)
      ? src.deny_path_sources
      : arrVal(src.deny_rules).filter(function (r) { return r && r.enabled !== false; });
    var denyPathSources = rawDenySources.map(function (r) {
      var it = typeof r === 'string' ? { pattern: r } : (r || {});
      return { pattern: String(it.pattern || ''), source: String(it.source || 'default') };
    });
    var denyPaths = Array.isArray(src.deny_paths)
      ? src.deny_paths.map(String)
      : denyPathSources.map(function (r) { return r.pattern; });
    var out = {
      profile: optVal(src.profile),
      name: String(src.name || 'coder'),
      name_source: String(src.name_source || 'default'),
      hours: hours,
      hours_source: hoursSource,
      ttl: String(src.ttl || (hours + 'h')),
      ttl_ms: typeof src.ttl_ms === 'number' ? src.ttl_ms : hours * 3600000,
      ttl_source: String(src.ttl_source || hoursSource),
      timeout: optVal(src.timeout),
      timeout_ms: typeof src.timeout_ms === 'number' ? src.timeout_ms : null,
      timeout_source: String(src.timeout_source || 'default'),
      on_scope_violation: String(src.on_scope_violation || 'abort'),
      on_scope_violation_source: String(src.on_scope_violation_source || 'default'),
      remote_actions: String(src.remote_actions || 'deny'),
      remote_actions_source: String(src.remote_actions_source || 'default'),
      max_files: typeof src.max_files === 'number' ? src.max_files : null,
      max_files_source: String(src.max_files_source || 'default'),
      max_lines: typeof src.max_lines === 'number' ? src.max_lines : null,
      max_lines_source: String(src.max_lines_source || 'default'),
      max_bytes: typeof src.max_bytes === 'number' ? src.max_bytes : null,
      max_bytes_source: String(src.max_bytes_source || 'default'),
      scope: strArr(src.scope),
      scope_source: String(src.scope_source || 'default'),
      deny_paths: denyPaths,
      deny_path_sources: denyPathSources,
      profiles: strArr(src.profiles),
      sandbox: String(src.sandbox || 'auto'),
      sandbox_source: String(src.sandbox_source || 'default'),
      sandbox_backend: String(src.sandbox_backend || 'none'),
      network: String(src.network || 'none'),
      network_source: String(src.network_source || 'default'),
      network_allowlist: strArr(src.network_allowlist),
      network_allowlist_source: String(src.network_allowlist_source || 'default'),
      allow_read: strArr(src.allow_read),
      allow_read_source: String(src.allow_read_source || 'default'),
      allow_write: strArr(src.allow_write),
      allow_write_source: String(src.allow_write_source || 'default'),
      allow_env: strArr(src.allow_env),
      allow_env_source: String(src.allow_env_source || 'default')
    };
    if (Array.isArray(src.path_checks) && src.path_checks.length > 0) {
      out.path_checks = src.path_checks.map(function (c) {
        var it = c || {};
        return { path: String(it.path || ''), allowed: Boolean(it.allowed), reason: String(it.reason || '') };
      });
    }
    return out;
  }
  function buildAgentPolicy(input, options) { return cliEnvelope('agent policy', buildAgentPolicyData(input), options); }

  function buildAgentCloseData(input) {
    var src = input || {};
    var raw = Array.isArray(input) ? input : (Array.isArray(src.closed) ? src.closed : (src.run_id ? [src] : []));
    return {
      closed: raw.map(function (entry) {
        var it = typeof entry === 'string' ? { run_id: entry } : (entry || {});
        var runId = String(it.run_id || ''), pfx = shortPrefix(runId, 8) || 'run';
        var rev = optVal(it.revision);
        return {
          run_id: runId,
          op_id: String(it.op_id || ('op_close_' + pfx)),
          snapshot: it.snapshot !== undefined ? Boolean(it.snapshot) : (rev !== null),
          revision: rev
        };
      })
    };
  }
  function buildAgentClose(input, options) { return cliEnvelope('agent close', buildAgentCloseData(input), options); }

  function buildOpLogData(input) {
    var rawOps = Array.isArray(input) ? input : (input && Array.isArray(input.operations) ? input.operations : []);
    return { operations: rawOps.map(buildOpMetadataFields) };
  }
  function buildOpLog(input, options) { return cliEnvelope('op log', buildOpLogData(input), options); }

  function buildOpShowData(input) {
    var src = input || {}, meta = buildOpMetadataFields(src, typeof src.position === 'number' ? src.position : 0);
    var wcObj;
    if (src.working_copy && typeof src.working_copy === 'object') {
      wcObj = {
        before: optVal(src.working_copy.before),
        after: String(src.working_copy.after || ''),
        changed: Boolean(src.working_copy.changed)
      };
    } else {
      var afterWc = String(src.working_copy || 'ord-change-4091');
      var beforeWc = optVal(src.before_wc);
      wcObj = {
        before: beforeWc,
        after: afterWc,
        changed: src.working_copy_changed !== undefined ? Boolean(src.working_copy_changed) : (beforeWc !== afterWc)
      };
    }
    var createdRevisions = arrVal(src.created_revisions).map(function (r) {
      var it = r || {};
      return {
        change_id: String(it.change_id || ''),
        revision: String(it.revision || ''),
        description: String(it.description || '')
      };
    });
    var branches = arrVal(src.branches).map(function (b) {
      var it = b || {};
      return {
        name: String(it.name || ''),
        status: String(it.status || it.kind || 'moved'),
        before: optVal(it.before),
        after: optVal(it.after)
      };
    });
    var out = Object.assign(meta, {
      created_revisions: createdRevisions,
      working_copy: wcObj,
      branches: branches
    });
    var includePatch = Boolean(src.include_patch || src.patch);
    var includeStat = Boolean(src.include_stat || includePatch || (Array.isArray(src.stat) && src.include_stat !== false));
    if (includeStat) {
      out.stat = arrVal(src.stat).map(function (d) {
        var it = d || {}, bin = Boolean(it.binary);
        var entry = {
          status: String(it.status || it.change || it.kind || 'modified'),
          path: String(it.path || ''),
          insertions: bin ? null : (typeof it.insertions === 'number' ? it.insertions : (typeof it.added === 'number' ? it.added : 0)),
          deletions: bin ? null : (typeof it.deletions === 'number' ? it.deletions : (typeof it.removed === 'number' ? it.removed : 0)),
          binary: bin
        };
        if (includePatch) entry.patch = optVal(it.patch);
        return entry;
      });
    }
    return out;
  }
  function buildOpShow(input, options) { return cliEnvelope('op show', buildOpShowData(input), options); }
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
    buildRehearsePr: buildRehearsePr, buildPr: buildPr,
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
    buildHostedData: buildHostedData, buildHosted: buildHosted,
    buildAgentCompareData: buildAgentCompareData, buildAgentCompare: buildAgentCompare,
    buildAgentPromoteData: buildAgentPromoteData, buildAgentPromote: buildAgentPromote,
    buildMergeData: buildMergeData, buildMerge: buildMerge,
    buildUndoData: buildUndoData, buildUndo: buildUndo,
    buildLogData: buildLogData, buildLog: buildLog,
    buildAgentData: buildAgentData, buildAgent: buildAgent,
    buildAgentListData: buildAgentListData, buildAgentList: buildAgentList,
    buildAgentShowData: buildAgentShowData, buildAgentShow: buildAgentShow,
    buildAgentDiffData: buildAgentDiffData, buildAgentDiff: buildAgentDiff,
    buildAgentPolicyData: buildAgentPolicyData, buildAgentPolicy: buildAgentPolicy,
    buildAgentCloseData: buildAgentCloseData, buildAgentClose: buildAgentClose,
    buildOpLogData: buildOpLogData, buildOpLog: buildOpLog,
    buildOpShowData: buildOpShowData, buildOpShow: buildOpShow
    /* @cli-envelope-builders-exports-end */
  };

  if (typeof module !== 'undefined' && module.exports) {
    module.exports = api;
  }
  if (root) {
    root.OrdCliEnvelope = api;
  }
})(typeof window !== 'undefined' ? window : globalThis);
