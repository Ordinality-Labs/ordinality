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
    'file show': true,
    completions: true,
    agent: true,
    'git lfs': true,
    'git submodule': true,
    'proof protect': true,
    'split -p': true,
    'split --patch': true,
    'hosted enroll': true,
    'hosted unenroll': true,
    'hosted trust-publisher': true,
    'hosted disable-sync': true,
    'hosted enable-sync': true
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
    if (cmd.indexOf('key ') === 0 && cmd !== 'key list') return false;
    if (cmd === 'key') return false;
    return true;
  }

  function serialize(obj, options) {
    var pretty = options && (options === true || options.pretty);
    return pretty ? JSON.stringify(obj, null, 2) : JSON.stringify(obj);
  }

  function cliErrorEnvelope(command, kind, message, hint, options) {
    var cmd = normalizeCommand(command) || String(command || '');
    var errObj = {
      kind: String(kind || 'cli_error'),
      message: String(message || 'command failed')
    };
    if (typeof hint === 'string' && hint.length > 0) {
      errObj.hint = hint;
    }
    return serialize(
      {
        schema: SCHEMA,
        command: cmd,
        ok: false,
        error: errObj
      },
      options
    );
  }

  function cliEnvelope(command, data, options) {
    var cmd = normalizeCommand(command);
    if (!supportsJson(cmd)) {
      return cliErrorEnvelope(
        cmd || String(command || ''),
        'json_unsupported',
        "'ord " + (cmd || String(command || '')) + "' does not support --json output",
        "Run 'ord " + (cmd || String(command || '')) + "' without --json for human-readable output.",
        options
      );
    }
    return serialize(
      {
        schema: SCHEMA,
        command: cmd,
        ok: true,
        data: data === undefined ? null : data
      },
      options
    );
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

  /* ── Typed Builders matching Rust CLI serializers ───────────────────────── */

  function buildStatusData(input) {
    var src = input || {};
    var wc = String(src.working_copy || 'ord-change-4091');
    var parent = src.parent !== undefined ? src.parent : null;
    var changes = Array.isArray(src.changes)
      ? src.changes.map(function (c) {
          var item = { path: String(c.path || ''), kind: String(c.kind || 'modified') };
          if (item.kind === 'modified') {
            item.line_endings = c.line_endings || 'none';
          }
          return item;
        })
      : [];
    var conflicts = Array.isArray(src.conflicts)
      ? src.conflicts.map(function (c) {
          return {
            path: String(c.path || ''),
            kind: String(c.kind || 'content'),
            origin: c.origin !== undefined ? c.origin : null,
            current: String(c.current || 'file'),
            base: String(c.base || 'file'),
            other: String(c.other || 'file')
          };
        })
      : [];
    var git = src.git === null
      ? null
      : src.git || {
          status: 'active',
          head: {
            state: 'attached',
            branch: String(src.branch || 'main'),
            oid: src.head_oid || '8f2a9c41e0b74d3a1c92f8015a3b6e2d9041c7f2',
            oid_prefix: shortPrefix(src.head_oid || '8f2a9c41e0b74d3a1c92f8015a3b6e2d9041c7f2', 12)
          },
          parked_branches: Array.isArray(src.parked_branches) ? src.parked_branches : [],
          pending_index: Boolean(src.pending_index),
          operation: src.operation !== undefined ? src.operation : null,
          sparse_paths: Array.isArray(src.sparse_paths) ? src.sparse_paths : []
        };
    return {
      working_copy: wc,
      working_copy_prefix: src.working_copy_prefix || shortPrefix(wc, 12),
      parent: parent,
      parent_prefix: src.parent_prefix !== undefined ? src.parent_prefix : shortPrefix(parent, 12),
      changes: changes,
      conflicts: conflicts,
      unmaterialized_paths: Array.isArray(src.unmaterialized_paths) ? src.unmaterialized_paths : [],
      pending_paths: Array.isArray(src.pending_paths) ? src.pending_paths : [],
      too_large: Array.isArray(src.too_large) ? src.too_large : [],
      rescues: Array.isArray(src.rescues) ? src.rescues : [],
      portability_warnings: Array.isArray(src.portability_warnings) ? src.portability_warnings : [],
      git: git,
      bisect: src.bisect !== undefined ? src.bisect : null,
      rebase: src.rebase !== undefined ? src.rebase : null,
      warnings: Array.isArray(src.warnings) ? src.warnings : []
    };
  }

  function buildStatus(input, options) {
    return cliEnvelope('status', buildStatusData(input), options);
  }

  function buildProofShowData(input) {
    var src = input || {};
    var idsSrc = src.ids || {};
    var pubSrc = src.publication || {};
    var paths = Array.isArray(src.warrant_paths)
      ? src.warrant_paths
      : src.warrant_scope && Array.isArray(src.warrant_scope.paths)
        ? src.warrant_scope.paths
        : [];
    return {
      diagnostic_only: true,
      schema: 'pqvcs/change-proof/v1',
      ids: {
        bundle_id: idsSrc.bundle_id || src.bundle_id || null,
        proof_digest: idsSrc.proof_digest || src.proof_digest || 'sha384:4c8b19f2e10a77d4910e22b38c1a5f90',
        repository_id: idsSrc.repository_id || src.repository_id || '9a40f1c8e2b74d3a1c92f8015a3b6e2d',
        change_id: idsSrc.change_id || src.change_id || null,
        proposal_digest: idsSrc.proposal_digest || src.proposal_digest || null,
        warrant_id: idsSrc.warrant_id !== undefined ? idsSrc.warrant_id : (src.warrant_id || null)
      },
      evidence_statuses: {
        repository: 'present_unverified',
        proposal: 'present_unverified',
        policy: 'present_unverified',
        warrant: 'present_unverified',
        authorization: 'present_unverified',
        integration: 'present_unverified',
        durability: 'present_unverified',
        publication: 'present_unverified'
      },
      producer_status_claim: src.producer_status_claim || 'accepted',
      warrant_scope: {
        present: src.warrant_present !== undefined ? Boolean(src.warrant_present) : true,
        paths: paths
      },
      publication: {
        kind: pubSrc.kind || 'git_colocated',
        target_ref: pubSrc.target_ref || 'refs/heads/main',
        before_git_head: pubSrc.before_git_head || null,
        after_git_commit: pubSrc.after_git_commit || null,
        git_tree: pubSrc.git_tree || null,
        ordinal_head: pubSrc.ordinal_head || null,
        mapping_record: pubSrc.mapping_record || null,
        receipt: pubSrc.receipt || null,
        reread: pubSrc.reread !== undefined ? Boolean(pubSrc.reread) : true,
        producer_status: pubSrc.producer_status || 'published'
      },
      first_refusal: src.first_refusal || null
    };
  }

  function buildProofShow(input, options) {
    return cliEnvelope('proof show', buildProofShowData(input), options);
  }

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
    var src = input || {};
    var accepted = src.accepted !== undefined ? Boolean(src.accepted) : true;
    var budget = buildProofResourceBudget(src.resource_budget);
    var inputMeta = buildProofInput(src);
    var evalTime = src.evaluation_time !== undefined ? src.evaluation_time : null;
    var missingDeps = Array.isArray(src.missing_dependencies) ? src.missing_dependencies : [];
    if (!accepted) {
      var code = typeof src.code === 'string' && /^ERR_(?:PCC|ACW)_[A-Z0-9_]+$/.test(src.code) ? src.code : 'ERR_PCC_ACTION_SIGNATURE_INVALID';
      var field = typeof src.field === 'string' && src.field.length > 0 ? src.field : 'authorization.signature';
      var refusal = {
        contract: PROOF_VERIFY_CONTRACT, accepted: false, status: 'refused',
        code: code, field: field, path: src.path !== undefined ? src.path : null
      };
      if (code === 'ERR_ACW_SCOPE') {
        refusal.rule = 'canonical-path-coverage';
        refusal.expected_scope = Array.isArray(src.expected_scope) ? src.expected_scope.slice().sort() : [];
      }
      refusal.next_action = typeof src.next_action === 'string' && src.next_action.length > 0 ? src.next_action : 'resign-action';
      if (typeof src.next_action_detail === 'string' && src.next_action_detail.length > 0) refusal.next_action_detail = src.next_action_detail;
      refusal.evidence = buildProofEvidence(src.evidence, refusalEvidenceStatuses(field));
      refusal.missing_dependencies = missingDeps;
      refusal.resource_budget = budget;
      refusal.evaluation_time = evalTime;
      refusal.input = inputMeta;
      refusal.offset = typeof src.offset === 'number' ? src.offset : null;
      refusal.cause = src.cause !== undefined ? src.cause : null;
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
      durable_receipt: src.durable_receipt || {
        operation_id: src.operation_id || 'op_91f4c2',
        position: typeof src.position === 'number' ? src.position : 14
      },
      git_mapping: src.git_mapping || {
        present: true,
        branch: src.branch || 'main'
      },
      evidence: src.evidence || {
        repository: { status: 'verified' },
        proposal: { status: 'verified' },
        policy: { status: 'verified' },
        warrant: { status: 'verified' },
        authorization: { status: 'verified' },
        integration: { status: 'verified' },
        durability: { status: 'verified' },
        publication: { status: 'verified' }
      }
    };
  }

  function buildProofCreate(input, options) {
    return cliEnvelope('proof create', buildProofCreateData(input), options);
  }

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

  function buildRehearsePairs(input, options) {
    return cliEnvelope('rehearse pairs', buildRehearsePairsData(input), options);
  }

  function buildRehearsePlanData(input) {
    var src = input || {};
    var pairsData = buildRehearsePairsData(src);
    pairsData.stage = 'plan';
    if (Array.isArray(src.waves)) {
      pairsData.waves = src.waves;
    } else if (Array.isArray(src.steps)) {
      pairsData.waves = src.steps;
    }
    return pairsData;
  }

  function buildRehearsePlan(input, options) {
    return cliEnvelope('rehearse plan', buildRehearsePlanData(input), options);
  }

  function buildRehearsePr(data, options) {
    return cliEnvelope('rehearse pr', data || {}, options);
  }

  function buildPr(subcommand, data, options) {
    var sub = String(subcommand || 'list').trim();
    return cliEnvelope('pr ' + sub, data || {}, options);
  }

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
    var src = input || {};
    var inRepo = src.in_repository !== undefined ? Boolean(src.in_repository) : true;
    var orphans = Array.isArray(src.orphans) ? src.orphans : [];
    var blockingGc = src.blocking_gc !== undefined ? Boolean(src.blocking_gc) : orphans.some(function (item) { return Boolean(item && item.blocks_gc); });
    var out = { schema: 'ordinality.doctor.v1', healthy: Boolean(src.healthy), in_repository: inRepo, blocking_gc: blockingGc };
    if (inRepo && src.root !== undefined && src.root !== null) out.root = String(src.root);
    if (inRepo && src.colocated !== undefined) out.colocated = Boolean(src.colocated);
    if (inRepo && src.counts && typeof src.counts === 'object') out.counts = buildDoctorCounts(src.counts);
    out.orphans = orphans;
    out.checks = Array.isArray(src.checks) ? src.checks : [];
    out.git_version = src.git_version !== undefined ? src.git_version : null;
    if (src.repair && typeof src.repair === 'object') {
      out.repair = {
        dry_run: Boolean(src.repair.dry_run), cancelled: Boolean(src.repair.cancelled),
        planned: Array.isArray(src.repair.planned) ? src.repair.planned : [],
        repaired: Array.isArray(src.repair.repaired) ? src.repair.repaired : [],
        skipped: Array.isArray(src.repair.skipped) ? src.repair.skipped : []
      };
    }
    return out;
  }

  function buildDoctor(input, options) {
    return cliEnvelope('doctor', buildDoctorData(input), options);
  }

  function buildVerifyData(input) {
    var src = input || {};
    return {
      operations: Number(src.operations) || 0,
      signers: Array.isArray(src.signers) ? src.signers : []
    };
  }

  function buildVerify(input, options) {
    return cliEnvelope('verify', buildVerifyData(input), options);
  }

  function buildWhoData(input) {
    var src = input || {};
    return {
      schema: 'pqvcs/who/v1',
      mode: src.mode || 'key',
      key_id: src.key_id !== undefined ? src.key_id : '7f05f2e8812c4a91d0e8f3b2',
      label: src.label !== undefined ? src.label : 'dan@local-workstation',
      profile: src.profile || 'default',
      algorithm: src.algorithm || 'id-MLDSA87-ECDSA-P384-SHA512',
      key_store: src.key_store || 'local-keyring',
      agent_run_id: src.agent_run_id !== undefined ? src.agent_run_id : null
    };
  }

  function buildWho(input, options) {
    return cliEnvelope('who', buildWhoData(input), options);
  }

  function buildVersionData(input) {
    var src = input || {};
    return {
      product: 'Ordinality',
      binary: 'ord',
      version: src.version || '0.1.0-preview',
      package: 'pqvcs-cli',
      commit: src.commit || 'local-preview'
    };
  }

  function buildVersion(input, options) {
    return cliEnvelope('version', buildVersionData(input), options);
  }

  function buildInitData(input) {
    var src = input || {};
    return {
      schema: 'pqvcs/init/v1',
      root: src.root || '.',
      op_id: src.op_id || 'op_0001_init',
      colocated: src.colocated !== undefined ? Boolean(src.colocated) : true,
      git_colocation: src.git_colocation || 'active',
      signing_profile: src.signing_profile || 'strict',
      hash: src.hash || 'sha384',
      device_key_id: src.device_key_id || '7f05f2e8812c4a91d0e8f3b2',
      tracked_files: Number(src.tracked_files) || 0
    };
  }

  function buildInit(input, options) {
    return cliEnvelope('init', buildInitData(input), options);
  }

  function buildGitColocateData(input) {
    var src = input || {};
    return {
      schema: 'pqvcs/git-colocate/v1',
      already_colocated: Boolean(src.already_colocated),
      colocated: src.colocated !== undefined ? Boolean(src.colocated) : true
    };
  }

  function buildGitColocate(input, options) {
    return cliEnvelope('git colocate', buildGitColocateData(input), options);
  }

  function buildGitMappingData(input) {
    var src = input || {};
    var out = {
      entries: Array.isArray(src.entries)
        ? src.entries.map(function (e) {
            return { git: String(e.git || ''), revision: String(e.revision || '') };
          })
        : []
    };
    if (Array.isArray(src.warnings) && src.warnings.length > 0) {
      out.warnings = src.warnings;
    }
    return out;
  }

  function buildGitMapping(input, options) {
    return cliEnvelope('git mapping', buildGitMappingData(input), options);
  }

  function buildSparseData(input) {
    var src = input || {};
    var out = {
      schema: 'pqvcs/sparse/v1',
      enabled: Boolean(src.enabled),
      patterns: Array.isArray(src.patterns) ? src.patterns : []
    };
    if (src.cone !== undefined) out.cone = Boolean(src.cone);
    return out;
  }

  function buildSparse(subcommand, input, options) {
    var sub = String(subcommand || 'list').trim();
    return cliEnvelope('sparse ' + sub, buildSparseData(input), options);
  }

  function buildBisectStatusData(input) {
    var src = input || {};
    return {
      active: Boolean(src.active),
      good: Array.isArray(src.good) ? src.good : [],
      bad: Array.isArray(src.bad) ? src.bad : [],
      skipped: Array.isArray(src.skipped) ? src.skipped : [],
      midpoint: src.midpoint !== undefined ? src.midpoint : null,
      steps_left: Number(src.steps_left) || 0,
      culprit: src.culprit !== undefined ? src.culprit : null
    };
  }

  function buildBisectStatus(input, options) {
    return cliEnvelope('bisect status', buildBisectStatusData(input), options);
  }

  function buildAbsorbData(input) {
    var src = input || {};
    return {
      schema: 'pqvcs/absorb/v1',
      dry_run: Boolean(src.dry_run),
      noop: Boolean(src.noop),
      op_id: src.op_id !== undefined ? src.op_id : null,
      source_revision: src.source_revision || '',
      source_change_id: src.source_change_id || '',
      absorbed_hunk_count: Number(src.absorbed_hunk_count) || 0,
      skipped_hunk_count: Number(src.skipped_hunk_count) || 0,
      rewritten_count: Number(src.rewritten_count) || 0,
      absorbed_hunks: Array.isArray(src.absorbed_hunks) ? src.absorbed_hunks : [],
      rewritten_revisions: Array.isArray(src.rewritten_revisions) ? src.rewritten_revisions : [],
      skipped_hunks: Array.isArray(src.skipped_hunks) ? src.skipped_hunks : [],
      conflicts: Array.isArray(src.conflicts) ? src.conflicts : []
    };
  }

  function buildAbsorb(input, options) {
    return cliEnvelope('absorb', buildAbsorbData(input), options);
  }

  function buildRebaseData(input) {
    var src = input || {};
    return {
      schema: 'pqvcs/rebase/v1',
      dry_run: Boolean(src.dry_run),
      source_revision: src.source_revision || '',
      source_change_id: src.source_change_id || '',
      destination_revision: src.destination_revision || '',
      destination_change_id: src.destination_change_id || '',
      previous_parents: Array.isArray(src.previous_parents) ? src.previous_parents : [],
      planned_parents: Array.isArray(src.planned_parents) ? src.planned_parents : [],
      conflicts: Array.isArray(src.conflicts) ? src.conflicts : []
    };
  }

  function buildRebase(input, options) {
    return cliEnvelope('rebase', buildRebaseData(input), options);
  }

  function buildKeyListData(keys) {
    var list = Array.isArray(keys) ? keys : (keys && Array.isArray(keys.keys) ? keys.keys : []);
    return { keys: list };
  }

  function buildKeyList(keys, options) {
    return cliEnvelope('key list', buildKeyListData(keys), options);
  }

  function buildHostedData(subcommand, input) {
    var cmd = 'hosted ' + String(subcommand || 'status').trim();
    var src = input && typeof input === 'object' ? Object.assign({}, input) : {};
    var innerSchema = HOSTED_INNER_SCHEMAS[cmd];
    if (innerSchema) {
      return Object.assign({ schema: innerSchema }, src);
    }
    return src;
  }

  function buildHosted(subcommand, input, options) {
    var cmd = 'hosted ' + String(subcommand || 'status').trim();
    if (!supportsJson(cmd)) {
      return cliEnvelope(cmd, null, options);
    }
    return cliEnvelope(cmd, buildHostedData(subcommand, input), options);
  }

  var api = {
    SCHEMA: SCHEMA,
    HOSTED_INNER_SCHEMAS: HOSTED_INNER_SCHEMAS,
    supportsJson: supportsJson,
    cliEnvelope: cliEnvelope,
    cliErrorEnvelope: cliErrorEnvelope,
    prettyEnvelope: prettyEnvelope,
    buildStatusData: buildStatusData,
    buildStatus: buildStatus,
    buildProofShowData: buildProofShowData,
    buildProofShow: buildProofShow,
    buildProofVerifyData: buildProofVerifyData,
    buildProofVerify: buildProofVerify,
    buildProofCreateData: buildProofCreateData,
    buildProofCreate: buildProofCreate,
    buildRehearsePairsData: buildRehearsePairsData,
    buildRehearsePairs: buildRehearsePairs,
    buildRehearsePlanData: buildRehearsePlanData,
    buildRehearsePlan: buildRehearsePlan,
    buildRehearsePr: buildRehearsePr,
    buildPr: buildPr,
    buildDoctorData: buildDoctorData,
    buildDoctor: buildDoctor,
    buildVerifyData: buildVerifyData,
    buildVerify: buildVerify,
    buildWhoData: buildWhoData,
    buildWho: buildWho,
    buildVersionData: buildVersionData,
    buildVersion: buildVersion,
    buildInitData: buildInitData,
    buildInit: buildInit,
    buildGitColocateData: buildGitColocateData,
    buildGitColocate: buildGitColocate,
    buildGitMappingData: buildGitMappingData,
    buildGitMapping: buildGitMapping,
    buildSparseData: buildSparseData,
    buildSparse: buildSparse,
    buildBisectStatusData: buildBisectStatusData,
    buildBisectStatus: buildBisectStatus,
    buildAbsorbData: buildAbsorbData,
    buildAbsorb: buildAbsorb,
    buildRebaseData: buildRebaseData,
    buildRebase: buildRebase,
    buildKeyListData: buildKeyListData,
    buildKeyList: buildKeyList,
    buildHostedData: buildHostedData,
    buildHosted: buildHosted
  };

  if (typeof module !== 'undefined' && module.exports) {
    module.exports = api;
  }
  if (root) {
    root.OrdCliEnvelope = api;
  }
})(typeof window !== 'undefined' ? window : globalThis);
