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

  var CANONICAL_COMMANDS = [
    'abandon', 'absorb', 'agent', 'agent checkpoint', 'agent checkpoint list', 'agent close', 'agent compare', 'agent diff',
    'agent list', 'agent policy', 'agent promote', 'agent review', 'agent rollback', 'agent show', 'agent watch', 'apply',
    'bisect bad', 'bisect good', 'bisect reset', 'bisect run', 'bisect skip', 'bisect start', 'bisect status', 'branch create',
    'branch delete', 'branch list', 'branch rename', 'branch set', 'branch track', 'branch untrack', 'bugreport', 'bundle create',
    'bundle import', 'bundle list-refs', 'bundle verify', 'cherry-pick', 'clean', 'clone', 'completions', 'config get',
    'config list', 'config path', 'config set', 'config unset', 'context', 'describe', 'diff', 'doctor',
    'duplicate', 'edit', 'evolog', 'fetch', 'file annotate', 'file check-ignore', 'file list', 'file search',
    'file show', 'file track', 'file untrack', 'fix', 'gc', 'git clone', 'git colocate', 'git fetch',
    'git lfs', 'git mapping', 'git pull', 'git push', 'git remote', 'git remote add', 'git remote list', 'git remote remove',
    'git remote rename', 'git remote set-url', 'git remote show', 'git setup-signing', 'git sparse add', 'git sparse disable', 'git sparse init', 'git sparse list',
    'git sparse set', 'git submodule', 'git sync', 'hosted disable-sync', 'hosted enable-sync', 'hosted enroll', 'hosted login', 'hosted policy-import',
    'hosted policy-pull', 'hosted preview', 'hosted proof-push', 'hosted status', 'hosted sync-status', 'hosted trust-publisher', 'hosted unenroll', 'init',
    'key export', 'key export-manifest', 'key import', 'key label', 'key list', 'key revoke', 'key rotate', 'key trust',
    'key untrust', 'log', 'merge', 'next', 'op abandon', 'op diff', 'op log', 'op restore',
    'op show', 'pr check', 'pr checkout', 'pr checks', 'pr close', 'pr comments', 'pr create', 'pr diff',
    'pr edit', 'pr list', 'pr merge', 'pr ready', 'pr reopen', 'pr reply', 'pr resolve-thread', 'pr review',
    'pr status', 'pr sync', 'pr view', 'prev', 'proof create', 'proof protect', 'proof show', 'proof verify',
    'proof warrant', 'provenance', 'pull', 'push', 'range-diff', 'rebase', 'redo', 'rehearse inventory',
    'rehearse package', 'rehearse pairs', 'rehearse plan', 'rehearse pr', 'resolve', 'restore', 'revert', 'save',
    'shelve apply', 'shelve drop', 'shelve list', 'shelve pop', 'shelve push', 'shelve show', 'show', 'sparse add',
    'sparse disable', 'sparse init', 'sparse list', 'sparse set', 'split', 'squash', 'stash apply', 'stash clear',
    'stash drop', 'stash list', 'stash pop', 'stash push', 'stash show', 'status', 'switch', 'tag delete',
    'tag list', 'tag set', 'tag show', 'tag verify', 'undo', 'verify', 'version', 'who',
    'workspace add', 'workspace forget', 'workspace list', 'workspace prune', 'workspace remove', 'workspace rename', 'workspace resolve', 'workspace root',
    'workspace update-stale'
  ];

  var CANONICAL_COMMAND_SET = {};
  CANONICAL_COMMANDS.forEach(function (cmd) { CANONICAL_COMMAND_SET[cmd] = true; });

  var UNSUPPORTED_JSON_COMMANDS = {
    'file show': true, completions: true, agent: true, 'git lfs': true, 'git submodule': true,
    'proof protect': true, 'split -p': true, 'split --patch': true, 'hosted enroll': true,
    'hosted unenroll': true, 'hosted trust-publisher': true, 'hosted disable-sync': true, 'hosted enable-sync': true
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

  function canonicalCommandTag(command) {
    var cmd = normalizeCommand(command);
    if (cmd === 'split -p' || cmd === 'split --patch') return 'split';
    return cmd;
  }

  function isCanonicalCommand(command) {
    return Boolean(CANONICAL_COMMAND_SET[canonicalCommandTag(command)]);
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
    var cmd = canonicalCommandTag(command) || String(command || '');
    var errObj = { kind: String(kind || 'cli_error'), message: String(message || 'command failed') };
    if (typeof hint === 'string' && hint.length > 0) errObj.hint = hint;
    return serialize({ schema: SCHEMA, command: cmd, ok: false, error: errObj }, options);
  }

  function cliEnvelope(command, data, options) {
    var cmd = normalizeCommand(command);
    if (!supportsJson(cmd)) {
      var label = cmd || String(command || '');
      return cliErrorEnvelope(
        canonicalCommandTag(label),
        'json_unsupported',
        "'ord " + label + "' does not support --json output",
        "Run 'ord " + label + "' without --json for human-readable output.",
        options
      );
    }
    return serialize({ schema: SCHEMA, command: canonicalCommandTag(cmd), ok: true, data: data === undefined ? null : data }, options);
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

  function buildStatus(input, options) { return cliEnvelope('status', buildStatusData(input), options); }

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
        repository: 'present_unverified', proposal: 'present_unverified', policy: 'present_unverified',
        warrant: 'present_unverified', authorization: 'present_unverified', integration: 'present_unverified',
        durability: 'present_unverified', publication: 'present_unverified'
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

  function buildRehearseInventoryData(input) {
    var src = input || {};
    var candidates = Array.isArray(src.candidates) ? src.candidates : [];
    var total = typeof src.total === 'number' ? src.total : candidates.length;
    var limit = typeof src.limit === 'number' ? src.limit : 256;
    var omitted = typeof src.omitted === 'number' ? src.omitted : Math.max(0, total - candidates.length);
    return {
      schema: 'pqvcs/rehearsal-inventory/v1',
      limit: limit,
      total: total,
      truncated: src.truncated !== undefined ? Boolean(src.truncated) : omitted > 0,
      omitted: omitted,
      candidates: candidates
    };
  }

  function buildRehearseInventory(input, options) { return cliEnvelope('rehearse inventory', buildRehearseInventoryData(input), options); }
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
      active: Boolean(src.active), good: Array.isArray(src.good) ? src.good : [],
      bad: Array.isArray(src.bad) ? src.bad : [], skipped: Array.isArray(src.skipped) ? src.skipped : [],
      midpoint: src.midpoint !== undefined ? src.midpoint : null,
      steps_left: Number(src.steps_left) || 0, culprit: src.culprit !== undefined ? src.culprit : null
    };
  }
  function buildBisectStatus(input, options) { return cliEnvelope('bisect status', buildBisectStatusData(input), options); }

  function buildAbsorbData(input) {
    var src = input || {};
    return {
      schema: 'pqvcs/absorb/v1', dry_run: Boolean(src.dry_run), noop: Boolean(src.noop),
      op_id: src.op_id !== undefined ? src.op_id : null,
      source_revision: src.source_revision || '', source_change_id: src.source_change_id || '',
      absorbed_hunk_count: Number(src.absorbed_hunk_count) || 0, skipped_hunk_count: Number(src.skipped_hunk_count) || 0,
      rewritten_count: Number(src.rewritten_count) || 0,
      absorbed_hunks: Array.isArray(src.absorbed_hunks) ? src.absorbed_hunks : [],
      rewritten_revisions: Array.isArray(src.rewritten_revisions) ? src.rewritten_revisions : [],
      skipped_hunks: Array.isArray(src.skipped_hunks) ? src.skipped_hunks : [],
      conflicts: Array.isArray(src.conflicts) ? src.conflicts : []
    };
  }
  function buildAbsorb(input, options) { return cliEnvelope('absorb', buildAbsorbData(input), options); }

  function buildRebaseData(input) {
    var src = input || {};
    return {
      schema: 'pqvcs/rebase/v1', dry_run: Boolean(src.dry_run),
      source_revision: src.source_revision || '', source_change_id: src.source_change_id || '',
      destination_revision: src.destination_revision || '', destination_change_id: src.destination_change_id || '',
      previous_parents: Array.isArray(src.previous_parents) ? src.previous_parents : [],
      planned_parents: Array.isArray(src.planned_parents) ? src.planned_parents : [],
      conflicts: Array.isArray(src.conflicts) ? src.conflicts : []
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
    var changes = (Array.isArray(src.working_copy_changes) ? src.working_copy_changes : []).map(function (c) {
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
    var runs = (Array.isArray(src.runs) ? src.runs : []).map(function (r) {
      var item = r || {}, runId = String(item.run_id || ''), pfx = shortPrefix(runId, 8) || 'run';
      var cps = (Array.isArray(item.checkpoints) ? item.checkpoints : []).map(function (cp, i) {
        var c = cp || {};
        return {
          name: String(c.name || c.id || ('cp_' + (i + 1))),
          message: c.message !== undefined ? c.message : (c.label !== undefined ? c.label : null),
          created_at: String(c.created_at || item.started_at || '2026-12-23T14:15:00Z'),
          op_id: String(c.op_id || ('op_' + pfx + '_cp_' + (i + 1))), view_id: String(c.view_id || ('view_' + pfx + '_cp_' + (i + 1)))
        };
      });
      var files = Array.isArray(item.files) ? item.files : [];
      var paths = Array.isArray(item.changed_paths) ? item.changed_paths.map(String) : files.map(function (f) { return String((f && f.path) || ''); });
      var added = typeof item.added_lines === 'number' ? item.added_lines : files.reduce(function (a, f) { return a + (Number(f && f.added) || 0); }, 0);
      var removed = typeof item.removed_lines === 'number' ? item.removed_lines : files.reduce(function (a, f) { return a + (Number(f && f.removed) || 0); }, 0);
      return {
        run_id: runId, workload: item.workload !== undefined ? item.workload : null, status: String(item.status || 'ended'),
        started_at: String(item.started_at || '2026-12-23T14:00:00Z'), ended_at: item.ended_at !== undefined ? item.ended_at : null,
        start_op: String(item.start_op || ('op_' + pfx + '_start')), end_op: item.end_op !== undefined ? item.end_op : ('op_' + pfx + '_end'),
        operations: typeof item.operations === 'number' ? item.operations : (Number(item.ops) || 0),
        undone: Boolean(item.undone), duration_secs: item.duration_secs !== undefined ? item.duration_secs : null,
        description: item.description !== undefined ? item.description : (item.message !== undefined ? item.message : null),
        command: Array.isArray(item.command) ? item.command.map(String) : null, exit_code: item.exit_code !== undefined ? item.exit_code : null,
        timed_out: Boolean(item.timed_out), timeout_ms: item.timeout_ms !== undefined ? item.timeout_ms : null,
        discarded: Boolean(item.discarded), workspace: String(item.workspace || ('agent-' + pfx)),
        scope: Array.isArray(item.scope) ? item.scope.map(String) : [], deny_paths: Array.isArray(item.deny_paths) ? item.deny_paths.map(String) : [],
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
        shared_paths: (Array.isArray(ov.shared_paths) ? ov.shared_paths : []).map(function (s) { return { path: String(s.path || ''), runs: Array.isArray(s.runs) ? s.runs.map(String) : [], outputs_match: Boolean(s.outputs_match) }; }),
        unique_paths: (Array.isArray(ov.unique_paths) ? ov.unique_paths : []).map(function (u) { return { run_id: String(u.run_id || ''), paths: Array.isArray(u.paths) ? u.paths.map(String) : [] }; })
      }
    };
    if (Array.isArray(src.comparisons)) {
      out.comparisons = src.comparisons.map(function (p) {
        var pair = p || {}, sum = pair.summary || {};
        var files = (Array.isArray(pair.files) ? pair.files : []).map(function (f) {
          var e = { path: String((f && f.path) || ''), change: String((f && f.change) || 'modified'), before_kind: f && f.before_kind !== undefined ? f.before_kind : 'file', after_kind: f && f.after_kind !== undefined ? f.after_kind : 'file', binary: Boolean(f && f.binary), insertions: f && f.insertions !== undefined ? f.insertions : 0, deletions: f && f.deletions !== undefined ? f.deletions : 0 };
          if (f && f.old_path != null) e.old_path = String(f.old_path);
          if (f && typeof f.similarity === 'number') e.similarity = f.similarity;
          if (f && 'patch' in f) e.patch = f.patch !== undefined ? f.patch : null;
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
    var discarded = Array.isArray(src.discarded_runs) ? src.discarded_runs.map(String) : [], keepWs = Boolean(src.keep_workspaces);
    var rawWs = Array.isArray(src.removed_workspaces) ? src.removed_workspaces : [];
    if (dryRun) {
      var wc = buildWcDiffFields(src);
      return {
        dry_run: true, run_id: runId, workspace: wsName, target_op_id: targetOp, view_id: viewId, save: Boolean(src.save),
        discarded_runs: discarded, keep_workspaces: keepWs,
        removed_workspaces: rawWs.map(function (w) { var it = typeof w === 'string' ? { name: w } : (w || {}); return { name: String(it.name || ''), path: it.path !== undefined ? it.path : null }; }),
        working_copy_changes: wc.working_copy_changes, working_copy_summary: wc.working_copy_summary
      };
    }
    var co = src.checkout || {};
    return {
      dry_run: false, run_id: runId, workspace: wsName, op_id: String(src.op_id || ('op_promote_' + pfx)), target_op_id: targetOp, view_id: viewId,
      save_op_id: src.save_op_id !== undefined ? src.save_op_id : null, discarded_runs: discarded, keep_workspaces: keepWs,
      removed_workspaces: rawWs.map(function (w, i) {
        var it = typeof w === 'string' ? { name: w } : (w || {});
        return { name: String(it.name || ''), path: it.path !== undefined ? it.path : null, removed_directory: it.removed_directory !== undefined ? Boolean(it.removed_directory) : true, git_worktree_removed: Boolean(it.git_worktree_removed), op_id: String(it.op_id || ('op_rm_ws_' + (i + 1))) };
      }),
      checkout: { written: Number(co.written) || 0, removed: Number(co.removed) || 0, rescued: Number(co.rescued) || 0, unmaterialized: Number(co.unmaterialized) || 0, pending: Number(co.pending) || 0 }
    };
  }

  function buildAgentPromote(input, options) { return cliEnvelope('agent promote', buildAgentPromoteData(input), options); }

  function buildMergeData(input) {
    var src = input || {}, dryRun = Boolean(src.dry_run), upToDate = Boolean(src.up_to_date);
    var autoResolved = Array.isArray(src.auto_resolved) ? src.auto_resolved.map(String) : [], rawConflicts = Array.isArray(src.conflicts) ? src.conflicts : [];
    if (dryRun) {
      if (upToDate) return { schema: 'pqvcs/merge/v1', dry_run: true, up_to_date: true, conflicts: [], auto_resolved: [] };
      var wc = buildWcDiffFields(src);
      return {
        schema: 'pqvcs/merge/v1', dry_run: true, up_to_date: false, summary: String(src.summary || '').replace(/\s+$/, ''),
        conflicts: rawConflicts.map(function (c) { return { revision: String((c && c.revision) || ''), paths: Array.isArray(c && c.paths) ? c.paths.map(String) : [] }; }),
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
        return { revision: String(it.revision || ''), is_working_copy: it.is_working_copy !== undefined ? Boolean(it.is_working_copy) : String(it.revision || '') === wcRev, paths: Array.isArray(it.paths) ? it.paths.map(String) : [] };
      }),
      auto_resolved: autoResolved
    };
  }

  function buildMerge(input, options) { return cliEnvelope('merge', buildMergeData(input), options); }

  var api = {
    SCHEMA: SCHEMA, CANONICAL_COMMANDS: CANONICAL_COMMANDS, HOSTED_INNER_SCHEMAS: HOSTED_INNER_SCHEMAS,
    isCanonicalCommand: isCanonicalCommand, supportsJson: supportsJson, cliEnvelope: cliEnvelope, cliErrorEnvelope: cliErrorEnvelope, prettyEnvelope: prettyEnvelope,
    buildStatusData: buildStatusData, buildStatus: buildStatus,
    buildProofShowData: buildProofShowData, buildProofShow: buildProofShow,
    buildProofVerifyData: buildProofVerifyData, buildProofVerify: buildProofVerify,
    buildProofCreateData: buildProofCreateData, buildProofCreate: buildProofCreate,
    buildRehearseInventoryData: buildRehearseInventoryData, buildRehearseInventory: buildRehearseInventory,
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
    buildMergeData: buildMergeData, buildMerge: buildMerge
  };

  if (typeof module !== 'undefined' && module.exports) {
    module.exports = api;
  }
  if (root) {
    root.OrdCliEnvelope = api;
  }
})(typeof window !== 'undefined' ? window : globalThis);
