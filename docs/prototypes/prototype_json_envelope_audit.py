#!/usr/bin/env python3
"""Audit simulated `ord --json` outputs in `docs/prototypes/` against `ordinality.cli.v1`.

Verifies that:
  1. `docs/prototypes/cli-envelope.js` exists and is loaded by `index.html` and `HowItWorks.html`.
  2. No prototype JS/HTML file contains known drifted schemas or fields:
     - `ord/proof-show/v1-draft`
     - `overlay_cap_mib` (except inside `cli-envelope.js` input conversion)
     - `cliEnvelope('key list'` used for `key trust` / `key untrust`
     - Bare `JSON.stringify` of CLI payloads outside `cli-envelope.js`
  3. Executing `docs/prototypes/cli-envelope.js` under Node.js confirms:
     - `cliEnvelope` emits `{ schema: "ordinality.cli.v1", command, ok: true, data }`
     - `cliErrorEnvelope` emits `{ schema: "ordinality.cli.v1", command, ok: false, error: { kind, message, ... } }`
     - Commands with `supports_json == false` in `crates/pqvcs-cli/src/cli/metadata.rs`
       (e.g. `key trust`, `key untrust`, `proof protect`, `split -p`, `hosted enroll`)
       return `ok: false` with `error.kind === "json_unsupported"`
     - Every typed builder (`status`, `proof show`, `proof verify`, `proof create`,
       `rehearse pairs`, `rehearse plan`, `doctor`, `verify`, `who`, `version`, `init`,
       `git colocate`, `git mapping`, `sparse`, `bisect`, `absorb`, `rebase`,
       `key list`, `hosted *`, `pr *`) emits a valid `ordinality.cli.v1` envelope
       with canonical Rust inner schemas and snake_case fields.
"""

from __future__ import annotations

import argparse
import html as html_lib
import importlib.util
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys

PROTOTYPE_DIR = Path(__file__).resolve().parent
REPO_ROOT = PROTOTYPE_DIR.parent.parent

_CLI_CONTRACT_JSON_CACHE: dict[Path, object] = {}


def _load_cli_contract_json(repo_root: Path = REPO_ROOT):
    resolved = repo_root.resolve()
    cached = _CLI_CONTRACT_JSON_CACHE.get(resolved)
    if cached is not None:
        return cached
    module_path = resolved / "scripts" / "cli_contract_json.py"
    if not module_path.is_file():
        module_path = REPO_ROOT / "scripts" / "cli_contract_json.py"
    spec = importlib.util.spec_from_file_location("_proto_cli_contract_json", module_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"unable to load cli_contract_json from {module_path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    _CLI_CONTRACT_JSON_CACHE[resolved] = module
    return module


def _derive_metadata_json_command_lists(repo_root: Path = REPO_ROOT) -> tuple[list[str], list[str], list[str]]:
    """Derive (unsupported_cmds, supported_cmds, valid_command_tags) from Rust metadata.rs & command_name.rs."""
    ccj = _load_cli_contract_json(repo_root)
    contract = ccj.load_json_contract(repo_root)

    unsupported: list[str] = sorted(contract.unsupported_json_commands)
    if not ccj.command_supports_json(("split",), {"-p"}, contract):
        unsupported.append("split -p")
    if not ccj.command_supports_json(("split",), {"--patch"}, contract):
        unsupported.append("split --patch")

    supported: list[str] = []
    for cmd_tag in sorted(contract.canonical_command_names):
        parts = tuple(cmd_tag.replace(".", " ").split())
        if ccj.command_supports_json(parts, set(), contract):
            supported.append(cmd_tag)

    return unsupported, supported, sorted(contract.canonical_command_names)

_FORBIDDEN_DRIFT_PATTERNS: tuple[tuple[str, re.Pattern[str], frozenset[str]], ...] = (
    (
        "invented_proof_show_draft_schema",
        re.compile(r"ord/proof-show/v1-draft"),
        frozenset(),
    ),
    (
        "rehearse_overlay_cap_mib_unit_drift",
        re.compile(r"\boverlay_cap_mib\b"),
        frozenset({"cli-envelope.js"}),
    ),
    (
        "unwrapped_cli_json_missing_schema",
        re.compile(r"JSON\.stringify\(\s*\{\s*(?:ok\s*:\s*true|command\s*:)"),
        frozenset(),
    ),
    (
        "mixed_text_and_json_stringify_output",
        re.compile(r"(?:['\"]\\n['\"]\s*\+\s*JSON\.stringify\s*\(|\\n\$\{\s*JSON\.stringify\s*\()"),
        frozenset(),
    ),
    (
        "bare_pr_or_cmd_json_output",
        re.compile(
            r"(?:renderOutput|(?:ctx\.)?setOutput)\s*\([^,]+,\s*\{"
        ),
        frozenset(),
    ),
    (
        "bare_append_cli_log_json_stringify",
        re.compile(r"appendCliLog\s*\([^,]+,\s*JSON\.stringify\("),
        frozenset(),
    ),
    (
        "key_trust_logged_as_key_list",
        re.compile(r"ord key (?:un)?trust[^\n]{0,120}cliEnvelope\(\s*['\"]key list['\"]"),
        frozenset(),
    ),
    (
        "inline_agent_compare_payload",
        re.compile(r"cliEnvelope\(\s*['\"]agent compare['\"]"),
        frozenset({"cli-envelope.js"}),
    ),
    (
        "inline_agent_promote_payload",
        re.compile(r"cliEnvelope\(\s*['\"]agent promote['\"]"),
        frozenset({"cli-envelope.js"}),
    ),
    (
        "inline_merge_payload",
        re.compile(r"cliEnvelope\(\s*['\"]merge['\"]"),
        frozenset({"cli-envelope.js"}),
    ),
    (
        "fabricated_proof_verify_contract",
        re.compile(r"pqvcs/proof-verify/v1"),
        frozenset(),
    ),
    (
        "fabricated_max_envelope_bytes",
        re.compile(r"\bmax_envelope_bytes\b"),
        frozenset(),
    ),
)

_NODE_CONTRACT_SCRIPT = r"""
const path = require('path');
const env = require(process.argv[1]);
const unsupportedFromRust = JSON.parse(process.argv[2] || '[]');
const supportedFromRust = JSON.parse(process.argv[3] || '[]');
const validCommandTags = new Set(JSON.parse(process.argv[4] || '[]'));

const errors = [];
function assert(cond, msg) {
  if (!cond) errors.push(msg);
}
function parseEnv(raw, expectedCmd, expectOk = true) {
  let obj;
  try {
    obj = JSON.parse(raw);
  } catch (err) {
    errors.push(`invalid JSON for ${expectedCmd}: ${err.message}`);
    return null;
  }
  assert(obj && obj.schema === 'ordinality.cli.v1', `${expectedCmd}: schema must be ordinality.cli.v1`);
  assert(obj.command === expectedCmd, `${expectedCmd}: command mismatch (${obj.command})`);
  if (expectOk && validCommandTags.size > 0) {
    assert(validCommandTags.has(obj.command), `${expectedCmd}: command tag ${obj.command} is not in crates/pqvcs-cli/src/cli/command_name.rs`);
  }
  assert(obj.ok === expectOk, `${expectedCmd}: expected ok=${expectOk}, got ${obj.ok}`);
  if (expectOk) {
    assert('data' in obj && !('error' in obj), `${expectedCmd}: success envelope must have data and no error`);
  } else {
    assert(obj.error && typeof obj.error.kind === 'string' && typeof obj.error.message === 'string', `${expectedCmd}: error envelope missing kind/message`);
  }
  return obj;
}

// 1. Verify cli-envelope.js supportsJson matches crates/pqvcs-cli/src/cli/metadata.rs exactly
assert(unsupportedFromRust.length > 0, 'failed to load unsupported --json commands from Rust metadata.rs');
for (const cmd of unsupportedFromRust) {
  assert(env.supportsJson(cmd) === false, `supportsJson(${cmd}) must be false (per metadata.rs)`);
  const errObj = parseEnv(env.cliEnvelope(cmd, { dummy: 1 }), cmd, false);
  if (errObj) {
    assert(errObj.error.kind === 'json_unsupported', `${cmd}: expected error.kind=json_unsupported, got ${errObj.error.kind}`);
  }
}
assert(supportedFromRust.length > 0, 'failed to load supported --json commands from Rust command_name.rs');
for (const cmd of supportedFromRust) {
  assert(env.supportsJson(cmd) === true, `supportsJson(${cmd}) must be true (per metadata.rs)`);
}

// 2. Typed builders
const st = parseEnv(env.buildStatus({ working_copy: 'ord-change-4091', changes: [{ path: 'src/a.rs', kind: 'modified' }] }), 'status');
if (st) {
  assert(typeof st.data.working_copy === 'string' && typeof st.data.working_copy_prefix === 'string', 'status missing working_copy/working_copy_prefix');
  assert(Array.isArray(st.data.changes) && Array.isArray(st.data.conflicts) && Array.isArray(st.data.warnings), 'status missing changes/conflicts/warnings');
  assert(st.data.git && st.data.git.head && typeof st.data.git.head.branch === 'string', 'status missing git.head.branch');
}

const ps = parseEnv(env.buildProofShow({ bundle_id: 'pcc_1', warrant_paths: ['src/auth/*'] }), 'proof show');
if (ps) {
  assert(ps.data.diagnostic_only === true, 'proof show missing diagnostic_only: true');
  assert(ps.data.schema === 'pqvcs/change-proof/v1', 'proof show schema must be pqvcs/change-proof/v1');
  assert(ps.data.ids && ps.data.evidence_statuses && ps.data.warrant_scope && ps.data.publication, 'proof show missing canonical snake_case fields');
  assert(!('diagnosticOnly' in ps.data) && !('evidenceStatuses' in ps.data), 'proof show must not emit camelCase fields');
}

const EVIDENCE_KEYS = ['repository', 'proposal', 'policy', 'warrant', 'authorization', 'integration', 'durability', 'publication'];
const BUDGET_KEYS = ['max_bytes', 'max_framed_items', 'max_paths', 'max_objects', 'max_path_bytes', 'max_path_segment_bytes', 'max_nesting', 'max_proof_path_nodes', 'max_proof_work'];
const DOCTOR_COUNT_KEYS = ['dead_agent_run', 'unsaved_files', 'unpublished_revision', 'interrupted_checkout', 'interrupted_git_export', 'parked_git_commit', 'stale_lock_or_root', 'stale_git_tracking'];
const FORBIDDEN_DOCTOR_KEYS = ['strict', 'fix', 'dry_run', 'repaired_count', 'orphan_count'];

function assertEvidenceMap(ev, label, expectedStatus) {
  assert(ev && typeof ev === 'object', `${label}: evidence must be an object`);
  for (const k of EVIDENCE_KEYS) {
    assert(ev && ev[k] && typeof ev[k] === 'object' && typeof ev[k].status === 'string', `${label}: evidence.${k} must be { status } object`);
    if (expectedStatus) {
      assert(ev[k].status === expectedStatus, `${label}: evidence.${k}.status must be ${expectedStatus}, got ${ev[k].status}`);
    }
  }
}

function assertResourceBudget(budget, label) {
  assert(budget && typeof budget === 'object', `${label}: resource_budget must be an object`);
  for (const k of BUDGET_KEYS) {
    assert(typeof budget[k] === 'number', `${label}: resource_budget.${k} must be a number`);
  }
  assert(!('max_envelope_bytes' in budget) && !('network_calls' in budget), `${label}: resource_budget must not contain fabricated keys`);
}

function assertProofInput(inp, label) {
  assert(inp && typeof inp === 'object', `${label}: input must be an object`);
  assert(typeof inp.format === 'string' && inp.format.startsWith('pqvcs/change-proof/'), `${label}: input.format mismatch (${inp.format})`);
  assert(inp.canonical === true, `${label}: input.canonical must be true`);
  assert(typeof inp.digest_basis === 'string' && inp.digest_basis.startsWith('pqvcs/change-proof/'), `${label}: input.digest_basis mismatch (${inp.digest_basis})`);
  assert(!('version' in inp) && !('profile' in inp), `${label}: input must not contain fabricated version/profile keys`);
}

const pv = parseEnv(env.buildProofVerify({ accepted: true }), 'proof verify');
if (pv) {
  assert(pv.data.contract === 'pqvcs/read-only-verifier-contract/v1', `proof verify contract mismatch (${pv.data.contract})`);
  assert(pv.data.accepted === true && pv.data.status === 'accepted' && pv.data.code === 'OK', 'proof verify accepted status/code mismatch');
  assert(typeof pv.data.proof_digest === 'string' && typeof pv.data.capsule_digest === 'string', 'proof verify missing proof_digest/capsule_digest');
  assertEvidenceMap(pv.data.evidence, 'proof verify accepted', 'verified');
  assert(pv.data.verifier_status && pv.data.verifier_status.integrity === 'verified' && pv.data.verifier_status.authorization === 'verified' && typeof pv.data.verifier_status.witness_quorum === 'string', 'proof verify missing verifier_status');
  assert(Array.isArray(pv.data.missing_dependencies), 'proof verify missing_dependencies must be array');
  assertResourceBudget(pv.data.resource_budget, 'proof verify accepted');
  assert('evaluation_time' in pv.data, 'proof verify missing evaluation_time');
  assertProofInput(pv.data.input, 'proof verify accepted');
}

const pvr = parseEnv(env.buildProofVerify({ accepted: false }), 'proof verify', false);
if (pvr) {
  assert(pvr.error.kind === 'proof_refused', `proof verify refusal error.kind must be proof_refused, got ${pvr.error.kind}`);
  assert(typeof pvr.error.message === 'string' && pvr.error.message.length > 0, 'proof verify refusal missing error.message');
  assert(pvr.error.contract === 'pqvcs/read-only-verifier-contract/v1', `proof verify refusal contract mismatch (${pvr.error.contract})`);
  assert(pvr.error.accepted === false && pvr.error.status === 'refused', 'proof verify refusal accepted/status mismatch');
  assert(/^ERR_(?:PCC|ACW)_[A-Z0-9_]+$/.test(pvr.error.code), `proof verify refusal code must be canonical ERR_PCC_* or ERR_ACW_*, got ${pvr.error.code}`);
  assert(typeof pvr.error.field === 'string' && pvr.error.field.length > 0, 'proof verify refusal missing field');
  assert('path' in pvr.error, 'proof verify refusal missing path');
  assert(typeof pvr.error.next_action === 'string' && pvr.error.next_action.length > 0, 'proof verify refusal missing next_action');
  assertEvidenceMap(pvr.error.evidence, 'proof verify refused');
  assert(Array.isArray(pvr.error.missing_dependencies), 'proof verify refusal missing_dependencies must be array');
  assertResourceBudget(pvr.error.resource_budget, 'proof verify refused');
  assert('evaluation_time' in pvr.error, 'proof verify refusal missing evaluation_time');
  assertProofInput(pvr.error.input, 'proof verify refused');
  assert('offset' in pvr.error, 'proof verify refusal missing offset');
  assert('cause' in pvr.error, 'proof verify refusal missing cause');
}

const pc = parseEnv(env.buildProofCreate({ proof_path: '.ord/proofs/p.ocp' }), 'proof create');
if (pc) {
  assert(pc.data.accepted === true && pc.data.proof_path === '.ord/proofs/p.ocp' && pc.data.durable_receipt, 'proof create missing canonical fields');
}

const rp = parseEnv(env.buildRehearsePairs({ overlay_cap_mib: 64, candidates: [{ index: 0 }], pairs: [{ class: 'clean-disjoint' }] }), 'rehearse pairs');
if (rp) {
  assert(rp.data.schema === 'pqvcs/rehearsal/v1' && rp.data.stage === 'pairs', 'rehearse pairs schema/stage mismatch');
  assert(rp.data.overlay_cap_bytes === 64 * 1024 * 1024, 'rehearse pairs overlay_cap_bytes must be bytes');
  assert(!('overlay_cap_mib' in rp.data), 'rehearse pairs must not emit overlay_cap_mib');
  assert(rp.data.totals && rp.data.totals.clean_disjoint === 1 && rp.data.totals.pairs === 1, 'rehearse pairs missing totals');
}

const rpl = parseEnv(env.buildRehearsePlan({ overlay_cap_bytes: 67108864, candidates: [], pairs: [] }), 'rehearse plan');
if (rpl) {
  assert(rpl.data.schema === 'pqvcs/rehearsal/v1' && rpl.data.stage === 'plan', 'rehearse plan schema/stage mismatch');
}

const doc = parseEnv(env.buildDoctor({ healthy: true, checks: [] }), 'doctor');
if (doc) {
  assert(doc.data.schema === 'ordinality.doctor.v1', 'doctor schema mismatch');
  assert(typeof doc.data.healthy === 'boolean', 'doctor missing healthy');
  assert(typeof doc.data.in_repository === 'boolean', 'doctor missing in_repository');
  assert(typeof doc.data.blocking_gc === 'boolean', 'doctor missing blocking_gc');
  assert(Array.isArray(doc.data.orphans), 'doctor missing orphans array');
  assert(Array.isArray(doc.data.checks), 'doctor missing checks array');
  assert('git_version' in doc.data, 'doctor missing git_version');
  for (const badKey of FORBIDDEN_DOCTOR_KEYS) {
    assert(!(badKey in doc.data), `doctor must not emit fabricated key ${badKey}`);
  }
}

const docFull = parseEnv(
  env.buildDoctor({
    healthy: true,
    in_repository: true,
    blocking_gc: false,
    root: '/repo',
    colocated: true,
    counts: {},
    orphans: [],
    checks: [],
    git_version: 'git version 2.45.0',
    repair: { dry_run: true, cancelled: false, planned: [], repaired: [], skipped: [] }
  }),
  'doctor'
);
if (docFull) {
  assert(docFull.data.root === '/repo' && docFull.data.colocated === true, 'doctor full missing root/colocated');
  assert(docFull.data.counts && typeof docFull.data.counts === 'object', 'doctor full missing counts');
  for (const ck of DOCTOR_COUNT_KEYS) {
    assert(typeof docFull.data.counts[ck] === 'number', `doctor full missing counts.${ck}`);
  }
  assert(docFull.data.repair && typeof docFull.data.repair.dry_run === 'boolean' && typeof docFull.data.repair.cancelled === 'boolean' && Array.isArray(docFull.data.repair.planned) && Array.isArray(docFull.data.repair.repaired) && Array.isArray(docFull.data.repair.skipped), 'doctor full missing repair fields');
  for (const badKey of FORBIDDEN_DOCTOR_KEYS) {
    assert(!(badKey in docFull.data), `doctor full must not emit fabricated key ${badKey}`);
  }
}

const ver = parseEnv(env.buildVerify({ operations: 4, signers: [] }), 'verify');
if (ver) assert(ver.data.operations === 4 && Array.isArray(ver.data.signers), 'verify missing operations/signers');

const who = parseEnv(env.buildWho({}), 'who');
if (who) assert(who.data.schema === 'pqvcs/who/v1', 'who schema mismatch');

const v = parseEnv(env.buildVersion({}), 'version');
if (v) assert(v.data.binary === 'ord' && v.data.product === 'Ordinality', 'version missing binary/product');

const ini = parseEnv(env.buildInit({}), 'init');
if (ini) assert(ini.data.schema === 'pqvcs/init/v1', 'init schema mismatch');

const gc = parseEnv(env.buildGitColocate({}), 'git colocate');
if (gc) assert(gc.data.schema === 'pqvcs/git-colocate/v1', 'git colocate schema mismatch');

const gm = parseEnv(env.buildGitMapping({ entries: [{ git: 'abc', revision: 'rev1' }] }), 'git mapping');
if (gm) assert(Array.isArray(gm.data.entries) && gm.data.entries[0].git === 'abc', 'git mapping missing entries');

const sp = parseEnv(env.buildSparse('list', { enabled: true, patterns: ['src/'] }), 'sparse list');
if (sp) assert(sp.data.schema === 'pqvcs/sparse/v1' && sp.data.enabled === true, 'sparse schema mismatch');

const bs = parseEnv(env.buildBisectStatus({ active: false }), 'bisect status');
if (bs) assert(bs.data.active === false && Array.isArray(bs.data.good), 'bisect status mismatch');

const ab = parseEnv(env.buildAbsorb({ dry_run: true }), 'absorb');
if (ab) assert(ab.data.schema === 'pqvcs/absorb/v1' && ab.data.dry_run === true, 'absorb schema mismatch');

const rb = parseEnv(env.buildRebase({ dry_run: true }), 'rebase');
if (rb) assert(rb.data.schema === 'pqvcs/rebase/v1' && rb.data.dry_run === true, 'rebase schema mismatch');

const kl = parseEnv(env.buildKeyList([{ id: 'k1' }]), 'key list');
if (kl) assert(Array.isArray(kl.data.keys) && kl.data.keys.length === 1, 'key list must wrap keys in { keys: [...] }');

const pr = parseEnv(env.buildPr('list', { prs: [] }), 'pr list');
if (pr) assert(Array.isArray(pr.data.prs), 'pr list data mismatch');

const hp = parseEnv(env.buildHosted('preview', { target: 'refs/heads/main' }), 'hosted preview');
if (hp) assert(hp.data.schema === 'ordinality.hosted-enrollment-preview.v1', 'hosted preview inner schema mismatch');

const hpi = parseEnv(env.buildHosted('policy-import', { dry_run: true }), 'hosted policy-import');
if (hpi) assert(hpi.data.schema === 'ordinality.hosted-policy-import.v1', 'hosted policy-import inner schema mismatch');

const hl = parseEnv(env.buildHosted('login', { logged_in: true }), 'hosted login');
if (hl) assert(hl.data.schema === 'ordinality.hosted-login.v1', 'hosted login inner schema mismatch');

const hpp = parseEnv(env.buildHosted('proof-push', { pushed: 1 }), 'hosted proof-push');
if (hpp) assert(hpp.data.schema === 'ordinality.hosted-proof-push.v1', 'hosted proof-push inner schema mismatch');

const hss = parseEnv(env.buildHosted('sync-status', { sync_enabled: true }), 'hosted sync-status');
if (hss) assert(hss.data.schema === 'ordinality.hosted-sync-status.v1', 'hosted sync-status inner schema mismatch');

const hs = parseEnv(env.buildHosted('status', { enrolled: true }), 'hosted status');
if (hs) assert(hs.data.enrolled === true, 'hosted status data mismatch');

const ac = parseEnv(
  env.buildAgentCompare({
    runs: [
      { run_id: 'aaaa1111bbbb2222', workload: 'local:a', status: 'ended', operations: 3, workspace: 'agent-aaaa1111', scope: ['src/**'], deny_paths: ['.ord/**'], checkpoints: [{ name: 'cp_01', message: 'init' }], files: [{ path: 'src/a.rs', added: 5, removed: 1 }] },
      { run_id: 'cccc3333dddd4444', workload: 'local:b', status: 'closed', operations: 2, workspace: 'agent-cccc3333', scope: ['src/**'], deny_paths: ['.ord/**'], checkpoints: [], files: [{ path: 'src/a.rs', added: 2, removed: 0 }, { path: 'src/b.rs', added: 4, removed: 0 }] }
    ],
    overlap: {
      shared_paths: [{ path: 'src/a.rs', runs: ['aaaa1111bbbb2222', 'cccc3333dddd4444'], outputs_match: false }],
      unique_paths: [{ run_id: 'cccc3333dddd4444', paths: ['src/b.rs'] }]
    },
    comparisons: [
      { left_run_id: 'aaaa1111bbbb2222', right_run_id: 'cccc3333dddd4444', files: [{ path: 'src/b.rs', change: 'added', before_kind: null, after_kind: 'file', binary: false, insertions: 4, deletions: 0, patch: '+fn b() {}' }] }
    ]
  }),
  'agent compare'
);
if (ac) {
  assert(Array.isArray(ac.data.runs) && ac.data.runs.length === 2, 'agent compare missing runs array');
  const r0 = ac.data.runs[0];
  assert(typeof r0.workspace === 'string' && typeof r0.base_view_id === 'string' && typeof r0.base_tree === 'string' && typeof r0.output_view_id === 'string' && typeof r0.output_tree === 'string', 'agent compare run missing canonical view/tree/workspace fields');
  assert(typeof r0.checkpoint_count === 'number' && Array.isArray(r0.checkpoints) && r0.checkpoint_count === 1, 'agent compare run missing checkpoint_count/checkpoints');
  assert(typeof r0.changed_file_count === 'number' && typeof r0.added_lines === 'number' && typeof r0.removed_lines === 'number' && typeof r0.binary_files === 'number' && Array.isArray(r0.changed_paths), 'agent compare run missing diff stat fields');
  assert(ac.data.base_alignment && typeof ac.data.base_alignment.aligned === 'boolean' && typeof ac.data.base_alignment.same_base_view === 'boolean' && Array.isArray(ac.data.base_alignment.bases), 'agent compare missing base_alignment');
  assert(ac.data.overlap && Array.isArray(ac.data.overlap.shared_paths) && Array.isArray(ac.data.overlap.unique_paths), 'agent compare missing overlap.shared_paths/unique_paths');
  assert(Array.isArray(ac.data.comparisons) && ac.data.comparisons.length === 1 && ac.data.comparisons[0].summary.files === 1, 'agent compare missing comparisons');
  assert(!('base_aligned' in ac.data) && !('pairwise_count' in ac.data), 'agent compare must not emit legacy drifted fields');
}

const apLive = parseEnv(
  env.buildAgentPromote({
    dry_run: false,
    run_id: 'aaaa1111bbbb2222',
    workspace: 'agent-aaaa1111',
    op_id: 'op_promote_1',
    target_op_id: 'op_target_1',
    view_id: 'view_1',
    save_op_id: 'op_save_1',
    discarded_runs: ['cccc3333dddd4444'],
    keep_workspaces: false,
    removed_workspaces: [{ name: 'agent-cccc3333', path: '.ord/workspaces/agent-cccc3333', removed_directory: true, git_worktree_removed: false, op_id: 'op_rm_1' }],
    checkout: { written: 2, removed: 0, rescued: 0, unmaterialized: 0, pending: 0 }
  }),
  'agent promote'
);
if (apLive) {
  assert(apLive.data.dry_run === false && apLive.data.op_id === 'op_promote_1' && apLive.data.save_op_id === 'op_save_1', 'agent promote live missing op_id/save_op_id');
  assert(Array.isArray(apLive.data.removed_workspaces) && apLive.data.removed_workspaces[0].removed_directory === true && typeof apLive.data.removed_workspaces[0].op_id === 'string', 'agent promote live removed_workspaces must be objects');
  assert(apLive.data.checkout && apLive.data.checkout.written === 2 && typeof apLive.data.checkout.pending === 'number', 'agent promote live missing checkout counts');
  assert(!('winner_run_id' in apLive.data) && !('cleaned_workspaces' in apLive.data), 'agent promote live must not emit legacy drifted fields');
}

const apDry = parseEnv(
  env.buildAgentPromote({
    dry_run: true,
    run_id: 'aaaa1111bbbb2222',
    workspace: 'agent-aaaa1111',
    save: true,
    discarded_runs: ['cccc3333dddd4444'],
    keep_workspaces: false,
    removed_workspaces: [{ name: 'agent-cccc3333', path: '.ord/workspaces/agent-cccc3333' }],
    working_copy_changes: [{ action: 'restore', path: 'src/a.rs' }]
  }),
  'agent promote'
);
if (apDry) {
  assert(apDry.data.dry_run === true && apDry.data.save === true, 'agent promote dry-run missing save');
  assert(Array.isArray(apDry.data.removed_workspaces) && apDry.data.removed_workspaces[0].name === 'agent-cccc3333' && !('op_id' in apDry.data.removed_workspaces[0]), 'agent promote dry-run removed_workspaces must be plan objects');
  assert(Array.isArray(apDry.data.working_copy_changes) && apDry.data.working_copy_summary && apDry.data.working_copy_summary.total === 1, 'agent promote dry-run missing wc_diff fields');
  assert(!('op_id' in apDry.data) && !('checkout' in apDry.data), 'agent promote dry-run must not emit live-only fields');
}

const mLive = parseEnv(
  env.buildMerge({
    dry_run: false,
    up_to_date: false,
    op_id: 'op_merge_1',
    working_copy: '#4092',
    summary: 'merged wave 1',
    created_revisions: ['#4092'],
    conflicts: [{ revision: '#4092', is_working_copy: true, paths: ['src/auth/token.rs'] }],
    auto_resolved: ['src/audit/events.rs']
  }),
  'merge'
);
if (mLive) {
  assert(mLive.data.schema === 'pqvcs/merge/v1' && mLive.data.dry_run === false && mLive.data.up_to_date === false, 'merge live missing schema/dry_run/up_to_date');
  assert(mLive.data.op_id === 'op_merge_1' && mLive.data.working_copy === '#4092' && Array.isArray(mLive.data.created_revisions), 'merge live missing op_id/working_copy/created_revisions');
  assert(Array.isArray(mLive.data.conflicts) && mLive.data.conflicts.length === 1 && mLive.data.conflicts[0].revision === '#4092' && mLive.data.conflicts[0].is_working_copy === true && Array.isArray(mLive.data.conflicts[0].paths), 'merge live conflicts must be array of objects');
  assert(Array.isArray(mLive.data.auto_resolved) && mLive.data.auto_resolved[0] === 'src/audit/events.rs', 'merge live missing auto_resolved');
  assert(!('from_rehearsal' in mLive.data) && !('drift_check' in mLive.data), 'merge live must not emit legacy drifted fields');
}

const mDry = parseEnv(
  env.buildMerge({
    dry_run: true,
    up_to_date: false,
    summary: 'would merge wave 2',
    conflicts: [{ revision: '#4093', paths: ['src/auth/token.rs'] }],
    auto_resolved: [],
    working_copy_changes: [{ action: 'restore', path: 'src/audit/events.rs' }]
  }),
  'merge'
);
if (mDry) {
  assert(mDry.data.schema === 'pqvcs/merge/v1' && mDry.data.dry_run === true && mDry.data.up_to_date === false, 'merge dry-run missing schema/dry_run/up_to_date');
  assert(Array.isArray(mDry.data.conflicts) && mDry.data.conflicts[0].revision === '#4093' && !('is_working_copy' in mDry.data.conflicts[0]), 'merge dry-run conflicts must be array of { revision, paths }');
  assert(Array.isArray(mDry.data.working_copy_changes) && mDry.data.working_copy_summary && mDry.data.working_copy_summary.total === 1, 'merge dry-run missing wc_diff fields');
}

const mUpToDate = parseEnv(env.buildMerge({ dry_run: true, up_to_date: true }), 'merge');
if (mUpToDate) {
  assert(mUpToDate.data.schema === 'pqvcs/merge/v1' && mUpToDate.data.dry_run === true && mUpToDate.data.up_to_date === true && Array.isArray(mUpToDate.data.conflicts), 'merge dry-run up_to_date mismatch');
}

console.log(JSON.stringify({ passed: errors.length === 0, errors }));
process.exit(errors.length === 0 ? 0 : 1);
"""


_VAR_ASSIGN_OBJECT_RE = re.compile(r"\b([A-Za-z_$][\w$]*)\s*=\s*\{")
_UNWRAPPED_CLI_PAYLOAD_FIELD_RE = re.compile(r"\bcommand\s*:\s*['\"]ord\b|\bok\s*:\s*true\b")
_CLI_ENVELOPE_SCHEMA_RE = re.compile(r"ordinality\.cli\.v1")
_INLINE_ENVELOPE_OPEN_RE = re.compile(r"\{\s*(?:['\"]?schema['\"]?\s*:\s*['\"]ordinality\.cli\.v1['\"])")
_CLI_ENVELOPE_CALL_RE = re.compile(r"\bcliEnvelope\s*\(\s*")
_EMIT_OR_BUILD_PR_RE = re.compile(r"\b(?:emitPr|buildPr|buildRehearsePr)\s*\(\s*")
_HTML_CODE_BLOCK_RE = re.compile(r"<code\b([^>]*)>([\s\S]*?)</code>", re.IGNORECASE)

# Narrow rollout baseline for pre-existing drifted prototype payloads tracked in a separate PR.
# Never applied when strict=True or when auditing temporary/test directories.
_KNOWN_LIVE_ROLLOUT_DRIFT: frozenset[tuple[str, str]] = frozenset(
    {
        ("HowItWorks.html", "html_json_envelope_schema"),
        ("pr-workbench.js", "passthrough_pr_payload_drift"),
        ("pr-workbench-cli.js", "passthrough_pr_payload_drift"),
        ("workbench-branches-history.js", "unvalidated_dynamic_cli_envelope"),
        ("workbench-branches-history.js", "unvalidated_inline_cli_v1_envelope"),
        ("resolver-receipt.js", "adhoc_cli_envelope_schema_drift"),
        ("view-rehearsal-matrix.js", "adhoc_cli_envelope_schema_drift"),
        ("view-agent-ops.js", "adhoc_cli_envelope_schema_drift"),
        ("view-agent-ops.js", "invalid_cli_envelope_command"),
        ("view-trust-hosted-cli.js", "invalid_cli_envelope_command"),
        ("view-trust-hosted-events.js", "invalid_cli_envelope_command"),
    }
)


def _extract_brace_block(text: str, open_brace_idx: int, max_chars: int = 2000) -> str:
    depth = 0
    end_limit = min(len(text), open_brace_idx + max_chars)
    for idx in range(open_brace_idx, end_limit):
        ch = text[idx]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return text[open_brace_idx : idx + 1]
    return text[open_brace_idx:end_limit]


def _extract_paren_block(text: str, open_paren_idx: int, max_chars: int = 2500) -> str:
    depth = 0
    in_quote: str | None = None
    escaped = False
    end_limit = min(len(text), open_paren_idx + max_chars)
    for idx in range(open_paren_idx, end_limit):
        ch = text[idx]
        if in_quote:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == in_quote:
                in_quote = None
            continue
        if ch in ("'", '"', "`"):
            in_quote = ch
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return text[open_paren_idx : idx + 1]
    return text[open_paren_idx:end_limit]


def _find_unwrapped_var_json_stringify(text: str) -> list[tuple[int, str]]:
    """Find variable-bound CLI payload objects serialized via JSON.stringify(var) without ordinality.cli.v1."""
    flagged_vars: set[str] = set()
    for match in _VAR_ASSIGN_OBJECT_RE.finditer(text):
        var_name = match.group(1)
        block = _extract_brace_block(text, match.end() - 1)
        if _UNWRAPPED_CLI_PAYLOAD_FIELD_RE.search(block) and not _CLI_ENVELOPE_SCHEMA_RE.search(block):
            flagged_vars.add(var_name)

    findings: list[tuple[int, str]] = []
    for var_name in sorted(flagged_vars):
        call_re = re.compile(rf"(?<!JSON\.parse\()JSON\.stringify\(\s*{re.escape(var_name)}\b")
        for call_match in call_re.finditer(text):
            line_no = text.count("\n", 0, call_match.start()) + 1
            findings.append((line_no, call_match.group(0)))
    return findings


def _audit_inline_cli_v1_objects(text: str, rel: str, ccj, contract) -> list[dict[str, object]]:
    """Validate inline JS object literals declaring schema: 'ordinality.cli.v1' instead of skipping them."""
    findings: list[dict[str, object]] = []
    for match in _INLINE_ENVELOPE_OPEN_RE.finditer(text):
        line_no = text.count("\n", 0, match.start()) + 1
        block = _extract_brace_block(text, match.start())
        cmd_lit = re.search(r"""\bcommand\s*:\s*(['"])([^'"]+)\1""", block)
        if cmd_lit:
            cmd = cmd_lit.group(2).strip()
            if not ccj.is_valid_command_tag(cmd, contract):
                findings.append({
                    "file": rel,
                    "line": line_no,
                    "rule": "invalid_inline_cli_v1_command",
                    "error": f"inline ordinality.cli.v1 object uses invalid command tag {cmd!r} (not in command_name.rs)",
                })
        else:
            cmd_dyn = re.search(r"""\bcommand\s*:\s*([A-Za-z_$][\w$.]*)""", block)
            if cmd_dyn:
                findings.append({
                    "file": rel,
                    "line": line_no,
                    "rule": "unvalidated_inline_cli_v1_envelope",
                    "error": (
                        f"inline ordinality.cli.v1 object uses dynamic command `{cmd_dyn.group(1)}` "
                        "without a typed builder or schema validation"
                    ),
                })
        if re.search(r"\bok\s*:\s*true\b", block) and re.search(r"\berror\s*:", block):
            findings.append({
                "file": rel,
                "line": line_no,
                "rule": "invalid_inline_cli_v1_envelope",
                "error": "inline ordinality.cli.v1 object has ok: true with error field",
            })
        if re.search(r"\bok\s*:\s*false\b", block) and re.search(r"\bdata\s*:", block):
            findings.append({
                "file": rel,
                "line": line_no,
                "rule": "invalid_inline_cli_v1_envelope",
                "error": "inline ordinality.cli.v1 object has ok: false with data field",
            })
    return findings


def _audit_pr_and_adhoc_envelope_calls(text: str, rel: str, ccj, contract) -> list[dict[str, object]]:
    """Validate pass-through buildPr/emitPr/buildRehearsePr calls and ad-hoc cliEnvelope calls."""
    findings: list[dict[str, object]] = []

    # 1. Pass-through buildPr / emitPr / buildRehearsePr calls
    for match in _EMIT_OR_BUILD_PR_RE.finditer(text):
        line_no = text.count("\n", 0, match.start()) + 1
        call_text = _extract_paren_block(text, match.end() - 1)
        fn_name = match.group(0).split("(")[0].strip()
        if fn_name in ("emitPr", "buildPr"):
            sub_m = (
                re.search(r"""^\(\s*[^,]+,\s*['"]([a-z0-9-]+)['"]\s*,\s*\{""", call_text)
                if fn_name == "emitPr"
                else re.search(r"""^\(\s*['"]([a-z0-9-]+)['"]\s*,\s*\{""", call_text)
            )
            if sub_m:
                subcmd = sub_m.group(1)
                full_cmd = f"pr {subcmd}"
                if not ccj.is_valid_command_tag(full_cmd, contract):
                    findings.append({
                        "file": rel,
                        "line": line_no,
                        "rule": "passthrough_pr_payload_drift",
                        "error": f"{fn_name} uses invalid PR command tag {full_cmd!r} (not in command_name.rs)",
                    })
                drifted_keys: list[str] = []
                if re.search(r"""\baction\s*:\s*['"](?:merge_refused|merge_dry_run)['"]""", call_text):
                    drifted_keys.append("action=merge_refused/merge_dry_run")
                for bad_key in ("planned_requests", "objects_written"):
                    if re.search(rf"\b{bad_key}\s*:", call_text):
                        drifted_keys.append(bad_key)
                if drifted_keys:
                    findings.append({
                        "file": rel,
                        "line": line_no,
                        "rule": "passthrough_pr_payload_drift",
                        "error": (
                            f"{fn_name}('{subcmd}', ...) passes unvalidated/invented PR payload key(s): "
                            f"{', '.join(drifted_keys)}"
                        ),
                    })
        elif fn_name == "buildRehearsePr":
            drifted_keys = [
                k for k in ("planned_requests", "objects_written", "overlay_cap_mib")
                if re.search(rf"\b{k}\s*:", call_text)
            ]
            if drifted_keys:
                findings.append({
                    "file": rel,
                    "line": line_no,
                    "rule": "passthrough_pr_payload_drift",
                    "error": f"buildRehearsePr passes invented payload key(s): {', '.join(drifted_keys)}",
                })

    # 2. Ad-hoc cliEnvelope(...) calls
    for match in _CLI_ENVELOPE_CALL_RE.finditer(text):
        line_no = text.count("\n", 0, match.start()) + 1
        # Skip function declarations like `function cliEnvelope(`
        prefix_ctx = text[max(0, match.start() - 16) : match.start()]
        if re.search(r"\bfunction\s*$", prefix_ctx):
            continue
        call_text = _extract_paren_block(text, match.end() - 1)
        arg_lit = re.match(r"""^\(\s*(['"])([^'"]+)\1""", call_text)
        if arg_lit:
            cmd = arg_lit.group(2).strip()
            if cmd and not ccj.is_valid_command_tag(cmd, contract):
                # Allow 'split -p' / 'split --patch' intentional json_unsupported testing
                if cmd not in ("split -p", "split --patch"):
                    findings.append({
                        "file": rel,
                        "line": line_no,
                        "rule": "invalid_cli_envelope_command",
                        "error": f"cliEnvelope({cmd!r}, ...) uses invalid command tag (not in command_name.rs)",
                    })
            if cmd == "op log":
                bad = [k for k in ("mutations_written", "read_only", "recent_ops") if re.search(rf"\b{k}\s*:", call_text)]
                if bad or not re.search(r"\boperations\s*:", call_text):
                    findings.append({
                        "file": rel,
                        "line": line_no,
                        "rule": "adhoc_cli_envelope_schema_drift",
                        "error": (
                            f"ad-hoc cliEnvelope('op log', ...) drifts from Rust op log schema "
                            f"(invented={bad or 'none'}, requires `operations`)"
                        ),
                    })
            elif cmd == "agent policy":
                bad = [k for k in ("warrant_scope", "bundle_id") if re.search(rf"\b{k}\s*:", call_text)]
                if bad:
                    findings.append({
                        "file": rel,
                        "line": line_no,
                        "rule": "adhoc_cli_envelope_schema_drift",
                        "error": (
                            f"ad-hoc cliEnvelope('agent policy', ...) passes invented key(s): {', '.join(bad)}"
                        ),
                    })
        else:
            # Dynamic command tag in cliEnvelope(verb, { ... }) — allow wrapper pass-throughs like `cliEnvelope(command, data)`
            dyn_m = re.match(r"""^\(\s*([A-Za-z_$][\w$.]*)\s*,\s*\{""", call_text)
            if dyn_m:
                findings.append({
                    "file": rel,
                    "line": line_no,
                    "rule": "unvalidated_dynamic_cli_envelope",
                    "error": (
                        f"ad-hoc cliEnvelope({dyn_m.group(1)}, {{...}}) uses dynamic command tag with unvalidated inline payload"
                    ),
                })

    return findings


def _audit_html_json_envelopes(text: str, rel: str, ccj, contract) -> list[dict[str, object]]:
    """Validate JSON `ordinality.cli.v1` envelopes embedded in prototype HTML <code> blocks."""
    findings: list[dict[str, object]] = []
    for match in _HTML_CODE_BLOCK_RE.finditer(text):
        body = html_lib.unescape(re.sub(r"<[^>]+>", "", match.group(2))).strip()
        if "ordinality.cli.v1" not in body or not body.startswith("{"):
            continue
        line_no = text.count("\n", 0, match.start()) + 1
        try:
            payload = json.loads(body)
        except json.JSONDecodeError as exc:
            findings.append({
                "file": rel,
                "line": line_no,
                "rule": "html_json_envelope_schema",
                "error": f"invalid JSON in HTML envelope block: {exc}",
            })
            continue
        if not isinstance(payload, dict):
            continue
        cmd = payload.get("command")
        if not isinstance(cmd, str) or not ccj.is_valid_command_tag(cmd, contract):
            findings.append({
                "file": rel,
                "line": line_no,
                "rule": "html_json_envelope_schema",
                "error": f"HTML JSON envelope uses invalid command tag {cmd!r} (not in command_name.rs)",
            })
            continue
        ok = payload.get("ok")
        if not isinstance(ok, bool):
            findings.append({
                "file": rel,
                "line": line_no,
                "rule": "html_json_envelope_schema",
                "error": "HTML JSON envelope 'ok' must be a boolean",
            })
            continue
        inner = payload.get("data") if ok else payload.get("error")
        for _rule, msg in ccj.validate_inner_payload(cmd, ok, inner, contract):
            findings.append({
                "file": rel,
                "line": line_no,
                "rule": "html_json_envelope_schema",
                "error": msg,
            })
    return findings


def audit_json_envelopes(
    prototype_dir: Path = PROTOTYPE_DIR,
    *,
    strict: bool = False,
) -> dict[str, object]:
    """Audit prototype JS/HTML files and `cli-envelope.js` against `ordinality.cli.v1`."""
    errors: list[dict[str, object]] = []
    checked_files = 0
    is_live_prototypes = prototype_dir.resolve() == PROTOTYPE_DIR.resolve()
    ccj = _load_cli_contract_json(REPO_ROOT)
    contract = ccj.load_json_contract(REPO_ROOT)

    envelope_js = prototype_dir / "cli-envelope.js"
    if not envelope_js.exists():
        errors.append({
            "file": "cli-envelope.js",
            "line": 1,
            "error": "missing shared CLI envelope builder module docs/prototypes/cli-envelope.js",
        })

    for html_name in ("index.html",):
        html_path = prototype_dir / html_name
        if html_path.exists():
            html_text = html_path.read_text(encoding="utf-8")
            if "cli-envelope.js" not in html_text:
                errors.append({
                    "file": html_name,
                    "line": 1,
                    "error": f"{html_name} must load cli-envelope.js before workbench scripts",
                })

    for path in sorted(prototype_dir.iterdir()):
        if not path.is_file() or path.suffix not in {".js", ".html"}:
            continue
        checked_files += 1
        rel = path.relative_to(prototype_dir).as_posix()
        text = path.read_text(encoding="utf-8")
        for rule_name, pattern, allowed_files in _FORBIDDEN_DRIFT_PATTERNS:
            if rel in allowed_files:
                continue
            for match in pattern.finditer(text):
                line_no = text.count("\n", 0, match.start()) + 1
                errors.append({
                    "file": rel,
                    "line": line_no,
                    "rule": rule_name,
                    "error": f"JSON envelope/schema drift ({rule_name}): {match.group(0)[:80]}",
                })
        if path.suffix == ".js" and rel != "cli-envelope.js":
            for line_no, snippet in _find_unwrapped_var_json_stringify(text):
                errors.append({
                    "file": rel,
                    "line": line_no,
                    "rule": "unwrapped_cli_json_var_missing_schema",
                    "error": f"JSON envelope/schema drift (unwrapped_cli_json_var_missing_schema): {snippet[:80]}",
                })
            errors.extend(_audit_inline_cli_v1_objects(text, rel, ccj, contract))
            errors.extend(_audit_pr_and_adhoc_envelope_calls(text, rel, ccj, contract))
        elif path.suffix == ".html":
            errors.extend(_audit_html_json_envelopes(text, rel, ccj, contract))

    node_checked = False
    if envelope_js.exists() and shutil.which("node"):
        node_checked = True
        unsupported_cmds, supported_cmds, valid_cmd_tags = _derive_metadata_json_command_lists(REPO_ROOT)
        proc = subprocess.run(
            [
                "node",
                "-e",
                _NODE_CONTRACT_SCRIPT,
                str(envelope_js),
                json.dumps(unsupported_cmds),
                json.dumps(supported_cmds),
                json.dumps(valid_cmd_tags),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            detail = (proc.stdout or proc.stderr or "node verification failed").strip()
            try:
                parsed = json.loads(proc.stdout)
                for err_msg in parsed.get("errors", []):
                    errors.append({
                        "file": "cli-envelope.js",
                        "line": 1,
                        "rule": "runtime_contract",
                        "error": str(err_msg),
                    })
            except Exception:
                errors.append({
                    "file": "cli-envelope.js",
                    "line": 1,
                    "rule": "runtime_contract",
                    "error": detail[:300],
                })

    if not strict and is_live_prototypes:
        errors = [
            err
            for err in errors
            if (str(err.get("file", "")), str(err.get("rule", ""))) not in _KNOWN_LIVE_ROLLOUT_DRIFT
        ]

    return {
        "passed": len(errors) == 0,
        "checked_file_count": checked_files,
        "node_contract_checked": node_checked,
        "error_count": len(errors),
        "errors": errors,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Audit prototype CLI JSON envelopes against Rust contracts.")
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Fail on known rollout-baseline drifted prototype payloads too.",
    )
    args = parser.parse_args(argv)
    report = audit_json_envelopes(PROTOTYPE_DIR, strict=args.strict)
    print(json.dumps(report, indent=2))
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
