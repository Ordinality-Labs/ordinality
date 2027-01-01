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
       (parsed dynamically: e.g. `split -p`, `split --patch`, `completions`, `agent`,
       `git lfs`, `git submodule`) return `ok: false` with
       `error.kind === "json_unsupported"`, while supported commands return `ok: true`
     - Every typed builder (`status`, `proof show`, `proof verify`, `proof create`,
       `rehearse pairs`, `rehearse plan`, `doctor`, `verify`, `who`, `version`, `init`,
       `git colocate`, `git mapping`, `sparse`, `bisect`, `absorb`, `rebase`,
       `key list`, `hosted *`, `pr *`) emits a valid `ordinality.cli.v1` envelope
       with canonical Rust inner schemas and snake_case fields.
"""

from __future__ import annotations

import json
from pathlib import Path
import shutil
import subprocess

try:
    from docs.prototypes.prototype_json_envelope_helpers import (
        PROTOTYPE_DIR,
        REPO_ROOT,
        RUST_CLI_METADATA_RS,
        _FORBIDDEN_DRIFT_PATTERNS,
        _extract_brace_block,
        _find_unwrapped_var_json_stringify,
        _validate_html_proof_verify_blocks,
        parse_rust_unsupported_json_commands,
    )
except ModuleNotFoundError:
    from prototype_json_envelope_helpers import (
        PROTOTYPE_DIR,
        REPO_ROOT,
        RUST_CLI_METADATA_RS,
        _FORBIDDEN_DRIFT_PATTERNS,
        _extract_brace_block,
        _find_unwrapped_var_json_stringify,
        _validate_html_proof_verify_blocks,
        parse_rust_unsupported_json_commands,
    )

_NODE_CONTRACT_SCRIPT = r"""
const path = require('path');
const env = require(process.argv[1]);
const expectedUnsupported = JSON.parse(process.argv[2]);
const expectedUnsupportedSet = new Set(expectedUnsupported);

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
  assert(obj.ok === expectOk, `${expectedCmd}: expected ok=${expectOk}, got ${obj.ok}`);
  if (expectOk) {
    assert('data' in obj && !('error' in obj), `${expectedCmd}: success envelope must have data and no error`);
  } else {
    assert(obj.error && typeof obj.error.kind === 'string' && typeof obj.error.message === 'string', `${expectedCmd}: error envelope missing kind/message`);
  }
  return obj;
}

// 1. Dynamically derived unsupported --json commands from crates/pqvcs-cli/src/cli/metadata.rs
assert(env.supportsJson('') === false, 'supportsJson("") must be false');
for (const cmd of expectedUnsupported) {
  assert(env.supportsJson(cmd) === false, `supportsJson(${cmd}) must be false`);
  const errObj = parseEnv(env.cliEnvelope(cmd, { dummy: 1 }), cmd, false);
  if (errObj && errObj.error) {
    assert(errObj.error.kind === 'json_unsupported', `${cmd}: expected error.kind=json_unsupported, got ${errObj.error.kind}`);
  }
}

if (env.UNSUPPORTED_JSON_COMMANDS && typeof env.UNSUPPORTED_JSON_COMMANDS === 'object') {
  for (const [cmd, isUnsupported] of Object.entries(env.UNSUPPORTED_JSON_COMMANDS)) {
    if (isUnsupported && !expectedUnsupportedSet.has(cmd)) {
      assert(false, `UNSUPPORTED_JSON_COMMANDS contains '${cmd}' which supports --json in metadata.rs`);
    }
  }
}

// 1b. Previously blocked commands that support --json in metadata.rs must return ok: true
const SUPPORTED_JSON_COMMANDS = [
  'file show',
  'proof protect',
  'hosted enroll',
  'hosted unenroll',
  'hosted trust-publisher',
  'hosted disable-sync',
  'hosted enable-sync',
  'key export',
  'key export-manifest',
  'key import',
  'key label',
  'key trust',
  'key untrust',
  'key rotate',
  'key revoke',
  'key list',
  'split',
  'agent list'
];
for (const cmd of SUPPORTED_JSON_COMMANDS) {
  if (expectedUnsupportedSet.has(cmd)) continue;
  assert(env.supportsJson(cmd) === true, `supportsJson(${cmd}) must be true`);
  parseEnv(env.cliEnvelope(cmd, { ok_probe: true }), cmd, true);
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

const pvs = parseEnv(
  env.buildProofVerify({
    accepted: false,
    code: 'ERR_ACW_SCOPE',
    field: 'warrant.scope',
    path: 'toolbar/Export.tsx',
    expected_scope: ['charts/**'],
    next_action: 'narrow-change-or-reissue',
  }),
  'proof verify',
  false
);
if (pvs) {
  assert(pvs.error.kind === 'proof_refused', `scope refusal error.kind must be proof_refused, got ${pvs.error.kind}`);
  assert(pvs.error.code === 'ERR_ACW_SCOPE', `scope refusal code mismatch (${pvs.error.code})`);
  assert(pvs.error.rule === 'canonical-path-coverage', `scope refusal rule mismatch (${pvs.error.rule})`);
  assert(Array.isArray(pvs.error.expected_scope) && pvs.error.expected_scope[0] === 'charts/**', 'scope refusal expected_scope must be an array');
  assert(pvs.error.next_action === 'narrow-change-or-reissue', `scope refusal next_action mismatch (${pvs.error.next_action})`);
}

const fs = require('fs');
const vm = require('vm');
const buildersPath = path.join(path.dirname(process.argv[1]), 'ord-cli-builders.js');
if (fs.existsSync(buildersPath)) {
  const ctx = { window: {} };
  vm.runInNewContext(fs.readFileSync(buildersPath, 'utf8'), ctx);
  const b = ctx.window.OrdCliBuilders;
  assert(b && typeof b.validateProofVerifyInvocation === 'function', 'ord-cli-builders.js missing OrdCliBuilders');
  assert(b.DEFAULT_EVALUATION_TIME === 1797868330000, `expected ms DEFAULT_EVALUATION_TIME, got ${b.DEFAULT_EVALUATION_TIME}`);
  assert(b.resolveEvaluationTime({ recordedAt: '2026-12-21T15:52:10Z' }) === '1797868330000', 'resolveEvaluationTime must return Unix ms');
  const autoRepoOk = b.validateProofVerifyInvocation('ord proof verify .ord/proofs/p.ocp', { warranted: true });
  assert(autoRepoOk.ok === true && autoRepoOk.exitCode === 0 && autoRepoOk.autoDiscoveredRepo === true, `expected auto-repo verify ok, got ${JSON.stringify(autoRepoOk)}`);
  assert(typeof autoRepoOk.evaluationTime === 'number' && autoRepoOk.evaluationTime > 1e12, `expected Unix ms evaluationTime, got ${autoRepoOk.evaluationTime}`);
  const noAutoRepo = b.validateProofVerifyInvocation('ord proof verify --no-auto-repo .ord/proofs/p.ocp', { warranted: true });
  assert(noAutoRepo.exitCode === 1 && noAutoRepo.code === 'ERR_PCC_ACTION_SIGNATURE_INVALID', `expected ERR_PCC_ACTION_SIGNATURE_INVALID for --no-auto-repo, got ${noAutoRepo.code}`);
  assert(noAutoRepo.field === 'authorization.signature', `expected authorization.signature, got ${noAutoRepo.field}`);
  const explicitOk = b.validateProofVerifyInvocation('ord proof verify --trust-anchors .ord/signers .ord/proofs/p.ocp', { warranted: true });
  assert(explicitOk.ok === true && typeof explicitOk.evaluationTime === 'number' && explicitOk.evaluationTime > 1e12, `expected explicit trust-anchors warranted ok, got ${JSON.stringify(explicitOk)}`);
  const earlyWindow = b.validateProofVerifyInvocation(
    'ord proof verify --evaluation-time 1797868300000 .ord/proofs/p.ocp',
    { warranted: true, warrantNotBefore: 1797868330000, warrantExpiry: 1797871930000 }
  );
  assert(earlyWindow.code === 'ERR_ACW_NOT_YET_VALID' && earlyWindow.hint.includes('[1797868330000, 1797871930000] ms'), `expected ms warrant window hint, got ${earlyWindow.hint}`);
  const expiredWindow = b.validateProofVerifyInvocation(
    'ord proof verify --evaluation-time 1797872000000 .ord/proofs/p.ocp',
    { warranted: true, warrantNotBefore: 1797868330000, warrantExpiry: 1797871930000 }
  );
  assert(expiredWindow.code === 'ERR_ACW_EXPIRED' && expiredWindow.hint.includes('[1797868330000, 1797871930000] ms'), `expected ms expired window hint, got ${expiredWindow.hint}`);
  const showRes = b.dispatchProofCommand('ord proof show .ord/proofs/p.ocp --json', { envelope: env });
  const showEnv = JSON.parse(showRes.output);
  assert(showRes.exitCode === 0 && showEnv.command === 'proof show' && showEnv.data.diagnostic_only === true, 'proof show --json must emit diagnostic_only envelope');
  const createRes = b.dispatchProofCommand('ord proof create --json', { envelope: env });
  assert(createRes.exitCode === 0 && JSON.parse(createRes.output).command === 'proof create', 'proof create --json mismatch');
  const warrantRes = b.dispatchProofCommand('ord proof warrant --json', { envelope: env });
  assert(warrantRes.exitCode === 0 && JSON.parse(warrantRes.output).command === 'proof warrant', 'proof warrant --json mismatch');
  const protectRes = b.dispatchProofCommand('ord proof protect --json', { envelope: env });
  assert(protectRes.exitCode === 0 && JSON.parse(protectRes.output).command === 'proof protect', 'proof protect --json mismatch');
  const missingSub = b.dispatchProofCommand('ord proof', { envelope: env });
  assert(missingSub.exitCode === 2 && missingSub.output.includes('create|warrant|verify|protect|show'), `expected exit 2 usage for missing subcommand, got ${JSON.stringify(missingSub)}`);
  const unknownSub = b.dispatchProofCommand('ord proof unknown', { envelope: env });
  assert(unknownSub.exitCode === 2 && unknownSub.output.includes('create|warrant|verify|protect|show'), `expected exit 2 usage for unknown subcommand, got ${JSON.stringify(unknownSub)}`);
  const noYes = b.evaluateUndoRunInvocation('ord undo --run 8f2a --json');
  assert(noYes.code === 'confirmation_required', `expected confirmation_required, got ${noYes.code}`);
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

const prov = parseEnv(
  env.buildProvenance({
    revset: 'main..@',
    verified_offline: true,
    keys: [{ key_id: '4a91e0c8f2a1d3b0917e44c2', short_id: '4a91e0c8f2a1', label: 'workstation-primary', trusted: true, active_device: true, revoked: false, revocation_reason: null }],
    human_signers: [{ key_short: '4a91e0c8f2a1', label: 'workstation-primary', revisions: 2, files: ['src/auth/token.rs'] }],
    agent_runs: [{ run_prefix: 'dc1b867b', workload: 'local:coder', revisions: 1, files: ['tests/auth/ttl.rs'] }]
  }),
  'provenance'
);
if (prov) {
  const pd = prov.data;
  assert(typeof pd.revset === 'string' && pd.revset === 'main..@', 'provenance missing revset');
  assert(!('provenance' in pd) && !('verified_offline' in pd) && !('signer_filter' in pd), 'provenance must not emit invented wrapper/filter keys');
  assert(pd.verification && pd.verification.status === 'verified' && typeof pd.verification.operations === 'number' && typeof pd.verification.signers === 'number' && typeof pd.verification.objects === 'number' && typeof pd.verification.unknown_kind_objects === 'number' && typeof pd.verification.unrecovered_tail_bytes === 'number', 'provenance missing canonical verification fields');
  assert(Array.isArray(pd.warnings) && typeof pd.advisory_note === 'string' && pd.advisory_note.length > 0, 'provenance missing warnings/advisory_note');
  assert(pd.summary && pd.summary.total_revisions === 3 && pd.summary.human_revisions === 2 && pd.summary.agent_revisions === 1 && pd.summary.human_signers === 1 && pd.summary.agent_runs === 1, 'provenance summary counts mismatch');
  assert(Array.isArray(pd.human_signers) && pd.human_signers.length === 1, 'provenance missing human_signers');
  const hs0 = pd.human_signers[0];
  assert(typeof hs0.key_id === 'string' && typeof hs0.key_id_prefix === 'string' && typeof hs0.is_local_device === 'boolean' && 'label' in hs0 && typeof hs0.trusted === 'boolean' && typeof hs0.revoked === 'boolean' && 'revocation_reason' in hs0 && typeof hs0.trust_status === 'string' && hs0.revision_count === 2 && Array.isArray(hs0.changed_files) && Array.isArray(hs0.revisions) && hs0.revisions.length === 2, 'provenance human_signers entry missing canonical fields');
  assert(hs0.revisions[0] && typeof hs0.revisions[0].change_id_prefix === 'string' && typeof hs0.revisions[0].revision_prefix === 'string' && typeof hs0.revisions[0].revision_id === 'string' && typeof hs0.revisions[0].description === 'string', 'provenance human_signers revision entry missing canonical fields');
  assert(Array.isArray(pd.agent_runs) && pd.agent_runs.length === 1, 'provenance missing agent_runs');
  const ar0 = pd.agent_runs[0];
  assert(typeof ar0.run_id === 'string' && typeof ar0.run_id_prefix === 'string' && typeof ar0.key_id === 'string' && typeof ar0.key_id_prefix === 'string' && 'workload' in ar0 && ar0.delegator && 'key_id' in ar0.delegator && 'key_id_prefix' in ar0.delegator && 'label' in ar0.delegator && typeof ar0.delegator.trusted === 'boolean' && typeof ar0.delegator.revoked === 'boolean' && 'revocation_reason' in ar0.delegator && typeof ar0.delegator.trust_status === 'string' && ar0.revision_count === 1 && Array.isArray(ar0.changed_files) && Array.isArray(ar0.revisions) && ar0.revisions.length === 1, 'provenance agent_runs entry missing canonical fields');
}

const kt = parseEnv(env.buildKeyTrust({ key_id: '9c3f11d05a62', scope: 'local', label: 'teammate', installed_in_repository: true }), 'key trust');
if (kt) {
  assert(kt.data.key_id === '9c3f11d05a62' && kt.data.scope === 'local' && kt.data.trusted === true && kt.data.label === 'teammate' && kt.data.installed_in_repository === true, 'key trust missing canonical fields');
}

const ku = parseEnv(env.buildKeyUntrust({ key_id: '9c3f11d05a62', scope: 'local' }), 'key untrust');
if (ku) {
  assert(ku.data.key_id === '9c3f11d05a62' && ku.data.scope === 'local' && ku.data.trusted === false, 'key untrust missing canonical fields');
}

const kr = parseEnv(env.buildKeyRotate({ key_id: 'f4a111e9c2a8', previous_key_id: '4a91e0c8f2a1', archive_entry: 'archive-4a91e0c8f2a1', label: 'dev-next', scope: 'global', installed_in_repository: true, key_store_dir: '~/.config/ordinality/keys' }), 'key rotate');
if (kr) {
  assert(kr.data.key_id === 'f4a111e9c2a8' && kr.data.previous_key_id === '4a91e0c8f2a1' && kr.data.archive_entry === 'archive-4a91e0c8f2a1' && kr.data.label === 'dev-next' && kr.data.scope === 'global' && kr.data.installed_in_repository === true && typeof kr.data.key_store_dir === 'string', 'key rotate missing canonical fields');
  assert(!('active_key' in kr.data), 'key rotate must not emit active_key');
}

const kv = parseEnv(env.buildKeyRevoke({ key_id: '9c3f11d05a62', scope: 'global', revoked: true, reason: 'lost-device', label: 'should-not-emit' }), 'key revoke');
if (kv) {
  assert(kv.data.key_id === '9c3f11d05a62' && kv.data.scope === 'global' && kv.data.revoked === true && kv.data.reason === 'lost-device', 'key revoke missing canonical fields');
  assert(!('label' in kv.data), 'key revoke must not emit label');
}

const klb = parseEnv(env.buildKeyLabel({ key_id: '9c3f11d05a62', label: 'ci-v2', scope: 'local' }), 'key label');
if (klb) {
  assert(klb.data.key_id === '9c3f11d05a62' && klb.data.label === 'ci-v2' && klb.data.scope === 'local', 'key label missing canonical fields');
}

const prList = parseEnv(env.buildPr('list', { forge: 'github', repo: 'my-team/app-repo', state: 'open', cli: 'gh', count: 1, prs: [], requests: [{ number: 1786, title: 'Multi-forge PR', state: 'open', author: 'dev', base_ref: 'main', head_ref: 'feat/pr', head_oid: 'abc123', url: 'https://github.com/my-team/app-repo/pull/1786', branch: 'feat/pr', base: 'main', stack: 'Stack 1/1', proof_verified: true }] }), 'pr list');
if (prList) {
  assert(prList.data.forge === 'github' && prList.data.repo === 'my-team/app-repo' && prList.data.state === 'open', 'pr list missing forge/repo/state');
  assert(Array.isArray(prList.data.requests) && prList.data.requests.length === 1, 'pr list missing requests array');
  const item = prList.data.requests[0];
  for (const k of ['number', 'title', 'state', 'author', 'base_ref', 'head_ref', 'head_oid', 'url']) assert(k in item, `pr list request missing ${k}`);
  for (const bad of ['cli', 'count', 'prs']) assert(!(bad in prList.data), `pr list must not emit legacy key ${bad}`);
  for (const bad of ['branch', 'base', 'stack', 'proof_verified']) assert(!(bad in item), `pr list request must not emit legacy key ${bad}`);
}
parseEnv(env.buildPrList({ forge: 'gitlab', repo: 'org/repo', state: 'open', requests: [] }), 'pr list');

const prCreate = parseEnv(env.buildPr('create', { forge: 'github', repo: 'my-team/app-repo', cli: 'gh', dry_run: true, stack: true, attach_proof: true, proof_bundle: '.ord/p.ocp', planned_requests: ['feat/a'], pushed_branches: ['feat/a'], requests: [{ action: 'would_create', number: 1786, head_ref: 'feat/a', base_ref: 'main', title: 'Add PR', url: 'https://github.com/my-team/app-repo/pull/1786', draft: true, reviewers: ['alice'], proof_digest: 'sha384:abcd', provenance_attached: true, command: ['gh', 'pr', 'create'] }], warnings: [] }), 'pr create');
if (prCreate) {
  for (const k of ['forge', 'repo', 'dry_run', 'stack', 'pushed_branches', 'requests', 'warnings']) assert(k in prCreate.data, `pr create missing ${k}`);
  for (const bad of ['cli', 'draft', 'attach_proof', 'proof_bundle', 'planned_requests']) assert(!(bad in prCreate.data), `pr create must not emit legacy key ${bad}`);
  const req = prCreate.data.requests[0];
  for (const k of ['action', 'number', 'head_ref', 'base_ref', 'title', 'url', 'draft', 'reviewers', 'proof_digest', 'provenance_attached', 'command']) assert(k in req, `pr create request missing ${k}`);
}
const prCreateNoCmd = parseEnv(env.buildPrCreate({ forge: 'github', repo: 'org/repo', requests: [{ head_ref: 'feat/b', base_ref: 'main', title: 'T' }] }), 'pr create');
if (prCreateNoCmd) assert(!('command' in prCreateNoCmd.data.requests[0]), 'pr create request must omit command when not provided');

const prCheck = parseEnv(env.buildPr('check', { repo: 'my-team/app-repo', stack_size: 1, read_only: true, stack: true, branches: [{ head_ref: 'feat/a', base_ref: 'main', status: 'ready', verdict: 'ready', rehearsal_clean: true, proof_verified: true, proof: { required: false, status: 'verified', bundle_id: 'pcc_1', path: '.ord/p.ocp' } }] }), 'pr check');
if (prCheck) {
  for (const k of ['status', 'ready', 'stack', 'advisory_note', 'verification', 'warnings', 'working_copy_conflicts', 'reasons', 'branches']) assert(k in prCheck.data, `pr check missing ${k}`);
  for (const bad of ['repo', 'stack_size', 'read_only']) assert(!(bad in prCheck.data), `pr check must not emit legacy key ${bad}`);
  const br = prCheck.data.branches[0];
  for (const k of ['head_ref', 'base_ref', 'status', 'reasons', 'branch_conflicts', 'provenance', 'rehearsal', 'range_diff', 'proof']) assert(k in br, `pr check branch missing ${k}`);
  for (const bad of ['verdict', 'branch', 'rehearsal_clean', 'proof_verified', 'number']) assert(!(bad in br), `pr check branch must not emit legacy key ${bad}`);
}
parseEnv(env.buildPrCheck({ stack: false, branches: [] }), 'pr check');

const prSync = parseEnv(env.buildPr('sync', { forge: 'github', repo: 'my-team/app-repo', base: 'main', objects_written: 0, remote: 'origin', trunk: 'main', dry_run: true, push: true, refresh_provenance: false, stack_branches: [{ head_ref: 'feat/a', base_ref: 'main' }], pruned_branches: [], rebased_branches: [], pushed_branches: [], retargeted: [], refreshed_descriptions: [] }), 'pr sync');
if (prSync) {
  for (const k of ['forge', 'repo', 'remote', 'trunk', 'dry_run', 'push', 'refresh_provenance', 'stack_branches', 'pruned_branches', 'rebased_branches', 'pushed_branches', 'retargeted', 'refreshed_descriptions']) assert(k in prSync.data, `pr sync missing ${k}`);
  for (const bad of ['base', 'objects_written', 'hosted_sync_gate']) assert(!(bad in prSync.data), `pr sync must not emit legacy key ${bad}`);
}
parseEnv(env.buildPrSync({ forge: 'gitlab', repo: 'org/repo', trunk: 'main' }), 'pr sync');

const prChecks = parseEnv(env.buildPr('checks', { forge: 'github', repo: 'my-team/app-repo', number: 1786, checks: [{ name: 'cargo test', status: 'pass', duration: '18s' }, { name: 'ocp-verify', status: 'fail', duration: '2s' }] }), 'pr checks');
if (prChecks) {
  for (const k of ['forge', 'repo', 'number', 'summary', 'checks']) assert(k in prChecks.data, `pr checks missing ${k}`);
  assert(prChecks.data.summary.total === 2 && prChecks.data.summary.pass === 1 && prChecks.data.summary.fail === 1 && prChecks.data.summary.summary === 'fail', 'pr checks summary counts mismatch');
  assert(!('watched' in prChecks.data) && !('timed_out' in prChecks.data) && !('polls' in prChecks.data), 'pr checks must omit watch fields when not watching');
  const chk = prChecks.data.checks[0];
  for (const k of ['name', 'state', 'bucket', 'url', 'job_id', 'run_id']) assert(k in chk, `pr checks item missing ${k}`);
  for (const bad of ['status', 'duration']) assert(!(bad in chk), `pr checks item must not emit legacy key ${bad}`);
}
const prChecksWatch = parseEnv(env.buildPrChecks({ forge: 'github', repo: 'org/repo', number: 1786, checks: [], watched: true, timed_out: false, polls: 3 }), 'pr checks');
if (prChecksWatch) assert(prChecksWatch.data.watched === true && prChecksWatch.data.timed_out === false && prChecksWatch.data.polls === 3, 'pr checks watch fields mismatch');
const prViewPass = parseEnv(env.buildPr('view', { forge: 'github', number: 1786 }), 'pr view');
if (prViewPass) assert(prViewPass.data.number === 1786, 'buildPr pass-through for non-typed subcommands broken');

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


def audit_json_envelopes(
    prototype_dir: Path = PROTOTYPE_DIR,
    metadata_rs: Path | None = None,
) -> dict[str, object]:
    """Audit prototype JS/HTML files and `cli-envelope.js` against `ordinality.cli.v1`."""
    errors: list[dict[str, object]] = []
    checked_files = 0
    resolved_metadata_rs = metadata_rs if metadata_rs is not None else RUST_CLI_METADATA_RS

    expected_unsupported: list[str] | None = None
    try:
        expected_unsupported = parse_rust_unsupported_json_commands(resolved_metadata_rs)
    except (OSError, ValueError) as exc:
        errors.append({
            "file": str(resolved_metadata_rs),
            "line": 1,
            "rule": "rust_metadata_parse",
            "error": f"failed to parse Rust supports_json metadata: {exc}",
        })

    envelope_js = prototype_dir / "cli-envelope.js"
    if not envelope_js.exists():
        errors.append({
            "file": "cli-envelope.js",
            "line": 1,
            "error": "missing shared CLI envelope builder module docs/prototypes/cli-envelope.js",
        })

    for html_name in ("index.html", "HowItWorks.html"):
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
        if rel != "cli-envelope.js":
            for line_no, snippet in _find_unwrapped_var_json_stringify(text):
                errors.append({
                    "file": rel,
                    "line": line_no,
                    "rule": "unwrapped_cli_json_var_missing_schema",
                    "error": f"JSON envelope/schema drift (unwrapped_cli_json_var_missing_schema): {snippet[:80]}",
                })
        if path.suffix == ".html":
            errors.extend(_validate_html_proof_verify_blocks(rel, text))

    node_checked = False
    if envelope_js.exists() and expected_unsupported is not None and shutil.which("node"):
        node_checked = True
        proc = subprocess.run(
            ["node", "-e", _NODE_CONTRACT_SCRIPT, str(envelope_js), json.dumps(expected_unsupported)],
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

    return {
        "passed": len(errors) == 0,
        "checked_file_count": checked_files,
        "node_contract_checked": node_checked,
        "error_count": len(errors),
        "errors": errors,
    }


def main() -> int:
    report = audit_json_envelopes(PROTOTYPE_DIR)
    print(json.dumps(report, indent=2))
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
