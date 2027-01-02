"""Helper validators and Rust metadata parsers for `prototype_json_envelope_audit.py`."""

from __future__ import annotations

import json
from pathlib import Path
import re
import subprocess

PROTOTYPE_DIR = Path(__file__).resolve().parent
REPO_ROOT = PROTOTYPE_DIR.parent.parent
RUST_CLI_METADATA_RS = REPO_ROOT / "crates" / "pqvcs-cli" / "src" / "cli" / "metadata.rs"
RUST_HOSTED_ENROLLMENT_RS = REPO_ROOT / "crates" / "pqvcs-wire" / "src" / "hosted_enrollment.rs"
RUST_HOSTED_RENDER_RS = REPO_ROOT / "crates" / "pqvcs-cli-hosted" / "src" / "hosted" / "render.rs"
RUST_HOSTED_RS = REPO_ROOT / "crates" / "pqvcs-cli-hosted" / "src" / "hosted.rs"
RUST_HOSTED_ONLINE_RS = REPO_ROOT / "crates" / "pqvcs-cli-hosted" / "src" / "hosted_online.rs"

_PROOF_VERIFY_CONTRACT = "pqvcs/read-only-verifier-contract/v1"
_PROOF_VERIFY_FABRICATED_KEYS = ("bundle", "signature_profile", "run_id", "scope_match", "verified_offline")
_PROOF_VERIFY_EVIDENCE_KEYS = (
    "repository", "proposal", "policy", "warrant",
    "authorization", "integration", "durability", "publication",
)
_PROOF_VERIFY_REFUSAL_CODE_RE = re.compile(r"^ERR_(?:PCC|ACW)_[A-Z0-9_]+$")
_HTML_JSON_CODE_RE = re.compile(r"<code\b[^>]*>([\s\S]*?)</code>", re.IGNORECASE)

_RUST_SUPPORTS_JSON_FN_RE = re.compile(r"\bfn\s+supports_json\s*\([^)]*\)\s*->\s*bool\s*\{")
_RUST_MATCH_RE = re.compile(r"\bmatch\s+[^{]+\{")
_RUST_COMMAND_VARIANT_RE = re.compile(r"^Command::([A-Za-z_]\w*)(?:\s*\((.*)\))?$")
_RUST_SUBCOMMAND_VARIANT_RE = re.compile(r"[A-Za-z_]\w*::([A-Za-z_]\w*)")
_RUST_NEGATED_PATCH_RE = re.compile(r"^!\s*[A-Za-z_]\w*\.patch$")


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


def _validate_html_proof_verify_blocks(rel: str, text: str) -> list[dict[str, object]]:
    errors: list[dict[str, object]] = []
    for match in _HTML_JSON_CODE_RE.finditer(text):
        raw = re.sub(r"<[^>]+>", "", match.group(1)).strip()
        raw = raw.replace("&quot;", '"').replace("&amp;", "&").replace("&lt;", "<").replace("&gt;", ">")
        if not raw.startswith("{") or not raw.endswith("}"):
            continue
        try:
            obj = json.loads(raw)
        except json.JSONDecodeError:
            continue
        if not isinstance(obj, dict) or obj.get("command") != "proof verify":
            continue
        line_no = text.count("\n", 0, match.start()) + 1
        ok = obj.get("ok")
        body = obj.get("data") if ok is True else obj.get("error")
        if not isinstance(body, dict):
            errors.append({"file": rel, "line": line_no, "rule": "proof_verify_inner_schema", "error": "proof verify envelope missing data/error object"})
            continue
        for bad_key in _PROOF_VERIFY_FABRICATED_KEYS:
            if bad_key in body:
                errors.append({"file": rel, "line": line_no, "rule": "proof_verify_fabricated_key", "error": f"fabricated proof verify key `{bad_key}`"})
        if body.get("contract") != _PROOF_VERIFY_CONTRACT:
            errors.append({"file": rel, "line": line_no, "rule": "proof_verify_inner_schema", "error": f"proof verify contract must be `{_PROOF_VERIFY_CONTRACT}`"})
        ev = body.get("evidence")
        if not isinstance(ev, dict) or any(not isinstance(ev.get(k), dict) or not isinstance(ev[k].get("status"), str) for k in _PROOF_VERIFY_EVIDENCE_KEYS):
            errors.append({"file": rel, "line": line_no, "rule": "proof_verify_inner_schema", "error": "proof verify evidence must contain all 8 canonical status objects"})
        if ok is True:
            if body.get("accepted") is not True or body.get("status") != "accepted" or body.get("code") != "OK" or not isinstance(body.get("verifier_status"), dict) or not isinstance(body.get("resource_budget"), dict) or not isinstance(body.get("input"), dict):
                errors.append({"file": rel, "line": line_no, "rule": "proof_verify_inner_schema", "error": "accepted proof verify missing canonical verifier fields"})
        elif ok is False:
            if body.get("kind") != "proof_refused":
                errors.append({"file": rel, "line": line_no, "rule": "proof_verify_error_kind", "error": f"proof verify refusal error.kind must be `proof_refused`, got `{body.get('kind')}`"})
            code = body.get("code")
            if not isinstance(code, str) or not _PROOF_VERIFY_REFUSAL_CODE_RE.match(code):
                errors.append({"file": rel, "line": line_no, "rule": "proof_verify_refusal_code", "error": f"proof verify refusal code must be canonical ERR_PCC_*/ERR_ACW_*, got `{code}`"})
            if "expected_scope" in body or code == "ERR_ACW_SCOPE":
                exp = body.get("expected_scope")
                if not isinstance(exp, list) or not all(isinstance(p, str) for p in exp):
                    errors.append({"file": rel, "line": line_no, "rule": "proof_verify_expected_scope_type", "error": "proof verify expected_scope must be a JSON array of strings"})
    return errors


def _strip_rust_comments(text: str) -> str:
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.DOTALL)
    return re.sub(r"//[^\n]*", "", text)


def _pascal_to_kebab(name: str) -> str:
    return re.sub(r"(?<!^)(?=[A-Z])", "-", name).lower()


def _split_top_level(text: str, sep: str) -> list[str]:
    parts: list[str] = []
    depth = 0
    start = 0
    for idx, ch in enumerate(text):
        if ch in "({[":
            depth += 1
        elif ch in ")}]":
            depth = max(0, depth - 1)
        elif ch == sep and depth == 0:
            parts.append(text[start:idx])
            start = idx + 1
    parts.append(text[start:])
    return parts


def _strip_match_guard(lhs: str) -> str:
    depth = 0
    i = 0
    n = len(lhs)
    while i < n:
        ch = lhs[i]
        if ch in "({[":
            depth += 1
        elif ch in ")}]":
            depth = max(0, depth - 1)
        elif depth == 0 and lhs[i : i + 2] == "if":
            before_ok = i == 0 or lhs[i - 1].isspace()
            after_ok = i + 2 < n and lhs[i + 2].isspace()
            if before_ok and after_ok:
                return lhs[:i].strip()
        i += 1
    return lhs.strip()


def _extract_commands_from_pattern(lhs: str) -> list[str]:
    pattern = _strip_match_guard(lhs)
    commands: list[str] = []
    for alt in _split_top_level(pattern, "|"):
        alt = alt.strip()
        if not alt:
            continue
        m = _RUST_COMMAND_VARIANT_RE.match(alt)
        if not m:
            raise ValueError(f"Unrecognized Command pattern in supports_json: {alt!r}")
        top_cmd = _pascal_to_kebab(m.group(1))
        inner = (m.group(2) or "").strip()
        sub_variants = _RUST_SUBCOMMAND_VARIANT_RE.findall(inner) if inner else []
        if sub_variants:
            for sub in sub_variants:
                commands.append(f"{top_cmd} {_pascal_to_kebab(sub)}")
        else:
            commands.append(top_cmd)
    return commands


def parse_rust_unsupported_json_commands(metadata_rs: Path = RUST_CLI_METADATA_RS) -> list[str]:
    """Parse `supports_json()` in `crates/pqvcs-cli/src/cli/metadata.rs` without Cargo."""
    if not metadata_rs.exists():
        raise FileNotFoundError(f"Rust CLI metadata file not found: {metadata_rs}")
    cleaned = _strip_rust_comments(metadata_rs.read_text(encoding="utf-8"))
    fn_match = _RUST_SUPPORTS_JSON_FN_RE.search(cleaned)
    if not fn_match:
        raise ValueError(f"Could not locate fn supports_json in {metadata_rs}")
    fn_body = _extract_brace_block(cleaned, fn_match.end() - 1, max_chars=8000)
    match_hdr = _RUST_MATCH_RE.search(fn_body)
    if not match_hdr:
        raise ValueError(f"Could not locate match expression inside supports_json in {metadata_rs}")
    match_block = _extract_brace_block(fn_body, match_hdr.end() - 1, max_chars=8000)
    match_inner = match_block[1:-1]

    unsupported: set[str] = set()
    for raw_arm in _split_top_level(match_inner, ","):
        arm = raw_arm.strip()
        if not arm:
            continue
        if "=>" not in arm:
            raise ValueError(f"Malformed match arm in supports_json: {arm!r}")
        lhs, rhs = (part.strip() for part in arm.split("=>", 1))
        if rhs == "true":
            continue
        if rhs == "false":
            for cmd in _extract_commands_from_pattern(lhs):
                unsupported.add(cmd)
        elif _RUST_NEGATED_PATCH_RE.match(rhs):
            for cmd in _extract_commands_from_pattern(lhs):
                unsupported.add(f"{cmd} -p")
                unsupported.add(f"{cmd} --patch")
        else:
            raise ValueError(f"Unsupported supports_json arm expression {rhs!r} for pattern {lhs!r}")
    return sorted(unsupported)


_RUST_HOSTED_ENUM_NAMES = ("TransferKind", "HostedGrant", "EvidenceClass", "SyncHealth")
_RUST_FN_NAME_RE = re.compile(r"\bpub\s+(?:const\s+)?fn\s+name\s*\(\s*self\s*\)\s*->\s*&'static\s+str\s*\{")
_RUST_QUOTED_ARM_RE = re.compile(r'=>\s*"([a-z0-9-]+)"')
_RUST_HOSTED_SCHEMA_RE = re.compile(r'"(ordinality\.hosted-[a-z0-9.-]+)"')


def parse_rust_hosted_enums(
    enrollment_rs: Path = RUST_HOSTED_ENROLLMENT_RS,
) -> dict[str, list[str]]:
    """Parse canonical kebab-case hosted enum names from `hosted_enrollment.rs`."""
    if not enrollment_rs.exists():
        raise FileNotFoundError(f"Rust hosted enrollment file not found: {enrollment_rs}")
    cleaned = _strip_rust_comments(enrollment_rs.read_text(encoding="utf-8"))
    out: dict[str, list[str]] = {}
    for enum_name in _RUST_HOSTED_ENUM_NAMES:
        impl_re = re.compile(rf"\bimpl\s+{enum_name}\s*\{{")
        names: list[str] = []
        for impl_match in impl_re.finditer(cleaned):
            impl_body = _extract_brace_block(cleaned, impl_match.end() - 1, max_chars=12000)
            fn_match = _RUST_FN_NAME_RE.search(impl_body)
            if not fn_match:
                continue
            fn_body = _extract_brace_block(impl_body, fn_match.end() - 1, max_chars=4000)
            names = _RUST_QUOTED_ARM_RE.findall(fn_body)
            if names:
                break
        if not names:
            raise ValueError(f"Could not parse {enum_name}::name() variants from {enrollment_rs}")
        out[enum_name] = names
    return out


def parse_rust_hosted_inner_schemas(
    render_rs: Path = RUST_HOSTED_RENDER_RS,
    hosted_rs: Path = RUST_HOSTED_RS,
    hosted_online_rs: Path = RUST_HOSTED_ONLINE_RS,
) -> dict[str, str]:
    """Parse canonical `ordinality.hosted-*` inner schema IDs from `pqvcs-cli-hosted`."""
    for p in (render_rs, hosted_rs, hosted_online_rs):
        if not p.exists():
            raise FileNotFoundError(f"Rust hosted CLI source file not found: {p}")

    render_schemas = set(_RUST_HOSTED_SCHEMA_RE.findall(_strip_rust_comments(render_rs.read_text(encoding="utf-8"))))
    hosted_schemas = set(_RUST_HOSTED_SCHEMA_RE.findall(_strip_rust_comments(hosted_rs.read_text(encoding="utf-8"))))
    online_schemas = set(_RUST_HOSTED_SCHEMA_RE.findall(_strip_rust_comments(hosted_online_rs.read_text(encoding="utf-8"))))

    def _pick(pool: set[str], prefix: str, source: Path) -> str:
        matches = sorted(s for s in pool if s.startswith(prefix))
        if len(matches) != 1:
            raise ValueError(f"Expected 1 schema starting with {prefix!r} in {source}, found {matches}")
        return matches[0]

    if any("policy-pull" in s for s in online_schemas | hosted_schemas | render_schemas):
        raise ValueError("Unexpected ordinality.hosted-policy-pull schema in Rust hosted sources")

    policy_import_schema = _pick(hosted_schemas, "ordinality.hosted-policy-import.", hosted_rs)
    return {
        "hosted preview": _pick(render_schemas, "ordinality.hosted-enrollment-preview.", render_rs),
        "hosted policy-import": policy_import_schema,
        "hosted policy-pull": policy_import_schema,
        "hosted login": _pick(online_schemas, "ordinality.hosted-login.", hosted_online_rs),
        "hosted proof-push": _pick(online_schemas, "ordinality.hosted-proof-push.", hosted_online_rs),
        "hosted sync-status": _pick(online_schemas, "ordinality.hosted-sync-status.", hosted_online_rs),
    }


_NODE_HOSTED_CONTRACT_SCRIPT = r"""
const env = require(process.argv[1]);
const rustEnums = JSON.parse(process.argv[2]);
const rustSchemas = JSON.parse(process.argv[3]);

const errors = [];
const HEX96 = /^[0-9a-f]{96}$/;
const HEX32 = /^[0-9a-f]{32}$/;
function assert(cond, msg) { if (!cond) errors.push(msg); }
function assertKeys(obj, expected, label) {
  const actual = Object.keys(obj || {}).sort();
  const want = [...expected].sort();
  if (JSON.stringify(actual) !== JSON.stringify(want)) {
    errors.push(`${label}: keys mismatch: got [${actual.join(', ')}], want [${want.join(', ')}]`);
  }
}
function parseHosted(sub, input) {
  const raw = env.buildHosted(sub, input);
  let obj;
  try { obj = JSON.parse(raw); } catch (e) { errors.push(`hosted ${sub}: invalid JSON: ${e.message}`); return null; }
  assert(obj.schema === 'ordinality.cli.v1', `hosted ${sub}: outer schema mismatch`);
  assert(obj.command === `hosted ${sub}`, `hosted ${sub}: command mismatch (${obj.command})`);
  assert(obj.ok === true && obj.data && typeof obj.data === 'object', `hosted ${sub}: expected ok=true with data`);
  return obj.data;
}

// 1. HOSTED_INNER_SCHEMAS exact parity with Rust
assert(env.HOSTED_INNER_SCHEMAS && typeof env.HOSTED_INNER_SCHEMAS === 'object', 'missing HOSTED_INNER_SCHEMAS export');
if (env.HOSTED_INNER_SCHEMAS) {
  assertKeys(env.HOSTED_INNER_SCHEMAS, Object.keys(rustSchemas), 'HOSTED_INNER_SCHEMAS');
  for (const [cmd, schema] of Object.entries(rustSchemas)) {
    assert(env.HOSTED_INNER_SCHEMAS[cmd] === schema, `HOSTED_INNER_SCHEMAS['${cmd}'] must be '${schema}', got '${env.HOSTED_INNER_SCHEMAS[cmd]}'`);
  }
  assert(!Object.values(env.HOSTED_INNER_SCHEMAS).includes('ordinality.hosted-policy-pull.v1'), 'HOSTED_INNER_SCHEMAS must not contain ordinality.hosted-policy-pull.v1');
}

const grantSet = new Set(rustEnums.HostedGrant);
const transferSet = new Set(rustEnums.TransferKind);
const evidenceSet = new Set(rustEnums.EvidenceClass);
const syncHealthSet = new Set(rustEnums.SyncHealth);

// 2. hosted preview (also verify snake_case input normalization to canonical kebab-case)
const pv = parseHosted('preview', {
  target: 'refs/heads/main',
  requested_grants: ['enrolled_reader', 'policy_publisher', 'audit-reader'],
  transfer_choices: ['policy_distribution', 'witness-operations'],
  evidence_classes: ['enrollment_metadata', 'accepted-proof-bytes'],
  retention_days: 30,
  cancellation_export_days: 7
});
if (pv) {
  assertKeys(pv, [
    'schema', 'preview_digest', 'team', 'repository', 'repository_format',
    'hash_algorithm', 'signature_profile', 'authority_journal', 'target_log',
    'target', 'trusted_policy_publisher', 'requested_grants', 'transfer_choices',
    'evidence_classes', 'retention', 'witness_roster_digest'
  ], 'hosted preview');
  assert(pv.schema === rustSchemas['hosted preview'], `hosted preview schema mismatch (${pv.schema})`);
  assert(HEX96.test(pv.preview_digest), `hosted preview preview_digest must be 96-hex, got ${pv.preview_digest}`);
  assert(HEX96.test(pv.trusted_policy_publisher), `hosted preview trusted_policy_publisher must be 96-hex`);
  assert(HEX96.test(pv.witness_roster_digest), `hosted preview witness_roster_digest must be 96-hex`);
  assert(HEX32.test(pv.team) && HEX32.test(pv.repository) && HEX32.test(pv.authority_journal) && HEX32.test(pv.target_log), 'hosted preview IDs must be 32-hex');
  assert(typeof pv.repository_format === 'number' && pv.hash_algorithm === 'sha384', 'hosted preview repository_format/hash_algorithm mismatch');
  assert(pv.requested_grants.every((g) => grantSet.has(g)), `hosted preview invalid requested_grants: ${JSON.stringify(pv.requested_grants)}`);
  assert(pv.transfer_choices.every((t) => transferSet.has(t)), `hosted preview invalid transfer_choices: ${JSON.stringify(pv.transfer_choices)}`);
  assert(pv.evidence_classes.every((e) => evidenceSet.has(e)), `hosted preview invalid evidence_classes: ${JSON.stringify(pv.evidence_classes)}`);
  assertKeys(pv.retention, ['retention_ms', 'cancellation_export_ms'], 'hosted preview retention');
  assert(pv.retention.retention_ms === 30 * 86400000 && pv.retention.cancellation_export_ms === 7 * 86400000, 'hosted preview retention must convert days to ms');
}

// 3. hosted status (enrolled & unenrolled)
const stEnr = parseHosted('status', {
  enrolled: true, sync_enabled: true, last_sync: 'synced',
  active_policy: { epoch: 3 }, credentials_present: true, identity: 'dev@ordinality.dev',
  active_policy_version: 99, target: 'should-not-emit', authenticated: true
});
if (stEnr) {
  assertKeys(stEnr, [
    'enrolled', 'preview_digest', 'team', 'repository', 'sync_enabled', 'active_policy',
    'last_sync', 'credentials_present', 'identity', 'expires_at_ms', 'expires_at', 'expired', 'credentials_error'
  ], 'hosted status (enrolled)');
  assert(stEnr.enrolled === true && HEX96.test(stEnr.preview_digest), 'hosted status enrolled preview_digest mismatch');
  assert(syncHealthSet.has(stEnr.last_sync), `hosted status invalid last_sync: ${stEnr.last_sync}`);
  assert(stEnr.active_policy && HEX96.test(stEnr.active_policy.policy_id) && HEX96.test(stEnr.active_policy.digest) && stEnr.active_policy.epoch === 3, 'hosted status active_policy mismatch');
  assertKeys(stEnr.active_policy, ['policy_id', 'epoch', 'digest'], 'hosted status active_policy');
}
const stUnenr = parseHosted('status', { enrolled: false, credentials_present: false });
if (stUnenr) {
  assertKeys(stUnenr, [
    'enrolled', 'next_step', 'credentials_present', 'identity',
    'expires_at_ms', 'expires_at', 'expired', 'credentials_error'
  ], 'hosted status (unenrolled)');
  assert(stUnenr.enrolled === false && typeof stUnenr.next_step === 'string', 'hosted status unenrolled mismatch');
}

// 4. enable-sync / disable-sync / enroll / unenroll / trust-publisher / logout
const SYNC_KEYS = ['enrolled', 'preview_digest', 'team', 'repository', 'sync_enabled', 'active_policy', 'last_sync'];
const es = parseHosted('enable-sync', { toggled: true, enabled: true });
if (es) { assertKeys(es, SYNC_KEYS, 'hosted enable-sync'); assert(es.sync_enabled === true && syncHealthSet.has(es.last_sync), 'hosted enable-sync mismatch'); }
const ds = parseHosted('disable-sync', { toggled: true, enabled: false });
if (ds) { assertKeys(ds, SYNC_KEYS, 'hosted disable-sync'); assert(ds.sync_enabled === false && syncHealthSet.has(ds.last_sync), 'hosted disable-sync mismatch'); }
const enr = parseHosted('enroll', { outcome: 'pinned' });
if (enr) { assertKeys(enr, ['outcome', ...SYNC_KEYS], 'hosted enroll'); assert(enr.outcome === 'pinned', 'hosted enroll outcome mismatch'); }
const unenr = parseHosted('unenroll', { removed_credentials: true, removed_transport_profile: false });
if (unenr) {
  assertKeys(unenr, ['enrolled', 'preview_digest', 'team', 'repository', 'sync_enabled', 'removed_credentials', 'removed_transport_profile'], 'hosted unenroll');
  assert(unenr.enrolled === false && unenr.sync_enabled === false && unenr.removed_credentials === true, 'hosted unenroll mismatch');
}
const tp = parseHosted('trust-publisher', {});
if (tp) { assertKeys(tp, ['key_id', 'installed'], 'hosted trust-publisher'); assert(HEX96.test(tp.key_id) && tp.installed === true, 'hosted trust-publisher mismatch'); }
const lo = parseHosted('logout', { removed_credentials: true, cleared_transport_credentials_path: true });
if (lo) { assertKeys(lo, ['logged_out', 'removed_credentials', 'cleared_transport_credentials_path'], 'hosted logout'); assert(lo.logged_out === true, 'hosted logout mismatch'); }

// 5. policy-import & policy-pull (both must emit ordinality.hosted-policy-import.v1)
for (const sub of ['policy-import', 'policy-pull']) {
  const pol = parseHosted(sub, { dry_run: sub === 'policy-import', activated: sub === 'policy-pull', epoch: 4, rule_preview: 'require-witness-quorum=2/3' });
  if (pol) {
    assertKeys(pol, ['schema', 'activated', 'dry_run', 'policy_id', 'epoch', 'digest', 'rule_preview'], `hosted ${sub}`);
    assert(pol.schema === rustSchemas[`hosted ${sub}`], `hosted ${sub} schema must be ${rustSchemas[`hosted ${sub}`]}, got ${pol.schema}`);
    assert(HEX96.test(pol.policy_id) && HEX96.test(pol.digest) && typeof pol.rule_preview === 'string', `hosted ${sub} digest/rule_preview mismatch`);
  }
}

// 6. login / proof-push / sync-status
const lg = parseHosted('login', { identity: 'dev@ordinality.dev', logged_in: true, authenticated: true });
if (lg) {
  assertKeys(lg, ['schema', 'identity', 'subject', 'expires_at_ms', 'credentials_path', 'exchange_endpoint'], 'hosted login');
  assert(lg.schema === rustSchemas['hosted login'] && typeof lg.expires_at_ms === 'number', 'hosted login mismatch');
}
const pp = parseHosted('proof-push', { outcome: 'uploaded', proof_name: 'p.ocp', pushed_proofs: 1 });
if (pp) {
  assertKeys(pp, ['schema', 'outcome', 'proof_name', 'proof_id', 'receipt_digest'], 'hosted proof-push');
  assert(pp.schema === rustSchemas['hosted proof-push'] && HEX96.test(pp.proof_id) && HEX96.test(pp.receipt_digest), 'hosted proof-push mismatch');
}
const ss = parseHosted('sync-status', { sync_enabled: true, policy_sync: 'synced', local_policy_epoch: 3, remote_policy_epoch: 4, local_policy_version: 3 });
if (ss) {
  assertKeys(ss, ['schema', 'sync_enabled', 'remote_reachable', 'remote_outcome', 'policy_sync', 'local_policy_epoch', 'remote_policy_epoch'], 'hosted sync-status');
  assert(ss.schema === rustSchemas['hosted sync-status'] && syncHealthSet.has(ss.policy_sync), 'hosted sync-status mismatch');
}

console.log(JSON.stringify({ passed: errors.length === 0, errors }));
process.exit(errors.length === 0 ? 0 : 1);
"""


def run_hosted_node_contract_check(
    envelope_js: Path,
    hosted_enums: dict[str, list[str]],
    hosted_schemas: dict[str, str],
) -> list[dict[str, object]]:
    """Verify all 13 hosted builders in `cli-envelope.js` against Rust enums and schemas."""
    proc = subprocess.run(
        [
            "node",
            "-e",
            _NODE_HOSTED_CONTRACT_SCRIPT,
            str(envelope_js),
            json.dumps(hosted_enums),
            json.dumps(hosted_schemas),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode == 0:
        return []
    detail = (proc.stdout or proc.stderr or "hosted node contract check failed").strip()
    try:
        parsed = json.loads(proc.stdout)
        return [
            {"file": "cli-envelope.js", "line": 1, "rule": "hosted_runtime_contract", "error": str(msg)}
            for msg in parsed.get("errors", [])
        ] or [{"file": "cli-envelope.js", "line": 1, "rule": "hosted_runtime_contract", "error": detail[:300]}]
    except Exception:
        return [{"file": "cli-envelope.js", "line": 1, "rule": "hosted_runtime_contract", "error": detail[:300]}]


NODE_PR_CONTRACT_SCRIPT = r"""
const rehearsePr = parseEnv(
  env.buildRehearsePr({
    forge: 'github',
    repo: 'my-team/app-repo',
    number: 1786,
    title: 'Multi-forge PR workflow',
    state: 'open',
    author: 'reviewer',
    base_ref: 'main',
    head_ref: 'feat/pr-workflow',
    head_oid: '8f2a9c41e0b74d3a1c92f8015a3b6e2d9041c7f2',
    url: 'https://github.com/my-team/app-repo/pull/1786',
    body: 'PR body',
    draft: false,
    diff: '--- a/f\n+++ b/f',
    read_only: true,
    clean_merge: true,
    conflicts: 0,
    objects_written: 0,
    summary: 'invented'
  }),
  'rehearse pr'
);
if (rehearsePr) {
  const d = rehearsePr.data;
  for (const k of ['forge', 'repo', 'number', 'title', 'state', 'author', 'base_ref', 'head_ref', 'head_oid', 'url', 'body', 'draft', 'diff']) {
    assert(k in d, `rehearse pr missing canonical view field ${k}`);
  }
  assert(
    Array.isArray(d.warnings) && d.warnings.some((w) => w.includes('is deprecated; use `ord pr view` instead.')),
    'rehearse pr must include deprecation warning recommending ord pr view'
  );
  for (const bad of ['read_only', 'clean_merge', 'conflicts', 'objects_written', 'summary', 'head', 'base', 'stack', 'proof_bundle', 'rehearsal']) {
    assert(!(bad in d), `rehearse pr must not emit fabricated key ${bad}`);
  }
}

const prList = parseEnv(
  env.buildPr('list', {
    forge: 'github',
    repo: 'my-team/app-repo',
    state: 'open',
    prs: [],
    cli: 'gh',
    count: 1,
    requests: [
      {
        number: 1786,
        title: 'Multi-forge PR workflow',
        state: 'open',
        author: 'reviewer',
        base_ref: 'main',
        head_ref: 'feat/pr-workflow',
        head_oid: '8f2a9c41',
        url: 'https://github.com/my-team/app-repo/pull/1786',
        branch: 'feat/pr-workflow',
        stack: 'Stack 1/1',
        proof_verified: true
      }
    ]
  }),
  'pr list'
);
if (prList) {
  const d = prList.data;
  assert(d.forge === 'github' && d.repo === 'my-team/app-repo' && d.state === 'open', 'pr list missing forge/repo/state');
  assert(Array.isArray(d.requests) && d.requests.length === 1, 'pr list must emit requests array');
  for (const bad of ['prs', 'cli', 'count']) {
    assert(!(bad in d), `pr list must not emit fabricated key ${bad}`);
  }
  const r0 = d.requests[0];
  for (const k of ['number', 'title', 'state', 'author', 'base_ref', 'head_ref', 'head_oid', 'url']) {
    assert(k in r0, `pr list request missing canonical field ${k}`);
  }
  for (const bad of ['branch', 'base', 'stack', 'proof_verified']) {
    assert(!(bad in r0), `pr list request must not emit fabricated key ${bad}`);
  }
}

const prView = parseEnv(
  env.buildPr('view', {
    forge: 'github',
    repo: 'my-team/app-repo',
    number: 1786,
    title: 'Multi-forge PR workflow',
    state: 'open',
    author: 'reviewer',
    base_ref: 'main',
    head_ref: 'feat/pr-workflow',
    head_oid: '8f2a9c41',
    url: 'https://github.com/my-team/app-repo/pull/1786',
    body: 'Body text',
    draft: false,
    diff: null,
    head: 'feat/pr-workflow',
    base: 'main',
    stack: 'Stack 2/2',
    proof_bundle: '.ord/proofs/p.ocp',
    rehearsal: { clean: true }
  }),
  'pr view'
);
if (prView) {
  const d = prView.data;
  for (const k of ['forge', 'repo', 'number', 'title', 'state', 'author', 'base_ref', 'head_ref', 'head_oid', 'url', 'body', 'draft', 'diff']) {
    assert(k in d, `pr view missing canonical field ${k}`);
  }
  for (const bad of ['head', 'base', 'stack', 'proof_bundle', 'rehearsal']) {
    assert(!(bad in d), `pr view must not emit fabricated key ${bad}`);
  }
}

const prChecks = parseEnv(
  env.buildPr('checks', {
    forge: 'github',
    repo: 'my-team/app-repo',
    number: 1786,
    checks: [
      { name: 'cargo test', status: 'pass', duration: '18s', url: 'https://github.com/my-team/app-repo/pull/1786/checks' },
      { name: 'ocp-verify', state: 'fail', bucket: 'fail', url: 'https://github.com/my-team/app-repo/pull/1786/checks', job_id: 'j1', run_id: 'r1' }
    ]
  }),
  'pr checks'
);
if (prChecks) {
  const d = prChecks.data;
  assert(d.summary && d.summary.summary === 'fail' && d.summary.total === 2 && d.summary.pass === 1 && d.summary.fail === 1 && d.summary.pending === 0 && d.summary.skipping === 0 && d.summary.cancel === 0, 'pr checks summary mismatch');
  assert(Array.isArray(d.checks) && d.checks.length === 2, 'pr checks missing checks array');
  const c0 = d.checks[0];
  for (const k of ['name', 'state', 'bucket', 'url', 'job_id', 'run_id']) {
    assert(k in c0, `pr checks item missing canonical field ${k}`);
  }
  assert(!('status' in c0) && !('duration' in c0), 'pr checks item must not emit fabricated status/duration keys');
}

const prMergeDry = parseEnv(
  env.buildPr('merge', {
    forge: 'github',
    repo: 'my-team/app-repo',
    number: 1786,
    method: 'squash',
    delete_branch: true,
    auto: false,
    queue: false,
    dry_run: true,
    action: 'merge_dry_run',
    target_base: 'main',
    rehearsal_clean: true,
    objects_written: 0
  }),
  'pr merge'
);
if (prMergeDry) {
  const d = prMergeDry.data;
  assert(d.forge === 'github' && d.repo === 'my-team/app-repo' && d.number === 1786 && d.method === 'squash' && d.delete_branch === true && d.auto === false && d.queue === false && d.dry_run === true, 'pr merge dry-run missing canonical fields');
  assert(Array.isArray(d.command) && d.command.length > 0 && !('outcome' in d), 'pr merge dry-run must emit command and omit outcome');
  for (const bad of ['action', 'target_base', 'rehearsal_clean', 'objects_written']) {
    assert(!(bad in d), `pr merge must not emit fabricated key ${bad}`);
  }
}

const prMergeLive = parseEnv(
  env.buildPr('merge', {
    forge: 'github',
    repo: 'my-team/app-repo',
    number: 1786,
    method: 'merge',
    dry_run: false,
    outcome: 'merged'
  }),
  'pr merge'
);
if (prMergeLive) {
  assert(prMergeLive.data.dry_run === false && prMergeLive.data.outcome === 'merged' && !('command' in prMergeLive.data), 'pr merge live mismatch');
}

const prCheckout = parseEnv(
  env.buildPr('checkout', {
    forge: 'github',
    repo: 'my-team/app-repo',
    number: 1786,
    dry_run: true,
    branch: 'feat/pr-workflow',
    colocated_sync: 'planned'
  }),
  'pr checkout'
);
if (prCheckout) {
  const d = prCheckout.data;
  assert(d.forge === 'github' && d.repo === 'my-team/app-repo' && d.number === 1786 && d.dry_run === true && d.isolated === false && d.workspace === null && d.workspace_path === null && d.colocated_synced === false && Array.isArray(d.warnings), 'pr checkout missing canonical fields');
  assert(Array.isArray(d.command) && d.command.length > 0, 'pr checkout dry-run must emit command');
  assert(!('branch' in d) && !('colocated_sync' in d), 'pr checkout must not emit fabricated branch/colocated_sync keys');
}
"""
