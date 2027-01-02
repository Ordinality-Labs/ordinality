"""Helper validators and Rust metadata parsers for `prototype_json_envelope_audit.py`."""

from __future__ import annotations

import json
from pathlib import Path
import re

PROTOTYPE_DIR = Path(__file__).resolve().parent
REPO_ROOT = PROTOTYPE_DIR.parent.parent
RUST_CLI_METADATA_RS = REPO_ROOT / "crates" / "pqvcs-cli" / "src" / "cli" / "metadata.rs"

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


EXTRA_FORBIDDEN_DRIFT_PATTERNS: tuple[tuple[str, re.Pattern[str], frozenset[str]], ...] = (
    ("inline_diff_payload", re.compile(r"cliEnvelope\(\s*['\"]diff['\"]"), frozenset({"cli-envelope.js"})),
    ("inline_restore_payload", re.compile(r"cliEnvelope\(\s*['\"]restore['\"]"), frozenset({"cli-envelope.js"})),
    ("inline_cherry_pick_payload", re.compile(r"cliEnvelope\(\s*['\"]cherry-pick['\"]"), frozenset({"cli-envelope.js"})),
    ("inline_revert_payload", re.compile(r"cliEnvelope\(\s*['\"]revert['\"]"), frozenset({"cli-envelope.js"})),
    ("inline_describe_payload", re.compile(r"cliEnvelope\(\s*['\"]describe['\"]"), frozenset({"cli-envelope.js"})),
    ("inline_abandon_payload", re.compile(r"cliEnvelope\(\s*['\"]abandon['\"]"), frozenset({"cli-envelope.js"})),
    ("inline_verify_payload", re.compile(r"cliEnvelope\(\s*['\"]verify['\"]"), frozenset({"cli-envelope.js"})),
    ("inline_key_list_payload", re.compile(r"cliEnvelope\(\s*['\"]key list['\"]"), frozenset({"cli-envelope.js"})),
    ("inline_dynamic_key_payload", re.compile(r"cliEnvelope\(\s*['\"]key ['\"]\s*\+"), frozenset()),
)

EXTRA_NODE_CONTRACT_CHECKS = r"""
// 3. Expanded verify & key list projection + diff/restore/cherry-pick/revert/describe/abandon builders
const verFull = parseEnv(
  env.buildVerify({
    operations: 14,
    signers: [{ key_id: '7f05f2e8812c4a91d0e8f3b2', kind: 'device', label: 'dev', trusted: true, revoked: false, revocation_reason: null }],
    objects: 42,
    unknown_kind_objects: 0,
    warnings: [],
    operation_log: { unrecovered_tail_bytes: 0, unrecovered_tail_offset: 128 }
  }),
  'verify'
);
if (verFull) {
  const vd = verFull.data;
  assert(
    typeof vd.operations === 'number' && Array.isArray(vd.signers) &&
    typeof vd.objects === 'number' && typeof vd.unknown_kind_objects === 'number' &&
    Array.isArray(vd.warnings) && vd.operation_log &&
    typeof vd.operation_log.unrecovered_tail_bytes === 'number' &&
    typeof vd.operation_log.unrecovered_tail_offset === 'number',
    'verify must emit all 6 canonical Rust fields including operation_log.unrecovered_tail_*'
  );
  assert(vd.objects === 42 && vd.operation_log && vd.operation_log.unrecovered_tail_offset === 128, 'verify field values mismatch');
}

const klProj = parseEnv(
  env.buildKeyList([
    {
      key_id: '4a91e0c8f2a1d3b0917e44c2',
      short_id: '4a91e0c8f2a1',
      label: 'workstation-primary',
      trusted: true,
      scope: 'global',
      active_device: true,
      in_repository: true,
      revoked: false,
      revocation_reason: null,
      archived: false
    }
  ]),
  'key list'
);
if (klProj) {
  const item = klProj.data.keys[0];
  const expectedKeyFields = ['active_device', 'in_repository', 'key_id', 'label', 'revocation_reason', 'revoked', 'scope', 'trusted'];
  const actualKeyFields = Object.keys(item).sort();
  assert(JSON.stringify(actualKeyFields) === JSON.stringify(expectedKeyFields), `key list item fields mismatch: ${actualKeyFields.join(',')}`);
  assert(!('short_id' in item) && !('archived' in item), 'key list must strip short_id and archived');
}

const df = parseEnv(
  env.buildDiff({
    from: 'sha384:aaaa',
    to: 'sha384:bbbb',
    to_tree: 'sha384:cccc',
    files: [{ path: 'src/auth/token.rs', change: 'modified', insertions: 4, deletions: 1 }]
  }),
  'diff'
);
if (df) {
  assert(df.data.from === 'sha384:aaaa' && df.data.to === 'sha384:bbbb' && typeof df.data.to_tree === 'string', 'diff missing from/to/to_tree');
  assert(Array.isArray(df.data.files) && df.data.files.length === 1 && df.data.files[0].path === 'src/auth/token.rs' && df.data.files[0].change === 'modified' && typeof df.data.files[0].binary === 'boolean', 'diff files entry mismatch');
  assert(df.data.summary && df.data.summary.files === 1 && df.data.summary.insertions === 4 && df.data.summary.deletions === 1, 'diff summary mismatch');
}

const rsLive = parseEnv(env.buildRestore({ dry_run: false, from: 'sha384:88c1', working_copy: 'ord-change-4091', paths: ['src/auth/token.rs'], checkout: { written: 1 } }), 'restore');
if (rsLive) {
  assert(rsLive.data.schema === 'pqvcs/restore/v1' && rsLive.data.dry_run === false && typeof rsLive.data.op_id === 'string' && rsLive.data.from === 'sha384:88c1' && rsLive.data.working_copy === 'ord-change-4091' && Array.isArray(rsLive.data.paths) && rsLive.data.checkout && rsLive.data.checkout.written === 1, 'restore live schema mismatch');
  assert(!('working_copy_changes' in rsLive.data) && !('restored' in rsLive.data), 'restore live must not emit dry-run or ad-hoc fields');
}
const rsDry = parseEnv(env.buildRestore({ dry_run: true, from: 'sha384:88c1', paths: ['src/auth/token.rs'], working_copy_changes: [{ action: 'restore', path: 'src/auth/token.rs' }] }), 'restore');
if (rsDry) {
  assert(rsDry.data.schema === 'pqvcs/restore/v1' && rsDry.data.dry_run === true && rsDry.data.from === 'sha384:88c1' && Array.isArray(rsDry.data.paths) && Array.isArray(rsDry.data.working_copy_changes) && rsDry.data.working_copy_summary && rsDry.data.working_copy_summary.total === 1, 'restore dry-run schema mismatch');
  assert(!('op_id' in rsDry.data) && !('checkout' in rsDry.data), 'restore dry-run must not emit live-only fields');
}

for (const [fnName, cmdName, schemaName] of [
  ['buildCherryPick', 'cherry-pick', 'pqvcs/cherry-pick/v1'],
  ['buildRevert', 'revert', 'pqvcs/revert/v1']
]) {
  const live = parseEnv(env[fnName]({ dry_run: false, working_copy: 'ord-change-4092', summary: ['replayed'], conflicts: [{ revision: 'ord-change-4092', paths: ['a.rs'] }] }), cmdName);
  if (live) {
    assert(live.data.schema === schemaName && live.data.dry_run === false && typeof live.data.no_commit === 'boolean' && typeof live.data.op_id === 'string' && live.data.working_copy === 'ord-change-4092' && Array.isArray(live.data.created_revisions) && Array.isArray(live.data.summary) && Array.isArray(live.data.auto_resolved) && live.data.conflicts[0].is_working_copy === true, `${cmdName} live schema mismatch`);
  }
  const dry = parseEnv(env[fnName]({ dry_run: true, summary: ['would replay'], conflicts: [{ revision: 'ord-change-4092', paths: ['a.rs'] }], working_copy_changes: [{ action: 'revert', path: 'a.rs' }] }), cmdName);
  if (dry) {
    assert(dry.data.schema === schemaName && dry.data.dry_run === true && typeof dry.data.no_commit === 'boolean' && Array.isArray(dry.data.working_copy_changes) && dry.data.working_copy_summary && dry.data.working_copy_summary.total === 1 && !('op_id' in dry.data) && !('is_working_copy' in dry.data.conflicts[0]), `${cmdName} dry-run schema mismatch`);
  }
}

const descLive = parseEnv(env.buildDescribe({ dry_run: false, revision: 'sha384:88c1e04d71a2', description: 'updated summary', replayed_descendants: 2 }), 'describe');
if (descLive) {
  assert(descLive.data.schema === 'pqvcs/describe/v1' && descLive.data.dry_run === false && typeof descLive.data.op_id === 'string' && typeof descLive.data.change_prefix === 'string' && typeof descLive.data.revision_prefix === 'string' && descLive.data.description === 'updated summary' && descLive.data.replayed_descendants === 2 && Array.isArray(descLive.data.conflicts), 'describe live schema mismatch');
}
const descDry = parseEnv(env.buildDescribe({ dry_run: true, revision: 'sha384:88c1e04d71a2', description: 'preview', conflicts: [{ revision: 'r1', paths: ['a.rs'] }] }), 'describe');
if (descDry) {
  assert(descDry.data.schema === 'pqvcs/describe/v1' && descDry.data.dry_run === true && descDry.data.op_id === null && descDry.data.conflicts[0].revision === null, 'describe dry-run schema mismatch');
}

const abLive = parseEnv(env.buildAbandon({ dry_run: false, abandoned_count: 1, replayed_descendants: 0 }), 'abandon');
if (abLive) {
  assert(abLive.data.schema === 'pqvcs/abandon/v1' && abLive.data.dry_run === false && typeof abLive.data.op_id === 'string' && abLive.data.abandoned_count === 1 && abLive.data.replayed_descendants === 0 && Array.isArray(abLive.data.conflicts), 'abandon live schema mismatch');
}
const abDry = parseEnv(env.buildAbandon({ dry_run: true, abandoned_count: 1, replayed_descendants: 1, conflicts: [{ revision: 'r2', paths: ['b.rs'] }] }), 'abandon');
if (abDry) {
  assert(abDry.data.schema === 'pqvcs/abandon/v1' && abDry.data.dry_run === true && abDry.data.op_id === null && abDry.data.conflicts[0].revision === null, 'abandon dry-run schema mismatch');
}
"""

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

const rp = parseEnv(env.buildRehearsePairs({ overlay_cap_mib: 64, candidates: [{ index: 0 }, { index: 1 }], pairs: [{ a: 0, b: 1, pair_ids: ['#1', '#2'], class: 'clean_disjoint' }, { a: 0, b: 1, class: 'clean_overlap', shared_paths: ['src/a.rs'] }] }), 'rehearse pairs');
if (rp) {
  assert(rp.data.schema === 'pqvcs/rehearsal/v1' && rp.data.stage === 'pairs', 'rehearse pairs schema/stage mismatch');
  assert(rp.data.overlay_cap_bytes === 64 * 1024 * 1024, 'rehearse pairs overlay_cap_bytes must be bytes');
  assert(!('overlay_cap_mib' in rp.data), 'rehearse pairs must not emit overlay_cap_mib');
  assert(rp.data.pairs.length === 2 && rp.data.pairs[0].class === 'clean-disjoint' && rp.data.pairs[1].class === 'clean-overlap', 'rehearse pairs must normalize class to kebab-case');
  assert(rp.data.pairs.every((p) => !('pair_ids' in p) && Object.keys(p).sort().join(',') === 'a,b,class,conflicts,error,shared_paths'), 'rehearse pairs must emit only the 6 Rust pair fields without pair_ids');
  assert(rp.data.totals && rp.data.totals.clean_disjoint === 1 && rp.data.totals.clean_overlap === 1 && rp.data.totals.pairs === 2, 'rehearse pairs missing totals');
}

const rpl = parseEnv(env.buildRehearsePlan({ overlay_cap_bytes: 67108864, candidates: [], pairs: [] }), 'rehearse plan');
if (rpl) {
  assert(rpl.data.schema === 'pqvcs/rehearsal/v1' && rpl.data.stage === 'plan', 'rehearse plan schema/stage mismatch');
  assert(!('waves' in rpl.data), 'rehearse plan must omit waves when absent');
}
const rplWaves = parseEnv(env.buildRehearsePlan({
  overlay_cap_bytes: 67108864, candidates: [{ index: 0 }, { index: 1 }], pairs: [],
  waves: { rule: 'deterministic-greedy', note: 'The greedy wave rule is deterministic, not globally optimal.', real_conflict_waves: 1, file_overlap_waves: 1, waves: [{ wave: 1, members: [{ index: 0, explanation: 'wave 1: no real conflicts' }], verified: true, tree: 'sha384:abc' }], splits: [], excluded: [{ index: 1, state: 'unavailable', reason: 'missing head' }] }
}), 'rehearse plan');
if (rplWaves) {
  const wp = rplWaves.data.waves;
  assert(wp && typeof wp === 'object' && !Array.isArray(wp) && wp.rule === 'deterministic-greedy' && typeof wp.note === 'string', 'rehearse plan waves must be a Rust WavePlan object');
  assert(wp.real_conflict_waves === 1 && wp.file_overlap_waves === 1 && Array.isArray(wp.waves) && Array.isArray(wp.splits) && Array.isArray(wp.excluded), 'rehearse plan WavePlan missing required fields');
  assert(wp.waves[0].wave === 1 && wp.waves[0].members[0].index === 0 && typeof wp.waves[0].members[0].explanation === 'string' && wp.waves[0].verified === true && wp.waves[0].tree === 'sha384:abc', 'rehearse plan WaveRow schema mismatch');
  assert(wp.excluded[0].index === 1 && wp.excluded[0].state === 'unavailable' && wp.excluded[0].reason === 'missing head', 'rehearse plan excluded schema mismatch');
}
"""
