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


NODE_AGENT_CONTRACT_SCRIPT = r"""
const rbLive = parseEnv(
  env.buildAgentRollback({
    dry_run: false,
    run_id: 'dc1b867b08551005a822c134434a93e6',
    to_start: false,
    checkpoint: 'cp_02',
    op_id: 'op_rb_1',
    target_op_id: 'op_dc1b867b_cp_02',
    view_id: 'view_dc1b867b_cp_02',
    checkout: { written: 2, removed: 0, rescued: 0, unmaterialized: 0, pending: 0 }
  }),
  'agent rollback'
);
if (rbLive) {
  assert(rbLive.data.dry_run === false && rbLive.data.run_id === 'dc1b867b08551005a822c134434a93e6', 'agent rollback live missing dry_run/run_id');
  assert(rbLive.data.to_start === false && rbLive.data.checkpoint === 'cp_02', 'agent rollback live missing to_start/checkpoint');
  assert(rbLive.data.op_id === 'op_rb_1' && rbLive.data.target_op_id === 'op_dc1b867b_cp_02' && rbLive.data.view_id === 'view_dc1b867b_cp_02', 'agent rollback live missing op_id/target_op_id/view_id');
  assert(rbLive.data.checkout && rbLive.data.checkout.written === 2 && typeof rbLive.data.checkout.pending === 'number', 'agent rollback live missing checkout counts');
  assert(!('target_checkpoint' in rbLive.data) && !('restored_ops' in rbLive.data), 'agent rollback live must not emit legacy drifted fields');
}

const rbDry = parseEnv(
  env.buildAgentRollback({
    dry_run: true,
    run_id: 'dc1b867b08551005a822c134434a93e6',
    to_start: true,
    checkpoint: 'ignored_when_to_start',
    working_copy_changes: [{ action: 'revert', path: 'src/auth/token.rs' }]
  }),
  'agent rollback'
);
if (rbDry) {
  assert(rbDry.data.dry_run === true && rbDry.data.to_start === true && rbDry.data.checkpoint === null, 'agent rollback dry-run to_start must set checkpoint=null');
  assert(Array.isArray(rbDry.data.working_copy_changes) && rbDry.data.working_copy_summary && rbDry.data.working_copy_summary.total === 1, 'agent rollback dry-run missing wc_diff fields');
  assert(!('op_id' in rbDry.data) && !('checkout' in rbDry.data), 'agent rollback dry-run must not emit live-only fields');
}

const rv = parseEnv(
  env.buildAgentReview({
    run_id: 'dc1b867b08551005a822c134434a93e6',
    start_op: 'op_dc1b867b_start',
    files: [
      { path: 'src/auth/token.rs', kind: 'text', hunks: 2 },
      { path: 'assets/logo.png', kind: 'whole_file', summary: 'binary file' }
    ]
  }),
  'agent review'
);
if (rv) {
  assert(rv.data.dry_run === true && rv.data.run_id === 'dc1b867b08551005a822c134434a93e6' && rv.data.start_op === 'op_dc1b867b_start', 'agent review missing dry_run/run_id/start_op');
  assert(rv.data.noop === false && rv.data.file_count === 2 && rv.data.change_count === 3, 'agent review counts mismatch');
  assert(Array.isArray(rv.data.files) && rv.data.files[0].kind === 'text' && rv.data.files[0].hunks === 2 && rv.data.files[1].kind === 'whole_file' && rv.data.files[1].summary === 'binary file', 'agent review files schema mismatch');
  assert(!('promoted_hunks' in rv.data) && !('decision' in rv.data) && !('excluded' in rv.data), 'agent review must not emit legacy drifted fields');
}

const rvEmpty = parseEnv(env.buildAgentReview({ run_id: 'dc1b867b08551005a822c134434a93e6', files: [] }), 'agent review');
if (rvEmpty) {
  assert(rvEmpty.data.noop === true && rvEmpty.data.file_count === 0 && rvEmpty.data.change_count === 0, 'agent review empty must set noop=true');
}

const cp = parseEnv(
  env.buildAgentCheckpoint({
    run_id: 'dc1b867b08551005a822c134434a93e6',
    name: 'cp_03',
    message: 'manual savepoint #3',
    created_at: '2026-12-23T14:25:00Z',
    op_id: 'op_dc1b867b_cp_03',
    view_id: 'view_dc1b867b_cp_03',
    snapshot_recorded: true
  }),
  'agent checkpoint'
);
if (cp) {
  assert(cp.data.run_id === 'dc1b867b08551005a822c134434a93e6' && cp.data.name === 'cp_03' && cp.data.message === 'manual savepoint #3', 'agent checkpoint missing run_id/name/message');
  assert(cp.data.created_at === '2026-12-23T14:25:00Z' && cp.data.op_id === 'op_dc1b867b_cp_03' && cp.data.view_id === 'view_dc1b867b_cp_03' && cp.data.snapshot_recorded === true, 'agent checkpoint missing created_at/op_id/view_id/snapshot_recorded');
  assert(!('checkpoint' in cp.data) && !('ops' in cp.data), 'agent checkpoint must not emit legacy drifted fields');
}

const watchNdjson = env.buildAgentWatch([
  {
    event: 'change',
    run_id: 'dc1b867b08551005a822c134434a93e6',
    workspace: 'agent-dc1b867b',
    status: 'active',
    available: true,
    scope: ['src/auth/**'],
    deny_paths: ['.ord/**'],
    files: [{ path: 'src/auth/token.rs', action: 'modified', in_scope: true, insertions: 14, deletions: 3, binary: false }],
    reverted: []
  },
  {
    event: 'ended',
    run_id: 'dc1b867b08551005a822c134434a93e6',
    workspace: 'agent-dc1b867b',
    status: 'ended',
    available: true,
    scope: ['src/auth/**'],
    deny_paths: ['.ord/**'],
    files: [],
    reverted: []
  }
]);
const watchLines = watchNdjson.trim().split('\n');
assert(watchLines.length === 2, `agent watch NDJSON expected 2 lines, got ${watchLines.length}`);
for (const [idx, line] of watchLines.entries()) {
  const ev = JSON.parse(line);
  assert(!('schema' in ev) && !('ok' in ev), `agent watch line ${idx} must not wrap in ordinality.cli.v1`);
  assert(typeof ev.event === 'string' && ev.run_id === 'dc1b867b08551005a822c134434a93e6' && ev.workspace === 'agent-dc1b867b', `agent watch line ${idx} missing event/run_id/workspace`);
  assert(typeof ev.status === 'string' && ev.available === true && ev.availability === 'available', `agent watch line ${idx} missing status/available/availability`);
  assert(Array.isArray(ev.scope) && Array.isArray(ev.deny_paths) && typeof ev.out_of_scope_count === 'number' && Array.isArray(ev.files) && Array.isArray(ev.reverted), `agent watch line ${idx} missing scope/deny_paths/out_of_scope_count/files/reverted`);
}
const ev0 = JSON.parse(watchLines[0]);
assert(ev0.event === 'change' && ev0.files.length === 1 && ev0.files[0].path === 'src/auth/token.rs' && ev0.files[0].in_scope === true && ev0.files[0].out_of_scope === false && ev0.files[0].insertions === 14 && ev0.files[0].deletions === 3 && ev0.files[0].binary === false, 'agent watch change file entry mismatch');
assert(JSON.parse(watchLines[1]).event === 'ended', 'agent watch second line must be ended');
const prettyWatch = env.prettyEnvelope(watchNdjson);
assert(prettyWatch.includes('"event": "change"') && prettyWatch.includes('"event": "ended"'), 'prettyEnvelope must format multi-line NDJSON cleanly');
assert(env.prettyEnvelope('plain text output') === 'plain text output', 'prettyEnvelope must pass through plain text');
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
"""
