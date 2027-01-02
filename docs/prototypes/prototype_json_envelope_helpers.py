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


_NODE_UNDO_CONTRACT_SCRIPT = r"""
const fs = require('fs');
const path = require('path');
const vm = require('vm');

const protoDir = process.argv[1];
const requiredFiles = [
  'cli-envelope.js',
  'ord-cli-builders.js',
  'command-router-help.js',
  'command-router.js',
  'cli-drawer.js',
];
if (!requiredFiles.every((f) => fs.existsSync(path.join(protoDir, f)))) {
  console.log(JSON.stringify({ passed: true, skipped: true, errors: [] }));
  process.exit(0);
}

const errors = [];
function assert(cond, msg) {
  if (!cond) errors.push(msg);
}

const sandbox = {
  window: null,
  document: {
    getElementById: () => null,
    querySelector: () => null,
    querySelectorAll: () => [],
  },
  navigator: {},
  console,
  setTimeout,
  clearTimeout,
};
sandbox.window = sandbox;
const ctx = vm.createContext(sandbox);
for (const file of requiredFiles) {
  vm.runInContext(fs.readFileSync(path.join(protoDir, file), 'utf8'), ctx, { filename: file });
}

const help = sandbox.OrdCommandRouterHelp;
const builders = sandbox.OrdCliBuilders;
const router = sandbox.OrdCommandRouter;
const drawerMod = sandbox.OrdCliDrawer;

assert(help && typeof help.parseUndoArgs === 'function', 'missing OrdCommandRouterHelp.parseUndoArgs');
assert(builders && typeof builders.evaluateUndoInvocation === 'function', 'missing OrdCliBuilders.evaluateUndoInvocation');
assert(builders && typeof builders.evaluateUndoRunInvocation === 'function', 'missing OrdCliBuilders.evaluateUndoRunInvocation');
assert(router && typeof router.dispatch === 'function', 'missing OrdCommandRouter.dispatch');
assert(drawerMod && typeof drawerMod.create === 'function', 'missing OrdCliDrawer.create');

// 1. parseUndoArgs parity checks
for (const [label, args] of [
  ['bare --yes', ['--yes']],
  ['bare -y', ['-y']],
  ['--op --yes', ['--op', 'op_91f4c2', '--yes']],
  ['--op -y', ['--op', 'op_91f4c2', '-y']],
  ['--op --selective --yes', ['--op', 'op_91f4c2', '--selective', '--yes']],
  ['--run --yes', ['--run', '8f2a', '--yes']],
  ['--revision --yes', ['--revision', '#4092', '--yes']],
  ['--op --selective --exclude', ['--op', 'op_91f4c2', '--selective', '--exclude', 'src/a.rs']],
  ['--op --selective <PATH>', ['--op', 'op_91f4c2', '--selective', 'src/a.rs']],
  ['--run --exclude <PATH>', ['--run', '8f2a', '--exclude', 'src/a.rs', 'src/b.rs']],
  ['--revision --exclude <PATH>', ['--revision', '#4092', '--exclude', 'src/a.rs', 'src/b.rs']],
]) {
  const parsed = help.parseUndoArgs(args);
  assert(parsed && parsed.ok === true, `parseUndoArgs should accept ${label}, got ${JSON.stringify(parsed)}`);
}

for (const [label, args] of [
  ['bare --exclude', ['--exclude', 'src/a.rs']],
  ['bare path', ['src/a.rs']],
  ['non-selective --op --exclude', ['--op', 'op_91f4c2', '--exclude', 'src/a.rs']],
  ['non-selective --op path', ['--op', 'op_91f4c2', 'src/a.rs']],
]) {
  const parsed = help.parseUndoArgs(args);
  assert(parsed && parsed.ok === false, `parseUndoArgs should reject ${label}, got ${JSON.stringify(parsed)}`);
}

// 2. evaluateUndoInvocation & evaluateUndoRunInvocation parity checks
for (const cmd of [
  'ord undo --op op_91f4c2 --json',
  'ord undo --op op_91f4c2 --selective --json',
  'ord undo --revision #4092 --json',
  'ord undo --run 8f2a --json',
]) {
  const ev = builders.evaluateUndoInvocation(cmd);
  assert(
    ev.ok === false && ev.exitCode === 1 && ev.code === 'confirmation_required',
    `evaluateUndoInvocation must refuse ${cmd}, got ${JSON.stringify(ev)}`
  );
  const human = builders.evaluateUndoInvocation(cmd.replace(' --json', ''));
  assert(
    human.ok === true && human.exitCode === 0 && human.requiresConfirmation === true,
    `evaluateUndoInvocation must prompt for non-JSON ${cmd}, got ${JSON.stringify(human)}`
  );
  const confirmed = builders.evaluateUndoInvocation(cmd.replace(' --json', ' --yes --json'));
  assert(
    confirmed.ok === true && confirmed.status === 'execute' && confirmed.requiresConfirmation === false,
    `evaluateUndoInvocation must allow --yes for ${cmd}, got ${JSON.stringify(confirmed)}`
  );
  const dry = builders.evaluateUndoInvocation(cmd.replace(' --json', ' --dry-run --json'));
  assert(
    dry.ok === true && dry.status === 'dry-run' && dry.requiresConfirmation === false,
    `evaluateUndoInvocation must allow --dry-run for ${cmd}, got ${JSON.stringify(dry)}`
  );
}

for (const bareCmd of ['ord undo', 'ord undo --json', 'ord undo --yes', 'ord undo --dry-run --json']) {
  const ev = builders.evaluateUndoInvocation(bareCmd);
  assert(
    ev.ok === true && ev.exitCode === 0 && ev.requiresConfirmation === false,
    `evaluateUndoInvocation must leave bare/dry-run unguarded (${bareCmd}), got ${JSON.stringify(ev)}`
  );
}

const compatRun = builders.evaluateUndoRunInvocation('ord undo --run 8f2a --json');
assert(
  compatRun.ok === false && compatRun.exitCode === 1 && compatRun.code === 'confirmation_required' && compatRun.runId === '8f2a',
  `evaluateUndoRunInvocation wrapper mismatch: ${JSON.stringify(compatRun)}`
);

// 3. Router dispatch checks for BOTH working-copy and cli-drawer adapters
function makeWorkspace() {
  return {
    selectedRevIndex: 2,
    selectedFile: 'src/a.rs',
    fileOrder: ['src/a.rs'],
    revisions: [
      { id: '#4090', label: 'Base (#4090)', opId: 'op_91f000', changeId: 'ch0', parents: [], files: { 'src/a.rs': {} }, reverted: false },
      { id: '#4091', label: 'Agent Run #8f2a (#4091)', opId: 'op_91f4c2', runId: '8f2a', changeId: 'ch1', parents: ['#4090'], files: { 'src/a.rs': {} }, reverted: false },
      { id: '#4092', label: 'Human Edit (#4092)', opId: 'op_91f3a8', changeId: 'ch2', parents: ['#4091'], files: { 'src/a.rs': {} }, reverted: false },
    ],
  };
}

function makeActionLogState() {
  return {
    selectedOpId: 'op_91f4c2',
    actionLogDryRunOpen: false,
    actionLogUndoConfirmed: false,
    data: {
      repo: { name: 'app-repo', branch: 'main' },
      actionLog: [
        { id: '4092', opId: 'op_91f3a8', changeId: 'ch2', opType: 'save', paths: ['src/a.rs'], reverted: false },
        { id: '4091', opId: 'op_91f4c2', runId: '8f2a', changeId: 'ch1', opType: 'agent', paths: ['src/a.rs'], reverted: false },
      ],
    },
  };
}

let ws = makeWorkspace();
let wcUndoCalls = 0;
router.registerAdapter('working-copy', {
  label: 'Working Copy',
  view: 'working-copy',
  verbs: ['undo'],
  executeUndo: (parsed, undoParsed, undoEval) => {
    wcUndoCalls += 1;
    return router.executeWorkingCopyUndo(
      {
        setActiveVerbButton: () => {},
        getActiveWorkspace: () => ws,
        renderAll: () => {},
        notifyChange: () => {},
      },
      parsed,
      undoParsed,
      undoEval
    );
  },
});

let drawerState = makeActionLogState();
let drawerUndoCalls = 0;
drawerMod.create({
  getState: () => drawerState,
  announceAlert: () => {},
  announceStatus: () => {},
  appendCliLog: () => {},
  cliEnvelope: sandbox.OrdCliEnvelope.cliEnvelope,
  escapeHtml: (s) => String(s),
  evaluateProofBundle: () => ({}),
  formatActionStreamAnnouncement: () => '',
  getActionLogUndo: () => ({ targetRevId: '4091', runId: '8f2a' }),
  getParkedCount: () => 0,
  getSelectedActionLogEntry: () => drawerState.data.actionLog[1],
  matchesActionLogFilters: () => true,
  preserveFocus: (fn) => fn(),
  renderActionLog: () => {},
  renderConflictResolver: () => {},
  renderOfflineProofs: () => {},
  syncSharedRevisionContext: () => {},
});
const drawerAdapter = router.getAdapter('cli-drawer');
const origDrawerUndo = drawerAdapter.executeUndo;
drawerAdapter.executeUndo = (parsed, undoParsed, undoEval) => {
  drawerUndoCalls += 1;
  return origDrawerUndo(parsed, undoParsed, undoEval);
};

const contexts = [
  {
    name: 'working-copy',
    opts: { activeView: 'working-copy', surface: 'palette', skipCliLog: true, silent: true },
    reset: () => { ws = makeWorkspace(); wcUndoCalls = 0; },
    isMutated: () => ws.revisions.some((r) => r.reverted),
    getCalls: () => wcUndoCalls,
  },
  {
    name: 'cli-drawer',
    opts: { activeView: 'action-log', surface: 'cli-drawer', skipCliLog: true, silent: true },
    reset: () => { drawerState = makeActionLogState(); drawerUndoCalls = 0; },
    isMutated: () => drawerState.data.actionLog.some((o) => o.reverted),
    getCalls: () => drawerUndoCalls,
  },
];

const confirmableJsonCmds = [
  'ord undo --op op_91f4c2 --json',
  'ord undo --op op_91f4c2 --selective --json',
  'ord undo --revision #4092 --json',
  'ord undo --run 8f2a --json',
  'ord undo --op nonexistent --json',
];

for (const c of contexts) {
  for (const cmd of confirmableJsonCmds) {
    c.reset();
    const res = router.dispatch(cmd, c.opts);
    assert(res.exitCode === 1, `[${c.name}] ${cmd} expected exit 1, got ${res.exitCode}`);
    assert(c.getCalls() === 0, `[${c.name}] ${cmd} must refuse before adapter invocation (calls=${c.getCalls()})`);
    assert(!c.isMutated(), `[${c.name}] ${cmd} must not mutate state`);
    const parsedOut = JSON.parse(res.output);
    assert(
      parsedOut.schema === 'ordinality.cli.v1' && parsedOut.command === 'undo' && parsedOut.ok === false && parsedOut.error.kind === 'confirmation_required',
      `[${c.name}] ${cmd} expected confirmation_required envelope, got ${res.output}`
    );
  }

  for (const cmd of [
    'ord undo --op op_91f4c2',
    'ord undo --op op_91f4c2 --selective',
    'ord undo --revision #4092',
    'ord undo --run 8f2a',
  ]) {
    c.reset();
    const res = router.dispatch(cmd, c.opts);
    assert(res.exitCode === 0 && !res.isError, `[${c.name}] ${cmd} expected interactive exit 0, got ${JSON.stringify(res)}`);
    assert(res.output.includes('--yes'), `[${c.name}] ${cmd} expected confirmation prompt mentioning --yes, got ${res.output}`);
    assert(!c.isMutated(), `[${c.name}] ${cmd} must not mutate state before confirmation`);
    if (c.name === 'cli-drawer' && (cmd.includes('op_91f4c2') || cmd.includes('8f2a'))) {
      assert(drawerState.actionLogDryRunOpen === true, `[cli-drawer] ${cmd} must open action log preview before prompt`);
    }
  }

  for (const cmd of [
    'ord undo --op op_91f4c2 --yes --json',
    'ord undo --op op_91f3a8 --selective --exclude src/a.rs --yes --json',
    'ord undo --op op_91f3a8 --selective src/a.rs --yes --json',
    'ord undo --revision #4092 --yes --json',
    'ord undo --run 8f2a --yes --json',
    'ord undo --json',
    'ord undo --op op_91f4c2 --dry-run --json',
  ]) {
    c.reset();
    const res = router.dispatch(cmd, c.opts);
    assert(res.exitCode === 0, `[${c.name}] ${cmd} expected exit 0, got ${JSON.stringify(res)}`);
    const parsedOut = JSON.parse(res.output);
    assert(
      parsedOut.schema === 'ordinality.cli.v1' && parsedOut.command === 'undo' && parsedOut.ok === true && parsedOut.data.schema === 'pqvcs/undo/v1',
      `[${c.name}] ${cmd} expected valid undo envelope, got ${res.output}`
    );
  }
}

console.log(JSON.stringify({ passed: errors.length === 0, errors }));
process.exit(errors.length === 0 ? 0 : 1);
"""


def run_undo_router_contract_checks(prototype_dir: Path, node_bin: str) -> list[dict[str, object]]:
    """Verify undo flag parsing and confirmation guards via Node VM for working-copy and cli-drawer."""
    import subprocess

    proc = subprocess.run(
        [node_bin, "-e", _NODE_UNDO_CONTRACT_SCRIPT, str(prototype_dir)],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode == 0:
        return []
    detail = (proc.stdout or proc.stderr or "node undo contract check failed").strip()
    try:
        parsed = json.loads(proc.stdout)
        return [
            {"file": "command-router.js", "line": 1, "rule": "undo_runtime_contract", "error": str(err)}
            for err in parsed.get("errors", [])
        ] or [{"file": "command-router.js", "line": 1, "rule": "undo_runtime_contract", "error": detail[:300]}]
    except Exception:
        return [{"file": "command-router.js", "line": 1, "rule": "undo_runtime_contract", "error": detail[:300]}]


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
