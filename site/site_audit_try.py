"""Try CLI sandbox contract audit helpers for site/site_audit.py."""

from __future__ import annotations

import html as html_lib
import importlib.util
import json
import os
import re
import shlex
import subprocess
import sys
import tempfile
from html.parser import HTMLParser
from pathlib import Path
from typing import Any

from site_audit_fixture_specs import COMPANION_FIXTURE_SCHEMAS, audit_try_fixtures
from site_audit_try_envelope import (
    _PROOF_VERIFY_CONTRACT,
    _PROOF_VERIFY_EVIDENCE_KEYS,
    _PROOF_VERIFY_FABRICATED_KEYS,
    _PROOF_VERIFY_REFUSAL_CODE_RE,
    _validate_cli_v1_envelope,
    _validate_proof_verify_payload,
)

SITE_DIR = Path(__file__).resolve().parent
REPO_ROOT = SITE_DIR.parent

FORBIDDEN_TRY_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("contradicts README prebuilt binaries", re.compile(r"no\s+published\s+prebuilt\s+binaries", re.IGNORECASE)),
    ("contradicts README Intel macOS releases", re.compile(r"intel\s+macos\s+native\s+builds\s+are\s+not\s+supported", re.IGNORECASE)),
    (
        "advertises copyable Homebrew commands for 0.1.0 preview",
        re.compile(r"<pre><code>[^<]*\bbrew\s+(?:tap|install)\b", re.IGNORECASE),
    ),
)

_HTML_VOID_ELEMENTS = frozenset(
    {
        "area",
        "base",
        "br",
        "col",
        "embed",
        "hr",
        "img",
        "input",
        "link",
        "meta",
        "param",
        "source",
        "track",
        "wbr",
    }
)

_PROTO_CLI_AUDIT_CACHE: dict[Path, Any] = {}
_TRY_INIT_PLACEHOLDERS = {
    "cmd-status-pill": "{{try_init_status}}",
    "cmd-diff-output": "{{try_init_diff}}",
    "cmd-json-pill": "{{try_init_json_pill}}",
    "cmd-json-output": "{{try_init_json}}",
}


def _extract_element_text_by_id(html_text: str, element_id: str) -> str | None:
    pattern = re.compile(
        rf'<(?P<tag>[a-z0-9-]+)\b[^>]*\bid=["\']{re.escape(element_id)}["\'][^>]*>(?P<body>[\s\S]*?)</(?P=tag)>',
        re.IGNORECASE,
    )
    match = pattern.search(html_text)
    if not match:
        return None
    return html_lib.unescape(re.sub(r"<[^>]+>", "", match.group("body"))).strip()


def audit_standalone_prototypes(site_dir: Path, repo_root: Path = REPO_ROOT) -> list[str]:
    errors: list[str] = []
    proto_dir = site_dir.parent / "docs" / "prototypes"
    if not proto_dir.is_dir():
        if site_dir.resolve() == SITE_DIR.resolve():
            return ["missing docs/prototypes directory for standalone prototype audit"]
        return []

    build_script = site_dir / "build.mjs"
    if not build_script.is_file():
        return ["missing site/build.mjs"]

    with tempfile.TemporaryDirectory() as tmpdir:
        tmp_out = Path(tmpdir)
        env = dict(os.environ)
        env["ORD_STANDALONE_OUT_DIR"] = str(tmp_out)
        env["ORD_SKIP_WORKER_WRITE"] = "1"
        proc = subprocess.run(
            ["node", str(build_script)],
            cwd=str(site_dir.parent),
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            detail = (proc.stderr or proc.stdout).strip()
            return [f"standalone prototype build failed (exit {proc.returncode}): {detail}"]

        for file_name in ("HowItWorks.html", "TryIt.html"):
            expected_path = tmp_out / file_name
            committed_path = proto_dir / file_name
            if not expected_path.is_file():
                errors.append(f"site/build.mjs did not generate standalone {file_name}")
                continue
            if not committed_path.is_file():
                errors.append(f"missing committed docs/prototypes/{file_name}")
                continue
            expected_text = expected_path.read_text(encoding="utf-8")
            committed_text = committed_path.read_text(encoding="utf-8")
            if committed_text != expected_text:
                errors.append(
                    f"docs/prototypes/{file_name}: out of sync with site/build.mjs standalone output (run `node site/build.mjs`)"
                )

            for bad_ref in ('href="/assets/', 'src="/assets/', 'href="/workbench/'):
                if bad_ref in committed_text:
                    errors.append(
                        f"docs/prototypes/{file_name}: contains non-relative worker path {bad_ref!r}"
                    )

            if file_name == "TryIt.html":
                lower = committed_text.lower()
                for label, pattern in FORBIDDEN_TRY_PATTERNS:
                    if pattern.search(committed_text):
                        errors.append(f"docs/prototypes/TryIt.html: {label}")
                if "homebrew" in lower and "numbered stable releases" not in lower:
                    errors.append(
                        "docs/prototypes/TryIt.html: Homebrew mention must be scoped to numbered stable releases"
                    )
                if "ghcr.io/ordinality-labs/ordinality:preview" not in lower:
                    errors.append(
                        "docs/prototypes/TryIt.html: missing GHCR evaluation container command"
                    )
                init_json_raw = _extract_element_text_by_id(committed_text, "cmd-json-output")
                if not init_json_raw:
                    errors.append("docs/prototypes/TryIt.html: missing initial #cmd-json-output payload")
                else:
                    try:
                        init_payload = json.loads(init_json_raw)
                    except json.JSONDecodeError as exc:
                        errors.append(f"docs/prototypes/TryIt.html: invalid JSON in #cmd-json-output: {exc}")
                    else:
                        errors.extend(
                            _validate_cli_v1_envelope(init_payload, "docs/prototypes/TryIt.html#cmd-json-output")
                        )
            elif file_name == "HowItWorks.html":
                for required_marker in (
                    "charts/Sales.tsx",
                    "Tamper digest",
                    "Scope mismatch",
                    "Composite Hybrid",
                    "ML-DSA-87 Strict",
                ):
                    if required_marker not in committed_text:
                        errors.append(
                            f"docs/prototypes/HowItWorks.html: missing required workflow control {required_marker!r}"
                        )
                proof_json_raw = _extract_element_text_by_id(committed_text, "wf-proof-json")
                if not proof_json_raw:
                    errors.append("docs/prototypes/HowItWorks.html: missing initial #wf-proof-json placeholder")
                else:
                    if "Pending offline verification" not in proof_json_raw:
                        errors.append(
                            "docs/prototypes/HowItWorks.html: initial #wf-proof-json must show pending placeholder"
                        )
                    compact = re.sub(r"\s+", "", proof_json_raw)
                    if '"ok":true' in compact or '"accepted":true' in compact:
                        errors.append(
                            "docs/prototypes/HowItWorks.html: initial #wf-proof-json must not pre-render accepted verification JSON"
                        )
    return errors


def _load_prototype_cli_audit(repo_root: Path) -> Any:
    resolved = repo_root.resolve()
    cached = _PROTO_CLI_AUDIT_CACHE.get(resolved)
    if cached is not None:
        return cached
    module_path = resolved / "docs" / "prototypes" / "prototype_content_audit.py"
    if not module_path.is_file():
        raise FileNotFoundError(f"missing {module_path}")
    spec = importlib.util.spec_from_file_location("_ord_prototype_content_audit", module_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"unable to load module spec from {module_path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    proto_dir_str = str(module_path.parent)
    added_path = proto_dir_str not in sys.path
    if added_path:
        sys.path.insert(0, proto_dir_str)
    try:
        spec.loader.exec_module(module)
    finally:
        if added_path and proto_dir_str in sys.path:
            sys.path.remove(proto_dir_str)
    _PROTO_CLI_AUDIT_CACHE[resolved] = module
    return module


def _path_matches_scope_glob(path: str, pattern: str) -> bool:
    norm_path = path.replace("\\", "/").lstrip("./")
    norm_pat = pattern.replace("\\", "/").lstrip("./")
    regex_parts: list[str] = ["^"]
    idx = 0
    length = len(norm_pat)
    while idx < length:
        if norm_pat.startswith("**/", idx):
            regex_parts.append("(?:.*/)?")
            idx += 3
        elif norm_pat.startswith("/**", idx) and idx + 3 == length:
            regex_parts.append("/.*")
            idx += 3
        elif norm_pat.startswith("**", idx):
            regex_parts.append(".*")
            idx += 2
        elif norm_pat[idx] == "*":
            regex_parts.append("[^/]*")
            idx += 1
        elif norm_pat[idx] == "?":
            regex_parts.append("[^/]")
            idx += 1
        else:
            regex_parts.append(re.escape(norm_pat[idx]))
            idx += 1
    regex_parts.append("$")
    return re.match("".join(regex_parts), norm_path) is not None


class _TrySandboxParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.buttons: list[dict[str, str]] = []
        self.elements: dict[str, str] = {}
        self._capture_ids = frozenset(
            {"example", "cmd-status-pill", "cmd-diff-output", "cmd-json-pill", "cmd-json-output"}
        )
        self._active_capture: list[tuple[str, str, list[str]]] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attr_map = {k.lower(): (v or "") for k, v in attrs}
        if tag == "button" and "data-cmd" in attr_map:
            self.buttons.append(
                {
                    "cmd": attr_map.get("data-cmd", "").strip(),
                    "example": attr_map.get("data-example", "").strip(),
                    "note": attr_map.get("data-note", "").strip(),
                }
            )
        elem_id = attr_map.get("id", "").strip()
        if elem_id in self._capture_ids and tag not in _HTML_VOID_ELEMENTS:
            self._active_capture.append((tag, elem_id, []))

    def handle_data(self, data: str) -> None:
        if self._active_capture:
            self._active_capture[-1][2].append(data)

    def handle_endtag(self, tag: str) -> None:
        for i in range(len(self._active_capture) - 1, -1, -1):
            if self._active_capture[i][0] == tag:
                _, elem_id, chunks = self._active_capture.pop(i)
                self.elements[elem_id] = "".join(chunks)
                break


def _extract_fixture_diff_commands(diff_text: str) -> list[str]:
    commands: list[str] = []
    for raw_line in diff_text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        usage_match = re.match(r"^Usage:\s*(ord\s+.+)$", line, flags=re.IGNORECASE)
        if usage_match:
            usage_cmd = re.sub(r"\s+\[OPTIONS\]", "", usage_match.group(1).strip())
            commands.append(usage_cmd)
            continue
        if re.match(r"^(?:\$\s*)?ord\s+[a-z-]", line):
            commands.append(re.sub(r"^\$\s*", "", line).strip())
            continue
        for backtick in re.finditer(r"`([^`\n]+)`", line):
            inner = backtick.group(1).strip()
            if re.match(r"^(?:\$\s*)?ord\s+[a-z-]", inner):
                commands.append(re.sub(r"^\$\s*", "", inner).strip())
    return commands


def audit_try_cli_sandbox(site_dir: Path, repo_root: Path = REPO_ROOT) -> list[str]:
    errors: list[str] = []
    fixtures_path = site_dir / "try-fixtures.generated.json"
    try_path = site_dir / "try.html"
    site_js_path = site_dir / "site.js"
    build_path = site_dir / "build.mjs"

    for name, path in (
        ("try-fixtures.generated.json", fixtures_path),
        ("try.html", try_path),
        ("site.js", site_js_path),
    ):
        if not path.is_file():
            errors.append(f"missing site/{name}")
    if errors:
        return errors

    fixtures_text = fixtures_path.read_text(encoding="utf-8")
    try_text = try_path.read_text(encoding="utf-8")
    site_js_text = site_js_path.read_text(encoding="utf-8")

    for name, text in (
        ("try-fixtures.generated.json", fixtures_text),
        ("try.html", try_text),
        ("site.js", site_js_text),
    ):
        if re.search(r"\bschema_version\b", text):
            errors.append(f"site/{name}: contains forbidden legacy key 'schema_version'")

    if re.search(r"""(?:"result"|\bresult)\s*:""", site_js_text):
        errors.append("site/site.js: contains forbidden legacy 'result:' fixture key")
    if "/*__TRY_CLI_FIXTURES__*/ {}" not in site_js_text:
        errors.append("site/site.js: missing /*__TRY_CLI_FIXTURES__*/ {} build injection marker")

    try:
        fixtures = json.loads(fixtures_text)
    except json.JSONDecodeError as exc:
        return errors + [f"site/try-fixtures.generated.json: invalid JSON ({exc})"]

    if not isinstance(fixtures, dict) or not fixtures:
        return errors + ["site/try-fixtures.generated.json: root must be a non-empty JSON object"]

    parser = _TrySandboxParser()
    parser.feed(try_text)
    parser.close()

    button_cmds = [b["cmd"] for b in parser.buttons if b["cmd"]]
    button_cmd_set = set(button_cmds)
    fixture_keys = set(fixtures.keys())
    allowed_keys = button_cmd_set | set(COMPANION_FIXTURE_SCHEMAS.keys())

    missing_fixtures = sorted(button_cmd_set - fixture_keys)
    extra_fixtures = sorted(fixture_keys - allowed_keys)
    if missing_fixtures:
        errors.append(
            f"site/try-fixtures.generated.json: missing fixture(s) for try.html buttons: {', '.join(missing_fixtures)}"
        )
    if extra_fixtures:
        errors.append(
            f"site/try-fixtures.generated.json: unused fixture(s) not referenced in try.html: {', '.join(extra_fixtures)}"
        )

    cli_audit = _load_prototype_cli_audit(repo_root)
    global_flags, commands = cli_audit.load_ord_cli_schema()

    agent_example_scopes: list[str] = []
    for btn in parser.buttons:
        example = btn["example"]
        if not example:
            errors.append(f"site/try.html: button data-cmd={btn['cmd']!r} missing data-example")
            continue
        cmd_err = cli_audit.validate_ord_command(example, global_flags, commands)
        if cmd_err is not None:
            errors.append(f"site/try.html: button {btn['cmd']!r} invalid CLI example: {cmd_err}")
        if btn["cmd"] == "agent":
            try:
                tokens = shlex.split(example)
            except ValueError:
                tokens = example.split()
            for idx, tok in enumerate(tokens):
                if tok == "--scope" and idx + 1 < len(tokens):
                    agent_example_scopes.append(tokens[idx + 1])
                elif tok.startswith("--scope="):
                    agent_example_scopes.append(tok.split("=", 1)[1])

    initial_example = parser.elements.get("example", "").strip()
    if initial_example:
        cmd_err = cli_audit.validate_ord_command(initial_example, global_flags, commands)
        if cmd_err is not None:
            errors.append(f"site/try.html: #example invalid CLI command: {cmd_err}")

    for key, fx in fixtures.items():
        label = f"site/try-fixtures.generated.json[{key}]"
        if not isinstance(fx, dict):
            errors.append(f"{label}: fixture entry must be an object")
            continue
        for field in ("status", "diff"):
            if not isinstance(fx.get(field), str) or not fx[field].strip():
                errors.append(f"{label}: {field!r} must be a non-empty string")
        payload = fx.get("json")
        if payload is None:
            notice = fx.get("json_text") or fx.get("jsonNotice")
            if not isinstance(notice, str) or not notice.strip():
                errors.append(f"{label}: json is null without non-empty 'json_text' or 'jsonNotice'")
        else:
            errors.extend(
                _validate_cli_v1_envelope(
                    payload,
                    label,
                    expected_schema=COMPANION_FIXTURE_SCHEMAS.get(key, "ordinality.cli.v1"),
                )
            )

        if isinstance(fx.get("diff"), str):
            for raw_cmd in _extract_fixture_diff_commands(fx["diff"]):
                for expanded in cli_audit._expand_help_brackets(raw_cmd):
                    cmd_err = cli_audit.validate_ord_command(expanded, global_flags, commands)
                    if cmd_err is not None:
                        errors.append(f"{label}: invalid CLI command in diff: {cmd_err}")

        if isinstance(payload, dict) and payload.get("ok") is True and isinstance(payload.get("data"), dict):
            data = payload["data"]
            if key == "git-mapping":
                if "mappings" in data:
                    errors.append(f"{label}: use data.entries instead of data.mappings for ord git mapping")
                if not isinstance(data.get("entries"), list):
                    errors.append(f"{label}: ord git mapping must emit data.entries list")
            elif key == "restore":
                restore_from = data.get("from")
                if restore_from is not None and restore_from != "@-":
                    errors.append(
                        f"{label}: restore from must be '@-', got {restore_from!r}"
                    )
            elif key == "agent":
                if not isinstance(data.get("run_id"), str) or not data["run_id"].strip():
                    errors.append(f"{label}: agent ok:true fixture must include non-empty data.run_id")
                scopes = data.get("scope")
                touched = data.get("touched_paths")
                if scopes is not None or touched is not None:
                    if not isinstance(scopes, list) or not scopes or not all(isinstance(s, str) for s in scopes):
                        errors.append(f"{label}: agent ok:true fixture must include non-empty data.scope list")
                    if not isinstance(touched, list) or not touched or not all(isinstance(p, str) for p in touched):
                        errors.append(
                            f"{label}: agent ok:true fixture must include non-empty data.touched_paths list"
                        )
                    if isinstance(scopes, list) and isinstance(touched, list):
                        for expected_scope in agent_example_scopes:
                            if expected_scope not in scopes:
                                errors.append(
                                    f"{label}: data.scope {scopes!r} missing scope {expected_scope!r} from site/try.html"
                                )
                        for path in touched:
                            if not any(_path_matches_scope_glob(path, glob) for glob in scopes):
                                errors.append(
                                    f"{label}: ok:true reports out-of-scope path {path!r} outside {scopes!r}"
                                )

    init_fx = fixtures.get("init")
    if isinstance(init_fx, dict):
        build_text = build_path.read_text(encoding="utf-8") if build_path.is_file() else ""
        uses_placeholders = False
        expected_literal = {
            "cmd-status-pill": init_fx.get("status", ""),
            "cmd-diff-output": init_fx.get("diff", ""),
            "cmd-json-pill": init_fx.get("json_pill")
            or ("ok: true" if isinstance(init_fx.get("json"), dict) and init_fx["json"].get("ok") else "ok: false"),
        }
        for elem_id, placeholder in _TRY_INIT_PLACEHOLDERS.items():
            if elem_id not in parser.elements:
                errors.append(f"site/try.html: missing #{elem_id} initial sandbox element")
                continue
            actual = parser.elements[elem_id].strip()
            if actual == placeholder:
                uses_placeholders = True
                if placeholder not in build_text:
                    errors.append(f"site/build.mjs: does not expand {placeholder} for site/try.html")
            elif elem_id == "cmd-json-output":
                try:
                    parsed_initial = json.loads(actual)
                except json.JSONDecodeError as exc:
                    errors.append(f"site/try.html: #cmd-json-output is not valid JSON ({exc})")
                else:
                    errors.extend(_validate_cli_v1_envelope(parsed_initial, "site/try.html#cmd-json-output"))
                    if parsed_initial != init_fx.get("json"):
                        errors.append(
                            "site/try.html: #cmd-json-output does not match site/try-fixtures.generated.json[init]"
                        )
            elif actual != expected_literal[elem_id]:
                errors.append(
                    f"site/try.html: #{elem_id} does not match site/try-fixtures.generated.json[init]"
                )
        if uses_placeholders and "try-fixtures.generated.json" not in build_text:
            errors.append(
                "site/build.mjs: must read try-fixtures.generated.json to populate try.html placeholders"
            )

    errors.extend(audit_try_simulator_engine(site_dir, repo_root))

    return errors


_SIMULATOR_PROBE_JS = r"""
const fs = require('node:fs');
const vm = require('node:vm');
const [enginePath, fixturesPath] = process.argv.slice(1);
const code = fs.readFileSync(enginePath, 'utf8');
const fixtures = JSON.parse(fs.readFileSync(fixturesPath, 'utf8'));
const ctx = vm.createContext({});
vm.runInContext(code, ctx, { filename: enginePath });
const engine = ctx.createTrySimulatorEngine(fixtures);
const out = {};
out.diff_dirty = engine.executeCommand('ord diff --json').json;
out.log_ops = engine.executeCommand('ord log --ops --json').json;
out.log_revisions = engine.executeCommand('ord log --json').json;
out.restore_dry_run = engine.executeCommand('ord restore --dry-run --json').json;
out.restore_apply = engine.executeCommand('ord restore --json').json;
out.diff_clean = engine.executeCommand('ord diff --json').json;
out.err_undo_missing = engine.executeCommand('ord undo --run deadbeef --json').json;
out.err_proof_missing = engine.executeCommand('ord proof verify missing.ocp --json').json;
out.err_proof_usage = engine.executeCommand('ord proof bogus --json').json;
out.err_parse_usage = engine.executeCommand('git status').json;
out.err_unsupported = engine.executeCommand('ord bisect --json').json;
process.stdout.write(JSON.stringify(out));
"""


def audit_try_simulator_engine(site_dir: Path, repo_root: Path = REPO_ROOT) -> list[str]:
    """Execute site/site-try-engine.js dynamically and verify Rust CLI JSON schema parity."""
    del repo_root
    engine_path = site_dir / "site-try-engine.js"
    fixtures_path = site_dir / "try-fixtures.generated.json"
    if not engine_path.is_file():
        return ["missing site/site-try-engine.js"]
    if not fixtures_path.is_file():
        return ["missing site/try-fixtures.generated.json"]

    proc = subprocess.run(
        ["node", "-e", _SIMULATOR_PROBE_JS, str(engine_path), str(fixtures_path)],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout).strip()
        return [f"site/site-try-engine.js: dynamic simulator probe failed (exit {proc.returncode}): {detail}"]

    try:
        results = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        return [f"site/site-try-engine.js: invalid probe JSON output ({exc})"]
    if not isinstance(results, dict):
        return ["site/site-try-engine.js: probe output must be a JSON object"]

    errors: list[str] = []
    for name, payload in results.items():
        errors.extend(_validate_cli_v1_envelope(payload, f"site/site-try-engine.js[{name}]"))

    for diff_key in ("diff_dirty", "diff_clean"):
        payload = results.get(diff_key)
        label = f"site/site-try-engine.js[{diff_key}]"
        if not isinstance(payload, dict) or payload.get("ok") is not True or not isinstance(payload.get("data"), dict):
            errors.append(f"{label}: expected ok:true diff object payload")
            continue
        data = payload["data"]
        if "revision" in data:
            errors.append(f"{label}: forbidden drifted key 'revision' in diff payload")
        for req_str in ("from", "to", "to_tree"):
            if not isinstance(data.get(req_str), str) or not data[req_str]:
                errors.append(f"{label}: diff payload missing non-empty string {req_str!r}")
        files = data.get("files")
        if not isinstance(files, list):
            errors.append(f"{label}: diff payload 'files' must be a list")
        else:
            for idx, entry in enumerate(files):
                if not isinstance(entry, dict):
                    errors.append(f"{label}: files[{idx}] must be an object")
                    continue
                for fkey in ("path", "change", "before_kind", "after_kind", "binary", "insertions", "deletions"):
                    if fkey not in entry:
                        errors.append(f"{label}: files[{idx}] missing canonical key {fkey!r}")
        summary = data.get("summary")
        if not isinstance(summary, dict) or any(not isinstance(summary.get(k), int) for k in ("files", "insertions", "deletions")):
            errors.append(f"{label}: diff payload 'summary' must include integer files, insertions, deletions")

    log_ops = results.get("log_ops")
    label = "site/site-try-engine.js[log_ops]"
    if not isinstance(log_ops, dict) or log_ops.get("ok") is not True or not isinstance(log_ops.get("data"), dict):
        errors.append(f"{label}: expected ok:true log --ops payload")
    else:
        data = log_ops["data"]
        if data.get("schema") != "pqvcs/log/v1":
            errors.append(f"{label}: expected schema='pqvcs/log/v1', got {data.get('schema')!r}")
        if data.get("mode") != "operations":
            errors.append(f"{label}: expected mode='operations', got {data.get('mode')!r}")
        if "revisions" in data:
            errors.append(f"{label}: log --ops must not emit 'revisions'")
        ops = data.get("operations")
        if not isinstance(ops, list) or not ops:
            errors.append(f"{label}: log --ops must emit a non-empty 'operations' array")
        else:
            for req_key in ("op_id", "position", "time", "timestamp", "op_type", "signer", "signer_key_id", "output_view", "created", "undone"):
                if req_key not in ops[0]:
                    errors.append(f"{label}: operations[0] missing canonical key {req_key!r}")

    for restore_key, expect_dry in (("restore_dry_run", True), ("restore_apply", False)):
        payload = results.get(restore_key)
        label = f"site/site-try-engine.js[{restore_key}]"
        if not isinstance(payload, dict) or payload.get("ok") is not True or not isinstance(payload.get("data"), dict):
            errors.append(f"{label}: expected ok:true restore payload")
            continue
        data = payload["data"]
        if data.get("schema") != "pqvcs/restore/v1":
            errors.append(f"{label}: expected schema='pqvcs/restore/v1', got {data.get('schema')!r}")
        if data.get("dry_run") is not expect_dry:
            errors.append(f"{label}: expected dry_run={expect_dry!r}, got {data.get('dry_run')!r}")
        if "restored_paths" in data:
            errors.append(f"{label}: forbidden drifted key 'restored_paths' in restore payload")
        if not isinstance(data.get("from"), str) or not data["from"]:
            errors.append(f"{label}: restore payload missing string 'from'")
        if not isinstance(data.get("paths"), list):
            errors.append(f"{label}: restore payload missing list 'paths'")
        if expect_dry:
            if not isinstance(data.get("working_copy_changes"), list):
                errors.append(f"{label}: dry-run restore missing 'working_copy_changes' list")
            wc_sum = data.get("working_copy_summary")
            if not isinstance(wc_sum, dict) or any(not isinstance(wc_sum.get(k), int) for k in ("total", "revert", "remove", "restore")):
                errors.append(f"{label}: dry-run restore missing integer 'working_copy_summary' counts")
        else:
            for req_str in ("op_id", "working_copy"):
                if not isinstance(data.get(req_str), str) or not data[req_str]:
                    errors.append(f"{label}: restore payload missing string {req_str!r}")
            co = data.get("checkout")
            if not isinstance(co, dict) or any(not isinstance(co.get(k), int) for k in ("written", "removed", "rescued", "unmaterialized", "pending")):
                errors.append(f"{label}: restore payload missing integer 'checkout' counts")

    for err_key in ("err_undo_missing", "err_proof_missing", "err_proof_usage", "err_parse_usage", "err_unsupported"):
        payload = results.get(err_key)
        label = f"site/site-try-engine.js[{err_key}]"
        if not isinstance(payload, dict) or payload.get("ok") is not False:
            errors.append(f"{label}: expected ok:false error envelope")

    return errors


def audit_copy_and_snippets(site_dir: Path) -> list[str]:
    errors: list[str] = []
    try_path = site_dir / "try.html"
    docs_path = site_dir / "docs.html"
    js_path = site_dir / "site.js"
    for path in (try_path, docs_path, js_path):
        if not path.is_file():
            return [f"missing site/{path.name}"]

    try_html = try_path.read_text(encoding="utf-8")
    docs_html = docs_path.read_text(encoding="utf-8")
    js_text = js_path.read_text(encoding="utf-8")

    build_match = re.search(r'<section[^>]*\bid="build"[^>]*>.*?</section>', try_html, flags=re.DOTALL)
    if not build_match or "system-picker" not in build_match.group(0):
        errors.append("site/try.html: #build missing .system-picker control")

    snippet_re = re.compile(
        r'<div[^>]*class="[^"]*\bsnippet\b[^"]*"[^>]*>.*?<pre><code[^>]*>(.*?)</code></pre>',
        flags=re.DOTALL,
    )
    for idx, raw_code in enumerate(snippet_re.findall(try_html), start=1):
        code = html_lib.unescape(raw_code)
        if "<tag>" in code or "<target>" in code:
            errors.append(f"site/try.html: snippet #{idx} contains unquoted <tag>/<target> placeholder")
        if "scripts/install-ord.sh" in code and "scripts/install-ord.ps1" in code:
            errors.append(f"site/try.html: snippet #{idx} mixes POSIX and PowerShell installer commands")
        if re.search(r"\bdocker\s+run\b[^\n]*-it\b", code) and len(re.findall(r"\bdocker\s+run\b", code)) > 1:
            errors.append(f"site/try.html: snippet #{idx} bundles interactive docker run -it with other docker commands")
        if re.search(r"scripts/(install-ord|m5-demo-contract)\.", code) and "git clone" not in code:
            errors.append(f"site/try.html: snippet #{idx} invokes repository script without git clone")

    for section_id, posix_var, ps_var in (
        ("quickstart", "DEMO", "$Demo"),
        ("verify", "CHECK", "$Check"),
    ):
        sec_match = re.search(rf'<section[^>]*\bid="{section_id}"[^>]*>.*?</section>', try_html, flags=re.DOTALL)
        if not sec_match:
            errors.append(f"site/try.html: missing #{section_id} section")
            continue
        sec_snippets = [html_lib.unescape(c) for c in snippet_re.findall(sec_match.group(0))]
        if len(sec_snippets) != 3:
            errors.append(f"site/try.html: #{section_id} expected 3 platform snippets, found {len(sec_snippets)}")
            continue
        for code in sec_snippets:
            if "mktemp -d" in code:
                if f'echo "${posix_var}"' not in code:
                    errors.append(f'site/try.html: #{section_id} POSIX snippet missing echo "${posix_var}"')
                if f"trap 'rm -rf \"${posix_var}\"' EXIT" not in code:
                    errors.append(f"site/try.html: #{section_id} POSIX snippet missing EXIT cleanup trap")
            elif "Join-Path $env:TEMP" in code:
                if f"Write-Output {ps_var}" not in code:
                    errors.append(f"site/try.html: #{section_id} Windows snippet missing Write-Output {ps_var}")
                if not re.search(rf"finally\s*\{{[^}}]*Remove-Item[^}}]*{re.escape(ps_var)}", code, flags=re.DOTALL):
                    errors.append(f"site/try.html: #{section_id} Windows snippet missing Remove-Item cleanup in finally")

    for target_id in ("example", "cmd-diff-output", "cmd-json-output"):
        if not re.search(rf'class="(?:[^"]*\s)?copy(?:\s[^"]*)?"[^>]*data-copy-target="{target_id}"', try_html):
            errors.append(f'site/try.html: missing .copy button targeting #{target_id}')

    fig_re = re.compile(r'<figure[^>]*class="[^"]*\breference-example\b[^"]*"[^>]*>(.*?)</figure>', flags=re.DOTALL)
    for idx, fig_body in enumerate(fig_re.findall(docs_html), start=1):
        if "<code" not in fig_body:
            continue
        if not re.search(r'class="(?:[^"]*\s)?copy(?:\s[^"]*)?"', fig_body):
            errors.append(f"site/docs.html: .reference-example code block #{idx} missing .copy button")
        if 'role="status"' not in fig_body:
            errors.append(f'site/docs.html: .reference-example code block #{idx} missing role="status" element')

    if "dataset.system.split(',')" not in js_text and 'dataset.system.split(",")' not in js_text:
        errors.append("site/site.js: selectSystem does not support comma-separated data-system values")
    if "copyTarget" not in js_text:
        errors.append("site/site.js: clipboard controller missing data-copy-target support")
    if "code.step-code, pre > code" not in js_text:
        errors.append("site/site.js: clipboard controller missing hardened 'code.step-code, pre > code' fallback lookup")

    copy_containers = {"snippet", "fixture-card", "probe-readout", "reference-example", "try-output-pane", "example", "step-row"}

    class _CopyBlockParser(HTMLParser):
        def __init__(self) -> None:
            super().__init__()
            self.stack: list[tuple[str, set[str], list[bool], list[dict[str, str]]]] = []
            self.containers: list[tuple[list[bool], list[dict[str, str]]]] = []
        def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
            tag_l = tag.lower()
            attr_map = {k.lower(): (v or "") for k, v in attrs}
            classes = set(attr_map.get("class", "").split())
            if tag_l == "code":
                is_cmd = ("step-code" in classes) or (bool(self.stack) and self.stack[-1][0] == "pre")
                for _, anc_cls, codes, _ in self.stack:
                    if anc_cls & copy_containers:
                        codes.append(is_cmd)
            if "copy" in classes:
                for _, anc_cls, _, copies in reversed(self.stack):
                    if anc_cls & copy_containers:
                        copies.append(attr_map)
                        break
            if tag_l not in _HTML_VOID_ELEMENTS:
                self.stack.append((tag_l, classes, [], []))
        def handle_endtag(self, tag: str) -> None:
            tag_l = tag.lower()
            for idx in range(len(self.stack) - 1, -1, -1):
                if self.stack[idx][0] == tag_l:
                    for _, cls, codes, copies in self.stack[idx:]:
                        if (cls & copy_containers) and copies:
                            self.containers.append((codes, copies))
                    del self.stack[idx:]
                    break
    for html_path in sorted(site_dir.glob("*.html")):
        parser = _CopyBlockParser()
        parser.feed(html_path.read_text(encoding="utf-8"))
        for codes, copies in parser.containers:
            if any(codes) and not codes[0]:
                for copy_attrs in copies:
                    if not copy_attrs.get("data-copy-target", "").strip():
                        label = copy_attrs.get("aria-label") or "(unlabeled .copy)"
                        errors.append(f"site/{html_path.name}: fallback .copy button {label!r} places inline <code> ahead of command target without data-copy-target")

    return errors


def extract_wire_proof_refusal_codes(repo_root: Path = REPO_ROOT) -> tuple[set[str], list[str]]:
    """Extract canonical wire proof refusal code strings from refusal.rs (`as_str`)."""
    from site_audit_sandbox import _extract_rust_brace_block

    refusal_rs = repo_root / "crates/pqvcs-wire-proofs/src/change_proof/refusal.rs"
    if not refusal_rs.is_file():
        return set(), [f"{refusal_rs}: missing wire proof refusal source"]
    text = refusal_rs.read_text(encoding="utf-8")
    as_str_match = re.search(
        r"pub\s+const\s+fn\s+as_str\s*\(\s*self\s*\)\s*->\s*&'static\s+str\s*\{",
        text,
    )
    if not as_str_match:
        return set(), [f"{refusal_rs}: could not locate `pub const fn as_str`"]
    body = _extract_rust_brace_block(text, as_str_match.end() - 1)
    if not body:
        return set(), [f"{refusal_rs}: could not extract `as_str` match body"]
    codes = set(re.findall(r'=>\s*"(ERR_[A-Z0-9_]+)"', body))
    if not codes:
        return set(), [f"{refusal_rs}: no ERR_* refusal codes extracted from `as_str`"]
    return codes, []


def audit_proof_refusal_codes(site_dir: Path, repo_root: Path = REPO_ROOT) -> list[str]:
    """Verify all proof verdict `code: "..."` strings in site/site.js match refusal.rs or OK."""
    site_js_path = site_dir / "site.js"
    if not site_js_path.is_file():
        return ["missing site/site.js"]
    valid_codes, errors = extract_wire_proof_refusal_codes(repo_root)
    if errors:
        return errors
    allowed = valid_codes | {"OK"}
    js_text = site_js_path.read_text(encoding="utf-8")
    seen_codes = re.findall(r"""\bcode:\s*["']([^"']+)["']""", js_text)
    for code in seen_codes:
        if code not in allowed:
            errors.append(
                f"site/site.js: unknown proof refusal code {code!r} "
                f"(must be 'OK' or a canonical code from crates/pqvcs-wire-proofs/src/change_proof/refusal.rs)"
            )
    return errors