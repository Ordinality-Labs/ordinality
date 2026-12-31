"""Try CLI sandbox contract audit helpers for site/site_audit.py."""

from __future__ import annotations

import html as html_lib
import importlib.util
import json
import re
import shlex
import sys
from html.parser import HTMLParser
from pathlib import Path
from typing import Any

SITE_DIR = Path(__file__).resolve().parent
REPO_ROOT = SITE_DIR.parent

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
    "cmd-json-pill": "{{try_init_ok}}",
    "cmd-json-output": "{{try_init_json}}",
}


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


def _validate_cli_v1_envelope(payload: Any, label: str) -> list[str]:
    errors: list[str] = []
    if not isinstance(payload, dict):
        return [f"{label}: JSON payload must be an object"]

    if "schema_version" in payload:
        errors.append(f"{label}: forbidden legacy key 'schema_version' (use 'schema')")
    if "result" in payload:
        errors.append(f"{label}: forbidden legacy top-level key 'result' (use 'data' or 'error')")

    if payload.get("schema") != "ordinality.cli.v1":
        errors.append(
            f"{label}: expected schema='ordinality.cli.v1', got {payload.get('schema')!r}"
        )

    command = payload.get("command")
    if not isinstance(command, str) or not command.strip():
        errors.append(f"{label}: 'command' must be a non-empty string")

    ok = payload.get("ok")
    if not isinstance(ok, bool):
        errors.append(f"{label}: 'ok' must be a boolean")
        return errors

    expected_keys = {"schema", "command", "ok", "data" if ok else "error"}
    actual_keys = set(payload.keys())
    extra = sorted(actual_keys - expected_keys - {"schema_version", "result"})
    missing = sorted(expected_keys - actual_keys)
    if missing:
        errors.append(f"{label}: missing required envelope key(s): {', '.join(missing)}")
    if extra:
        errors.append(f"{label}: unexpected top-level envelope key(s): {', '.join(extra)}")

    if ok:
        if "data" in payload and not isinstance(payload["data"], dict):
            errors.append(f"{label}: 'data' must be an object when ok is true")
    else:
        err_obj = payload.get("error")
        if not isinstance(err_obj, dict):
            errors.append(f"{label}: 'error' must be an object when ok is false")
        else:
            if not isinstance(err_obj.get("kind"), str) or not err_obj["kind"].strip():
                errors.append(f"{label}: error.kind must be a non-empty string")
            if not isinstance(err_obj.get("message"), str) or not err_obj["message"].strip():
                errors.append(f"{label}: error.message must be a non-empty string")

    return errors


def _extract_fixture_diff_commands(diff_text: str) -> list[str]:
    commands: list[str] = []
    for raw_line in diff_text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        usage_match = re.match(r"^Usage:\s*(ord\s+.+)$", line, flags=re.IGNORECASE)
        if usage_match:
            commands.append(usage_match.group(1).strip())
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
    fixtures_path = site_dir / "cli-fixtures.json"
    try_path = site_dir / "try.html"
    site_js_path = site_dir / "site.js"
    build_path = site_dir / "build.mjs"

    for name, path in (
        ("cli-fixtures.json", fixtures_path),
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
        ("cli-fixtures.json", fixtures_text),
        ("try.html", try_text),
        ("site.js", site_js_text),
    ):
        if re.search(r"\bschema_version\b", text):
            errors.append(f"site/{name}: contains forbidden legacy key 'schema_version'")

    if re.search(r"""(?:"result"|\bresult)\s*:""", site_js_text):
        errors.append("site/site.js: contains forbidden legacy 'result:' fixture key")
    if "/*__CLI_FIXTURES__*/ {}" not in site_js_text:
        errors.append("site/site.js: missing /*__CLI_FIXTURES__*/ {} build injection marker")

    try:
        fixtures = json.loads(fixtures_text)
    except json.JSONDecodeError as exc:
        return errors + [f"site/cli-fixtures.json: invalid JSON ({exc})"]

    if not isinstance(fixtures, dict) or not fixtures:
        return errors + ["site/cli-fixtures.json: root must be a non-empty JSON object"]

    parser = _TrySandboxParser()
    parser.feed(try_text)
    parser.close()

    button_cmds = [b["cmd"] for b in parser.buttons if b["cmd"]]
    button_cmd_set = set(button_cmds)
    fixture_keys = set(fixtures.keys())

    missing_fixtures = sorted(button_cmd_set - fixture_keys)
    extra_fixtures = sorted(fixture_keys - button_cmd_set)
    if missing_fixtures:
        errors.append(
            f"site/cli-fixtures.json: missing fixture(s) for try.html buttons: {', '.join(missing_fixtures)}"
        )
    if extra_fixtures:
        errors.append(
            f"site/cli-fixtures.json: unused fixture(s) not referenced in try.html: {', '.join(extra_fixtures)}"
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
        label = f"site/cli-fixtures.json[{key}]"
        if not isinstance(fx, dict):
            errors.append(f"{label}: fixture entry must be an object")
            continue
        for field in ("status", "diff"):
            if not isinstance(fx.get(field), str) or not fx[field].strip():
                errors.append(f"{label}: {field!r} must be a non-empty string")
        payload = fx.get("json")
        if payload is None:
            notice = fx.get("jsonNotice")
            if not isinstance(notice, str) or not notice.strip():
                errors.append(f"{label}: json is null without non-empty 'jsonNotice'")
        else:
            errors.extend(_validate_cli_v1_envelope(payload, label))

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
                default_source = data.get("default_source")
                if default_source is not None and default_source != "@-":
                    errors.append(
                        f"{label}: restore default_source must be '@-', got {default_source!r}"
                    )
            elif key == "agent":
                scopes = data.get("scope")
                touched = data.get("touched_paths")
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
            "cmd-json-pill": "ok: true" if isinstance(init_fx.get("json"), dict) and init_fx["json"].get("ok") else "ok: false",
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
                            "site/try.html: #cmd-json-output does not match site/cli-fixtures.json[init]"
                        )
            elif actual != expected_literal[elem_id]:
                errors.append(
                    f"site/try.html: #{elem_id} does not match site/cli-fixtures.json[init]"
                )
        if uses_placeholders and "cli-fixtures.json" not in build_text:
            errors.append("site/build.mjs: must read cli-fixtures.json to populate try.html placeholders")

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
