"""CLI sandbox parity and fixture/scope audit helpers for site/site_audit.py."""

from __future__ import annotations

import json
import re
import subprocess
from html.parser import HTMLParser
from pathlib import Path
from typing import Any

from site_audit_fixture_specs import (
    COMPANION_FIXTURE_SCHEMAS,
    _FIXTURE_RUST_FIELD_SPECS,
    _extract_js_object,
    _extract_js_string_list,
    _extract_scope_globs,
    _glob_matches,
    _parse_manual_clap_args_flags,
    audit_fixture_fields_and_refusal_codes,
    audit_workflow_proof_fixtures,
)
from site_audit_warranted_proofs import audit_warranted_proof_semantics

SITE_DIR = Path(__file__).resolve().parent
REPO_ROOT = SITE_DIR.parent


class _TryCommandsParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.examples: dict[str, str] = {}

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag != "button":
            return
        attr_map = {k.lower(): (v or "") for k, v in attrs}
        cmd = attr_map.get("data-cmd", "").strip()
        example = attr_map.get("data-example", "").strip()
        if cmd and example:
            self.examples[cmd] = example


def audit_cli_fixtures_and_scopes(site_dir: Path) -> list[str]:
    errors: list[str] = []
    js_path = site_dir / "site.js"
    try_path = site_dir / "try.html"
    workflow_path = site_dir / "workflow.html"
    fixtures_path = site_dir / "try-fixtures.generated.json"

    for name, path in (
        ("site.js", js_path),
        ("try.html", try_path),
        ("workflow.html", workflow_path),
        ("try-fixtures.generated.json", fixtures_path),
    ):
        if not path.is_file():
            errors.append(f"missing site/{name}")
    if errors:
        return errors

    js_text = js_path.read_text(encoding="utf-8")
    try_text = try_path.read_text(encoding="utf-8")
    workflow_text = workflow_path.read_text(encoding="utf-8")

    # 1. Check generated CLI fixture entries in site/try-fixtures.generated.json.
    try:
        fixtures = json.loads(fixtures_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        return [f"site/try-fixtures.generated.json: invalid JSON ({exc})"]
    if not isinstance(fixtures, dict):
        return ["site/try-fixtures.generated.json: top-level value must be a JSON object"]

    warrant_entry = fixtures.get("proof-warrant")
    if not isinstance(warrant_entry, dict):
        errors.append("site/try-fixtures.generated.json: missing 'proof-warrant' fixture")
    else:
        warrant_text = str(warrant_entry.get("diff", ""))
        if re.search(r"(?:^|[\s'\"])--allow(?=$|[\s'\"=])", warrant_text):
            errors.append("site/try-fixtures.generated.json: proof-warrant fixture uses nonexistent --allow flag")
        if re.search(r"(?:^|[\s'\"])--out(?=$|[\s'\"=])", warrant_text):
            errors.append(
                "site/try-fixtures.generated.json: proof-warrant fixture uses nonexistent --out flag (use -o/--output)"
            )
        for required_flag in ("--run", "--latest", "--output"):
            if required_flag not in warrant_text:
                errors.append(f"site/try-fixtures.generated.json: proof-warrant fixture missing {required_flag}")

    protect_entry = fixtures.get("proof-protect")
    if not isinstance(protect_entry, dict):
        errors.append("site/try-fixtures.generated.json: missing 'proof-protect' fixture")
    else:
        protect_text = str(protect_entry.get("diff", ""))
        if re.search(r"(?:^|[\s'\"])--bundle(?=$|[\s'\"=])", protect_text):
            errors.append("site/try-fixtures.generated.json: proof-protect fixture uses nonexistent --bundle flag")
        if re.search(r"(?:^|[\s'\"])--out(?=$|[\s'\"=])", protect_text):
            errors.append(
                "site/try-fixtures.generated.json: proof-protect fixture uses nonexistent --out flag (use -o/--output)"
            )
        for required_flag in ("--descriptor", "--reconciliation", "--evaluation-time", "--output"):
            if required_flag not in protect_text:
                errors.append(f"site/try-fixtures.generated.json: proof-protect fixture missing {required_flag}")
        if not re.search(r"<proof>", protect_text, re.IGNORECASE):
            errors.append("site/try-fixtures.generated.json: proof-protect fixture missing positional <PROOF> argument")

    restore_entry = fixtures.get("restore")
    if not isinstance(restore_entry, dict):
        errors.append("site/try-fixtures.generated.json: missing 'restore' fixture")
    else:
        restore_text = str(restore_entry.get("diff", ""))
        if re.search(r"""default(?:_source)?[\s:=]+[`'"]?HEAD[`'"]?""", restore_text):
            errors.append("site/try-fixtures.generated.json: restore fixture sets default to 'HEAD' instead of '@-'")
        if "@-" not in restore_text:
            errors.append("site/try-fixtures.generated.json: restore fixture missing '@-' default revision")
        if re.search(r"(?<!\[)<path>\.\.\.", restore_text, re.IGNORECASE):
            errors.append(
                "site/try-fixtures.generated.json: restore fixture marks <path>... required instead of optional [<PATH>...]"
            )
        elif not re.search(r"\[(?:<path>|paths)\]\.\.\.", restore_text, re.IGNORECASE):
            errors.append("site/try-fixtures.generated.json: restore fixture missing optional [PATHS]... argument")

    # 2. Check /try/ agent scope consistency between site/try.html and generated agent-show fixture.
    touched_paths: list[str] = []
    agent_show_entry = fixtures.get("agent-show")
    if not isinstance(agent_show_entry, dict):
        errors.append("site/try-fixtures.generated.json: missing 'agent-show' fixture")
    else:
        show_data = (agent_show_entry.get("json") or {}).get("data") if isinstance(agent_show_entry.get("json"), dict) else {}
        if isinstance(show_data, dict):
            raw_changed = show_data.get("changed_paths")
            if isinstance(raw_changed, list):
                touched_paths = [str(p) for p in raw_changed if isinstance(p, str)]
            raw_scopes = show_data.get("scope")
            show_scopes = [str(s) for s in raw_scopes if isinstance(s, str)] if isinstance(raw_scopes, list) else []
        else:
            show_scopes = []
        if not touched_paths:
            errors.append("site/try-fixtures.generated.json: agent-show fixture missing changed_paths")
        for path in touched_paths:
            if show_scopes and not any(_glob_matches(path, glob) for glob in show_scopes):
                errors.append(
                    f"site/try-fixtures.generated.json: agent-show fixture scope {show_scopes} does not match touched path {path!r}"
                )
        diff_scope_match = re.search(r"scope:\s*([^\s),'\"]+)", str(agent_show_entry.get("diff", "")))
        if not diff_scope_match:
            errors.append("site/try-fixtures.generated.json: agent-show fixture diff missing scope glob")
        else:
            diff_glob = diff_scope_match.group(1)
            for path in touched_paths:
                if not _glob_matches(path, diff_glob):
                    errors.append(
                        f"site/try-fixtures.generated.json: agent-show fixture diff scope {diff_glob!r} does not match touched path {path!r}"
                    )

    try_parser = _TryCommandsParser()
    try_parser.feed(try_text)
    try_parser.close()
    agent_example = try_parser.examples.get("agent", "")
    if not agent_example:
        errors.append('site/try.html: missing data-cmd="agent" data-example')
    else:
        example_scopes = _extract_scope_globs(agent_example)
        if not example_scopes:
            errors.append('site/try.html: data-cmd="agent" example missing --scope')
        else:
            for path in touched_paths or ["charts/Sales.tsx"]:
                if not any(_glob_matches(path, glob) for glob in example_scopes):
                    errors.append(
                        f"site/try.html: agent example --scope {example_scopes} does not match captured path {path!r}"
                    )

    # 3. Check /how-it-works/ workflow Step 2 scope and proof provenance in site/site.js.
    wf_agent_cmds = [
        m.group(1) or m.group(2)
        for m in re.finditer(r"""cmd\s*:\s*(?:'([^']*ord\s+agent[^']*)'|"([^"]*ord\s+agent[^"]*)")""", js_text)
    ]
    if not wf_agent_cmds:
        errors.append("site/site.js: workflow steps missing 'ord agent' command")
    else:
        for cmd in wf_agent_cmds:
            wf_scopes = _extract_scope_globs(cmd)
            if not wf_scopes:
                errors.append(f"site/site.js: workflow agent command missing --scope ({cmd!r})")
            elif not any(_glob_matches("charts/Sales.tsx", glob) for glob in wf_scopes):
                errors.append(
                    f"site/site.js: workflow agent command --scope {wf_scopes} does not match charts/Sales.tsx"
                )

    wf_section = _extract_js_object(js_text, r"if\s*\(\s*byId\(['\"]workflow-sandbox['\"]\)\s*\)")
    if wf_section is not None:
        if "ord proof warrant" not in wf_section:
            errors.append("site/site.js: workflow sandbox missing 'ord proof warrant' provenance documentation")
        if "ord proof create" not in wf_section:
            errors.append("site/site.js: workflow sandbox missing 'ord proof create' provenance documentation")

    # 4. Reject unconfirmed `ord undo --run` invocations in site/site.js and site/workflow.html.
    for filename, source_text in (("site.js", js_text), ("workflow.html", workflow_text)):
        for match in re.finditer(r"ord\s+undo\s+--run\b[^\n'\"`<)#]*", source_text):
            invocation = match.group(0).strip()
            has_dry_run = re.search(r"(?:^|\s)--dry-run(?=$|\s)", invocation) is not None
            has_yes = re.search(r"(?:^|\s)--yes(?=$|\s)", invocation) is not None
            if not (has_dry_run or has_yes):
                errors.append(
                    f"site/{filename}: unconfirmed 'ord undo --run' invocation missing --dry-run or --yes ({invocation!r})"
                )

    return errors


class _CliSandboxParityParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.buttons: dict[str, dict[str, str]] = {}
        self.initial_json_parts: list[str] = []
        self._in_json_output = False

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attr_map = {k.lower(): (v or "") for k, v in attrs}
        if tag == "button" and "data-cmd" in attr_map:
            cmd = attr_map["data-cmd"].strip()
            if cmd:
                self.buttons[cmd] = {
                    "example": attr_map.get("data-example", ""),
                    "note": attr_map.get("data-note", ""),
                }
        elif tag == "code" and attr_map.get("id", "").strip() == "cmd-json-output":
            self._in_json_output = True

    def handle_endtag(self, tag: str) -> None:
        if tag == "code" and self._in_json_output:
            self._in_json_output = False

    def handle_data(self, data: str) -> None:
        if self._in_json_output:
            self.initial_json_parts.append(data)


def _load_try_fixtures(site_dir: Path) -> tuple[dict[str, Any] | None, list[str]]:
    """Load generated `/try/` CLI fixtures and verify site/site.js injection placeholder."""
    site_js_path = site_dir / "site.js"
    fixtures_path = site_dir / "try-fixtures.generated.json"
    if not site_js_path.is_file():
        return None, ["missing site/site.js"]
    if not fixtures_path.is_file():
        return None, ["missing site/try-fixtures.generated.json"]
    if "/*__TRY_CLI_FIXTURES__*/" not in site_js_path.read_text(encoding="utf-8"):
        return None, ["site/site.js: missing /*__TRY_CLI_FIXTURES__*/ build-time injection marker"]
    try:
        parsed = json.loads(fixtures_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        return None, [f"site/try-fixtures.generated.json: invalid JSON ({exc})"]
    if not isinstance(parsed, dict):
        return None, ["site/try-fixtures.generated.json: top-level value must be an object"]
    return parsed, []


def _extract_rust_brace_block(text: str, start_idx: int) -> str | None:
    """Return the content inside the balanced `{ ... }` starting at `start_idx`."""
    if start_idx >= len(text) or text[start_idx] != "{":
        return None
    depth = 0
    for pos in range(start_idx, len(text)):
        ch = text[pos]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return text[start_idx + 1 : pos]
    return None


def _parse_clap_struct_flags(
    rust_file: Path, struct_name: str, fixture_name: str
) -> tuple[set[str], list[str]]:
    """Extract allowed CLI long/short flags from a clap `#[derive(..., Args)]` struct."""
    if not rust_file.is_file():
        return set(), [f"{rust_file}: missing Rust CLI source for fixture '{fixture_name}'"]
    text = rust_file.read_text(encoding="utf-8")
    match = re.search(rf"\b(?:pub(?:\([^)]*\))?\s+)?struct\s+{re.escape(struct_name)}\s*\{{", text)
    if not match:
        return set(), [
            f"{rust_file}: could not find `struct {struct_name}` for fixture '{fixture_name}'"
        ]
    body = _extract_rust_brace_block(text, match.end() - 1)
    if body is None:
        return set(), [
            f"{rust_file}: unterminated `struct {struct_name}` for fixture '{fixture_name}'"
        ]

    flags: set[str] = {"--help", "-h"}
    pending_arg_attrs: list[str] = []
    in_arg_attr = False
    arg_buf: list[str] = []
    for raw_line in body.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("//"):
            continue
        if in_arg_attr:
            if line.endswith(")]"):
                arg_buf.append(line[:-2])
                pending_arg_attrs.append(" ".join(arg_buf))
                arg_buf = []
                in_arg_attr = False
            else:
                arg_buf.append(line)
            continue
        arg_match = re.match(r"#\[arg\((.*)\)\]$", line)
        if arg_match:
            pending_arg_attrs.append(arg_match.group(1))
            continue
        if line.startswith("#[arg("):
            in_arg_attr = True
            arg_buf = [line[len("#[arg("):]]
            continue
        field_match = re.match(r"(?:pub(?:\([^)]*\))?\s+)?([a-zA-Z_][a-zA-Z0-9_]*)\s*:", line)
        if field_match:
            field_name = field_match.group(1)
            combined = ", ".join(pending_arg_attrs)
            pending_arg_attrs = []
            if combined:
                explicit_long = re.search(r'\blong\s*=\s*"([^"]+)"', combined)
                if explicit_long:
                    flags.add(f"--{explicit_long.group(1)}")
                elif re.search(r"\blong\b", combined):
                    flags.add(f"--{field_name.replace('_', '-')}")
                explicit_short = re.search(r"\bshort\s*=\s*'([^'])'", combined)
                if explicit_short:
                    flags.add(f"-{explicit_short.group(1)}")
                elif re.search(r"\bshort\b", combined):
                    flags.add(f"-{field_name[0]}")

    if len(flags) <= 2:
        flags.update(_parse_manual_clap_args_flags(rust_file, text, struct_name, _extract_rust_brace_block))

    if len(flags) <= 2:
        return set(), [
            f"{rust_file}: failed to parse clap flags from `{struct_name}` for fixture '{fixture_name}'"
        ]
    return flags, []


_VALID_PARKED_REF_RE = re.compile(
    r"^refs/ord/parked/(?:<branch>/<n>|[A-Za-z0-9._%-]+/[0-9]+)$"
)
_ORD_REF_TOKEN_RE = re.compile(r"refs/ord/[^\s'\",)\]]+")
_LONG_FLAG_RE = re.compile(r"(?<![A-Za-z0-9_-])--[a-z][a-z0-9-]*\b")


def audit_cli_sandbox_parity(site_dir: Path, repo_root: Path = REPO_ROOT) -> list[str]:
    """Validate site/try.html and generated /try/ fixtures against Rust CLI source files."""
    errors: list[str] = []
    try_path = site_dir / "try.html"
    site_js_path = site_dir / "site.js"
    if not try_path.is_file():
        return ["missing site/try.html"]

    # 1. Parse Rust CLI source metadata.
    json_rs = repo_root / "crates/pqvcs-cli-runtime/src/json.rs"
    expected_schema: str | None = None
    if not json_rs.is_file():
        errors.append(f"{json_rs}: missing Rust CLI JSON runtime source")
    else:
        schema_match = re.search(
            r'pub\s+const\s+SCHEMA\s*:\s*&str\s*=\s*"([^"]+)"\s*;',
            json_rs.read_text(encoding="utf-8"),
        )
        if not schema_match:
            errors.append(f"{json_rs}: could not parse `pub const SCHEMA`")
        else:
            expected_schema = schema_match.group(1)

    metadata_rs = repo_root / "crates/pqvcs-cli/src/cli/metadata.rs"
    non_json_cmds: set[str] = set()
    if not metadata_rs.is_file():
        errors.append(f"{metadata_rs}: missing Rust CLI metadata source")
    else:
        meta_text = metadata_rs.read_text(encoding="utf-8")
        supports_match = re.search(r"fn\s+supports_json\s*\([^)]*\)\s*->\s*bool\s*\{", meta_text)
        if not supports_match:
            errors.append(f"{metadata_rs}: could not parse `fn supports_json`")
        else:
            supports_body = _extract_rust_brace_block(meta_text, supports_match.end() - 1) or ""
            if re.search(r"Command::Agent\([^)]*\)\s+if\s+[^=]*subcommand\.is_none\(\)\s*=>\s*false", supports_body):
                non_json_cmds.add("agent")
            if re.search(r"Command::Completions\(_\)\s*=>\s*false", supports_body):
                non_json_cmds.add("completions")
            if re.search(r"Command::Git\([^)]*\)\s*=>\s*false", supports_body):
                non_json_cmds.add("git-lfs")
            if not non_json_cmds:
                errors.append(
                    f"{metadata_rs}: could not detect non-JSON commands in `supports_json`"
                )

    global_flags, global_errs = _parse_clap_struct_flags(
        repo_root / "crates/pqvcs-cli/src/cli.rs",
        "GlobalArgs",
        "global",
    )
    errors.extend(global_errs)

    warrant_flags, warrant_errs = _parse_clap_struct_flags(
        repo_root / "crates/pqvcs-cli-proof/src/commands/proof_create.rs",
        "ProofWarrantArgs",
        "proof-warrant",
    )
    errors.extend(warrant_errs)

    protect_flags, protect_errs = _parse_clap_struct_flags(
        repo_root / "crates/pqvcs-cli-proof/src/commands/proof_protect.rs",
        "ProofProtectArgs",
        "proof-protect",
    )
    errors.extend(protect_errs)

    restore_rs = repo_root / "crates/pqvcs-cli-mutate/src/commands/restore.rs"
    restore_flags, restore_errs = _parse_clap_struct_flags(
        restore_rs, "RestoreArgs", "restore"
    )
    errors.extend(restore_errs)
    restore_default: str | None = None
    if restore_rs.is_file():
        restore_text = restore_rs.read_text(encoding="utf-8")
        default_match = re.search(r"default\s+`([^`]+)`", restore_text)
        if not default_match:
            errors.append(
                f"{restore_rs}: could not parse default `--from` revision in `RestoreArgs` for fixture 'restore'"
            )
        else:
            restore_default = default_match.group(1)

    config_rs = repo_root / "crates/pqvcs-cli-inspect/src/commands/config.rs"
    config_dir = repo_root / "crates/pqvcs-cli-inspect/src/commands/config"
    config_sources: list[Path] = []
    if config_rs.is_file():
        config_sources.append(config_rs)
    if config_dir.is_dir():
        config_sources.extend(sorted(p for p in config_dir.rglob("*.rs") if p.is_file()))
    valid_config_keys: set[str] = set()
    if not config_sources:
        errors.append(f"{config_rs}: missing Rust CLI config source for fixture 'config'")
    else:
        as_str_source: Path | None = None
        as_str_body: str | None = None
        as_str_re = re.compile(r"fn\s+as_str\s*\(\s*self\s*\)\s*->\s*&'static\s+str\s*\{")
        for src_path in config_sources:
            src_text = src_path.read_text(encoding="utf-8")
            for impl_match in re.finditer(r"impl\s+ConfigKey\s*\{", src_text):
                impl_body = _extract_rust_brace_block(src_text, impl_match.end() - 1) or ""
                as_str_match = as_str_re.search(impl_body)
                if as_str_match:
                    as_str_source = src_path
                    as_str_body = _extract_rust_brace_block(impl_body, as_str_match.end() - 1) or ""
                    break
            if as_str_body is not None:
                break
        if as_str_body is None:
            for src_path in config_sources:
                src_text = src_path.read_text(encoding="utf-8")
                as_str_match = as_str_re.search(src_text)
                if as_str_match:
                    as_str_source = src_path
                    as_str_body = _extract_rust_brace_block(src_text, as_str_match.end() - 1) or ""
                    break
        if as_str_body is None:
            errors.append(f"{config_rs}: could not parse `ConfigKey::as_str` for fixture 'config'")
        else:
            valid_config_keys = set(re.findall(r'Self::\w+\s*=>\s*"([^"]+)"', as_str_body))
            if not valid_config_keys:
                errors.append(f"{as_str_source}: extracted zero config keys from `ConfigKey::as_str`")

    version_rs = repo_root / "crates/pqvcs-cli-inspect/src/commands/version.rs"
    expected_version_fields: set[str] = set()
    if not version_rs.is_file():
        errors.append(f"{version_rs}: missing Rust CLI version source for fixture 'version'")
    else:
        version_text = version_rs.read_text(encoding="utf-8")
        version_fn = re.search(r"pub\s+fn\s+version\s*\([^)]*\)[^{]*\{", version_text)
        if not version_fn:
            errors.append(f"{version_rs}: could not parse `pub fn version` for fixture 'version'")
        else:
            version_body = _extract_rust_brace_block(version_text, version_fn.end() - 1) or ""
            expected_version_fields = set(re.findall(r'obj\.field_str\(\s*"([^"]+)"', version_body))
            if not expected_version_fields:
                errors.append(f"{version_rs}: extracted zero JSON fields from `pub fn version`")

    for git_rel in ("crates/pqvcs-kernel/src/git.rs", "crates/pqvcs-cli-git/src/git/drift.rs"):
        git_path = repo_root / git_rel
        if not git_path.is_file():
            errors.append(f"{git_path}: missing Rust Git ref source for git-* fixtures")
        elif 'b"refs/ord/parked/"' not in git_path.read_text(encoding="utf-8"):
            errors.append(
                f"{git_path}: expected `refs/ord/parked/` namespace definition for git-* fixtures"
            )

    # 2. Parse site/try.html and load site/try-fixtures.generated.json.
    try_html_text = try_path.read_text(encoding="utf-8")
    try_parser = _CliSandboxParityParser()
    try_parser.feed(try_html_text)
    try_parser.close()

    fixtures, extract_errs = _load_try_fixtures(site_dir)
    errors.extend(extract_errs)
    if fixtures is None:
        return errors

    # 3. Verify every data-cmd button has a matching fixture.
    for cmd in try_parser.buttons:
        if cmd not in fixtures:
            errors.append(
                f"site/try.html: data-cmd={cmd!r} has no matching fixture in site/try-fixtures.generated.json"
            )

    # 4. Validate initial JSON block in site/try.html (or its build-time placeholder).
    initial_json_text = "".join(try_parser.initial_json_parts).strip()
    if not initial_json_text:
        errors.append("site/try.html: missing initial JSON block inside #cmd-json-output")
    else:
        initial_payload: Any = None
        if initial_json_text == "{{try_init_json}}":
            init_fx = fixtures.get("init")
            if isinstance(init_fx, dict):
                initial_payload = init_fx.get("json")
            else:
                errors.append("site/try.html: #cmd-json-output placeholder requires 'init' fixture")
        else:
            try:
                initial_payload = json.loads(initial_json_text)
            except json.JSONDecodeError as exc:
                errors.append(f"site/try.html: #cmd-json-output is not valid JSON ({exc})")
        if initial_payload is not None:
            if not isinstance(initial_payload, dict):
                errors.append("site/try.html: #cmd-json-output must be a JSON object")
            else:
                if "schema_version" in initial_payload:
                    errors.append("site/try.html: #cmd-json-output uses forbidden key 'schema_version'")
                if "result" in initial_payload:
                    errors.append("site/try.html: #cmd-json-output uses forbidden key 'result'")
                for required_key in ("schema", "command", "ok", "data"):
                    if required_key not in initial_payload:
                        errors.append(
                            f"site/try.html: #cmd-json-output missing required envelope key {required_key!r}"
                        )
                if expected_schema and initial_payload.get("schema") != expected_schema:
                    errors.append(
                        f"site/try.html: #cmd-json-output schema={initial_payload.get('schema')!r}, "
                        f"expected {expected_schema!r}"
                    )

    # 5. Validate every fixture in try-fixtures.generated.json.
    for cmd, fx in fixtures.items():
        if not isinstance(fx, dict):
            errors.append(f"site/try-fixtures.generated.json: fixture '{cmd}' must be an object")
            continue

        fx_json = fx.get("json")
        btn = try_parser.buttons.get(cmd, {})
        is_help_example = "--help" in btn.get("example", "").split()
        if cmd in non_json_cmds or is_help_example:
            if fx_json is not None:
                reason = "supports_json is false" if cmd in non_json_cmds else "example uses --help"
                errors.append(
                    f"site/try-fixtures.generated.json: fixture '{cmd}' must omit JSON envelope because {reason}"
                )
            notice = fx.get("json_text")
            if not isinstance(notice, str) or not notice.strip():
                errors.append(
                    f"site/try-fixtures.generated.json: non-JSON fixture '{cmd}' missing plain-text json_text"
                )
        else:
            if not isinstance(fx_json, dict):
                errors.append(
                    f"site/try-fixtures.generated.json: fixture '{cmd}' missing JSON envelope object"
                )
            else:
                if "schema_version" in fx_json:
                    errors.append(
                        f"site/try-fixtures.generated.json: fixture '{cmd}' uses forbidden envelope key 'schema_version'"
                    )
                if "result" in fx_json:
                    errors.append(
                        f"site/try-fixtures.generated.json: fixture '{cmd}' uses forbidden envelope key 'result'"
                    )
                for required_key in ("schema", "command", "ok", "data"):
                    if required_key not in fx_json:
                        errors.append(
                            f"site/try-fixtures.generated.json: fixture '{cmd}' missing required envelope key {required_key!r}"
                        )
                cmd_expected_schema = COMPANION_FIXTURE_SCHEMAS.get(cmd, expected_schema)
                if cmd_expected_schema and fx_json.get("schema") != cmd_expected_schema:
                    errors.append(
                        f"site/try-fixtures.generated.json: fixture '{cmd}' schema={fx_json.get('schema')!r}, "
                        f"expected {cmd_expected_schema!r}"
                    )
                if not isinstance(fx_json.get("data"), dict):
                    errors.append(
                        f"site/try-fixtures.generated.json: fixture '{cmd}' envelope 'data' must be an object"
                    )

        # Validate refs/ord/ tokens in diff and json.
        texts_to_scan = [str(fx.get("diff", ""))]
        if fx_json is not None:
            texts_to_scan.append(json.dumps(fx_json))
        if isinstance(fx.get("json_text"), str):
            texts_to_scan.append(fx["json_text"])
        for blob in texts_to_scan:
            for ref in _ORD_REF_TOKEN_RE.findall(blob):
                if not _VALID_PARKED_REF_RE.match(ref):
                    errors.append(
                        f"site/try-fixtures.generated.json: fixture '{cmd}' uses invalid refs/ord/ namespace {ref!r} "
                        "(only refs/ord/parked/<branch>/<n> is valid)"
                    )

    # Also validate any refs/ord/ references in site/try.html.
    for ref in _ORD_REF_TOKEN_RE.findall(try_html_text):
        if not _VALID_PARKED_REF_RE.match(ref):
            errors.append(
                f"site/try.html: uses invalid refs/ord/ namespace {ref!r} "
                "(only refs/ord/parked/<branch>/<n> is valid)"
            )

    # 6. Validate documented CLI flags against clap Args structs.
    flag_specs = (
        ("proof-warrant", warrant_flags, "ProofWarrantArgs"),
        ("proof-protect", protect_flags, "ProofProtectArgs"),
        ("restore", restore_flags, "RestoreArgs"),
    )
    for cmd, allowed_flags, struct_name in flag_specs:
        if not allowed_flags:
            continue
        fx = fixtures.get(cmd)
        if isinstance(fx, dict):
            diff_text = str(fx.get("diff", ""))
            valid_flags = allowed_flags | global_flags
            for flag in _LONG_FLAG_RE.findall(diff_text):
                if flag not in valid_flags:
                    errors.append(
                        f"site/try-fixtures.generated.json: fixture '{cmd}' documents unsupported flag {flag!r} "
                        f"(not in {struct_name})"
                    )
        btn = try_parser.buttons.get(cmd)
        if btn:
            valid_flags = allowed_flags | global_flags
            for flag in _LONG_FLAG_RE.findall(btn.get("example", "")):
                if flag not in valid_flags:
                    errors.append(
                        f"site/try.html: button '{cmd}' data-example uses unsupported flag {flag!r} "
                        f"(not in {struct_name})"
                    )

    # 7. Validate restore `from` against RestoreArgs.
    restore_fx = fixtures.get("restore")
    if restore_default and isinstance(restore_fx, dict):
        if isinstance(restore_fx.get("json"), dict) and isinstance(restore_fx["json"].get("data"), dict):
            actual_from = restore_fx["json"]["data"].get("from")
            if actual_from != restore_default:
                errors.append(
                    f"site/try-fixtures.generated.json: fixture 'restore' from={actual_from!r}, "
                    f"expected {restore_default!r}"
                )
        elif restore_default not in str(restore_fx.get("diff", "")):
            errors.append(
                f"site/try-fixtures.generated.json: fixture 'restore' diff missing default revision {restore_default!r}"
            )

    # 8. Validate config fixture keys against ConfigKey::as_str.
    config_fx = fixtures.get("config")
    config_meta_keys = {"entries", "scope"}
    if valid_config_keys and isinstance(config_fx, dict):
        if isinstance(config_fx.get("json"), dict) and isinstance(config_fx["json"].get("data"), dict):
            config_data = config_fx["json"]["data"]
            for key in config_data:
                if key not in config_meta_keys and key not in valid_config_keys:
                    errors.append(
                        f"site/try-fixtures.generated.json: fixture 'config' JSON uses unknown config key {key!r}"
                    )
            entries = config_data.get("entries")
            if isinstance(entries, list):
                for entry in entries:
                    if isinstance(entry, dict) and "key" in entry and entry["key"] not in valid_config_keys:
                        errors.append(
                            f"site/try-fixtures.generated.json: fixture 'config' entries uses unknown config key {entry['key']!r}"
                        )
        for line in str(config_fx.get("diff", "")).splitlines():
            kv_match = re.match(r"^\s*([A-Za-z0-9_.-]+)\s*=", line)
            if kv_match:
                key = kv_match.group(1)
                if key not in valid_config_keys:
                    errors.append(
                        f"site/try-fixtures.generated.json: fixture 'config' diff uses unknown config key {key!r}"
                    )

    # 9. Validate version fixture payload fields against version.rs.
    version_fx = fixtures.get("version")
    if expected_version_fields and isinstance(version_fx, dict):
        if isinstance(version_fx.get("json"), dict) and isinstance(version_fx["json"].get("data"), dict):
            actual_fields = set(version_fx["json"]["data"].keys())
            missing = sorted(expected_version_fields - actual_fields)
            extra = sorted(actual_fields - expected_version_fields)
            if missing:
                errors.append(
                    f"site/try-fixtures.generated.json: fixture 'version' missing version.rs fields: {', '.join(missing)}"
                )
            if extra:
                errors.append(
                    f"site/try-fixtures.generated.json: fixture 'version' has fabricated fields not in version.rs: {', '.join(extra)}"
                )

    # 10 & 11. Validate fixture `data` keys against Rust CLI `--json` emitters
    # and proof refusal codes in site/site.js against RefusalCode::as_str.
    errors.extend(
        audit_fixture_fields_and_refusal_codes(
            repo_root, site_js_path, fixtures, _extract_rust_brace_block
        )
    )
    errors.extend(audit_warranted_proof_semantics(site_dir, fixtures, try_parser.buttons))

    # 12. Validate /how-it-works/ CLI-generated proof fixtures and pending JSON gating.
    errors.extend(
        audit_workflow_proof_fixtures(site_dir, repo_root, _extract_rust_brace_block)
    )

    return errors
