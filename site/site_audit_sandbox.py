"""CLI sandbox parity and fixture/scope audit helpers for site/site_audit.py."""

from __future__ import annotations

import json
import re
import subprocess
from html.parser import HTMLParser
from pathlib import Path
from typing import Any

from site_audit_fixture_specs import (
    _FIXTURE_RUST_FIELD_SPECS,
    _parse_manual_clap_args_flags,
    audit_fixture_fields_and_refusal_codes,
)

SITE_DIR = Path(__file__).resolve().parent
REPO_ROOT = SITE_DIR.parent


def _glob_matches(path: str, pattern: str) -> bool:
    """Match a POSIX repo path against a glob pattern supporting **, *, and ?."""
    parts: list[str] = ["^"]
    i = 0
    n = len(pattern)
    while i < n:
        if pattern[i : i + 3] == "**/":
            parts.append("(?:.*/)?")
            i += 3
        elif pattern[i : i + 2] == "**":
            parts.append(".*")
            i += 2
        elif pattern[i] == "*":
            parts.append("[^/]*")
            i += 1
        elif pattern[i] == "?":
            parts.append("[^/]")
            i += 1
        else:
            parts.append(re.escape(pattern[i]))
            i += 1
    parts.append("$")
    return re.match("".join(parts), path) is not None


def _extract_js_object(text: str, key_pattern: str) -> str | None:
    """Return the brace-balanced JS object literal following key_pattern."""
    match = re.search(key_pattern + r"\s*\{", text)
    if not match:
        return None
    start = match.end() - 1
    depth = 0
    quote: str | None = None
    escaped = False
    for idx in range(start, len(text)):
        ch = text[idx]
        if quote is not None:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == quote:
                quote = None
            continue
        if ch in ("'", '"', "`"):
            quote = ch
        elif ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return text[start : idx + 1]
    return None


def _extract_js_string_list(block: str, field: str) -> list[str]:
    match = re.search(rf"""(?:['"]?{re.escape(field)}['"]?)\s*:\s*\[([^\]]*)\]""", block)
    if not match:
        return []
    return re.findall(r"""['"]([^'"]+)['"]""", match.group(1))


def _extract_scope_globs(cmd: str) -> list[str]:
    globs: list[str] = []
    for match in re.finditer(r"""--scope\s+(?:"([^"]+)"|'([^']+)'|(\S+))""", cmd):
        val = match.group(1) or match.group(2) or match.group(3)
        if val:
            globs.append(val)
    return globs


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

    for name, path in (("site.js", js_path), ("try.html", try_path), ("workflow.html", workflow_path)):
        if not path.is_file():
            errors.append(f"missing site/{name}")
    if errors:
        return errors

    js_text = js_path.read_text(encoding="utf-8")
    try_text = try_path.read_text(encoding="utf-8")
    workflow_text = workflow_path.read_text(encoding="utf-8")

    # 1. Check cliFixtures entries in site/cli-fixtures.json (when injected) or site/site.js.
    fixtures_json_path = site_dir / "cli-fixtures.json"
    if "/*__CLI_FIXTURES__*/ {}" in js_text and fixtures_json_path.is_file():
        fixtures_source = "site/cli-fixtures.json"
        fixtures_block = fixtures_json_path.read_text(encoding="utf-8")
    else:
        fixtures_source = "site/site.js"
        fixtures_block = _extract_js_object(js_text, r"\bconst\s+cliFixtures\s*=")
        if fixtures_block is None:
            return ["site/site.js: missing cliFixtures object"]

    warrant_block = _extract_js_object(fixtures_block, r"""['"]proof-warrant['"]\s*:""")
    if warrant_block is None:
        errors.append(f"{fixtures_source}: missing 'proof-warrant' fixture")
    else:
        if re.search(r"(?:^|[\s'\"])--allow(?=$|[\s'\"=])", warrant_block):
            errors.append(f"{fixtures_source}: proof-warrant fixture uses nonexistent --allow flag")
        if re.search(r"(?:^|[\s'\"])--out(?=$|[\s'\"=])", warrant_block):
            errors.append(f"{fixtures_source}: proof-warrant fixture uses nonexistent --out flag (use -o/--output)")
        for required_flag in ("--run", "--latest", "--output"):
            if required_flag not in warrant_block:
                errors.append(f"{fixtures_source}: proof-warrant fixture missing {required_flag}")

    protect_block = _extract_js_object(fixtures_block, r"""['"]proof-protect['"]\s*:""")
    if protect_block is None:
        errors.append(f"{fixtures_source}: missing 'proof-protect' fixture")
    else:
        if re.search(r"(?:^|[\s'\"])--bundle(?=$|[\s'\"=])", protect_block):
            errors.append(f"{fixtures_source}: proof-protect fixture uses nonexistent --bundle flag")
        if re.search(r"(?:^|[\s'\"])--out(?=$|[\s'\"=])", protect_block):
            errors.append(f"{fixtures_source}: proof-protect fixture uses nonexistent --out flag (use -o/--output)")
        for required_flag in ("--descriptor", "--reconciliation", "--evaluation-time", "--output"):
            if required_flag not in protect_block:
                errors.append(f"{fixtures_source}: proof-protect fixture missing {required_flag}")
        if not re.search(r"<proof>", protect_block, re.IGNORECASE):
            errors.append(f"{fixtures_source}: proof-protect fixture missing positional <PROOF> argument")

    restore_block = _extract_js_object(fixtures_block, r"""(?:\brestore|['"]restore['"])\s*:""")
    if restore_block is None:
        errors.append(f"{fixtures_source}: missing 'restore' fixture")
    else:
        if re.search(r"""['"]?from['"]?\s*:\s*['"]HEAD['"]""", restore_block):
            errors.append(f"{fixtures_source}: restore fixture sets from to 'HEAD' instead of '@-'")
        if not re.search(r"""['"]?from['"]?\s*:\s*['"]@-['"]""", restore_block):
            errors.append(f"{fixtures_source}: restore fixture missing from: '@-'")
        if re.search(r"(?<!\[)<path>\.\.\.", restore_block, re.IGNORECASE):
            errors.append(f"{fixtures_source}: restore fixture marks <path>... required instead of optional [<PATH>...]")
        elif not re.search(r"\[<path>\.\.\.\]", restore_block, re.IGNORECASE):
            errors.append(f"{fixtures_source}: restore fixture missing optional [<PATH>...] argument")

    # 2. Check /try/ agent scope consistency between site/try.html and cliFixtures.
    agent_block = _extract_js_object(fixtures_block, r"""(?:\bagent|['"]agent['"])\s*:""")
    touched_paths: list[str] = []
    if agent_block is None:
        errors.append(f"{fixtures_source}: missing 'agent' fixture")
    else:
        touched_paths = _extract_js_string_list(agent_block, "touched_paths")
        if not touched_paths:
            touched_paths = re.findall(r"(?:^|\\n)\s*[AMDR]\s+([^\s\\'\"]+)", agent_block)
        if not touched_paths:
            errors.append(f"{fixtures_source}: agent fixture missing captured paths")
        fixture_scopes = _extract_js_string_list(agent_block, "scope")
        for path in touched_paths:
            if fixture_scopes and not any(_glob_matches(path, glob) for glob in fixture_scopes):
                errors.append(
                    f"{fixtures_source}: agent fixture touched path {path!r} is outside declared scope {fixture_scopes}"
                )
        diff_scope_match = re.search(r"scope:\s*([^\s),'\"]+)", agent_block)
        if not diff_scope_match:
            errors.append(f"{fixtures_source}: agent fixture diff missing scope glob")
        else:
            diff_glob = diff_scope_match.group(1)
            for path in touched_paths:
                if not _glob_matches(path, diff_glob):
                    errors.append(
                        f"{fixtures_source}: agent fixture diff scope {diff_glob!r} does not match touched path {path!r}"
                    )

    agent_show_block = _extract_js_object(fixtures_block, r"""['"]agent-show['"]\s*:""")
    if agent_show_block is not None:
        show_scopes = _extract_js_string_list(agent_show_block, "scope")
        for path in touched_paths or ["charts/Sales.tsx"]:
            if show_scopes and not any(_glob_matches(path, glob) for glob in show_scopes):
                errors.append(
                    f"{fixtures_source}: agent-show fixture scope {show_scopes} does not match touched path {path!r}"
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


def _extract_cli_fixtures(site_js_path: Path) -> tuple[dict[str, Any] | None, list[str]]:
    """Load `cliFixtures` from site/cli-fixtures.json when injected, or extract inline from site/site.js."""
    site_js_text = site_js_path.read_text(encoding="utf-8")
    fixtures_json_path = site_js_path.parent / "cli-fixtures.json"
    if "/*__CLI_FIXTURES__*/ {}" in site_js_text and fixtures_json_path.is_file():
        try:
            parsed = json.loads(fixtures_json_path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            return None, [f"site/cli-fixtures.json: invalid JSON ({exc})"]
        if not isinstance(parsed, dict):
            return None, ["site/cli-fixtures.json: cliFixtures must be an object"]
        return parsed, []

    node_extract = """
import fs from 'node:fs';
import vm from 'node:vm';

const src = fs.readFileSync(process.argv[1], 'utf8');
const marker = /const\\s+cliFixtures\\s*=\\s*\\{/.exec(src);
if (!marker) {
  console.error('Could not locate `const cliFixtures = {` in ' + process.argv[1]);
  process.exit(2);
}
const start = marker.index + marker[0].length - 1;
let depth = 0;
let inSingle = false;
let inDouble = false;
let inTemplate = false;
let escaped = false;
let end = -1;
for (let i = start; i < src.length; i++) {
  const ch = src[i];
  if (escaped) {
    escaped = false;
    continue;
  }
  if (ch === '\\\\' && (inSingle || inDouble || inTemplate)) {
    escaped = true;
    continue;
  }
  if (!inDouble && !inTemplate && ch === "'") {
    inSingle = !inSingle;
    continue;
  }
  if (!inSingle && !inTemplate && ch === '"') {
    inDouble = !inDouble;
    continue;
  }
  if (!inSingle && !inDouble && ch === '`') {
    inTemplate = !inTemplate;
    continue;
  }
  if (inSingle || inDouble || inTemplate) continue;
  if (ch === '{') depth++;
  else if (ch === '}') {
    depth--;
    if (depth === 0) {
      end = i + 1;
      break;
    }
  }
}
if (end === -1) {
  console.error('Unterminated cliFixtures object literal in ' + process.argv[1]);
  process.exit(3);
}
const objLiteral = src.slice(start, end);
const fixtures = vm.runInNewContext('(' + objLiteral + ')');
console.log(JSON.stringify(fixtures));
"""
    proc = subprocess.run(
        ["node", "--input-type=module", "-e", node_extract, str(site_js_path)],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout).strip()
        return None, [f"site/site.js: failed to parse cliFixtures ({detail})"]
    try:
        parsed = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        return None, [f"site/site.js: extracted cliFixtures is not valid JSON ({exc})"]
    if not isinstance(parsed, dict):
        return None, ["site/site.js: cliFixtures must be an object"]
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
    match = re.search(rf"\bpub\s+struct\s+{re.escape(struct_name)}\s*\{{", text)
    if not match:
        return set(), [
            f"{rust_file}: could not find `pub struct {struct_name}` for fixture '{fixture_name}'"
        ]
    body = _extract_rust_brace_block(text, match.end() - 1)
    if body is None:
        return set(), [
            f"{rust_file}: unterminated `pub struct {struct_name}` for fixture '{fixture_name}'"
        ]

    flags: set[str] = {"--help", "-h"}
    pending_arg_attrs: list[str] = []
    for raw_line in body.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("//"):
            continue
        arg_match = re.match(r"#\[arg\((.*)\)\]", line)
        if arg_match:
            pending_arg_attrs.append(arg_match.group(1))
            continue
        field_match = re.match(r"pub\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*:", line)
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
    """Validate site/try.html and site/site.js fixtures against Rust CLI source files."""
    errors: list[str] = []
    try_path = site_dir / "try.html"
    site_js_path = site_dir / "site.js"
    if not try_path.is_file():
        return ["missing site/try.html"]
    if not site_js_path.is_file():
        return ["missing site/site.js"]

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
            if not non_json_cmds:
                errors.append(
                    f"{metadata_rs}: could not detect non-JSON commands in `supports_json`"
                )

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

    # 2. Parse site/try.html and site/cli-fixtures.json (or inline site/site.js).
    try_html_text = try_path.read_text(encoding="utf-8")
    try_parser = _CliSandboxParityParser()
    try_parser.feed(try_html_text)
    try_parser.close()

    fixtures, extract_errs = _extract_cli_fixtures(site_js_path)
    errors.extend(extract_errs)
    if fixtures is None:
        return errors

    # 3. Verify every data-cmd button has a matching fixture.
    for cmd in try_parser.buttons:
        if cmd not in fixtures:
            errors.append(f"site/try.html: data-cmd={cmd!r} has no matching fixture in site/cli-fixtures.json")

    # 4. Validate initial JSON block in site/try.html.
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
                errors.append("site/cli-fixtures.json: missing 'init' fixture for {{try_init_json}}")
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

    # 5. Validate every fixture in cliFixtures.
    for cmd, fx in fixtures.items():
        if not isinstance(fx, dict):
            errors.append(f"site/site.js: fixture '{cmd}' must be an object")
            continue

        fx_json = fx.get("json")
        if cmd in non_json_cmds:
            if fx_json is not None:
                errors.append(
                    f"site/site.js: fixture '{cmd}' must omit JSON envelope because supports_json is false"
                )
            notice = fx.get("jsonNotice")
            if not isinstance(notice, str) or not notice.strip():
                errors.append(
                    f"site/site.js: non-JSON fixture '{cmd}' missing plain-text jsonNotice"
                )
        else:
            if not isinstance(fx_json, dict):
                errors.append(f"site/site.js: fixture '{cmd}' missing JSON envelope object")
            else:
                if "schema_version" in fx_json:
                    errors.append(
                        f"site/site.js: fixture '{cmd}' uses forbidden envelope key 'schema_version'"
                    )
                if "result" in fx_json:
                    errors.append(
                        f"site/site.js: fixture '{cmd}' uses forbidden envelope key 'result'"
                    )
                for required_key in ("schema", "command", "ok", "data"):
                    if required_key not in fx_json:
                        errors.append(
                            f"site/site.js: fixture '{cmd}' missing required envelope key {required_key!r}"
                        )
                if expected_schema and fx_json.get("schema") != expected_schema:
                    errors.append(
                        f"site/site.js: fixture '{cmd}' schema={fx_json.get('schema')!r}, "
                        f"expected {expected_schema!r}"
                    )
                if not isinstance(fx_json.get("data"), dict):
                    errors.append(f"site/site.js: fixture '{cmd}' envelope 'data' must be an object")

        # Validate refs/ord/ tokens in diff and json.
        texts_to_scan = [str(fx.get("diff", ""))]
        if fx_json is not None:
            texts_to_scan.append(json.dumps(fx_json))
        if isinstance(fx.get("jsonNotice"), str):
            texts_to_scan.append(fx["jsonNotice"])
        for blob in texts_to_scan:
            for ref in _ORD_REF_TOKEN_RE.findall(blob):
                if not _VALID_PARKED_REF_RE.match(ref):
                    errors.append(
                        f"site/site.js: fixture '{cmd}' uses invalid refs/ord/ namespace {ref!r} "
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
            for flag in _LONG_FLAG_RE.findall(diff_text):
                if flag not in allowed_flags:
                    errors.append(
                        f"site/site.js: fixture '{cmd}' documents unsupported flag {flag!r} "
                        f"(not in {struct_name})"
                    )
        btn = try_parser.buttons.get(cmd)
        if btn:
            for flag in _LONG_FLAG_RE.findall(btn.get("example", "")):
                if flag not in allowed_flags:
                    errors.append(
                        f"site/try.html: button '{cmd}' data-example uses unsupported flag {flag!r} "
                        f"(not in {struct_name})"
                    )

    # 7. Validate restore `from` against RestoreArgs.
    restore_fx = fixtures.get("restore")
    if restore_default and isinstance(restore_fx, dict) and isinstance(restore_fx.get("json"), dict):
        restore_data = restore_fx["json"].get("data")
        if isinstance(restore_data, dict):
            actual_from = restore_data.get("from")
            if actual_from != restore_default:
                errors.append(
                    f"site/site.js: fixture 'restore' from={actual_from!r}, "
                    f"expected {restore_default!r}"
                )

    # 8. Validate config fixture keys against ConfigKey::as_str.
    config_fx = fixtures.get("config")
    if valid_config_keys and isinstance(config_fx, dict):
        if isinstance(config_fx.get("json"), dict) and isinstance(config_fx["json"].get("data"), dict):
            for key in config_fx["json"]["data"]:
                if key not in valid_config_keys:
                    errors.append(
                        f"site/site.js: fixture 'config' JSON uses unknown config key {key!r}"
                    )
        for line in str(config_fx.get("diff", "")).splitlines():
            kv_match = re.match(r"^\s*([A-Za-z0-9_.-]+)\s*=", line)
            if kv_match:
                key = kv_match.group(1)
                if key not in valid_config_keys:
                    errors.append(
                        f"site/site.js: fixture 'config' diff uses unknown config key {key!r}"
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
                    f"site/site.js: fixture 'version' missing version.rs fields: {', '.join(missing)}"
                )
            if extra:
                errors.append(
                    f"site/site.js: fixture 'version' has fabricated fields not in version.rs: {', '.join(extra)}"
                )

    # 10 & 11. Validate fixture `data` keys against Rust CLI `--json` emitters
    # and proof refusal codes in site/site.js against RefusalCode::as_str.
    errors.extend(
        audit_fixture_fields_and_refusal_codes(
            repo_root, site_js_path, fixtures, _extract_rust_brace_block
        )
    )

    return errors
