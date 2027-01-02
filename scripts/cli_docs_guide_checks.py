#!/usr/bin/env python3
"""Targeted CLI user-guide detail parity checks.

Imported by `scripts/cli_docs_drift.py` (stdlib-only, zero external deps).
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from pathlib import Path
from typing import Any

try:
    from scripts.clap_manual_parser import extract_manual_args_long_flags as _extract_manual_args_long_flags
    from scripts.cli_docs_hosted_checks import check_hosted_diagnostics_docs_parity, check_hosted_guide_subcommands_parity
except ModuleNotFoundError:
    from clap_manual_parser import extract_manual_args_long_flags as _extract_manual_args_long_flags  # type: ignore[import-not-found,no-redef]
    from cli_docs_hosted_checks import check_hosted_diagnostics_docs_parity, check_hosted_guide_subcommands_parity  # type: ignore[import-not-found,no-redef]

_NEXT_H3_OR_HIGHER_RE = re.compile(r"^#{1,3}\s+", re.MULTILINE)
_RUST_BLOCK_COMMENT_RE = re.compile(r"/\*.*?\*/", re.DOTALL)
_RUST_LINE_COMMENT_RE = re.compile(r"//[^\n]*")
_BACKTICK_TOKEN_RE = re.compile(r"`([^`\n]+)`")

_EXIT_STATUSES_HEADING_RE = re.compile(r"^###\s+Exit statuses\s*$", re.MULTILINE)
_AGENT_EXIT_SUBS_RE = re.compile(r"`ord\s+agent\s+<([^>`]+)>`")
_ON_SCOPE_VIOLATION_ENUM_RE = re.compile(r"\benum\s+OnScopeViolation\s*\{")
_ON_SCOPE_VIOLATION_BULLET_RE = re.compile(r"^-\s+`--on-scope-violation\b[^\n]*(?:\n(?:  |\t)[^\n]*)*", re.MULTILINE)
_SHIPPED_AGENT_FLAGS_HEADING_RE = re.compile(r"^###\s+Shipped\s+`ord\s+agent`\s+flags\s*$", re.MULTILINE)
_M3_GIT_HEADING_RE = re.compile(r"^###\s+`ord\s+git\s+<([^>`]+)>`\s*$", re.MULTILINE)
_GIT_PUSH_BULLET_RE = re.compile(r"^-\s+`ord\s+git\s+push\b[^\n]*(?:\n(?:  |\t|$)[^\n]*)*", re.MULTILINE)
_CONTEXT_HEADING_RE = re.compile(r"^###\s+`ord\s+context\b[^\n]*$", re.MULTILINE)
_MAX_BYTES_BULLET_RE = re.compile(r"^-\s+`--max-bytes\b[^\n]*(?:\n(?:  |\t)[^\n]*)*", re.MULTILINE)
_MIN_MAX_BYTES_CONST_RE = re.compile(r"\bconst\s+MIN_MAX_BYTES\s*:\s*usize\s*=\s*([0-9_]+)\s*;")
_DOC_MIN_BYTES_RE = re.compile(r"\bminimum\s+`?([0-9_,]+)`?", re.IGNORECASE)
_AGENT_MAIN_HEADING_RE = re.compile(r"^###\s+`ord\s+agent\s+\[[^\n]*$", re.MULTILINE)
_AGENT_BASE_BULLET_RE = re.compile(r"^-\s+`--base\b[^\n]*(?:\n(?:  |\t)[^\n]*)*", re.MULTILINE)
_DEFAULTS_TO_REV_RE = re.compile(r"defaults\s+to\s+`([^`]+)`", re.IGNORECASE)
_READ_ONLY_INTRO_RE = re.compile(r"^Read-only commands take a shared read lock[^\n]*$", re.MULTILINE)
_GLOBAL_FLAGS_HEADING_RE = re.compile(r"^###\s+Global flags\s*$", re.MULTILINE)
_M2_OP_HEADING_RE = re.compile(r"^###\s+`ord\s+op\s+<([^>`]+)>`\s*$", re.MULTILINE)
_TOP_LEVEL_OPT_LINE_RE = re.compile(r"^\s{2,6}(-[A-Za-z](?:,\s*--[a-z][a-z0-9-]*)?|--[a-z][a-z0-9-]*)(?:\s|$)")
_TOP_LEVEL_BUILTIN_FLAGS: frozenset[str] = frozenset({"-h", "--help", "-V", "--version"})


def _strip_comments(source: str) -> str:
    text = _RUST_BLOCK_COMMENT_RE.sub("", source) if "/*" in source else source
    return _RUST_LINE_COMMENT_RE.sub("", text) if "//" in text else text


def _extract_balanced(text: str, open_idx: int, open_ch: str = "{", close_ch: str = "}") -> str:
    depth = 0
    for idx in range(open_idx, len(text)):
        ch = text[idx]
        if ch == open_ch:
            depth += 1
        elif ch == close_ch:
            depth -= 1
            if depth == 0:
                return text[open_idx + 1 : idx]
    return ""


def _extract_section(markdown_text: str, heading_re: re.Pattern[str]) -> str | None:
    match = heading_re.search(markdown_text)
    if not match:
        return None
    after = markdown_text[match.end() :]
    stop = _NEXT_H3_OR_HIGHER_RE.search(after)
    return after[: stop.start()] if stop else after


def _visible_subcommands_for(commands: Mapping[str, Any] | None, cmd: str) -> set[str]:
    if not commands or cmd not in commands:
        return set()
    spec = commands[cmd]
    return {
        sub
        for sub, sspec in getattr(spec, "subcommands", {}).items()
        if not getattr(sspec, "hidden", False) and not getattr(sspec, "is_alias", False)
    }


def _parse_value_enum_variants(source: str, enum_name: str) -> list[str]:
    """Parse a Rust `enum <enum_name>` into lowercase kebab-case CLI values."""
    stripped = _strip_comments(source)
    enum_m = re.search(rf"\benum\s+{re.escape(enum_name)}\s*\{{", stripped)
    if not enum_m:
        raise ValueError(f"could not locate `enum {enum_name}`")
    body = _extract_balanced(stripped, enum_m.end() - 1)
    no_attrs = re.sub(r"#\[[^\]]*\]", "", body)
    modes: list[str] = []
    for raw_part in no_attrs.split(","):
        vm = re.match(r"^([A-Z][A-Za-z0-9_]*)\b", raw_part.strip())
        if not vm:
            continue
        s1 = re.sub(r"(.)([A-Z][a-z]+)", r"\1-\2", vm.group(1))
        modes.append(re.sub(r"([a-z0-9])([A-Z])", r"\1-\2", s1).lower())
    return modes


def _parse_on_scope_violation_modes(args_text: str) -> list[str]:
    """Parse `OnScopeViolation` clap ValueEnum variants as lowercase kebab-case modes."""
    return _parse_value_enum_variants(args_text, "OnScopeViolation")


def check_agent_exit_status_subcommands(m2_readme: Path, visible_agent_subcommands: set[str]) -> list[str]:
    """Verify `docs/m2/README.md` `### Exit statuses` lists all visible `ord agent` subcommands."""
    if not visible_agent_subcommands:
        return []
    if not m2_readme.is_file():
        return [f"M2 user guide not found: {m2_readme.as_posix()}"]
    section = _extract_section(m2_readme.read_text(encoding="utf-8"), _EXIT_STATUSES_HEADING_RE)
    if section is None:
        return ["docs/m2/README.md is missing the `### Exit statuses` section."]
    match = _AGENT_EXIT_SUBS_RE.search(section)
    if not match:
        return ["docs/m2/README.md `### Exit statuses` is missing the `ord agent <...>` subcommand list."]
    documented = {tok.strip() for tok in match.group(1).split("|") if tok.strip()}
    return [
        f"docs/m2/README.md `### Exit statuses` omits visible `ord agent` subcommand `{sub}`."
        for sub in sorted(visible_agent_subcommands) if sub not in documented
    ]


def check_agent_scope_violation_modes(args_rs: Path, agent_workflows_md: Path) -> list[str]:
    """Verify every `OnScopeViolation` enum value appears in `docs/guides/agent-workflows.md`."""
    if not args_rs.is_file():
        return [f"Agent CLI args source not found: {args_rs.as_posix()}"]
    if not agent_workflows_md.is_file():
        return [f"Agent workflows guide not found: {agent_workflows_md.as_posix()}"]
    modes = _parse_on_scope_violation_modes(args_rs.read_text(encoding="utf-8"))
    bullet_m = _ON_SCOPE_VIOLATION_BULLET_RE.search(agent_workflows_md.read_text(encoding="utf-8"))
    if not bullet_m:
        return ["docs/guides/agent-workflows.md is missing the `--on-scope-violation` flag description."]
    bullet_text = bullet_m.group(0)
    return [
        f"docs/guides/agent-workflows.md `--on-scope-violation` omits `OnScopeViolation` mode `{mode}`."
        for mode in modes if not re.search(rf"(?<![a-z0-9-]){re.escape(mode)}(?![a-z0-9-])", bullet_text)
    ]


def check_agent_workflows_shipped_flags(agent_workflows_md: Path, commands: Mapping[str, Any]) -> list[str]:
    """Verify `docs/guides/agent-workflows.md` `### Shipped ord agent flags` lists every primary long flag."""
    spec = commands.get("agent")
    if spec is None:
        return []
    if not agent_workflows_md.is_file():
        return [f"Agent workflows guide not found: {agent_workflows_md.as_posix()}"]
    section = _extract_section(agent_workflows_md.read_text(encoding="utf-8"), _SHIPPED_AGENT_FLAGS_HEADING_RE)
    if section is None:
        return ["docs/guides/agent-workflows.md is missing the `### Shipped `ord agent` flags` section."]
    return [
        f"docs/guides/agent-workflows.md `### Shipped `ord agent` flags` omits primary flag `{flag}`."
        for flag in getattr(spec, "primary_longs", ()) if not re.search(rf"(?<![a-z0-9-]){re.escape(flag)}(?![a-z0-9-])", section)
    ]


def check_m3_git_surface_and_push_flags(m3_readme: Path, commands: Mapping[str, Any]) -> list[str]:
    """Verify `docs/m3/README.md` documents all visible `ord git` subcommands and `ord git push` flags."""
    visible_git_subs = _visible_subcommands_for(commands, "git")
    if not visible_git_subs:
        return []
    if not m3_readme.is_file():
        return [f"M3 user guide not found: {m3_readme.as_posix()}"]
    text = m3_readme.read_text(encoding="utf-8")
    heading_m = _M3_GIT_HEADING_RE.search(text)
    if not heading_m:
        return ["docs/m3/README.md is missing the `### `ord git <...>`` heading."]
    heading_subs = {tok.strip() for tok in heading_m.group(1).split("|") if tok.strip()}
    section = _extract_section(text, _M3_GIT_HEADING_RE) or ""
    errors: list[str] = []
    for sub in sorted(visible_git_subs):
        if sub not in heading_subs:
            errors.append(f"docs/m3/README.md `### `ord git <...>`` heading omits visible subcommand `{sub}`.")
        if not re.search(rf"(?<![a-z0-9-]){re.escape(sub)}(?![a-z0-9-])", section):
            errors.append(f"docs/m3/README.md `ord git` section omits visible subcommand `{sub}`.")
    git_spec = commands.get("git")
    push_spec = getattr(git_spec, "subcommands", {}).get("push") if git_spec is not None else None
    if push_spec is not None:
        push_m = _GIT_PUSH_BULLET_RE.search(section)
        if not push_m:
            errors.append("docs/m3/README.md `ord git` section is missing the `ord git push` entry.")
        else:
            push_blob = push_m.group(0)
            errors.extend(f"docs/m3/README.md `ord git push` entry omits primary flag `{flag}`." for flag in getattr(push_spec, "primary_longs", ()) if not re.search(rf"(?<![a-z0-9-]){re.escape(flag)}(?![a-z0-9-])", push_blob))
            errors.extend(f"docs/m3/README.md `ord git push` entry omits short flag `{sf}`." for sf in getattr(push_spec, "primary_shorts", ()) if not re.search(rf"(?<![A-Za-z0-9-]){re.escape(sf)}(?![A-Za-z0-9-])", push_blob))
    return errors


def check_context_min_max_bytes(context_rs: Path, m2_readme: Path) -> list[str]:
    """Verify `docs/m2/README.md` `ord context --max-bytes` minimum matches `MIN_MAX_BYTES` in `context.rs`."""
    if not context_rs.is_file():
        return [f"Context CLI source not found: {context_rs.as_posix()}"]
    if not m2_readme.is_file():
        return [f"M2 user guide not found: {m2_readme.as_posix()}"]

    stripped = _strip_comments(context_rs.read_text(encoding="utf-8"))
    const_m = _MIN_MAX_BYTES_CONST_RE.search(stripped)
    if not const_m:
        return [f"Could not locate `const MIN_MAX_BYTES` in {context_rs.as_posix()}."]
    expected_min = int(const_m.group(1).replace("_", ""))

    section = _extract_section(m2_readme.read_text(encoding="utf-8"), _CONTEXT_HEADING_RE)
    if section is None:
        return ["docs/m2/README.md is missing the `### `ord context ...`` section."]

    bullet_m = _MAX_BYTES_BULLET_RE.search(section)
    if not bullet_m:
        return ["docs/m2/README.md `ord context` section is missing the `--max-bytes` flag description."]

    min_m = _DOC_MIN_BYTES_RE.search(bullet_m.group(0))
    if not min_m:
        return [
            f"docs/m2/README.md `ord context --max-bytes` does not state the minimum byte budget ({expected_min})."
        ]
    documented_min = int(min_m.group(1).replace("_", "").replace(",", ""))
    if documented_min != expected_min:
        return [
            f"docs/m2/README.md `ord context --max-bytes` documents minimum `{documented_min}`, "
            f"but context.rs enforces `MIN_MAX_BYTES = {expected_min}`."
        ]
    return []


def check_agent_base_default(args_rs: Path, m2_readme: Path) -> list[str]:
    """Verify `docs/m2/README.md` `ord agent --base` default matches `agent/args.rs`."""
    if not args_rs.is_file():
        return [f"Agent CLI args source not found: {args_rs.as_posix()}"]
    if not m2_readme.is_file():
        return [f"M2 user guide not found: {m2_readme.as_posix()}"]

    lines = args_rs.read_text(encoding="utf-8").splitlines()
    base_doc_lines: list[str] = []
    for idx, line in enumerate(lines):
        if re.search(r"\bpub\s+base\s*:", line):
            scan = idx - 1
            while scan >= 0:
                stripped = lines[scan].strip()
                if stripped.startswith("///"):
                    base_doc_lines.append(stripped[3:].strip())
                    scan -= 1
                elif stripped.startswith("#["):
                    scan -= 1
                else:
                    break
            break
    base_doc_lines.reverse()
    base_doc = " ".join(base_doc_lines)
    if not base_doc:
        return [f"Could not locate doc comment for `pub base` in {args_rs.as_posix()}."]

    src_def_m = _DEFAULTS_TO_REV_RE.search(base_doc)
    if not src_def_m:
        return [f"Could not parse default revision for `pub base` in {args_rs.as_posix()}."]
    expected_default = src_def_m.group(1).strip()
    expects_initial_root = "initial root" in base_doc.lower()

    section = _extract_section(m2_readme.read_text(encoding="utf-8"), _AGENT_MAIN_HEADING_RE)
    if section is None:
        return ["docs/m2/README.md is missing the `### `ord agent ...`` section."]

    bullet_m = _AGENT_BASE_BULLET_RE.search(section)
    if not bullet_m:
        return ["docs/m2/README.md `ord agent` section is missing the `--base` flag description."]

    bullet_text = bullet_m.group(0)
    doc_def_m = _DEFAULTS_TO_REV_RE.search(bullet_text)
    errors: list[str] = []
    if not doc_def_m or doc_def_m.group(1).strip() != expected_default:
        got = doc_def_m.group(1).strip() if doc_def_m else "<missing>"
        errors.append(
            f"docs/m2/README.md `ord agent --base` documents default `{got}`, "
            f"but agent/args.rs specifies `{expected_default}`."
        )
    if expects_initial_root and "initial root" not in bullet_text.lower():
        errors.append(
            "docs/m2/README.md `ord agent --base` omits the initial-root fallback documented in agent/args.rs."
        )
    return errors


def check_agent_readonly_lock_classification(
    m2_readme: Path,
    close_rs: Path,
    review_rs: Path,
) -> list[str]:
    """Verify write-locked `ord agent close`/`review` are not listed as unconditional read-only commands."""
    for label, path in (
        ("docs/m2/README.md", m2_readme),
        ("agent/close.rs", close_rs),
        ("agent/review.rs", review_rs),
    ):
        if not path.is_file():
            return [f"Expected file not found for lock-classification check ({label}): {path.as_posix()}"]

    close_writes = "LockMode::Write" in _strip_comments(close_rs.read_text(encoding="utf-8"))
    review_writes = "LockMode::Write" in _strip_comments(review_rs.read_text(encoding="utf-8"))

    m2_text = m2_readme.read_text(encoding="utf-8")
    intro_m = _READ_ONLY_INTRO_RE.search(m2_text)
    if not intro_m:
        return ["docs/m2/README.md is missing the read-only commands list introduction."]

    bullets: list[str] = []
    for line in m2_text[intro_m.end() :].splitlines():
        stripped = line.strip()
        if not stripped:
            if bullets:
                break
            continue
        if stripped.startswith("- "):
            bullets.append(stripped[2:])
        elif bullets:
            break

    if not bullets:
        return ["docs/m2/README.md read-only commands section is missing its bullet list."]

    errors: list[str] = []
    for bullet in bullets:
        for tok in _BACKTICK_TOKEN_RE.findall(bullet):
            norm = " ".join(tok.strip().split())
            if close_writes and norm == "ord agent close":
                errors.append(
                    "docs/m2/README.md lists `ord agent close` as an unconditional read-only command, "
                    "but agent/close.rs acquires `LockMode::Write`."
                )
            if review_writes and norm == "ord agent review":
                errors.append(
                    "docs/m2/README.md lists `ord agent review` as an unconditional read-only command, "
                    "but agent/review.rs acquires `LockMode::Write` (only `ord agent review --dry-run` is read-only)."
                )
    return errors


_TUI_ARG_ATTR_RE = re.compile(r"#\[arg\(([^]]*)\)\]", re.DOTALL)
_TUI_ARG_LONG_VALUE_RE = re.compile(r'\blong\s*=\s*"([^"]+)"')
_TUI_ARG_LONG_BARE_RE = re.compile(r"(?<!\w)long(?!\s*=)(?!\w)")
_TUI_ARG_HIDE_RE = re.compile(r"\bhide\s*=\s*true\b")
_TUI_FIELD_NAME_RE = re.compile(r"(?:pub(?:\([^)]*\))?\s+)?(?:r#)?([a-z_][a-z0-9_]*)\s*:")


def _split_top_level_commas(text: str) -> list[str]:
    parts, buf = [], []
    paren = bracket = brace = 0
    for ch in text:
        if ch == "(": paren += 1
        elif ch == ")": paren = max(0, paren - 1)
        elif ch == "[": bracket += 1
        elif ch == "]": bracket = max(0, bracket - 1)
        elif ch == "{": brace += 1
        elif ch == "}": brace = max(0, brace - 1)
        if ch == "," and paren == 0 and bracket == 0 and brace == 0:
            parts.append("".join(buf)); buf = []
        else:
            buf.append(ch)
    if "".join(buf).strip():
        parts.append("".join(buf))
    return parts


def extract_ord_tui_cli_flags(cli_rs: Path) -> list[str]:
    """Extract public primary long CLI flags from `sidecars/ord-tui/src/cli.rs`."""
    raw_text = cli_rs.read_text(encoding="utf-8")
    stripped = _strip_comments(raw_text)
    struct_m = re.search(r"\bstruct\s+Args\s*\{", stripped)
    if not struct_m:
        raise ValueError(f"could not locate `struct Args {{` in {cli_rs.as_posix()}")
    body = _extract_balanced(stripped, struct_m.end() - 1)
    flags: list[str] = []
    for raw_entry in _split_top_level_commas(body):
        entry = raw_entry.strip()
        if not entry:
            continue
        pos = 0
        while pos < len(entry):
            while pos < len(entry) and entry[pos].isspace():
                pos += 1
            if entry[pos : pos + 2] == "#[":
                depth = 0; pos += 1
                while pos < len(entry):
                    if entry[pos] == "[": depth += 1
                    elif entry[pos] == "]":
                        depth -= 1
                        if depth == 0: pos += 1; break
                    pos += 1
            else:
                break
        attrs, rest = entry[:pos], entry[pos:]
        arg_attrs = _TUI_ARG_ATTR_RE.findall(attrs)
        combined = ",".join(arg_attrs)
        if not arg_attrs or _TUI_ARG_HIDE_RE.search(combined):
            continue
        field_m = _TUI_FIELD_NAME_RE.search(rest)
        if not field_m:
            continue
        long_val = _TUI_ARG_LONG_VALUE_RE.search(combined)
        flag = f"--{long_val.group(1)}" if long_val else (f"--{field_m.group(1).replace('_', '-')}" if _TUI_ARG_LONG_BARE_RE.search(combined) else None)
        if flag and flag not in flags:
            flags.append(flag)
    return flags or _extract_manual_args_long_flags(raw_text, "Args", include_hidden=False)


def check_ord_tui_cli_flags(tui_cli_rs: Path, tui_readme: Path) -> list[str]:
    """Verify every public `ord-tui` CLI long flag is documented in `sidecars/ord-tui/README.md`."""
    if not tui_cli_rs.is_file():
        return [f"ord-tui CLI source not found: {tui_cli_rs.as_posix()}"]
    if not tui_readme.is_file():
        return [f"ord-tui README not found: {tui_readme.as_posix()}"]
    readme_text = tui_readme.read_text(encoding="utf-8")
    return [
        f"Public `ord-tui` CLI flag `{flag}` is missing from sidecars/ord-tui/README.md."
        for flag in extract_ord_tui_cli_flags(tui_cli_rs)
        if not re.search(rf"(?<![a-z0-9-]){re.escape(flag)}(?![a-z0-9-])", readme_text)
    ]


def resolve_and_check_ord_tui_cli_flags(root: Path, default_root: Path, ord_tui_cli: Path | None = None, ord_tui_readme: Path | None = None) -> list[str]:
    """Resolve `ord-tui` CLI and README paths for `root` and run flag coverage checks."""
    default_cli, default_readme = root / "sidecars/ord-tui/src/cli.rs", root / "sidecars/ord-tui/README.md"
    if ord_tui_cli is not None or ord_tui_readme is not None:
        return check_ord_tui_cli_flags(ord_tui_cli or default_cli, ord_tui_readme or default_readme)
    if root.resolve() == default_root.resolve() or default_cli.is_file():
        return check_ord_tui_cli_flags(default_cli, default_readme)
    return []


_TUI_KEYBINDINGS_HEADING_RE = re.compile(r"^##\s+Keybindings\s*$", re.MULTILINE)
_TUI_KEYCODE_DISPLAY: dict[str, str] = {"BackTab": "Shift+Tab", "PageUp": "PgUp", "PageDown": "PgDn"}


def _pascal_to_snake(name: str) -> str:
    s1 = re.sub(r"(.)([A-Z][a-z]+)", r"\1_\2", name)
    return re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", s1).lower()


def extract_ord_tui_keymap(keymap_meta_rs: Path, keymap_rs: Path) -> tuple[list[str], dict[str, list[str]]]:
    """Extract ordered `Action::ALL` names and `Keymap::default()` bindings from `ord-tui` sources."""
    meta_stripped = _strip_comments(keymap_meta_rs.read_text(encoding="utf-8"))
    all_m = re.search(r"pub\s+const\s+ALL\s*:\s*&'static\s*\[Self\]\s*=\s*&\[(.*?)\];", meta_stripped, re.DOTALL)
    if not all_m:
        raise ValueError(f"could not locate `Action::ALL` in {keymap_meta_rs.as_posix()}")
    all_actions = re.findall(r"Self::([A-Z][A-Za-z0-9_]*)", all_m.group(1))
    km_stripped = _strip_comments(keymap_rs.read_text(encoding="utf-8"))
    def_m = re.search(r"let\s+defaults\s*:[^=]*=\s*&\[(.*?)\];", km_stripped, re.DOTALL)
    if not def_m:
        raise ValueError(f"could not locate default keymap table in {keymap_rs.as_posix()}")
    bindings: dict[str, list[str]] = {}
    for entry_m in re.finditer(r"\(\s*Action::([A-Z][A-Za-z0-9_]*)\s*,\s*&\[(.*?)\]\s*,?\s*\)", def_m.group(1), re.DOTALL):
        keys: list[str] = []
        for k_m in re.finditer(r"KeyBinding::(char|ctrl)\('([^']*)'\)|KeyCode::([A-Za-z0-9_]+)", entry_m.group(2)):
            if k_m.group(1) == "char":
                keys.append("Space" if k_m.group(2) == " " else k_m.group(2))
            elif k_m.group(1) == "ctrl":
                keys.append(f"Ctrl+{k_m.group(2)}")
            elif k_m.group(3):
                keys.append(_TUI_KEYCODE_DISPLAY.get(k_m.group(3), k_m.group(3)))
        bindings[entry_m.group(1)] = keys
    return all_actions, bindings


def check_ord_tui_keymap_coverage(keymap_meta_rs: Path, keymap_rs: Path, tui_readme: Path) -> list[str]:
    """Verify every `Action::ALL` / `Keymap::default()` normal-mode binding is covered in `sidecars/ord-tui/README.md`."""
    for label, path in (("keymap_meta.rs", keymap_meta_rs), ("keymap.rs", keymap_rs), ("ord-tui README", tui_readme)):
        if not path.is_file():
            return [f"{label} not found: {path.as_posix()}"]
    all_actions, bindings = extract_ord_tui_keymap(keymap_meta_rs, keymap_rs)
    section = _extract_h2_section(tui_readme.read_text(encoding="utf-8"), _TUI_KEYBINDINGS_HEADING_RE)
    if section is None:
        return ["sidecars/ord-tui/README.md is missing the `## Keybindings` section."]
    errors: list[str] = []
    for act in all_actions:
        if act not in bindings:
            errors.append(f"`Action::{act}` in keymap_meta.rs `Action::ALL` has no default binding in keymap.rs.")
    ordered = list(dict.fromkeys([*all_actions, *bindings.keys()]))
    for act in ordered:
        snake = _pascal_to_snake(act)
        if not re.search(rf"(?<![A-Za-z0-9_])(?:{re.escape(act)}|{re.escape(snake)})(?![A-Za-z0-9_])", section):
            errors.append(f"`ord-tui` keymap action `{act}` is missing from sidecars/ord-tui/README.md `## Keybindings`.")
            continue
        for key in bindings.get(act, ()):
            if f"`{key}`" not in section:
                errors.append(f"`ord-tui` keybinding `{key}` for action `{act}` is missing from sidecars/ord-tui/README.md `## Keybindings`.")
    return errors


def resolve_and_check_ord_tui_keymap(root: Path, default_root: Path, keymap_meta_rs: Path | None = None, keymap_rs: Path | None = None, ord_tui_readme: Path | None = None) -> list[str]:
    """Resolve `ord-tui` keymap and README paths for `root` and run keymap coverage checks."""
    d_meta, d_km, d_readme = root / "sidecars/ord-tui/src/keymap_meta.rs", root / "sidecars/ord-tui/src/keymap.rs", root / "sidecars/ord-tui/README.md"
    if keymap_meta_rs is not None or keymap_rs is not None:
        return check_ord_tui_keymap_coverage(keymap_meta_rs or d_meta, keymap_rs or d_km, ord_tui_readme or d_readme)
    if root.resolve() == default_root.resolve() or (d_meta.is_file() and d_km.is_file()):
        return check_ord_tui_keymap_coverage(d_meta, d_km, ord_tui_readme or d_readme)
    return []


_RELEASE_ARCHIVE_PREFIX_RE = re.compile(
    r"(?<![a-z0-9-])([a-z][a-z0-9-]*)-"
    r"(?:\$\{?TAG\}?|\$\(\$env:TAG\)|\$Tag)-"
    r"(?:\$\{?TARGET\}?|\$Target|(?:x86_64|aarch64)-[a-z0-9-]+|<target>)\.(?:tar\.gz|zip)"
)


def discover_sidecar_readmes(root: Path) -> tuple[Path, ...]:
    """Return sorted `sidecars/*/README.md` paths under `root`."""
    sidecars_dir = root / "sidecars"
    if not sidecars_dir.is_dir():
        return ()
    return tuple(sorted(sidecars_dir.glob("*/README.md")))


def extract_shipped_release_archive_prefixes(workflow_text: str) -> set[str]:
    """Extract shipped cross-platform binary archive prefixes from a release workflow."""
    prefixes: set[str] = set()
    for line in workflow_text.splitlines():
        if line.lstrip().startswith("#"):
            continue
        for match in _RELEASE_ARCHIVE_PREFIX_RE.finditer(line):
            prefix = match.group(1)
            if not prefix.endswith("-offline"):
                prefixes.add(prefix)
    return prefixes


def check_sidecar_readme_links(
    root: Path,
    *,
    readme: Path | None = None,
    docs_readme: Path | None = None,
    docs_index: Path | None = None,
    sidecar_readmes: tuple[Path, ...] | None = None,
) -> list[str]:
    """Verify every `sidecars/*/README.md` is linked in README.md, docs/README.md, and docs/index.md."""
    resolved_sidecars = discover_sidecar_readmes(root) if sidecar_readmes is None else sidecar_readmes
    if not resolved_sidecars:
        return []
    errors: list[str] = []
    targets: list[tuple[str, Path]] = []
    if readme is not None and readme.is_file():
        targets.append(("README.md", readme))
    if docs_readme is not None and docs_readme.is_file():
        targets.append(("docs/README.md", docs_readme))
    if docs_index is not None and docs_index.is_file():
        targets.append(("docs/index.md", docs_index))
    for doc_label, doc_path in targets:
        text = doc_path.read_text(encoding="utf-8")
        for sidecar_readme in resolved_sidecars:
            try:
                rel = sidecar_readme.resolve().relative_to(root.resolve()).as_posix()
            except ValueError:
                rel = sidecar_readme.as_posix()
            if rel not in text:
                errors.append(f"Sidecar README `{rel}` is not linked from {doc_label}.")
    return errors


def check_release_archive_prefixes_in_readme(root: Path, *, readme: Path) -> list[str]:
    """Verify shipped release archive prefixes from release workflows appear in README.md."""
    if not readme.is_file():
        return []
    prefixes: set[str] = set()
    for wf_rel in (".github/workflows/release.yml", ".github/workflows/preview-release.yml"):
        wf_path = root / wf_rel
        if wf_path.is_file():
            prefixes.update(extract_shipped_release_archive_prefixes(wf_path.read_text(encoding="utf-8")))
    if not prefixes:
        return []
    readme_text = readme.read_text(encoding="utf-8")
    errors: list[str] = []
    for prefix in sorted(prefixes):
        expected = f"{prefix}-<tag>-<target>"
        if expected not in readme_text:
            errors.append(
                f"README.md omits shipped release archive `{expected}` published by release workflows."
            )
    return errors


_NEXT_H2_OR_HIGHER_RE = re.compile(r"^#{1,2}\s+", re.MULTILINE)
_PREF_KEYS_HEADING_RE = re.compile(r"^###\s+Preference\s+keys\s+and\s+resolution\s+order\s*$", re.MULTILINE)
_MCP_SECTION_HEADING_RE = re.compile(r"^##\s+5\.\s+Connecting\s+MCP\s+clients\b[^\n]*$", re.MULTILINE)
_EDITOR_README_PATH_RE = re.compile(r"editors/[a-z0-9_-]+/README\.md")


def _extract_h2_section(markdown_text: str, heading_re: re.Pattern[str]) -> str | None:
    match = heading_re.search(markdown_text)
    if not match:
        return None
    after = markdown_text[match.end() :]
    stop = _NEXT_H2_OR_HIGHER_RE.search(after)
    return after[: stop.start()] if stop else after


def check_agent_workflows_pref_keys(prefs_rs: Path, agent_prefs_rs: Path, agent_workflows_md: Path) -> list[str]:
    """Verify all base and profile `agent.*` preference keys appear in `docs/guides/agent-workflows.md`."""
    for label, path in (("prefs.rs", prefs_rs), ("prefs/agent.rs", agent_prefs_rs), ("docs/guides/agent-workflows.md", agent_workflows_md)):
        if not path.is_file():
            return [f"Expected file not found for agent pref parity check ({label}): {path.as_posix()}"]

    prefs_stripped = _strip_comments(prefs_rs.read_text(encoding="utf-8"))
    known_m = re.search(r"const\s+KNOWN_KEYS\s*:[^=]*=\s*&\[(.*?)\];", prefs_stripped, re.DOTALL)
    if not known_m:
        return [f"Could not locate `PrefKey::KNOWN_KEYS` in {prefs_rs.as_posix()}."]
    base_keys = re.findall(r'\(\s*"(agent\.[a-z0-9_.-]+)"\s*,', known_m.group(1))

    agent_stripped = _strip_comments(agent_prefs_rs.read_text(encoding="utf-8"))
    apf_m = re.search(r"impl\s+AgentProfileField\s*\{", agent_stripped)
    if not apf_m:
        return [f"Could not locate `impl AgentProfileField` in {agent_prefs_rs.as_posix()}."]
    apf_body = _extract_balanced(agent_stripped, apf_m.end() - 1)
    as_str_m = re.search(r"fn\s+as_str\b[^{]*\{", apf_body)
    if not as_str_m:
        return [f"Could not locate `AgentProfileField::as_str` in {agent_prefs_rs.as_posix()}."]
    profile_fields = re.findall(r'Self::[A-Z][A-Za-z0-9_]*\s*=>\s*"([a-z0-9_]+)"', _extract_balanced(apf_body, as_str_m.end() - 1))

    section = _extract_section(agent_workflows_md.read_text(encoding="utf-8"), _PREF_KEYS_HEADING_RE)
    if section is None:
        return ["docs/guides/agent-workflows.md is missing the `### Preference keys and resolution order` section."]

    errors = [
        f"docs/guides/agent-workflows.md `### Preference keys and resolution order` omits base preference key `{key}`."
        for key in base_keys if not re.search(rf"(?<![a-z0-9_.-]){re.escape(key)}(?![a-z0-9_.-])", section)
    ]
    for field in profile_fields:
        prof_key = f"agent.profile.<name>.{field}"
        if not re.search(rf"(?<![a-z0-9_.-]){re.escape(prof_key)}(?![a-z0-9_.-])", section):
            errors.append(f"docs/guides/agent-workflows.md `### Preference keys and resolution order` omits profile preference key `{prof_key}`.")
    return errors


def check_ord_mcp_guide_parity(mcp_main_rs: Path, mcp_resources_rs: Path, agent_workflows_md: Path) -> list[str]:
    """Verify `ord-mcp` CLI flags and workspace resource templates appear in `docs/guides/agent-workflows.md`."""
    for label, path in (("ord-mcp/src/main.rs", mcp_main_rs), ("ord-mcp/src/resources.rs", mcp_resources_rs), ("docs/guides/agent-workflows.md", agent_workflows_md)):
        if not path.is_file():
            return [f"Expected file not found for ord-mcp guide parity check ({label}): {path.as_posix()}"]

    main_raw = mcp_main_rs.read_text(encoding="utf-8")
    main_stripped = _strip_comments(main_raw)
    args_m = re.search(r"\bstruct\s+Args\s*\{", main_stripped)
    if not args_m:
        return [f"Could not locate `struct Args` in {mcp_main_rs.as_posix()}."]
    args_body = _extract_balanced(main_stripped, args_m.end() - 1)
    flags = [f"--{name}" for name in re.findall(r'\blong\s*=\s*"([a-z0-9-]+)"', args_body)] or _extract_manual_args_long_flags(main_raw, "Args", include_hidden=False)

    templates = re.findall(r'^\s*(?:pub\s+)?const\s+TEMPLATE_[A-Z0-9_]+\s*:\s*&str\s*=\s*"([^"]+)"\s*;', mcp_resources_rs.read_text(encoding="utf-8"), re.MULTILINE)
    if not templates:
        return [f"Could not locate `const TEMPLATE_*` entries in {mcp_resources_rs.as_posix()}."]

    section = _extract_h2_section(agent_workflows_md.read_text(encoding="utf-8"), _MCP_SECTION_HEADING_RE)
    if section is None:
        return ["docs/guides/agent-workflows.md is missing the `## 5. Connecting MCP clients` section."]

    errors = [
        f"docs/guides/agent-workflows.md `ord-mcp` section omits CLI flag `{flag}`."
        for flag in flags if not re.search(rf"(?<![a-z0-9-]){re.escape(flag)}(?![a-z0-9-])", section)
    ]
    errors.extend(f"docs/guides/agent-workflows.md `ord-mcp` section omits resource template `{tmpl}`." for tmpl in templates if tmpl not in section)
    return errors


def check_docs_editor_links_parity(docs_index_md: Path, docs_readme_md: Path) -> list[str]:
    """Verify every `editors/*/README.md` link in `docs/index.md` has a repo-relative link in `docs/README.md`."""
    for label, path in (("docs/index.md", docs_index_md), ("docs/README.md", docs_readme_md)):
        if not path.is_file():
            return [f"Expected file not found for editor links parity check ({label}): {path.as_posix()}"]
    index_text, readme_text = docs_index_md.read_text(encoding="utf-8"), docs_readme_md.read_text(encoding="utf-8")
    errors: list[str] = []
    for rel in sorted(set(_EDITOR_README_PATH_RE.findall(index_text))):
        if f"(../{rel})" not in readme_text:
            errors.append(f"docs/README.md omits repo-relative editor link `(../{rel})` present in docs/index.md.")
        if f"github.com/Ordinality-Labs/ordinality/blob/main/{rel}" in readme_text:
            errors.append(f"docs/README.md must use repo-relative link `../{rel}` instead of an absolute GitHub URL.")
    return errors


def check_agent_promote_drift_merge_docs(m2_readme: Path, agent_workflows_md: Path) -> list[str]:
    """Verify `ord agent promote` drift-merge, conflict, `--save` refusal, and `--force` docs."""
    errors: list[str] = []
    reqs = (("3-way drift merge", r"3-way[\s\S]*?merge"), ("conflict resolution (`ord resolve`)", r"conflict[\s\S]*?ord\s+resolve|ord\s+resolve[\s\S]*?conflict"), ("`--save` conflict refusal", r"--save[\s\S]*?refus|refus[\s\S]*?--save"), ("`--force` merge bypass", r"--force[\s\S]*?(?:bypass|overwrit|verbatim)|(?:bypass|overwrit|verbatim)[\s\S]*?--force"))
    for label, path, pat, is_sec in (("docs/m2/README.md", m2_readme, r"^-\s+`ord\s+agent\s+promote\b[^\n]*(?:\n(?:  |\t)[^\n]*)*", False), ("docs/guides/agent-workflows.md", agent_workflows_md, r"^###\s+Comparing competing runs and promoting a winner\s*$", True)):
        if not path.is_file():
            errors.append(f"Expected file not found for agent promote parity check ({label}): {path.as_posix()}")
            continue
        text = path.read_text(encoding="utf-8")
        blob = _extract_section(text, re.compile(pat, re.MULTILINE)) if is_sec else (m.group(0) if (m := re.search(pat, text, re.MULTILINE)) else None)
        if blob is None:
            errors.append(f"{label} is missing the `ord agent promote` documentation section.")
        else:
            errors.extend(f"{label} `ord agent promote` documentation omits {d}." for d, r in reqs if not re.search(r, blob, re.IGNORECASE))
    return errors


def check_m2_global_flags_parity(top_level_rs: Path, m2_readme: Path) -> list[str]:
    """Verify every global CLI flag in `top_level.rs` appears in `docs/m2/README.md` `### Global flags`."""
    if not top_level_rs.is_file():
        return [f"Top-level help source not found: {top_level_rs.as_posix()}"]
    if not m2_readme.is_file():
        return [f"M2 user guide not found: {m2_readme.as_posix()}"]
    macro_m = re.search(r"macro_rules!\s+long_options_plain\b.*?\\nOptions:\n(.*?)\nAdditional help topics:", top_level_rs.read_text(encoding="utf-8"), re.DOTALL)
    if not macro_m:
        return [f"Could not locate `long_options_plain!` Options block in {top_level_rs.as_posix()}."]
    flags = list(dict.fromkeys(
        tok for line in macro_m.group(1).splitlines() if (opt_m := _TOP_LEVEL_OPT_LINE_RE.match(line))
        for tok in re.findall(r"--[a-z][a-z0-9-]*|-[A-Za-z]", opt_m.group(1)) if tok not in _TOP_LEVEL_BUILTIN_FLAGS
    ))
    if not flags:
        return [f"Could not extract global flags from {top_level_rs.as_posix()}."]
    section = _extract_section(m2_readme.read_text(encoding="utf-8"), _GLOBAL_FLAGS_HEADING_RE)
    if section is None:
        return ["docs/m2/README.md is missing the `### Global flags` section."]
    return [f"docs/m2/README.md `### Global flags` omits global flag `{flag}` defined in top_level.rs." for flag in flags if not re.search(rf"(?<![A-Za-z0-9-]){re.escape(flag)}(?![A-Za-z0-9-])", section)]


def check_m2_op_subcommands_parity(m2_readme: Path, commands: Mapping[str, Any]) -> list[str]:
    """Verify `docs/m2/README.md` `ord op` heading and section match visible clap subcommands."""
    visible_op_subs = _visible_subcommands_for(commands, "op")
    if not visible_op_subs:
        return []
    if not m2_readme.is_file():
        return [f"M2 user guide not found: {m2_readme.as_posix()}"]
    text = m2_readme.read_text(encoding="utf-8")
    heading_m = _M2_OP_HEADING_RE.search(text)
    if not heading_m:
        return ["docs/m2/README.md is missing the `### `ord op <...>`` heading."]
    heading_subs = {tok.strip() for tok in heading_m.group(1).split("|") if tok.strip()}
    section = _extract_section(text, _M2_OP_HEADING_RE) or ""
    errors = [f"docs/m2/README.md `### `ord op <...>`` heading omits visible subcommand `{sub}`." for sub in sorted(visible_op_subs - heading_subs)]
    errors.extend(f"docs/m2/README.md `ord op` section omits visible subcommand `ord op {sub}`." for sub in sorted(visible_op_subs) if not re.search(rf"`ord\s+op\s+{re.escape(sub)}\b", section))
    errors.extend(f"docs/m2/README.md `### `ord op <...>`` heading lists unknown or hidden subcommand `{sub}`." for sub in sorted(heading_subs - visible_op_subs))
    return errors


def check_log_format_variants(log_format_rs: Path, m2_readme: Path) -> list[str]:
    """Verify every `LogFormat` variant appears in `docs/m2/README.md` `ord log --format`."""
    if not log_format_rs.is_file() or not m2_readme.is_file():
        return [f"Expected file not found for LogFormat check: {log_format_rs.as_posix()} / {m2_readme.as_posix()}"]
    variants = _parse_value_enum_variants(log_format_rs.read_text(encoding="utf-8"), "LogFormat")
    section = _extract_section(m2_readme.read_text(encoding="utf-8"), re.compile(r"^###\s+`ord\s+log\b[^\n]*$", re.MULTILINE))
    if section is None:
        return ["docs/m2/README.md is missing the `### `ord log ...`` section."]
    bullet_m = re.search(r"^-\s+`--format\b[^\n]*(?:\n(?:  |\t)[^\n]*)*", section, re.MULTILINE)
    if not bullet_m:
        return ["docs/m2/README.md `ord log` section is missing the `--format` flag description."]
    return [
        f"docs/m2/README.md `ord log --format` omits `LogFormat` variant `{v}`."
        for v in variants
        if not re.search(rf"(?<![a-z0-9-]){re.escape(v)}(?![a-z0-9-])", bullet_m.group(0))
    ]


def check_op_log_format_variants(log_format_rs: Path, m2_readme: Path) -> list[str]:
    """Verify every `LogFormat` variant appears in `docs/m2/README.md` `ord op log --format`."""
    if not log_format_rs.is_file() or not m2_readme.is_file():
        return [f"Expected file not found for OpLogFormat check: {log_format_rs.as_posix()} / {m2_readme.as_posix()}"]
    variants = _parse_value_enum_variants(log_format_rs.read_text(encoding="utf-8"), "LogFormat")
    section = _extract_section(m2_readme.read_text(encoding="utf-8"), _M2_OP_HEADING_RE)
    if section is None:
        return ["docs/m2/README.md is missing the `### `ord op <...>`` section."]
    bullet_m = re.search(r"^-\s+`ord\s+op\s+log\b[^\n]*(?:\n(?:  |\t)[^\n]*)*", section, re.MULTILINE)
    if not bullet_m:
        return ["docs/m2/README.md `ord op` section is missing the `ord op log` entry."]
    return [
        f"docs/m2/README.md `ord op log --format` omits `LogFormat` variant `{v}`."
        for v in variants
        if not re.search(rf"(?<![a-z0-9-]){re.escape(v)}(?![a-z0-9-])", bullet_m.group(0))
    ]


def check_diff_exit_codes(diff_rs: Path, m2_readme: Path) -> list[str]:
    """Verify `docs/m2/README.md` `### Exit statuses` documents `ord diff` exit codes from `diff.rs`."""
    if not diff_rs.is_file() or not m2_readme.is_file():
        return [f"Expected file not found for diff exit-code check: {diff_rs.as_posix()} / {m2_readme.as_posix()}"]
    stripped = _strip_comments(diff_rs.read_text(encoding="utf-8"))
    section = _extract_section(m2_readme.read_text(encoding="utf-8"), _EXIT_STATUSES_HEADING_RE)
    if section is None:
        return ["docs/m2/README.md is missing the `### Exit statuses` section."]
    errors: list[str] = []
    for flag, field in (("--check", "check"), ("--exit-code", "exit_code")):
        m = re.search(rf"\bargs\.{field}\b[^{{]*\{{\s*Err\(CliError::DiffExit\s*\{{\s*exit_code:\s*(\d+)\s*\}}\)", stripped, re.DOTALL)
        if not m:
            errors.append(f"Could not locate `args.{field}` `DiffExit` code in {diff_rs.as_posix()}.")
            continue
        code = m.group(1)
        bm = re.search(rf"^-\s+`{re.escape(code)}`[^\n]*(?:\n(?:  |\t)[^\n]*)*", section, re.MULTILINE)
        if not bm or not re.search(rf"`ord\s+diff\s+{re.escape(flag)}`", bm.group(0)):
            errors.append(f"docs/m2/README.md `### Exit statuses` omits exit status `{code}` for `ord diff {flag}`.")
    return errors
