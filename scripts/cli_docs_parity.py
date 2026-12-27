#!/usr/bin/env python3
"""Extended CLI, `pqvcs-sign`, and GitHub Action documentation parity checks.

Imported by `scripts/check-cli-docs-coverage.py` (stdlib-only, zero external deps).
"""

from __future__ import annotations

import re
import shlex
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

_STRUCT_DEF_RE = re.compile(r"\b(?:pub(?:\([^)]*\))?\s+)?struct\s+([A-Z][A-Za-z0-9_]*)\s*\{")
_ENUM_DEF_RE = re.compile(r"\b(?:pub(?:\([^)]*\))?\s+)?enum\s+([A-Z][A-Za-z0-9_]*)\s*\{")
_FIELD_DECL_RE = re.compile(
    r"^(?:pub(?:\([^)]*\))?\s+)?(?:r#)?([a-zA-Z_][a-zA-Z0-9_]*)\s*:\s*(.+)$",
    re.DOTALL,
)
_WHITESPACE_RE = re.compile(r"\s+")
_CMD_SUBCOMMAND_RE = re.compile(r"#\[command\([^]]*\bsubcommand\b")
_CMD_FLATTEN_RE = re.compile(r"#\[command\([^]]*\bflatten\b")
_CMD_NAME_RE = re.compile(r'#\[command\([^]]*\bname\s*=\s*"([^"]+)"')
_CMD_HIDE_RE = re.compile(r"#\[command\([^]]*\bhide\s*=\s*true\b")
_CMD_ALIAS_RE = re.compile(r'#\[command\([^]]*\b(?:visible_)?alias\s*=\s*"([^"]+)"')
_SUBCMD_TYPE_RE = re.compile(r"(?:Option\s*<\s*)?(?:Box\s*<\s*)?([A-Z][A-Za-z0-9_]*)")
_BOX_TYPE_RE = re.compile(r"(?:Box\s*<\s*)?([A-Z][A-Za-z0-9_]*)")
_IDENT_TYPE_RE = re.compile(r"([A-Z][A-Za-z0-9_]*)")
_ARG_ATTR_RE = re.compile(r"#\[arg\((.*?)\)\]", flags=re.DOTALL)
_ARG_LONG_VAL_RE = re.compile(r'\blong\s*=\s*"([^"]+)"')
_ARG_LONG_FLAG_RE = re.compile(r'(?<![a-zA-Z0-9_])long(?![a-zA-Z0-9_="])')
_ARG_ALIAS_RE = re.compile(r'\b(?:visible_)?alias\s*=\s*"([^"]+)"')
_ARG_SHORT_VAL_RE = re.compile(r"\bshort\s*=\s*'([^'])'")
_ARG_SHORT_FLAG_RE = re.compile(r"(?<![a-zA-Z0-9_])short(?![a-zA-Z0-9_='])")
_ARG_BOOL_ACTION_RE = re.compile(r"ArgAction::(?:SetTrue|SetFalse|Count)")
_VARIANT_DECL_RE = re.compile(r"^([A-Z][A-Za-z0-9_]*)\s*(?:\(([^)]*)\)|\{(.*)\})?$", re.DOTALL)

_HEADING_RE = re.compile(r"^(#{2,4})\s+`ord\s+([a-z][a-z0-9-]*)([^`]*)`(.*)$")
_PQVCS_SIGN_HEADING_RE = re.compile(r"^#{2,4}\s+`pqvcs-sign\s+([a-z][a-z0-9-]*)(?:\s|`)")
_FENCE_RE = re.compile(r"^\s*(`{3,}|~{3,})")

_NON_COMMAND_SECOND_TOKENS = frozenset({
    "is", "are", "was", "were", "will", "can", "could", "does", "do", "has", "have",
    "in", "on", "to", "for", "with", "and", "or", "the", "a", "an", "of", "at", "by", "from",
    "binary", "cli", "command", "commands", "verb", "verbs", "workflow", "workflows",
    "repository", "repositories", "repo", "operation", "operations", "output", "outputs",
    "snapshot", "snapshots", "working", "local", "proofs", "receipt", "change", "changes",
    "tree", "graph", "bridge", "colocation", "colocated", "syntax", "never", "exits",
    "writes", "reads", "opens", "takes", "shows", "prints", "returns", "checks", "runs",
    "builds", "ships", "uses", "stores", "records", "tracks", "keeps", "only", "also",
    "not", "no", "all", "each", "any", "new", "old", "now", "still", "may", "must",
    "should", "would", "might", "if", "when", "where", "how", "what", "which", "that",
    "this", "these", "those", "it", "its", "as", "into", "out", "up", "about", "after",
    "before", "during", "without", "under", "over", "between", "through", "across",
})


@dataclass
class _StructSpec:
    flags: dict[str, bool]
    subcommand_enum: str | None
    flattened_structs: list[str]


@dataclass
class CommandFlagsSpec:
    name: str
    hidden: bool
    flags: dict[str, bool]
    subcommands: dict[str, "CommandFlagsSpec"]


def _strip_rust_comments(text: str) -> str:
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.DOTALL)
    text = re.sub(r"//[^\n]*", "", text)
    return text


def _extract_brace_block(text: str, start_brace_idx: int) -> str:
    depth = 0
    for idx in range(start_brace_idx, len(text)):
        ch = text[idx]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return text[start_brace_idx + 1 : idx]
    return ""


def _pascal_to_kebab(name: str) -> str:
    s1 = re.sub(r"(.)([A-Z][a-z]+)", r"\1-\2", name)
    return re.sub(r"([a-z0-9])([A-Z])", r"\1-\2", s1).lower()


def _parse_struct_body(body: str) -> _StructSpec:
    flags: dict[str, bool] = {}
    subcommand_enum: str | None = None
    flattened: list[str] = []
    attrs: list[str] = []
    idx = 0
    n = len(body)
    while idx < n:
        while idx < n and body[idx].isspace():
            idx += 1
        if idx >= n:
            break
        if body.startswith("#[", idx):
            depth = 0
            start = idx
            while idx < n:
                if body[idx] == "[":
                    depth += 1
                elif body[idx] == "]":
                    depth -= 1
                    if depth == 0:
                        idx += 1
                        break
                idx += 1
            attrs.append(body[start:idx])
            continue

        start = idx
        angle = 0
        paren = 0
        while idx < n:
            ch = body[idx]
            if ch == "<":
                angle += 1
            elif ch == ">":
                angle = max(0, angle - 1)
            elif ch == "(":
                paren += 1
            elif ch == ")":
                paren = max(0, paren - 1)
            elif ch == "," and angle == 0 and paren == 0:
                idx += 1
                break
            idx += 1
        field_decl = body[start:idx].strip().rstrip(",").strip()
        attr_blob = "\n".join(attrs)
        attrs = []

        fm = _FIELD_DECL_RE.match(field_decl)
        if not fm:
            continue
        field_name = fm.group(1)
        field_type = _WHITESPACE_RE.sub(" ", fm.group(2).strip())

        if "subcommand" in attr_blob and _CMD_SUBCOMMAND_RE.search(attr_blob):
            tm = _SUBCMD_TYPE_RE.search(field_type)
            if tm:
                subcommand_enum = tm.group(1)
            continue

        if "flatten" in attr_blob and _CMD_FLATTEN_RE.search(attr_blob):
            tm = _IDENT_TYPE_RE.search(field_type)
            if tm:
                flattened.append(tm.group(1))
            continue

        arg_attrs = _ARG_ATTR_RE.findall(attr_blob) if "#[arg(" in attr_blob else []
        combined_arg = ", ".join(arg_attrs)
        longs: set[str] = set()
        shorts: set[str] = set()
        if combined_arg:
            for lm in _ARG_LONG_VAL_RE.finditer(combined_arg):
                longs.add("--" + lm.group(1))
            if _ARG_LONG_FLAG_RE.search(combined_arg):
                longs.add("--" + field_name.replace("_", "-"))
            for am in _ARG_ALIAS_RE.finditer(combined_arg):
                alias = am.group(1)
                longs.add("--" + alias if not alias.startswith("-") else alias)
            for shm in _ARG_SHORT_VAL_RE.finditer(combined_arg):
                shorts.add("-" + shm.group(1))
            if _ARG_SHORT_FLAG_RE.search(combined_arg):
                shorts.add("-" + field_name[0])

        is_bool = bool(
            (combined_arg and _ARG_BOOL_ACTION_RE.search(combined_arg))
            or field_type == "bool"
        )
        takes_value = not is_bool
        for flag in longs | shorts:
            flags[flag] = takes_value

    return _StructSpec(
        flags=flags,
        subcommand_enum=subcommand_enum,
        flattened_structs=flattened,
    )


def extract_dispatch_metadata(
    dispatch_text: str,
) -> tuple[set[str], set[str], dict[str, list[str]]]:
    """Extract (hidden_cmds, group_cmds, aliases) from `cli/dispatch.rs`."""
    stripped = _strip_rust_comments(dispatch_text)
    hidden_cmds: set[str] = set()
    group_cmds: set[str] = set()
    aliases: dict[str, list[str]] = {}

    about_match = re.search(r"\bfn\s+apply_about\b[^{]*\{", stripped)
    if about_match:
        about_body = _extract_brace_block(stripped, about_match.end() - 1)
        for arm in re.split(r"\bSelf::", about_body)[1:]:
            ident_match = re.match(r"([A-Z][A-Za-z0-9_]*)\s*=>", arm)
            if not ident_match:
                continue
            cmd_name = _pascal_to_kebab(ident_match.group(1))
            if ".hide(true)" in arm:
                hidden_cmds.add(cmd_name)
            found_aliases = re.findall(r'\.(?:visible_)?alias\(\s*"([^"]+)"\s*\)', arm)
            if found_aliases:
                aliases[cmd_name] = found_aliases

    group_match = re.search(r"\bfn\s+is_group\b[^{]*\{", stripped)
    if group_match:
        group_body = _extract_brace_block(stripped, group_match.end() - 1)
        for ident in re.findall(r"\bSelf::([A-Z][A-Za-z0-9_]*)\b", group_body):
            group_cmds.add(_pascal_to_kebab(ident))

    return hidden_cmds, group_cmds, aliases


def load_clap_cli_schema(
    entry_files: Sequence[Path],
    source_dirs: Sequence[Path] = (),
    *,
    root_enum: str = "Command",
    cli_struct: str = "Cli",
) -> tuple[dict[str, bool], dict[str, CommandFlagsSpec]]:
    """Parse clap Parser/Args structs and Subcommand enums into (global_flags, commands)."""
    rust_files: list[Path] = []
    seen_paths: set[Path] = set()
    for p in entry_files:
        if p.is_file() and p.resolve() not in seen_paths:
            seen_paths.add(p.resolve())
            rust_files.append(p)
    for d in source_dirs:
        if d.is_dir():
            for rs in sorted(d.rglob("*.rs")):
                if rs.name == "tests.rs" or "/tests/" in rs.as_posix():
                    continue
                if rs.resolve() not in seen_paths:
                    seen_paths.add(rs.resolve())
                    rust_files.append(rs)

    structs: dict[str, list[_StructSpec]] = {}
    enums: dict[str, dict[str, tuple[str | None, bool, bool, _StructSpec | None]]] = {}

    for rs_path in rust_files:
        text = _strip_rust_comments(rs_path.read_text(encoding="utf-8"))
        for sm in _STRUCT_DEF_RE.finditer(text):
            struct_name = sm.group(1)
            body = _extract_brace_block(text, sm.end() - 1)
            structs.setdefault(struct_name, []).append(_parse_struct_body(body))

        for em in _ENUM_DEF_RE.finditer(text):
            enum_name = em.group(1)
            if enum_name in enums:
                continue
            body = _extract_brace_block(text, em.end() - 1)
            variants: dict[str, tuple[str | None, bool, bool, _StructSpec | None]] = {}
            attrs: list[str] = []
            idx = 0
            n = len(body)
            while idx < n:
                while idx < n and body[idx].isspace():
                    idx += 1
                if idx >= n:
                    break
                if body.startswith("#[", idx):
                    depth = 0
                    start = idx
                    while idx < n:
                        if body[idx] == "[":
                            depth += 1
                        elif body[idx] == "]":
                            depth -= 1
                            if depth == 0:
                                idx += 1
                                break
                        idx += 1
                    attrs.append(body[start:idx])
                    continue
                start = idx
                paren = 0
                brace = 0
                while idx < n:
                    ch = body[idx]
                    if ch == "(":
                        paren += 1
                    elif ch == ")":
                        paren = max(0, paren - 1)
                    elif ch == "{":
                        brace += 1
                    elif ch == "}":
                        brace = max(0, brace - 1)
                    elif ch == "," and paren == 0 and brace == 0:
                        idx += 1
                        break
                    idx += 1
                variant_decl = body[start:idx].strip().rstrip(",").strip()
                attr_blob = "\n".join(attrs)
                attrs = []
                vm = _VARIANT_DECL_RE.match(variant_decl)
                if not vm:
                    continue
                ident = vm.group(1)
                tuple_payload = (vm.group(2) or "").strip()
                struct_payload = vm.group(3)
                name_override = _CMD_NAME_RE.search(attr_blob) if attr_blob else None
                cmd_name = name_override.group(1) if name_override else _pascal_to_kebab(ident)
                hidden = bool(attr_blob and _CMD_HIDE_RE.search(attr_blob))
                is_subcmd = bool(attr_blob and _CMD_SUBCOMMAND_RE.search(attr_blob))
                payload_type: str | None = None
                inline_spec: _StructSpec | None = None
                if tuple_payload:
                    pm = _BOX_TYPE_RE.search(tuple_payload)
                    if pm:
                        payload_type = pm.group(1)
                elif struct_payload is not None:
                    inline_spec = _parse_struct_body(struct_payload)
                variants[cmd_name] = (payload_type, is_subcmd, hidden, inline_spec)
                if attr_blob and "alias" in attr_blob:
                    for am in _CMD_ALIAS_RE.finditer(attr_blob):
                        variants[am.group(1)] = (payload_type, is_subcmd, True, inline_spec)
            if variants:
                enums[enum_name] = variants

    def resolve_struct(struct_name: str, seen: set[str] | None = None) -> tuple[dict[str, bool], str | None]:
        visited = set() if seen is None else set(seen)
        if struct_name in visited or struct_name not in structs:
            return {}, None
        visited.add(struct_name)
        merged: dict[str, bool] = {}
        sub_enum: str | None = None
        for spec in structs[struct_name]:
            merged.update(spec.flags)
            if sub_enum is None and spec.subcommand_enum:
                sub_enum = spec.subcommand_enum
            for flat in spec.flattened_structs:
                fflags, fsub = resolve_struct(flat, visited)
                merged.update(fflags)
                if sub_enum is None and fsub:
                    sub_enum = fsub
        return merged, sub_enum

    dispatch_hidden: set[str] = set()
    dispatch_groups: set[str] = set()
    dispatch_aliases: dict[str, list[str]] = {}
    for p in entry_files:
        dispatch_rs = p.parent / "cli" / "dispatch.rs"
        if dispatch_rs.is_file():
            dh, dg, da = extract_dispatch_metadata(dispatch_rs.read_text(encoding="utf-8"))
            dispatch_hidden.update(dh)
            dispatch_groups.update(dg)
            dispatch_aliases.update(da)

    global_flags: dict[str, bool] = {"-h": False, "--help": False, "-V": False, "--version": False}
    if cli_struct in structs:
        cflags, _ = resolve_struct(cli_struct)
        global_flags.update(cflags)
    if cli_struct == "Cli" and "GlobalArgs" in structs:
        gflags, _ = resolve_struct("GlobalArgs")
        global_flags.update(gflags)

    def build_enum(enum_name: str, seen_enums: set[str] | None = None) -> dict[str, CommandFlagsSpec]:
        visited = set() if seen_enums is None else set(seen_enums)
        if enum_name in visited or enum_name not in enums:
            return {}
        visited.add(enum_name)
        out: dict[str, CommandFlagsSpec] = {}
        is_root = enum_name == root_enum
        for cmd_name, (payload_type, is_subcmd, hidden, inline_spec) in enums[enum_name].items():
            eff_hidden = hidden or (is_root and cmd_name in dispatch_hidden)
            eff_subcmd = is_subcmd or (is_root and cmd_name in dispatch_groups)
            if inline_spec is not None:
                flags = dict(inline_spec.flags)
                for flat in inline_spec.flattened_structs:
                    fflags, _ = resolve_struct(flat)
                    flags.update(fflags)
                subs = build_enum(inline_spec.subcommand_enum, visited) if inline_spec.subcommand_enum else {}
                spec = CommandFlagsSpec(cmd_name, eff_hidden, flags, subs)
            elif payload_type is None:
                spec = CommandFlagsSpec(cmd_name, eff_hidden, {}, {})
            elif eff_subcmd and payload_type in enums:
                spec = CommandFlagsSpec(cmd_name, eff_hidden, {}, build_enum(payload_type, visited))
            elif payload_type in structs:
                sflags, ssub = resolve_struct(payload_type)
                subs = build_enum(ssub, visited) if ssub else {}
                spec = CommandFlagsSpec(cmd_name, eff_hidden, sflags, subs)
            else:
                spec = CommandFlagsSpec(cmd_name, eff_hidden, {}, {})
            out[cmd_name] = spec
            if is_root:
                for alias in dispatch_aliases.get(cmd_name, ()):
                    out.setdefault(alias, CommandFlagsSpec(alias, True, spec.flags, spec.subcommands))
        return out

    return global_flags, build_enum(root_enum)


def check_duplicate_guide_headings(
    guides: tuple[Path, ...],
    root: Path,
    commands: dict[str, CommandFlagsSpec],
) -> list[str]:
    """Detect duplicate `ord <cmd>` command headings within or across user guides."""
    seen: dict[tuple[str, str | None, str | None], tuple[str, int, str]] = {}
    errors: list[str] = []

    for guide in guides:
        if not guide.is_file():
            continue
        try:
            rel = guide.resolve().relative_to(root.resolve()).as_posix()
        except ValueError:
            rel = guide.as_posix()
        for lineno, line in enumerate(guide.read_text(encoding="utf-8").splitlines(), start=1):
            m = _HEADING_RE.match(line)
            if not m:
                continue
            cmd = m.group(2)
            inner_rest = m.group(3).strip()
            trailing = m.group(4).strip()
            if trailing.lower().startswith("subcommand"):
                continue

            subcmd: str | None = None
            mode_flag: str | None = None
            first_tok = inner_rest.split()[0] if inner_rest else ""
            spec = commands.get(cmd)
            if first_tok and spec and first_tok in spec.subcommands:
                subcmd = first_tok
            elif first_tok.startswith("--"):
                mode_flag = first_tok

            key = (cmd, subcmd, mode_flag)
            if key in seen:
                prev_rel, prev_line, _ = seen[key]
                label = f"ord {cmd}" + (f" {subcmd}" if subcmd else "") + (f" {mode_flag}" if mode_flag else "")
                errors.append(
                    f"Duplicate command heading `{label}` at {rel}:{lineno} "
                    f"(previously documented at {prev_rel}:{prev_line})."
                )
            else:
                seen[key] = (rel, lineno, line.strip())

    return errors


def _extract_cli_invocations_from_markdown(
    text: str,
    binary: str,
) -> list[tuple[int, str]]:
    """Extract concrete `<binary> ...` invocations from markdown headings, code fences, and inline backticks."""
    invocations: list[tuple[int, str]] = []
    lines = text.splitlines()
    fence_char: str | None = None
    fence_len = 0
    fence_lang = ""
    pending_cmd = ""
    pending_line = 0

    prefix_re = re.compile(rf"^(?:[A-Z_][A-Z0-9_]*=\S+\s+)*(?:\$\s*)?{re.escape(binary)}\s+")

    def emit(line_no: int, raw: str) -> None:
        cleaned = raw.strip()
        cleaned = re.sub(r"^(?:[A-Z_][A-Z0-9_]*=\S+\s+)*", "", cleaned)
        cleaned = re.sub(r"^\$\s*", "", cleaned)
        for seg in re.split(r"\s*(?:&&|;)\s*", cleaned):
            seg = seg.strip()
            if not seg.startswith(binary + " "):
                continue
            seg = seg.rstrip(".,;:)").strip()
            parts = seg.split()
            if len(parts) < 2:
                continue
            second = parts[1]
            if second.startswith(("<", "[", "(", "...")) or second.lower() in _NON_COMMAND_SECOND_TOKENS:
                continue
            invocations.append((line_no, seg))

    for lineno, line in enumerate(lines, start=1):
        fm = _FENCE_RE.match(line)
        if fm:
            marker = fm.group(1)
            if fence_char is None:
                fence_char, fence_len = marker[0], len(marker)
                fence_lang = line[fm.end() :].strip().lower()
                pending_cmd = ""
            elif marker[0] == fence_char and len(marker) >= fence_len and not line[fm.end() :].strip():
                if pending_cmd:
                    emit(pending_line, pending_cmd)
                    pending_cmd = ""
                fence_char, fence_len, fence_lang = None, 0, ""
            continue

        if fence_char is not None:
            if fence_lang in ("", "sh", "bash", "console", "shell", "zsh", "powershell", "ps1"):
                stripped = line.strip()
                if not stripped or stripped.startswith("#"):
                    if pending_cmd:
                        emit(pending_line, pending_cmd)
                        pending_cmd = ""
                    continue
                if pending_cmd:
                    if stripped.endswith("\\"):
                        pending_cmd = pending_cmd + " " + stripped[:-1].strip()
                    else:
                        emit(pending_line, pending_cmd + " " + stripped)
                        pending_cmd = ""
                elif prefix_re.match(stripped):
                    if stripped.endswith("\\"):
                        pending_cmd = stripped[:-1].strip()
                        pending_line = lineno
                    else:
                        emit(lineno, stripped)
            continue

        for bm in re.finditer(r"`([^`\n]+)`", line):
            inner = bm.group(1).strip()
            if prefix_re.match(inner):
                emit(lineno, inner)

    return invocations


def validate_cli_flags_in_invocation(
    command: str,
    binary: str,
    global_flags: dict[str, bool],
    commands: dict[str, CommandFlagsSpec],
) -> str | None:
    """Validate subcommand names and `--flag`/`-f` options in a documented CLI invocation."""
    # Ignore synopsis-style placeholders like `<a | b>` or `[--flag | -f]` when checking concrete flags,
    # while still validating every literal `--flag` / `-f` token!
    if " | " in command or "<" in command or "[" in command or "(" in command:
        return _validate_synopsis_flags(command, binary, global_flags, commands)

    try:
        tokens = shlex.split(command)
    except ValueError:
        tokens = command.split()

    if len(tokens) < 2 or tokens[0] != binary:
        return None
    args = tokens[1:]
    idx = 0
    while idx < len(args) and args[idx].startswith("-"):
        tok = args[idx]
        if tok in ("-h", "--help", "-V", "--version"):
            return None
        fname = tok.split("=", 1)[0]
        if fname not in global_flags:
            return f"unknown global flag `{fname}` in `{command}`"
        if global_flags[fname] and "=" not in tok:
            idx += 2
        else:
            idx += 1

    if idx >= len(args):
        return None
    cmd_name = args[idx]
    if cmd_name not in commands:
        return f"unknown `{binary}` subcommand `{cmd_name}` in `{command}`"
    spec = commands[cmd_name]
    idx += 1

    if spec.subcommands and idx < len(args) and not args[idx].startswith("-"):
        sub_name = args[idx]
        if sub_name in spec.subcommands:
            spec = spec.subcommands[sub_name]
            idx += 1
        elif not spec.flags and re.match(r"^[a-z][a-z0-9-]*$", sub_name):
            return f"unknown `{binary} {cmd_name}` subcommand `{sub_name}` in `{command}`"

    allowed = dict(global_flags)
    allowed.update(spec.flags)
    while idx < len(args):
        tok = args[idx]
        if tok == "--":
            break
        if tok.startswith("--"):
            fname = tok.split("=", 1)[0]
            if fname not in allowed:
                return f"unknown flag `{fname}` for `{binary} {cmd_name}` in `{command}`"
            if allowed[fname] and "=" not in tok:
                idx += 2
            else:
                idx += 1
        elif tok.startswith("-") and len(tok) == 2 and tok[1].isalpha():
            if tok not in allowed:
                return f"unknown short flag `{tok}` for `{binary} {cmd_name}` in `{command}`"
            if allowed[tok]:
                idx += 2
            else:
                idx += 1
        else:
            idx += 1
    return None


def _validate_synopsis_flags(
    command: str,
    binary: str,
    global_flags: dict[str, bool],
    commands: dict[str, CommandFlagsSpec],
) -> str | None:
    """Validate command, subcommand, and all `--long` flags in a synopsis-style command string."""
    parts = command.split()
    if len(parts) < 2 or parts[0] != binary:
        return None
    cmd_name = parts[1].strip("[]()")
    if cmd_name.startswith("-") or cmd_name.startswith("<"):
        return None
    if cmd_name not in commands:
        return f"unknown `{binary}` subcommand `{cmd_name}` in `{command}`"
    spec = commands[cmd_name]

    allowed = dict(global_flags)
    allowed.update(spec.flags)
    if len(parts) >= 3:
        cand_sub = parts[2].strip("[]()")
        if cand_sub in spec.subcommands:
            allowed.update(spec.subcommands[cand_sub].flags)
        elif spec.subcommands:
            # Synopsis covering multiple subcommands (e.g. `ord branch <list | set>`): union subcommand flags.
            for sub_spec in spec.subcommands.values():
                allowed.update(sub_spec.flags)

    before_dd = command.split(" -- ", 1)[0]
    for m in re.finditer(r"(?<![A-Za-z0-9_-])(--[a-z][a-z0-9-]*)", before_dd):
        flag = m.group(1)
        if flag not in allowed:
            return f"unknown flag `{flag}` for `{binary} {cmd_name}` in `{command}`"
    return None


def check_guide_subcommands_and_flags(
    guides: tuple[Path, ...],
    root: Path,
    global_flags: dict[str, bool],
    commands: dict[str, CommandFlagsSpec],
    visible_surface: dict[str, list[str]],
) -> list[str]:
    """Validate visible subcommands and documented flags in user guides."""
    errors: list[str] = []
    # Collect section text per top-level command across guides for subcommand coverage.
    cmd_sections: dict[str, list[str]] = {}

    for guide in guides:
        if not guide.is_file():
            continue
        try:
            rel = guide.resolve().relative_to(root.resolve()).as_posix()
        except ValueError:
            rel = guide.as_posix()
        text = guide.read_text(encoding="utf-8")

        # 1. Track command sections to verify visible subcommands are mentioned.
        current_cmd: str | None = None
        current_level = 0
        for line in text.splitlines():
            hm = re.match(r"^(#{1,6})\s+(.*)$", line)
            if hm:
                level = len(hm.group(1))
                cm = _HEADING_RE.match(line)
                if cm:
                    current_cmd = cm.group(2)
                    current_level = level
                    cmd_sections.setdefault(current_cmd, []).append(line)
                elif current_cmd is not None and level <= current_level:
                    current_cmd = None
                    current_level = 0
                elif current_cmd is not None:
                    cmd_sections[current_cmd].append(line)
            elif current_cmd is not None:
                cmd_sections[current_cmd].append(line)

        # 2. Validate flags and subcommands in documented `ord ...` invocations.
        for lineno, inv in _extract_cli_invocations_from_markdown(text, "ord"):
            err = validate_cli_flags_in_invocation(inv, "ord", global_flags, commands)
            if err:
                errors.append(f"{rel}:{lineno}: {err}")

    for cmd, visible_subs in visible_surface.items():
        if not visible_subs or cmd not in cmd_sections:
            continue
        section_blob = "\n".join(cmd_sections[cmd])
        for sub in visible_subs:
            if not re.search(rf"(?<![a-z0-9-]){re.escape(sub)}(?![a-z0-9-])", section_blob):
                errors.append(
                    f"Visible subcommand `ord {cmd} {sub}` is missing from the `ord {cmd}` user guide documentation."
                )

    return errors


def check_pqvcs_sign_docs(
    sign_src_dir: Path,
    onramp_readme: Path,
    root: Path,
) -> list[str]:
    """Verify `pqvcs-sign` CLI subcommands and documented flags against `docs/onramp/README.md`."""
    errors: list[str] = []
    if not sign_src_dir.exists() or not onramp_readme.is_file():
        return errors

    if sign_src_dir.is_file():
        entry_files: Sequence[Path] = (sign_src_dir,)
        source_dirs: Sequence[Path] = ()
    else:
        cli_mod = sign_src_dir / "cli" / "mod.rs"
        main_rs = sign_src_dir / "main.rs"
        entry_files = tuple(p for p in (cli_mod, main_rs) if p.is_file())
        source_dirs = (sign_src_dir,)

    global_flags, commands = load_clap_cli_schema(entry_files, source_dirs)
    visible_cmds = [name for name, spec in commands.items() if not spec.hidden]

    text = onramp_readme.read_text(encoding="utf-8")
    try:
        rel = onramp_readme.resolve().relative_to(root.resolve()).as_posix()
    except ValueError:
        rel = onramp_readme.as_posix()

    documented_headings: set[str] = set()
    for line in text.splitlines():
        hm = _PQVCS_SIGN_HEADING_RE.match(line)
        if hm:
            documented_headings.add(hm.group(1))

    for cmd in visible_cmds:
        if cmd not in documented_headings:
            errors.append(
                f"Undocumented `pqvcs-sign {cmd}` subcommand in `{rel}`: add a `#### `pqvcs-sign {cmd} ...`` section."
            )

    for lineno, inv in _extract_cli_invocations_from_markdown(text, "pqvcs-sign"):
        err = validate_cli_flags_in_invocation(inv, "pqvcs-sign", global_flags, commands)
        if err:
            errors.append(f"{rel}:{lineno}: {err}")

    return errors


def _parse_action_yaml_section_keys(yaml_text: str, section: str) -> list[str]:
    """Extract top-level key names under `inputs:` or `outputs:` in a GitHub Action manifest."""
    keys: list[str] = []
    in_section = False
    section_re = re.compile(rf"^{re.escape(section)}:\s*(?:#.*)?$")
    key_re = re.compile(r"^  ([A-Za-z0-9_-]+):\s*(?:#.*)?$")
    for line in yaml_text.splitlines():
        if not in_section:
            if section_re.match(line):
                in_section = True
            continue
        if line and not line[0].isspace() and not line.startswith("#"):
            break
        m = key_re.match(line)
        if m:
            keys.append(m.group(1))
    return keys


def _parse_markdown_table_first_col(md_text: str, heading: str) -> list[str]:
    """Extract backticked keys from the first column of the table under `## <heading>`."""
    m = re.search(rf"^##\s+{re.escape(heading)}\s*$(.*?)(?=^##\s+|\Z)", md_text, re.MULTILINE | re.DOTALL)
    if not m:
        return []
    return re.findall(r"^\|\s*`([A-Za-z0-9_-]+)`\s*\|", m.group(1), re.MULTILINE)


def check_action_manifests_against_readmes(
    action_readmes: Sequence[Path],
    root: Path,
) -> list[str]:
    """Verify every `actions/*/action.yml` input and output matches `actions/*/README.md`."""
    errors: list[str] = []
    for readme_path in action_readmes:
        if not readme_path.is_file():
            continue
        action_yml = readme_path.parent / "action.yml"
        if not action_yml.is_file():
            alt = readme_path.parent / "action.yaml"
            if alt.is_file():
                action_yml = alt
            else:
                continue

        try:
            rel_readme = readme_path.resolve().relative_to(root.resolve()).as_posix()
            rel_yml = action_yml.resolve().relative_to(root.resolve()).as_posix()
        except ValueError:
            rel_readme = readme_path.as_posix()
            rel_yml = action_yml.as_posix()

        yml_text = action_yml.read_text(encoding="utf-8")
        md_text = readme_path.read_text(encoding="utf-8")

        for section, heading in (("inputs", "Inputs"), ("outputs", "Outputs")):
            yml_keys = _parse_action_yaml_section_keys(yml_text, section)
            md_keys = _parse_markdown_table_first_col(md_text, heading)
            for key in yml_keys:
                if key not in md_keys:
                    errors.append(
                        f"Action {section[:-1]} `{key}` from `{rel_yml}` is missing from `## {heading}` in `{rel_readme}`."
                    )
            for key in md_keys:
                if key not in yml_keys:
                    errors.append(
                        f"`{rel_readme}` `## {heading}` lists unknown or removed {section[:-1]} `{key}` not present in `{rel_yml}`."
                    )

    return errors


def check_extra_cli_docs(
    extra_docs: Sequence[Path],
    root: Path,
    global_flags: dict[str, bool],
    commands: dict[str, CommandFlagsSpec],
) -> list[str]:
    """Validate `ord ...` invocations in operational docs such as AGENTS.md and deploy/appliance/README.md."""
    errors: list[str] = []
    for doc_path in extra_docs:
        if not doc_path.is_file():
            continue
        try:
            rel = doc_path.resolve().relative_to(root.resolve()).as_posix()
        except ValueError:
            rel = doc_path.as_posix()
        text = doc_path.read_text(encoding="utf-8")
        for lineno, inv in _extract_cli_invocations_from_markdown(text, "ord"):
            err = validate_cli_flags_in_invocation(inv, "ord", global_flags, commands)
            if err:
                errors.append(f"{rel}:{lineno}: {err}")
    return errors


ACTION_TABLE_ROW_RE = re.compile(r"^\|\s*`([a-z][a-z0-9-]*)`\s*\|", re.MULTILINE)
YAML_SECTION_RE = re.compile(r"^([A-Za-z0-9_-]+):\s*(?:#.*)?$")
YAML_ITEM_RE = re.compile(r"^  ([A-Za-z0-9_-]+):\s*(?:#.*)?$")
ACTION_PARITY_NAMES: tuple[str, ...] = ("sign", "verify-proof")


def extract_markdown_section_by_heading(
    text: str, heading_re: re.Pattern[str], level: int
) -> str | None:
    match = heading_re.search(text)
    if not match:
        return None
    after = text[match.end() :]
    stop_re = re.compile(rf"^#{{1,{level}}}\s+", re.MULTILINE)
    stop = stop_re.search(after)
    return after[: stop.start()] if stop else after


def extract_action_yaml_io(action_yml_text: str) -> tuple[list[str], list[str]]:
    """Extract top-level input and output names from a GitHub Action action.yml."""
    inputs: list[str] = []
    outputs: list[str] = []
    section: str | None = None
    for line in action_yml_text.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        top_match = YAML_SECTION_RE.match(line)
        if top_match:
            key = top_match.group(1)
            section = key if key in ("inputs", "outputs") else None
            continue
        if section is not None:
            item_match = YAML_ITEM_RE.match(line)
            if item_match:
                target = inputs if section == "inputs" else outputs
                target.append(item_match.group(1))
    return inputs, outputs


def extract_action_readme_io(readme_text: str) -> tuple[list[str], list[str]]:
    """Extract documented input and output names from an Action README.md."""
    inputs_section = extract_markdown_section_by_heading(
        readme_text, re.compile(r"^##\s+Inputs\s*$", re.MULTILINE), level=2
    ) or ""
    outputs_section = extract_markdown_section_by_heading(
        readme_text, re.compile(r"^##\s+Outputs\s*$", re.MULTILINE), level=2
    ) or ""
    return (
        ACTION_TABLE_ROW_RE.findall(inputs_section),
        ACTION_TABLE_ROW_RE.findall(outputs_section),
    )
