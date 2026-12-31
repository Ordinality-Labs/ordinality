#!/usr/bin/env python3
"""Rust clap CLI schema parser for `ord` commands (`crates/pqvcs-cli*`)."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
import re

try:
    from scripts.clap_manual_parser import (
        extract_brace_block,
        extract_manual_trait_impls,
        iter_method_call_args,
        sibling_cli_args_path,
        strip_rust_comments,
    )
except ModuleNotFoundError:
    from clap_manual_parser import (  # type: ignore[import-not-found,no-redef]
        extract_brace_block,
        extract_manual_trait_impls,
        iter_method_call_args,
        sibling_cli_args_path,
        strip_rust_comments,
    )

REPO_ROOT = Path(__file__).resolve().parent.parent
CLI_RS = REPO_ROOT / "crates" / "pqvcs-cli" / "src" / "cli.rs"
CLI_COMMAND_DIRS: tuple[Path, ...] = (
    REPO_ROOT / "crates" / "pqvcs-cli" / "src" / "commands",
    REPO_ROOT / "crates" / "pqvcs-cli-agent" / "src" / "commands",
    REPO_ROOT / "crates" / "pqvcs-cli-engine" / "src" / "commands",
    REPO_ROOT / "crates" / "pqvcs-cli-hosted" / "src",
    REPO_ROOT / "crates" / "pqvcs-cli-inspect" / "src" / "commands",
    REPO_ROOT / "crates" / "pqvcs-cli-mutate" / "src" / "commands",
    REPO_ROOT / "crates" / "pqvcs-cli-proof" / "src" / "commands",
    REPO_ROOT / "crates" / "pqvcs-cli-rehearse" / "src" / "commands",
    REPO_ROOT / "crates" / "pqvcs-cli-runtime" / "src" / "commands",
)


@dataclass
class _StructSpec:
    flags: dict[str, bool]
    has_positional: bool
    positional_requires: str | None
    subcommand_enum: str | None
    flattened_structs: list[str]
    required_flags: tuple[frozenset[str], ...] = ()
    requires_positional: bool = False


@dataclass
class CommandSpec:
    name: str
    flags: dict[str, bool]
    has_positional: bool
    positional_requires: str | None
    subcommands: dict[str, CommandSpec]
    required_flags: tuple[frozenset[str], ...] = ()
    requires_positional: bool = False
    hidden: bool = False


_STRUCT_DEF_RE = re.compile(r"\b(?:pub(?:\([^)]*\))?\s+)?struct\s+([A-Z][A-Za-z0-9_]*)\s*\{")
_ENUM_DEF_RE = re.compile(r"\b(?:pub(?:\([^)]*\))?\s+)?enum\s+([A-Z][A-Za-z0-9_]*)\s*\{")
_FIELD_DECL_RE = re.compile(
    r"^(?:pub(?:\([^)]*\))?\s+)?(?:r#)?([a-zA-Z_][a-zA-Z0-9_]*)\s*:\s*(.+)$",
    re.DOTALL,
)
_WHITESPACE_RE = re.compile(r"\s+")
_CMD_SUBCOMMAND_RE = re.compile(r"#\[command\([^)]*\bsubcommand\b")
_CMD_FLATTEN_RE = re.compile(r"#\[command\([^)]*\bflatten\b")
_CMD_HIDE_RE = re.compile(r"#\[command\([^)]*\bhide\s*=\s*true\b")
_CMD_NAME_RE = re.compile(r'#\[command\([^)]*\bname\s*=\s*"([^"]+)"')
_CMD_ALIAS_RE = re.compile(r'#\[command\([^)]*\b(?:visible_)?alias\s*=\s*"([^"]+)"')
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
_ARG_REQUIRES_RE = re.compile(r'\brequires\s*=\s*"([^"]+)"')
_ARG_DEFAULT_RE = re.compile(r"\bdefault_value(?:s)?(?:_os)?(?:_t)?\b")
_ARG_COND_REQ_RE = re.compile(r"\brequired_(?:unless|if)_")
_ARG_REQUIRED_TRUE_RE = re.compile(r"\brequired\s*=\s*true\b")
_ARG_REQUIRED_FALSE_RE = re.compile(r"\brequired\s*=\s*false\b")
_VARIANT_DECL_RE = re.compile(r"^([A-Z][A-Za-z0-9_]*)\s*(?:\(([^)]*)\)|\{(.*)\})?$", re.DOTALL)
_AUGMENT_FLATTEN_RE = re.compile(
    r"(?:<\s*(?:[a-zA-Z0-9_]+::)*([A-Z][A-Za-z0-9_]*)\s+as\s+(?:clap::)?Args\s*>|"
    r"(?:[a-zA-Z0-9_]+::)*([A-Z][A-Za-z0-9_]*))\s*::\s*augment_args\s*\("
)
_AUGMENT_SUBCMD_DELEGATE_RE = re.compile(
    r"(?:<\s*(?:[a-zA-Z0-9_]+::)*([A-Z][A-Za-z0-9_]*)\s+as\s+(?:clap::)?Subcommand\s*>|"
    r"(?:[a-zA-Z0-9_]+::)*([A-Z][A-Za-z0-9_]*))\s*::\s*augment_subcommands\s*\("
)
_MANUAL_BOOL_CTOR_RE = re.compile(r"^(?:[a-zA-Z0-9_]+::)*(?:flag|count)\s*\(")
_MANUAL_LONG_RE = re.compile(r'\.long\s*\(\s*"([^"]+)"\s*\)')
_MANUAL_SHORT_RE = re.compile(r"\.short\s*\(\s*'([^'])'\s*\)")
_MANUAL_ALIAS_RE = re.compile(r'\.(?:visible_)?alias\s*\(\s*"([^"]+)"\s*\)')
_MANUAL_SHORT_ALIAS_RE = re.compile(r"\.(?:visible_)?short_alias\s*\(\s*'([^'])'\s*\)")
_MANUAL_CMD_NEW_RE = re.compile(r'(?:clap::)?Command::new\s*\(\s*"([^"]+)"\s*\)')
_MANUAL_HIDE_TRUE_RE = re.compile(r"\.hide\s*\(\s*true\s*\)")
_MANUAL_REQUIRED_TRUE_RE = re.compile(r"\.required\s*\(\s*true\s*\)")
_MANUAL_REQUIRED_FALSE_RE = re.compile(r"\.required\s*\(\s*false\s*\)")
_MANUAL_DEFAULT_RE = re.compile(r"\.default_value(?:s)?(?:_os)?\s*\(")
_MANUAL_COND_REQ_RE = re.compile(r"\.required_(?:unless|if)_")
_MANUAL_REQUIRES_RE = re.compile(r'\.requires\s*\(\s*"([^"]+)"\s*\)')
_BARE_IDENT_RE = re.compile(r"^[a-zA-Z_][a-zA-Z0-9_]*$")


def _parse_manual_augment_args(body: str) -> _StructSpec:
    flags: dict[str, bool] = {}
    has_positional = False
    positional_requires: str | None = None
    subcommand_enum: str | None = None
    flattened: list[str] = []
    required_flags: list[frozenset[str]] = []
    requires_positional = False

    for m in _AUGMENT_FLATTEN_RE.finditer(body):
        target = m.group(1) or m.group(2)
        if target and target != "Self" and target not in flattened:
            flattened.append(target)

    for m in _AUGMENT_SUBCMD_DELEGATE_RE.finditer(body):
        target = m.group(1) or m.group(2)
        if target and target != "Self" and subcommand_enum is None:
            subcommand_enum = target

    for _, _, arg_expr in iter_method_call_args(body, "arg"):
        stripped_expr = arg_expr.lstrip()
        is_bool_action = bool(
            _MANUAL_BOOL_CTOR_RE.match(stripped_expr)
            or _ARG_BOOL_ACTION_RE.search(stripped_expr)
        )
        takes_value = not is_bool_action
        longs: set[str] = set()
        shorts: set[str] = set()

        for lm in _MANUAL_LONG_RE.finditer(stripped_expr):
            longs.add("--" + lm.group(1))
        for am in _MANUAL_ALIAS_RE.finditer(stripped_expr):
            alias = am.group(1)
            longs.add("--" + alias if not alias.startswith("-") else alias)
        for shm in _MANUAL_SHORT_RE.finditer(stripped_expr):
            shorts.add("-" + shm.group(1))
        for sham in _MANUAL_SHORT_ALIAS_RE.finditer(stripped_expr):
            shorts.add("-" + sham.group(1))

        is_req = (
            bool(_MANUAL_REQUIRED_TRUE_RE.search(stripped_expr))
            and not _MANUAL_DEFAULT_RE.search(stripped_expr)
            and not _MANUAL_COND_REQ_RE.search(stripped_expr)
            and not _MANUAL_REQUIRED_FALSE_RE.search(stripped_expr)
        )

        if longs or shorts:
            flag_group = longs | shorts
            for flag in flag_group:
                flags[flag] = takes_value
            if is_req:
                required_flags.append(frozenset(flag_group))
        else:
            has_positional = True
            if is_req:
                requires_positional = True
            req_match = _MANUAL_REQUIRES_RE.search(stripped_expr)
            if req_match:
                positional_requires = "--" + req_match.group(1).replace("_", "-")

    return _StructSpec(
        flags=flags,
        has_positional=has_positional,
        positional_requires=positional_requires,
        subcommand_enum=subcommand_enum,
        flattened_structs=flattened,
        required_flags=tuple(required_flags),
        requires_positional=requires_positional,
    )


def _collect_manual_clap_impls(
    text: str,
    manual_structs: dict[str, _StructSpec],
    manual_enums: dict[str, dict[str, tuple[str | None, bool, bool]]],
) -> None:
    args_impls, subcommand_impls = extract_manual_trait_impls(text)
    for struct_name, fn_body in args_impls:
        manual_structs[struct_name] = _parse_manual_augment_args(fn_body)

    for enum_name, fn_body in subcommand_impls:
        mvariants: dict[str, tuple[str | None, bool, bool]] = {}
        prev_end = 0
        for call_start, call_end, sub_expr in iter_method_call_args(fn_body, "subcommand"):
            chunk = sub_expr
            if _BARE_IDENT_RE.match(sub_expr.strip()):
                chunk = fn_body[prev_end:call_start]
            prev_end = call_end

            nm = _MANUAL_CMD_NEW_RE.search(chunk)
            if not nm:
                continue
            cmd_name = nm.group(1)
            is_hidden = bool(_MANUAL_HIDE_TRUE_RE.search(chunk)) and (
                'not(feature = "hosted-client")' not in chunk
            )

            payload_type: str | None = None
            is_subcmd = False
            sub_m = _AUGMENT_SUBCMD_DELEGATE_RE.search(chunk)
            args_m = _AUGMENT_FLATTEN_RE.search(chunk)
            if sub_m:
                payload_type = sub_m.group(1) or sub_m.group(2)
                is_subcmd = True
            elif args_m:
                payload_type = args_m.group(1) or args_m.group(2)
            elif ".arg(" in chunk:
                payload_type = f"{enum_name}::{cmd_name}"
                manual_structs[payload_type] = _parse_manual_augment_args(chunk)

            mvariants[cmd_name] = (payload_type, is_subcmd, is_hidden)
            if "alias(" in chunk:
                for am in _MANUAL_ALIAS_RE.finditer(chunk):
                    mvariants[am.group(1)] = (payload_type, is_subcmd, is_hidden)
        if mvariants:
            manual_enums[enum_name] = mvariants


def pascal_to_kebab(name: str) -> str:
    s1 = re.sub(r"(.)([A-Z][a-z]+)", r"\1-\2", name)
    return re.sub(r"([a-z0-9])([A-Z])", r"\1-\2", s1).lower()


def parse_rust_structs_and_enums(
    cli_rs: Path,
    commands_dir: Path | Sequence[Path],
) -> tuple[dict[str, _StructSpec], dict[str, dict[str, tuple[str | None, bool, bool]]]]:
    """Parse clap Parser/Args structs and Subcommand enums from the CLI crates."""
    dirs = (commands_dir,) if isinstance(commands_dir, Path) else tuple(commands_dir)
    rust_files = [cli_rs]
    sib = sibling_cli_args_path(cli_rs)
    if sib is not None:
        rust_files.append(sib)
    for directory in dirs:
        if directory.is_dir():
            rust_files.extend(sorted(directory.rglob("*.rs")))
    structs: dict[str, _StructSpec] = {}
    enums: dict[str, dict[str, tuple[str | None, bool, bool]]] = {}
    manual_structs: dict[str, _StructSpec] = {}
    manual_enums: dict[str, dict[str, tuple[str | None, bool, bool]]] = {}

    for rs_path in rust_files:
        if not rs_path.exists():
            continue
        text = strip_rust_comments(rs_path.read_text(encoding="utf-8"))

        def parse_struct(struct_name: str, body: str) -> None:
            flags: dict[str, bool] = {}
            has_positional = False
            positional_requires: str | None = None
            subcommand_enum: str | None = None
            flattened: list[str] = []
            required_flags: list[frozenset[str]] = []
            requires_positional = False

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

                is_bool_action = bool(
                    (combined_arg and _ARG_BOOL_ACTION_RE.search(combined_arg))
                    or field_type == "bool"
                )
                takes_value = not is_bool_action
                is_opt_type = is_bool_action or field_type.startswith(
                    ("Option<", "Option <", "Vec<", "Vec <")
                )
                is_req = (
                    (not is_opt_type or bool(combined_arg and _ARG_REQUIRED_TRUE_RE.search(combined_arg)))
                    and not (combined_arg and _ARG_DEFAULT_RE.search(combined_arg))
                    and not (combined_arg and _ARG_COND_REQ_RE.search(combined_arg))
                    and not (combined_arg and _ARG_REQUIRED_FALSE_RE.search(combined_arg))
                )

                if longs or shorts:
                    flag_group = longs | shorts
                    for flag in flag_group:
                        flags[flag] = takes_value
                    if is_req:
                        required_flags.append(frozenset(flag_group))
                else:
                    has_positional = True
                    if is_req:
                        requires_positional = True
                    if combined_arg:
                        req_match = _ARG_REQUIRES_RE.search(combined_arg)
                        if req_match:
                            positional_requires = "--" + req_match.group(1).replace("_", "-")

            structs[struct_name] = _StructSpec(
                flags=flags,
                has_positional=has_positional,
                positional_requires=positional_requires,
                subcommand_enum=subcommand_enum,
                flattened_structs=flattened,
                required_flags=tuple(required_flags),
                requires_positional=requires_positional,
            )

        for sm in _STRUCT_DEF_RE.finditer(text):
            parse_struct(sm.group(1), extract_brace_block(text, sm.end() - 1))

        for em in _ENUM_DEF_RE.finditer(text):
            enum_name = em.group(1)
            body = extract_brace_block(text, em.end() - 1)
            variants: dict[str, tuple[str | None, bool, bool]] = {}

            attrs = []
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
                variant_ident = vm.group(1)
                payload_raw = (vm.group(2) or "").strip()

                name_override = _CMD_NAME_RE.search(attr_blob) if attr_blob else None
                cmd_name = name_override.group(1) if name_override else pascal_to_kebab(variant_ident)
                is_subcmd = bool(attr_blob and _CMD_SUBCOMMAND_RE.search(attr_blob))
                is_hidden = bool(attr_blob and _CMD_HIDE_RE.search(attr_blob))

                payload_type: str | None = None
                if vm.group(3) is not None:
                    payload_type = f"{enum_name}::{variant_ident}"
                    parse_struct(payload_type, vm.group(3))
                elif payload_raw:
                    pm = _BOX_TYPE_RE.search(payload_raw)
                    if pm:
                        payload_type = pm.group(1)

                variants[cmd_name] = (payload_type, is_subcmd, is_hidden)
                if attr_blob and "alias" in attr_blob:
                    for am in _CMD_ALIAS_RE.finditer(attr_blob):
                        variants[am.group(1)] = (payload_type, is_subcmd, is_hidden)

            if variants:
                enums[enum_name] = variants

        _collect_manual_clap_impls(text, manual_structs, manual_enums)

    structs.update(manual_structs)
    enums.update(manual_enums)
    return structs, enums


@lru_cache(maxsize=None)
def _load_ord_cli_schema_cached(
    cli_rs: Path,
    commands_dirs: tuple[Path, ...],
) -> tuple[dict[str, bool], dict[str, CommandSpec]]:
    structs, enums = parse_rust_structs_and_enums(cli_rs, commands_dirs)

    def resolve_struct(
        struct_name: str, seen: set[str] | None = None
    ) -> tuple[dict[str, bool], bool, str | None, str | None, tuple[frozenset[str], ...], bool]:
        visited = set() if seen is None else set(seen)
        if struct_name in visited or struct_name not in structs:
            return {}, False, None, None, (), False
        visited.add(struct_name)
        spec = structs[struct_name]
        merged_flags = dict(spec.flags)
        has_pos = spec.has_positional
        pos_req = spec.positional_requires
        sub_enum = spec.subcommand_enum
        req_flags = list(spec.required_flags)
        req_pos = spec.requires_positional
        for flat in spec.flattened_structs:
            fflags, fpos, fpos_req, fsub, freq_flags, freq_pos = resolve_struct(flat, visited)
            merged_flags.update(fflags)
            has_pos = has_pos or fpos
            if pos_req is None:
                pos_req = fpos_req
            if sub_enum is None:
                sub_enum = fsub
            req_flags.extend(freq_flags)
            req_pos = req_pos or freq_pos
        return merged_flags, has_pos, pos_req, sub_enum, tuple(req_flags), req_pos

    global_flags: dict[str, bool] = {"-h": False, "--help": False, "-V": False, "--version": False}
    if "Cli" in structs:
        cli_flags, _, _, _, _, _ = resolve_struct("Cli")
        global_flags.update(cli_flags)

    def build_enum_commands(enum_name: str, seen_enums: set[str] | None = None) -> dict[str, CommandSpec]:
        visited = set() if seen_enums is None else set(seen_enums)
        if enum_name in visited or enum_name not in enums:
            return {}
        visited.add(enum_name)
        result: dict[str, CommandSpec] = {}
        for cmd_name, (payload_type, is_subcmd, is_hidden) in enums[enum_name].items():
            if payload_type is None:
                result[cmd_name] = CommandSpec(
                    name=cmd_name, flags={}, has_positional=False, positional_requires=None,
                    subcommands={}, hidden=is_hidden,
                )
            elif is_subcmd and payload_type in enums:
                result[cmd_name] = CommandSpec(
                    name=cmd_name, flags={}, has_positional=False, positional_requires=None,
                    subcommands=build_enum_commands(payload_type, visited), hidden=is_hidden,
                )
            elif payload_type in structs:
                sflags, spos, spos_req, ssub, sreq_flags, sreq_pos = resolve_struct(payload_type)
                subcmds = build_enum_commands(ssub, visited) if ssub else {}
                result[cmd_name] = CommandSpec(
                    name=cmd_name, flags=sflags, has_positional=spos, positional_requires=spos_req,
                    subcommands=subcmds, required_flags=sreq_flags, requires_positional=sreq_pos,
                    hidden=is_hidden,
                )
            else:
                result[cmd_name] = CommandSpec(
                    name=cmd_name, flags={}, has_positional=True, positional_requires=None,
                    subcommands={}, hidden=is_hidden,
                )
        return result

    return global_flags, build_enum_commands("Command")


def load_ord_cli_schema(
    cli_rs: Path = CLI_RS,
    commands_dir: Path | Sequence[Path] = CLI_COMMAND_DIRS,
) -> tuple[dict[str, bool], dict[str, CommandSpec]]:
    if not cli_rs.exists():
        raise FileNotFoundError(f"CLI definition not found: {cli_rs}")
    raw_dirs = (commands_dir,) if isinstance(commands_dir, Path) else tuple(commands_dir)
    resolved_dirs = tuple(directory.resolve() for directory in raw_dirs)
    return _load_ord_cli_schema_cached(cli_rs.resolve(), resolved_dirs)
