#!/usr/bin/env python3
"""Extended CLI, `pqvcs-sign`, and GitHub Action documentation parity checks.

Imported by `scripts/check-cli-docs-coverage.py` (stdlib-only, zero external deps).
"""

from __future__ import annotations

import os
import re
import shlex
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

try:
    from scripts.clap_manual_parser import (
        expand_entry_files as _expand_entry_files, extract_brace_block as _extract_brace_block,
        extract_manual_trait_impls as _extract_manual_trait_impls,
        parse_augment_args_fields as _parse_augment_args_fields,
        parse_augment_subcommands_variants as _parse_augment_subcommands_variants,
        strip_rust_comments as _strip_rust_comments,
    )
except ModuleNotFoundError:
    from clap_manual_parser import (  # type: ignore[import-not-found,no-redef]
        expand_entry_files as _expand_entry_files, extract_brace_block as _extract_brace_block,
        extract_manual_trait_impls as _extract_manual_trait_impls,
        parse_augment_args_fields as _parse_augment_args_fields,
        parse_augment_subcommands_variants as _parse_augment_subcommands_variants,
        strip_rust_comments as _strip_rust_comments,
    )

_CLAP_FILE_MARKERS: tuple[str, ...] = ("clap", "Parser", "Args", "Subcommand", "#[arg(", "#[command(", "#[derive(")
_RUST_DECL_CACHE: dict[tuple[str, int, int, bool], tuple[list[tuple[str, str]], list[tuple[str, str]], list[tuple[str, str]], list[tuple[str, str]], bool]] = {}

_STRUCT_DEF_RE = re.compile(r"struct\s+([A-Z][A-Za-z0-9_]*)\s*\{")
_ENUM_DEF_RE = re.compile(r"enum\s+([A-Z][A-Za-z0-9_]*)\s*\{")
_FIELD_DECL_RE = re.compile(
    r"^(?:pub(?:\([^)]*\))?\s+)?(?:r#)?([a-zA-Z_][a-zA-Z0-9_]*)\s*:\s*(.+)$",
    re.DOTALL,
)
_WHITESPACE_RE = re.compile(r"\s+")
_CMD_SUBCOMMAND_RE = re.compile(r"#\[command\([^]]*\bsubcommand\b")
_CMD_FLATTEN_RE = re.compile(r"#\[command\([^]]*\bflatten\b")
_CMD_NAME_RE = re.compile(r'#\[command\([^]]*\bname\s*=\s*"([^"]+)"')
_CMD_HIDE_RE = re.compile(
    r'#\[(?:command|cfg_attr\([^]]*not\s*\(\s*feature\s*=\s*"hosted-client"\s*\)[^]]*,\s*command)\([^]]*\bhide\s*=\s*true\b'
)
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

_NON_COMMAND_SECOND_TOKENS = frozenset(
    "is are was were will can could does do has have in on to for with and or the a an of at by from "
    "binary cli command commands verb verbs workflow workflows repository repositories repo operation "
    "operations output outputs snapshot snapshots working local proofs receipt change changes tree graph "
    "bridge colocation colocated syntax never exits writes reads opens takes shows prints returns checks "
    "runs builds ships uses stores records tracks keeps only also not no all each any new old now still "
    "may must should would might if when where how what which that this these those it its as into out up "
    "about after before during without under over between through across".split()
)


@dataclass
class _StructSpec:
    flags: dict[str, bool]
    subcommand_enum: str | None
    flattened_structs: list[str]
    primary_longs: list[str]
    primary_shorts: list[str]


@dataclass
class CommandFlagsSpec:
    name: str
    hidden: bool
    flags: dict[str, bool]
    subcommands: dict[str, "CommandFlagsSpec"]
    is_alias: bool = False
    primary_longs: tuple[str, ...] = ()
    primary_shorts: tuple[str, ...] = ()


def _pascal_to_kebab(name: str) -> str:
    s1 = re.sub(r"(.)([A-Z][a-z]+)", r"\1-\2", name)
    return re.sub(r"([a-z0-9])([A-Z])", r"\1-\2", s1).lower()


def _parse_struct_body(body: str) -> _StructSpec:
    if "#[" not in body:
        return _StructSpec({}, None, [], [], [])
    flags: dict[str, bool] = {}
    subcommand_enum: str | None = None
    flattened: list[str] = []
    primary_longs: list[str] = []
    primary_shorts: list[str] = []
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
            first_long = _ARG_LONG_VAL_RE.search(combined_arg)
            if first_long:
                pflag = "--" + first_long.group(1)
                if pflag not in primary_longs:
                    primary_longs.append(pflag)
            elif _ARG_LONG_FLAG_RE.search(combined_arg):
                pflag = "--" + field_name.replace("_", "-")
                if pflag not in primary_longs:
                    primary_longs.append(pflag)
            first_short = _ARG_SHORT_VAL_RE.search(combined_arg)
            if first_short:
                psflag = "-" + first_short.group(1)
                if psflag not in primary_shorts:
                    primary_shorts.append(psflag)
            elif _ARG_SHORT_FLAG_RE.search(combined_arg):
                psflag = "-" + field_name[0]
                if psflag not in primary_shorts:
                    primary_shorts.append(psflag)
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

    return _StructSpec(flags, subcommand_enum, flattened, primary_longs, primary_shorts)


def _scan_rust_file_decls(
    fpath: str, require_clap: bool
) -> tuple[list[tuple[str, str]], list[tuple[str, str]], list[tuple[str, str]], list[tuple[str, str]], bool]:
    """Return (structs, enums, args_impls, subcommand_impls, skipped_non_clap) for a Rust file."""
    st = os.stat(fpath)
    key = (fpath, st.st_mtime_ns, st.st_size, require_clap)
    cached = _RUST_DECL_CACHE.get(key)
    if cached is not None:
        return cached
    with open(fpath, encoding="utf-8") as fh:
        raw_text = fh.read()
    if "struct " not in raw_text and "enum " not in raw_text and "impl " not in raw_text:
        res: tuple[list[tuple[str, str]], list[tuple[str, str]], list[tuple[str, str]], list[tuple[str, str]], bool] = ([], [], [], [], False)
        _RUST_DECL_CACHE[key] = res
        return res
    if require_clap and not any(m in raw_text for m in _CLAP_FILE_MARKERS):
        res = ([], [], [], [], True)
        _RUST_DECL_CACHE[key] = res
        return res
    text = _strip_rust_comments(raw_text)
    structs = [(sm.group(1), _extract_brace_block(text, sm.end() - 1)) for sm in _STRUCT_DEF_RE.finditer(text) if not (sm.start() > 0 and (text[sm.start() - 1].isalnum() or text[sm.start() - 1] == "_"))]
    enums = [(em.group(1), _extract_brace_block(text, em.end() - 1)) for em in _ENUM_DEF_RE.finditer(text) if not (em.start() > 0 and (text[em.start() - 1].isalnum() or text[em.start() - 1] == "_"))]
    args_impls, subcommand_impls = _extract_manual_trait_impls(text)
    res = (structs, enums, args_impls, subcommand_impls, False)
    _RUST_DECL_CACHE[key] = res
    return res


def load_clap_cli_schema_details(
    entry_files: Sequence[Path],
    source_dirs: Sequence[Path] = (),
    *,
    root_enum: str = "Command",
    cli_struct: str = "Cli",
    global_primary_structs: Sequence[str] = ("GlobalArgs", "Cli"),
) -> tuple[dict[str, bool], dict[str, CommandFlagsSpec], list[str], list[str]]:
    """Parse clap Parser/Args structs and Subcommand enums into (global_flags, commands, global_primary_longs, global_primary_shorts)."""
    rust_files = _expand_entry_files(tuple(entry_files))
    seen_paths: set[str] = {p for p, _ in rust_files}
    for d in source_dirs:
        if d.is_dir():
            d_real = os.path.realpath(os.fspath(d))
            dir_files: list[str] = []
            for dirpath, dirnames, filenames in os.walk(d_real):
                dirnames[:] = [dn for dn in dirnames if dn != "tests"]
                for fname in filenames:
                    if fname.endswith(".rs") and fname != "tests.rs":
                        dir_files.append(os.path.join(dirpath, fname))
            dir_files.sort()
            for fpath in dir_files:
                if fpath not in seen_paths:
                    seen_paths.add(fpath)
                    rust_files.append((fpath, True))

    raw_structs: dict[str, list[str]] = {}
    raw_enums: dict[str, str] = {}
    raw_args_impls: dict[str, list[str]] = {}
    raw_subcommand_impls: dict[str, str] = {}
    skipped_files: list[str] = []

    def _merge_decls(
        structs: list[tuple[str, str]],
        enums: list[tuple[str, str]],
        args_impls: list[tuple[str, str]],
        subcommand_impls: list[tuple[str, str]],
    ) -> None:
        for sname, sbody in structs:
            raw_structs.setdefault(sname, []).append(sbody)
        for ename, ebody in enums:
            if ename not in raw_enums:
                raw_enums[ename] = ebody
        for sname, abody in args_impls:
            raw_args_impls.setdefault(sname, []).append(abody)
        for ename, sbody in subcommand_impls:
            if ename not in raw_subcommand_impls:
                raw_subcommand_impls[ename] = sbody

    for fpath, require_clap in rust_files:
        structs, enums, args_impls, subcommand_impls, skipped = _scan_rust_file_decls(
            fpath, require_clap
        )
        if skipped:
            skipped_files.append(fpath)
        elif structs or enums or args_impls or subcommand_impls:
            _merge_decls(structs, enums, args_impls, subcommand_impls)

    def _ensure_fallback_scanned() -> None:
        if not skipped_files:
            return
        pending = list(skipped_files)
        skipped_files.clear()
        for fpath in pending:
            structs, enums, args_impls, subcommand_impls, _ = _scan_rust_file_decls(fpath, False)
            if structs or enums or args_impls or subcommand_impls:
                _merge_decls(structs, enums, args_impls, subcommand_impls)

    parsed_structs: dict[str, list[_StructSpec]] = {}
    parsed_enums: dict[str, dict[str, tuple[str | None, bool, bool, _StructSpec | None, bool]]] = {}

    def get_struct_specs(struct_name: str) -> list[_StructSpec]:
        cached = parsed_structs.get(struct_name)
        if cached is not None:
            return cached
        specs: list[_StructSpec] = []
        for body in raw_structs.get(struct_name, ()):
            specs.append(_parse_struct_body(body))
        for body in raw_args_impls.get(struct_name, ()):
            specs.append(_StructSpec(*_parse_augment_args_fields(body)))
        parsed_structs[struct_name] = specs
        return specs

    def get_enum_variants(enum_name: str) -> dict[str, tuple[str | None, bool, bool, _StructSpec | None, bool]]:
        cached = parsed_enums.get(enum_name)
        if cached is not None:
            return cached
        impl_body = raw_subcommand_impls.get(enum_name)
        if impl_body is not None:
            variants = _parse_augment_subcommands_variants(impl_body, _StructSpec)  # type: ignore[assignment]
            parsed_enums[enum_name] = variants
            return variants
        body = raw_enums.get(enum_name)
        if body is None:
            return {}
        variants: dict[str, tuple[str | None, bool, bool, _StructSpec | None, bool]] = {}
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
            variants[cmd_name] = (payload_type, is_subcmd, hidden, inline_spec, False)
            if attr_blob and "alias" in attr_blob:
                for am in _CMD_ALIAS_RE.finditer(attr_blob):
                    variants[am.group(1)] = (payload_type, is_subcmd, True, inline_spec, True)
        parsed_enums[enum_name] = variants
        return variants

    def resolve_struct(struct_name: str, seen: set[str] | None = None) -> tuple[dict[str, bool], str | None]:
        visited = set() if seen is None else set(seen)
        if struct_name in visited:
            return {}, None
        if struct_name not in raw_structs and struct_name not in raw_args_impls and skipped_files:
            _ensure_fallback_scanned()
        if struct_name not in raw_structs and struct_name not in raw_args_impls:
            return {}, None
        visited.add(struct_name)
        merged: dict[str, bool] = {}
        sub_enum: str | None = None
        for spec in get_struct_specs(struct_name):
            merged.update(spec.flags)
            if sub_enum is None and spec.subcommand_enum:
                sub_enum = spec.subcommand_enum
            for flat in spec.flattened_structs:
                fflags, fsub = resolve_struct(flat, visited)
                merged.update(fflags)
                if sub_enum is None and fsub:
                    sub_enum = fsub
        return merged, sub_enum

    def direct_struct_primary_flags(struct_name: str) -> tuple[tuple[str, ...], tuple[str, ...]]:
        longs: list[str] = []
        shorts: list[str] = []
        for spec in get_struct_specs(struct_name):
            for f in spec.primary_longs:
                if f not in longs:
                    longs.append(f)
            for f in spec.primary_shorts:
                if f not in shorts:
                    shorts.append(f)
        return tuple(longs), tuple(shorts)

    global_flags: dict[str, bool] = {"-h": False, "--help": False, "-V": False, "--version": False}
    if cli_struct in raw_structs or cli_struct in raw_args_impls:
        cflags, _ = resolve_struct(cli_struct)
        global_flags.update(cflags)

    global_primary_longs: list[str] = []
    global_primary_shorts: list[str] = []
    for sname in global_primary_structs:
        plongs, pshorts = direct_struct_primary_flags(sname)
        for f in plongs:
            if f not in global_primary_longs:
                global_primary_longs.append(f)
        for f in pshorts:
            if f not in global_primary_shorts:
                global_primary_shorts.append(f)

    def build_enum(enum_name: str, seen_enums: set[str] | None = None) -> dict[str, CommandFlagsSpec]:
        visited = set() if seen_enums is None else set(seen_enums)
        if enum_name in visited:
            return {}
        if enum_name not in raw_enums and enum_name not in raw_subcommand_impls and skipped_files:
            _ensure_fallback_scanned()
        if enum_name not in raw_enums and enum_name not in raw_subcommand_impls:
            return {}
        visited.add(enum_name)
        out: dict[str, CommandFlagsSpec] = {}
        for cmd_name, (payload_type, is_subcmd, hidden, inline_spec, is_alias) in get_enum_variants(enum_name).items():
            if inline_spec is not None:
                flags = dict(inline_spec.flags)
                for flat in inline_spec.flattened_structs:
                    fflags, _ = resolve_struct(flat)
                    flags.update(fflags)
                subs = build_enum(inline_spec.subcommand_enum, visited) if inline_spec.subcommand_enum else {}
                out[cmd_name] = CommandFlagsSpec(cmd_name, hidden, flags, subs, is_alias=is_alias, primary_longs=tuple(inline_spec.primary_longs), primary_shorts=tuple(inline_spec.primary_shorts))
            elif payload_type is None:
                out[cmd_name] = CommandFlagsSpec(cmd_name, hidden, {}, {}, is_alias=is_alias)
            elif is_subcmd and (payload_type in raw_enums or payload_type in raw_subcommand_impls or (skipped_files and (_ensure_fallback_scanned() or payload_type in raw_enums or payload_type in raw_subcommand_impls))):
                out[cmd_name] = CommandFlagsSpec(cmd_name, hidden, {}, build_enum(payload_type, visited), is_alias=is_alias)
            elif payload_type in raw_structs or payload_type in raw_args_impls or (skipped_files and (_ensure_fallback_scanned() or payload_type in raw_structs or payload_type in raw_args_impls)):
                sflags, ssub = resolve_struct(payload_type)
                subs = build_enum(ssub, visited) if ssub else {}
                plongs, pshorts = direct_struct_primary_flags(payload_type)
                out[cmd_name] = CommandFlagsSpec(cmd_name, hidden, sflags, subs, is_alias=is_alias, primary_longs=plongs, primary_shorts=pshorts)
            else:
                out[cmd_name] = CommandFlagsSpec(cmd_name, hidden, {}, {}, is_alias=is_alias)
        return out

    return global_flags, build_enum(root_enum), global_primary_longs, global_primary_shorts


def build_sign_surface(
    commands: dict[str, CommandFlagsSpec],
    global_longs: list[str],
    global_shorts: list[str],
) -> tuple[list[str], list[str], dict[str, tuple[list[str], list[str]]]]:
    """Build the (global_longs, global_shorts, cmd -> (longs, shorts)) tuple from parsed clap specs."""
    cmd_flags: dict[str, tuple[list[str], list[str]]] = {}
    for cname, cspec in commands.items():
        if cspec.hidden or cspec.is_alias:
            continue
        cmd_flags[cname] = (list(cspec.primary_longs), list(cspec.primary_shorts))
        for sname, sspec in cspec.subcommands.items():
            if sspec.hidden or sspec.is_alias:
                continue
            cmd_flags[f"{cname} {sname}"] = (list(sspec.primary_longs), list(sspec.primary_shorts))
    return global_longs, global_shorts, cmd_flags


def load_clap_cli_schema(
    entry_files: Sequence[Path],
    source_dirs: Sequence[Path] = (),
    *,
    root_enum: str = "Command",
    cli_struct: str = "Cli",
) -> tuple[dict[str, bool], dict[str, CommandFlagsSpec]]:
    """Parse clap Parser/Args structs and Subcommand enums into (global_flags, commands)."""
    global_flags, commands, _, _ = load_clap_cli_schema_details(
        entry_files, source_dirs, root_enum=root_enum, cli_struct=cli_struct
    )
    return global_flags, commands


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

    while spec.subcommands and idx < len(args) and not args[idx].startswith("-"):
        sub_name = args[idx]
        if sub_name in spec.subcommands:
            spec = spec.subcommands[sub_name]
            idx += 1
        elif not spec.flags and re.match(r"^[a-z][a-z0-9-]*$", sub_name):
            return f"unknown `{binary} {cmd_name}` subcommand `{sub_name}` in `{command}`"
        else:
            break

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
    cur_spec = spec
    allowed.update(cur_spec.flags)
    part_idx = 2
    while part_idx < len(parts) and cur_spec.subcommands:
        cand_sub = parts[part_idx].strip("[]()")
        is_alt_group = (
            parts[part_idx].startswith(("[", "<", "("))
            and part_idx + 1 < len(parts)
            and parts[part_idx + 1] == "|"
        )
        if not is_alt_group and cand_sub in cur_spec.subcommands:
            cur_spec = cur_spec.subcommands[cand_sub]
            allowed.update(cur_spec.flags)
            part_idx += 1
        else:
            # Synopsis covering multiple subcommands (e.g. `ord branch <list | set>`): union subcommand flags.
            stack = list(cur_spec.subcommands.values())
            while stack:
                sub_spec = stack.pop()
                allowed.update(sub_spec.flags)
                stack.extend(sub_spec.subcommands.values())
            break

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

    errors.extend(check_reverse_primary_flags(cmd_sections, commands))
    errors.extend(check_command_section_standalone_flags(guides, root, global_flags, commands))
    return errors

def check_pqvcs_sign_docs(
    sign_src_dir: Path,
    onramp_readme: Path,
    root: Path,
    *,
    sign_schema: tuple[dict[str, bool], dict[str, CommandFlagsSpec]] | None = None,
) -> list[str]:
    """Verify `pqvcs-sign` CLI subcommands and documented flags against `docs/onramp/README.md`."""
    errors: list[str] = []
    if not sign_src_dir.exists() or not onramp_readme.is_file():
        return errors

    if sign_schema is not None:
        global_flags, commands = sign_schema
    else:
        if sign_src_dir.is_file():
            entry_files: Sequence[Path] = (sign_src_dir,)
            source_dirs: Sequence[Path] = ()
        else:
            entry_files = tuple(p for p in (sign_src_dir / "cli" / "mod.rs", sign_src_dir / "lib.rs", sign_src_dir / "main.rs") if p.is_file())
            source_dirs = (sign_src_dir,)
        global_flags, commands = load_clap_cli_schema(entry_files, source_dirs)
    visible_cmds = [name for name, spec in commands.items() if not spec.hidden and not spec.is_alias]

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


try:
    from scripts.cli_docs_drift import ACTION_PARITY_NAMES, ACTION_TABLE_ROW_RE, REVERSE_FLAG_PARITY_COMMANDS, YAML_ITEM_RE, YAML_SECTION_RE, check_agent_exit_status_subcommands, check_agent_scope_violation_modes, check_command_section_standalone_flags, check_config_and_pref_keys_parity, check_guide_detail_parity, check_json_exclusions_parity, check_reverse_primary_flags, check_revsets_help_paths, extract_action_readme_io, extract_action_yaml_io, extract_markdown_section_by_heading
except ModuleNotFoundError:
    from cli_docs_drift import ACTION_PARITY_NAMES, ACTION_TABLE_ROW_RE, REVERSE_FLAG_PARITY_COMMANDS, YAML_ITEM_RE, YAML_SECTION_RE, check_agent_exit_status_subcommands, check_agent_scope_violation_modes, check_command_section_standalone_flags, check_config_and_pref_keys_parity, check_guide_detail_parity, check_json_exclusions_parity, check_reverse_primary_flags, check_revsets_help_paths, extract_action_readme_io, extract_action_yaml_io, extract_markdown_section_by_heading  # type: ignore[import-not-found,no-redef]
