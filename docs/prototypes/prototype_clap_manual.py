#!/usr/bin/env python3
"""Manual `clap::Args` and `clap::Subcommand` trait parser for `prototype_content_audit.py`."""

from __future__ import annotations

import re
from pathlib import Path

_LINE_COMMENT_OR_STRING_RE = re.compile(r'("(?:\\[\s\S]|[^"\\])*(?:"|$))|//[^\n]*')
_IMPL_ARGS_RE = re.compile(r"\bimpl\s+(?:clap::)?Args\s+for\s+([A-Z][A-Za-z0-9_]*)\s*\{")
_IMPL_SUBCMD_RE = re.compile(r"\bimpl\s+(?:clap::)?Subcommand\s+for\s+([A-Z][A-Za-z0-9_]*)\s*\{")
_AUGMENT_ARGS_FN_RE = re.compile(r"\bfn\s+augment_args\s*\([^)]*\)[^{]*\{")
_AUGMENT_SUBCMDS_FN_RE = re.compile(r"\bfn\s+augment_subcommands\s*\([^)]*\)[^{]*\{")
_AUGMENT_FLATTEN_RE = re.compile(
    r"(?:<\s*(?:[a-zA-Z0-9_]+::)*([A-Z][A-Za-z0-9_]*)\s+as\s+(?:clap::)?Args\s*>|"
    r"(?:[a-zA-Z0-9_]+::)*([A-Z][A-Za-z0-9_]*))\s*::\s*augment_args\s*\("
)
_AUGMENT_SUBCMD_DELEGATE_RE = re.compile(
    r"(?:<\s*(?:[a-zA-Z0-9_]+::)*([A-Z][A-Za-z0-9_]*)\s+as\s+(?:clap::)?Subcommand\s*>|"
    r"(?:[a-zA-Z0-9_]+::)*([A-Z][A-Za-z0-9_]*))\s*::\s*augment_subcommands\s*\("
)
_MANUAL_BOOL_CTOR_RE = re.compile(r"^(?:[a-zA-Z0-9_]+::)*(?:flag|count)\s*\(")
_ARG_BOOL_ACTION_RE = re.compile(r"ArgAction::(?:SetTrue|SetFalse|Count)")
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


def strip_rust_comments(text: str) -> str:
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.DOTALL)
    if "//" in text:
        text = _LINE_COMMENT_OR_STRING_RE.sub(r"\1", text)
    return text


def extract_brace_block(text: str, start_brace_idx: int) -> str:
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


def sibling_cli_args_path(cli_rs: Path) -> Path | None:
    candidate = (
        cli_rs.parent / "cli_args.rs"
        if cli_rs.name == "mod.rs"
        else cli_rs.parent / cli_rs.stem / "cli_args.rs"
    )
    return candidate if candidate.is_file() else None


def _extract_balanced_parens(text: str, open_paren_idx: int) -> tuple[str, int]:
    n = len(text)
    depth = 0
    i = open_paren_idx
    while i < n:
        ch = text[i]
        if ch == '"':
            i += 1
            while i < n:
                if text[i] == "\\":
                    i += 2
                    continue
                if text[i] == '"':
                    i += 1
                    break
                i += 1
            continue
        if ch == "'" and i + 2 < n:
            if text[i + 1] == "\\" and i + 3 < n and text[i + 3] == "'":
                i += 4
                continue
            if text[i + 1] != "'" and text[i + 2] == "'":
                i += 3
                continue
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return text[open_paren_idx + 1 : i], i + 1
        i += 1
    return "", n


def _iter_method_call_args(text: str, method_name: str) -> list[tuple[int, int, str]]:
    needle = f".{method_name}("
    results: list[tuple[int, int, str]] = []
    n = len(text)
    i = 0
    while i < n:
        ch = text[i]
        if ch == '"':
            i += 1
            while i < n:
                if text[i] == "\\":
                    i += 2
                    continue
                if text[i] == '"':
                    i += 1
                    break
                i += 1
            continue
        if text.startswith(needle, i):
            open_paren = i + len(needle) - 1
            inner, end_idx = _extract_balanced_parens(text, open_paren)
            results.append((i, end_idx, inner))
            i = end_idx
            continue
        i += 1
    return results


def _parse_augment_args_fields(
    body: str,
) -> tuple[dict[str, bool], bool, str | None, str | None, list[str], tuple[frozenset[str], ...], bool]:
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

    for _, _, arg_expr in _iter_method_call_args(body, "arg"):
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

    return (
        flags,
        has_positional,
        positional_requires,
        subcommand_enum,
        flattened,
        tuple(required_flags),
        requires_positional,
    )


def collect_manual_clap_impls(
    text: str,
    make_struct_spec,
    manual_structs: dict[str, object],
    manual_enums: dict[str, dict[str, tuple[str | None, bool, bool]]],
) -> None:
    """Extract manual `impl clap::Args` and `impl clap::Subcommand` definitions from stripped Rust source."""
    if "augment_args" in text:
        for im in _IMPL_ARGS_RE.finditer(text):
            impl_body = extract_brace_block(text, im.end() - 1)
            fn_m = _AUGMENT_ARGS_FN_RE.search(impl_body)
            if fn_m:
                fn_body = extract_brace_block(impl_body, fn_m.end() - 1)
                manual_structs[im.group(1)] = make_struct_spec(*_parse_augment_args_fields(fn_body))

    if "augment_subcommands" in text:
        for im in _IMPL_SUBCMD_RE.finditer(text):
            enum_name = im.group(1)
            impl_body = extract_brace_block(text, im.end() - 1)
            fn_m = _AUGMENT_SUBCMDS_FN_RE.search(impl_body)
            if not fn_m:
                continue
            fn_body = extract_brace_block(impl_body, fn_m.end() - 1)
            mvariants: dict[str, tuple[str | None, bool, bool]] = {}
            prev_end = 0
            for call_start, call_end, sub_expr in _iter_method_call_args(fn_body, "subcommand"):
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
                    manual_structs[payload_type] = make_struct_spec(
                        *_parse_augment_args_fields(chunk)
                    )

                mvariants[cmd_name] = (payload_type, is_subcmd, is_hidden)
                if "alias(" in chunk:
                    for am in _MANUAL_ALIAS_RE.finditer(chunk):
                        mvariants[am.group(1)] = (payload_type, is_subcmd, is_hidden)
            if mvariants:
                manual_enums[enum_name] = mvariants
