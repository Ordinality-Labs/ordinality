#!/usr/bin/env python3
"""Manual `clap::Args` and `clap::Subcommand` trait parser for `scripts/cli_docs_parity.py`."""

from __future__ import annotations

import os
import re
from pathlib import Path

_BLOCK_COMMENT_RE = re.compile(r"/\*.*?\*/", flags=re.DOTALL)
_LINE_COMMENT_OR_STRING_RE = re.compile(r'("(?:\\[\s\S]|[^"\\])*(?:"|$))|//[^\n]*')
_BRACE_RE = re.compile(r"[{}]")

_IMPL_ARGS_RE = re.compile(r"\bimpl\s+(?:clap::)?(?:Clap)?Args\s+for\s+([A-Z][A-Za-z0-9_]*)\s*\{")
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
_BARE_IDENT_RE = re.compile(r"^[a-zA-Z_][a-zA-Z0-9_]*$")


def strip_rust_comments(text: str) -> str:
    if "/*" in text:
        text = _BLOCK_COMMENT_RE.sub("", text)
    if "//" in text:
        text = _LINE_COMMENT_OR_STRING_RE.sub(r"\1", text)
    return text


def extract_brace_block(text: str, start_brace_idx: int) -> str:
    depth = 0
    for match in _BRACE_RE.finditer(text, start_brace_idx):
        if match.group(0) == "{":
            depth += 1
        else:
            depth -= 1
            if depth == 0:
                return text[start_brace_idx + 1 : match.start()]
    return ""


def sibling_cli_args_path(entry_file: Path) -> Path | None:
    candidate = (
        entry_file.parent / "cli_args.rs"
        if entry_file.name == "mod.rs"
        else entry_file.parent / entry_file.stem / "cli_args.rs"
    )
    return candidate if candidate.is_file() else None


def extract_manual_trait_impls(
    text: str,
) -> tuple[list[tuple[str, str]], list[tuple[str, str]]]:
    args_impls: list[tuple[str, str]] = []
    subcommand_impls: list[tuple[str, str]] = []
    if "augment_args" in text:
        for im in _IMPL_ARGS_RE.finditer(text):
            impl_body = extract_brace_block(text, im.end() - 1)
            fn_m = _AUGMENT_ARGS_FN_RE.search(impl_body)
            if fn_m:
                args_impls.append((im.group(1), extract_brace_block(impl_body, fn_m.end() - 1)))
    if "augment_subcommands" in text:
        for im in _IMPL_SUBCMD_RE.finditer(text):
            impl_body = extract_brace_block(text, im.end() - 1)
            fn_m = _AUGMENT_SUBCMDS_FN_RE.search(impl_body)
            if fn_m:
                subcommand_impls.append(
                    (im.group(1), extract_brace_block(impl_body, fn_m.end() - 1))
                )
    return args_impls, subcommand_impls


def _extract_balanced_parens(text: str, open_paren_idx: int) -> tuple[str, int]:
    """Return (inner_text, index_after_close_paren) for balanced `(...)`, skipping string/char literals."""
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


def iter_method_call_args(text: str, method_name: str) -> list[tuple[int, int, str]]:
    """Return list of (match_start, call_end, inner_arg_expr) for `.method_name(...)` outside string literals."""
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


def parse_augment_args_fields(
    body: str,
) -> tuple[dict[str, bool], str | None, list[str], list[str], list[str]]:
    flags: dict[str, bool] = {}
    subcommand_enum: str | None = None
    flattened: list[str] = []
    primary_longs: list[str] = []
    primary_shorts: list[str] = []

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
        is_bool = bool(
            _MANUAL_BOOL_CTOR_RE.match(stripped_expr)
            or _ARG_BOOL_ACTION_RE.search(stripped_expr)
        )
        takes_value = not is_bool
        longs: set[str] = set()
        shorts: set[str] = set()

        first_long = _MANUAL_LONG_RE.search(stripped_expr)
        if first_long:
            pflag = "--" + first_long.group(1)
            if pflag not in primary_longs:
                primary_longs.append(pflag)
        for lm in _MANUAL_LONG_RE.finditer(stripped_expr):
            longs.add("--" + lm.group(1))
        for am in _MANUAL_ALIAS_RE.finditer(stripped_expr):
            alias = am.group(1)
            longs.add("--" + alias if not alias.startswith("-") else alias)

        first_short = _MANUAL_SHORT_RE.search(stripped_expr)
        if first_short:
            psflag = "-" + first_short.group(1)
            if psflag not in primary_shorts:
                primary_shorts.append(psflag)
        for shm in _MANUAL_SHORT_RE.finditer(stripped_expr):
            shorts.add("-" + shm.group(1))
        for sham in _MANUAL_SHORT_ALIAS_RE.finditer(stripped_expr):
            shorts.add("-" + sham.group(1))

        for flag in longs | shorts:
            flags[flag] = takes_value

    return flags, subcommand_enum, flattened, primary_longs, primary_shorts


def extract_manual_args_long_flags(
    text: str,
    struct_name: str = "Args",
    *,
    include_hidden: bool = False,
) -> list[str]:
    """Extract primary `--long` flags from manual `impl [clap::][Clap]Args for <struct_name>`."""
    stripped = strip_rust_comments(text)
    args_impls, _ = extract_manual_trait_impls(stripped)
    flags: list[str] = []
    for impl_type, body in args_impls:
        if impl_type != struct_name:
            continue
        for _, _, arg_expr in iter_method_call_args(body, "arg"):
            if not include_hidden and _MANUAL_HIDE_TRUE_RE.search(arg_expr):
                continue
            long_m = _MANUAL_LONG_RE.search(arg_expr)
            if long_m:
                flag = f"--{long_m.group(1)}"
                if flag not in flags:
                    flags.append(flag)
    return flags


def parse_augment_subcommands_variants(
    body: str,
    make_struct_spec,
) -> dict[str, tuple[str | None, bool, bool, object | None, bool]]:
    variants: dict[str, tuple[str | None, bool, bool, object | None, bool]] = {}
    prev_end = 0
    for call_start, call_end, sub_expr in iter_method_call_args(body, "subcommand"):
        chunk = sub_expr
        if _BARE_IDENT_RE.match(sub_expr.strip()):
            chunk = body[prev_end:call_start]
        prev_end = call_end

        nm = _MANUAL_CMD_NEW_RE.search(chunk)
        if not nm:
            continue
        cmd_name = nm.group(1)
        hidden = bool(_MANUAL_HIDE_TRUE_RE.search(chunk))

        payload_type: str | None = None
        is_subcmd = False
        inline_spec = None

        sub_m = _AUGMENT_SUBCMD_DELEGATE_RE.search(chunk)
        args_m = _AUGMENT_FLATTEN_RE.search(chunk)
        if sub_m:
            payload_type = sub_m.group(1) or sub_m.group(2)
            is_subcmd = True
        elif args_m:
            payload_type = args_m.group(1) or args_m.group(2)
        elif ".arg(" in chunk:
            inline_spec = make_struct_spec(*parse_augment_args_fields(chunk))

        variants[cmd_name] = (payload_type, is_subcmd, hidden, inline_spec, False)
        if "alias(" in chunk:
            for am in _MANUAL_ALIAS_RE.finditer(chunk):
                variants[am.group(1)] = (payload_type, is_subcmd, True, inline_spec, True)
    return variants


def expand_entry_files(entry_files: list[Path] | tuple[Path, ...]) -> list[tuple[str, bool]]:
    rust_files: list[tuple[str, bool]] = []
    seen_paths: set[str] = set()
    for p in entry_files:
        if not p.is_file():
            continue
        resolved = os.path.realpath(os.fspath(p))
        if resolved not in seen_paths:
            seen_paths.add(resolved)
            rust_files.append((resolved, False))
        sib = sibling_cli_args_path(p)
        if sib is not None:
            resolved_sib = os.path.realpath(os.fspath(sib))
            if resolved_sib not in seen_paths:
                seen_paths.add(resolved_sib)
                rust_files.append((resolved_sib, False))
    return rust_files
