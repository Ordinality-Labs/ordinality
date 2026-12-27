"""Extract top-level command metadata from `crates/pqvcs-cli/src/cli/dispatch.rs`."""

from __future__ import annotations

import re
from collections.abc import Callable, Sequence
from pathlib import Path


def extract_dispatch_metadata(
    dispatch_text: str,
    strip_rust_comments: Callable[[str], str],
    extract_brace_block: Callable[[str, int], str],
    pascal_to_kebab: Callable[[str], str],
) -> tuple[set[str], set[str], dict[str, list[str]]]:
    """Extract (hidden_cmds, group_cmds, aliases) from `cli/dispatch.rs`."""
    stripped = strip_rust_comments(dispatch_text)
    hidden_cmds: set[str] = set()
    group_cmds: set[str] = set()
    aliases: dict[str, list[str]] = {}

    about_match = re.search(r"\bfn\s+apply_about\b[^{]*\{", stripped)
    if about_match:
        about_body = extract_brace_block(stripped, about_match.end() - 1)
        for arm in re.split(r"\bSelf::", about_body)[1:]:
            ident_match = re.match(r"([A-Z][A-Za-z0-9_]*)\s*=>", arm)
            if not ident_match:
                continue
            cmd_name = pascal_to_kebab(ident_match.group(1))
            if ".hide(true)" in arm:
                hidden_cmds.add(cmd_name)
            found_aliases = re.findall(r'\.(?:visible_)?alias\(\s*"([^"]+)"\s*\)', arm)
            if found_aliases:
                aliases[cmd_name] = found_aliases

    aliases_match = re.search(r"\bfn\s+visible_aliases\b[^{]*\{", stripped)
    if aliases_match:
        aliases_body = extract_brace_block(stripped, aliases_match.end() - 1)
        for arm in re.split(r"\bSelf::", aliases_body)[1:]:
            ident_match = re.match(r"([A-Z][A-Za-z0-9_]*)\s*=>", arm)
            if not ident_match:
                continue
            found_aliases = re.findall(r'"([^"]+)"', arm)
            if found_aliases:
                aliases[pascal_to_kebab(ident_match.group(1))] = found_aliases

    hidden_match = re.search(r"\bfn\s+is_hidden\b[^{]*\{", stripped)
    if hidden_match:
        hidden_body = extract_brace_block(stripped, hidden_match.end() - 1)
        for ident in re.findall(r"\bSelf::([A-Z][A-Za-z0-9_]*)\b", hidden_body):
            hidden_cmds.add(pascal_to_kebab(ident))

    group_match = re.search(r"\bfn\s+is_group\b[^{]*\{", stripped)
    if group_match:
        group_body = extract_brace_block(stripped, group_match.end() - 1)
        for ident in re.findall(r"\bSelf::([A-Z][A-Za-z0-9_]*)\b", group_body):
            group_cmds.add(pascal_to_kebab(ident))

    return hidden_cmds, group_cmds, aliases


def load_dispatch_metadata(
    entry_files: Sequence[Path],
    strip_rust_comments: Callable[[str], str],
    extract_brace_block: Callable[[str, int], str],
    pascal_to_kebab: Callable[[str], str],
) -> tuple[set[str], set[str], dict[str, list[str]]]:
    """Load merged dispatch metadata for any sibling `cli/dispatch.rs` next to `entry_files`."""
    hidden: set[str] = set()
    groups: set[str] = set()
    aliases: dict[str, list[str]] = {}
    for entry in entry_files:
        dispatch_rs = entry.parent / "cli" / "dispatch.rs"
        if dispatch_rs.is_file():
            dh, dg, da = extract_dispatch_metadata(
                dispatch_rs.read_text(encoding="utf-8"),
                strip_rust_comments,
                extract_brace_block,
                pascal_to_kebab,
            )
            hidden.update(dh)
            groups.update(dg)
            aliases.update(da)
    return hidden, groups, aliases
