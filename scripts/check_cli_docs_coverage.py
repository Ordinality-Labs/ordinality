#!/usr/bin/env python3
"""Verify that:
1. Every top-level `ord` Command variant in `crates/pqvcs-cli/src/cli.rs` has a
   command-reference section in the public user guides,
2. `README.md` links to `docs/reference/cli-commands.md`, every public user
   guide, and every public GitHub Action README (`actions/*/README.md`), and
3. `docs/reference/cli-commands.md`'s `## Command reference` section matches
   100% of visible (non-hidden) top-level `ord` commands, their count, and
   their visible subcommands.

Usage:
    python3 scripts/check-cli-docs-coverage.py
"""

from __future__ import annotations

import re
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import NamedTuple

try:
    from scripts.cli_docs_drift import check_docs_readme_command_count, check_readme_command_count_and_visibility, plan_cli_docs_scope, resolve_and_check_ord_tui_cli_flags
    from scripts.cli_docs_guide_checks import check_release_archive_prefixes_in_readme, check_sidecar_readme_links
    from scripts.cli_docs_parity import (
        ACTION_PARITY_NAMES, ACTION_TABLE_ROW_RE, YAML_ITEM_RE, YAML_SECTION_RE,
        build_sign_surface, check_action_manifests_against_readmes, check_duplicate_guide_headings,
        check_extra_cli_docs, check_guide_detail_parity, check_guide_subcommands_and_flags,
        check_pqvcs_sign_docs, extract_action_readme_io, extract_action_yaml_io,
        extract_markdown_section_by_heading as _extract_markdown_section_by_heading,
        load_clap_cli_schema, load_clap_cli_schema_details,
    )
except ModuleNotFoundError:
    from cli_docs_drift import check_docs_readme_command_count, check_readme_command_count_and_visibility, plan_cli_docs_scope, resolve_and_check_ord_tui_cli_flags  # type: ignore[import-not-found,no-redef]
    from cli_docs_guide_checks import check_release_archive_prefixes_in_readme, check_sidecar_readme_links  # type: ignore[import-not-found,no-redef]
    from cli_docs_parity import (  # type: ignore[import-not-found,no-redef]
        ACTION_PARITY_NAMES, ACTION_TABLE_ROW_RE, YAML_ITEM_RE, YAML_SECTION_RE,
        build_sign_surface, check_action_manifests_against_readmes, check_duplicate_guide_headings,
        check_extra_cli_docs, check_guide_detail_parity, check_guide_subcommands_and_flags,
        check_pqvcs_sign_docs, extract_action_readme_io, extract_action_yaml_io,
        extract_markdown_section_by_heading as _extract_markdown_section_by_heading,
        load_clap_cli_schema, load_clap_cli_schema_details,
    )

ROOT = Path(__file__).resolve().parents[1]
CLI_MAIN = ROOT / "crates" / "pqvcs-cli" / "src" / "cli.rs"
CLI_COMMANDS_DIR = ROOT / "crates" / "pqvcs-cli" / "src" / "commands"
PQVCS_SIGN_SRC_DIR = ROOT / "crates" / "pqvcs-sign-cli-schema" / "src"
ONRAMP_README = ROOT / "docs" / "onramp" / "README.md"
EXTRA_CLI_DOCS: tuple[Path, ...] = tuple(
    ROOT / p for p in (
        "AGENTS.md", "deploy/appliance/README.md", "deploy/helm/ordinality-appliance/README.md",
        "editors/vscode/README.md", "editors/neovim/README.md"))
README = ROOT / "README.md"
CLI_COMMANDS_REF = ROOT / "docs" / "reference" / "cli-commands.md"
USER_GUIDES: tuple[Path, ...] = (
    ROOT / "docs" / "m2" / "README.md",
    ROOT / "docs" / "m3" / "README.md",
    ROOT / "docs" / "guides" / "agent-workflows.md",
    ROOT / "docs" / "guides" / "integration-and-conflicts.md",
    ROOT / "docs" / "guides" / "proofs-and-hosted.md",
)

# Matches Markdown headings like:
#   ### `ord status`
#   ### `ord git <colocate | sync | mapping>`
#   ## `ord rebase ...`
COMMAND_HEADING_RE = re.compile(
    r"^#{2,4}\s+`ord\s+([a-z][a-z0-9-]*)(?:\s|`)[^\n]*$",
    re.MULTILINE,
)

# Matches #[command(..., name = "custom-name", ...)]
COMMAND_NAME_ATTR_RE = re.compile(r'#\[command\([^]]*\bname\s*=\s*"([^"]+)"')
# Matches #[command(..., hide = true, ...)] and default-build
# #[cfg_attr(not(feature = "hosted-client"), command(hide = true))]
COMMAND_HIDE_ATTR_RE = re.compile(
    r'#\[(?:command|cfg_attr\([^]]*not\s*\(\s*feature\s*=\s*"hosted-client"\s*\)[^]]*,\s*command)\([^]]*\bhide\s*=\s*true\b'
)
# Matches #[command(..., subcommand, ...)]
COMMAND_SUBCOMMAND_ATTR_RE = re.compile(r"#\[command\([^]]*\bsubcommand\b")

# Matches the `## Command reference` section heading in README.md.
README_COMMAND_REF_HEADING_RE = re.compile(
    r"^##\s+Command reference\s*$",
    re.MULTILINE,
)
# Matches the next level-2 Markdown heading after `## Command reference`.
README_NEXT_H2_RE = re.compile(r"^##\s+", re.MULTILINE)
# Matches a stated command count in the `## Command reference` intro paragraph
# (e.g. "The `ord` CLI ships 37 local commands...").
README_COMMAND_COUNT_RE = re.compile(
    r"\b(\d+)\s+(?:local\s+|top-level\s+|built-in\s+|shipped\s+)?commands\b",
    re.IGNORECASE,
)
# Matches a Markdown table row whose first column contains a backticked `ord <cmd>`
# (tolerating extra whitespace and optional arguments inside the backticks) and captures
# the description column.
README_TABLE_ROW_RE = re.compile(
    r"^\|\s*`ord\s+([a-z][a-z0-9-]*)(?:\s+[^`]*)?`\s*\|\s*(.*?)\s*\|$",
    re.MULTILINE,
)
PAREN_GROUP_RE = re.compile(r"\(([^()]*)\)")
BACKTICK_SUBCMD_RE = re.compile(r"`([a-z][a-z0-9-]*)`")
LINE_COMMENT_OR_STRING_RE = re.compile(r'("(?:\\[\s\S]|[^"\\])*(?:"|$))|//[^\n]*')
STRUCT_DECL_RE = re.compile(r"\bstruct\s+([A-Za-z_][A-Za-z0-9_]*)\s*\{")
ENUM_DECL_RE = re.compile(r"\benum\s+([A-Za-z_][A-Za-z0-9_]*)\s*\{")

ARG_ATTR_RE = re.compile(r"#\[arg\(([^]]*)\)\]", re.DOTALL)
ARG_LONG_VALUE_RE = re.compile(r'\blong\s*=\s*"([^"]+)"')
ARG_LONG_BARE_RE = re.compile(r"(?<!\w)long(?!\s*=)(?!\w)")
ARG_SHORT_VALUE_RE = re.compile(r"\bshort\s*=\s*'([^'])'")
ARG_SHORT_BARE_RE = re.compile(r"(?<!\w)short(?!\s*=)(?!\w)")
SIGN_HEADING_RE = re.compile(
    r"^(#{4,5})\s+`pqvcs-sign\s+([a-z][a-z0-9-]*(?:\s+[a-z][a-z0-9-]*)?)(?:\s|`)[^\n]*$",
    re.MULTILINE,
)
DOC_LONG_FLAG_RE = re.compile(r"`(--[a-z][a-z0-9-]*)(?:[\s`<]|$)")
DOC_SHORT_FLAG_RE = re.compile(r"`(-[A-Za-z])(?:[\s`<]|$)")


class CliVariant(NamedTuple):
    name: str
    hidden: bool
    is_subcommand: bool
    payload_type: str | None


class CoverageResult(NamedTuple):
    cli_commands: list[str]
    documented: dict[str, list[str]]
    visible_surface: dict[str, list[str]]
    hidden_commands: set[str]
    errors: list[str]


_RUST_OUTSIDE_RE = re.compile(r'"(?:\\.|[^"\\])*(?:"|$)|//[^\n]*|/\*', re.DOTALL)
_RUST_BLOCK_DELIM_RE = re.compile(r"/\*|\*/")


def strip_rust_comments(source: str) -> str:
    """Remove // line comments and /* ... */ block comments while preserving newlines."""
    if "/*" not in source:
        if "//" not in source:
            return source
        return LINE_COMMENT_OR_STRING_RE.sub(r"\1", source)

    out: list[str] = []
    pos = 0
    n = len(source)
    while pos < n:
        match = _RUST_OUTSIDE_RE.search(source, pos)
        if match is None:
            out.append(source[pos:])
            break
        tok = match.group(0)
        if tok[0] == '"':
            out.append(source[pos : match.end()])
            pos = match.end()
            continue
        if tok == "/*":
            out.append(source[pos : match.start()])
            depth = 1
            scan = match.end()
            while scan < n and depth > 0:
                delim = _RUST_BLOCK_DELIM_RE.search(source, scan)
                if delim is None:
                    nl_count = source.count("\n", scan, n)
                    if nl_count:
                        out.append("\n" * nl_count)
                    scan = n
                    break
                nl_count = source.count("\n", scan, delim.start())
                if nl_count:
                    out.append("\n" * nl_count)
                if delim.group(0) == "/*":
                    depth += 1
                else:
                    depth -= 1
                scan = delim.end()
            pos = scan
            continue
        out.append(source[pos : match.start()])
        pos = match.end()
    return "".join(out)


def pascal_to_kebab(name: str) -> str:
    """Convert a Rust enum variant name (PascalCase) to clap's default kebab-case."""
    step1 = re.sub(r"(.)([A-Z][a-z]+)", r"\1-\2", name)
    return re.sub(r"([a-z0-9])([A-Z])", r"\1-\2", step1).lower()


def _unwrap_rust_type(raw_type: str) -> str | None:
    """Unwrap Box<T>/Option<T> and module paths to return the core type identifier."""
    t = raw_type.strip()
    while True:
        match = re.match(r"^(?:Option|Box)\s*<\s*(.+)\s*>$", t)
        if not match:
            break
        t = match.group(1).strip()
    t = t.split("::")[-1].strip()
    ident = re.match(r"^([A-Z][A-Za-z0-9_]*)$", t)
    return ident.group(1) if ident else None


def _extract_braced_body(stripped: str, open_brace_end: int, context: str) -> str:
    depth = 1
    i = open_brace_end
    while i < len(stripped) and depth > 0:
        if stripped[i] == "{":
            depth += 1
        elif stripped[i] == "}":
            depth -= 1
        i += 1
    if depth != 0:
        raise ValueError(f"unclosed braces while parsing `{context}`")
    return stripped[open_brace_end : i - 1]


def _split_top_level_entries(body: str) -> list[str]:
    entries: list[str] = []
    buf: list[str] = []
    paren_depth = 0
    bracket_depth = 0
    brace_depth = 0
    for ch in body:
        if ch == "(":
            paren_depth += 1
        elif ch == ")":
            paren_depth -= 1
        elif ch == "[":
            bracket_depth += 1
        elif ch == "]":
            bracket_depth -= 1
        elif ch == "{":
            brace_depth += 1
        elif ch == "}":
            brace_depth -= 1
        if ch == "," and paren_depth == 0 and bracket_depth == 0 and brace_depth == 0:
            entries.append("".join(buf))
            buf = []
        else:
            buf.append(ch)
    if "".join(buf).strip():
        entries.append("".join(buf))
    return entries


def _strip_leading_attrs(text: str) -> tuple[str, str]:
    """Return (leading_attrs_slice, remainder_after_attrs)."""
    pos = 0
    while pos < len(text):
        while pos < len(text) and text[pos].isspace():
            pos += 1
        if text[pos : pos + 2] == "#[":
            b_depth = 0
            pos += 1
            while pos < len(text):
                if text[pos] == "[":
                    b_depth += 1
                elif text[pos] == "]":
                    b_depth -= 1
                    if b_depth == 0:
                        pos += 1
                        break
                pos += 1
        else:
            break
    return text[:pos], text[pos:]


def _extract_enum_variants_at(
    stripped: str, open_brace_end: int, enum_name: str
) -> list[CliVariant]:
    body = _extract_braced_body(stripped, open_brace_end, f"enum {enum_name}")
    variants: list[CliVariant] = []

    for entry in _split_top_level_entries(body):
        text = entry.strip()
        if not text:
            continue
        attrs, rest = _strip_leading_attrs(text)
        attr_match = COMMAND_NAME_ATTR_RE.search(attrs)
        custom_name = attr_match.group(1) if attr_match else None
        hidden = bool(COMMAND_HIDE_ATTR_RE.search(attrs))
        is_subcommand = bool(COMMAND_SUBCOMMAND_ATTR_RE.search(attrs))

        ident_match = re.match(r"([A-Z][A-Za-z0-9_]*)", rest)
        if not ident_match:
            raise ValueError(f"could not parse variant name from entry: {text!r}")
        variant = ident_match.group(1)
        cmd_name = custom_name or pascal_to_kebab(variant)

        after_ident = rest[ident_match.end() :].strip()
        payload_type: str | None = None
        if after_ident.startswith("(") and after_ident.endswith(")"):
            payload_type = _unwrap_rust_type(after_ident[1:-1])

        variants.append(
            CliVariant(
                name=cmd_name,
                hidden=hidden,
                is_subcommand=is_subcommand,
                payload_type=payload_type,
            )
        )

    if not variants:
        raise ValueError(f"found zero variants in `enum {enum_name}`")
    return variants


def extract_enum_variants(
    source: str, enum_name: str, *, already_stripped: bool = False
) -> list[CliVariant]:
    """Extract all clap subcommand variants from `enum <enum_name>` in Rust source."""
    stripped = source if already_stripped else strip_rust_comments(source)
    match = re.search(rf"\benum\s+{re.escape(enum_name)}\s*\{{", stripped)
    if not match:
        raise ValueError(f"could not locate `enum {enum_name} {{`")
    return _extract_enum_variants_at(stripped, match.end(), enum_name)


def _extract_struct_subcommand_enum(
    struct_index: dict[str, list[tuple[str, int]]], struct_name: str
) -> str | None:
    """If `struct <struct_name>` has a `#[command(subcommand)]` field, return its enum type."""
    for stripped, open_brace_end in struct_index.get(struct_name, ()):
        body = _extract_braced_body(stripped, open_brace_end, f"struct {struct_name}")
        for entry in _split_top_level_entries(body):
            text = entry.strip()
            if not text:
                continue
            attrs, rest = _strip_leading_attrs(text)
            if not COMMAND_SUBCOMMAND_ATTR_RE.search(attrs):
                continue
            colon_idx = rest.find(":")
            if colon_idx != -1:
                return _unwrap_rust_type(rest[colon_idx + 1 :])
    return None


def _extract_enum_from_sources(
    enum_index: dict[str, tuple[str, int]], enum_name: str
) -> list[CliVariant] | None:
    location = enum_index.get(enum_name)
    if location is None:
        return None
    stripped, open_brace_end = location
    return _extract_enum_variants_at(stripped, open_brace_end, enum_name)


def discover_cli_command_dirs(root: Path = ROOT) -> tuple[Path, ...]:
    """Return sorted CLI source directories containing clap command/subcommand definitions."""
    crates_dir = root / "crates"
    dirs: list[Path] = []
    primary = crates_dir / "pqvcs-cli" / "src" / "commands"
    if primary.is_dir():
        dirs.append(primary)
    for crate_dir in sorted(crates_dir.glob("pqvcs-cli-*")):
        commands_sub = crate_dir / "src" / "commands"
        if commands_sub.is_dir():
            dirs.append(commands_sub)
        elif crate_dir.name == "pqvcs-cli-hosted":
            src_dir = crate_dir / "src"
            if src_dir.is_dir():
                dirs.append(src_dir)
    return tuple(dirs)


def _resolve_command_source_dirs(
    commands_dir: Path | Sequence[Path] | None,
) -> tuple[Path, ...]:
    if commands_dir is None:
        return ()
    if isinstance(commands_dir, Path):
        if commands_dir.resolve() == CLI_COMMANDS_DIR.resolve():
            return discover_cli_command_dirs(ROOT)
        return (commands_dir,)
    return tuple(commands_dir)


def extract_visible_cli_surface(
    main_rs_text: str,
    commands_dir: Path | Sequence[Path] | None = None,
) -> tuple[dict[str, list[str]], set[str]]:
    """Return (visible_cmd -> visible_subcommands, hidden_top_commands)."""
    stripped_main = strip_rust_comments(main_rs_text)
    variants = extract_enum_variants(stripped_main, "Command", already_stripped=True)
    stripped_sources: list[str] = [stripped_main]
    for source_dir in _resolve_command_source_dirs(commands_dir):
        if source_dir.is_dir():
            for rs_file in sorted(source_dir.rglob("*.rs")):
                stripped_sources.append(strip_rust_comments(rs_file.read_text(encoding="utf-8")))

    struct_index: dict[str, list[tuple[str, int]]] = {}
    enum_index: dict[str, tuple[str, int]] = {}
    for stripped in stripped_sources:
        for match in STRUCT_DECL_RE.finditer(stripped):
            struct_index.setdefault(match.group(1), []).append((stripped, match.end()))
        for match in ENUM_DECL_RE.finditer(stripped):
            enum_index.setdefault(match.group(1), (stripped, match.end()))

    visible_surface: dict[str, list[str]] = {}
    hidden_commands: set[str] = set()

    for variant in variants:
        if variant.hidden:
            hidden_commands.add(variant.name)
            continue
        sub_enum_name: str | None = None
        if variant.is_subcommand and variant.payload_type:
            sub_enum_name = variant.payload_type
        elif variant.payload_type:
            sub_enum_name = _extract_struct_subcommand_enum(
                struct_index, variant.payload_type
            )

        subcommands: list[str] = []
        if sub_enum_name is not None:
            sub_variants = _extract_enum_from_sources(enum_index, sub_enum_name)
            if sub_variants is not None:
                subcommands = [sv.name for sv in sub_variants if not sv.hidden]
        visible_surface[variant.name] = subcommands

    return visible_surface, hidden_commands


def extract_readme_command_reference(
    readme_text: str,
    *,
    doc_label: str = "docs/reference/cli-commands.md",
) -> tuple[int | None, dict[str, str], list[str]]:
    """Parse `## Command reference` -> (stated_count, cmd -> desc, errors)."""
    heading = README_COMMAND_REF_HEADING_RE.search(readme_text)
    if not heading:
        return None, {}, [f"{doc_label} is missing a `## Command reference` section."]

    after_heading = readme_text[heading.end() :]
    next_h2 = README_NEXT_H2_RE.search(after_heading)
    section = after_heading[: next_h2.start()] if next_h2 else after_heading

    # Extract any stated count from the intro paragraph before the first subsection or table.
    intro_lines: list[str] = []
    for line in section.splitlines():
        stripped = line.lstrip()
        if stripped.startswith("###") or stripped.startswith("|"):
            break
        intro_lines.append(line)
    intro_text = "\n".join(intro_lines)
    count_match = README_COMMAND_COUNT_RE.search(intro_text)
    stated_count = int(count_match.group(1)) if count_match else None

    commands: dict[str, str] = {}
    errors: list[str] = []
    for match in README_TABLE_ROW_RE.finditer(section):
        cmd = match.group(1)
        desc = match.group(2).strip()
        if cmd in commands:
            errors.append(f"Duplicate `ord {cmd}` row in {doc_label} `## Command reference`.")
        commands[cmd] = desc

    return stated_count, commands, errors


def extract_readme_subcommands(description: str) -> list[str]:
    """Extract backticked subcommand names from a README command description row."""
    subcmd_lists: list[list[str]] = []
    for group in PAREN_GROUP_RE.finditer(description):
        tokens = BACKTICK_SUBCMD_RE.findall(group.group(1))
        if tokens:
            subcmd_lists.append(tokens)
    if not subcmd_lists:
        return []
    return subcmd_lists[-1]


def extract_documented_commands(guide_paths: tuple[Path, ...], root: Path = ROOT) -> dict[str, list[str]]:
    """Return mapping of command name -> list of relative guide paths containing a heading."""
    documented: dict[str, list[str]] = {}
    for guide in guide_paths:
        content = guide.read_text(encoding="utf-8")
        try:
            rel = guide.resolve().relative_to(root.resolve()).as_posix()
        except ValueError:
            rel = guide.as_posix()
        for match in COMMAND_HEADING_RE.finditer(content):
            cmd = match.group(1)
            documented.setdefault(cmd, [])
            if rel not in documented[cmd]:
                documented[cmd].append(rel)
    return documented


def discover_action_readmes(root: Path = ROOT) -> tuple[Path, ...]:
    """Return sorted public GitHub Action README paths under `actions/*/README.md`."""
    actions_dir = root / "actions"
    if not actions_dir.is_dir():
        return ()
    return tuple(sorted(actions_dir.glob("*/README.md")))


def _extract_clap_struct_flags(
    struct_index: dict[str, list[tuple[str, int]]], struct_name: str
) -> tuple[list[str], list[str], str | None]:
    """Return (long_flags, short_flags, subcommand_enum) for a clap Args/Parser struct."""
    long_flags: list[str] = []
    short_flags: list[str] = []
    sub_enum: str | None = None
    for stripped, open_brace_end in struct_index.get(struct_name, ()):
        body = _extract_braced_body(stripped, open_brace_end, f"struct {struct_name}")
        for entry in _split_top_level_entries(body):
            text = entry.strip()
            if not text:
                continue
            attrs, rest = _strip_leading_attrs(text)
            if COMMAND_SUBCOMMAND_ATTR_RE.search(attrs):
                colon_idx = rest.find(":")
                if colon_idx != -1:
                    sub_enum = _unwrap_rust_type(rest[colon_idx + 1 :])
                continue
            arg_matches = ARG_ATTR_RE.findall(attrs)
            if not arg_matches:
                continue
            field_match = re.search(r"([a-z_][a-z0-9_]*)\s*:", rest)
            if not field_match:
                continue
            field_name = field_match.group(1)
            combined_args = ",".join(arg_matches)
            long_val = ARG_LONG_VALUE_RE.search(combined_args)
            if long_val:
                flag = f"--{long_val.group(1)}"
                if flag not in long_flags:
                    long_flags.append(flag)
            elif ARG_LONG_BARE_RE.search(combined_args):
                flag = f"--{field_name.replace('_', '-')}"
                if flag not in long_flags:
                    long_flags.append(flag)
            short_val = ARG_SHORT_VALUE_RE.search(combined_args)
            if short_val:
                sflag = f"-{short_val.group(1)}"
                if sflag not in short_flags:
                    short_flags.append(sflag)
            elif ARG_SHORT_BARE_RE.search(combined_args):
                sflag = f"-{field_name[0]}"
                if sflag not in short_flags:
                    short_flags.append(sflag)
    return long_flags, short_flags, sub_enum


def extract_pqvcs_sign_surface(sign_src_dir: Path) -> tuple[list[str], list[str], dict[str, tuple[list[str], list[str]]]]:
    """Parse pqvcs-sign clap definitions -> (global_longs, global_shorts, cmd -> (longs, shorts))."""
    cli_rs = next((p for p in (sign_src_dir / "cli" / "mod.rs", sign_src_dir / "lib.rs", sign_src_dir / "main.rs") if p.is_file()), None)
    if cli_rs is None:
        raise ValueError(f"could not locate pqvcs-sign CLI source under {sign_src_dir.as_posix()}")

    stripped_sources: list[str] = [strip_rust_comments(cli_rs.read_text(encoding="utf-8"))]
    for rs_file in sorted(sign_src_dir.glob("*.rs")):
        if rs_file.resolve() != cli_rs.resolve():
            stripped_sources.append(strip_rust_comments(rs_file.read_text(encoding="utf-8")))
    try:
        top_variants = extract_enum_variants(stripped_sources[0], "Command", already_stripped=True)
    except ValueError:
        schema_dir = sign_src_dir.parent.parent / "pqvcs-sign-cli-schema" / "src"
        if schema_dir.is_dir() and schema_dir.resolve() != sign_src_dir.resolve():
            return extract_pqvcs_sign_surface(schema_dir)
        raise

    struct_index: dict[str, list[tuple[str, int]]] = {}
    enum_index: dict[str, tuple[str, int]] = {}
    for stripped in stripped_sources:
        for match in STRUCT_DECL_RE.finditer(stripped):
            struct_index.setdefault(match.group(1), []).append((stripped, match.end()))
        for match in ENUM_DECL_RE.finditer(stripped):
            enum_index.setdefault(match.group(1), (stripped, match.end()))

    global_longs: list[str] = []
    global_shorts: list[str] = []
    for struct_name in ("GlobalArgs", "Cli"):
        lflags, sflags, _ = _extract_clap_struct_flags(struct_index, struct_name)
        global_longs.extend(f for f in lflags if f not in global_longs)
        global_shorts.extend(f for f in sflags if f not in global_shorts)

    command_flags: dict[str, tuple[list[str], list[str]]] = {}
    for variant in top_variants:
        if variant.hidden:
            continue
        lflags: list[str] = []
        sflags: list[str] = []
        sub_enum: str | None = None
        if variant.payload_type:
            lflags, sflags, sub_enum = _extract_clap_struct_flags(
                struct_index, variant.payload_type
            )
        command_flags[variant.name] = (lflags, sflags)
        if sub_enum is not None:
            sub_variants = _extract_enum_from_sources(enum_index, sub_enum) or []
            for sv in sub_variants:
                if sv.hidden:
                    continue
                sub_l: list[str] = []
                sub_s: list[str] = []
                if sv.payload_type:
                    sub_l, sub_s, _ = _extract_clap_struct_flags(struct_index, sv.payload_type)
                command_flags[f"{variant.name} {sv.name}"] = (sub_l, sub_s)

    return global_longs, global_shorts, command_flags


def extract_onramp_documented_surface(
    readme_text: str,
) -> tuple[set[str], set[str], dict[str, tuple[set[str], set[str]]]]:
    """Extract documented global flags and per-command flags from docs/onramp/README.md."""
    global_section = _extract_markdown_section_by_heading(
        readme_text,
        re.compile(r"^###\s+Global flags and output modes\s*$", re.MULTILINE),
        level=3,
    ) or ""
    global_longs = set(DOC_LONG_FLAG_RE.findall(global_section))
    global_shorts = set(DOC_SHORT_FLAG_RE.findall(global_section))

    matches = list(SIGN_HEADING_RE.finditer(readme_text))
    command_sections: dict[str, tuple[set[str], set[str]]] = {}
    for idx, match in enumerate(matches):
        cmd_key = " ".join(match.group(2).split())
        start = match.end()
        if idx + 1 < len(matches):
            end = matches[idx + 1].start()
        else:
            next_h3 = re.search(r"^#{1,3}\s+", readme_text[start:], re.MULTILINE)
            end = start + next_h3.start() if next_h3 else len(readme_text)
        section = readme_text[start:end]
        command_sections[cmd_key] = (
            set(DOC_LONG_FLAG_RE.findall(section)),
            set(DOC_SHORT_FLAG_RE.findall(section)),
        )
    return global_longs, global_shorts, command_sections


def check_onramp_and_actions_parity(
    root: Path = ROOT,
    *,
    sign_surface: tuple[list[str], list[str], dict[str, tuple[list[str], list[str]]]] | None = None,
    check_sign: bool = True,
    check_actions: bool = True,
) -> list[str]:
    """Verify 100% doc parity for pqvcs-sign CLI and GitHub Actions (sign, verify-proof)."""
    errors: list[str] = []
    if check_sign:
        schema_src_dir = root / "crates" / "pqvcs-sign-cli-schema" / "src"
        sign_src_dir = schema_src_dir if schema_src_dir.is_dir() else (root / "crates" / "pqvcs-sign" / "src")
        onramp_readme = root / "docs" / "onramp" / "README.md"

        if not sign_src_dir.is_dir():
            errors.append(f"pqvcs-sign source directory not found: {sign_src_dir.as_posix()}")
        elif not onramp_readme.is_file():
            errors.append(f"pqvcs-sign CLI guide not found: {onramp_readme.as_posix()}")
        else:
            global_longs, global_shorts, cmd_flags = (
                sign_surface if sign_surface is not None else extract_pqvcs_sign_surface(sign_src_dir)
            )
            doc_global_longs, doc_global_shorts, doc_cmds = extract_onramp_documented_surface(
                onramp_readme.read_text(encoding="utf-8")
            )
            for flag in global_longs:
                if flag not in doc_global_longs:
                    errors.append(f"Undocumented global `pqvcs-sign` flag `{flag}` in docs/onramp/README.md.")
            for sflag in global_shorts:
                if sflag not in doc_global_shorts:
                    errors.append(f"Undocumented global `pqvcs-sign` short flag `{sflag}` in docs/onramp/README.md.")
            for cmd, (lflags, sflags) in cmd_flags.items():
                if cmd not in doc_cmds:
                    errors.append(f"Undocumented `pqvcs-sign {cmd}` command in docs/onramp/README.md.")
                    continue
                doc_l, doc_s = doc_cmds[cmd]
                for flag in lflags:
                    if flag not in doc_l:
                        errors.append(f"Undocumented `pqvcs-sign {cmd}` flag `{flag}` in docs/onramp/README.md.")
                for sflag in sflags:
                    if sflag not in doc_s:
                        errors.append(f"Undocumented `pqvcs-sign {cmd}` short flag `{sflag}` in docs/onramp/README.md.")

    if not check_actions:
        return errors

    for action_name in ACTION_PARITY_NAMES:
        action_yml = root / "actions" / action_name / "action.yml"
        action_readme = root / "actions" / action_name / "README.md"
        if not action_yml.is_file():
            errors.append(f"Expected Action metadata not found: {action_yml.as_posix()}")
            continue
        if not action_readme.is_file():
            errors.append(f"Expected Action README not found: {action_readme.as_posix()}")
            continue
        yml_text = action_yml.read_text(encoding="utf-8")
        readme_text = action_readme.read_text(encoding="utf-8")
        yml_inputs, yml_outputs = extract_action_yaml_io(yml_text)
        doc_inputs, doc_outputs = extract_action_readme_io(readme_text)
        for inp in yml_inputs:
            if inp not in doc_inputs:
                errors.append(
                    f"Undocumented `actions/{action_name}` input `{inp}` in actions/{action_name}/README.md."
                )
        for inp in doc_inputs:
            if inp not in yml_inputs:
                errors.append(
                    f"actions/{action_name}/README.md lists unknown input `{inp}` not in action.yml."
                )
        for out in yml_outputs:
            if out not in doc_outputs:
                errors.append(
                    f"Undocumented `actions/{action_name}` output `{out}` in actions/{action_name}/README.md."
                )
        for out in doc_outputs:
            if out not in yml_outputs:
                errors.append(
                    f"actions/{action_name}/README.md lists unknown output `{out}` not in action.yml."
                )
        if "--profile release-dist" in yml_text and "cargo build --release --locked" in readme_text:
            errors.append(
                f"actions/{action_name}/README.md cites stale `cargo build --release --locked` "
                f"instead of `--profile release-dist`."
            )

    return errors


def check_coverage_details(
    main_rs: Path = CLI_MAIN,
    guides: tuple[Path, ...] = USER_GUIDES,
    readme: Path = README,
    root: Path = ROOT,
    commands_dir: Path | Sequence[Path] | None = None,
    action_readmes: tuple[Path, ...] | None = None,
    pqvcs_sign_src: Path | None = None,
    onramp_readme: Path | None = None,
    extra_cli_docs: tuple[Path, ...] | None = None,
    include_onramp_and_actions: bool | None = None,
    command_reference: Path | None = None, docs_readme: Path | None = None, docs_index: Path | None = None, changed_files: Sequence[str] | None = None, ord_tui_cli: Path | None = None, ord_tui_readme: Path | None = None,
) -> CoverageResult:
    """Return (cli_commands, documented_map, visible_surface, hidden_commands, errors)."""
    scope = plan_cli_docs_scope(changed_files)
    errors: list[str] = []
    if (scope.load_ord_full or scope.load_ord_top_level) and not main_rs.is_file():
        return CoverageResult([], {}, {}, set(), [f"CLI source not found: {main_rs.as_posix()}"])

    if scope.check_guides or scope.check_readme:
        for guide in (g for g in guides if not g.is_file()):
            errors.append(f"Expected public user guide is missing: {guide.as_posix()}")

    ord_global_flags: dict[str, bool] = {}
    ord_commands: dict[str, object] = {}
    if scope.load_ord_full:
        resolved_commands_dir = (
            commands_dir if commands_dir is not None
            else (CLI_COMMANDS_DIR if main_rs.resolve() == CLI_MAIN.resolve() else main_rs.parent / "commands")
        )
        ord_global_flags, ord_commands = load_clap_cli_schema((main_rs,), _resolve_command_source_dirs(resolved_commands_dir))
    elif scope.load_ord_top_level:
        ord_global_flags, ord_commands = load_clap_cli_schema((main_rs,), ())

    cli_commands = [name for name, spec in ord_commands.items() if not spec.is_alias]
    hidden_commands = {name for name, spec in ord_commands.items() if spec.hidden and not spec.is_alias}
    visible_surface = {
        name: [sub for sub, sspec in spec.subcommands.items() if not sspec.hidden and not sspec.is_alias]
        for name, spec in ord_commands.items()
        if not spec.hidden and not spec.is_alias
    }

    present_guides = tuple(g for g in guides if g.is_file())
    documented: dict[str, list[str]] = {}
    if scope.check_guides:
        documented = extract_documented_commands(present_guides, root=root)
        errors.extend(check_duplicate_guide_headings(present_guides, root, ord_commands))
        errors.extend(check_guide_subcommands_and_flags(present_guides, root, ord_global_flags, ord_commands, visible_surface))

    if scope.check_extra_docs is None or scope.check_extra_docs:
        resolved_extra_docs = extra_cli_docs if extra_cli_docs is not None else (EXTRA_CLI_DOCS if root.resolve() == ROOT.resolve() else ())
        if scope.check_extra_docs is not None:
            want_extra = set(scope.check_extra_docs)
            resolved_extra_docs = tuple(p for p in resolved_extra_docs if p.resolve().relative_to(root.resolve()).as_posix() in want_extra)
        errors.extend(check_extra_cli_docs(resolved_extra_docs, root, ord_global_flags, ord_commands))

    parsed_sign_surface: tuple[list[str], list[str], dict[str, tuple[list[str], list[str]]]] | None = None
    if scope.check_pqvcs_sign:
        resolved_sign_src = pqvcs_sign_src if pqvcs_sign_src is not None else (PQVCS_SIGN_SRC_DIR if root.resolve() == ROOT.resolve() else None)
        resolved_onramp = onramp_readme if onramp_readme is not None else (ONRAMP_README if root.resolve() == ROOT.resolve() else None)
        if resolved_sign_src is not None and resolved_onramp is not None:
            if resolved_sign_src.is_file():
                sign_entry: Sequence[Path] = (resolved_sign_src,)
                sign_dirs: Sequence[Path] = ()
            else:
                sign_entry = tuple(p for p in (resolved_sign_src / "cli" / "mod.rs", resolved_sign_src / "lib.rs", resolved_sign_src / "main.rs") if p.is_file())
                sign_dirs = (resolved_sign_src,)
            sign_global_flags, sign_commands, sign_glongs, sign_gshorts = load_clap_cli_schema_details(sign_entry, sign_dirs)
            errors.extend(check_pqvcs_sign_docs(resolved_sign_src, resolved_onramp, root, sign_schema=(sign_global_flags, sign_commands)))
            if resolved_sign_src.resolve() in {(root / "crates" / "pqvcs-sign-cli-schema" / "src").resolve(), (root / "crates" / "pqvcs-sign" / "src").resolve()}:
                parsed_sign_surface = build_sign_surface(sign_commands, sign_glongs, sign_gshorts)

    if scope.check_guides:
        guide_list = ", ".join(g.resolve().relative_to(root.resolve()).as_posix() if g.exists() else g.as_posix() for g in guides)
        for cmd in cli_commands:
            if cmd not in documented:
                errors.append(f"Undocumented top-level `ord {cmd}` command: add a `### `ord {cmd} ...`` section to the appropriate user guide ({guide_list}).")

    if command_reference is not None:
        resolved_cmd_ref = command_reference
    elif root.resolve() == ROOT.resolve():
        resolved_cmd_ref = CLI_COMMANDS_REF
    elif (root / "docs" / "reference" / "cli-commands.md").is_file():
        resolved_cmd_ref = root / "docs" / "reference" / "cli-commands.md"
    else:
        resolved_cmd_ref = readme
    try:
        cmd_ref_label = resolved_cmd_ref.resolve().relative_to(root.resolve()).as_posix()
    except ValueError:
        cmd_ref_label = resolved_cmd_ref.as_posix()

    if scope.check_readme or scope.check_cmd_ref or scope.check_actions:
        resolved_action_readmes = discover_action_readmes(root) if action_readmes is None else action_readmes
        if scope.check_readme:
            if readme.is_file():
                readme_text = readme.read_text(encoding="utf-8")
                for guide in present_guides:
                    rel = guide.resolve().relative_to(root.resolve()).as_posix()
                    if f"({rel})" not in readme_text:
                        errors.append(f"Public user guide `{rel}` is not linked from README.md.")
                if resolved_cmd_ref.resolve() != readme.resolve() and f"({cmd_ref_label})" not in readme_text:
                    errors.append(f"CLI command reference `{cmd_ref_label}` is not linked from README.md.")
                errors.extend(check_readme_command_count_and_visibility(readme_text, set(visible_surface), hidden_commands))
                for action_readme in resolved_action_readmes:
                    if not action_readme.is_file():
                        errors.append(f"Expected public GitHub Action README is missing: {action_readme.as_posix()}")
                        continue
                    rel = action_readme.resolve().relative_to(root.resolve()).as_posix()
                    if f"({rel})" not in readme_text:
                        errors.append(f"Public GitHub Action README `{rel}` is not linked from README.md.")
                errors.extend(check_sidecar_readme_links(root, readme=readme))
                errors.extend(check_release_archive_prefixes_in_readme(root, readme=readme))
            else:
                errors.append(f"README not found: {readme.as_posix()}")

        if scope.check_cmd_ref or (scope.check_readme and resolved_cmd_ref.resolve() == readme.resolve()):
            if not resolved_cmd_ref.is_file():
                if resolved_cmd_ref.resolve() != readme.resolve() or not scope.check_readme:
                    errors.append(f"CLI command reference not found: {resolved_cmd_ref.as_posix()}")
            else:
                cmd_ref_text = resolved_cmd_ref.read_text(encoding="utf-8")
                stated_count, ref_commands, parse_errors = extract_readme_command_reference(cmd_ref_text, doc_label=cmd_ref_label)
                errors.extend(parse_errors)
                if not parse_errors:
                    expected_count = len(visible_surface)
                    if stated_count is None:
                        errors.append(f"{cmd_ref_label} `## Command reference` must state the visible command count (expected {expected_count} local commands).")
                    elif stated_count != expected_count:
                        errors.append(f"{cmd_ref_label} states {stated_count} local commands, but cli.rs exposes {expected_count} visible top-level commands.")
                    for cmd in visible_surface:
                        if cmd not in ref_commands:
                            errors.append(f"Visible top-level command `ord {cmd}` is missing from {cmd_ref_label} `## Command reference` tables.")
                    for cmd in ref_commands:
                        if cmd not in visible_surface:
                            if cmd in hidden_commands:
                                errors.append(f"Hidden preview command `ord {cmd}` must not appear in the primary {cmd_ref_label} `## Command reference` tables.")
                            else:
                                errors.append(f"{cmd_ref_label} `## Command reference` lists removed or unknown command `ord {cmd}`.")
                    for cmd, visible_subs in visible_surface.items():
                        if not visible_subs or cmd not in ref_commands:
                            continue
                        documented_subs = extract_readme_subcommands(ref_commands[cmd])
                        for sub in visible_subs:
                            if sub not in documented_subs:
                                errors.append(f"Visible subcommand `ord {cmd} {sub}` is missing from the `ord {cmd}` row in {cmd_ref_label} `## Command reference`.")
                        for sub in documented_subs:
                            if sub not in visible_subs:
                                errors.append(f"{cmd_ref_label} `ord {cmd}` row lists removed or unknown subcommand `ord {cmd} {sub}`.")

        if scope.check_actions:
            errors.extend(check_action_manifests_against_readmes(resolved_action_readmes, root))

    if scope.check_docs_readme:
        r_docs_readme = docs_readme if docs_readme is not None else (root / "docs" / "README.md")
        r_docs_index = docs_index if docs_index is not None else (root / "docs" / "index.md")
        for override, resolved, label in ((docs_readme, r_docs_readme, "docs/README.md"), (docs_index, r_docs_index, "docs/index.md")):
            if override is not None or root.resolve() == ROOT.resolve() or resolved.is_file():
                errors.extend(check_docs_readme_command_count(resolved, len(visible_surface), doc_label=label))
        errors.extend(check_sidecar_readme_links(root, docs_readme=r_docs_readme, docs_index=r_docs_index))

    if scope.check_ord_tui:
        errors.extend(resolve_and_check_ord_tui_cli_flags(root, ROOT, ord_tui_cli, ord_tui_readme))

    run_onramp_checks = root.resolve() == ROOT.resolve() if include_onramp_and_actions is None else include_onramp_and_actions
    if run_onramp_checks:
        if scope.check_pqvcs_sign or scope.check_actions:
            errors.extend(check_onramp_and_actions_parity(root=root, sign_surface=parsed_sign_surface, check_sign=scope.check_pqvcs_sign, check_actions=scope.check_actions))
        if scope.check_guide_detail:
            errors.extend(check_guide_detail_parity(root=root, commands=ord_commands))

    return CoverageResult(cli_commands, documented, visible_surface, hidden_commands, errors)


def check_coverage(
    main_rs: Path = CLI_MAIN,
    guides: tuple[Path, ...] = USER_GUIDES,
    readme: Path = README,
    root: Path = ROOT,
    commands_dir: Path | Sequence[Path] | None = None,
    action_readmes: tuple[Path, ...] | None = None,
    pqvcs_sign_src: Path | None = None,
    onramp_readme: Path | None = None,
    extra_cli_docs: tuple[Path, ...] | None = None,
    command_reference: Path | None = None,
) -> tuple[list[str], dict[str, list[str]], list[str]]:
    """Return (cli_commands, documented_map, errors)."""
    result = check_coverage_details(
        main_rs=main_rs, guides=guides, readme=readme, root=root, commands_dir=commands_dir,
        action_readmes=action_readmes, pqvcs_sign_src=pqvcs_sign_src, onramp_readme=onramp_readme,
        extra_cli_docs=extra_cli_docs, command_reference=command_reference,
    )
    return result.cli_commands, result.documented, result.errors


def _parse_changed_files_argv(argv: Sequence[str]) -> list[str] | None:
    changed: list[str] | None = None
    i = 0
    while i < len(argv):
        arg = argv[i]
        if arg == "--changed-files":
            changed = [] if changed is None else changed
            i += 1
            while i < len(argv) and not argv[i].startswith("--"):
                changed.append(argv[i])
                i += 1
        elif arg.startswith("--changed-files="):
            changed = [] if changed is None else changed
            val = arg.split("=", 1)[1]
            if val:
                changed.extend(p for p in val.split(",") if p)
            i += 1
        else:
            raise ValueError(f"unknown argument: {arg}")
    return changed


def main(argv: Sequence[str] | None = None) -> int:
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    try:
        changed_files = _parse_changed_files_argv(raw_argv)
    except ValueError as exc:
        print(f"CLI documentation coverage check FAILED: {exc}", file=sys.stderr)
        return 2
    result = check_coverage_details(changed_files=changed_files)
    if result.errors:
        print("CLI documentation coverage check FAILED:", file=sys.stderr)
        for err in result.errors:
            print(f"  - {err}", file=sys.stderr)
        return 1
    if changed_files:
        print(f"CLI documentation coverage OK (scoped to {len(changed_files)} changed file(s)).")
        return 0
    covered = sum(1 for cmd in result.cli_commands if cmd in result.documented)
    action_count = len(discover_action_readmes())
    print(
        f"CLI documentation coverage OK: {covered}/{len(result.cli_commands)} top-level `ord` commands "
        f"documented across {len(USER_GUIDES)} public user guides; "
        f"{len(result.visible_surface)}/{len(result.visible_surface)} visible commands and subcommands "
        f"verified in docs/reference/cli-commands.md; {action_count} public action READMEs linked; "
        f"pqvcs-sign CLI and Action input/output parity verified."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
