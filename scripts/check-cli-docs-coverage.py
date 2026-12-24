#!/usr/bin/env python3
"""Verify that every top-level `ord` Command variant in `crates/pqvcs-cli/src/cli.rs`
has a command-reference section in the public user guides, appears in the
`README.md` `## Command reference` tables with an accurate stated command count,
and that `README.md` links to every public user guide and public GitHub Action
README.

Usage:
    python3 scripts/check-cli-docs-coverage.py
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CLI_MAIN = ROOT / "crates" / "pqvcs-cli" / "src" / "cli.rs"
README = ROOT / "README.md"
USER_GUIDES: tuple[Path, ...] = (
    ROOT / "docs" / "m2" / "README.md",
    ROOT / "docs" / "m3" / "README.md",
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

# Matches the `## Command reference` section heading in README.md.
README_COMMAND_REF_HEADING_RE = re.compile(
    r"^##\s+Command reference\s*$",
    re.MULTILINE,
)

# Matches the next level-2 Markdown heading after `## Command reference`.
LEVEL2_HEADING_RE = re.compile(r"^##\s+", re.MULTILINE)

# Matches a Markdown table row whose first column contains a backticked `ord <cmd>`
# (tolerating extra whitespace and optional arguments inside the backticks).
README_COMMAND_ROW_RE = re.compile(
    r"^\|\s*`ord\s+([a-z][a-z0-9-]*)(?:\s+[^`]*)?`\s*\|",
    re.MULTILINE,
)

# Matches a stated command count in the `## Command reference` intro paragraph
# (e.g. "The `ord` CLI ships 39 local commands...").
README_COMMAND_COUNT_RE = re.compile(
    r"\b(\d+)\s+(?:local\s+|top-level\s+|built-in\s+|shipped\s+)?commands\b",
    re.IGNORECASE,
)

# Matches #[command(..., name = "custom-name", ...)]
COMMAND_NAME_ATTR_RE = re.compile(r'#\[command\([^]]*\bname\s*=\s*"([^"]+)"')


def strip_rust_comments(source: str) -> str:
    """Remove // line comments and /* ... */ block comments while preserving newlines."""
    out: list[str] = []
    i = 0
    n = len(source)
    in_string = False
    while i < n:
        ch = source[i]
        nxt = source[i + 1] if i + 1 < n else ""
        if in_string:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(nxt)
                i += 2
                continue
            if ch == '"':
                in_string = False
            i += 1
            continue
        if ch == '"':
            in_string = True
            out.append(ch)
            i += 1
            continue
        if ch == "/" and nxt == "/":
            i += 2
            while i < n and source[i] != "\n":
                i += 1
            continue
        if ch == "/" and nxt == "*":
            depth = 1
            i += 2
            while i < n and depth > 0:
                if source[i] == "/" and i + 1 < n and source[i + 1] == "*":
                    depth += 1
                    i += 2
                elif source[i] == "*" and i + 1 < n and source[i + 1] == "/":
                    depth -= 1
                    i += 2
                else:
                    if source[i] == "\n":
                        out.append("\n")
                    i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def pascal_to_kebab(name: str) -> str:
    """Convert a Rust enum variant name (PascalCase) to clap's default kebab-case."""
    step1 = re.sub(r"(.)([A-Z][a-z]+)", r"\1-\2", name)
    return re.sub(r"([a-z0-9])([A-Z])", r"\1-\2", step1).lower()


def extract_cli_commands(main_rs_text: str) -> list[str]:
    """Extract all top-level clap `enum Command` subcommand names from main.rs."""
    stripped = strip_rust_comments(main_rs_text)
    match = re.search(r"\benum\s+Command\s*\{", stripped)
    if not match:
        raise ValueError("could not locate `enum Command {` in main.rs")

    start = match.end()
    depth = 1
    i = start
    while i < len(stripped) and depth > 0:
        if stripped[i] == "{":
            depth += 1
        elif stripped[i] == "}":
            depth -= 1
        i += 1
    if depth != 0:
        raise ValueError("unclosed braces while parsing `enum Command`")

    body = stripped[start : i - 1]
    commands: list[str] = []
    pending_name: str | None = None

    # Split top-level comma-separated entries inside `enum Command { ... }`.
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

    for entry in entries:
        text = entry.strip()
        if not text:
            continue
        attr_match = COMMAND_NAME_ATTR_RE.search(text)
        pending_name = attr_match.group(1) if attr_match else None
        # Strip all leading #[...] attributes from the variant entry.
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
        ident_match = re.match(r"([A-Z][A-Za-z0-9_]*)", text[pos:])
        if not ident_match:
            raise ValueError(f"could not parse variant name from entry: {text!r}")
        variant = ident_match.group(1)
        cmd_name = pending_name or pascal_to_kebab(variant)
        commands.append(cmd_name)

    if not commands:
        raise ValueError("found zero variants in `enum Command`")
    return commands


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


def extract_readme_command_reference(readme_text: str) -> tuple[bool, set[str], int | None]:
    """Parse `## Command reference` in README.md.

    Returns (section_found, commands_in_tables, stated_count).
    """
    heading_match = README_COMMAND_REF_HEADING_RE.search(readme_text)
    if not heading_match:
        return False, set(), None

    section_start = heading_match.end()
    next_heading = LEVEL2_HEADING_RE.search(readme_text, section_start)
    section = readme_text[section_start : next_heading.start()] if next_heading else readme_text[section_start:]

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

    readme_commands = {match.group(1) for match in README_COMMAND_ROW_RE.finditer(section)}
    return True, readme_commands, stated_count


def discover_action_readmes(root: Path = ROOT) -> tuple[Path, ...]:
    """Return sorted public GitHub Action README paths under `actions/*/README.md`."""
    actions_dir = root / "actions"
    if not actions_dir.is_dir():
        return ()
    return tuple(sorted(actions_dir.glob("*/README.md")))


def check_coverage(
    main_rs: Path = CLI_MAIN,
    guides: tuple[Path, ...] = USER_GUIDES,
    readme: Path = README,
    root: Path = ROOT,
    action_readmes: tuple[Path, ...] | None = None,
) -> tuple[list[str], dict[str, list[str]], list[str]]:
    """Return (cli_commands, documented_map, errors)."""
    errors: list[str] = []
    if not main_rs.is_file():
        return [], {}, [f"CLI source not found: {main_rs.as_posix()}"]

    missing_guides = [g for g in guides if not g.is_file()]
    for guide in missing_guides:
        errors.append(f"Expected public user guide is missing: {guide.as_posix()}")

    cli_commands = extract_cli_commands(main_rs.read_text(encoding="utf-8"))
    present_guides = tuple(g for g in guides if g.is_file())
    documented = extract_documented_commands(present_guides, root=root)

    guide_list = ", ".join(
        g.resolve().relative_to(root.resolve()).as_posix()
        if g.exists()
        else g.as_posix()
        for g in guides
    )

    for cmd in cli_commands:
        if cmd not in documented:
            errors.append(
                f"Undocumented top-level `ord {cmd}` command: add a `### `ord {cmd} ...`` "
                f"section to the appropriate user guide ({guide_list})."
            )

    if readme.is_file():
        readme_text = readme.read_text(encoding="utf-8")
        for guide in present_guides:
            rel = guide.resolve().relative_to(root.resolve()).as_posix()
            if f"({rel})" not in readme_text:
                errors.append(
                    f"Public user guide `{rel}` is not linked from README.md."
                )

        section_found, readme_commands, stated_count = extract_readme_command_reference(readme_text)
        if not section_found:
            errors.append(
                "README.md is missing a `## Command reference` section."
            )
        else:
            if stated_count is not None and stated_count != len(cli_commands):
                errors.append(
                    f"README.md `## Command reference` states {stated_count} commands, "
                    f"but `enum Command` defines {len(cli_commands)}."
                )
            cli_command_set = set(cli_commands)
            for cmd in cli_commands:
                if cmd not in readme_commands:
                    errors.append(
                        f"Top-level `ord {cmd}` command is missing from README.md "
                        f"`## Command reference` tables."
                    )
            for extra_cmd in sorted(readme_commands - cli_command_set):
                errors.append(
                    f"Command `ord {extra_cmd}` in README.md `## Command reference` "
                    f"tables is not defined in `enum Command`."
                )

        resolved_action_readmes = (
            discover_action_readmes(root) if action_readmes is None else action_readmes
        )
        for action_readme in resolved_action_readmes:
            if not action_readme.is_file():
                errors.append(
                    f"Expected public GitHub Action README is missing: {action_readme.as_posix()}"
                )
                continue
            rel = action_readme.resolve().relative_to(root.resolve()).as_posix()
            if f"({rel})" not in readme_text:
                errors.append(
                    f"Public GitHub Action README `{rel}` is not linked from README.md."
                )
    else:
        errors.append(f"README not found: {readme.as_posix()}")

    return cli_commands, documented, errors


def main() -> int:
    cli_commands, documented, errors = check_coverage()
    if errors:
        print("CLI user-guide documentation coverage check FAILED:", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 1

    covered = sum(1 for cmd in cli_commands if cmd in documented)
    action_count = len(discover_action_readmes())
    print(
        f"CLI user-guide documentation coverage OK: {covered}/{len(cli_commands)} "
        f"top-level `ord` commands documented across {len(USER_GUIDES)} public user guides, "
        f"README.md command reference tables, and {action_count} public action READMEs."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
