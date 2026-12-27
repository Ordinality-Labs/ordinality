#!/usr/bin/env python3
"""Top-level documentation drift checks for `docs/README.md` and `README.md`.

Imported by `scripts/check_cli_docs_coverage.py` (stdlib-only, zero external deps).
Verifies that:
1. `docs/README.md` states the exact visible `ord` command count exposed by `cli.rs`,
2. `README.md` `## Command overview` states the exact visible `ord` command count
   (when a count is stated), and
3. `README.md` does not label any visible `ord` command as hidden from default
   `ord --help`.
"""

from __future__ import annotations

import re
from pathlib import Path

DOCS_COMMAND_COUNT_RE = re.compile(
    r"\b(\d+)\s+"
    r"(?:(?:visible|local|top-level|built-in|shipped)\s+)?"
    r"(?:`?ord`?\s+)?"
    r"commands\b",
    re.IGNORECASE,
)

README_COMMAND_OVERVIEW_HEADING_RE = re.compile(
    r"^##\s+Command overview\s*$",
    re.MULTILINE,
)
NEXT_H2_RE = re.compile(r"^##\s+", re.MULTILINE)

HIDDEN_CLAIM_RE = re.compile(
    r"\bhidden\s+(?:from\s+(?:default\s+)?`?ord\s+--help`?|preview\s+commands?|commands?)\b",
    re.IGNORECASE,
)
HIDDEN_NEGATION_RE = re.compile(
    r"\b(?:not|no\s+longer|never)\s+hidden\b",
    re.IGNORECASE,
)
ORD_COMMAND_REF_RE = re.compile(r"`ord\s+([a-z][a-z0-9-]*)(?:\s+[^`]*)?`")


def _iter_blocks(markdown_text: str) -> list[str]:
    """Split Markdown text into blank-line-separated logical blocks outside code fences."""
    blocks: list[str] = []
    current: list[str] = []
    in_fence = False

    for line in markdown_text.splitlines():
        stripped = line.strip()
        if stripped.startswith(("```", "~~~")):
            in_fence = not in_fence
            if current:
                blocks.append("\n".join(current))
                current = []
            continue
        if in_fence:
            continue
        if not stripped:
            if current:
                blocks.append("\n".join(current))
                current = []
            continue
        current.append(line)

    if current:
        blocks.append("\n".join(current))
    return blocks


def check_docs_readme_command_count(
    docs_readme: Path,
    expected_count: int,
    *,
    doc_label: str = "docs/README.md",
) -> list[str]:
    """Verify `docs/README.md` reports the exact visible `ord` command count."""
    if not docs_readme.is_file():
        return [f"Documentation hub not found: {docs_readme.as_posix()}"]

    text = docs_readme.read_text(encoding="utf-8")
    matches = list(DOCS_COMMAND_COUNT_RE.finditer(text))
    if not matches:
        return [
            f"{doc_label} must state the visible `ord` command count "
            f"(expected {expected_count} visible `ord` commands)."
        ]

    errors: list[str] = []
    for match in matches:
        stated = int(match.group(1))
        if stated != expected_count:
            errors.append(
                f"{doc_label} states {stated} visible `ord` commands, "
                f"but cli.rs exposes {expected_count} visible top-level commands."
            )
    return errors


def check_readme_command_count_and_visibility(
    readme_text: str,
    visible_commands: set[str],
    hidden_commands: set[str],
    *,
    doc_label: str = "README.md",
) -> list[str]:
    """Verify `README.md` command-count overview and hidden-command visibility notes."""
    errors: list[str] = []
    expected_count = len(visible_commands)

    heading = README_COMMAND_OVERVIEW_HEADING_RE.search(readme_text)
    if heading:
        after = readme_text[heading.end() :]
        next_h2 = NEXT_H2_RE.search(after)
        section = after[: next_h2.start()] if next_h2 else after
        for match in DOCS_COMMAND_COUNT_RE.finditer(section):
            stated = int(match.group(1))
            if stated != expected_count:
                errors.append(
                    f"{doc_label} `## Command overview` states {stated} commands, "
                    f"but cli.rs exposes {expected_count} visible top-level commands."
                )

    for block in _iter_blocks(readme_text):
        if not HIDDEN_CLAIM_RE.search(block) or HIDDEN_NEGATION_RE.search(block):
            continue
        reported: set[str] = set()
        for cmd_match in ORD_COMMAND_REF_RE.finditer(block):
            cmd = cmd_match.group(1)
            if cmd in visible_commands and cmd not in hidden_commands and cmd not in reported:
                reported.add(cmd)
                errors.append(
                    f"{doc_label} describes visible command `ord {cmd}` as hidden from "
                    f"default `ord --help`, but cli.rs exposes `ord {cmd}` visibly."
                )

    return errors
