#!/usr/bin/env python3
"""Verify that all external GitHub Actions in workflows and composite actions
are pinned to full 40-character commit SHAs.

Usage:
    python3 scripts/check-action-pins.py [path ...]

Defaults to scanning `.github/workflows`, `.github/actions`, and `actions`
relative to the repository root. Allows local `./` action paths and `docker://`
references pinned by `@sha256:<64-hex>` digest.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_DIRS = (
    ROOT / ".github" / "workflows",
    ROOT / ".github" / "actions",
    ROOT / "actions",
)

PINNED_ACTION_RE = re.compile(
    r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(/[A-Za-z0-9_./-]+)?@[0-9a-f]{40}$"
)
PINNED_DOCKER_RE = re.compile(r"^docker://.+@sha256:[0-9a-f]{64}$")
USES_LINE_RE = re.compile(r"^\s*(?:-\s+)?uses\s*:\s*(.+)$")
BLOCK_SCALAR_RE = re.compile(r":\s*[|>][+-]?\d*\s*(?:#.*)?$")


def strip_yaml_comment_and_quotes(raw_value: str) -> str:
    """Extract a scalar YAML value, stripping trailing comments and quotes."""
    value = raw_value.strip()
    if not value:
        return ""
    if value[0] in ("'", '"'):
        quote = value[0]
        end = value.find(quote, 1)
        if end != -1:
            return value[1:end].strip()
        return value.strip(quote).strip()
    # Unquoted scalar: `#` starts a comment only when preceded by whitespace.
    for idx, ch in enumerate(value):
        if ch == "#" and (idx == 0 or value[idx - 1].isspace()):
            value = value[:idx]
            break
    return value.strip()


def iter_yaml_files(paths: list[Path]) -> list[Path]:
    files: list[Path] = []
    for path in paths:
        if path.is_file():
            if path.suffix in (".yml", ".yaml"):
                files.append(path)
        elif path.is_dir():
            for child in sorted(path.rglob("*")):
                if child.is_file() and child.suffix in (".yml", ".yaml"):
                    files.append(child)
    return files


def check_file(path: Path) -> tuple[int, list[str]]:
    external_count = 0
    errors: list[str] = []
    block_indent: int | None = None

    try:
        rel = path.resolve().relative_to(ROOT)
    except ValueError:
        rel = path

    lines = path.read_text(encoding="utf-8").splitlines()
    for lineno, line in enumerate(lines, start=1):
        stripped = line.lstrip()
        indent = len(line) - len(stripped)

        if block_indent is not None:
            if not stripped or indent > block_indent:
                continue
            block_indent = None

        if not stripped or stripped.startswith("#"):
            continue

        if BLOCK_SCALAR_RE.search(line):
            block_indent = indent
            continue

        match = USES_LINE_RE.match(line)
        if not match:
            continue

        uses_val = strip_yaml_comment_and_quotes(match.group(1))
        if not uses_val:
            errors.append(f"{rel}:{lineno}: empty uses: directive")
            continue

        if uses_val.startswith("./"):
            continue

        if uses_val.startswith("docker://"):
            if not PINNED_DOCKER_RE.match(uses_val):
                errors.append(
                    f"{rel}:{lineno}: unpinned docker action '{uses_val}' "
                    "(must pin to @sha256:<64-hex>)"
                )
            continue

        external_count += 1
        if not PINNED_ACTION_RE.match(uses_val):
            errors.append(
                f"{rel}:{lineno}: unpinned external action '{uses_val}' "
                "(must pin to a 40-character commit SHA)"
            )

    return external_count, errors


def main(argv: list[str]) -> int:
    targets = [Path(arg) for arg in argv] if argv else list(DEFAULT_DIRS)
    files = iter_yaml_files(targets)

    total_external = 0
    all_errors: list[str] = []

    for path in files:
        count, errors = check_file(path)
        total_external += count
        all_errors.extend(errors)

    if all_errors:
        for err in all_errors:
            print(f"ERROR: {err}", file=sys.stderr)
        return 1

    print(
        f"Action pin check passed ({total_external} external uses directives "
        f"checked across {len(files)} YAML files)."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
