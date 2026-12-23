#!/usr/bin/env python3
"""Verify that no tracked repository file reintroduces legacy repository layout,
Git ref namespace, commit header, or tree-alias identifiers.

Usage:
    python3 scripts/check-legacy-names.py [path ...]

Defaults to scanning all git-tracked files relative to the repository root.
"""

from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

# Build legacy tokens dynamically so this guard contains no literal matches
# and needs no self-exclusion when scanning all tracked files.
_LEGACY_LOWER = "s" + "or"
_LEGACY_UPPER = "S" + "OR"

PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "repository directory",
        re.compile(
            rf"\.{_LEGACY_LOWER}(?:-init-|-tmp-|(?![A-Za-z0-9_]))",
            re.IGNORECASE,
        ),
    ),
    (
        "Git ref namespace",
        re.compile(
            rf"refs/{_LEGACY_LOWER}(?:/|(?![A-Za-z0-9_]))",
            re.IGNORECASE,
        ),
    ),
    (
        "commit header",
        re.compile(
            rf"{_LEGACY_LOWER}[-_]change",
            re.IGNORECASE,
        ),
    ),
    (
        "short-name alias",
        re.compile(
            rf"{_LEGACY_UPPER}~",
            re.IGNORECASE,
        ),
    ),
)


def tracked_files() -> list[Path]:
    raw = subprocess.check_output(
        ["git", "-C", str(ROOT), "ls-files", "-z"],
    )
    paths: list[Path] = []
    for entry in raw.split(b"\x00"):
        if not entry:
            continue
        path = ROOT / entry.decode("utf-8", errors="surrogateescape")
        if path.is_file():
            paths.append(path)
    return paths


def check_file(path: Path) -> list[str]:
    try:
        raw = path.read_bytes()
    except OSError as exc:
        return [f"{path}: unable to read file: {exc}"]
    if b"\x00" in raw:
        return []
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return []

    try:
        rel = path.resolve().relative_to(ROOT).as_posix()
    except ValueError:
        rel = path.as_posix()

    violations: list[str] = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        for label, pattern in PATTERNS:
            match = pattern.search(line)
            if match:
                violations.append(
                    f"{rel}:{lineno}: legacy {label} identifier {match.group(0)!r}"
                )
    return violations


def main(argv: list[str]) -> int:
    if argv:
        targets = [Path(arg) for arg in argv]
    else:
        targets = tracked_files()

    violations: list[str] = []
    for path in targets:
        violations.extend(check_file(path))

    if violations:
        for item in violations:
            print(item, file=sys.stderr)
        print(
            f"FAILED: found {len(violations)} legacy naming violation(s). "
            "Use .ord, refs/ord/, ord-change, and ORD~ instead.",
            file=sys.stderr,
        )
        return 1

    print(f"OK: {len(targets)} tracked files checked; zero legacy naming violations.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
