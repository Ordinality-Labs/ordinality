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
_LEGACY_LOWER_BYTES = _LEGACY_LOWER.encode("ascii")
# U+017F (LATIN SMALL LETTER LONG S) is the only non-ASCII Unicode character
# that matches 's', 'o', or 'r' under Python's re.IGNORECASE.
_LONG_S_UTF8 = "\u017f".encode("utf-8")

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

# Anchored on literal _LEGACY_LOWER without re.IGNORECASE so Python's C regex
# engine uses fast prefix search to jump directly to candidate occurrences.
COMBINED_LOWER_PATTERN: re.Pattern[str] = re.compile(
    rf"{_LEGACY_LOWER}(?:"
    r"[-_]change|"
    r"~|"
    rf"(?:(?<=\.{_LEGACY_LOWER})(?:-init-|-tmp-|(?![a-z0-9_])))|"
    rf"(?:(?<=refs/{_LEGACY_LOWER})(?:/|(?![a-z0-9_])))"
    r")"
)


def has_legacy_name_candidate_bytes(raw: bytes) -> bool:
    """Return True if raw file bytes could match any legacy naming pattern."""
    return _LEGACY_LOWER_BYTES in raw.lower() or _LONG_S_UTF8 in raw


def has_legacy_name_candidate_text(text: str) -> bool:
    """Return True if decoded file text could match any legacy naming pattern."""
    lowered = text.lower()
    if "\u017f" in lowered:
        lowered = lowered.replace("\u017f", "s")
    return COMBINED_LOWER_PATTERN.search(lowered) is not None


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
    if not has_legacy_name_candidate_bytes(raw):
        return []
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return []
    if not has_legacy_name_candidate_text(text):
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
