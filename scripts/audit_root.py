#!/usr/bin/env python3
"""Shared CLI `--root` / `--repo-root` argument helpers for fast Ordinality audits."""

from __future__ import annotations

import argparse
from collections.abc import Sequence
from pathlib import Path

ROOT_FLAGS: tuple[str, str] = ("--root", "--repo-root")


def add_root_arguments(
    parser: argparse.ArgumentParser,
    *,
    default: Path | None = None,
    help_text: str | None = None,
) -> None:
    """Register `--root` and `--repo-root` aliases on `parser`."""
    parser.add_argument(
        *ROOT_FLAGS,
        dest="root",
        type=Path,
        default=default,
        help=help_text or "Repository root to inspect (defaults to this checkout's repo root).",
    )


def resolve_audit_root(raw_root: Path | None, default_root: Path) -> Path:
    """Resolve and validate an optional `--root` / `--repo-root` argument.

    Raises `ValueError` if an explicit root path does not exist or is not a directory.
    """
    if raw_root is None:
        return default_root.resolve()
    resolved = raw_root.expanduser().resolve()
    if not resolved.is_dir():
        raise ValueError(f"repository root does not exist or is not a directory: {raw_root}")
    return resolved


def extract_root_arg(argv: Sequence[str], default_root: Path) -> Path:
    """Extract and validate `--root` / `--repo-root` from raw `argv` without `argparse`."""
    raw_value: str | None = None
    i = 0
    while i < len(argv):
        arg = argv[i]
        if arg in ROOT_FLAGS:
            if i + 1 >= len(argv):
                raise ValueError(f"{arg} requires a directory path argument")
            raw_value = argv[i + 1]
            i += 2
            continue
        matched_prefix = False
        for flag in ROOT_FLAGS:
            prefix = f"{flag}="
            if arg.startswith(prefix):
                val = arg[len(prefix) :]
                if not val:
                    raise ValueError(f"{flag} requires a non-empty directory path argument")
                raw_value = val
                matched_prefix = True
                break
        if matched_prefix:
            i += 1
            continue
        i += 1
    return resolve_audit_root(Path(raw_value) if raw_value is not None else None, default_root)


def parse_root_and_changed_files_argv(argv: Sequence[str]) -> tuple[Path | None, list[str] | None]:
    """Parse `--root` / `--repo-root` alongside `--changed-files`."""
    raw_root: Path | None = None
    changed: list[str] | None = None
    i = 0
    while i < len(argv):
        arg = argv[i]
        if arg in ROOT_FLAGS:
            if i + 1 >= len(argv):
                raise ValueError(f"{arg} requires a directory path argument")
            raw_root = Path(argv[i + 1])
            i += 2
        elif arg.startswith(("--root=", "--repo-root=")):
            val = arg.split("=", 1)[1]
            if not val:
                raise ValueError(f"{arg.split('=', 1)[0]} requires a non-empty directory path argument")
            raw_root = Path(val)
            i += 1
        elif arg == "--changed-files":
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
    return raw_root, changed
