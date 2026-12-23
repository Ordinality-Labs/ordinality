#!/usr/bin/env python3
"""Enforce a line-count ratchet on production source files.

Usage:
    python3 scripts/check-file-size-ratchet.py
    python3 scripts/check-file-size-ratchet.py --write-baseline

Fails when:
  - any non-allowlisted production source file exceeds `--max-lines` (default 1000), or
  - any allowlisted production source file exceeds its recorded baseline line count.

Production source files covered:
  - Rust files under `crates/*/src/**/*.rs` excluding dedicated test submodule files
    (`tests.rs`, `*_tests.rs`, or files inside any `tests/` directory).
  - Python files under `scripts/**/*.py` and `docs/**/*.py` excluding unit test files
    (`test_*.py` or `*_test.py`).
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_BASELINE = ROOT / "scripts" / "file-size-ratchet-baseline.json"
DEFAULT_MAX_LINES = 1000
SCAN_ROOTS = ("crates", "scripts", "docs")
SKIP_DIRS = frozenset({".git", "target", "__pycache__", ".venv", "venv", "node_modules"})


def is_production_source(rel_posix: str) -> bool:
    """Return True if the POSIX relative path is a tracked production source file."""
    parts = rel_posix.split("/")
    filename = parts[-1]

    if filename.endswith(".rs"):
        # Only Rust files under crates/<pkg>/src/...
        if len(parts) < 4 or parts[0] != "crates" or parts[2] != "src":
            return False
        # Exclude dedicated test submodule files and tests/ directories.
        if filename == "tests.rs" or filename.endswith("_tests.rs"):
            return False
        if "tests" in parts[3:-1]:
            return False
        return True

    if filename.endswith(".py"):
        if parts[0] not in ("scripts", "docs"):
            return False
        if filename.startswith("test_") or filename.endswith("_test.py"):
            return False
        return True

    return False


def count_lines(path: Path) -> int:
    """Count lines in a binary-safe way (handles CRLF and embedded NUL bytes)."""
    return len(path.read_bytes().splitlines())


def iter_production_files(
    root: Path,
    paths: list[str] | None = None,
) -> list[tuple[str, Path]]:
    """Walk default scan roots (or explicit paths) and return sorted (posix_rel_path, abs_path) pairs."""
    resolved_root = root.resolve()
    found: list[tuple[str, Path]] = []
    seen: set[str] = set()

    if paths:
        for raw in paths:
            candidate = Path(raw)
            if not candidate.is_absolute():
                candidate = resolved_root / candidate
            if not candidate.exists():
                raise FileNotFoundError(f"path not found: {raw}")

            if candidate.is_file():
                if not (candidate.name.endswith(".rs") or candidate.name.endswith(".py")):
                    continue
                resolved = candidate.resolve()
                try:
                    rel = resolved.relative_to(resolved_root).as_posix()
                except ValueError:
                    continue
                if rel not in seen and is_production_source(rel):
                    seen.add(rel)
                    found.append((rel, resolved))
            elif candidate.is_dir():
                for dirpath, dirnames, filenames in os.walk(candidate):
                    dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
                    dir_path = Path(dirpath)
                    for name in sorted(filenames):
                        if not (name.endswith(".rs") or name.endswith(".py")):
                            continue
                        full = (dir_path / name).resolve()
                        try:
                            rel = full.relative_to(resolved_root).as_posix()
                        except ValueError:
                            continue
                        if rel not in seen and is_production_source(rel):
                            seen.add(rel)
                            found.append((rel, full))
    else:
        for top in SCAN_ROOTS:
            base = resolved_root / top
            if not base.is_dir():
                continue
            for dirpath, dirnames, filenames in os.walk(base):
                dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
                dir_path = Path(dirpath)
                for name in sorted(filenames):
                    if not (name.endswith(".rs") or name.endswith(".py")):
                        continue
                    full = dir_path / name
                    rel = full.relative_to(resolved_root).as_posix()
                    if rel not in seen and is_production_source(rel):
                        seen.add(rel)
                        found.append((rel, full))

    found.sort(key=lambda item: item[0])
    return found


def load_baseline(path: Path) -> tuple[int, dict[str, int]]:
    raw = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError(f"Baseline {path} must be a JSON object")
    max_lines = int(raw.get("max_lines", DEFAULT_MAX_LINES))
    allowlist_raw = raw.get("allowlist", {})
    if not isinstance(allowlist_raw, dict):
        raise ValueError(f"Baseline {path} 'allowlist' must be a JSON object")
    allowlist: dict[str, int] = {}
    for key, value in allowlist_raw.items():
        if not isinstance(key, str) or not isinstance(value, int) or isinstance(value, bool):
            raise ValueError(f"Invalid allowlist entry in {path}: {key!r}: {value!r}")
        allowlist[key] = value
    return max_lines, allowlist


def write_baseline(root: Path, baseline_path: Path, max_lines: int) -> int:
    entries: dict[str, int] = {}
    for rel, full in iter_production_files(root):
        lines = count_lines(full)
        if lines > max_lines:
            entries[rel] = lines
    payload = {
        "max_lines": max_lines,
        "allowlist": dict(sorted(entries.items())),
    }
    baseline_path.parent.mkdir(parents=True, exist_ok=True)
    baseline_path.write_text(
        json.dumps(payload, indent=2, sort_keys=False) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    print(
        f"Wrote file-size ratchet baseline to {baseline_path} "
        f"({len(entries)} production files over {max_lines} lines)."
    )
    return 0


def check_ratchet(
    root: Path,
    baseline_path: Path,
    max_lines_override: int | None = None,
    paths: list[str] | None = None,
) -> tuple[int, list[str], int]:
    """Check production files (full workspace or explicit paths) against the ratchet baseline.

    Returns (checked_count, violations, allowlisted_active_count).
    """
    baseline_max, allowlist = load_baseline(baseline_path)
    max_lines = max_lines_override if max_lines_override is not None else baseline_max

    files = iter_production_files(root, paths=paths)
    violations: list[str] = []
    allowlisted_active = 0

    for rel, full in files:
        lines = count_lines(full)
        if lines <= max_lines:
            continue
        if rel not in allowlist:
            violations.append(
                f"{rel}: {lines} lines exceeds the {max_lines}-line limit "
                "(new oversized production file; split module or extract tests)"
            )
            continue
        limit = allowlist[rel]
        allowlisted_active += 1
        if lines > limit:
            violations.append(
                f"{rel}: {lines} lines exceeds recorded baseline of {limit} lines "
                f"(+{lines - limit} lines)"
            )

    return len(files), violations, allowlisted_active


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--root",
        type=Path,
        default=ROOT,
        help="Repository root to scan (defaults to repo root).",
    )
    parser.add_argument(
        "--baseline",
        type=Path,
        default=None,
        help="Path to baseline JSON (defaults to <root>/scripts/file-size-ratchet-baseline.json).",
    )
    parser.add_argument(
        "--max-lines",
        type=int,
        default=None,
        help=f"Override line limit for non-allowlisted files (default: baseline value or {DEFAULT_MAX_LINES}).",
    )
    parser.add_argument(
        "--write-baseline",
        action="store_true",
        help="Regenerate the baseline JSON from current production files over --max-lines.",
    )
    parser.add_argument(
        "paths",
        nargs="*",
        metavar="path",
        help="Optional files or directories to check (check mode only; defaults to full workspace).",
    )
    return parser.parse_args(argv)


def main(argv: list[str]) -> int:
    args = parse_args(argv)
    root = args.root.resolve()
    baseline_path = (
        args.baseline.resolve()
        if args.baseline is not None
        else (root / "scripts" / "file-size-ratchet-baseline.json")
    )

    if args.write_baseline:
        if args.paths:
            print(
                "ERROR: --write-baseline cannot be combined with explicit path arguments.",
                file=sys.stderr,
            )
            return 2
        max_lines = args.max_lines if args.max_lines is not None else DEFAULT_MAX_LINES
        return write_baseline(root, baseline_path, max_lines)

    if not baseline_path.is_file():
        print(
            f"ERROR: file-size ratchet baseline not found: {baseline_path}",
            file=sys.stderr,
        )
        return 1

    try:
        checked, violations, allowlisted = check_ratchet(
            root,
            baseline_path,
            args.max_lines,
            paths=args.paths or None,
        )
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"ERROR: failed to run file-size ratchet: {exc}", file=sys.stderr)
        return 1

    if violations:
        for err in violations:
            print(f"ERROR: {err}", file=sys.stderr)
        print(
            f"File-size ratchet failed with {len(violations)} violation(s) "
            f"across {checked} production files.",
            file=sys.stderr,
        )
        return 1

    print(
        f"File-size ratchet passed ({checked} production files checked; "
        f"{allowlisted} allowlisted legacy files within baseline)."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
