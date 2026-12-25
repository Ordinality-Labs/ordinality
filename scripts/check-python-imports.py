#!/usr/bin/env python3
"""Guardrail: forbid runtime sys.path.insert / sys.path.append mutations in scripts/ and docs/.

All first-party Python modules under ``scripts/`` and ``docs/`` are proper packages
rooted at the repository root (configured via ``pyproject.toml``). Mutating
``sys.path`` at import or execution time obscures module origins from static
analysis and IDE indexers.

Usage:
  python3 scripts/check-python-imports.py                # scan scripts/ and docs/
  python3 scripts/check-python-imports.py path1 path2    # scan explicit files or directories
"""

from __future__ import annotations

import ast
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_SCAN_ROOTS = (ROOT / "scripts", ROOT / "docs")
DISALLOWED_METHODS = frozenset({"insert", "append"})


def iter_python_files(paths: list[str]) -> list[Path]:
    """Return sorted ``.py`` files from explicit CLI paths or default roots."""
    if not paths:
        files: list[Path] = []
        for root in DEFAULT_SCAN_ROOTS:
            if root.is_dir():
                files.extend(p for p in root.rglob("*.py") if "__pycache__" not in p.parts)
        return sorted(set(files))

    selected: list[Path] = []
    for raw in paths:
        candidate = Path(raw)
        if not candidate.is_absolute():
            candidate = ROOT / candidate
        if candidate.is_dir():
            selected.extend(p for p in candidate.rglob("*.py") if "__pycache__" not in p.parts)
        elif candidate.is_file() and candidate.suffix == ".py":
            selected.append(candidate)
    return sorted(set(selected))


def _collect_sys_aliases(tree: ast.AST) -> tuple[set[str], set[str]]:
    """Collect local aliases for ``sys`` and ``sys.path`` within a module."""
    sys_names: set[str] = {"sys"}
    sys_path_names: set[str] = set()

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name == "sys":
                    sys_names.add(alias.asname or alias.name)
        elif isinstance(node, ast.ImportFrom) and node.module == "sys":
            for alias in node.names:
                if alias.name == "path":
                    sys_path_names.add(alias.asname or alias.name)
    return sys_names, sys_path_names


def find_violations_in_source(source: str, display_path: str) -> list[tuple[int, str]]:
    """Return ``(line_no, message)`` violations for ``sys.path.insert`` / ``append``."""
    try:
        tree = ast.parse(source, filename=display_path)
    except SyntaxError as exc:
        line_no = exc.lineno or 1
        return [(line_no, f"failed to parse Python file: {exc.msg}")]

    sys_names, sys_path_names = _collect_sys_aliases(tree)
    violations: list[tuple[int, str]] = []

    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        if not isinstance(func, ast.Attribute) or func.attr not in DISALLOWED_METHODS:
            continue

        target = func.value
        # Matches: sys.path.insert(...) / sys.path.append(...) (including `import sys as s`)
        if (
            isinstance(target, ast.Attribute)
            and target.attr == "path"
            and isinstance(target.value, ast.Name)
            and target.value.id in sys_names
        ):
            violations.append(
                (node.lineno, f"disallowed `{target.value.id}.path.{func.attr}(...)` mutation")
            )
            continue

        # Matches: from sys import path [as p]; p.insert(...) / p.append(...)
        if isinstance(target, ast.Name) and target.id in sys_path_names:
            violations.append(
                (node.lineno, f"disallowed `sys.path.{func.attr}(...)` via alias `{target.id}`")
            )

    violations.sort(key=lambda item: (item[0], item[1]))
    return violations


def check_file(path: Path) -> list[tuple[int, str]]:
    try:
        display_path = path.resolve().relative_to(ROOT).as_posix()
    except ValueError:
        display_path = str(path)
    source = path.read_text(encoding="utf-8", errors="replace")
    return find_violations_in_source(source, display_path)


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    files = iter_python_files(args)
    all_violations: list[tuple[str, int, str]] = []

    for path in files:
        try:
            rel = path.resolve().relative_to(ROOT).as_posix()
        except ValueError:
            rel = str(path)
        for line_no, message in check_file(path):
            all_violations.append((rel, line_no, message))

    if all_violations:
        print(
            f"ERROR: Found {len(all_violations)} disallowed runtime sys.path mutation(s):",
            file=sys.stderr,
        )
        for rel, line_no, message in all_violations:
            print(f"  {rel}:{line_no}: {message}", file=sys.stderr)
        print(
            "Use package-qualified imports (e.g. `from docs.m7 import ...` or `from scripts import ...`) "
            "instead of mutating sys.path at runtime.",
            file=sys.stderr,
        )
        return 1

    print(f"OK: 0 runtime sys.path mutations across {len(files)} Python file(s).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
