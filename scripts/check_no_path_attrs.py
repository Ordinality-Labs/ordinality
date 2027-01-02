#!/usr/bin/env python3
"""Verify that tracked Rust files under `crates/` and `sidecars/` contain no `#[path = ...]` attributes.

Usage:
    python3 scripts/check-no-path-attrs.py [path ...]

Defaults to scanning tracked `.rs` files under `crates/` and `sidecars/`
relative to the repository root. Comments and string literals are ignored.
"""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
from pathlib import Path

try:
    from scripts.audit_root import add_root_arguments, resolve_audit_root
except ModuleNotFoundError:
    from audit_root import add_root_arguments, resolve_audit_root  # type: ignore[import-not-found,no-redef]

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_SCAN_ROOTS: tuple[str, ...] = ("crates", "sidecars")
PATH_ATTR_RE = re.compile(r"#\s*!?\s*\[\s*path\s*=")
_LINE_WS = r"\s*(?:(?://[^\n]*)\s*)*"
# Conservative pre-filter: matches any #[path = ...] / #![path = ...] with
# arbitrary whitespace or line comments, or any block comment starting between
# `#`, `!`, `[`, `path`, and `=` (delegating comment/string verification to
# strip_comments_and_strings). Anchored on literal `#` with disjoint branches
# for fast C-engine scanning without backtracking.
PATH_ATTR_CANDIDATE_RE = re.compile(
    rf"#{_LINE_WS}(?:/\*|!?{_LINE_WS}(?:/\*|\[{_LINE_WS}(?:/\*|path{_LINE_WS}(?:=|/\*))))"
)


def has_path_attr_candidate(raw_text: str) -> bool:
    """Return True if raw Rust source could contain a #[path = ...] attribute."""
    if (
        "path" not in raw_text
        or "#" not in raw_text
        or "[" not in raw_text
        or "=" not in raw_text
    ):
        return False
    return PATH_ATTR_CANDIDATE_RE.search(raw_text) is not None


def strip_comments_and_strings(source: str) -> str:
    """Replace Rust comments, strings, and char/byte literals with spaces while preserving newlines."""
    out: list[str] = []
    i = 0
    n = len(source)

    while i < n:
        ch = source[i]
        nxt = source[i + 1] if i + 1 < n else ""

        # Line comment: // ... \n
        if ch == "/" and nxt == "/":
            out.append("  ")
            i += 2
            while i < n and source[i] != "\n":
                out.append(" ")
                i += 1
            continue

        # Nested block comment: /* ... */
        if ch == "/" and nxt == "*":
            depth = 1
            out.append("  ")
            i += 2
            while i < n and depth > 0:
                if source[i] == "/" and i + 1 < n and source[i + 1] == "*":
                    depth += 1
                    out.append("  ")
                    i += 2
                elif source[i] == "*" and i + 1 < n and source[i + 1] == "/":
                    depth -= 1
                    out.append("  ")
                    i += 2
                elif source[i] == "\n":
                    out.append("\n")
                    i += 1
                else:
                    out.append(" ")
                    i += 1
            continue

        # Raw string literal: r#"..."#, br#"..."#, cr#"..."#
        raw_start = None
        if ch == "r":
            raw_start = i + 1
        elif ch in ("b", "c") and nxt == "r":
            raw_start = i + 2
        if raw_start is not None:
            j = raw_start
            while j < n and source[j] == "#":
                j += 1
            if j < n and source[j] == '"':
                hashes = j - raw_start
                closing = '"' + ("#" * hashes)
                out.append(" " * (j - i + 1))
                i = j + 1
                while i < n:
                    if source.startswith(closing, i):
                        out.append(" " * len(closing))
                        i += len(closing)
                        break
                    out.append("\n" if source[i] == "\n" else " ")
                    i += 1
                continue

        # Byte/char literal (distinguish from lifetimes like `'a` or `'static`)
        if ch == "'" or (ch == "b" and nxt == "'"):
            start = i + (1 if ch == "'" else 2)
            if start < n:
                if (
                    source[start] == "\\"
                    and start + 1 < n
                    and source[start + 1] != "\n"
                ):
                    j = start + 2
                    while j < n and source[j] not in ("'", "\n"):
                        j += 1
                    if j < n and source[j] == "'":
                        out.append(" " * (j + 1 - i))
                        i = j + 1
                        continue
                elif (
                    start + 1 < n
                    and source[start] != "\n"
                    and source[start + 1] == "'"
                ):
                    out.append(" " * (start + 2 - i))
                    i = start + 2
                    continue

        # Normal string literal: "..."
        if ch == '"':
            out.append(" ")
            i += 1
            while i < n:
                c = source[i]
                if c == "\\" and i + 1 < n:
                    out.append(" ")
                    out.append("\n" if source[i + 1] == "\n" else " ")
                    i += 2
                elif c == '"':
                    out.append(" ")
                    i += 1
                    break
                else:
                    out.append("\n" if c == "\n" else " ")
                    i += 1
            continue

        out.append(ch)
        i += 1

    return "".join(out)


def tracked_crate_rs_files(repo_root: Path | None = None) -> list[Path]:
    """Return tracked `.rs` files under `crates/` and `sidecars/`, falling back to filesystem walk."""
    base_root = ROOT if repo_root is None else repo_root
    try:
        proc = subprocess.run(
            ["git", "ls-files", "-z", "--", *DEFAULT_SCAN_ROOTS],
            cwd=base_root,
            check=True,
            capture_output=True,
        )
        entries = [
            base_root / entry.decode("utf-8", errors="surrogateescape")
            for entry in proc.stdout.split(b"\0")
            if entry
        ]
        return sorted(p for p in entries if p.suffix == ".rs" and p.is_file())
    except (OSError, subprocess.CalledProcessError):
        files: list[Path] = []
        for root_name in DEFAULT_SCAN_ROOTS:
            root_dir = base_root / root_name
            if root_dir.is_dir():
                files.extend(p for p in root_dir.rglob("*.rs") if p.is_file())
        return sorted(files)


def iter_target_files(args: list[str], repo_root: Path | None = None) -> list[Path]:
    base_root = ROOT if repo_root is None else repo_root
    if not args:
        return tracked_crate_rs_files(base_root)
    files: list[Path] = []
    for raw in args:
        path = Path(raw)
        if not path.is_absolute():
            path = base_root / path
        if path.is_file():
            if path.suffix == ".rs":
                files.append(path)
        elif path.is_dir():
            files.extend(sorted(p for p in path.rglob("*.rs") if p.is_file()))
        else:
            print(f"error: path not found: {raw}", file=sys.stderr)
            sys.exit(2)
    return files


def check_file(path: Path, repo_root: Path | None = None) -> list[str]:
    base_root = ROOT if repo_root is None else repo_root
    try:
        rel = path.relative_to(base_root)
    except ValueError:
        try:
            rel = path.resolve().relative_to(base_root.resolve())
        except ValueError:
            rel = path
    raw_bytes = path.read_bytes()
    if (
        b"path" not in raw_bytes
        or b"#" not in raw_bytes
        or b"[" not in raw_bytes
        or b"=" not in raw_bytes
    ):
        return []
    raw_text = raw_bytes.decode("utf-8", errors="surrogateescape")
    if not has_path_attr_candidate(raw_text):
        return []
    stripped = strip_comments_and_strings(raw_text)
    violations: list[str] = []
    for match in PATH_ATTR_RE.finditer(stripped):
        lineno = stripped.count("\n", 0, match.start()) + 1
        violations.append(
            f"{rel.as_posix()}:{lineno}: disallowed #[path = ...] attribute"
        )
    return violations


def _parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Verify tracked Rust files under crates/ and sidecars/ contain no #[path = ...] attributes."
    )
    add_root_arguments(parser, default=None)
    parser.add_argument(
        "paths",
        nargs="*",
        help="Optional Rust files or directories to scan (defaults to tracked files under crates/ and sidecars/).",
    )
    return parser.parse_args(argv)


def main(argv: list[str]) -> int:
    parsed = _parse_args(argv)
    if parsed.root is not None:
        try:
            repo_root = resolve_audit_root(parsed.root, ROOT)
        except ValueError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
    else:
        repo_root = ROOT
    files = iter_target_files(parsed.paths, repo_root=repo_root)
    violations: list[str] = []
    for path in files:
        violations.extend(check_file(path, repo_root=repo_root))
    if violations:
        for item in violations:
            print(item, file=sys.stderr)
        print(
            f"FAILED: found {len(violations)} disallowed #[path = ...] attribute(s) "
            f"across {len(files)} Rust file(s).",
            file=sys.stderr,
        )
        return 1
    print(f"ok: scanned {len(files)} Rust files with no #[path = ...] attributes.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
