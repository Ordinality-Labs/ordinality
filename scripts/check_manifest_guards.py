#!/usr/bin/env python3
"""Workspace manifest and test-relocation guardrails.

Enforces three invariants across all workspace members:
1. Every `[lib]` or `[[bin]]` target that sets `test = false` must also set
   `bench = false` so Cargo never compiles an empty benchmark harness.
2. Every `[lib]` target with `test = false` must not contain item-level
   `#[cfg(... test ...)]` attributes in `src/` (comments and string/raw-string
   literals are stripped before scanning so string fixtures never false-positive).
3. No workspace member may define a `[[bench]]` target or `benches/` directory
   while `scripts/check.sh` or `scripts/check.ps1` omits `--benches` /
   `--all-targets` from workspace Clippy.
"""

from __future__ import annotations

import argparse
import re
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

_CFG_ATTR_RE = re.compile(r"#\s*\[\s*cfg\s*\(")
_TEST_IDENT_RE = re.compile(r"\btest\b")


def strip_rust_comments_and_strings(source: str) -> str:
    """Return `source` with Rust comments and string/raw-string literals blanked.

    Newlines are preserved so line numbers remain accurate for diagnostics.
    """
    out: list[str] = []
    i = 0
    n = len(source)

    while i < n:
        ch = source[i]

        # Line comment: // ... \n
        if ch == "/" and i + 1 < n and source[i + 1] == "/":
            i += 2
            while i < n and source[i] != "\n":
                i += 1
            continue

        # Nested block comment: /* ... */
        if ch == "/" and i + 1 < n and source[i + 1] == "*":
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
            out.append(" ")
            continue

        # Raw string / byte raw string / c-raw string: r#"..."#, br#"..."#, cr#"..."#
        raw_prefix = 0
        if ch == "r":
            raw_prefix = 1
        elif ch in ("b", "c") and i + 1 < n and source[i + 1] == "r":
            raw_prefix = 2

        if raw_prefix:
            j = i + raw_prefix
            hashes = 0
            while j < n and source[j] == "#":
                hashes += 1
                j += 1
            if j < n and source[j] == '"':
                j += 1
                closer = '"' + ("#" * hashes)
                while j < n:
                    if source.startswith(closer, j):
                        j += len(closer)
                        break
                    if source[j] == "\n":
                        out.append("\n")
                    j += 1
                out.append(" ")
                i = j
                continue

        # Normal string / byte string / c-string: "...", b"...", c"..."
        if ch == '"' or (ch in ("b", "c") and i + 1 < n and source[i + 1] == '"'):
            j = i + (1 if ch == '"' else 2)
            while j < n:
                if source[j] == "\\" and j + 1 < n:
                    if source[j + 1] == "\n":
                        out.append("\n")
                    j += 2
                    continue
                if source[j] == '"':
                    j += 1
                    break
                if source[j] == "\n":
                    out.append("\n")
                j += 1
            out.append(" ")
            i = j
            continue

        # Char / byte char literal (avoid confusing lifetimes like 'a with '"')
        if ch == "'" or (ch == "b" and i + 1 < n and source[i + 1] == "'"):
            start = i + (1 if ch == "'" else 2)
            if start < n and source[start] == "\\":
                end = start + 2
                while end < n and source[end] != "'" and source[end] != "\n":
                    end += 1
                if end < n and source[end] == "'":
                    out.append(" ")
                    i = end + 1
                    continue
            elif start + 1 < n and source[start + 1] == "'" and source[start] != "\n":
                out.append(" ")
                i = start + 2
                continue

        out.append(ch)
        i += 1

    return "".join(out)


def find_cfg_test_lines(source: str) -> list[int]:
    """Return 1-based line numbers of item-level `#[cfg(... test ...)]` attrs."""
    cleaned = strip_rust_comments_and_strings(source)
    hits: list[int] = []
    pos = 0
    n = len(cleaned)
    while True:
        m = _CFG_ATTR_RE.search(cleaned, pos)
        if not m:
            break
        # Walk balanced parentheses inside cfg(...)
        depth = 1
        j = m.end()
        while j < n and depth > 0:
            if cleaned[j] == "(":
                depth += 1
            elif cleaned[j] == ")":
                depth -= 1
            j += 1
        inner = cleaned[m.end() : j - 1]
        if _TEST_IDENT_RE.search(inner):
            line_no = cleaned.count("\n", 0, m.start()) + 1
            hits.append(line_no)
        pos = j
    return hits


def workspace_clippy_omits_benches(repo_root: Path) -> bool:
    """Return True if check.sh or check.ps1 runs workspace clippy without benches."""
    for rel in ("scripts/check.sh", "scripts/check.ps1"):
        p = repo_root / rel
        if not p.is_file():
            continue
        text = p.read_text(encoding="utf-8", errors="replace")
        for line in text.splitlines():
            if "cargo clippy" in line and "--workspace" in line:
                if "--all-targets" not in line and "--benches" not in line:
                    return True
    return False


def check_repo(repo_root: Path) -> list[str]:
    """Validate workspace manifest invariants and return a list of error strings."""
    errors: list[str] = []
    root_toml = repo_root / "Cargo.toml"
    if not root_toml.is_file():
        return [f"missing workspace Cargo.toml at {root_toml}"]

    with root_toml.open("rb") as f:
        ws = tomllib.load(f)

    members = ws.get("workspace", {}).get("members", [])
    omits_benches = workspace_clippy_omits_benches(repo_root)

    for member in members:
        member_dir = repo_root / member
        manifest = member_dir / "Cargo.toml"
        if not manifest.is_file():
            errors.append(f"{member}: missing Cargo.toml")
            continue

        with manifest.open("rb") as f:
            doc = tomllib.load(f)

        rel_manifest = manifest.relative_to(repo_root).as_posix()

        # Invariant 1: [lib] or [[bin]] with test = false must also set bench = false.
        lib = doc.get("lib")
        if isinstance(lib, dict) and lib.get("test") is False and lib.get("bench") is not False:
            errors.append(
                f"{rel_manifest}: [lib] sets test = false without bench = false"
            )

        for idx, bin_tbl in enumerate(doc.get("bin", [])):
            if not isinstance(bin_tbl, dict):
                continue
            if bin_tbl.get("test") is False and bin_tbl.get("bench") is not False:
                name = bin_tbl.get("name", f"bin[{idx}]")
                errors.append(
                    f"{rel_manifest}: [[bin]] {name!r} sets test = false without bench = false"
                )

        # Invariant 2: [lib] test = false must not keep #[cfg(... test ...)] in src/.
        if isinstance(lib, dict) and lib.get("test") is False:
            src_dir = member_dir / "src"
            if src_dir.is_dir():
                for rs in sorted(src_dir.rglob("*.rs")):
                    hits = find_cfg_test_lines(rs.read_text(encoding="utf-8"))
                    for line_no in hits:
                        rel_rs = rs.relative_to(repo_root).as_posix()
                        errors.append(
                            f"{rel_rs}:{line_no}: orphaned #[cfg(...test...)] in [lib] test = false crate"
                        )

        # Invariant 3: no [[bench]] target or benches/ directory while workspace
        # Clippy omits --benches / --all-targets.
        if omits_benches:
            benches_tbl = doc.get("bench", [])
            if benches_tbl:
                errors.append(
                    f"{rel_manifest}: defines [[bench]] target(s) while workspace Clippy omits --benches/--all-targets"
                )
            benches_dir = member_dir / "benches"
            if benches_dir.is_dir() and any(benches_dir.rglob("*.rs")):
                rel_benches = benches_dir.relative_to(repo_root).as_posix()
                errors.append(
                    f"{rel_benches}: contains bench target(s) while workspace Clippy omits --benches/--all-targets"
                )

    return errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--root",
        type=Path,
        default=ROOT,
        help="Repository root directory (default: workspace root).",
    )
    args = parser.parse_args(argv)
    errors = check_repo(args.root.resolve())
    if errors:
        for err in errors:
            print(f"ERROR: {err}", file=sys.stderr)
        return 1
    print("manifest-guards: ok")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
