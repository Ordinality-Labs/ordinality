#!/usr/bin/env python3
"""Verify workspace Cargo.toml target invariants for test and bench harnesses.

Usage:
    python3 scripts/check-manifest-targets.py [--root <repo-root>]

Checks:
1. Every `[lib]` or `[[bin]]` with `test = false` must also set `bench = false`.
2. Every `[lib]` with `test = false` must not contain `#[cfg(...test...)]`
   attributes in its `src/` directory (ignoring comments and string literals).
3. No workspace manifest may declare a `[[bench]]` target while workspace
   Clippy invocations in `scripts/check.sh`, `scripts/check.ps1`, or
   `.github/workflows/check.yml` exclude `--benches`.
"""

from __future__ import annotations

import argparse
import glob
import re
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

CFG_START_RE = re.compile(r"#\s*!?\s*\[\s*cfg\s*\(")
TEST_IDENT_RE = re.compile(r"\btest\b")
WORKSPACE_CLIPPY_RE = re.compile(
    r"cargo[^\n]*clippy[^\n]*--workspace[^\n]*",
)


def strip_comments_and_strings(source: str) -> str:
    """Replace Rust comments, strings, and char/byte literals with spaces while preserving newlines."""
    out: list[str] = []
    i = 0
    n = len(source)

    while i < n:
        ch = source[i]
        nxt = source[i + 1] if i + 1 < n else ""

        if ch == "/" and nxt == "/":
            out.append("  ")
            i += 2
            while i < n and source[i] != "\n":
                out.append(" ")
                i += 1
            continue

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


def find_cfg_test_lines(source: str) -> list[int]:
    """Return 1-based line numbers of `#[cfg(...test...)]` attributes in Rust source."""
    if "test" not in source or "cfg" not in source or "#" not in source:
        return []
    stripped = strip_comments_and_strings(source)
    lines: list[int] = []
    for match in CFG_START_RE.finditer(stripped):
        start_paren = match.end() - 1
        depth = 1
        i = match.end()
        n = len(stripped)
        while i < n and depth > 0:
            if stripped[i] == "(":
                depth += 1
            elif stripped[i] == ")":
                depth -= 1
            i += 1
        body = stripped[start_paren + 1 : i - 1]
        if TEST_IDENT_RE.search(body):
            line_no = stripped.count("\n", 0, match.start()) + 1
            lines.append(line_no)
    return lines


def resolve_workspace_manifests(root: Path) -> list[Path]:
    """Return all workspace member Cargo.toml paths (plus root if it has [package])."""
    root_toml = root / "Cargo.toml"
    if not root_toml.is_file():
        return []
    data = tomllib.loads(root_toml.read_text(encoding="utf-8"))
    manifests: list[Path] = []
    seen: set[Path] = set()

    if "package" in data:
        manifests.append(root_toml)
        seen.add(root_toml.resolve())

    ws = data.get("workspace", {})
    exclude_patterns = ws.get("exclude", [])
    excluded: set[Path] = set()
    for pat in exclude_patterns:
        for match in glob.glob(str(root / pat)):
            excluded.add(Path(match).resolve())

    for member in ws.get("members", []):
        for match in sorted(glob.glob(str(root / member))):
            member_dir = Path(match).resolve()
            if member_dir in excluded:
                continue
            cargo_toml = member_dir / "Cargo.toml"
            if cargo_toml.is_file() and cargo_toml.resolve() not in seen:
                manifests.append(cargo_toml)
                seen.add(cargo_toml.resolve())

    return manifests


def workspace_clippy_excludes_benches(root: Path) -> list[str]:
    """Return relative paths of check scripts/workflows whose workspace clippy omits --benches."""
    candidates = [
        "scripts/check.sh",
        "scripts/check.ps1",
        ".github/workflows/check.yml",
    ]
    excluding: list[str] = []
    for rel in candidates:
        path = root / rel
        if not path.is_file():
            continue
        text = path.read_text(encoding="utf-8")
        for match in WORKSPACE_CLIPPY_RE.finditer(text):
            cmd = match.group(0)
            if "--benches" not in cmd and "--all-targets" not in cmd:
                excluding.append(rel)
                break
    return excluding


def check_workspace(root: Path) -> list[str]:
    """Run all manifest target checks and return a list of violation messages."""
    violations: list[str] = []
    manifests = resolve_workspace_manifests(root)
    if not manifests:
        violations.append(f"{root / 'Cargo.toml'}: no workspace member manifests found")
        return violations

    benches_declared: list[tuple[str, str]] = []

    for manifest in manifests:
        rel_manifest = manifest.relative_to(root).as_posix()
        data = tomllib.loads(manifest.read_text(encoding="utf-8"))
        crate_dir = manifest.parent

        # Check [lib]
        lib = data.get("lib")
        if isinstance(lib, dict) and lib.get("test") is False:
            if lib.get("bench") is not False:
                violations.append(
                    f"{rel_manifest}: [lib] sets test = false without bench = false"
                )
            src_dir = crate_dir / "src"
            if src_dir.is_dir():
                for rs_file in sorted(src_dir.rglob("*.rs")):
                    source = rs_file.read_text(encoding="utf-8")
                    bad_lines = find_cfg_test_lines(source)
                    for line_no in bad_lines:
                        rel_rs = rs_file.relative_to(root).as_posix()
                        violations.append(
                            f"{rel_rs}:{line_no}: #[cfg(...test...)] inside [lib] with test = false"
                        )

        # Check [[bin]]
        for idx, bin_entry in enumerate(data.get("bin", [])):
            if isinstance(bin_entry, dict) and bin_entry.get("test") is False:
                if bin_entry.get("bench") is not False:
                    name = bin_entry.get("name", f"bin[{idx}]")
                    violations.append(
                        f"{rel_manifest}: [[bin]] {name!r} sets test = false without bench = false"
                    )

        # Check [[bench]]
        for idx, bench_entry in enumerate(data.get("bench", [])):
            name = (
                bench_entry.get("name", f"bench[{idx}]")
                if isinstance(bench_entry, dict)
                else f"bench[{idx}]"
            )
            benches_declared.append((rel_manifest, str(name)))

    if benches_declared:
        excluding = workspace_clippy_excludes_benches(root)
        if excluding:
            files_str = ", ".join(excluding)
            for rel_manifest, name in benches_declared:
                violations.append(
                    f"{rel_manifest}: [[bench]] {name!r} declared while workspace clippy excludes --benches in {files_str}"
                )

    return violations


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Check workspace Cargo.toml target invariants."
    )
    parser.add_argument(
        "--root",
        type=Path,
        default=ROOT,
        help="Repository root directory (defaults to repo root).",
    )
    args = parser.parse_args(argv)
    root = args.root.resolve()
    violations = check_workspace(root)
    if violations:
        for v in violations:
            print(f"error: {v}", file=sys.stderr)
        return 1
    manifests = resolve_workspace_manifests(root)
    print(f"Manifest target guard passed ({len(manifests)} workspace manifests checked).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
