#!/usr/bin/env python3
"""Static guard preventing empty, ungated, or proliferated test targets in crates and sidecars.

Enforces three invariants across `crates/*` and `sidecars/*`:
1. Every integration test entry (`tests/*.rs` or `tests/*/main.rs`, or explicit
   `[[test]]` path) with a top-level `#![cfg(feature = "...")]` attribute must
   declare a matching `[[test]]` entry in `Cargo.toml` with that feature in
   `required-features`, so default test builds do not link an empty 0-test binary.
2. Every `*-test-support` crate `[lib]` target with zero `#[test]` functions in
   `src/` must set `test = false` under `[lib]` in `Cargo.toml`.
3. Crates must not proliferate standalone `tests/*.rs` integration test binaries
   above `MAX_STANDALONE_INTEGRATION_TESTS`; consolidate them under a single
   `[[test]]` harness (such as `tests/integration/main.rs`) with `autotests = false`.

Usage:
    python3 scripts/check-test-target-hygiene.py [--repo-root <dir>] [path ...]
"""

from __future__ import annotations

import argparse
import os
import re
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CRATE_ROOT_DIRS: tuple[str, ...] = ("crates", "sidecars")
MAX_STANDALONE_INTEGRATION_TESTS = 4

TOP_LEVEL_CFG_FEATURE_RE = re.compile(
    r'#!\s*\[\s*cfg\s*\(\s*feature\s*=\s*"([^"]+)"\s*\)\s*\]'
)
TEST_ATTR_RE = re.compile(
    r"#\s*\[\s*(?:[A-Za-z_][A-Za-z0-9_]*::)*test\b"
)


def strip_comments_and_strings(source: str, *, preserve_strings: bool = False) -> str:
    """Strip Rust comments (and optionally strings/char literals), preserving newlines."""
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
                if preserve_strings:
                    out.append(source[i : j + 1])
                else:
                    out.append(" " * (j - i + 1))
                i = j + 1
                while i < n:
                    if source.startswith(closing, i):
                        out.append(closing if preserve_strings else " " * len(closing))
                        i += len(closing)
                        break
                    if preserve_strings:
                        out.append(source[i])
                    else:
                        out.append("\n" if source[i] == "\n" else " ")
                    i += 1
                continue

        # Byte/char literal (distinguish from lifetimes like `'a`)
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
                        out.append(
                            source[i : j + 1]
                            if preserve_strings
                            else " " * (j + 1 - i)
                        )
                        i = j + 1
                        continue
                elif (
                    start + 1 < n
                    and source[start] != "\n"
                    and source[start + 1] == "'"
                ):
                    out.append(
                        source[i : start + 2]
                        if preserve_strings
                        else " " * (start + 2 - i)
                    )
                    i = start + 2
                    continue

        # Normal string literal: "..."
        if ch == '"':
            out.append('"' if preserve_strings else " ")
            i += 1
            while i < n:
                c = source[i]
                if c == "\\" and i + 1 < n:
                    if preserve_strings:
                        out.append(source[i : i + 2])
                    else:
                        out.append(" ")
                        out.append("\n" if source[i + 1] == "\n" else " ")
                    i += 2
                elif c == '"':
                    out.append('"' if preserve_strings else " ")
                    i += 1
                    break
                else:
                    if preserve_strings:
                        out.append(c)
                    else:
                        out.append("\n" if c == "\n" else " ")
                    i += 1
            continue

        out.append(ch)
        i += 1

    return "".join(out)


def find_top_level_cfg_features(source: str) -> list[tuple[int, str]]:
    """Return `(lineno, feature)` for top-level `#![cfg(feature = "...")]` attributes."""
    # Fast pre-filter before running the lexer.
    if "#!" not in source or "feature" not in source:
        return []

    no_comments = strip_comments_and_strings(source, preserve_strings=True)
    no_strings = strip_comments_and_strings(source, preserve_strings=False)

    # Track brace depth using `no_strings` (same length & line offsets as `no_comments`).
    # Mask out any text at brace depth > 0 so inner attributes inside `mod { ... }` are ignored.
    top_level_chars: list[str] = []
    depth = 0
    for idx, ch in enumerate(no_strings):
        if ch == "{":
            depth += 1
            top_level_chars.append(" ")
        elif ch == "}":
            depth = max(0, depth - 1)
            top_level_chars.append(" ")
        elif depth == 0:
            top_level_chars.append(no_comments[idx])
        else:
            top_level_chars.append("\n" if ch == "\n" else " ")

    top_level = "".join(top_level_chars)
    results: list[tuple[int, str]] = []
    for match in TOP_LEVEL_CFG_FEATURE_RE.finditer(top_level):
        # Ensure the `#!` itself was not inside a string literal.
        if no_strings[match.start() : match.start() + 2] != "#!":
            continue
        lineno = top_level.count("\n", 0, match.start()) + 1
        results.append((lineno, match.group(1)))
    return results


def has_test_attr_in_src(src_dir: Path) -> bool:
    """Return True if any `.rs` file under `src_dir` contains a `#[test]` attribute."""
    if not src_dir.is_dir():
        return False
    for rs_path in sorted(src_dir.rglob("*.rs")):
        if not rs_path.is_file():
            continue
        raw = rs_path.read_text(encoding="utf-8", errors="surrogateescape")
        if "test" not in raw or "#" not in raw:
            continue
        stripped = strip_comments_and_strings(raw, preserve_strings=False)
        if TEST_ATTR_RE.search(stripped):
            return True
    return False


def _rel_posix(path: Path, repo_root: Path) -> str:
    try:
        return path.relative_to(repo_root).as_posix()
    except ValueError:
        return path.as_posix()


def _collect_integration_test_targets(
    crate_dir: Path, data: dict[str, object]
) -> list[tuple[str, Path, dict[str, object] | None]]:
    """Return `(target_name, entry_file, cargo_test_entry)` for active integration tests."""
    package = data.get("package", {})
    autotests = package.get("autotests", True) if isinstance(package, dict) else True

    raw_tests = data.get("test", [])
    by_name: dict[str, dict[str, object]] = {}
    by_path: dict[Path, dict[str, object]] = {}
    if isinstance(raw_tests, list):
        for entry in raw_tests:
            if not isinstance(entry, dict):
                continue
            name = entry.get("name")
            if isinstance(name, str):
                by_name[name] = entry
            raw_path = entry.get("path")
            if isinstance(raw_path, str):
                by_path[(crate_dir / raw_path).resolve()] = entry

    targets: list[tuple[str, Path, dict[str, object] | None]] = []
    seen_files: set[Path] = set()

    if autotests is not False:
        tests_dir = crate_dir / "tests"
        if tests_dir.is_dir():
            for child in sorted(tests_dir.iterdir()):
                if child.is_file() and child.suffix == ".rs":
                    resolved = child.resolve()
                    entry = by_path.get(resolved) or by_name.get(child.stem)
                    targets.append((child.stem, child, entry))
                    seen_files.add(resolved)
                elif child.is_dir() and (child / "main.rs").is_file():
                    main_rs = child / "main.rs"
                    resolved = main_rs.resolve()
                    entry = by_path.get(resolved) or by_name.get(child.name)
                    targets.append((child.name, main_rs, entry))
                    seen_files.add(resolved)

    if isinstance(raw_tests, list):
        for entry in raw_tests:
            if not isinstance(entry, dict):
                continue
            raw_path = entry.get("path")
            name = entry.get("name")
            if isinstance(raw_path, str):
                candidate = crate_dir / raw_path
                resolved = candidate.resolve()
                if candidate.is_file() and resolved not in seen_files:
                    target_name = name if isinstance(name, str) else candidate.stem
                    targets.append((target_name, candidate, entry))
                    seen_files.add(resolved)

    return targets


def check_crate(crate_dir: Path, repo_root: Path) -> list[str]:
    """Check one crate directory under `crates/` or `sidecars/` and return violation messages."""
    manifest_path = crate_dir / "Cargo.toml"
    if not manifest_path.is_file():
        return []

    manifest_rel = _rel_posix(manifest_path, repo_root)
    try:
        data = tomllib.loads(manifest_path.read_text(encoding="utf-8"))
    except tomllib.TOMLDecodeError as exc:
        return [f"{manifest_rel}: failed to parse Cargo.toml: {exc}"]

    violations: list[str] = []
    package = data.get("package", {})
    pkg_name = (
        package.get("name")
        if isinstance(package, dict) and isinstance(package.get("name"), str)
        else crate_dir.name
    )
    autotests = package.get("autotests", True) if isinstance(package, dict) else True

    targets = _collect_integration_test_targets(crate_dir, data)

    # Rule 1: Integration test files with top-level #![cfg(feature = "...")]
    # must declare required-features in Cargo.toml.
    for target_name, entry_file, cargo_entry in targets:
        if cargo_entry is not None and cargo_entry.get("test") is False:
            continue
        raw_source = entry_file.read_text(encoding="utf-8", errors="surrogateescape")
        cfg_features = find_top_level_cfg_features(raw_source)
        if not cfg_features:
            continue

        req_features: set[str] = set()
        if cargo_entry is not None:
            raw_req = cargo_entry.get("required-features")
            if isinstance(raw_req, list):
                req_features = {item for item in raw_req if isinstance(item, str)}

        entry_rel = _rel_posix(entry_file, repo_root)
        for lineno, feat in cfg_features:
            if feat not in req_features:
                violations.append(
                    f'{entry_rel}:{lineno}: top-level #![cfg(feature = "{feat}")] '
                    f'is missing `[[test]] name = "{target_name}"` with '
                    f'`required-features = ["{feat}"]` in {manifest_rel}'
                )

    # Rule 2: *-test-support crates with zero #[test] functions in src/ must set
    # `test = false` under `[lib]`.
    if pkg_name.endswith("-test-support") or crate_dir.name.endswith("-test-support"):
        lib_section = data.get("lib")
        has_lib = (crate_dir / "src" / "lib.rs").is_file() or isinstance(
            lib_section, dict
        )
        lib_test_enabled = (
            lib_section.get("test", True) if isinstance(lib_section, dict) else True
        )
        if has_lib and lib_test_enabled is not False:
            if not has_test_attr_in_src(crate_dir / "src"):
                violations.append(
                    f"{manifest_rel}: `[lib]` test harness is enabled on `{pkg_name}` "
                    "with zero `#[test]` functions in `src/` (set `test = false` under `[lib]`)"
                )

    # Rule 3: Prevent unconsolidated standalone `tests/*.rs` target proliferation.
    tests_dir = crate_dir / "tests"
    if tests_dir.is_dir():
        tests_dir_resolved = tests_dir.resolve()
        standalone_targets = [
            (target_name, entry_file)
            for target_name, entry_file, cargo_entry in targets
            if (cargo_entry is None or cargo_entry.get("test") is not False)
            and entry_file.suffix == ".rs"
            and entry_file.parent.resolve() == tests_dir_resolved
        ]
        if len(standalone_targets) > MAX_STANDALONE_INTEGRATION_TESTS:
            if autotests is not False:
                violations.append(
                    f"{manifest_rel}: `{pkg_name}` has {len(standalone_targets)} standalone "
                    f"`tests/*.rs` integration test binaries with `autotests` enabled "
                    f"(cap: {MAX_STANDALONE_INTEGRATION_TESTS}); set `autotests = false` "
                    "and consolidate them under a single `[[test]]` harness such as "
                    "`tests/integration/main.rs`"
                )
            else:
                violations.append(
                    f"{manifest_rel}: `{pkg_name}` declares {len(standalone_targets)} standalone "
                    f"`tests/*.rs` integration test binaries "
                    f"(cap: {MAX_STANDALONE_INTEGRATION_TESTS}); consolidate them under a "
                    "single `[[test]]` harness such as `tests/integration/main.rs`"
                )

    return violations


def resolve_target_crates(repo_root: Path, paths: list[str]) -> list[Path]:
    """Return sorted crate directories under `crates/` and `sidecars/` to inspect."""
    root_dirs = [
        repo_root / root_name
        for root_name in CRATE_ROOT_DIRS
        if (repo_root / root_name).is_dir()
    ]
    if not root_dirs:
        return []

    if not paths:
        discovered: list[Path] = []
        for root_dir in root_dirs:
            with os.scandir(root_dir) as it:
                for entry in it:
                    if entry.is_dir():
                        discovered.append(Path(entry.path))
        return sorted(discovered, key=lambda p: _rel_posix(p, repo_root))

    selected: dict[Path, Path] = {}
    resolved_roots = [(root_dir, root_dir.resolve()) for root_dir in root_dirs]
    for raw in paths:
        candidate = Path(raw)
        if not candidate.is_absolute():
            candidate = repo_root / candidate
        resolved = candidate.resolve()
        for root_dir, root_resolved in resolved_roots:
            try:
                rel = resolved.relative_to(root_resolved)
            except ValueError:
                continue
            if not rel.parts:
                with os.scandir(root_dir) as it:
                    for entry in it:
                        if entry.is_dir():
                            crate_dir = Path(entry.path)
                            selected[crate_dir.resolve()] = crate_dir
            else:
                crate_dir = root_dir / rel.parts[0]
                if crate_dir.is_dir():
                    selected[crate_dir.resolve()] = crate_dir
            break

    return sorted(selected.values(), key=lambda p: _rel_posix(p, repo_root))


def check_repo(repo_root: Path, paths: list[str] | None = None) -> tuple[int, list[str]]:
    """Run all test-target hygiene checks and return `(checked_crate_count, violations)`."""
    crates = resolve_target_crates(repo_root, paths or [])
    violations: list[str] = []
    for crate_dir in crates:
        violations.extend(check_crate(crate_dir, repo_root))
    return len(crates), violations


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Verify test target hygiene across crates/* and sidecars/*: "
            "feature-gated integration tests declare required-features, "
            "*-test-support [lib] targets with zero tests set test = false, "
            "and standalone tests/*.rs targets do not proliferate above the cap."
        )
    )
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=ROOT,
        help="Repository root directory (defaults to this repository).",
    )
    parser.add_argument(
        "paths",
        nargs="*",
        help="Optional paths to scope the check to touched crates.",
    )
    args = parser.parse_args(argv)
    repo_root = args.repo_root.resolve()
    checked, violations = check_repo(repo_root, args.paths)
    if violations:
        for item in violations:
            print(item, file=sys.stderr)
        print(
            f"FAILED: found {len(violations)} test-target hygiene violation(s) "
            f"across {checked} crate(s).",
            file=sys.stderr,
        )
        return 1
    print(f"ok: checked {checked} crate(s) with zero test-target hygiene violations.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
