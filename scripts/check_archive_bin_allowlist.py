#!/usr/bin/env python3
"""Fail-closed static guard for the primary nextest archive binary allowlist.

Primary Linux (`scripts/check.sh --ci-build`) and Windows
(`scripts/check.ps1 -CiBuild`) nextest archives build `--tests`, which compiles
each binary target in `.config/nextest-archive-bins.txt` via its package's
integration test target(s) without forcing empty `test = false` harnesses.

This guard enforces three invariants:
1. `.config/nextest-archive-bins.txt` exists, is non-empty, has no duplicates,
   and every allowlisted name corresponds to a workspace binary target under
   `crates/*/Cargo.toml`.
2. Every allowlisted binary belongs to a workspace package with at least one
   default integration test target (`[[test]]` without `required-features`, or
   an auto-discovered `tests/*.rs` / `tests/*/main.rs` target when `autotests`
   is not disabled), guaranteeing Cargo builds it under `--tests`.
3. Every static `CARGO_BIN_EXE_<name>` or `NEXTEST_BIN_EXE_<name>` reference
   in `crates/**/*.rs` names a binary present in
   `.config/nextest-archive-bins.txt`.

Usage:
    python3 scripts/check-archive-bin-allowlist.py [--repo-root <dir>] [path ...]
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import tomllib
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ALLOWLIST_REL = Path(".config") / "nextest-archive-bins.txt"
BIN_ENV_RE = re.compile(r"(?:CARGO_BIN_EXE_|NEXTEST_BIN_EXE_)([A-Za-z0-9_-]+|\{[^}]*\})")
TEST_GIT_SHIM_RE = re.compile(r'\btest_git_shim\s*\(\s*"([A-Za-z0-9_-]+)"\s*\)')

# Precompiled Rust string-literal scanner (mirrors scripts/rust_lexer.py patterns).
_STRING_LITERAL_SCAN_RE = re.compile(
    r"(?P<lcomment>//[^\n]*)"
    r"|(?P<bcomment>/\*[\s\S]*?\*/)"
    r'|(?P<rawstr>[bc]?r(?P<hashes>#*)"(?P<rawbody>[\s\S]*?)"(?P=hashes))'
    r'|(?P<str>[bc]?"(?:\\[\s\S]|[^"\\])*")'
    r"|(?P<char>b?'(?:\\(?:x[0-9a-fA-F]{2}|u\{[0-9a-fA-F_]+\}|[^\n])|[^\\\n'])')"
    r'|(?P<fallback>/\*|[bc]?(?:r#*)?")'
)
_UNESCAPE_RE = re.compile(r"\\([\s\S])")


@dataclass(frozen=True, slots=True)
class WorkspaceManifests:
    bin_packages: dict[str, tuple[str, bool]]
    package_bins: dict[str, set[str]]
    pkg_dirs: dict[str, Path]
    normal_deps: dict[str, set[str]]
    dev_deps: dict[str, set[str]]


def load_allowlist(repo_root: Path) -> tuple[list[str], list[str]]:
    """Return `(allowlist_bins, errors)` from `.config/nextest-archive-bins.txt`."""
    allowlist_path = repo_root / ALLOWLIST_REL
    if not allowlist_path.is_file():
        return [], [f"missing archive binary allowlist at {ALLOWLIST_REL.as_posix()}"]

    bins: list[str] = []
    seen: set[str] = set()
    errors: list[str] = []
    for lineno, raw_line in enumerate(allowlist_path.read_text(encoding="utf-8").splitlines(), start=1):
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue
        if any(ch.isspace() for ch in line):
            errors.append(
                f"{ALLOWLIST_REL.as_posix()}:{lineno}: invalid binary name `{line}` "
                f"(expected one binary name per line)"
            )
            continue
        if line in seen:
            errors.append(
                f"{ALLOWLIST_REL.as_posix()}:{lineno}: duplicate allowlist entry `{line}`"
            )
            continue
        seen.add(line)
        bins.append(line)

    if not bins and not errors:
        errors.append(f"{ALLOWLIST_REL.as_posix()}: allowlist is empty")
    return bins, errors


def package_has_default_integration_test(manifest: Path, data: dict[str, object]) -> bool:
    """Return True if the package defines at least one integration test active under `--tests`."""
    raw_tests = data.get("test", [])
    if isinstance(raw_tests, list):
        for test_entry in raw_tests:
            if not isinstance(test_entry, dict):
                continue
            if test_entry.get("test") is False:
                continue
            required_features = test_entry.get("required-features")
            if isinstance(required_features, list) and required_features:
                continue
            return True

    package = data.get("package", {})
    autotests = package.get("autotests", True) if isinstance(package, dict) else True
    if autotests is False:
        return False

    tests_dir = manifest.parent / "tests"
    if not tests_dir.is_dir():
        return False
    for entry in sorted(tests_dir.iterdir()):
        if entry.is_file() and entry.suffix == ".rs":
            return True
        if entry.is_dir() and (entry / "main.rs").is_file():
            return True
    return False


def load_workspace_manifests(repo_root: Path) -> WorkspaceManifests:
    """Parse each `crates/*/Cargo.toml` once and collect binaries, directories, and deps."""
    crates_dir = repo_root / "crates"
    bin_packages: dict[str, tuple[str, bool]] = {}
    package_bins: dict[str, set[str]] = {}
    pkg_dirs: dict[str, Path] = {}
    raw_normal: dict[str, set[str]] = {}
    raw_dev: dict[str, set[str]] = {}
    if not crates_dir.is_dir():
        return WorkspaceManifests(bin_packages, package_bins, pkg_dirs, {}, {})

    with os.scandir(crates_dir) as it:
        crate_entries = sorted(it, key=lambda e: e.name)

    for entry in crate_entries:
        if not entry.is_dir():
            continue
        crate_dir = Path(entry.path)
        manifest = crate_dir / "Cargo.toml"
        if not manifest.is_file():
            continue
        with open(manifest, "rb") as fh:
            data = tomllib.load(fh)
        pkg_name = data.get("package", {}).get("name")
        rel_manifest = f"crates/{entry.name}/Cargo.toml"

        crate_bins: list[str] = []
        explicit_main = False
        for bin_entry in data.get("bin", []):
            name = bin_entry.get("name")
            if isinstance(name, str) and name:
                crate_bins.append(name)
            if bin_entry.get("path", "src/main.rs") == "src/main.rs":
                explicit_main = True
        if isinstance(pkg_name, str) and pkg_name and not explicit_main:
            if (crate_dir / "src" / "main.rs").is_file():
                crate_bins.append(pkg_name)

        if crate_bins:
            has_it = package_has_default_integration_test(manifest, data)
            for name in crate_bins:
                bin_packages[name] = (rel_manifest, has_it)

        if not isinstance(pkg_name, str) or not pkg_name:
            continue

        package_bins.setdefault(pkg_name, set()).update(crate_bins)
        pkg_dirs[pkg_name] = crate_dir

        normal: set[str] = set()
        dev: set[str] = set()
        sections = [data]
        targets = data.get("target")
        if isinstance(targets, dict):
            sections.extend(cfg for cfg in targets.values() if isinstance(cfg, dict))
        for cfg in sections:
            for key in ("dependencies", "build-dependencies"):
                normal.update(_extract_dep_package_names(cfg.get(key)))
            dev.update(_extract_dep_package_names(cfg.get("dev-dependencies")))
        raw_normal[pkg_name] = normal
        raw_dev[pkg_name] = dev

    known = set(pkg_dirs)
    normal_deps = {pkg: deps & known for pkg, deps in raw_normal.items()}
    dev_deps = {pkg: deps & known for pkg, deps in raw_dev.items()}
    return WorkspaceManifests(bin_packages, package_bins, pkg_dirs, normal_deps, dev_deps)


def discover_workspace_bin_packages(repo_root: Path) -> dict[str, tuple[str, bool]]:
    """Map each workspace binary name to `(manifest_rel_path, has_default_integration_test)`."""
    return load_workspace_manifests(repo_root).bin_packages


def discover_workspace_package_bins(repo_root: Path) -> dict[str, set[str]]:
    """Return `{package_name: {bin_name, ...}}` for every crate under `crates/*/Cargo.toml`."""
    return load_workspace_manifests(repo_root).package_bins


def filter_allowlist_for_packages(
    allowlist_bins: list[str],
    package_bins: dict[str, set[str]],
    packages: list[str],
) -> tuple[list[str], list[str]]:
    """Return `(filtered_bins, errors)` restricted to allowlisted binaries declared by `packages`."""
    errors: list[str] = []
    allowed_in_packages: set[str] = set()
    for pkg in packages:
        if pkg not in package_bins:
            errors.append(f"unknown workspace package `{pkg}` (not declared under crates/*/Cargo.toml)")
            continue
        allowed_in_packages.update(package_bins[pkg])
    if errors:
        return [], errors
    return [bin_name for bin_name in allowlist_bins if bin_name in allowed_in_packages], []


def _iter_string_literals_fallback(source: str) -> list[tuple[str, int]]:
    """Exact character-by-character fallback for nested block comments or unclosed literals."""
    strings: list[tuple[str, int]] = []
    n = len(source)
    i = 0
    line = 1

    while i < n:
        ch = source[i]

        if ch == "\n":
            line += 1
            i += 1
            continue

        # Line comment
        if ch == "/" and i + 1 < n and source[i + 1] == "/":
            nl = source.find("\n", i + 2)
            i = n if nl == -1 else nl
            continue

        # Nested block comment
        if ch == "/" and i + 1 < n and source[i + 1] == "*":
            depth = 1
            i += 2
            while i < n and depth > 0:
                if source[i] == "\n":
                    line += 1
                    i += 1
                elif source[i] == "/" and i + 1 < n and source[i + 1] == "*":
                    depth += 1
                    i += 2
                elif source[i] == "*" and i + 1 < n and source[i + 1] == "/":
                    depth -= 1
                    i += 2
                else:
                    i += 1
            continue

        # Raw string literal: r"...", r#"..."#, br#"..."#, cr#"..."#
        raw_prefix = 1 if ch == "r" else (2 if ch in ("b", "c") and i + 1 < n and source[i + 1] == "r" else 0)
        if raw_prefix:
            j = i + raw_prefix
            while j < n and source[j] == "#":
                j += 1
            if j < n and source[j] == '"':
                start_line = line
                end_seq = '"' + ("#" * (j - i - raw_prefix))
                i = j + 1
                end_idx = source.find(end_seq, i)
                body = source[i:] if end_idx == -1 else source[i:end_idx]
                line += body.count("\n")
                i = n if end_idx == -1 else end_idx + len(end_seq)
                strings.append((body, start_line))
                continue

        # Normal, byte, or C string literal
        if ch == '"' or (ch in ("b", "c") and i + 1 < n and source[i + 1] == '"'):
            start_line = line
            i += 1 if ch == '"' else 2
            buf: list[str] = []
            while i < n:
                c = source[i]
                if c == "\\":
                    if i + 1 < n:
                        nxt = source[i + 1]
                        if nxt == "\n":
                            line += 1
                        buf.append(nxt)
                        i += 2
                    else:
                        i += 1
                    continue
                if c == '"':
                    i += 1
                    break
                if c == "\n":
                    line += 1
                buf.append(c)
                i += 1
            strings.append(("".join(buf), start_line))
            continue

        # Skip char / byte literals so quotes inside `'\"'` don't start strings
        if ch == "'" or (ch == "b" and i + 1 < n and source[i + 1] == "'"):
            start = i + (1 if ch == "'" else 2)
            if start < n:
                if source[start] == "\\":
                    j = start + 2
                    while j < n and source[j] not in ("'", "\n"):
                        j += 1
                    if j < n and source[j] == "'":
                        i = j + 1
                        continue
                elif start + 1 < n and source[start] != "\n" and source[start + 1] == "'":
                    i = start + 2
                    continue

        i += 1

    return strings


def iter_string_literals(source: str) -> list[tuple[str, int]]:
    """Extract `(value, lineno)` for Rust string literals while skipping comments."""
    strings: list[tuple[str, int]] = []
    append = strings.append
    line = 1
    last_pos = 0

    for match in _STRING_LITERAL_SCAN_RE.finditer(source):
        kind = match.lastgroup
        if kind in ("str", "rawstr"):
            start = match.start()
            line += source.count("\n", last_pos, start)
            last_pos = start
            if kind == "str":
                text = match.group(0)
                inner = text[1:-1] if text[0] == '"' else text[2:-1]
                value = _UNESCAPE_RE.sub(r"\1", inner) if "\\" in inner else inner
            else:
                value = match.group("rawbody")
            append((value, line))
        elif kind == "fallback" or (kind == "bcomment" and "/*" in match.group(0)[2:]):
            return _iter_string_literals_fallback(source)

    return strings


def _iter_rs_files_with_rel(base_dir: Path, rel_prefix: str = "") -> list[tuple[Path, str]]:
    """Walk `base_dir` in deterministic sorted order, returning `(path, rel_posix)` pairs."""
    results: list[tuple[Path, str]] = []
    norm_prefix = rel_prefix.replace("\\", "/").strip("/") if rel_prefix else ""

    def _walk(dir_path: str, prefix: str) -> None:
        with os.scandir(dir_path) as it:
            entries = sorted(it, key=lambda e: e.name)
        for entry in entries:
            name = entry.name
            rel = f"{prefix}/{name}" if prefix else name
            if entry.is_dir(follow_symlinks=False):
                _walk(entry.path, rel)
            elif name.endswith(".rs") and entry.is_file(follow_symlinks=True):
                results.append((Path(entry.path), rel))

    _walk(os.fspath(base_dir), norm_prefix)
    return results


def _iter_target_files_with_rel(repo_root: Path, raw_paths: list[str]) -> list[tuple[Path, str | None]]:
    """Collect target `(path, rel_posix_or_none)` entries, failing closed on missing paths."""
    if not raw_paths:
        crates_dir = repo_root / "crates"
        if not crates_dir.is_dir():
            print(f"error: expected crates directory at {crates_dir}", file=sys.stderr)
            sys.exit(2)
        return [(path, rel) for path, rel in _iter_rs_files_with_rel(crates_dir, "crates")]

    files: list[tuple[Path, str | None]] = []
    for raw in raw_paths:
        path = Path(raw)
        if not path.is_absolute():
            path = repo_root / path
        if path.is_file():
            if path.suffix == ".rs":
                files.append((path, None))
        elif path.is_dir():
            files.extend((rs_path, None) for rs_path, _ in _iter_rs_files_with_rel(path))
        else:
            print(f"error: path not found: {raw}", file=sys.stderr)
            sys.exit(2)
    return files


def iter_target_files(repo_root: Path, raw_paths: list[str]) -> list[Path]:
    """Collect target `.rs` files under `crates/`, failing closed on missing paths."""
    return [path for path, _ in _iter_target_files_with_rel(repo_root, raw_paths)]


def _extract_dep_package_names(section: object) -> set[str]:
    if not isinstance(section, dict):
        return set()
    names: set[str] = set()
    for dep_key, dep_spec in section.items():
        if not isinstance(dep_key, str) or not dep_key:
            continue
        if isinstance(dep_spec, dict) and isinstance(dep_spec.get("package"), str) and dep_spec["package"]:
            names.add(dep_spec["package"])
        else:
            names.add(dep_key)
    return names


def discover_workspace_crate_graph(
    repo_root: Path,
) -> tuple[dict[str, Path], dict[str, set[str]], dict[str, set[str]]]:
    """Return `(pkg_dirs, normal_deps, dev_deps)` for every crate under `crates/*/Cargo.toml`.

    `normal_deps` includes `dependencies` and `build-dependencies` (plus target-specific
    sections), while `dev_deps` includes `dev-dependencies` (plus target-specific sections).
    """
    manifests = load_workspace_manifests(repo_root)
    return manifests.pkg_dirs, manifests.normal_deps, manifests.dev_deps


def scan_file_bin_references(
    path: Path,
    repo_root: Path,
    allowlist: set[str],
    resolved_root: Path | None = None,
    rel_posix: str | None = None,
) -> tuple[set[str], list[str]]:
    """Return `(referenced_allowlisted_bins, violations)` for one Rust source file."""
    if rel_posix is None:
        root = resolved_root if resolved_root is not None else repo_root.resolve()
        root_str, path_str = os.fspath(root), os.fspath(path)
        prefix = root_str if root_str.endswith(os.sep) else root_str + os.sep
        if path_str.startswith(prefix) and ".." not in path_str:
            rel_posix = path_str[len(prefix) :].replace("\\", "/")
            if os.sep not in ("/", "\\"):
                rel_posix = rel_posix.replace(os.sep, "/")
        else:
            try:
                rel_posix = path.resolve().relative_to(root).as_posix()
            except ValueError:
                return set(), []
    elif "\\" in rel_posix:
        rel_posix = rel_posix.replace("\\", "/")

    if not rel_posix.startswith("crates/") or len(rel_posix) <= len("crates/"):
        return set(), []

    raw = path.read_bytes()
    has_bin_env = b"CARGO_BIN_EXE_" in raw or b"NEXTEST_BIN_EXE_" in raw
    has_git_shim = b"test_git_shim" in raw
    if not has_bin_env and not has_git_shim:
        return set(), []

    source = raw.decode("utf-8", errors="surrogateescape")
    referenced: set[str] = set()
    violations: list[str] = []
    seen_on_line: set[tuple[int, str]] = set()
    if has_bin_env:
        for literal, lineno in iter_string_literals(source):
            if "CARGO_BIN_EXE_" not in literal and "NEXTEST_BIN_EXE_" not in literal:
                continue
            for match in BIN_ENV_RE.finditer(literal):
                bin_name = match.group(1)
                # Ignore dynamic format templates such as `CARGO_BIN_EXE_{name}`.
                if bin_name.startswith("{") and bin_name.endswith("}"):
                    continue
                if bin_name in allowlist:
                    referenced.add(bin_name)
                elif (lineno, bin_name) not in seen_on_line:
                    seen_on_line.add((lineno, bin_name))
                    violations.append(
                        f"{rel_posix}:{lineno}: `{match.group(0)}` references binary "
                        f"`{bin_name}` missing from `{ALLOWLIST_REL.as_posix()}`"
                    )
    if has_git_shim:
        for match in TEST_GIT_SHIM_RE.finditer(source):
            bin_name = match.group(1)
            lineno = source.count("\n", 0, match.start()) + 1
            if bin_name in allowlist:
                referenced.add(bin_name)
            elif (lineno, bin_name) not in seen_on_line:
                seen_on_line.add((lineno, bin_name))
                violations.append(
                    f"{rel_posix}:{lineno}: `test_git_shim({bin_name!r})` references binary "
                    f"`{bin_name}` missing from `{ALLOWLIST_REL.as_posix()}`"
                )
    return referenced, violations


def check_file(
    path: Path,
    repo_root: Path,
    allowlist: set[str],
    resolved_root: Path | None = None,
    rel_posix: str | None = None,
) -> list[str]:
    """Check one Rust source file for `CARGO_BIN_EXE_*` / `NEXTEST_BIN_EXE_*` refs."""
    _, violations = scan_file_bin_references(
        path, repo_root, allowlist, resolved_root=resolved_root, rel_posix=rel_posix
    )
    return violations


def discover_crate_binary_dependencies(
    repo_root: Path,
    allowlist: set[str],
    crate_graph: tuple[dict[str, Path], dict[str, set[str]], dict[str, set[str]]] | None = None,
) -> tuple[dict[str, list[str]], list[str]]:
    """Map each workspace crate to allowlisted binaries its own tests may invoke.

    Matches Cargo's compilation graph: when testing crate `P`, Cargo compiles `P`'s own
    sources and tests plus the library (`src/`) and transitive normal/build dependencies
    of every crate in `P`'s direct `dependencies`, `build-dependencies`, and
    `dev-dependencies`. A dependency's own `tests/` and `dev-dependencies` are never
    compiled into `P`'s tests and therefore do not propagate into `P`.
    """
    resolved_root = repo_root.resolve()
    if crate_graph is None:
        pkg_dirs, normal_deps, dev_deps = discover_workspace_crate_graph(resolved_root)
    else:
        pkg_dirs, normal_deps, dev_deps = crate_graph
    all_direct: dict[str, set[str]] = {pkg: set() for pkg in pkg_dirs}
    lib_direct: dict[str, set[str]] = {pkg: set() for pkg in pkg_dirs}
    violations: list[str] = []
    for pkg, crate_dir in sorted(pkg_dirs.items()):
        crate_rel = f"crates/{crate_dir.name}"
        for rs_file, crate_rel_posix in _iter_rs_files_with_rel(crate_dir):
            refs, file_violations = scan_file_bin_references(
                rs_file,
                resolved_root,
                allowlist,
                resolved_root=resolved_root,
                rel_posix=f"{crate_rel}/{crate_rel_posix}",
            )
            if refs:
                all_direct[pkg].update(refs)
                if crate_rel_posix.startswith("src/"):
                    lib_direct[pkg].update(refs)
            if file_violations:
                violations.extend(file_violations)

    lib_closure: dict[str, set[str]] = {pkg: set(refs) for pkg, refs in lib_direct.items()}
    changed = True
    while changed:
        changed = False
        for pkg, deps in normal_deps.items():
            pkg_bins = lib_closure[pkg]
            for dep in deps:
                dep_bins = lib_closure.get(dep)
                if dep_bins and not dep_bins.issubset(pkg_bins):
                    pkg_bins.update(dep_bins)
                    changed = True

    closure: dict[str, set[str]] = {}
    for pkg in pkg_dirs:
        required = set(all_direct[pkg])
        for dep in normal_deps[pkg] | dev_deps[pkg]:
            required.update(lib_closure.get(dep, ()))
        closure[pkg] = required

    return {pkg: sorted(bins) for pkg, bins in sorted(closure.items())}, violations


def required_bins_for_packages(
    packages: Iterable[str],
    crate_bin_deps: Mapping[str, list[str]],
) -> list[str]:
    """Return sorted unique allowlisted binaries required by `packages`."""
    required: set[str] = set()
    for pkg in packages:
        required.update(crate_bin_deps.get(pkg, ()))
    return sorted(required)


def provider_packages_for_packages(
    packages: Iterable[str],
    crate_bin_deps: Mapping[str, list[str]],
    package_bins: Mapping[str, set[str]],
) -> tuple[list[str], list[str]]:
    """Return `(extra_provider_packages, errors)` needed to supply allowlisted binaries for `packages`."""
    selected = list(packages)
    selected_set = set(selected)
    errors = [
        f"unknown workspace package `{pkg}` (not declared under crates/*/Cargo.toml)"
        for pkg in selected
        if pkg not in crate_bin_deps
    ]
    if errors:
        return [], errors

    bin_to_pkg = {bin_name: pkg for pkg, bins in package_bins.items() for bin_name in bins}
    extra_providers: set[str] = set()
    for bin_name in required_bins_for_packages(selected, crate_bin_deps):
        provider = bin_to_pkg.get(bin_name)
        if provider is None:
            errors.append(f"required allowlisted binary `{bin_name}` is not declared in any crates/*/Cargo.toml")
        elif provider not in selected_set:
            extra_providers.add(provider)
    return ([], errors) if errors else (sorted(extra_providers), [])


def validate_shard_manifest(
    manifest_path: Path,
    crate_bin_deps: Mapping[str, list[str]],
    allowlist: set[str],
) -> list[str]:
    """Fail closed if any shard or extra archive in `manifest_path` misses a required binary."""
    try:
        raw = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return [f"unable to load shard manifest `{manifest_path}`: {exc}"]
    if not isinstance(raw, dict):
        return [f"shard manifest `{manifest_path}` root must be a JSON object"]

    violations: list[str] = []
    shards = raw.get("shards")
    if not isinstance(shards, dict) or not shards:
        return [f"shard manifest `{manifest_path}` must contain a non-empty `shards` object"]

    sections: list[tuple[str, dict[str, object]]] = [("shard", shards)]
    extra_archives = raw.get("extra_archives")
    if extra_archives is not None:
        if not isinstance(extra_archives, dict):
            violations.append(f"shard manifest `{manifest_path}` field `extra_archives` must be an object")
        else:
            sections.append(("extra_archive", extra_archives))

    for section_label, entries in sections:
        for entry_id, entry in sorted(entries.items()):
            if not isinstance(entry, dict):
                violations.append(f"{section_label} `{entry_id}` must be a JSON object")
                continue
            packages = entry.get("packages")
            packaged_bins = entry.get("packaged_bins")
            extra_bins = entry.get("extra_bins", [])
            if not isinstance(packages, list) or not all(isinstance(p, str) for p in packages):
                violations.append(f"{section_label} `{entry_id}` lacks string list `packages`")
                continue
            if not isinstance(packaged_bins, list) or not all(isinstance(b, str) for b in packaged_bins):
                violations.append(f"{section_label} `{entry_id}` lacks string list `packaged_bins`")
                continue
            if not isinstance(extra_bins, list) or not all(isinstance(b, str) for b in extra_bins):
                violations.append(f"{section_label} `{entry_id}` has invalid `extra_bins`")
                continue

            packaged_set = set(packaged_bins)
            for bin_name in sorted(packaged_set - allowlist):
                violations.append(
                    f"{section_label} `{entry_id}` packages non-allowlisted binary `{bin_name}`"
                )
            required = set(required_bins_for_packages(packages, crate_bin_deps)) | set(extra_bins)
            for missing_bin in sorted(required - packaged_set):
                requesters = sorted(p for p in set(packages) if missing_bin in crate_bin_deps.get(p, ()))
                source = f"required by {', '.join(requesters)}" if requesters else "required by extra_bins"
                violations.append(
                    f"{section_label} `{entry_id}` is missing required binary `{missing_bin}` ({source})"
                )
    return violations


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Verify every CARGO_BIN_EXE_* / NEXTEST_BIN_EXE_* reference in crates/ "
            "appears in .config/nextest-archive-bins.txt."
        )
    )
    parser.add_argument("--repo-root", default=str(ROOT), help="Repository root directory (default: detected from script path).")
    parser.add_argument(
        "-p", "--package", action="append", dest="packages", default=[],
        help="Workspace package name(s) used to scope --print-bins, --print-crate-deps, or --print-provider-packages output.",
    )
    parser.add_argument("--print-bins", action="store_true", help="Print allowlisted binary names (one per line), optionally scoped to -p/--package.")
    parser.add_argument("--print-crate-deps", action="store_true", help="Print JSON mapping workspace crates to required allowlisted binaries.")
    parser.add_argument(
        "--print-provider-packages", action="store_true",
        help="Print extra workspace packages (one per line) providing allowlisted binaries required by -p/--package.",
    )
    parser.add_argument(
        "--verify-shard-manifest", type=Path, default=None,
        help="Verify a partitioned shard manifest JSON includes every required binary per shard.",
    )
    parser.add_argument("paths", nargs="*", help="Optional file or directory paths to scan (defaults to all crates/**/*.rs).")
    args = parser.parse_args(argv)
    repo_root = Path(args.repo_root).resolve()

    allowlist_bins, violations = load_allowlist(repo_root)
    allowlist_set = set(allowlist_bins)

    manifests = load_workspace_manifests(repo_root)
    workspace_bin_pkgs = manifests.bin_packages
    package_bins = manifests.package_bins
    if workspace_bin_pkgs:
        for bin_name in allowlist_bins:
            pkg_info = workspace_bin_pkgs.get(bin_name)
            if pkg_info is None:
                violations.append(
                    f"{ALLOWLIST_REL.as_posix()}: allowlisted binary `{bin_name}` "
                    f"is not declared in any crates/*/Cargo.toml"
                )
            else:
                rel_manifest, has_it = pkg_info
                if not has_it:
                    violations.append(
                        f"{ALLOWLIST_REL.as_posix()}: allowlisted binary `{bin_name}` "
                        f"(declared in `{rel_manifest}`) belongs to a package with no "
                        f"default integration test target, so `cargo --tests` will not build it"
                    )

    if args.print_bins:
        selected_bins = allowlist_bins
        if args.packages:
            selected_bins, pkg_errors = filter_allowlist_for_packages(
                allowlist_bins, package_bins, args.packages
            )
            violations.extend(pkg_errors)
        if violations:
            for item in violations:
                print(f"ERROR: {item}", file=sys.stderr)
            return 1
        for bin_name in selected_bins:
            print(bin_name)
        return 0

    if args.print_crate_deps or args.print_provider_packages or args.verify_shard_manifest is not None:
        crate_bin_deps, dep_violations = discover_crate_binary_dependencies(
            repo_root,
            allowlist_set,
            crate_graph=(manifests.pkg_dirs, manifests.normal_deps, manifests.dev_deps),
        )
        violations.extend(dep_violations)
        provider_pkgs: list[str] = []
        if args.print_provider_packages:
            if not args.packages:
                violations.append("--print-provider-packages requires at least one -p/--package")
            else:
                provider_pkgs, provider_errors = provider_packages_for_packages(
                    args.packages, crate_bin_deps, package_bins
                )
                violations.extend(provider_errors)
        if args.verify_shard_manifest is not None:
            violations.extend(
                validate_shard_manifest(args.verify_shard_manifest, crate_bin_deps, allowlist_set)
            )
        if violations:
            for item in violations:
                print(f"ERROR: {item}", file=sys.stderr)
            return 1
        if args.print_provider_packages:
            for pkg in provider_pkgs:
                print(pkg)
            return 0
        if args.print_crate_deps:
            if args.packages:
                unknown = [pkg for pkg in args.packages if pkg not in crate_bin_deps]
                if unknown:
                    for pkg in unknown:
                        print(f"ERROR: unknown workspace package `{pkg}` (not declared under crates/*/Cargo.toml)", file=sys.stderr)
                    return 1
                output_map = {pkg: crate_bin_deps[pkg] for pkg in sorted(set(args.packages)) if crate_bin_deps[pkg]}
            else:
                output_map = {pkg: bins for pkg, bins in crate_bin_deps.items() if bins}
            print(json.dumps(output_map, indent=2, sort_keys=True))
            return 0
        print(f"Shard archive binary manifest check passed ({args.verify_shard_manifest}).")
        return 0

    files = _iter_target_files_with_rel(repo_root, args.paths)
    for path, rel_posix in files:
        violations.extend(
            check_file(path, repo_root, allowlist_set, resolved_root=repo_root, rel_posix=rel_posix)
        )

    if violations:
        for item in violations:
            print(f"ERROR: {item}", file=sys.stderr)
        print(
            f"FAILED: found {len(violations)} archive binary allowlist violation(s) "
            f"across {len(files)} Rust file(s).",
            file=sys.stderr,
        )
        return 1

    print(
        f"Archive binary allowlist check passed ({len(allowlist_bins)} allowlisted binaries, "
        f"0 violations across {len(files)} Rust files)."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
