#!/usr/bin/env python3
"""Fail-closed static guard for single-package vs workspace Cargo feature parity.

Performs two checks across workspace members:
1. Internal feature forwarding (`cargo metadata`): fails when any workspace crate
   disables default features on an internal workspace dependency that defines a
   `default` feature without explicitly enabling `default` on the dependency or
   (for normal/build dependencies) forwarding `<dep>/default` (or
   `<dep>?/default`) from its own `[features] default` table. Dev-only workspace
   crates (referenced only via `kind == "dev"` and defining no `default` feature)
   are exempted on their normal dependencies so `--no-default-features` test
   builds stay isolated.
2. External target feature parity (`cargo tree --locked -e no-build`): compares
   resolved target dependency features for `--workspace` against every
   single-package build (`-p <member>`). When a single-package build resolves an
   external dependency with fewer target features than `--workspace`, Cargo
   compiles a duplicate unit and busts incremental caches.

Usage:
    python3 scripts/check-feature-parity.py [--repo-root <dir>] [--metadata-path <json>]
                                            [--package <name> ...] [--jobs <n>] [--offline]
                                            [--internal-forwarding-only]
"""

from __future__ import annotations

import argparse
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
import contextlib
from dataclasses import dataclass
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_JOBS = min(8, os.cpu_count() or 4)
_ISOLATED_CARGO_HOME_ENTRIES = ("registry", "git", "config.toml", "config")


@dataclass(frozen=True)
class FeatureDrop:
    """One external dependency whose single-package features drop workspace features."""

    member: str
    dependency: str
    package_features: tuple[str, ...]
    workspace_features: tuple[str, ...]
    missing_features: tuple[str, ...]

    def format_error(self) -> str:
        got = ",".join(self.package_features) or "<none>"
        want = ",".join(self.workspace_features) or "<none>"
        missing = ",".join(self.missing_features)
        return (
            f"{self.member}: external dependency `{self.dependency}` drops target feature(s) "
            f"[{missing}] in single-package build (got: [{got}], workspace: [{want}])"
        )


@dataclass(frozen=True)
class UnforwardedInternalDefault:
    """One internal dependency that disables default features without forwarding `default`."""

    member: str
    dependency: str
    dep_key: str
    kind: str | None = None

    def format_error(self) -> str:
        alias = f" (as `{self.dep_key}`)" if self.dep_key != self.dependency else ""
        if self.kind == "dev":
            return (
                f"{self.member}: internal dev-dependency `{self.dependency}`{alias} disables "
                f"default features without enabling `features = [\"default\"]` "
                f"(Cargo cannot forward `[features] default` to dev-dependencies)"
            )
        return (
            f"{self.member}: internal dependency `{self.dependency}`{alias} disables "
            f"default features without forwarding `{self.dep_key}/default` "
            f"(or `{self.dep_key}?/default`) from `[features] default`"
        )


def _default_forwards_dep_default(features: dict[str, list[str]], dep_key: str) -> bool:
    """Return True if `[features] default` transitively enables `<dep_key>/default`."""
    if "default" not in features:
        return False
    targets = {f"{dep_key}/default", f"{dep_key}?/default"}
    visited = {"default"}
    stack = ["default"]
    while stack:
        feat = stack.pop()
        for item in features.get(feat, ()):
            if item in targets:
                return True
            if (
                "/" not in item
                and not item.startswith("dep:")
                and item in features
                and item not in visited
            ):
                visited.add(item)
                stack.append(item)
    return False


def find_unforwarded_internal_defaults(
    metadata: dict[str, object],
    packages: list[str] | None = None,
) -> list[UnforwardedInternalDefault]:
    """Find workspace crates that disable default features on internal deps without forwarding."""
    raw_member_ids = metadata.get("workspace_members")
    raw_packages = metadata.get("packages")
    if not isinstance(raw_member_ids, list) or not isinstance(raw_packages, list):
        raise ValueError("cargo metadata JSON missing workspace_members or packages list")
    member_id_set = {item for item in raw_member_ids if isinstance(item, str)}
    workspace_by_name: dict[str, dict[str, object]] = {}
    for pkg in raw_packages:
        if not isinstance(pkg, dict):
            continue
        pkg_id = pkg.get("id")
        pkg_name = pkg.get("name")
        if isinstance(pkg_id, str) and pkg_id in member_id_set and isinstance(pkg_name, str):
            workspace_by_name[pkg_name] = pkg
    if not workspace_by_name:
        raise ValueError("cargo metadata JSON yielded no workspace member package names")

    if packages:
        unknown = sorted(set(packages) - set(workspace_by_name))
        if unknown:
            raise ValueError(f"unknown workspace package(s): {', '.join(unknown)}")
        target_members = sorted(set(packages))
    else:
        target_members = sorted(workspace_by_name)

    referenced_as_dev: set[str] = set()
    referenced_as_non_dev: set[str] = set()
    for pkg in workspace_by_name.values():
        raw_deps = pkg.get("dependencies")
        if not isinstance(raw_deps, list):
            continue
        for dep in raw_deps:
            if not isinstance(dep, dict) or dep.get("source") is not None:
                continue
            dep_name = dep.get("name")
            if not isinstance(dep_name, str) or dep_name not in workspace_by_name:
                continue
            if dep.get("kind") == "dev":
                referenced_as_dev.add(dep_name)
            else:
                referenced_as_non_dev.add(dep_name)

    dev_only_workspace_crates: set[str] = set()
    for crate_name in referenced_as_dev - referenced_as_non_dev:
        crate_features = workspace_by_name[crate_name].get("features")
        if not (isinstance(crate_features, dict) and "default" in crate_features):
            dev_only_workspace_crates.add(crate_name)

    violations: list[UnforwardedInternalDefault] = []
    for member in target_members:
        pkg = workspace_by_name[member]
        raw_features = pkg.get("features")
        features: dict[str, list[str]] = {}
        if isinstance(raw_features, dict):
            for feat_name, feat_items in raw_features.items():
                if isinstance(feat_name, str) and isinstance(feat_items, list):
                    features[feat_name] = [x for x in feat_items if isinstance(x, str)]

        raw_deps = pkg.get("dependencies")
        if not isinstance(raw_deps, list):
            continue
        seen: set[tuple[str, str, str | None]] = set()
        for dep in raw_deps:
            if not isinstance(dep, dict):
                continue
            raw_kind = dep.get("kind")
            dep_kind = raw_kind if isinstance(raw_kind, str) else None
            if member in dev_only_workspace_crates and dep_kind is None:
                continue
            if dep.get("uses_default_features", True):
                continue
            if dep.get("source") is not None:
                continue
            dep_name = dep.get("name")
            if not isinstance(dep_name, str) or dep_name not in workspace_by_name:
                continue
            target_pkg = workspace_by_name[dep_name]
            target_features = target_pkg.get("features")
            if not isinstance(target_features, dict) or "default" not in target_features:
                continue
            dep_features = dep.get("features")
            if isinstance(dep_features, list) and "default" in dep_features:
                continue
            rename = dep.get("rename")
            dep_key = rename if isinstance(rename, str) and rename else dep_name
            if (dep_name, dep_key, dep_kind) in seen:
                continue
            seen.add((dep_name, dep_key, dep_kind))
            if dep_kind == "dev" or not _default_forwards_dep_default(features, dep_key):
                violations.append(
                    UnforwardedInternalDefault(
                        member=member,
                        dependency=dep_name,
                        dep_key=dep_key,
                        kind=dep_kind,
                    )
                )
    return sorted(
        violations,
        key=lambda item: (item.member, item.dependency, item.dep_key, item.kind or ""),
    )


def parse_cargo_tree_features(output: str) -> dict[str, set[str]]:
    """Parse `cargo tree -e no-build --prefix none --format '{p}\\t{f}'` output."""
    features_by_pkg: dict[str, set[str]] = {}
    for raw_line in output.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if line.endswith(" (*)"):
            line = line[:-4]
        pkg_part, _, feat_part = line.partition("\t")
        tokens = pkg_part.split()
        if len(tokens) < 2:
            continue
        pkg_id = f"{tokens[0]} {tokens[1]}"
        feats = {item for item in feat_part.split(",") if item} if feat_part else set()
        features_by_pkg.setdefault(pkg_id, set()).update(feats)
    return features_by_pkg


def find_feature_drops(
    workspace_features: dict[str, set[str]],
    package_features_by_member: dict[str, dict[str, set[str]]],
    workspace_members: set[str],
) -> list[FeatureDrop]:
    """Return all external dependencies that lose features in single-package builds."""
    drops: list[FeatureDrop] = []
    for member in sorted(package_features_by_member):
        pkg_features = package_features_by_member[member]
        for dep_id in sorted(pkg_features):
            dep_name = dep_id.split(" ", 1)[0]
            if dep_name in workspace_members:
                continue
            want = workspace_features.get(dep_id)
            if not want:
                continue
            got = pkg_features[dep_id]
            missing = sorted(want - got)
            if missing:
                drops.append(
                    FeatureDrop(
                        member=member,
                        dependency=dep_id,
                        package_features=tuple(sorted(got)),
                        workspace_features=tuple(sorted(want)),
                        missing_features=tuple(missing),
                    )
                )
    return drops


def extract_workspace_members_from_metadata(metadata: dict[str, object]) -> list[str]:
    """Extract sorted workspace member package names from `cargo metadata` JSON."""
    raw_member_ids = metadata.get("workspace_members")
    raw_packages = metadata.get("packages")
    if not isinstance(raw_member_ids, list) or not isinstance(raw_packages, list):
        raise ValueError("cargo metadata JSON missing workspace_members or packages list")
    member_id_set = {item for item in raw_member_ids if isinstance(item, str)}
    names: list[str] = []
    for pkg in raw_packages:
        if not isinstance(pkg, dict):
            continue
        pkg_id = pkg.get("id")
        pkg_name = pkg.get("name")
        if isinstance(pkg_id, str) and pkg_id in member_id_set and isinstance(pkg_name, str):
            names.append(pkg_name)
    if not names:
        raise ValueError("cargo metadata JSON yielded no workspace member package names")
    return sorted(set(names))


def _inherited_cargo_home() -> Path:
    raw = os.environ.get("CARGO_HOME", "").strip()
    if raw:
        return Path(raw).expanduser().resolve()
    return (Path.home() / ".cargo").resolve()


@contextlib.contextmanager
def _isolated_offline_cargo_home() -> Iterator[Path | None]:
    """Create a temporary CARGO_HOME symlinking read-only cache entries for offline cargo tree.

    Cargo creates `.package-cache` and `.global-cache` inside the temporary directory so
    concurrent offline `cargo tree` processes never contend on `$CARGO_HOME/.package-cache`.
    Falls back to the inherited `CARGO_HOME` (`None`) when the source directory is absent or
    symlink creation fails with `OSError` on restricted platforms.
    """
    source_home = _inherited_cargo_home()
    if not source_home.is_dir():
        yield None
        return
    temp_dir: Path | None = None
    try:
        temp_dir = Path(tempfile.mkdtemp(prefix="ord-cargo-tree-home-"))
        for entry in _ISOLATED_CARGO_HOME_ENTRIES:
            src = source_home / entry
            if src.exists():
                (temp_dir / entry).symlink_to(src, target_is_directory=src.is_dir())
    except OSError:
        if temp_dir is not None:
            shutil.rmtree(temp_dir, ignore_errors=True)
        yield None
        return
    try:
        yield temp_dir
    finally:
        shutil.rmtree(temp_dir, ignore_errors=True)


def _run_cargo(
    repo_root: Path,
    args: list[str],
    *,
    cargo_home: Path | None = None,
) -> subprocess.CompletedProcess[str]:
    env: dict[str, str] | None = None
    if cargo_home is not None:
        env = os.environ.copy()
        env["CARGO_HOME"] = str(cargo_home)
    return subprocess.run(
        ["cargo", *args],
        cwd=repo_root,
        env=env,
        text=True,
        capture_output=True,
        check=False,
    )


def load_workspace_metadata(repo_root: Path, metadata_path: Path | None) -> dict[str, object]:
    """Load `cargo metadata` JSON from a precomputed file or `cargo metadata --no-deps`."""
    if metadata_path is not None:
        loaded = json.loads(metadata_path.read_text(encoding="utf-8"))
        if not isinstance(loaded, dict):
            raise ValueError("cargo metadata JSON root must be an object")
        return loaded

    base_args = ["metadata", "--locked", "--no-deps", "--format-version", "1"]
    proc = _run_cargo(repo_root, [*base_args, "--offline"])
    if proc.returncode != 0:
        proc = _run_cargo(repo_root, base_args)
    if proc.returncode != 0:
        raise RuntimeError(f"cargo metadata failed (exit {proc.returncode}): {proc.stderr.strip()}")
    loaded = json.loads(proc.stdout)
    if not isinstance(loaded, dict):
        raise ValueError("cargo metadata JSON root must be an object")
    return loaded


def resolve_tree_features(
    repo_root: Path,
    selection_args: list[str],
    *,
    offline: bool,
) -> dict[str, set[str]]:
    """Run `cargo tree` for a workspace or single-package selection and parse target features."""
    cmd = [
        "tree",
        "--locked",
        *(["--offline"] if offline else []),
        "-e",
        "no-build",
        "--prefix",
        "none",
        "--format",
        "{p}\t{f}",
        *selection_args,
    ]
    if offline:
        with _isolated_offline_cargo_home() as isolated_cargo_home:
            proc = _run_cargo(repo_root, cmd, cargo_home=isolated_cargo_home)
    else:
        proc = _run_cargo(repo_root, cmd)
    if proc.returncode != 0:
        raise RuntimeError(
            f"cargo {' '.join(cmd)} failed (exit {proc.returncode}): {proc.stderr.strip()}"
        )
    return parse_cargo_tree_features(proc.stdout)


def check_workspace_feature_parity(
    repo_root: Path,
    *,
    metadata_path: Path | None = None,
    packages: list[str] | None = None,
    jobs: int = DEFAULT_JOBS,
    force_offline: bool = False,
    internal_forwarding_only: bool = False,
) -> tuple[list[str], list[FeatureDrop], list[UnforwardedInternalDefault]]:
    """Run internal forwarding and external feature parity checks."""
    metadata = load_workspace_metadata(repo_root, metadata_path)
    all_members = extract_workspace_members_from_metadata(metadata)
    all_member_set = set(all_members)

    if packages:
        unknown = sorted(set(packages) - all_member_set)
        if unknown:
            raise ValueError(f"unknown workspace package(s): {', '.join(unknown)}")
        target_members = sorted(set(packages))
    else:
        target_members = all_members

    unforwarded = find_unforwarded_internal_defaults(metadata, packages=target_members)
    if internal_forwarding_only:
        return target_members, [], unforwarded

    offline = True
    try:
        ws_features = resolve_tree_features(repo_root, ["--workspace"], offline=True)
    except RuntimeError:
        if force_offline:
            raise
        offline = False
        ws_features = resolve_tree_features(repo_root, ["--workspace"], offline=False)

    worker_count = max(1, min(jobs, len(target_members)))
    package_features_by_member: dict[str, dict[str, set[str]]] = {}
    if worker_count == 1:
        for member in target_members:
            package_features_by_member[member] = resolve_tree_features(
                repo_root, ["-p", member], offline=offline
            )
    else:
        with ThreadPoolExecutor(max_workers=worker_count) as pool:
            futures = {
                member: pool.submit(
                    resolve_tree_features, repo_root, ["-p", member], offline=offline
                )
                for member in target_members
            }
            for member, future in futures.items():
                package_features_by_member[member] = future.result()

    drops = find_feature_drops(ws_features, package_features_by_member, all_member_set)
    return target_members, drops, unforwarded


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Verify internal default-feature forwarding and that single-package Cargo "
            "builds do not drop external target features compared to --workspace."
        )
    )
    parser.add_argument(
        "--repo-root",
        default=str(ROOT),
        help="Repository root directory (default: detected from script path).",
    )
    parser.add_argument(
        "--metadata-path",
        default=None,
        help="Optional path to precomputed `cargo metadata --format-version 1` JSON.",
    )
    parser.add_argument(
        "--package",
        action="append",
        dest="packages",
        default=None,
        help="Optional workspace package name to check (repeatable; defaults to all members).",
    )
    parser.add_argument(
        "--jobs",
        type=int,
        default=DEFAULT_JOBS,
        help=f"Parallel `cargo tree` workers (default: {DEFAULT_JOBS}).",
    )
    parser.add_argument(
        "--offline",
        action="store_true",
        help="Require offline `cargo tree` resolution without falling back to network access.",
    )
    parser.add_argument(
        "--internal-forwarding-only",
        action="store_true",
        help="Run only the metadata-based internal default-feature forwarding guard.",
    )
    args = parser.parse_args(argv)
    if args.jobs < 1:
        print("ERROR: --jobs must be >= 1.", file=sys.stderr)
        return 2

    repo_root = Path(args.repo_root).resolve()
    metadata_path = Path(args.metadata_path).resolve() if args.metadata_path else None

    try:
        checked_members, drops, unforwarded = check_workspace_feature_parity(
            repo_root,
            metadata_path=metadata_path,
            packages=args.packages,
            jobs=args.jobs,
            force_offline=args.offline,
            internal_forwarding_only=args.internal_forwarding_only,
        )
    except (OSError, ValueError, RuntimeError, json.JSONDecodeError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    if unforwarded or drops:
        for item in unforwarded:
            print(f"ERROR: {item.format_error()}", file=sys.stderr)
        for drop in drops:
            print(f"ERROR: {drop.format_error()}", file=sys.stderr)
        print(
            f"FAILED: found {len(unforwarded)} unforwarded internal default(s) and "
            f"{len(drops)} single-package external target feature drop(s) "
            f"across {len(checked_members)} workspace crate(s).",
            file=sys.stderr,
        )
        return 1

    if args.internal_forwarding_only:
        print(
            f"Internal feature forwarding check passed (0 unforwarded internal defaults "
            f"across {len(checked_members)} workspace crates)."
        )
        return 0

    print(
        f"Workspace feature parity check passed (0 unforwarded internal defaults, "
        f"0 external target feature drops across {len(checked_members)} workspace crates)."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
