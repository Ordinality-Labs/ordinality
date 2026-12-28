#!/usr/bin/env python3
"""Fail-closed static guard for single-package vs workspace Cargo feature parity.

Compares resolved target dependency features (`cargo tree --locked -e no-build`)
for `--workspace` against every single-package build (`-p <member>`). When a
single-package build resolves an external dependency with fewer target features
than `--workspace`, Cargo compiles a duplicate unit and busts incremental caches
for both local checks and Linux CI adapter builds.

Workspace-internal packages are excluded from comparison because crates such as
`pqvcs-keystore`, `pqvcs-sign`, and test-support crates intentionally opt out of
workspace-internal features (e.g., `pqvcs-kernel/storage` or `mldsa-context`).

Usage:
    python3 scripts/check-feature-parity.py [--repo-root <dir>] [--metadata-path <json>]
                                            [--package <name> ...] [--jobs <n>] [--offline]
"""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
import json
import os
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_JOBS = min(8, os.cpu_count() or 4)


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


def _run_cargo(repo_root: Path, args: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["cargo", *args],
        cwd=repo_root,
        text=True,
        capture_output=True,
        check=False,
    )


def load_workspace_members(repo_root: Path, metadata_path: Path | None) -> list[str]:
    """Load sorted workspace member names from precomputed metadata or `cargo metadata`."""
    if metadata_path is not None:
        metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
        return extract_workspace_members_from_metadata(metadata)

    base_args = ["metadata", "--locked", "--no-deps", "--format-version", "1"]
    proc = _run_cargo(repo_root, [*base_args, "--offline"])
    if proc.returncode != 0:
        proc = _run_cargo(repo_root, base_args)
    if proc.returncode != 0:
        raise RuntimeError(f"cargo metadata failed (exit {proc.returncode}): {proc.stderr.strip()}")
    return extract_workspace_members_from_metadata(json.loads(proc.stdout))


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
) -> tuple[list[str], list[FeatureDrop]]:
    """Run workspace vs single-package feature parity checks and return `(checked_members, drops)`."""
    all_members = load_workspace_members(repo_root, metadata_path)
    all_member_set = set(all_members)

    if packages:
        unknown = sorted(set(packages) - all_member_set)
        if unknown:
            raise ValueError(f"unknown workspace package(s): {', '.join(unknown)}")
        target_members = sorted(set(packages))
    else:
        target_members = all_members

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
    return target_members, drops


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Verify single-package Cargo builds do not drop external target features "
            "compared to --workspace."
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
    args = parser.parse_args(argv)
    if args.jobs < 1:
        print("ERROR: --jobs must be >= 1.", file=sys.stderr)
        return 2

    repo_root = Path(args.repo_root).resolve()
    metadata_path = Path(args.metadata_path).resolve() if args.metadata_path else None

    try:
        checked_members, drops = check_workspace_feature_parity(
            repo_root,
            metadata_path=metadata_path,
            packages=args.packages,
            jobs=args.jobs,
            force_offline=args.offline,
        )
    except (OSError, ValueError, RuntimeError, json.JSONDecodeError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    if drops:
        for drop in drops:
            print(f"ERROR: {drop.format_error()}", file=sys.stderr)
        print(
            f"FAILED: found {len(drops)} single-package external target feature drop(s) "
            f"across {len(checked_members)} workspace crate(s).",
            file=sys.stderr,
        )
        return 1

    print(
        f"Workspace feature parity check passed (0 external target feature drops "
        f"across {len(checked_members)} workspace crates)."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
