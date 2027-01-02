"""Cache serialization and loading helpers for scripts.ci_scope_graph."""

from __future__ import annotations

import hashlib
import json
import math
import tomllib
from collections.abc import Iterable
from pathlib import Path
from typing import NamedTuple


def _load_toml(path: Path) -> dict:
    with path.open("rb") as handle:
        data = tomllib.load(handle)
    if not isinstance(data, dict):
        raise ValueError(f"Expected TOML table in {path}")
    return data


def _has_doctests(member_path: Path, manifest: dict) -> bool:
    pkg = manifest.get("package", {})
    lib = manifest.get("lib")
    if isinstance(lib, dict):
        if lib.get("doctest") is False:
            return False
        crate_types = lib.get("crate-type")
        if isinstance(crate_types, list) and not any(
            ct in ("lib", "rlib", "proc-macro") for ct in crate_types
        ):
            return False
        if "path" in lib:
            return (member_path / str(lib["path"])).is_file()
        return (member_path / "src" / "lib.rs").is_file()

    if isinstance(pkg, dict) and pkg.get("autolib") is False:
        return False
    return (member_path / "src" / "lib.rs").is_file()


def _extract_workspace_deps(
    manifest: dict,
    member_dir: Path,
    repo_root: Path,
    ws_deps: dict,
    member_dir_to_pkg: dict[str, str],
    pkg_to_member_dir: dict[str, str],
    *,
    include_dev: bool,
) -> set[str]:
    dep_table_keys = ["dependencies", "build-dependencies"]
    if include_dev:
        dep_table_keys.append("dev-dependencies")

    tables: list[dict] = []
    for key in dep_table_keys:
        tbl = manifest.get(key)
        if isinstance(tbl, dict):
            tables.append(tbl)

    target_section = manifest.get("target")
    if isinstance(target_section, dict):
        for target_cfg in target_section.values():
            if not isinstance(target_cfg, dict):
                continue
            for key in dep_table_keys:
                tbl = target_cfg.get(key)
                if isinstance(tbl, dict):
                    tables.append(tbl)

    resolved: set[str] = set()
    for tbl in tables:
        for dep_key, dep_spec in tbl.items():
            if not isinstance(dep_spec, dict):
                continue
            pkg_name: str | None = None
            dep_path_str: str | None = None
            path_base: Path = member_dir

            if dep_spec.get("workspace") is True:
                ws_spec = ws_deps.get(dep_key)
                if isinstance(ws_spec, dict) and "path" in ws_spec:
                    dep_path_str = str(ws_spec["path"])
                    path_base = repo_root
                    pkg_name = str(ws_spec.get("package") or dep_key)
                else:
                    continue
            elif "path" in dep_spec:
                dep_path_str = str(dep_spec["path"])
                path_base = member_dir
                pkg_name = str(dep_spec.get("package") or dep_key)
            else:
                continue

            if pkg_name in pkg_to_member_dir:
                resolved.add(pkg_name)
                continue

            if dep_path_str is not None:
                try:
                    rel_member = (path_base / dep_path_str).resolve().relative_to(
                        repo_root.resolve()
                    ).as_posix()
                except ValueError:
                    rel_member = ""
                if rel_member in member_dir_to_pkg:
                    resolved.add(member_dir_to_pkg[rel_member])

    return resolved

CI_SCOPE_GRAPH_CACHE_ENV = "CI_SCOPE_GRAPH_CACHE_FILE"
GRAPH_CACHE_VERSION = 3


class WorkspaceGraph(NamedTuple):
    member_dir_to_pkg: dict[str, str]
    closures: dict[str, tuple[frozenset[str], frozenset[str]]]
    reverse_deps_with_dev: dict[str, frozenset[str]]


def compute_workspace_manifest_fingerprint(
    repo_root: Path, member_dirs: Iterable[str]
) -> str:
    """Compute a deterministic fingerprint over root + member Cargo.toml files and src/lib.rs presence."""
    digest = hashlib.sha256()
    digest.update((repo_root / "Cargo.toml").read_bytes())
    for member_dir in sorted(member_dirs):
        digest.update(b"\0")
        digest.update(member_dir.encode("utf-8"))
        digest.update(b"\0")
        digest.update((repo_root / member_dir / "Cargo.toml").read_bytes())
        digest.update(
            b"1" if (repo_root / member_dir / "src" / "lib.rs").is_file() else b"0"
        )
    return digest.hexdigest()


def serialize_workspace_graph(
    repo_root: Path, graph: WorkspaceGraph
) -> dict[str, object]:
    member_dirs = sorted(graph.member_dir_to_pkg)
    return {
        "version": GRAPH_CACHE_VERSION,
        "fingerprint": compute_workspace_manifest_fingerprint(repo_root, member_dirs),
        "member_dir_to_pkg": dict(graph.member_dir_to_pkg),
        "closures": {
            name: [sorted(roots), sorted(deps)]
            for name, (roots, deps) in graph.closures.items()
        },
        "reverse_deps_with_dev": {
            pkg: sorted(rdeps) for pkg, rdeps in graph.reverse_deps_with_dev.items()
        },
    }


def load_workspace_graph_from_cache_with_fingerprint(
    repo_root: Path, cache_path: Path
) -> tuple[WorkspaceGraph, str] | None:
    if not (repo_root / "Cargo.toml").is_file() or not cache_path.is_file():
        return None
    try:
        payload = json.loads(cache_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(payload, dict) or payload.get("version") != GRAPH_CACHE_VERSION:
        return None
    expected_fp = payload.get("fingerprint")
    raw_members = payload.get("member_dir_to_pkg")
    raw_closures = payload.get("closures")
    raw_rev = payload.get("reverse_deps_with_dev")
    if (
        not isinstance(expected_fp, str)
        or not isinstance(raw_members, dict)
        or not raw_members
        or not isinstance(raw_closures, dict)
        or not isinstance(raw_rev, dict)
    ):
        return None
    if not all(
        isinstance(k, str) and isinstance(v, str) for k, v in raw_members.items()
    ):
        return None
    try:
        actual_fp = compute_workspace_manifest_fingerprint(
            repo_root, raw_members.keys()
        )
    except OSError:
        return None
    if actual_fp != expected_fp:
        return None
    closures: dict[str, tuple[frozenset[str], frozenset[str]]] = {}
    for name, pair in raw_closures.items():
        if (
            not isinstance(name, str)
            or not isinstance(pair, list)
            or len(pair) != 2
            or not isinstance(pair[0], list)
            or not isinstance(pair[1], list)
            or not all(isinstance(x, str) for x in pair[0])
            or not all(isinstance(x, str) for x in pair[1])
        ):
            return None
        closures[name] = (frozenset(pair[0]), frozenset(pair[1]))
    reverse_deps_with_dev: dict[str, frozenset[str]] = {}
    for pkg, rdeps in raw_rev.items():
        if not isinstance(pkg, str) or not isinstance(rdeps, list) or not all(isinstance(x, str) for x in rdeps):
            return None
        reverse_deps_with_dev[pkg] = frozenset(rdeps)
    return (
        WorkspaceGraph(
            member_dir_to_pkg=dict(raw_members),
            closures=closures,
            reverse_deps_with_dev=reverse_deps_with_dev,
        ),
        actual_fp,
    )


def load_workspace_graph_from_cache(
    repo_root: Path, cache_path: Path
) -> WorkspaceGraph | None:
    loaded = load_workspace_graph_from_cache_with_fingerprint(repo_root, cache_path)
    return None if loaded is None else loaded[0]


WINDOWS_PR_CORE_MAX_SHARDS = 6
MACOS_PR_CORE_MAX_SHARDS = 2


class LinuxTestPlan(NamedTuple):
    fail_closed: bool
    packages: tuple[str, ...]
    shard_count: int
    shard_matrix: str


class PrCoreTestPlan(NamedTuple):
    fail_closed: bool
    packages: tuple[str, ...]
    shard_count: int
    shard_matrix: str


def _accumulate_package_weights(
    raw_map: object,
    *,
    skip_packages: set[str] | None = None,
) -> dict[str, float]:
    if not isinstance(raw_map, dict):
        return {}
    totals: dict[str, float] = {}
    for key, val in raw_map.items():
        if (
            isinstance(key, str)
            and isinstance(val, (int, float))
            and not isinstance(val, bool)
            and math.isfinite(val)
            and val > 0
        ):
            pkg = key.split("::", 1)[0]
            if not pkg or (skip_packages is not None and pkg in skip_packages):
                continue
            totals[pkg] = totals.get(pkg, 0.0) + float(val)
    return totals


def load_shard_package_weights(weights_path: Path | None) -> dict[str, float]:
    if weights_path is None or not weights_path.is_file():
        return {}
    try:
        raw = json.loads(weights_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    if not isinstance(raw, dict):
        return {}
    totals = _accumulate_package_weights(raw.get("test_weights_secs"))
    fallback = _accumulate_package_weights(
        raw.get("module_weights_secs"),
        skip_packages=set(totals),
    )
    totals.update(fallback)
    return totals


load_linux_shard_package_weights = load_shard_package_weights


def compute_linux_shard_count(packages: Iterable[str], *, weights_path: Path | None = None) -> int:
    pkg_set = set(packages)
    count = len(pkg_set)
    if count == 0:
        return 4
    count_shards = 1 if count <= 8 else (2 if count <= 20 else (3 if count <= 40 else 4))
    pkg_weights = load_shard_package_weights(weights_path)
    total_weight = sum(pkg_weights.get(pkg, 0.0) for pkg in pkg_set)
    weight_shards = 1 if total_weight < 15.0 else (2 if total_weight < 60.0 else (3 if total_weight < 120.0 else 4))
    return max(count_shards, weight_shards)


def compute_windows_pr_core_shard_count(
    packages: Iterable[str], *, weights_path: Path | None = None
) -> int:
    pkg_set = set(packages)
    if not pkg_set:
        return WINDOWS_PR_CORE_MAX_SHARDS
    pkg_weights = load_shard_package_weights(weights_path)
    if not pkg_weights:
        return WINDOWS_PR_CORE_MAX_SHARDS
    total_weight = sum(pkg_weights.get(pkg, 0.0) for pkg in pkg_set)
    if total_weight < 30.0:
        return 1
    if total_weight < 90.0:
        return 2
    if total_weight < 200.0:
        return 3
    if total_weight < 350.0:
        return 4
    if total_weight < 500.0:
        return 5
    return WINDOWS_PR_CORE_MAX_SHARDS


def compute_macos_pr_core_shard_count(
    packages: Iterable[str], *, weights_path: Path | None = None
) -> int:
    pkg_set = set(packages)
    if not pkg_set:
        return MACOS_PR_CORE_MAX_SHARDS
    pkg_weights = load_shard_package_weights(weights_path)
    if not pkg_weights:
        return MACOS_PR_CORE_MAX_SHARDS
    total_weight = sum(pkg_weights.get(pkg, 0.0) for pkg in pkg_set)
    return 1 if total_weight < 45.0 else MACOS_PR_CORE_MAX_SHARDS


def format_shard_matrix(shard_count: int, *, max_shards: int = 4) -> str:
    clamped = max(1, min(max(1, int(max_shards)), int(shard_count)))
    return "[" + ",".join(str(i) for i in range(1, clamped + 1)) + "]"
