"""Cache serialization and loading helpers for scripts.ci_scope_graph."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Iterable
from pathlib import Path
from typing import NamedTuple

CI_SCOPE_GRAPH_CACHE_ENV = "CI_SCOPE_GRAPH_CACHE_FILE"
GRAPH_CACHE_VERSION = 2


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


def load_workspace_graph_from_cache(
    repo_root: Path, cache_path: Path
) -> WorkspaceGraph | None:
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
    return WorkspaceGraph(
        member_dir_to_pkg=dict(raw_members),
        closures=closures,
        reverse_deps_with_dev=reverse_deps_with_dev,
    )
