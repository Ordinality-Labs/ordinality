"""Offline Cargo workspace-map generator for zero-download orientation.

Parses root `Cargo.toml` and member `crates/*/Cargo.toml` manifests using Python
stdlib `tomllib` (no `cargo` or `rustup` subprocess calls) and fails closed if
workspace members or local path dependencies live outside `crates/`.
"""

from __future__ import annotations

import os

TYPE_CHECKING = False
if TYPE_CHECKING:
    from collections.abc import Callable
    from typing import Any

WORKSPACE_MAP_SCHEMA = "ordinality.workspace-map.v1"
_GLOB_CHARS = frozenset({"*", "?", "[", "]"})
_DEP_TABLE_KEYS: tuple[tuple[str, str], ...] = (
    ("dependencies", "dependencies"),
    ("dev-dependencies", "devDependencies"),
    ("build-dependencies", "buildDependencies"),
)


def _dir_prefix(resolved_dir: str) -> str:
    return resolved_dir if resolved_dir.endswith(os.sep) else resolved_dir + os.sep


def _can_normpath_rel(raw_clean: str) -> bool:
    """Return True if raw_clean has no `<segment>/..` that could traverse a symlink."""
    seen_dir = False
    for part in raw_clean.split("/"):
        if not part or part == ".":
            continue
        if part == "..":
            if seen_dir:
                return False
        else:
            seen_dir = True
    return True


def _load_toml(path: str | os.PathLike[str]) -> dict[str, Any]:
    try:
        import tomllib
    except ModuleNotFoundError:  # pragma: no cover - Python < 3.11 fallback
        raise ValueError("Python 3.11+ tomllib is required for workspace-map") from None
    path_str = os.fspath(path)
    try:
        with open(path_str, encoding="utf-8") as fh:
            raw = fh.read()
    except (FileNotFoundError, IsADirectoryError):
        raise ValueError(f"missing Cargo manifest: {path_str}") from None
    try:
        parsed = tomllib.loads(raw)
    except tomllib.TOMLDecodeError as exc:
        raise ValueError(f"invalid TOML in {path_str}: {exc}") from exc
    if not isinstance(parsed, dict):
        raise ValueError(f"expected TOML table in {path_str}")
    return parsed


def _normalize_crates_member(
    raw_member: Any,
    repo_root: str | os.PathLike[str],
    *,
    resolved_crates: str | None = None,
    realpath_cache: dict[str, str] | None = None,
) -> str:
    if not isinstance(raw_member, str) or not raw_member.strip():
        raise ValueError(f"invalid workspace member entry: {raw_member!r}")
    normalized = raw_member.strip().replace("\\", "/")
    while normalized.startswith("./"):
        normalized = normalized[2:]
    normalized = normalized.rstrip("/")
    if not normalized or normalized.startswith("/") or any(ch in normalized for ch in _GLOB_CHARS):
        raise ValueError(
            f"workspace member {raw_member!r} must be an explicit path under 'crates/'"
        )
    parts = normalized.split("/")
    if len(parts) != 2 or parts[0] != "crates" or parts[1] in ("", ".", ".."):
        raise ValueError(
            f"workspace member {raw_member!r} is outside 'crates/' (expected 'crates/<name>')"
        )
    root_str = os.fspath(repo_root)
    crates_dir = (
        resolved_crates
        if resolved_crates is not None
        else os.path.realpath(os.path.join(root_str, "crates"))
    )
    member_path = os.path.join(root_str, "crates", parts[1])
    if realpath_cache is not None:
        resolved_member = realpath_cache.get(member_path)
        if resolved_member is None:
            resolved_member = os.path.realpath(member_path)
            realpath_cache[member_path] = resolved_member
    else:
        resolved_member = os.path.realpath(member_path)
    crates_prefix = _dir_prefix(crates_dir)
    if resolved_member == crates_dir:
        raise ValueError(
            f"workspace member {raw_member!r} resolves outside direct 'crates/<name>' layout"
        )
    if not resolved_member.startswith(crates_prefix):
        raise ValueError(
            f"workspace member {raw_member!r} resolves outside 'crates/'"
        )
    rel_inside = resolved_member[len(crates_prefix):]
    if not rel_inside or os.sep in rel_inside or (os.altsep is not None and os.altsep in rel_inside):
        raise ValueError(
            f"workspace member {raw_member!r} resolves outside direct 'crates/<name>' layout"
        )
    return normalized


def _resolve_local_dep(
    raw_path: Any,
    base_dir: str | os.PathLike[str],
    resolved_root: str | os.PathLike[str],
    member_dir_to_pkg: dict[str, str],
    *,
    context: str,
    dep_key: str,
    expected_pkg: str | None = None,
    realpath_cache: dict[str, str] | None = None,
    root_prefix: str | None = None,
) -> str:
    if not isinstance(raw_path, str) or not raw_path.strip():
        raise ValueError(f"{context}: dependency {dep_key!r} has invalid empty path {raw_path!r}")
    base_str = os.fspath(base_dir)
    root_str = os.fspath(resolved_root)
    raw_clean = raw_path.strip().replace("\\", "/")
    raw_native = raw_clean if os.sep == "/" else raw_clean.replace("/", os.sep)
    candidate = os.path.join(base_str, raw_native)
    cache_key = os.path.normpath(candidate) if _can_normpath_rel(raw_clean) else candidate
    if realpath_cache is not None:
        resolved_target = realpath_cache.get(cache_key)
        if resolved_target is None:
            resolved_target = os.path.realpath(cache_key)
            realpath_cache[cache_key] = resolved_target
    else:
        resolved_target = os.path.realpath(cache_key)

    prefix = root_prefix if root_prefix is not None else _dir_prefix(root_str)
    if resolved_target == root_str:
        rel_posix = "."
    elif resolved_target.startswith(prefix):
        rel = resolved_target[len(prefix):]
        rel_posix = rel if os.sep == "/" else rel.replace(os.sep, "/")
    else:
        raise ValueError(
            f"{context}: local path dependency {dep_key!r} ({raw_path!r}) "
            f"resolves outside repository 'crates/' workspace members"
        )
    pkg_name = member_dir_to_pkg.get(rel_posix)
    if pkg_name is None:
        raise ValueError(
            f"{context}: local path dependency {dep_key!r} ({raw_path!r} -> {rel_posix!r}) "
            f"is outside workspace 'crates/' members"
        )
    if expected_pkg is not None and expected_pkg != pkg_name:
        raise ValueError(
            f"{context}: local path dependency {dep_key!r} declares package {expected_pkg!r}, "
            f"but {rel_posix!r} is {pkg_name!r}"
        )
    return pkg_name


def _collect_dep_tables(manifest: dict[str, Any], table_key: str) -> list[dict[str, Any]]:
    tables: list[dict[str, Any]] = []
    top = manifest.get(table_key)
    if isinstance(top, dict):
        tables.append(top)
    target_section = manifest.get("target")
    if isinstance(target_section, dict):
        for target_cfg in target_section.values():
            if isinstance(target_cfg, dict):
                target_tbl = target_cfg.get(table_key)
                if isinstance(target_tbl, dict):
                    tables.append(target_tbl)
    return tables


def _collect_sidecars(resolved_root: str | os.PathLike[str]) -> list[dict[str, str]]:
    sidecars_root = os.path.join(os.fspath(resolved_root), "sidecars")
    if not os.path.isdir(sidecars_root):
        return []
    resolved_sidecars_root = os.path.realpath(sidecars_root)
    sidecars_prefix = _dir_prefix(resolved_sidecars_root)
    seen_names: set[str] = set()
    sidecar_entries: list[dict[str, str]] = []
    with os.scandir(sidecars_root) as it:
        entries = sorted(it, key=lambda e: e.name)
    for entry in entries:
        if not entry.is_dir():
            continue
        manifest_path = os.path.join(entry.path, "Cargo.toml")
        if not os.path.isfile(manifest_path):
            continue
        resolved_entry = os.path.realpath(entry.path)
        if resolved_entry == resolved_sidecars_root:
            raise ValueError(
                f"sidecar directory 'sidecars/{entry.name}' resolves outside direct 'sidecars/<name>' layout"
            )
        if not resolved_entry.startswith(sidecars_prefix):
            raise ValueError(
                f"sidecar directory 'sidecars/{entry.name}' resolves outside 'sidecars/'"
            )
        rel_inside = resolved_entry[len(sidecars_prefix):]
        if not rel_inside or os.sep in rel_inside or (os.altsep is not None and os.altsep in rel_inside):
            raise ValueError(
                f"sidecar directory 'sidecars/{entry.name}' resolves outside direct 'sidecars/<name>' layout"
            )
        rel_path = f"sidecars/{entry.name}"
        manifest = _load_toml(manifest_path)
        if not isinstance(manifest.get("workspace"), dict):
            raise ValueError(f"sidecar manifest {rel_path}/Cargo.toml missing [workspace] table")
        pkg_table = manifest.get("package")
        if not isinstance(pkg_table, dict) or not isinstance(pkg_table.get("name"), str):
            raise ValueError(f"missing [package].name in {rel_path}/Cargo.toml")
        pkg_name = pkg_table["name"].strip()
        if not pkg_name:
            raise ValueError(f"empty [package].name in {rel_path}/Cargo.toml")
        if pkg_name in seen_names:
            raise ValueError(f"duplicate sidecar crate name {pkg_name!r}")
        raw_desc = pkg_table.get("description")
        if raw_desc is None:
            description = ""
        elif isinstance(raw_desc, str):
            description = raw_desc.strip()
        else:
            raise ValueError(f"non-string [package].description in {rel_path}/Cargo.toml")
        seen_names.add(pkg_name)
        sidecar_entries.append(
            {
                "name": pkg_name,
                "path": rel_path,
                "description": description,
            }
        )
    sidecar_entries.sort(key=lambda item: item["path"])
    return sidecar_entries


def build_workspace_map(
    repo_root: str | os.PathLike[str],
    *,
    parse_crates_fn: Callable[[str | os.PathLike[str]], list[str]] | None = None,
) -> dict[str, Any]:
    """Build an offline JSON-serializable map of workspace crates and local path dependencies."""
    resolved_root = os.path.realpath(os.fspath(repo_root))
    root_prefix = _dir_prefix(resolved_root)
    root_manifest = _load_toml(os.path.join(resolved_root, "Cargo.toml"))
    workspace = root_manifest.get("workspace")
    if not isinstance(workspace, dict):
        raise ValueError("Cargo.toml missing [workspace] table")
    raw_members = workspace.get("members")
    if not isinstance(raw_members, list) or not raw_members:
        raise ValueError("Cargo.toml missing or empty [workspace].members array")
    ws_deps = workspace.get("dependencies", {})
    if not isinstance(ws_deps, dict):
        raise ValueError("Cargo.toml [workspace].dependencies must be a table")

    resolved_crates = os.path.realpath(os.path.join(resolved_root, "crates"))
    realpath_cache: dict[str, str] = {}
    member_dir_to_pkg: dict[str, str] = {}
    pkg_to_member_dir: dict[str, str] = {}
    manifests: dict[str, tuple[str, str, dict[str, Any]]] = {}

    for raw_member in raw_members:
        member_rel = _normalize_crates_member(
            raw_member,
            resolved_root,
            resolved_crates=resolved_crates,
            realpath_cache=realpath_cache,
        )
        if member_rel in member_dir_to_pkg:
            raise ValueError(f"duplicate workspace member {member_rel!r} in Cargo.toml")
        member_path = os.path.join(resolved_root, "crates", member_rel.split("/", 1)[1])
        member_dir = realpath_cache.get(member_path, member_path)
        manifest = _load_toml(os.path.join(member_dir, "Cargo.toml"))
        pkg_table = manifest.get("package")
        if not isinstance(pkg_table, dict) or not isinstance(pkg_table.get("name"), str):
            raise ValueError(f"missing [package].name in {member_rel}/Cargo.toml")
        pkg_name = pkg_table["name"].strip()
        if not pkg_name:
            raise ValueError(f"empty [package].name in {member_rel}/Cargo.toml")
        if pkg_name in pkg_to_member_dir:
            raise ValueError(f"duplicate workspace crate name {pkg_name!r}")
        member_dir_to_pkg[member_rel] = pkg_name
        pkg_to_member_dir[pkg_name] = member_rel
        manifests[pkg_name] = (member_rel, member_dir, manifest)

    if parse_crates_fn is not None:
        expected_crates = parse_crates_fn(resolved_root)
    else:
        expected_crates = sorted(
            member.strip().replace("\\", "/").rstrip("/").rsplit("/", 1)[-1]
            for member in raw_members
            if isinstance(member, str) and member.strip()
        )
    actual_crates = sorted(pkg_to_member_dir)
    if actual_crates != expected_crates:
        raise ValueError(
            "workspace-map crate names diverged from parse_workspace_crates: "
            f"missing={sorted(set(expected_crates) - set(actual_crates))}, "
            f"extra={sorted(set(actual_crates) - set(expected_crates))}"
        )

    ws_path_deps: dict[str, str] = {}
    for dep_key, dep_spec in ws_deps.items():
        if isinstance(dep_spec, dict) and "path" in dep_spec:
            expected_pkg = dep_spec.get("package")
            if expected_pkg is not None and not isinstance(expected_pkg, str):
                raise ValueError(
                    f"Cargo.toml [workspace.dependencies]: {dep_key!r} has non-string package"
                )
            ws_path_deps[dep_key] = _resolve_local_dep(
                dep_spec["path"],
                resolved_root,
                resolved_root,
                member_dir_to_pkg,
                context="Cargo.toml [workspace.dependencies]",
                dep_key=dep_key,
                expected_pkg=expected_pkg,
                realpath_cache=realpath_cache,
                root_prefix=root_prefix,
            )

    crate_entries: list[dict[str, Any]] = []
    for pkg_name in actual_crates:
        member_rel, member_dir, manifest = manifests[pkg_name]
        deps_out: dict[str, list[str]] = {}
        for toml_key, json_key in _DEP_TABLE_KEYS:
            found: set[str] = set()
            for tbl in _collect_dep_tables(manifest, toml_key):
                for dep_key, dep_spec in tbl.items():
                    if not isinstance(dep_spec, dict):
                        continue
                    if dep_spec.get("workspace") is True:
                        if dep_key in ws_path_deps:
                            found.add(ws_path_deps[dep_key])
                    elif "path" in dep_spec:
                        expected_pkg = dep_spec.get("package")
                        if expected_pkg is not None and not isinstance(expected_pkg, str):
                            raise ValueError(
                                f"{member_rel}/Cargo.toml: {dep_key!r} has non-string package"
                            )
                        found.add(
                            _resolve_local_dep(
                                dep_spec["path"],
                                member_dir,
                                resolved_root,
                                member_dir_to_pkg,
                                context=f"{member_rel}/Cargo.toml",
                                dep_key=dep_key,
                                expected_pkg=expected_pkg,
                                realpath_cache=realpath_cache,
                                root_prefix=root_prefix,
                            )
                        )
            deps_out[json_key] = sorted(found)

        crate_entries.append(
            {
                "name": pkg_name,
                "path": member_rel,
                "dependencies": deps_out["dependencies"],
                "devDependencies": deps_out["devDependencies"],
                "buildDependencies": deps_out["buildDependencies"],
            }
        )

    sidecar_entries = _collect_sidecars(resolved_root)

    return {
        "schema": WORKSPACE_MAP_SCHEMA,
        "crateCount": len(crate_entries),
        "crates": crate_entries,
        "sidecarCount": len(sidecar_entries),
        "sidecars": sidecar_entries,
    }


def run_workspace_map_cli(
    repo_root: str | os.PathLike[str],
    *,
    compact: bool = False,
    parse_crates_fn: Callable[[str | os.PathLike[str]], list[str]] | None = None,
) -> int:
    import json
    import sys

    try:
        payload = build_workspace_map(repo_root, parse_crates_fn=parse_crates_fn)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    rendered = (
        json.dumps(payload, separators=(",", ":"))
        if compact
        else json.dumps(payload, indent=2)
    ) + "\n"
    sys.stdout.write(rendered)
    return 0
