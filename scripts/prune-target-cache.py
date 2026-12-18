#!/usr/bin/env python3
"""Trim non-reusable and stale artifacts from a Cargo `target/` directory
before saving it to GitHub Actions cache.

Supports two phases:

1. Optional `--prepare` phase (run right after `actions/cache/restore` and
   before the Cargo build):
   - Rewinds `atime` of restored files in `target/` without modifying `mtime`
     so `relatime` filesystems record reads on reused fingerprints.
   - Probes whether the filesystem updates `atime` on file reads.
   - Writes a JSON marker file (`--marker`) containing `build_start` and
     `atime_supported`.

2. Default prune phase (run after the Cargo build and before
   `actions/cache/save`):
   - Always removes non-reusable directories (`target/doc`, `target/tmp`,
     `target/nextest`, `target/package`, `target/criterion`,
     `target/llvm-cov-target`, and `<profile>/incremental`).
   - Discovers workspace member packages and targets via
     `cargo metadata --no-deps --format-version 1` and unconditionally removes
     all workspace member artifacts, fingerprints, build-script outputs, and
     top-level executables/sidecars (such as `ord`, `ord.exe`, `pqvcs-*`,
     `.d`, `.pdb`, and workspace examples) across both Cargo 1.100+
     `<profile>/build/<pkg>/<16hex>/` and classic `<profile>/.fingerprint/`,
     `<profile>/build/`, and `<profile>/deps/` layouts so only external
     dependencies remain cached.
   - If `--marker` reports `atime_supported: true`, removes external dependency
     Cargo build units that were completely untouched during the current build
     (`max(atime, mtime) < build_start`), while keeping rebuilt and warm-reused
     external dependency units intact.
   - Otherwise, safely falls back to pruning external dependency build units
     and stale files whose newest `mtime` is older than `--max-age-days`
     (default: 7).
   - Removes empty subdirectories bottom-up.

Usage:
    python3 scripts/prune-target-cache.py --prepare [--target PATH] --marker PATH
    python3 scripts/prune-target-cache.py [--target PATH] [--marker PATH] [--max-age-days N] [--manifest-path PATH]
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path

NON_REUSABLE_TOP_DIRS = (
    "doc",
    "tmp",
    "nextest",
    "package",
    "criterion",
    "llvm-cov-target",
)

LIB_TARGET_KINDS = frozenset(
    ("lib", "rlib", "dylib", "cdylib", "staticlib", "proc-macro")
)

TOP_LEVEL_EXTENSIONS = (
    "",
    ".exe",
    ".d",
    ".pdb",
    ".rlib",
    ".rmeta",
    ".a",
    ".so",
    ".dylib",
    ".dll",
    ".lib",
    ".dll.lib",
    ".dll.exp",
    ".exp",
    ".wasm",
    ".dSYM",
)

EXAMPLE_EXTENSIONS = (
    "",
    ".exe",
    ".d",
    ".pdb",
    ".wasm",
    ".dSYM",
)

HEX_HASH_RE = re.compile(r"^[0-9a-f]{16}$")
CLASSIC_HASH_SUFFIX_RE = re.compile(r"-([0-9a-f]{16})(?:\.[^./\\]+)*$")


@dataclass
class PruneStats:
    files_removed: int = 0
    dirs_removed: int = 0
    bytes_freed: int = 0


@dataclass(frozen=True)
class WorkspaceMetadata:
    package_names: frozenset[str] = frozenset()
    normalized_package_names: frozenset[str] = frozenset()
    top_level_stems: frozenset[str] = frozenset()
    example_stems: frozenset[str] = frozenset()
    deps_stems: frozenset[str] = frozenset()


def normalize_crate_name(name: str) -> str:
    return name.replace("-", "_")


def resolve_manifest_path(target_dir: Path, manifest_path: Path | None) -> Path | None:
    if manifest_path is not None:
        return manifest_path
    adjacent = target_dir.resolve().parent / "Cargo.toml"
    if adjacent.is_file():
        return adjacent
    if not target_dir.is_absolute():
        cwd_manifest = Path.cwd() / "Cargo.toml"
        if cwd_manifest.is_file():
            return cwd_manifest
    return None


def discover_workspace_metadata(
    target_dir: Path,
    manifest_path: Path | None = None,
) -> WorkspaceMetadata:
    """Discover workspace member package and target names via `cargo metadata`."""
    resolved_manifest = resolve_manifest_path(target_dir, manifest_path)
    if resolved_manifest is None:
        return WorkspaceMetadata()

    cmd = [
        "cargo",
        "metadata",
        "--no-deps",
        "--format-version",
        "1",
        "--manifest-path",
        str(resolved_manifest),
    ]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    except OSError as exc:
        raise RuntimeError(f"failed to run cargo metadata: {exc}") from exc

    if proc.returncode != 0:
        err = proc.stderr.strip() or proc.stdout.strip()
        raise RuntimeError(
            f"cargo metadata failed for {resolved_manifest} (exit {proc.returncode}): {err}"
        )

    try:
        data = json.loads(proc.stdout)
    except ValueError as exc:
        raise RuntimeError(f"invalid JSON from cargo metadata: {exc}") from exc

    member_ids = set(data.get("workspace_members") or [])
    packages = data.get("packages") or []

    package_names: set[str] = set()
    normalized_package_names: set[str] = set()
    top_level_stems: set[str] = set()
    example_stems: set[str] = set()
    deps_stems: set[str] = set()

    for pkg in packages:
        if member_ids and pkg.get("id") not in member_ids:
            continue
        pkg_name = pkg.get("name")
        if not isinstance(pkg_name, str) or not pkg_name:
            continue
        norm_pkg = normalize_crate_name(pkg_name)
        package_names.add(pkg_name)
        normalized_package_names.add(norm_pkg)
        deps_stems.add(norm_pkg)
        top_level_stems.update((pkg_name, norm_pkg, f"lib{pkg_name}", f"lib{norm_pkg}"))

        for target in pkg.get("targets") or []:
            tname = target.get("name")
            kinds = set(target.get("kind") or [])
            if not isinstance(tname, str) or not tname:
                continue
            norm_tname = normalize_crate_name(tname)
            if "bin" in kinds:
                top_level_stems.update((tname, norm_tname))
                deps_stems.add(norm_tname)
            if kinds & LIB_TARGET_KINDS:
                top_level_stems.update((tname, norm_tname, f"lib{tname}", f"lib{norm_tname}"))
                deps_stems.add(norm_tname)
            if "example" in kinds:
                example_stems.update((tname, norm_tname))

    return WorkspaceMetadata(
        package_names=frozenset(package_names),
        normalized_package_names=frozenset(normalized_package_names),
        top_level_stems=frozenset(top_level_stems),
        example_stems=frozenset(example_stems),
        deps_stems=frozenset(deps_stems),
    )


def is_workspace_package_name(name: str, workspace: WorkspaceMetadata) -> bool:
    return (
        name in workspace.package_names
        or normalize_crate_name(name) in workspace.normalized_package_names
    )


def is_workspace_deps_filename(filename: str, workspace: WorkspaceMetadata) -> bool:
    if not workspace.deps_stems:
        return False
    match = CLASSIC_HASH_SUFFIX_RE.search(filename)
    if not match:
        return False
    stem = normalize_crate_name(filename[: match.start()])
    if stem in workspace.deps_stems:
        return True
    if stem.startswith("lib") and stem[3:] in workspace.deps_stems:
        return True
    return False


def prune_workspace_top_level_artifacts(
    profile_dir: Path,
    workspace: WorkspaceMetadata,
    stats: PruneStats,
) -> None:
    """Remove top-level workspace binaries, libraries, examples, and sidecars."""
    if workspace.top_level_stems:
        top_level_names = {
            f"{stem}{ext}"
            for stem in workspace.top_level_stems
            for ext in TOP_LEVEL_EXTENSIONS
        }
        for entry in sorted(profile_dir.iterdir()):
            if entry.name not in top_level_names:
                continue
            if (
                entry.is_file()
                or entry.is_symlink()
                or (entry.is_dir() and entry.name.endswith(".dSYM"))
            ):
                remove_tree(entry, stats)

    examples_dir = profile_dir / "examples"
    if examples_dir.is_dir() and workspace.example_stems:
        example_names = {
            f"{stem}{ext}"
            for stem in workspace.example_stems
            for ext in EXAMPLE_EXTENSIONS
        }
        for entry in sorted(examples_dir.iterdir()):
            if entry.name not in example_names:
                continue
            if (
                entry.is_file()
                or entry.is_symlink()
                or (entry.is_dir() and entry.name.endswith(".dSYM"))
            ):
                remove_tree(entry, stats)


def probe_atime_support(directory: Path) -> bool:
    """Return True if reading a file in `directory` updates its st_atime."""
    directory.mkdir(parents=True, exist_ok=True)
    fd, raw_path = tempfile.mkstemp(prefix=".prune-atime-probe-", dir=str(directory))
    probe = Path(raw_path)
    try:
        os.write(fd, b"probe\n")
        os.close(fd)
        fd = -1
        old_ts = time.time() - 86400.0
        os.utime(probe, (old_ts, old_ts))
        with probe.open("rb") as handle:
            _ = handle.read()
        after_atime = probe.stat().st_atime
        return after_atime > old_ts + 3600.0
    except OSError:
        return False
    finally:
        if fd != -1:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            probe.unlink(missing_ok=True)
        except OSError:
            pass


def rewind_atimes(target_dir: Path, cutoff: float) -> int:
    """Rewind st_atime to <= min(st_mtime, cutoff) without altering st_mtime."""
    rewound = 0
    for root, _dirs, files in os.walk(target_dir):
        for name in files:
            path = Path(root) / name
            try:
                if path.is_symlink():
                    continue
                st = path.stat()
                new_atime = min(st.st_mtime, cutoff)
                if st.st_atime > new_atime:
                    os.utime(path, (new_atime, st.st_mtime))
                    rewound += 1
            except OSError:
                continue
    return rewound


def prepare(target_dir: Path, marker_path: Path) -> int:
    start = time.monotonic()
    now = time.time()
    rewound = 0
    atime_supported = False

    if target_dir.is_dir():
        rewound = rewind_atimes(target_dir, now - 2.0)
        atime_supported = probe_atime_support(target_dir)
    else:
        probe_dir = target_dir.parent if target_dir.parent.is_dir() else Path.cwd()
        atime_supported = probe_atime_support(probe_dir)

    build_start = time.time()
    marker_path.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "build_start": build_start,
        "atime_supported": atime_supported,
    }
    marker_path.write_text(json.dumps(payload) + "\n", encoding="utf-8")

    elapsed = time.monotonic() - start
    print(
        f"prune-target-cache: prepared marker at {marker_path} "
        f"(atime_supported={atime_supported}, rewound={rewound} files in {elapsed:.2f}s)"
    )
    return 0


def remove_file(path: Path, stats: PruneStats) -> None:
    try:
        size = 0 if path.is_symlink() else path.stat().st_size
        path.unlink()
        stats.files_removed += 1
        stats.bytes_freed += size
    except OSError:
        pass


def remove_tree(path: Path, stats: PruneStats) -> None:
    if not path.exists() and not path.is_symlink():
        return
    if path.is_symlink() or path.is_file():
        remove_file(path, stats)
        return
    for root, _dirs, files in os.walk(path):
        for name in files:
            fpath = Path(root) / name
            try:
                if not fpath.is_symlink():
                    stats.bytes_freed += fpath.stat().st_size
                stats.files_removed += 1
            except OSError:
                pass
    dir_count = 0
    for _root, dirs, _files in os.walk(path):
        dir_count += len(dirs)
    try:
        shutil.rmtree(path)
        stats.dirs_removed += dir_count + 1
    except OSError:
        # Best-effort fallback if a handle is briefly busy on Windows.
        pass


def discover_profile_dirs(target_dir: Path) -> list[Path]:
    """Find `<target>/<profile>` and `<target>/<triple>/<profile>` directories."""
    profile_dirs: list[Path] = []
    markers = ("build", ".fingerprint", "deps", "incremental")

    def is_profile_dir(candidate: Path) -> bool:
        return any((candidate / m).is_dir() for m in markers)

    if not target_dir.is_dir():
        return profile_dirs

    for child in sorted(target_dir.iterdir()):
        if not child.is_dir() or child.is_symlink():
            continue
        if child.name in NON_REUSABLE_TOP_DIRS:
            continue
        if is_profile_dir(child):
            profile_dirs.append(child)
        else:
            for grandchild in sorted(child.iterdir()):
                if grandchild.is_dir() and not grandchild.is_symlink() and is_profile_dir(grandchild):
                    profile_dirs.append(grandchild)
    return profile_dirs


def unit_timestamps(unit_dir: Path) -> tuple[float, float]:
    """Return (max_mtime, max_atime_or_mtime) across all files in `unit_dir`."""
    max_mtime = 0.0
    max_touch = 0.0
    for root, _dirs, files in os.walk(unit_dir):
        for name in files:
            fpath = Path(root) / name
            try:
                if fpath.is_symlink():
                    continue
                st = fpath.stat()
                if st.st_mtime > max_mtime:
                    max_mtime = st.st_mtime
                touch = max(st.st_atime, st.st_mtime)
                if touch > max_touch:
                    max_touch = touch
            except OSError:
                continue
    return max_mtime, max_touch


def prune_modern_build_units(
    build_dir: Path,
    *,
    workspace: WorkspaceMetadata,
    use_atime: bool,
    build_start: float | None,
    mtime_cutoff: float,
    stats: PruneStats,
) -> None:
    """Prune Cargo 1.100+ `<profile>/build/<pkg>/<16hex>/` unit directories."""
    if not build_dir.is_dir():
        return

    for pkg_dir in sorted(build_dir.iterdir()):
        if not pkg_dir.is_dir() or pkg_dir.is_symlink():
            continue
        # Classic layout uses `<pkg>-<16hex>` directly under `build/`; skip here.
        if CLASSIC_HASH_SUFFIX_RE.search(pkg_dir.name):
            continue
        if is_workspace_package_name(pkg_dir.name, workspace):
            remove_tree(pkg_dir, stats)
            continue
        for unit_dir in sorted(pkg_dir.iterdir()):
            if not unit_dir.is_dir() or unit_dir.is_symlink():
                continue
            if not HEX_HASH_RE.match(unit_dir.name):
                continue
            max_mtime, max_touch = unit_timestamps(unit_dir)
            if use_atime and build_start is not None:
                if max_touch < build_start:
                    remove_tree(unit_dir, stats)
            else:
                if max_mtime < mtime_cutoff:
                    remove_tree(unit_dir, stats)


def prune_classic_units(
    profile_dir: Path,
    *,
    workspace: WorkspaceMetadata,
    use_atime: bool,
    build_start: float | None,
    mtime_cutoff: float,
    stats: PruneStats,
) -> None:
    """Prune classic `<profile>/.fingerprint/<pkg>-<16hex>/`, `deps/`, and `build/`."""
    fp_dir = profile_dir / ".fingerprint"
    deps_dir = profile_dir / "deps"
    build_dir = profile_dir / "build"

    active_hashes: set[str] = set()
    stale_hashes: set[str] = set()

    if fp_dir.is_dir():
        for entry in sorted(fp_dir.iterdir()):
            if not entry.is_dir() or entry.is_symlink():
                continue
            match = CLASSIC_HASH_SUFFIX_RE.search(entry.name)
            if not match:
                continue
            pkg_name = entry.name[: match.start()]
            unit_hash = match.group(1)
            if is_workspace_package_name(pkg_name, workspace):
                stale_hashes.add(unit_hash)
                remove_tree(entry, stats)
                continue
            max_mtime, max_touch = unit_timestamps(entry)
            is_stale = (
                max_touch < build_start
                if (use_atime and build_start is not None)
                else max_mtime < mtime_cutoff
            )
            if is_stale:
                stale_hashes.add(unit_hash)
                remove_tree(entry, stats)
            else:
                active_hashes.add(unit_hash)

    if build_dir.is_dir():
        for entry in sorted(build_dir.iterdir()):
            if not entry.is_dir() or entry.is_symlink():
                continue
            match = CLASSIC_HASH_SUFFIX_RE.search(entry.name)
            if not match:
                continue
            pkg_name = entry.name[: match.start()]
            unit_hash = match.group(1)
            if is_workspace_package_name(pkg_name, workspace) or unit_hash in stale_hashes:
                remove_tree(entry, stats)
                continue
            if unit_hash in active_hashes:
                continue
            max_mtime, max_touch = unit_timestamps(entry)
            is_stale = (
                max_touch < build_start
                if (use_atime and build_start is not None)
                else max_mtime < mtime_cutoff
            )
            if is_stale:
                remove_tree(entry, stats)

    if deps_dir.is_dir():
        for entry in sorted(deps_dir.iterdir()):
            if entry.is_symlink() or not entry.is_file():
                continue
            match = CLASSIC_HASH_SUFFIX_RE.search(entry.name)
            if not match:
                continue
            unit_hash = match.group(1)
            if unit_hash in stale_hashes or is_workspace_deps_filename(entry.name, workspace):
                remove_file(entry, stats)
                continue
            if unit_hash in active_hashes:
                continue
            try:
                st = entry.stat()
            except OSError:
                continue
            is_stale = (
                max(st.st_atime, st.st_mtime) < build_start
                if (use_atime and build_start is not None)
                else st.st_mtime < mtime_cutoff
            )
            if is_stale:
                remove_file(entry, stats)


def remove_empty_dirs(target_dir: Path, stats: PruneStats) -> None:
    """Remove empty subdirectories beneath `target_dir` without removing `target_dir`."""
    for root, dirs, files in os.walk(target_dir, topdown=False):
        current = Path(root)
        if current == target_dir:
            continue
        if dirs or files:
            # Re-check because children may have been removed in earlier iterations.
            try:
                if any(current.iterdir()):
                    continue
            except OSError:
                continue
        try:
            current.rmdir()
            stats.dirs_removed += 1
        except OSError:
            pass


def load_marker(marker_path: Path | None) -> tuple[float | None, bool]:
    if marker_path is None or not marker_path.is_file():
        return None, False
    try:
        data = json.loads(marker_path.read_text(encoding="utf-8"))
        build_start = float(data["build_start"])
        atime_supported = bool(data.get("atime_supported", False))
        return build_start, atime_supported
    except (OSError, ValueError, KeyError, TypeError):
        return None, False


def prune(
    target_dir: Path,
    marker_path: Path | None,
    max_age_days: float,
    manifest_path: Path | None = None,
) -> int:
    start = time.monotonic()
    if not target_dir.is_dir():
        print(f"prune-target-cache: {target_dir} does not exist; nothing to prune.")
        return 0

    try:
        workspace = discover_workspace_metadata(target_dir, manifest_path)
    except RuntimeError as exc:
        print(f"prune-target-cache: error: {exc}", file=sys.stderr)
        return 1

    stats = PruneStats()
    build_start, atime_supported = load_marker(marker_path)
    use_atime = atime_supported and build_start is not None
    mtime_cutoff = time.time() - (max_age_days * 86400.0)

    # 1. Always remove non-reusable top-level directories.
    for name in NON_REUSABLE_TOP_DIRS:
        candidate = target_dir / name
        if candidate.exists() or candidate.is_symlink():
            remove_tree(candidate, stats)

    # 2. Prune each profile directory (e.g., target/debug, target/<triple>/debug).
    for profile_dir in discover_profile_dirs(target_dir):
        inc_dir = profile_dir / "incremental"
        if inc_dir.exists() or inc_dir.is_symlink():
            remove_tree(inc_dir, stats)

        prune_workspace_top_level_artifacts(profile_dir, workspace, stats)
        prune_modern_build_units(
            profile_dir / "build",
            workspace=workspace,
            use_atime=use_atime,
            build_start=build_start,
            mtime_cutoff=mtime_cutoff,
            stats=stats,
        )
        prune_classic_units(
            profile_dir,
            workspace=workspace,
            use_atime=use_atime,
            build_start=build_start,
            mtime_cutoff=mtime_cutoff,
            stats=stats,
        )

    # 3. Clean up empty directories left behind.
    remove_empty_dirs(target_dir, stats)

    elapsed = time.monotonic() - start
    mode = "atime" if use_atime else f"mtime>{max_age_days:g}d"
    freed_mib = stats.bytes_freed / (1024 * 1024)
    print(
        f"prune-target-cache: removed {stats.files_removed} files and "
        f"{stats.dirs_removed} dirs ({freed_mib:.2f} MiB freed, mode={mode}, "
        f"workspace_pkgs={len(workspace.package_names)}) in {elapsed:.2f}s"
    )
    return 0


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(
        description="Prune workspace, non-reusable, and stale artifacts from Cargo's target/ directory."
    )
    parser.add_argument(
        "--target",
        type=Path,
        default=Path("target"),
        help="Path to the Cargo target directory (default: target).",
    )
    parser.add_argument(
        "--prepare",
        action="store_true",
        help="Prepare atime tracking before the build and write the marker file.",
    )
    parser.add_argument(
        "--marker",
        type=Path,
        default=None,
        help="Path to the JSON build-start marker file.",
    )
    parser.add_argument(
        "--max-age-days",
        type=float,
        default=7.0,
        help="Fallback age threshold in days when atime tracking is unavailable (default: 7).",
    )
    parser.add_argument(
        "--manifest-path",
        type=Path,
        default=None,
        help="Optional path to Cargo.toml for discovering workspace members (auto-detected near --target by default).",
    )
    args = parser.parse_args(argv)

    if args.prepare:
        if args.marker is None:
            parser.error("--prepare requires --marker PATH")
        return prepare(args.target, args.marker)

    return prune(args.target, args.marker, args.max_age_days, args.manifest_path)


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
