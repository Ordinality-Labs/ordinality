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
   - If `--marker` reports `atime_supported: true`, removes Cargo build units
     (both Cargo 1.100+ `<profile>/build/<pkg>/<16hex>/` units and classic
     `<profile>/.fingerprint/<pkg>-<16hex>/` + matching `deps/` and `build/`
     entries) that were completely untouched during the current build
     (`max(atime, mtime) < build_start`), while keeping rebuilt and warm-reused
     units intact.
   - Otherwise, safely falls back to pruning build units and stale files whose
     newest `mtime` is older than `--max-age-days` (default: 7).
   - Removes empty subdirectories bottom-up.

Usage:
    python3 scripts/prune-target-cache.py --prepare [--target PATH] --marker PATH
    python3 scripts/prune-target-cache.py [--target PATH] [--marker PATH] [--max-age-days N]
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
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

HEX_HASH_RE = re.compile(r"^[0-9a-f]{16}$")
CLASSIC_HASH_SUFFIX_RE = re.compile(r"-([0-9a-f]{16})(?:\.[^./\\]+)*$")


@dataclass
class PruneStats:
    files_removed: int = 0
    dirs_removed: int = 0
    bytes_freed: int = 0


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
            unit_hash = match.group(1)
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
            unit_hash = match.group(1)
            if unit_hash in active_hashes:
                continue
            if unit_hash in stale_hashes:
                remove_tree(entry, stats)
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
            if unit_hash in active_hashes:
                continue
            if unit_hash in stale_hashes:
                remove_file(entry, stats)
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


def prune(target_dir: Path, marker_path: Path | None, max_age_days: float) -> int:
    start = time.monotonic()
    if not target_dir.is_dir():
        print(f"prune-target-cache: {target_dir} does not exist; nothing to prune.")
        return 0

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

        prune_modern_build_units(
            profile_dir / "build",
            use_atime=use_atime,
            build_start=build_start,
            mtime_cutoff=mtime_cutoff,
            stats=stats,
        )
        prune_classic_units(
            profile_dir,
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
        f"{stats.dirs_removed} dirs ({freed_mib:.2f} MiB freed, mode={mode}) "
        f"in {elapsed:.2f}s"
    )
    return 0


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(
        description="Prune non-reusable and stale artifacts from Cargo's target/ directory."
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
    args = parser.parse_args(argv)

    if args.prepare:
        if args.marker is None:
            parser.error("--prepare requires --marker PATH")
        return prepare(args.target, args.marker)

    return prune(args.target, args.marker, args.max_age_days)


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
