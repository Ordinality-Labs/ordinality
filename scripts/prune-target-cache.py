#!/usr/bin/env python3
"""Trim non-reusable and stale artifacts from a Cargo `target/` directory
before saving it to GitHub Actions cache.

Supports three phases:

1. Optional `--restore-mtimes` phase (run right after `actions/cache/restore`
   and before the Cargo build):
   - Reads `target/.ci-source-mtimes.json` (saved with the target cache).
   - Hashes each clean tracked Cargo input file from `git ls-files -z -- <pathspecs>`
     and restores its exact `st_mtime_ns` via `os.utime(path, ns=(mtime_ns, mtime_ns))`
     only when its SHA-256 digest matches the manifest entry.
   - Fails open with exit code `0` and a warning if `git` is unavailable or
     the manifest is missing, unreadable, or has an unrecognized version.

2. Optional `--prepare` phase (run right after `actions/cache/restore` and
   before the Cargo build):
   - Probes whether the filesystem updates `atime` on file reads.
   - When `atime` is supported, rewinds `atime` of restored files in `target/`
     without modifying `mtime` so `relatime` filesystems record reads on reused
     fingerprints. Skips rewinding when `atime` is unsupported (e.g., Windows
     NTFS with last-access updates disabled).
   - Writes a JSON marker file (`--marker`) containing `build_start` and
     `atime_supported`.

3. Default prune phase (run after the Cargo build and before
   `actions/cache/save`):
   - Always removes non-reusable directories (`target/doc`, `target/tmp`,
     `target/nextest`, `target/package`, `target/criterion`,
     `target/llvm-cov-target`, and `<profile>/incremental`).
   - If one or more `--active-units` files yield a non-empty set of active
     Cargo unit hashes (from Cargo JSON `compiler-artifact` /
     `build-script-executed` streams or newline-delimited unit manifests),
     retains all active unit hashes (plus units modified at or after
     `build_start`) and removes all other stale modern and classic build units
     regardless of `atime_supported`.
   - Otherwise, if `--marker` reports `atime_supported: true`, removes Cargo
     build units (both Cargo 1.100+ `<profile>/build/<pkg>/<16hex>/` units and
     classic `<profile>/.fingerprint/<pkg>-<16hex>/` + matching `deps/` and
     `build/` entries) that were completely untouched during the current build
     (`max(atime, mtime) < build_start`), while keeping rebuilt and warm-reused
     units intact.
   - Otherwise, safely falls back to pruning build units and stale files whose
     newest `mtime` is older than `--max-age-days` (default: 7).
   - Removes empty subdirectories bottom-up.
   - Writes/preserves `target/.ci-source-mtimes.json` mapping each clean
     tracked POSIX relative path to its SHA-256 hex digest and `st_mtime_ns`.

Usage:
    python3 scripts/prune-target-cache.py --restore-mtimes [--target PATH] [--repo PATH]
    python3 scripts/prune-target-cache.py --prepare [--target PATH] --marker PATH
    python3 scripts/prune-target-cache.py [--target PATH] [--marker PATH] [--active-units PATH ...] [--max-age-days N] [--repo PATH] [--dry-run]
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
import time
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

SOURCE_MTIMES_MANIFEST = ".ci-source-mtimes.json"
SOURCE_MTIMES_VERSION = 1

# Tracked Cargo build inputs plus compile-time `include_str!`-referenced files.
CARGO_INPUT_PATHSPECS: tuple[str, ...] = (
    "Cargo.toml",
    "Cargo.lock",
    "rust-toolchain.toml",
    ".cargo",
    "crates",
    "sidecars",
    "src",
    "artifacts",
    "docs/m4/operations-guide.md",
    "scripts/check.sh",
)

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
    units_retained: int = 0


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

    if target_dir.is_dir():
        atime_supported = probe_atime_support(target_dir)
        if atime_supported:
            rewound = rewind_atimes(target_dir, now - 2.0)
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


def remove_file(path: Path, stats: PruneStats, *, dry_run: bool = False) -> None:
    try:
        size = 0 if path.is_symlink() else path.stat().st_size
        if not dry_run:
            path.unlink()
        stats.files_removed += 1
        stats.bytes_freed += size
    except OSError:
        pass


def remove_tree(path: Path, stats: PruneStats, *, dry_run: bool = False) -> None:
    if not path.exists() and not path.is_symlink():
        return
    if path.is_symlink() or not path.is_dir():
        remove_file(path, stats, dry_run=dry_run)
        return

    def _remove_dir(current: Path) -> None:
        try:
            with os.scandir(current) as it:
                entries = list(it)
        except OSError:
            return
        for entry in entries:
            try:
                is_link = entry.is_symlink()
                if not is_link and entry.is_dir(follow_symlinks=False):
                    _remove_dir(Path(entry.path))
                    continue
                size = 0 if is_link else entry.stat(follow_symlinks=False).st_size
                if not dry_run:
                    os.unlink(entry.path)
                stats.files_removed += 1
                stats.bytes_freed += size
            except OSError:
                # Best-effort fallback if a handle is briefly busy on Windows.
                continue
        try:
            if not dry_run:
                os.rmdir(current)
            stats.dirs_removed += 1
        except OSError:
            # Best-effort fallback if a handle is briefly busy on Windows.
            pass

    _remove_dir(path)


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


def extract_unit_hashes_from_path(raw_path: str) -> set[str]:
    """Extract 16-hex Cargo unit hash(es) from a POSIX or Windows artifact path.

    Supports both modern Cargo 1.100+ `<profile>/build/<pkg>/<16hex>/...` paths
    and classic `<profile>/.fingerprint/<pkg>-<16hex>/...`, `build/<pkg>-<16hex>/...`,
    and `deps/<name>-<16hex>.*` paths.
    """
    hashes: set[str] = set()
    parts = [part for part in re.split(r"[/\\]", raw_path.strip()) if part]
    for idx, part in enumerate(parts):
        if part == "build":
            if idx + 2 < len(parts):
                candidate = parts[idx + 2].lower()
                if HEX_HASH_RE.match(candidate):
                    hashes.add(candidate)
            if idx + 1 < len(parts):
                match = CLASSIC_HASH_SUFFIX_RE.search(parts[idx + 1].lower())
                if match:
                    hashes.add(match.group(1))
        elif part in (".fingerprint", "deps"):
            if idx + 1 < len(parts):
                match = CLASSIC_HASH_SUFFIX_RE.search(parts[idx + 1].lower())
                if match:
                    hashes.add(match.group(1))
    return hashes


def load_active_unit_hashes(paths: list[Path]) -> set[str]:
    """Load active 16-hex Cargo unit hashes from Cargo JSON streams or unit manifests.

    Accepts:
    - Cargo JSON message streams (`--message-format=json` / `json-render-diagnostics`),
      extracting hashes from `compiler-artifact` (`filenames`, `executable`) and
      `build-script-executed` (`out_dir`) messages.
    - Newline-delimited files containing bare 16-hex unit hashes or Cargo artifact paths.
    """
    active_hashes: set[str] = set()
    for path in paths:
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            print(
                f"prune-target-cache: warning: could not read active-units file {path} ({exc}).",
                file=sys.stderr,
            )
            continue

        for raw_line in text.splitlines():
            line = raw_line.strip()
            if not line:
                continue
            if line.startswith("{"):
                try:
                    record = json.loads(line)
                except ValueError:
                    continue
                if not isinstance(record, dict):
                    continue
                reason = record.get("reason")
                if reason == "compiler-artifact":
                    filenames = record.get("filenames")
                    if isinstance(filenames, list):
                        for item in filenames:
                            if isinstance(item, str):
                                active_hashes.update(extract_unit_hashes_from_path(item))
                    executable = record.get("executable")
                    if isinstance(executable, str):
                        active_hashes.update(extract_unit_hashes_from_path(executable))
                elif reason == "build-script-executed":
                    out_dir = record.get("out_dir")
                    if isinstance(out_dir, str):
                        active_hashes.update(extract_unit_hashes_from_path(out_dir))
                continue

            lowered = line.lower()
            if HEX_HASH_RE.match(lowered):
                active_hashes.add(lowered)
            else:
                active_hashes.update(extract_unit_hashes_from_path(line))

    return active_hashes


def prune_modern_build_units(
    build_dir: Path,
    *,
    active_unit_hashes: set[str] | None,
    use_atime: bool,
    build_start: float | None,
    mtime_cutoff: float,
    stats: PruneStats,
    dry_run: bool = False,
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
            unit_hash = unit_dir.name.lower()
            if not HEX_HASH_RE.match(unit_hash):
                continue
            if active_unit_hashes:
                if unit_hash in active_unit_hashes:
                    stats.units_retained += 1
                    continue
                if build_start is not None:
                    max_mtime, _max_touch = unit_timestamps(unit_dir)
                    if max_mtime >= build_start:
                        stats.units_retained += 1
                        continue
                remove_tree(unit_dir, stats, dry_run=dry_run)
                continue

            max_mtime, max_touch = unit_timestamps(unit_dir)
            if use_atime and build_start is not None:
                if max_touch < build_start:
                    remove_tree(unit_dir, stats, dry_run=dry_run)
                else:
                    stats.units_retained += 1
            else:
                if max_mtime < mtime_cutoff:
                    remove_tree(unit_dir, stats, dry_run=dry_run)
                else:
                    stats.units_retained += 1


def prune_classic_units(
    profile_dir: Path,
    *,
    active_unit_hashes: set[str] | None,
    use_atime: bool,
    build_start: float | None,
    mtime_cutoff: float,
    stats: PruneStats,
    dry_run: bool = False,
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
            match = CLASSIC_HASH_SUFFIX_RE.search(entry.name.lower())
            if not match:
                continue
            unit_hash = match.group(1)
            if active_unit_hashes:
                if unit_hash in active_unit_hashes:
                    active_hashes.add(unit_hash)
                    stats.units_retained += 1
                    continue
                if build_start is not None:
                    max_mtime, _max_touch = unit_timestamps(entry)
                    if max_mtime >= build_start:
                        active_hashes.add(unit_hash)
                        stats.units_retained += 1
                        continue
                stale_hashes.add(unit_hash)
                remove_tree(entry, stats, dry_run=dry_run)
                continue

            max_mtime, max_touch = unit_timestamps(entry)
            is_stale = (
                max_touch < build_start
                if (use_atime and build_start is not None)
                else max_mtime < mtime_cutoff
            )
            if is_stale:
                stale_hashes.add(unit_hash)
                remove_tree(entry, stats, dry_run=dry_run)
            else:
                active_hashes.add(unit_hash)
                stats.units_retained += 1

    if build_dir.is_dir():
        for entry in sorted(build_dir.iterdir()):
            if not entry.is_dir() or entry.is_symlink():
                continue
            match = CLASSIC_HASH_SUFFIX_RE.search(entry.name.lower())
            if not match:
                continue
            unit_hash = match.group(1)
            if unit_hash in active_hashes:
                continue
            if active_unit_hashes:
                if unit_hash in active_unit_hashes:
                    active_hashes.add(unit_hash)
                    stats.units_retained += 1
                    continue
                if build_start is not None:
                    max_mtime, _max_touch = unit_timestamps(entry)
                    if max_mtime >= build_start:
                        active_hashes.add(unit_hash)
                        stats.units_retained += 1
                        continue
                remove_tree(entry, stats, dry_run=dry_run)
                continue
            if unit_hash in stale_hashes:
                remove_tree(entry, stats, dry_run=dry_run)
                continue
            max_mtime, max_touch = unit_timestamps(entry)
            is_stale = (
                max_touch < build_start
                if (use_atime and build_start is not None)
                else max_mtime < mtime_cutoff
            )
            if is_stale:
                remove_tree(entry, stats, dry_run=dry_run)
            else:
                active_hashes.add(unit_hash)
                stats.units_retained += 1

    if deps_dir.is_dir():
        for entry in sorted(deps_dir.iterdir()):
            if entry.is_symlink() or not entry.is_file():
                continue
            match = CLASSIC_HASH_SUFFIX_RE.search(entry.name.lower())
            if not match:
                continue
            unit_hash = match.group(1)
            if unit_hash in active_hashes:
                continue
            if active_unit_hashes:
                if unit_hash in active_unit_hashes:
                    active_hashes.add(unit_hash)
                    stats.units_retained += 1
                    continue
                if build_start is not None:
                    try:
                        st = entry.stat()
                    except OSError:
                        continue
                    if st.st_mtime >= build_start:
                        active_hashes.add(unit_hash)
                        stats.units_retained += 1
                        continue
                remove_file(entry, stats, dry_run=dry_run)
                continue
            if unit_hash in stale_hashes:
                remove_file(entry, stats, dry_run=dry_run)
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
                remove_file(entry, stats, dry_run=dry_run)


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


def run_git(repo: Path, *args: str) -> subprocess.CompletedProcess[bytes] | None:
    try:
        return subprocess.run(
            ["git", "-C", str(repo), *args],
            capture_output=True,
            check=False,
        )
    except OSError as exc:
        print(
            f"prune-target-cache: warning: git unavailable ({exc}); skipping source mtime manifest.",
            file=sys.stderr,
        )
        return None


def discover_clean_tracked_files(
    repo: Path,
    pathspecs: Sequence[str] | None = CARGO_INPUT_PATHSPECS,
) -> tuple[Path, list[str], int, int] | None:
    """Return (repo_root, sorted_clean_posix_paths, total_tracked, dirty_count) or None."""
    top_proc = run_git(repo, "rev-parse", "--show-toplevel")
    if top_proc is None:
        return None
    if top_proc.returncode != 0:
        err = top_proc.stderr.decode("utf-8", errors="replace").strip()
        print(
            f"prune-target-cache: warning: not a git repository ({err}); skipping source mtime manifest.",
            file=sys.stderr,
        )
        return None

    repo_root = Path(os.fsdecode(top_proc.stdout.rstrip(b"\r\n")))

    if pathspecs is None:
        ls_proc = run_git(repo_root, "ls-files", "-z")
    elif not pathspecs:
        return repo_root, [], 0, 0
    else:
        ls_proc = run_git(repo_root, "ls-files", "-z", "--", *pathspecs)
    if ls_proc is None:
        return None
    if ls_proc.returncode != 0:
        err = ls_proc.stderr.decode("utf-8", errors="replace").strip()
        print(
            f"prune-target-cache: warning: git ls-files failed ({err}); skipping source mtime manifest.",
            file=sys.stderr,
        )
        return None

    tracked_raw = [entry for entry in ls_proc.stdout.split(b"\x00") if entry]
    total_tracked = len(tracked_raw)

    dirty: set[bytes] = set()
    head_proc = run_git(repo_root, "rev-parse", "--verify", "HEAD")
    if head_proc is not None and head_proc.returncode == 0:
        diff_proc = run_git(repo_root, "diff", "--name-only", "--no-renames", "-z", "HEAD")
        if diff_proc is not None and diff_proc.returncode == 0:
            dirty = {entry for entry in diff_proc.stdout.split(b"\x00") if entry}

    clean_paths: list[str] = []
    dirty_count = 0
    for raw in tracked_raw:
        if raw in dirty:
            dirty_count += 1
            continue
        try:
            rel_str = raw.decode("utf-8")
        except UnicodeDecodeError:
            continue
        clean_paths.append(rel_str)

    clean_paths.sort()
    return repo_root, clean_paths, total_tracked, dirty_count


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while True:
            chunk = handle.read(65536)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def write_source_mtimes_manifest(
    target_dir: Path,
    repo: Path,
    pathspecs: Sequence[str] | None = CARGO_INPUT_PATHSPECS,
) -> int:
    """Write `target/.ci-source-mtimes.json` for clean tracked regular files matching `pathspecs`."""
    start = time.monotonic()
    discovered = discover_clean_tracked_files(repo, pathspecs=pathspecs)
    if discovered is None:
        return 0

    repo_root, clean_paths, total_tracked, dirty_count = discovered
    entries: dict[str, dict[str, object]] = {}
    skipped = dirty_count

    for rel_str in clean_paths:
        path = repo_root.joinpath(*rel_str.split("/"))
        try:
            st = os.lstat(path)
            if not stat.S_ISREG(st.st_mode):
                skipped += 1
                continue
            digest = sha256_file(path)
        except OSError:
            skipped += 1
            continue
        entries[rel_str] = {
            "sha256": digest,
            "mtime_ns": int(st.st_mtime_ns),
        }

    manifest_path = target_dir / SOURCE_MTIMES_MANIFEST
    payload = {
        "version": SOURCE_MTIMES_VERSION,
        "files": entries,
    }

    tmp_path: Path | None = None
    try:
        target_dir.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            prefix=".ci-source-mtimes-",
            suffix=".tmp",
            dir=str(target_dir),
            delete=False,
        ) as tmp_file:
            tmp_path = Path(tmp_file.name)
            json.dump(payload, tmp_file, sort_keys=True, separators=(",", ":"))
            tmp_file.write("\n")
        os.replace(tmp_path, manifest_path)
        tmp_path = None
    except OSError as exc:
        print(
            f"prune-target-cache: warning: failed to write {manifest_path} ({exc}); continuing.",
            file=sys.stderr,
        )
        return 0
    finally:
        if tmp_path is not None:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass

    elapsed = time.monotonic() - start
    extra = f" ({skipped} skipped)" if skipped else ""
    print(
        f"prune-target-cache: wrote source mtimes manifest at {manifest_path} "
        f"({len(entries)}/{total_tracked} tracked files in {elapsed:.2f}s{extra})"
    )
    return 0


def restore_source_mtimes(
    target_dir: Path,
    repo: Path,
    pathspecs: Sequence[str] | None = CARGO_INPUT_PATHSPECS,
) -> int:
    """Restore `st_mtime_ns` for clean tracked files matching `target/.ci-source-mtimes.json`."""
    start = time.monotonic()
    manifest_path = target_dir / SOURCE_MTIMES_MANIFEST

    if manifest_path.is_symlink() or not manifest_path.is_file():
        print(
            f"prune-target-cache: warning: source mtimes manifest not found at {manifest_path}; skipping.",
            file=sys.stderr,
        )
        return 0

    try:
        raw_text = manifest_path.read_text(encoding="utf-8")
        data = json.loads(raw_text)
    except (OSError, ValueError) as exc:
        print(
            f"prune-target-cache: warning: failed to read {manifest_path} ({exc}); skipping.",
            file=sys.stderr,
        )
        return 0

    if not isinstance(data, dict):
        print(
            f"prune-target-cache: warning: malformed source mtimes manifest at {manifest_path}; skipping.",
            file=sys.stderr,
        )
        return 0

    version = data.get("version")
    if type(version) is not int or version != SOURCE_MTIMES_VERSION:
        print(
            f"prune-target-cache: warning: unrecognized source mtimes manifest version {version!r} "
            f"at {manifest_path}; skipping.",
            file=sys.stderr,
        )
        return 0

    manifest_files = data.get("files")
    if not isinstance(manifest_files, dict):
        print(
            f"prune-target-cache: warning: malformed files map in {manifest_path}; skipping.",
            file=sys.stderr,
        )
        return 0

    discovered = discover_clean_tracked_files(repo, pathspecs=pathspecs)
    if discovered is None:
        return 0

    repo_root, clean_paths, total_tracked, dirty_count = discovered
    restored = 0
    mismatched = 0
    uncached = 0
    skipped = dirty_count
    errors = 0

    for rel_str in clean_paths:
        entry = manifest_files.get(rel_str)
        if entry is None:
            uncached += 1
            continue
        if not isinstance(entry, dict):
            skipped += 1
            continue
        expected_sha256 = entry.get("sha256")
        mtime_ns = entry.get("mtime_ns")
        if (
            not isinstance(expected_sha256, str)
            or type(mtime_ns) is not int
            or mtime_ns < 0
        ):
            skipped += 1
            continue

        path = repo_root.joinpath(*rel_str.split("/"))
        try:
            st = os.lstat(path)
            if not stat.S_ISREG(st.st_mode):
                skipped += 1
                continue
            actual_sha256 = sha256_file(path)
            if actual_sha256 != expected_sha256:
                mismatched += 1
                continue
            os.utime(path, ns=(mtime_ns, mtime_ns))
            restored += 1
        except OSError as exc:
            errors += 1
            print(
                f"prune-target-cache: warning: failed to restore mtime for {rel_str}: {exc}",
                file=sys.stderr,
            )

    elapsed = time.monotonic() - start
    details: list[str] = []
    if mismatched:
        details.append(f"{mismatched} hash-mismatch")
    if uncached:
        details.append(f"{uncached} uncached")
    if skipped:
        details.append(f"{skipped} skipped")
    if errors:
        details.append(f"{errors} errors")
    suffix = f" ({', '.join(details)})" if details else ""
    print(
        f"prune-target-cache: restored mtimes for {restored}/{total_tracked} tracked files "
        f"in {elapsed:.2f}s{suffix}"
    )
    return 0


def prune(
    target_dir: Path,
    marker_path: Path | None,
    max_age_days: float,
    repo: Path | None = None,
    active_units_paths: list[Path] | None = None,
    dry_run: bool = False,
) -> int:
    start = time.monotonic()
    active_unit_hashes: set[str] | None = None
    if active_units_paths:
        loaded = load_active_unit_hashes(active_units_paths)
        if loaded:
            active_unit_hashes = loaded
        else:
            joined = ", ".join(str(p) for p in active_units_paths)
            if dry_run:
                print(
                    f"prune-target-cache: error: no active Cargo units loaded from {joined} "
                    "in --dry-run mode.",
                    file=sys.stderr,
                )
                return 1
            print(
                f"prune-target-cache: warning: no active Cargo units loaded from {joined}; "
                "falling back to atime/mtime pruning.",
                file=sys.stderr,
            )

    if not target_dir.is_dir():
        print(f"prune-target-cache: {target_dir} does not exist; nothing to prune.")
        return 0

    stats = PruneStats()
    build_start, atime_supported = load_marker(marker_path)

    use_cargo_units = bool(active_unit_hashes)
    use_atime = (not use_cargo_units) and atime_supported and build_start is not None
    mtime_cutoff = time.time() - (max_age_days * 86400.0)

    # 1. Always remove non-reusable top-level directories.
    for name in NON_REUSABLE_TOP_DIRS:
        candidate = target_dir / name
        if candidate.exists() or candidate.is_symlink():
            remove_tree(candidate, stats, dry_run=dry_run)

    # 2. Prune each profile directory (e.g., target/debug, target/<triple>/debug).
    for profile_dir in discover_profile_dirs(target_dir):
        inc_dir = profile_dir / "incremental"
        if inc_dir.exists() or inc_dir.is_symlink():
            remove_tree(inc_dir, stats, dry_run=dry_run)

        prune_modern_build_units(
            profile_dir / "build",
            active_unit_hashes=active_unit_hashes,
            use_atime=use_atime,
            build_start=build_start,
            mtime_cutoff=mtime_cutoff,
            stats=stats,
            dry_run=dry_run,
        )
        prune_classic_units(
            profile_dir,
            active_unit_hashes=active_unit_hashes,
            use_atime=use_atime,
            build_start=build_start,
            mtime_cutoff=mtime_cutoff,
            stats=stats,
            dry_run=dry_run,
        )

    # 3. Clean up empty directories left behind.
    if not dry_run:
        remove_empty_dirs(target_dir, stats)

    elapsed = time.monotonic() - start
    if use_cargo_units and active_unit_hashes is not None:
        mode_detail = (
            f"mode=cargo-units, active_units={len(active_unit_hashes)}, "
            f"retained_units={stats.units_retained}"
        )
    elif use_atime:
        mode_detail = "mode=atime"
    else:
        mode_detail = f"mode=mtime>{max_age_days:g}d"
    freed_mib = stats.bytes_freed / (1024 * 1024)
    if dry_run:
        print(
            f"prune-target-cache: [dry-run] would remove {stats.files_removed} files and "
            f"{stats.dirs_removed} dirs ({freed_mib:.2f} MiB would be freed, {mode_detail}) "
            f"in {elapsed:.2f}s"
        )
        return 0

    print(
        f"prune-target-cache: removed {stats.files_removed} files and "
        f"{stats.dirs_removed} dirs ({freed_mib:.2f} MiB freed, {mode_detail}) "
        f"in {elapsed:.2f}s"
    )

    # 4. Write/preserve the content-hash source mtimes manifest inside target/.
    repo_dir = repo if repo is not None else target_dir.resolve().parent
    write_source_mtimes_manifest(target_dir, repo_dir)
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
        "--repo",
        type=Path,
        default=None,
        help="Path inside the git repository (defaults to parent of --target).",
    )
    parser.add_argument(
        "--restore-mtimes",
        action="store_true",
        help="Restore tracked source file mtimes from target/.ci-source-mtimes.json.",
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
        "--active-units",
        action="append",
        type=Path,
        default=[],
        help=(
            "Path to a Cargo JSON message stream or newline-delimited active-unit "
            "manifest (may be passed multiple times)."
        ),
    )
    parser.add_argument(
        "--max-age-days",
        type=float,
        default=7.0,
        help="Fallback age threshold in days when atime tracking is unavailable (default: 7).",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help=(
            "Compute and print pruning statistics without deleting files or "
            "writing target/.ci-source-mtimes.json; fails if --active-units "
            "yields no valid Cargo units."
        ),
    )
    args = parser.parse_args(argv)

    if args.prepare and args.restore_mtimes:
        parser.error("--prepare and --restore-mtimes cannot be combined")
    if args.dry_run and (args.prepare or args.restore_mtimes):
        parser.error("--dry-run cannot be combined with --prepare or --restore-mtimes")

    if args.restore_mtimes:
        repo_dir = args.repo if args.repo is not None else args.target.resolve().parent
        return restore_source_mtimes(args.target, repo_dir)

    if args.prepare:
        if args.marker is None:
            parser.error("--prepare requires --marker PATH")
        return prepare(args.target, args.marker)

    return prune(
        args.target,
        args.marker,
        args.max_age_days,
        repo=args.repo,
        active_units_paths=args.active_units or None,
        dry_run=args.dry_run,
    )


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
