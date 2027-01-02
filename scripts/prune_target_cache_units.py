"""Cargo build-unit discovery, active-unit parsing, and retention helpers."""

from __future__ import annotations

import json
import math
import os
import re
import sys
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlsplit

HEX_HASH_RE = re.compile(r"^[0-9a-f]{16}$")
CLASSIC_HASH_SUFFIX_RE = re.compile(r"-([0-9a-f]{16})(?:\.[^./\\]+)*$")
_TRAILING_HASH_RE = re.compile(r"-[0-9a-f]{16}$")
_RESERVED_PROFILE_DIRS = frozenset({"build", "deps", "examples", "incremental", "native"})
_ARTIFACT_SUFFIXES: tuple[str, ...] = (
    ".dsym",
    ".dwp",
    ".pdb",
    ".d",
    ".exe",
    ".dll.lib",
    ".dll.exp",
    ".dll",
    ".dylib",
    ".so",
    ".a",
    ".lib",
    ".rlib",
)


@dataclass(frozen=True)
class ActiveCargoUnits:
    hashes: set[str] = field(default_factory=set)
    unhashed_targets: set[tuple[str, str]] = field(default_factory=set)
    top_level_names: set[str] = field(default_factory=set)
    example_names: set[str] = field(default_factory=set)
    only_empty_inputs: bool = False

    def __bool__(self) -> bool:
        return bool(
            self.hashes
            or self.unhashed_targets
            or self.top_level_names
            or self.example_names
        )


def normalize_artifact_stem(name: str, *, strip_hash: bool = False) -> str:
    """Normalize a top-level or example artifact name for companion matching."""
    stem = name.strip().lower()
    changed = True
    while changed and stem:
        changed = False
        for suffix in _ARTIFACT_SUFFIXES:
            if len(stem) > len(suffix) and stem.endswith(suffix):
                stem = stem[: -len(suffix)]
                changed = True
                break
    if strip_hash:
        stem = _TRAILING_HASH_RE.sub("", stem)
    return stem.replace("-", "_")


def _record_artifact_path(
    raw_path: str,
    top_level_names: set[str],
    example_names: set[str],
) -> None:
    parts = [part for part in re.split(r"[/\\]", raw_path.strip()) if part]
    if len(parts) < 2:
        return
    parent = parts[-2].lower()
    leaf = parts[-1]
    if parent == "examples":
        stem = normalize_artifact_stem(leaf, strip_hash=True)
        if stem:
            example_names.add(stem)
    elif parent not in ("deps", "build", ".fingerprint", "out", "incremental", "native"):
        stem = normalize_artifact_stem(leaf)
        if stem:
            top_level_names.add(stem)


def unit_timestamps(unit_dir: Path) -> tuple[float, float]:
    """Return (max_mtime, max_atime_or_mtime) across all files in `unit_dir`."""
    max_mtime = 0.0
    max_touch = 0.0
    stack: list[str] = [os.fspath(unit_dir)]
    while stack:
        current = stack.pop()
        try:
            with os.scandir(current) as it:
                for entry in it:
                    try:
                        if entry.is_symlink():
                            continue
                        if entry.is_dir(follow_symlinks=False):
                            stack.append(entry.path)
                            continue
                        if not entry.is_file(follow_symlinks=False):
                            continue
                        st = entry.stat(follow_symlinks=False)
                        if st.st_mtime > max_mtime:
                            max_mtime = st.st_mtime
                        touch = max(st.st_atime, st.st_mtime)
                        if touch > max_touch:
                            max_touch = touch
                    except OSError:
                        continue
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


def parse_package_name_from_id(package_id: str) -> str | None:
    """Parse the Cargo package name from a PkgIdSpec URI or legacy package_id string.

    Supports:
    - Modern PkgIdSpec URIs (Cargo 1.77+):
      - `path+file:///path/to/dir#pkg-name@0.1.0` -> `pkg-name`
      - `path+file:///path/to/pkg-name#0.1.0` -> `pkg-name`
      - `registry+https://github.com/rust-lang/crates.io-index#serde@1.0.215` -> `serde`
      - `git+https://github.com/org/my-pkg.git?rev=abc#0.1.0` -> `my-pkg`
    - Legacy space-delimited IDs (Cargo < 1.77):
      - `pkg-name 0.1.0 (path+file:///path/to/pkg-name)` -> `pkg-name`
    """
    raw = package_id.strip()
    if not raw:
        return None

    # Legacy space-delimited format: "<name> <version> (<source>)"
    if " " in raw:
        name = raw.split(" ", 1)[0].strip()
        return name or None

    parsed = urlsplit(raw)
    fragment = parsed.fragment.strip()
    if fragment:
        if "@" in fragment:
            name = unquote(fragment.split("@", 1)[0].strip())
            return name or None
        if not fragment[0].isdigit():
            name = unquote(fragment)
            return name or None

    url_path = unquote(parsed.path).rstrip("/\\")
    if not url_path:
        return None
    segment = re.split(r"[/\\]", url_path)[-1].strip()
    if segment.endswith(".git"):
        segment = segment[:-4]
    return segment or None


def load_active_units(paths: list[Path]) -> ActiveCargoUnits:
    """Load active Cargo unit hashes and unhashed bin/example targets.

    Accepts:
    - Cargo JSON message streams (`--message-format=json` / `json-render-diagnostics`),
      extracting hashes from `compiler-artifact` (`filenames`, `executable`) and
      `build-script-executed` (`out_dir`) messages, plus `(pkg_name, fingerprint_name)`
      targets for unhashed non-test `bin` (`bin-<name>`) and `example`
      (`example-<name>`) artifacts.
    - Newline-delimited files containing bare 16-hex unit hashes or Cargo artifact paths.
    """
    active_hashes: set[str] = set()
    unhashed_targets: set[tuple[str, str]] = set()
    top_level_names: set[str] = set()
    example_names: set[str] = set()
    only_empty_inputs = bool(paths)
    for path in paths:
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            only_empty_inputs = False
            print(
                f"prune-target-cache: warning: could not read active-units file {path} ({exc}).",
                file=sys.stderr,
            )
            continue

        for raw_line in text.splitlines():
            line = raw_line.strip()
            if not line:
                continue
            only_empty_inputs = False
            if line.startswith("{"):
                try:
                    record = json.loads(line)
                except ValueError:
                    continue
                if not isinstance(record, dict):
                    continue
                reason = record.get("reason")
                if reason == "compiler-artifact":
                    record_hashes: set[str] = set()
                    artifact_paths: list[str] = []
                    filenames = record.get("filenames")
                    if isinstance(filenames, list):
                        for item in filenames:
                            if isinstance(item, str):
                                record_hashes.update(extract_unit_hashes_from_path(item))
                                artifact_paths.append(item)
                    executable = record.get("executable")
                    if isinstance(executable, str):
                        record_hashes.update(extract_unit_hashes_from_path(executable))
                        artifact_paths.append(executable)
                    profile = record.get("profile")
                    is_test = (
                        bool(profile.get("test", False))
                        if isinstance(profile, dict)
                        else False
                    )
                    target = record.get("target")
                    if not is_test:
                        for item in artifact_paths:
                            _record_artifact_path(item, top_level_names, example_names)
                        if isinstance(target, dict):
                            t_name = target.get("name")
                            t_kinds = target.get("kind")
                            if isinstance(t_name, str) and t_name and isinstance(t_kinds, list):
                                norm = normalize_artifact_stem(t_name)
                                if norm:
                                    if "bin" in t_kinds:
                                        top_level_names.add(norm)
                                    if "example" in t_kinds:
                                        example_names.add(norm)
                    if record_hashes:
                        active_hashes.update(record_hashes)
                    else:
                        package_id = record.get("package_id")
                        if isinstance(package_id, str) and isinstance(target, dict):
                            pkg_name = parse_package_name_from_id(package_id)
                            target_name = target.get("name")
                            kinds = target.get("kind")
                            if (
                                pkg_name
                                and isinstance(target_name, str)
                                and target_name
                                and isinstance(kinds, list)
                            ):
                                if not is_test and "bin" in kinds:
                                    unhashed_targets.add((pkg_name, f"bin-{target_name}"))
                                if not is_test and "example" in kinds:
                                    unhashed_targets.add((pkg_name, f"example-{target_name}"))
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

    return ActiveCargoUnits(
        hashes=active_hashes,
        unhashed_targets=unhashed_targets,
        top_level_names=top_level_names,
        example_names=example_names,
        only_empty_inputs=only_empty_inputs,
    )


def load_active_unit_hashes(paths: list[Path]) -> set[str]:
    """Load active 16-hex Cargo unit hashes from Cargo JSON streams or unit manifests."""
    return load_active_units(paths).hashes


def select_retained_unhashed_units(
    matches_by_target: dict[tuple[str, str], list[tuple[Path, float]]],
    *,
    mtime_cutoff: float,
) -> set[Path]:
    """Select unit directories to retain for active unhashed `(pkg_name, fp_name)` targets.

    Always retains the newest unit directory for each active target, plus any
    additional matching unit directories whose `max_mtime >= mtime_cutoff` so
    multi-feature builds within the same job do not evict each other.
    """
    retained: set[Path] = set()
    for candidates in matches_by_target.values():
        if not candidates:
            continue
        newest_dir, _ = max(candidates, key=lambda item: (item[1], item[0].name))
        retained.add(newest_dir)
        for unit_dir, max_mtime in candidates:
            if max_mtime >= mtime_cutoff:
                retained.add(unit_dir)
    return retained


def is_dir_unit_retained(
    unit_dir: Path,
    unit_hash: str,
    *,
    active_unit_hashes: set[str] | None,
    use_cargo_units: bool | None = None,
    use_atime: bool,
    build_start: float | None,
    mtime_cutoff: float,
) -> bool:
    cargo_units_mode = bool(active_unit_hashes) if use_cargo_units is None else use_cargo_units
    if cargo_units_mode:
        if active_unit_hashes and unit_hash in active_unit_hashes:
            return True
        return build_start is not None and unit_timestamps(unit_dir)[0] >= build_start
    max_mtime, max_touch = unit_timestamps(unit_dir)
    if use_atime and build_start is not None:
        return max_touch >= build_start
    return max_mtime >= mtime_cutoff


def is_file_unit_retained(
    entry: Path | os.DirEntry[str],
    unit_hash: str,
    *,
    active_unit_hashes: set[str] | None,
    use_cargo_units: bool | None = None,
    use_atime: bool,
    build_start: float | None,
    mtime_cutoff: float,
) -> bool:
    cargo_units_mode = bool(active_unit_hashes) if use_cargo_units is None else use_cargo_units
    if cargo_units_mode:
        if active_unit_hashes and unit_hash in active_unit_hashes:
            return True
        if build_start is None:
            return False
        try:
            st = entry.stat(follow_symlinks=False) if isinstance(entry, os.DirEntry) else entry.stat()
            return st.st_mtime >= build_start
        except OSError:
            return True
    try:
        st = entry.stat(follow_symlinks=False) if isinstance(entry, os.DirEntry) else entry.stat()
    except OSError:
        return True
    if use_atime and build_start is not None:
        return max(st.st_atime, st.st_mtime) >= build_start
    return st.st_mtime >= mtime_cutoff


def _entry_timestamps(entry: os.DirEntry[str], *, is_dir: bool) -> tuple[float, float] | None:
    if is_dir:
        return unit_timestamps(Path(entry.path))
    try:
        st = entry.stat(follow_symlinks=False)
    except OSError:
        return None
    return st.st_mtime, max(st.st_atime, st.st_mtime)


def is_debug_artifact(name: str, *, is_dir: bool) -> bool:
    """Return True for `.pdb`/`.dwp` debug files or `.dSYM` debug directories."""
    lowered = name.lower()
    if is_dir:
        return lowered.endswith(".dsym")
    return lowered.endswith((".pdb", ".dwp"))


def is_strippable_deps_artifact(entry: Path | os.DirEntry[str], *, is_dir: bool) -> bool:
    """Return True for non-reusable linked test/bin executables and debug artifacts in `deps/`.

    Preserves `.rlib`, `.rmeta`, proc-macro dynamic libraries (`.so`, `.dylib`, `.dll`,
    `.dll.lib`, `.dll.exp`), static libraries (`.a`, `.lib`), and `.d` dep-info files.
    """
    if is_debug_artifact(entry.name, is_dir=is_dir):
        return True
    if is_dir:
        return False
    lowered = entry.name.lower()
    if lowered.endswith(".exe"):
        return True
    return bool(_TRAILING_HASH_RE.search(lowered))


def prune_profile_top_level_artifacts(
    profile_dir: Path,
    *,
    active_units: ActiveCargoUnits | None,
    use_atime: bool,
    build_start: float | None,
    mtime_cutoff: float,
    stats: Any,
    remove_file_fn: Callable[..., None],
    remove_tree_fn: Callable[..., None],
    strip_test_artifacts: bool = False,
    dry_run: bool = False,
) -> None:
    """Prune stale top-level binaries, `.dSYM` bundles, `.d` files, and `examples/` artifacts."""
    if not profile_dir.is_dir() or profile_dir.is_symlink():
        return
    use_cargo_units = active_units is not None
    active_unit_hashes = active_units.hashes if active_units is not None else None
    active_top_level_names = active_units.top_level_names if active_units is not None else None
    active_example_names = active_units.example_names if active_units is not None else None

    def _prune_dir(
        directory: Path,
        active_names: set[str] | None,
        *,
        skip_reserved: bool,
        strip_hash: bool,
    ) -> None:
        try:
            with os.scandir(directory) as it:
                entries = sorted(it, key=lambda item: item.name)
        except OSError:
            return
        for entry in entries:
            try:
                if entry.is_symlink() or entry.name.startswith("."):
                    continue
                is_dir = entry.is_dir(follow_symlinks=False)
                if skip_reserved and is_dir and entry.name in _RESERVED_PROFILE_DIRS:
                    continue
                if is_dir:
                    if not entry.name.lower().endswith(".dsym"):
                        continue
                elif not entry.is_file(follow_symlinks=False):
                    continue
            except OSError:
                continue

            if strip_test_artifacts and is_debug_artifact(entry.name, is_dir=is_dir):
                (remove_tree_fn if is_dir else remove_file_fn)(Path(entry.path), stats, dry_run=dry_run)
                continue

            if use_cargo_units:
                if strip_hash and active_unit_hashes:
                    match = CLASSIC_HASH_SUFFIX_RE.search(entry.name.lower())
                    if match and match.group(1) in active_unit_hashes:
                        continue
                stem = normalize_artifact_stem(entry.name, strip_hash=strip_hash)
                if active_names and stem in active_names:
                    continue
                ts = _entry_timestamps(entry, is_dir=is_dir)
                if ts is None or (build_start is not None and ts[0] >= build_start):
                    continue
            else:
                ts = _entry_timestamps(entry, is_dir=is_dir)
                if ts is None:
                    continue
                max_mtime, max_touch = ts
                if use_atime and build_start is not None:
                    if max_touch >= build_start:
                        continue
                elif max_mtime >= mtime_cutoff:
                    continue

            (remove_tree_fn if is_dir else remove_file_fn)(Path(entry.path), stats, dry_run=dry_run)

    _prune_dir(profile_dir, active_top_level_names, skip_reserved=True, strip_hash=False)
    examples_dir = profile_dir / "examples"
    if examples_dir.is_dir() and not examples_dir.is_symlink():
        _prune_dir(examples_dir, active_example_names, skip_reserved=False, strip_hash=True)


def scandir_sorted(directory: Path) -> list[os.DirEntry[str]]:
    try:
        with os.scandir(directory) as it:
            return sorted(it, key=lambda item: item.name)
    except OSError:
        return []


def discover_profile_dirs(target_dir: Path, non_reusable_top_dirs: Sequence[str]) -> list[Path]:
    """Find `<target>/<profile>` and `<target>/<triple>/<profile>` directories."""
    profile_dirs: list[Path] = []
    markers = ("build", ".fingerprint", "deps", "incremental")

    def is_profile_dir(candidate: Path) -> bool:
        return any((candidate / m).is_dir() for m in markers)

    if not target_dir.is_dir():
        return profile_dirs

    for child_entry in scandir_sorted(target_dir):
        try:
            if not child_entry.is_dir(follow_symlinks=False):
                continue
        except OSError:
            continue
        if child_entry.name in non_reusable_top_dirs:
            continue
        child = Path(child_entry.path)
        if is_profile_dir(child):
            profile_dirs.append(child)
        else:
            for grand_entry in scandir_sorted(child):
                try:
                    if not grand_entry.is_dir(follow_symlinks=False):
                        continue
                except OSError:
                    continue
                grandchild = Path(grand_entry.path)
                if is_profile_dir(grandchild):
                    profile_dirs.append(grandchild)
    return profile_dirs


def remove_empty_dirs(
    target_dir: Path,
    stats: Any,
    *,
    profile_dirs: Sequence[Path] | None = None,
    non_reusable_top_dirs: Sequence[str] = (),
) -> None:
    """Remove empty candidate directories and direct empty subdirs beneath `target_dir`."""
    candidates: set[Path] = set(getattr(stats, "candidate_empty_dirs", ()))
    scan_roots: list[Path] = [target_dir]
    scan_roots.extend(
        discover_profile_dirs(target_dir, non_reusable_top_dirs)
        if profile_dirs is None
        else profile_dirs
    )
    for root in scan_roots:
        for entry in scandir_sorted(root):
            try:
                if entry.is_dir(follow_symlinks=False):
                    candidates.add(Path(entry.path))
            except OSError:
                continue

    visited: set[Path] = set()
    for candidate in sorted(candidates, key=lambda p: len(p.parts), reverse=True):
        current = candidate
        while current != target_dir and target_dir in current.parents:
            if current in visited:
                break
            visited.add(current)
            try:
                os.rmdir(current)
                stats.dirs_removed += 1
            except OSError:
                break
            current = current.parent


def has_rebuilt_target_artifact(profile_dirs: Sequence[Path], build_start: float) -> bool:
    """Return True if any surviving file in `deps`, `build`, or `.fingerprint` has `st_mtime >= build_start`."""
    for profile_dir in profile_dirs:
        for sub in ("deps", "build", ".fingerprint"):
            sub_path = profile_dir / sub
            if not sub_path.is_dir() or sub_path.is_symlink():
                continue
            stack: list[str] = [os.fspath(sub_path)]
            while stack:
                current = stack.pop()
                try:
                    with os.scandir(current) as it:
                        for entry in it:
                            try:
                                if entry.is_symlink():
                                    continue
                                if entry.is_dir(follow_symlinks=False):
                                    stack.append(entry.path)
                                    continue
                                if entry.is_file(follow_symlinks=False):
                                    if entry.stat(follow_symlinks=False).st_mtime >= build_start:
                                        return True
                            except OSError:
                                continue
                except OSError:
                    continue
    return False


def write_should_save_github_output(
    output_path: Path | None,
    *,
    should_save: bool,
    emit_to_env: bool = False,
) -> None:
    """Append `should_save=<true|false>` to a GitHub Actions output file."""
    resolved = output_path
    if resolved is None and emit_to_env:
        env_out = os.environ.get("GITHUB_OUTPUT", "").strip()
        if env_out:
            resolved = Path(env_out)
    if resolved is None:
        return
    payload = f"should_save={'true' if should_save else 'false'}\n"
    try:
        with resolved.open("a", encoding="utf-8") as fh:
            fh.write(payload)
    except OSError as exc:
        print(
            f"prune-target-cache: warning: failed to write GitHub output {resolved} ({exc}); continuing.",
            file=sys.stderr,
        )


def write_restore_mtimes_github_output(
    output_path: Path | None,
    *,
    mismatched: int,
    uncached: int,
    refresh_threshold: int | None,
    allow_refresh: bool = True,
) -> None:
    """Append restore-mtimes drift metrics to a GitHub Actions output file."""
    resolved = output_path
    if resolved is None and refresh_threshold is not None:
        env_out = os.environ.get("GITHUB_OUTPUT", "").strip()
        if env_out:
            resolved = Path(env_out)
    if resolved is None:
        return
    drifted = mismatched + uncached
    needs_refresh = allow_refresh and refresh_threshold is not None and drifted >= refresh_threshold
    payload = (
        f"mismatched={mismatched}\n"
        f"uncached={uncached}\n"
        f"drifted={drifted}\n"
        f"needs_refresh={'true' if needs_refresh else 'false'}\n"
    )
    try:
        with resolved.open("a", encoding="utf-8") as fh:
            fh.write(payload)
    except OSError as exc:
        print(
            f"prune-target-cache: warning: failed to write GitHub output {resolved} ({exc}); continuing.",
            file=sys.stderr,
        )


def write_duration_refresh_github_output(
    output_path: Path | None,
    *,
    elapsed_seconds: float,
    min_duration_seconds: float | None,
    allow_refresh: bool = True,
) -> bool:
    """Append build-duration refresh metrics to a GitHub Actions output file."""
    duration_refresh = (
        allow_refresh
        and min_duration_seconds is not None
        and elapsed_seconds >= min_duration_seconds
    )
    resolved = output_path
    if resolved is None and min_duration_seconds is not None:
        env_out = os.environ.get("GITHUB_OUTPUT", "").strip()
        if env_out:
            resolved = Path(env_out)
    if resolved is None:
        return duration_refresh
    payload = (
        f"elapsed_seconds={elapsed_seconds:.2f}\n"
        f"duration_refresh={'true' if duration_refresh else 'false'}\n"
    )
    try:
        with resolved.open("a", encoding="utf-8") as fh:
            fh.write(payload)
    except OSError as exc:
        print(
            f"prune-target-cache: warning: failed to write GitHub output {resolved} ({exc}); continuing.",
            file=sys.stderr,
        )
    return duration_refresh


def load_marker(marker_path: Path | None) -> tuple[float | None, bool]:
    if marker_path is None or not marker_path.is_file():
        return None, False
    try:
        data = json.loads(marker_path.read_text(encoding="utf-8"))
        raw_start = data["build_start"]
        if isinstance(raw_start, bool):
            return None, False
        build_start = float(raw_start)
        if not math.isfinite(build_start):
            return None, False
        atime_supported = bool(data.get("atime_supported", False))
        return build_start, atime_supported
    except (OSError, ValueError, KeyError, TypeError):
        return None, False


def check_duration_refresh(
    marker_path: Path | None,
    min_duration_seconds: float,
    github_output: Path | None = None,
    *,
    now: float | None = None,
) -> int:
    """Evaluate elapsed build seconds from `marker_path` and emit `duration_refresh` (fail-open)."""
    build_start, _atime_supported = load_marker(marker_path)
    if build_start is None:
        print(f"prune-target-cache: marker unavailable at {marker_path}; defaulting duration_refresh=false.", file=sys.stderr)
        write_duration_refresh_github_output(github_output, elapsed_seconds=0.0, min_duration_seconds=min_duration_seconds, allow_refresh=False)
        return 0

    current_time = time.time() if now is None else now
    if not math.isfinite(current_time):
        print("prune-target-cache: warning: non-finite current time; defaulting duration_refresh=false.", file=sys.stderr)
        write_duration_refresh_github_output(github_output, elapsed_seconds=0.0, min_duration_seconds=min_duration_seconds, allow_refresh=False)
        return 0

    elapsed = current_time - build_start
    if elapsed < 0.0:
        print(f"prune-target-cache: warning: negative elapsed duration ({elapsed:.2f}s) from {marker_path}; defaulting duration_refresh=false.", file=sys.stderr)
        write_duration_refresh_github_output(github_output, elapsed_seconds=0.0, min_duration_seconds=min_duration_seconds, allow_refresh=False)
        return 0

    duration_refresh = write_duration_refresh_github_output(github_output, elapsed_seconds=elapsed, min_duration_seconds=min_duration_seconds, allow_refresh=True)
    print(f"prune-target-cache: elapsed {elapsed:.2f}s since build_start (threshold={min_duration_seconds:g}s, duration_refresh={'true' if duration_refresh else 'false'})")
    return 0


def validate_cli_args(parser: Any, args: Any) -> None:
    if args.skip_atime_rewind and not args.prepare:
        parser.error("--skip-atime-rewind requires --prepare")
    if args.dry_run and (args.prepare or args.restore_mtimes or args.check_duration):
        parser.error("--dry-run cannot be combined with --prepare, --restore-mtimes, or --check-duration")
    if getattr(args, "strip_test_artifacts", False) and (args.prepare or args.restore_mtimes or args.check_duration):
        parser.error("--strip-test-artifacts cannot be combined with --prepare, --restore-mtimes, or --check-duration")
    if args.check_duration and (args.prepare or args.restore_mtimes):
        parser.error("--check-duration cannot be combined with --prepare or --restore-mtimes")
    if args.check_duration and args.marker is None:
        parser.error("--check-duration requires --marker PATH")
    if args.check_duration and args.min_duration_seconds is None:
        parser.error("--check-duration requires --min-duration-seconds SECONDS")
    if args.min_duration_seconds is not None and not args.check_duration:
        parser.error("--min-duration-seconds requires --check-duration")
    if args.min_duration_seconds is not None and (not math.isfinite(args.min_duration_seconds) or args.min_duration_seconds < 0):
        parser.error("--min-duration-seconds must be a finite number >= 0")
    if args.prepare and args.marker is None:
        parser.error("--prepare requires --marker PATH")
    if args.refresh_threshold is not None and not args.restore_mtimes:
        parser.error("--refresh-threshold requires --restore-mtimes")
    if args.require_rebuilt_to_save and (args.prepare or args.restore_mtimes or args.check_duration):
        parser.error("--require-rebuilt-to-save cannot be combined with --prepare, --restore-mtimes, or --check-duration")
    if args.github_output is not None and args.prepare and not args.restore_mtimes:
        parser.error("--github-output cannot be used with --prepare alone")
    if args.refresh_threshold is not None and args.refresh_threshold < 0:
        parser.error("--refresh-threshold must be >= 0")
