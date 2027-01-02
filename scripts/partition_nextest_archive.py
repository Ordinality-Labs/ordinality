#!/usr/bin/env python3
"""Partition nextest test binaries into per-shard `.tar.zst` archives.

Supports packaging shards directly from a Cargo `target/` directory using
`cargo-metadata.json` and `binaries-metadata.json` (avoiding a throwaway
monolithic `.tar.zst` round-trip) as well as partitioning an existing
monolithic `.tar.zst` or `.tar` archive. Stages each shard via hardlinks
(falling back to copy), compresses in parallel with native `tar` piped into
bounded `zstd` threads, and verifies every shard's allowlisted binaries
fail-closed via `scripts/check-archive-bin-allowlist.py`.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import copy
import json
import os
import posixpath
import subprocess
import sys
import tempfile
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

try:
    from scripts.partition_nextest_archive_io import (
        BINARIES_METADATA_REL,
        CARGO_METADATA_REL,
        PartitionArchiveError,
        companion_paths,
        compute_worker_thread_budget,
        extract_archive,
        find_zstd_binary,
        resolve_source_path,
        write_filtered_archive,
        write_target_slice_archive,
    )
except ModuleNotFoundError:
    from partition_nextest_archive_io import (  # type: ignore[no-redef]
        BINARIES_METADATA_REL,
        CARGO_METADATA_REL,
        PartitionArchiveError,
        companion_paths,
        compute_worker_thread_budget,
        extract_archive,
        find_zstd_binary,
        resolve_source_path,
        write_filtered_archive,
        write_target_slice_archive,
    )

ROOT = Path(__file__).resolve().parents[1]
ALLOWLIST_SCRIPT_REL = Path("scripts") / "check-archive-bin-allowlist.py"
DEFAULT_ZSTD_LEVEL = 1
_companion_paths = companion_paths
_resolve_source_path = resolve_source_path


@dataclass(frozen=True)
class ArchiveSliceSpec:
    section: str  # "shards" or "extra_archives"
    entry_id: str  # e.g. "1" or "e5"
    output_filename: str
    binary_ids: tuple[str, ...]
    packages: tuple[str, ...]
    extra_bins: tuple[str, ...] = ()
    packages_match: tuple[str, ...] = ()


def resolve_zstd_level(raw: str | None) -> int:
    text = (raw if raw is not None else os.environ.get("ORD_NEXTEST_ZSTD_LEVEL", "")).strip()
    if not text:
        return DEFAULT_ZSTD_LEVEL
    try:
        level = int(text)
    except ValueError as exc:
        raise PartitionArchiveError(
            f"invalid zstd compression level {text!r}; expected integer 1..19"
        ) from exc
    if level < 1 or level > 19:
        raise PartitionArchiveError(
            f"invalid zstd compression level {level}; expected integer 1..19"
        )
    return level


def _is_windows_drive_path(path: str) -> bool:
    return len(path) >= 2 and path[0].isalpha() and path[1] == ":" and (len(path) == 2 or path[2] == "/")


def _normalize_meta_path(path: str) -> str:
    cleaned = path[4:] if path.startswith("\\\\?\\") else path
    return posixpath.normpath(cleaned.replace("\\", "/"))


def _metadata_path_to_archive_rel(meta_path: str, target_directory: str | None = None) -> str:
    norm_path = _normalize_meta_path(meta_path)
    if target_directory:
        norm_target = _normalize_meta_path(target_directory)
        if norm_target and norm_target != ".":
            prefix = norm_target if norm_target.endswith("/") else f"{norm_target}/"
            is_win_drive = _is_windows_drive_path(norm_target)
            matched = norm_path.lower().startswith(prefix.lower()) if is_win_drive else norm_path.startswith(prefix)
            if matched:
                return f"target/{norm_path[len(prefix):]}"
    if norm_path.startswith("target/"):
        return norm_path
    return f"target/{norm_path.lstrip('/')}"


def load_crate_binary_deps(repo_root: Path) -> dict[str, list[str]]:
    """Query `scripts/check-archive-bin-allowlist.py --print-crate-deps`."""
    script_path = repo_root / ALLOWLIST_SCRIPT_REL
    res = subprocess.run(
        [sys.executable, str(script_path), "--repo-root", str(repo_root), "--print-crate-deps"],
        capture_output=True,
        text=True,
        check=False,
    )
    if res.returncode != 0:
        raise PartitionArchiveError(
            f"failed to load crate binary dependencies via {script_path}: {res.stderr.strip()}"
        )
    data = json.loads(res.stdout)
    if not isinstance(data, dict):
        raise PartitionArchiveError("unexpected JSON output from --print-crate-deps")
    return {str(k): [str(v) for v in vals] for k, vals in data.items()}


def verify_shard_manifest_file(repo_root: Path, manifest_path: Path) -> None:
    """Run `scripts/check-archive-bin-allowlist.py --verify-shard-manifest` fail-closed."""
    script_path = repo_root / ALLOWLIST_SCRIPT_REL
    res = subprocess.run(
        [
            sys.executable,
            str(script_path),
            "--repo-root",
            str(repo_root),
            "--verify-shard-manifest",
            str(manifest_path),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    if res.returncode != 0:
        raise PartitionArchiveError(
            f"shard binary manifest verification failed:\n{res.stderr.strip() or res.stdout.strip()}"
        )


def _index_archive_binaries(
    metadata: Mapping[str, object],
) -> tuple[dict[str, str], dict[str, list[str]]]:
    """Return `(test_bin_id_to_rel_path, non_test_bin_name_to_rel_paths)`."""
    rust_binaries = metadata.get("rust-binaries")
    if not isinstance(rust_binaries, dict):
        raise PartitionArchiveError("binaries-metadata.json is missing `rust-binaries` object")

    build_meta = metadata.get("rust-build-meta")
    target_directory: str | None = None
    if isinstance(build_meta, dict):
        raw_target_dir = build_meta.get("target-directory")
        if isinstance(raw_target_dir, str) and raw_target_dir.strip():
            target_directory = raw_target_dir
    test_bin_paths: dict[str, str] = {}
    for binary_id, entry in rust_binaries.items():
        if not isinstance(entry, dict):
            continue
        raw_path = entry.get("binary-path")
        if isinstance(raw_path, str) and raw_path:
            test_bin_paths[str(binary_id)] = _metadata_path_to_archive_rel(raw_path, target_directory)
    non_test_paths: dict[str, list[str]] = {}
    if isinstance(build_meta, dict):
        non_test = build_meta.get("non-test-binaries")
        if isinstance(non_test, dict):
            for entries in non_test.values():
                if not isinstance(entries, list):
                    continue
                for item in entries:
                    if not isinstance(item, dict):
                        continue
                    name, raw_path = item.get("name"), item.get("path")
                    if isinstance(name, str) and name and isinstance(raw_path, str) and raw_path:
                        non_test_paths.setdefault(name, []).append(
                            _metadata_path_to_archive_rel(raw_path, target_directory)
                        )
    return test_bin_paths, non_test_paths


def build_filtered_metadata(
    orig_metadata: Mapping[str, object],
    kept_binary_ids: set[str],
    kept_non_test_bins: set[str],
) -> dict[str, object]:
    """Return a deep-copied `binaries-metadata.json` filtered to kept test and non-test binaries."""
    filtered = copy.deepcopy(dict(orig_metadata))
    orig_rust_bins = filtered.get("rust-binaries")
    if not isinstance(orig_rust_bins, dict):
        raise PartitionArchiveError("binaries-metadata.json is missing `rust-binaries` object")
    filtered["rust-binaries"] = {
        bid: info for bid, info in orig_rust_bins.items() if bid in kept_binary_ids
    }

    build_meta = filtered.get("rust-build-meta")
    if isinstance(build_meta, dict) and isinstance(build_meta.get("non-test-binaries"), dict):
        new_non_test: dict[str, list[object]] = {}
        for pkg_id, entries in build_meta["non-test-binaries"].items():
            if not isinstance(entries, list):
                continue
            kept_entries = [
                item
                for item in entries
                if isinstance(item, dict) and item.get("name") in kept_non_test_bins
            ]
            if kept_entries:
                new_non_test[pkg_id] = kept_entries
        build_meta["non-test-binaries"] = new_non_test
    return filtered


def _prepare_slices(
    *,
    orig_metadata: Mapping[str, object],
    slices: Sequence[ArchiveSliceSpec],
    source_root: Path,
    is_target_dir: bool,
    output_dir: Path,
    crate_bin_deps: Mapping[str, Sequence[str]],
) -> tuple[
    list[tuple[ArchiveSliceSpec, Path, set[str], set[str], bytes, list[str], bool]],
    set[str],
]:
    test_bin_paths, non_test_paths = _index_archive_binaries(orig_metadata)
    all_test_paths = set(test_bin_paths.values())
    all_non_test_paths = {p for paths in non_test_paths.values() for p in paths}
    prepared: list[tuple[ArchiveSliceSpec, Path, set[str], set[str], bytes, list[str], bool]] = []
    for sl in slices:
        kept_binary_ids = set(sl.binary_ids)
        if sl.packages_match:
            pkg_match_set = set(sl.packages_match)
            for bid in test_bin_paths:
                if bid.split("::", 1)[0] in pkg_match_set:
                    kept_binary_ids.add(bid)
        missing_test_bins = sorted(kept_binary_ids - set(test_bin_paths))
        if missing_test_bins:
            raise PartitionArchiveError(
                f"{sl.section}[{sl.entry_id}] references test binaries absent from archive: "
                f"{', '.join(missing_test_bins)}"
            )
        required_bins: set[str] = set(sl.extra_bins)
        for pkg in sl.packages:
            required_bins.update(crate_bin_deps.get(pkg, ()))
        extra_bin_paths: dict[str, list[str]] = {}
        if is_target_dir:
            for b in sl.extra_bins:
                if b not in non_test_paths:
                    for rel in (f"target/debug/{b}", f"target/debug/{b}.exe"):
                        if _resolve_source_path(source_root, rel, is_target_dir=True).is_file():
                            extra_bin_paths.setdefault(b, []).append(rel)
        missing_non_test = sorted(
            b for b in required_bins if b not in non_test_paths and b not in extra_bin_paths
        )
        if missing_non_test:
            raise PartitionArchiveError(
                f"{sl.section}[{sl.entry_id}] requires allowlisted binaries absent from archive: "
                f"{', '.join(missing_non_test)}"
            )
        kept_paths: set[str] = set()
        for bid in sorted(kept_binary_ids):
            rel = test_bin_paths[bid]
            if not _resolve_source_path(source_root, rel, is_target_dir=is_target_dir).is_file():
                raise PartitionArchiveError(
                    f"{sl.section}[{sl.entry_id}] kept test binary `{bid}` missing on disk at {rel}"
                )
            kept_paths.add(rel)
        for bin_name in required_bins:
            for rel in non_test_paths.get(bin_name) or extra_bin_paths.get(bin_name, ()):
                if not _resolve_source_path(source_root, rel, is_target_dir=is_target_dir).is_file():
                    raise PartitionArchiveError(
                        f"{sl.section}[{sl.entry_id}] required binary `{bin_name}` missing on disk at {rel}"
                    )
                kept_paths.add(rel)
        dropped_test_paths = all_test_paths - kept_paths
        require_drops = bool(dropped_test_paths)
        dropped_candidates = (all_test_paths | all_non_test_paths) - kept_paths
        dropped_paths: set[str] = set()
        for rel in dropped_candidates:
            for cand in _companion_paths(rel):
                if cand not in kept_paths:
                    dropped_paths.add(cand)
        filtered_meta = build_filtered_metadata(orig_metadata, kept_binary_ids, required_bins)
        filtered_bytes = (json.dumps(filtered_meta, indent=2) + "\n").encode("utf-8")
        out_path = output_dir / sl.output_filename
        resolved_pkgs = sorted(set(sl.packages) | {bid.split("::", 1)[0] for bid in kept_binary_ids})
        resolved_sl = ArchiveSliceSpec(
            section=sl.section, entry_id=sl.entry_id, output_filename=sl.output_filename,
            binary_ids=tuple(sorted(kept_binary_ids)), packages=tuple(resolved_pkgs),
            extra_bins=sl.extra_bins, packages_match=sl.packages_match,
        )
        prepared.append(
            (resolved_sl, out_path, kept_paths, dropped_paths, filtered_bytes, sorted(required_bins), require_drops)
        )
    return prepared, all_test_paths | all_non_test_paths


def _finalize_manifest(
    *,
    base_name: str,
    base_size: int,
    zstd_level: int,
    prepared: Sequence[tuple[ArchiveSliceSpec, Path, set[str], set[str], bytes, list[str], bool]],
    write_results: Mapping[tuple[str, str], tuple[int, int]],
    repo_root: Path,
    manifest_output: Path | None,
) -> dict[str, object]:
    manifest: dict[str, object] = {
        "schema_version": 1,
        "base_archive": base_name,
        "base_size_bytes": base_size,
        "zstd_level": zstd_level,
        "shards": {},
        "extra_archives": {},
    }
    shards_out: dict[str, object] = manifest["shards"]  # type: ignore[assignment]
    extra_out: dict[str, object] = manifest["extra_archives"]  # type: ignore[assignment]
    for sl, out_path, _, _, _, packaged_bins, _ in prepared:
        size_bytes, dropped_file_count = write_results[(sl.section, sl.entry_id)]
        target_map = shards_out if sl.section == "shards" else extra_out
        target_map[sl.entry_id] = {
            "archive_file": out_path.name,
            "size_bytes": size_bytes,
            "dropped_file_count": dropped_file_count,
            "binary_ids": sorted(set(sl.binary_ids)),
            "packages": sorted(set(sl.packages)),
            "packaged_bins": packaged_bins,
            "extra_bins": sorted(set(sl.extra_bins)),
        }
    if not extra_out:
        del manifest["extra_archives"]
    if manifest_output is not None:
        manifest_output.parent.mkdir(parents=True, exist_ok=True)
        manifest_output.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        verify_shard_manifest_file(repo_root, manifest_output)
    else:
        with tempfile.TemporaryDirectory(prefix="ord-shard-manifest-") as tmp_m:
            tmp_manifest = Path(tmp_m) / "manifest.json"
            tmp_manifest.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
            verify_shard_manifest_file(repo_root, tmp_manifest)
    return manifest


def partition_archive(
    *,
    archive_file: Path,
    slices: Sequence[ArchiveSliceSpec],
    output_dir: Path,
    repo_root: Path,
    zstd_level: int,
    manifest_output: Path | None = None,
    zstd_bin: str | None = None,
) -> dict[str, object]:
    """Partition `archive_file` into one archive per entry in `slices` in parallel."""
    if not slices:
        raise PartitionArchiveError("at least one archive slice is required")
    crate_bin_deps = load_crate_binary_deps(repo_root)
    output_dir.mkdir(parents=True, exist_ok=True)
    base_size = archive_file.stat().st_size
    with tempfile.TemporaryDirectory(prefix="ord-nextest-partition-") as tmp_raw:
        unpacked_dir = Path(tmp_raw) / "unpacked"
        extract_archive(archive_file, unpacked_dir, zstd_bin=zstd_bin)
        meta_path = unpacked_dir / BINARIES_METADATA_REL
        if not meta_path.is_file():
            raise PartitionArchiveError(f"extracted archive is missing {BINARIES_METADATA_REL}")
        orig_metadata = json.loads(meta_path.read_text(encoding="utf-8"))
        prepared, _ = _prepare_slices(
            orig_metadata=orig_metadata, slices=slices, source_root=unpacked_dir,
            is_target_dir=False, output_dir=output_dir, crate_bin_deps=crate_bin_deps,
        )
        max_workers, zstd_threads = compute_worker_thread_budget(len(prepared))
        write_results: dict[tuple[str, str], tuple[int, int]] = {}
        with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as pool:
            future_map = {
                pool.submit(
                    write_filtered_archive,
                    unpacked_dir=unpacked_dir, output_path=out_path, dropped_paths=dropped_paths,
                    filtered_metadata_bytes=filtered_bytes, zstd_level=zstd_level,
                    zstd_threads=zstd_threads, zstd_bin=zstd_bin, require_drops=require_drops,
                ): (sl.section, sl.entry_id)
                for sl, out_path, _, dropped_paths, filtered_bytes, _, require_drops in prepared
            }
            for fut in concurrent.futures.as_completed(future_map):
                write_results[future_map[fut]] = fut.result()
    return _finalize_manifest(
        base_name=archive_file.name, base_size=base_size, zstd_level=zstd_level,
        prepared=prepared, write_results=write_results, repo_root=repo_root,
        manifest_output=manifest_output,
    )


def partition_from_target(
    *,
    target_dir: Path,
    cargo_metadata_path: Path,
    binaries_metadata_path: Path,
    slices: Sequence[ArchiveSliceSpec],
    output_dir: Path,
    repo_root: Path,
    zstd_level: int,
    manifest_output: Path | None = None,
    zstd_bin: str | None = None,
) -> dict[str, object]:
    """Package per-shard archives directly from `target_dir` without a monolithic `.tar.zst`."""
    if not slices:
        raise PartitionArchiveError("at least one archive slice is required")
    if not target_dir.is_dir():
        raise PartitionArchiveError(f"target directory not found: {target_dir}")
    if not cargo_metadata_path.is_file():
        raise PartitionArchiveError(f"cargo-metadata.json not found: {cargo_metadata_path}")
    if not binaries_metadata_path.is_file():
        raise PartitionArchiveError(f"binaries-metadata.json not found: {binaries_metadata_path}")
    crate_bin_deps = load_crate_binary_deps(repo_root)
    output_dir.mkdir(parents=True, exist_ok=True)
    orig_metadata = json.loads(binaries_metadata_path.read_text(encoding="utf-8"))
    prepared, all_paths = _prepare_slices(
        orig_metadata=orig_metadata, slices=slices, source_root=target_dir,
        is_target_dir=True, output_dir=output_dir, crate_bin_deps=crate_bin_deps,
    )
    base_size = cargo_metadata_path.stat().st_size + binaries_metadata_path.stat().st_size
    for rel in all_paths:
        for cand in _companion_paths(rel):
            src = _resolve_source_path(target_dir, cand, is_target_dir=True)
            if src.is_file():
                base_size += src.stat().st_size
    max_workers, zstd_threads = compute_worker_thread_budget(len(prepared))
    write_results: dict[tuple[str, str], tuple[int, int]] = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as pool:
        future_map = {
            pool.submit(
                write_target_slice_archive,
                target_dir=target_dir, cargo_metadata_path=cargo_metadata_path,
                output_path=out_path, kept_paths=sorted(kept_paths), dropped_paths=dropped_paths,
                filtered_metadata_bytes=filtered_bytes, zstd_level=zstd_level,
                zstd_threads=zstd_threads, zstd_bin=zstd_bin, require_drops=require_drops,
            ): (sl.section, sl.entry_id)
            for sl, out_path, kept_paths, dropped_paths, filtered_bytes, _, require_drops in prepared
        }
        for fut in concurrent.futures.as_completed(future_map):
            write_results[future_map[fut]] = fut.result()
    return _finalize_manifest(
        base_name=target_dir.name, base_size=base_size, zstd_level=zstd_level,
        prepared=prepared, write_results=write_results, repo_root=repo_root,
        manifest_output=manifest_output,
    )


def parse_extra_shard_bins(raw_args: Sequence[str]) -> dict[str, list[str]]:
    extra: dict[str, list[str]] = {}
    for item in raw_args:
        if "=" not in item:
            raise PartitionArchiveError(f"--extra-shard-bin expects SHARD=BIN, got {item!r}")
        shard_id, bin_name = item.split("=", 1)
        shard_id = shard_id.strip()
        bin_name = bin_name.strip()
        if not shard_id or not bin_name:
            raise PartitionArchiveError(f"--extra-shard-bin expects non-empty SHARD=BIN, got {item!r}")
        extra.setdefault(shard_id, []).append(bin_name)
    return extra


def load_slices_from_plan(
    plan_path: Path,
    archive_prefix: str,
    extra_shard_bins: Mapping[str, Sequence[str]],
    *,
    archive_ext: str = ".tar.zst",
) -> list[ArchiveSliceSpec]:
    data = json.loads(plan_path.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or not isinstance(data.get("shards"), dict):
        raise PartitionArchiveError(f"invalid shard plan JSON at {plan_path}")
    slices: list[ArchiveSliceSpec] = []
    for shard_id, entry in sorted(data["shards"].items(), key=lambda kv: int(kv[0]) if kv[0].isdigit() else kv[0]):
        if not isinstance(entry, dict):
            raise PartitionArchiveError(f"shard {shard_id!r} in {plan_path} must be an object")
        extra_bins = list(entry.get("extra_bins", []))
        extra_bins.extend(extra_shard_bins.get(str(shard_id), ()))
        slices.append(
            ArchiveSliceSpec(
                section="shards",
                entry_id=str(shard_id),
                output_filename=f"{archive_prefix}-shard-{shard_id}{archive_ext}",
                binary_ids=tuple(sorted(set(entry.get("binary_ids", [])))),
                packages=tuple(sorted(set(entry.get("packages", [])))),
                extra_bins=tuple(sorted(set(extra_bins))),
            )
        )
    extra_archives = data.get("extra_archives")
    if isinstance(extra_archives, dict):
        for name, entry in sorted(extra_archives.items()):
            if not isinstance(entry, dict):
                continue
            default_filename = entry.get("output_filename") or f"{archive_prefix}-{name}{archive_ext}"
            slices.append(
                ArchiveSliceSpec(
                    section="extra_archives",
                    entry_id=str(name),
                    output_filename=str(default_filename),
                    binary_ids=tuple(sorted(set(entry.get("binary_ids", [])))),
                    packages=tuple(sorted(set(entry.get("packages", [])))),
                    extra_bins=tuple(sorted(set(entry.get("extra_bins", [])))),
                    packages_match=tuple(sorted(set(entry.get("packages_match", [])))),
                )
            )
    return slices


def build_macos_weighted_slices(
    *,
    test_list_json: Path,
    weights_file: Path,
    shard_count: int,
    runner_concurrency: int,
    base_config: Path,
    archive_prefix: str,
    extra_shard_bins: Mapping[str, Sequence[str]],
    archive_ext: str = ".tar.zst",
    ignore_manifest_shard_overhead: bool = False,
) -> list[ArchiveSliceSpec]:
    try:
        from scripts.automation import macos_weighted_shard as mws
    except ModuleNotFoundError:
        import site

        site.addsitedir(str(ROOT))
        from scripts.automation import macos_weighted_shard as mws

    raw_list = json.loads(test_list_json.read_text(encoding="utf-8"))
    rust_suites = raw_list.get("rust-suites", {})
    pkg_bin_to_binary_id: dict[tuple[str, str], str] = {}
    for suite_id, suite in rust_suites.items():
        if not isinstance(suite, dict):
            continue
        pkg = suite.get("package-name")
        binary = suite.get("binary-name")
        bid = suite.get("binary-id") or suite_id
        if isinstance(pkg, str) and isinstance(binary, str) and isinstance(bid, str):
            pkg_bin_to_binary_id[(pkg, binary)] = bid

    tests = mws.load_nextest_list(test_list_json)
    weights = mws.load_shard_weights(weights_file)
    rules = mws.load_threads_required_rules(base_config, profile_name=mws.DEFAULT_PARENT_PROFILE)
    plan = mws.partition_tests_lpt(
        tests,
        shard_count,
        weights,
        runner_concurrency=runner_concurrency,
        threads_required_rules=rules,
        ignore_manifest_shard_overhead=ignore_manifest_shard_overhead,
    )

    slices: list[ArchiveSliceSpec] = []
    for idx, bucket in enumerate(plan.buckets, start=1):
        shard_id = str(idx)
        binary_ids: set[str] = set()
        packages: set[str] = set()
        for test in bucket:
            packages.add(test.package)
            bid = pkg_bin_to_binary_id.get((test.package, test.binary))
            if bid is None:
                raise PartitionArchiveError(
                    f"unable to map ({test.package}, {test.binary}) to binary-id in {test_list_json}"
                )
            binary_ids.add(bid)
        slices.append(
            ArchiveSliceSpec(
                section="shards",
                entry_id=shard_id,
                output_filename=f"{archive_prefix}-shard-{shard_id}{archive_ext}",
                binary_ids=tuple(sorted(binary_ids)),
                packages=tuple(sorted(packages)),
                extra_bins=tuple(sorted(set(extra_shard_bins.get(shard_id, ())))),
            )
        )
    return slices


def parse_upload_extra_artifacts(raw_args: Sequence[str]) -> list[tuple[str, str]]:
    extras: list[tuple[str, str]] = []
    for item in raw_args:
        if "=" not in item:
            raise PartitionArchiveError(f"--upload-extra-artifact expects NAME=PATH, got {item!r}")
        name, path = item.split("=", 1)
        name = name.strip()
        path = path.strip()
        if not name or not path:
            raise PartitionArchiveError(
                f"--upload-extra-artifact expects non-empty NAME=PATH, got {item!r}"
            )
        extras.append((name, path))
    return extras


def write_upload_manifest(
    *,
    upload_manifest_path: Path,
    archive_prefix: str,
    output_dir: Path,
    slices: Sequence[ArchiveSliceSpec],
    helper_name: str | None = None,
    helper_paths: Sequence[str] = (),
    extra_artifacts: Sequence[tuple[str, str]] = (),
    retention_days: int = 1,
) -> list[dict[str, object]]:
    entries: list[dict[str, object]] = []
    if helper_name:
        cleaned_helpers = [p.strip() for p in helper_paths if p.strip()]
        if not cleaned_helpers:
            raise PartitionArchiveError("--upload-helper-name requires at least one --upload-helper-path")
        entries.append(
            {
                "name": helper_name,
                "paths": cleaned_helpers,
                "retentionDays": retention_days,
            }
        )
    elif helper_paths:
        raise PartitionArchiveError("--upload-helper-path requires --upload-helper-name")

    for sl in slices:
        artifact_name = (
            f"{archive_prefix}-shard-{sl.entry_id}"
            if sl.section == "shards"
            else f"{archive_prefix}-{sl.entry_id}"
        )
        entries.append(
            {
                "name": artifact_name,
                "paths": [str(output_dir / sl.output_filename)],
                "compressionLevel": 0,
                "retentionDays": retention_days,
            }
        )
    for name, path in extra_artifacts:
        entries.append(
            {
                "name": name,
                "paths": [path],
                "compressionLevel": 0,
                "retentionDays": retention_days,
            }
        )
    upload_manifest_path.parent.mkdir(parents=True, exist_ok=True)
    upload_manifest_path.write_text(json.dumps(entries, indent=2) + "\n", encoding="utf-8")
    return entries


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Partition nextest test binaries into per-shard `.tar.zst` archives."
    )
    parser.add_argument("--archive-file", type=Path, default=None, help="Path to monolithic nextest archive.")
    parser.add_argument("--target-dir", type=Path, default=None, help="Cargo target/ directory for direct-from-target packaging.")
    parser.add_argument("--cargo-metadata", type=Path, default=None, help="Path to cargo-metadata.json (for --target-dir).")
    parser.add_argument("--binaries-metadata", type=Path, default=None, help="Path to binaries-metadata.json (for --target-dir).")
    parser.add_argument("--archive-ext", default=None, choices=(".tar.zst", ".tar"), help="Output archive extension override.")
    parser.add_argument("--output-dir", type=Path, required=True, help="Directory for output shard archives.")
    parser.add_argument("--archive-prefix", required=True, help="Prefix for shard archive filenames.")
    parser.add_argument("--zstd-level", default=None, help="Zstd compression level (default: ORD_NEXTEST_ZSTD_LEVEL or 1).")
    parser.add_argument("--repo-root", type=Path, default=ROOT, help="Repository root directory.")
    parser.add_argument("--manifest-output", type=Path, default=None, help="Optional output path for shard manifest JSON.")
    parser.add_argument("--upload-manifest-output", type=Path, default=None, help="Optional output path for batch-upload-artifacts JSON manifest.")
    parser.add_argument("--upload-helper-name", default=None, help="Optional shared helper artifact name for --upload-manifest-output.")
    parser.add_argument("--upload-helper-path", action="append", default=[], help="Helper file path for --upload-helper-name (repeatable).")
    parser.add_argument("--upload-extra-artifact", action="append", default=[], metavar="NAME=PATH", help="Extra artifact entry for --upload-manifest-output (repeatable).")
    parser.add_argument("--shard-plan", type=Path, default=None, help="Path to precomputed shard plan JSON.")
    parser.add_argument("--macos-weighted", action="store_true", help="Compute macOS weighted shard plan directly.")
    parser.add_argument("--ignore-manifest-shard-overhead", action="store_true", help="Ignore shard_overhead_secs in weights manifest (for --macos-weighted).")
    parser.add_argument("--test-list-json", type=Path, default=None, help="Precomputed nextest list JSON (for --macos-weighted).")
    parser.add_argument("--weights-file", type=Path, default=Path(".config/macos-shard-weights.json"))
    parser.add_argument("--shard-count", type=int, default=4)
    parser.add_argument("--runner-concurrency", type=int, default=3)
    parser.add_argument("--base-config", type=Path, default=Path(".config/nextest.toml"))
    parser.add_argument("--extra-shard-bin", action="append", default=[], metavar="SHARD=BIN")
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        zstd_level = resolve_zstd_level(args.zstd_level)
        extra_shard_bins = parse_extra_shard_bins(args.extra_shard_bin)
        upload_extra_artifacts = parse_upload_extra_artifacts(args.upload_extra_artifact)
        if args.archive_file is not None and args.target_dir is not None:
            raise PartitionArchiveError("--archive-file and --target-dir are mutually exclusive")
        if args.archive_file is None and args.target_dir is None:
            raise PartitionArchiveError("either --archive-file or --target-dir is required")
        if args.archive_ext is not None:
            archive_ext = args.archive_ext
        elif args.archive_file is not None and args.archive_file.suffix == ".tar":
            archive_ext = ".tar"
        else:
            archive_ext = ".tar.zst"

        if args.shard_plan is not None and args.macos_weighted:
            raise PartitionArchiveError("--shard-plan and --macos-weighted are mutually exclusive")
        if args.shard_plan is not None:
            slices = load_slices_from_plan(
                args.shard_plan, args.archive_prefix, extra_shard_bins, archive_ext=archive_ext
            )
        elif args.macos_weighted:
            if args.test_list_json is None:
                raise PartitionArchiveError("--macos-weighted requires --test-list-json")
            slices = build_macos_weighted_slices(
                test_list_json=args.test_list_json, weights_file=args.weights_file,
                shard_count=args.shard_count, runner_concurrency=args.runner_concurrency,
                base_config=args.base_config, archive_prefix=args.archive_prefix,
                extra_shard_bins=extra_shard_bins, archive_ext=archive_ext,
                ignore_manifest_shard_overhead=args.ignore_manifest_shard_overhead,
            )
        else:
            raise PartitionArchiveError("either --shard-plan or --macos-weighted is required")

        if args.target_dir is not None:
            cargo_meta = args.cargo_metadata or (args.target_dir / "nextest" / "cargo-metadata.json")
            bins_meta = args.binaries_metadata or (args.target_dir / "nextest" / "binaries-metadata.json")
            source_label = str(args.target_dir.name)
            manifest = partition_from_target(
                target_dir=args.target_dir, cargo_metadata_path=cargo_meta,
                binaries_metadata_path=bins_meta, slices=slices, output_dir=args.output_dir,
                repo_root=args.repo_root.resolve(), zstd_level=zstd_level,
                manifest_output=args.manifest_output,
            )
        else:
            assert args.archive_file is not None
            source_label = args.archive_file.name
            manifest = partition_archive(
                archive_file=args.archive_file, slices=slices, output_dir=args.output_dir,
                repo_root=args.repo_root.resolve(), zstd_level=zstd_level,
                manifest_output=args.manifest_output,
            )
        if args.upload_manifest_output is not None:
            write_upload_manifest(
                upload_manifest_path=args.upload_manifest_output,
                archive_prefix=args.archive_prefix,
                output_dir=args.output_dir,
                slices=slices,
                helper_name=args.upload_helper_name,
                helper_paths=args.upload_helper_path,
                extra_artifacts=upload_extra_artifacts,
            )
    except PartitionArchiveError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    base_mib = int(manifest["base_size_bytes"]) / (1024 * 1024)
    shards_info = manifest["shards"]
    assert isinstance(shards_info, dict)
    summary_parts = [
        (
            f"shard {sid}={info['size_bytes'] / (1024 * 1024):.1f}MiB "
            f"({len(info['binary_ids'])} test bins, {len(info['packaged_bins'])} aux bins, "
            f"{info['dropped_file_count']} dropped files)"
        )
        for sid, info in sorted(shards_info.items())
    ]
    print(f"Partitioned {source_label} ({base_mib:.1f}MiB, zstd-{zstd_level}) -> " + ", ".join(summary_parts))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
