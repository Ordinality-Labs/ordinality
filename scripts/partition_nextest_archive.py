#!/usr/bin/env python3
"""Partition a monolithic cargo-nextest `.tar.zst` archive into per-shard archives.

Extracts a monolithic nextest archive once, filters `binaries-metadata.json` and
archive binary payloads per shard (and optional lane archives such as E5 and
ProductionRefusals), writes shard-scoped `.tar.zst` archives in parallel using
fast zstd compression, and verifies every shard's required allowlisted binaries
fail-closed via `scripts/check-archive-bin-allowlist.py`.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import copy
import io
import json
import os
import posixpath
import shutil
import subprocess
import sys
import tarfile
import tempfile
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ALLOWLIST_SCRIPT_REL = Path("scripts") / "check-archive-bin-allowlist.py"
DEFAULT_ZSTD_LEVEL = 1
BINARIES_METADATA_REL = "target/nextest/binaries-metadata.json"


class PartitionArchiveError(RuntimeError):
    """Raised when archive extraction, filtering, compression, or verification fails."""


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


def find_zstd_binary() -> str | None:
    found = shutil.which("zstd")
    if found:
        return found
    candidates = [
        Path("/opt/homebrew/bin/zstd"),
        Path("/usr/local/bin/zstd"),
        Path("/usr/bin/zstd"),
        Path(r"C:\Program Files\Git\usr\bin\zstd.exe"),
        Path(r"C:\msys64\usr\bin\zstd.exe"),
    ]
    for candidate in candidates:
        if candidate.is_file():
            return str(candidate)
    return None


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


def extract_archive(archive_path: Path, extract_dir: Path, *, zstd_bin: str | None = None) -> None:
    """Extract a `.tar.zst` (or uncompressed `.tar`) archive into `extract_dir`."""
    if not archive_path.is_file():
        raise PartitionArchiveError(f"base nextest archive not found: {archive_path}")
    extract_dir.mkdir(parents=True, exist_ok=True)

    if archive_path.suffix == ".tar":
        with tarfile.open(archive_path, mode="r:") as tf:
            tf.extractall(extract_dir, filter="data")
        return

    zstd_cmd = zstd_bin if zstd_bin is not None else find_zstd_binary()
    if zstd_cmd:
        proc = subprocess.Popen(
            [zstd_cmd, "-dc", str(archive_path)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        assert proc.stdout is not None
        assert proc.stderr is not None
        try:
            with tarfile.open(fileobj=proc.stdout, mode="r|") as tf:
                tf.extractall(extract_dir, filter="data")
        finally:
            proc.stdout.close()
            stderr_bytes = proc.stderr.read()
            proc.stderr.close()
            rc = proc.wait()
        if rc != 0:
            raise PartitionArchiveError(
                f"zstd decompression failed (exit {rc}) for {archive_path}: "
                f"{stderr_bytes.decode('utf-8', errors='replace').strip()}"
            )
        return

    tar_bin = shutil.which("tar")
    if not tar_bin:
        raise PartitionArchiveError("neither `zstd` nor `tar` is available to extract archive")
    res = subprocess.run(
        [tar_bin, "-xf", str(archive_path), "-C", str(extract_dir)],
        capture_output=True,
        text=True,
        check=False,
    )
    if res.returncode != 0:
        raise PartitionArchiveError(
            f"tar extraction failed (exit {res.returncode}) for {archive_path}: {res.stderr.strip()}"
        )


def _write_tar_stream(
    tf: tarfile.TarFile,
    unpacked_dir: Path,
    dropped_paths: set[str],
    filtered_metadata_bytes: bytes,
) -> int:
    """Stream all non-dropped files from `unpacked_dir` into `tf` and return dropped file count."""
    all_entries: list[tuple[str, Path]] = []
    for root, dirs, files in os.walk(unpacked_dir):
        dirs.sort()
        files.sort()
        root_path = Path(root)
        for name in files:
            full_path = root_path / name
            rel = full_path.relative_to(unpacked_dir).as_posix()
            all_entries.append((rel, full_path))
        for name in dirs:
            full_path = root_path / name
            if full_path.is_symlink():
                rel = full_path.relative_to(unpacked_dir).as_posix()
                all_entries.append((rel, full_path))

    all_entries.sort(key=lambda item: item[0])
    wrote_metadata = False
    dropped_count = 0
    for rel, full_path in all_entries:
        if rel == BINARIES_METADATA_REL:
            info = tarfile.TarInfo(name=rel)
            info.size = len(filtered_metadata_bytes)
            info.mode = 0o644
            tf.addfile(info, io.BytesIO(filtered_metadata_bytes))
            wrote_metadata = True
            continue
        if rel in dropped_paths:
            dropped_count += 1
            continue
        tf.add(full_path, arcname=rel, recursive=False)

    if not wrote_metadata:
        info = tarfile.TarInfo(name=BINARIES_METADATA_REL)
        info.size = len(filtered_metadata_bytes)
        info.mode = 0o644
        tf.addfile(info, io.BytesIO(filtered_metadata_bytes))
    return dropped_count


def _check_required_drops(
    output_path: Path, dropped_paths: set[str], dropped_count: int, require_drops: bool
) -> None:
    if require_drops and dropped_count == 0:
        raise PartitionArchiveError(
            f"expected to drop test binaries from {output_path.name} "
            f"({len(dropped_paths)} candidate path(s)), but skipped 0 files"
        )


def write_filtered_archive(
    *,
    unpacked_dir: Path,
    output_path: Path,
    dropped_paths: set[str],
    filtered_metadata_bytes: bytes,
    zstd_level: int,
    zstd_bin: str | None = None,
    require_drops: bool = False,
) -> tuple[int, int]:
    """Write a filtered `.tar.zst` (or `.tar`) archive and return `(size_bytes, dropped_file_count)`."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = output_path.with_name(f".{output_path.name}.tmp.{os.getpid()}")

    try:
        if output_path.suffix == ".tar":
            with tarfile.open(tmp_path, mode="w:") as tf:
                dropped_count = _write_tar_stream(tf, unpacked_dir, dropped_paths, filtered_metadata_bytes)
            _check_required_drops(output_path, dropped_paths, dropped_count, require_drops)
            os.replace(tmp_path, output_path)
            return output_path.stat().st_size, dropped_count

        zstd_cmd = zstd_bin if zstd_bin is not None else find_zstd_binary()
        if zstd_cmd:
            proc = subprocess.Popen(
                [zstd_cmd, f"-{zstd_level}", "-T0", "-q", "-f", "-o", str(tmp_path)],
                stdin=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            assert proc.stdin is not None
            assert proc.stderr is not None
            try:
                with tarfile.open(fileobj=proc.stdin, mode="w|") as tf:
                    dropped_count = _write_tar_stream(tf, unpacked_dir, dropped_paths, filtered_metadata_bytes)
            finally:
                proc.stdin.close()
                stderr_bytes = proc.stderr.read()
                proc.stderr.close()
                rc = proc.wait()
            if rc != 0:
                raise PartitionArchiveError(
                    f"zstd compression failed (exit {rc}) for {output_path}: "
                    f"{stderr_bytes.decode('utf-8', errors='replace').strip()}"
                )
            _check_required_drops(output_path, dropped_paths, dropped_count, require_drops)
            os.replace(tmp_path, output_path)
            return output_path.stat().st_size, dropped_count

        tar_bin = shutil.which("tar")
        if not tar_bin:
            raise PartitionArchiveError("neither `zstd` nor `tar` is available to compress archive")
        dropped_count = 0
        with tempfile.TemporaryDirectory(prefix="ord-shard-stage-") as stage_raw:
            stage_dir = Path(stage_raw)
            for root, dirs, files in os.walk(unpacked_dir):
                dirs.sort()
                files.sort()
                root_path = Path(root)
                for name in files:
                    full_path = root_path / name
                    rel = full_path.relative_to(unpacked_dir).as_posix()
                    if rel in dropped_paths:
                        dropped_count += 1
                        continue
                    dest = stage_dir / rel
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    if rel == BINARIES_METADATA_REL:
                        dest.write_bytes(filtered_metadata_bytes)
                    else:
                        try:
                            os.link(full_path, dest)
                        except OSError:
                            shutil.copy2(full_path, dest)
            _check_required_drops(output_path, dropped_paths, dropped_count, require_drops)
            res = subprocess.run(
                [tar_bin, "--zstd", "-cf", str(tmp_path), "-C", str(stage_dir), "."],
                capture_output=True,
                text=True,
                check=False,
            )
            if res.returncode != 0:
                raise PartitionArchiveError(
                    f"tar --zstd failed (exit {res.returncode}) for {output_path}: {res.stderr.strip()}"
                )
        os.replace(tmp_path, output_path)
        return output_path.stat().st_size, dropped_count
    finally:
        if tmp_path.exists():
            tmp_path.unlink(missing_ok=True)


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


def _companion_paths(rel_path: str) -> list[str]:
    companions = [rel_path]
    if rel_path.endswith(".exe"):
        companions.append(rel_path[:-4] + ".pdb")
    else:
        companions.append(rel_path + ".pdb")
        companions.append(rel_path + ".dSYM")
    return companions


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
        test_bin_paths, non_test_paths = _index_archive_binaries(orig_metadata)

        all_test_paths = set(test_bin_paths.values())
        all_non_test_paths = {p for paths in non_test_paths.values() for p in paths}

        prepared: list[tuple[ArchiveSliceSpec, Path, set[str], bytes, list[str], bool]] = []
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

            missing_non_test = sorted(b for b in required_bins if b not in non_test_paths)
            if missing_non_test:
                raise PartitionArchiveError(
                    f"{sl.section}[{sl.entry_id}] requires allowlisted binaries absent from archive: "
                    f"{', '.join(missing_non_test)}"
                )

            kept_paths: set[str] = set()
            for bid in sorted(kept_binary_ids):
                rel = test_bin_paths[bid]
                if not (unpacked_dir / rel).is_file():
                    raise PartitionArchiveError(
                        f"{sl.section}[{sl.entry_id}] kept test binary `{bid}` missing on disk at {rel}"
                    )
                kept_paths.add(rel)
            for bin_name in required_bins:
                for rel in non_test_paths[bin_name]:
                    if not (unpacked_dir / rel).is_file():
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
                section=sl.section,
                entry_id=sl.entry_id,
                output_filename=sl.output_filename,
                binary_ids=tuple(sorted(kept_binary_ids)),
                packages=tuple(resolved_pkgs),
                extra_bins=sl.extra_bins,
                packages_match=sl.packages_match,
            )
            prepared.append(
                (resolved_sl, out_path, dropped_paths, filtered_bytes, sorted(required_bins), require_drops)
            )

        max_workers = min(len(prepared), max(1, os.cpu_count() or 4))
        write_results: dict[tuple[str, str], tuple[int, int]] = {}
        with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as pool:
            future_map = {
                pool.submit(
                    write_filtered_archive,
                    unpacked_dir=unpacked_dir,
                    output_path=out_path,
                    dropped_paths=dropped_paths,
                    filtered_metadata_bytes=filtered_bytes,
                    zstd_level=zstd_level,
                    zstd_bin=zstd_bin,
                    require_drops=require_drops,
                ): (sl.section, sl.entry_id)
                for sl, out_path, dropped_paths, filtered_bytes, _, require_drops in prepared
            }
            for fut in concurrent.futures.as_completed(future_map):
                key = future_map[fut]
                write_results[key] = fut.result()

    manifest: dict[str, object] = {
        "schema_version": 1,
        "base_archive": archive_file.name,
        "base_size_bytes": base_size,
        "zstd_level": zstd_level,
        "shards": {},
        "extra_archives": {},
    }
    shards_out: dict[str, object] = manifest["shards"]  # type: ignore[assignment]
    extra_out: dict[str, object] = manifest["extra_archives"]  # type: ignore[assignment]

    for sl, out_path, _, _, packaged_bins, _ in prepared:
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


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Partition a monolithic nextest .tar.zst archive into per-shard archives."
    )
    parser.add_argument("--archive-file", type=Path, required=True, help="Path to monolithic nextest archive.")
    parser.add_argument("--output-dir", type=Path, required=True, help="Directory for output shard archives.")
    parser.add_argument("--archive-prefix", required=True, help="Prefix for shard archive filenames.")
    parser.add_argument("--zstd-level", default=None, help="Zstd compression level (default: ORD_NEXTEST_ZSTD_LEVEL or 1).")
    parser.add_argument("--repo-root", type=Path, default=ROOT, help="Repository root directory.")
    parser.add_argument("--manifest-output", type=Path, default=None, help="Optional output path for shard manifest JSON.")
    parser.add_argument("--shard-plan", type=Path, default=None, help="Path to precomputed shard plan JSON.")
    parser.add_argument("--macos-weighted", action="store_true", help="Compute macOS weighted shard plan directly.")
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
        archive_ext = ".tar" if args.archive_file.suffix == ".tar" else ".tar.zst"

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
                test_list_json=args.test_list_json,
                weights_file=args.weights_file,
                shard_count=args.shard_count,
                runner_concurrency=args.runner_concurrency,
                base_config=args.base_config,
                archive_prefix=args.archive_prefix,
                extra_shard_bins=extra_shard_bins,
                archive_ext=archive_ext,
            )
        else:
            raise PartitionArchiveError("either --shard-plan or --macos-weighted is required")

        manifest = partition_archive(
            archive_file=args.archive_file,
            slices=slices,
            output_dir=args.output_dir,
            repo_root=args.repo_root.resolve(),
            zstd_level=zstd_level,
            manifest_output=args.manifest_output,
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
    print(
        f"Partitioned {args.archive_file.name} ({base_mib:.1f}MiB, zstd-{zstd_level}) -> "
        + ", ".join(summary_parts)
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
