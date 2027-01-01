#!/usr/bin/env python3
"""Low-level archive extraction, hardlink staging, and native tar|zstd compression helpers."""

from __future__ import annotations

import os
import shutil
import subprocess
import tarfile
import tempfile
from collections.abc import Sequence
from pathlib import Path

BINARIES_METADATA_REL = "target/nextest/binaries-metadata.json"
CARGO_METADATA_REL = "target/nextest/cargo-metadata.json"


class PartitionArchiveError(RuntimeError):
    """Raised when archive extraction, filtering, compression, or verification fails."""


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


def compute_worker_thread_budget(slice_count: int, cpu_count: int | None = None) -> tuple[int, int]:
    """Return `(max_workers, threads_per_worker)` with `max_workers * threads_per_worker <= cpus`."""
    cpus = max(1, cpu_count if cpu_count is not None else (os.cpu_count() or 4))
    max_workers = max(1, min(max(1, slice_count), cpus))
    threads_per_worker = max(1, cpus // max_workers)
    return max_workers, threads_per_worker


def companion_paths(rel_path: str) -> list[str]:
    companions = [rel_path]
    if rel_path.endswith(".exe"):
        companions.append(rel_path[:-4] + ".pdb")
    else:
        companions.append(rel_path + ".pdb")
        companions.append(rel_path + ".dSYM")
    return companions


def resolve_source_path(source_root: Path, rel: str, *, is_target_dir: bool) -> Path:
    if is_target_dir:
        trimmed = rel[len("target/"):] if rel.startswith("target/") else rel
        return source_root / trimmed
    return source_root / rel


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


def _make_stage_dir(preferred_parent: Path | None) -> tempfile.TemporaryDirectory[str]:
    if preferred_parent is not None:
        try:
            return tempfile.TemporaryDirectory(prefix=".ord-shard-stage-", dir=str(preferred_parent))
        except OSError:
            pass
    return tempfile.TemporaryDirectory(prefix="ord-shard-stage-")


def _stage_entry(src: Path, dest: Path) -> None:
    """Stage a file, symlink, or directory (e.g., `.dSYM` bundle) using hardlinks with copy fallback."""
    if src.is_symlink():
        dest.parent.mkdir(parents=True, exist_ok=True)
        os.symlink(os.readlink(src), dest)
        return
    if src.is_dir():
        dest.mkdir(parents=True, exist_ok=True)
        for root, dirs, files in os.walk(src):
            dirs.sort()
            files.sort()
            root_path = Path(root)
            rel_dir = root_path.relative_to(src)
            for dname in dirs:
                dsrc = root_path / dname
                ddest = dest / rel_dir / dname
                if dsrc.is_symlink():
                    ddest.parent.mkdir(parents=True, exist_ok=True)
                    os.symlink(os.readlink(dsrc), ddest)
                else:
                    ddest.mkdir(parents=True, exist_ok=True)
            for fname in files:
                _stage_entry(root_path / fname, dest / rel_dir / fname)
        return
    dest.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.link(src, dest)
    except OSError:
        shutil.copy2(src, dest)


def _check_required_drops(
    output_path: Path, dropped_paths: set[str], dropped_count: int, require_drops: bool
) -> None:
    if require_drops and dropped_count == 0:
        raise PartitionArchiveError(
            f"expected to drop test binaries from {output_path.name} "
            f"({len(dropped_paths)} candidate path(s)), but skipped 0 files"
        )


def _compress_staged_dir(
    stage_dir: Path,
    tmp_path: Path,
    output_path: Path,
    *,
    zstd_level: int,
    zstd_threads: int,
    zstd_bin: str | None = None,
) -> None:
    """Archive `stage_dir` into `tmp_path` using native `tar` and bounded `zstd` threads."""
    top_entries = sorted(p.name for p in stage_dir.iterdir())
    if not top_entries:
        raise PartitionArchiveError(f"staged archive directory is empty for {output_path.name}")
    tar_bin = shutil.which("tar")
    if output_path.suffix == ".tar":
        if tar_bin:
            res = subprocess.run(
                [tar_bin, "-cf", str(tmp_path), "-C", str(stage_dir), *top_entries],
                capture_output=True, text=True, check=False,
            )
            if res.returncode != 0:
                raise PartitionArchiveError(
                    f"tar archiving failed (exit {res.returncode}) for {output_path}: {res.stderr.strip()}"
                )
            return
        with tarfile.open(tmp_path, mode="w:") as tf:
            for name in top_entries:
                tf.add(stage_dir / name, arcname=name)
        return

    zstd_cmd = zstd_bin if zstd_bin is not None else find_zstd_binary()
    threads = max(1, zstd_threads)
    if zstd_cmd and tar_bin:
        tar_proc = subprocess.Popen(
            [tar_bin, "-cf", "-", "-C", str(stage_dir), *top_entries],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        assert tar_proc.stdout is not None and tar_proc.stderr is not None
        zstd_proc = subprocess.Popen(
            [zstd_cmd, f"-{zstd_level}", f"-T{threads}", "-q", "-f", "-o", str(tmp_path)],
            stdin=tar_proc.stdout, stderr=subprocess.PIPE,
        )
        tar_proc.stdout.close()
        assert zstd_proc.stderr is not None
        _, zstd_err = zstd_proc.communicate()
        tar_err = tar_proc.stderr.read()
        tar_proc.stderr.close()
        tar_rc = tar_proc.wait()
        if tar_rc != 0:
            raise PartitionArchiveError(
                f"tar streaming failed (exit {tar_rc}) for {output_path}: "
                f"{tar_err.decode('utf-8', errors='replace').strip()}"
            )
        if zstd_proc.returncode != 0:
            raise PartitionArchiveError(
                f"zstd compression failed (exit {zstd_proc.returncode}) for {output_path}: "
                f"{zstd_err.decode('utf-8', errors='replace').strip()}"
            )
        return
    if zstd_cmd:
        proc = subprocess.Popen(
            [zstd_cmd, f"-{zstd_level}", f"-T{threads}", "-q", "-f", "-o", str(tmp_path)],
            stdin=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        assert proc.stdin is not None and proc.stderr is not None
        try:
            with tarfile.open(fileobj=proc.stdin, mode="w|") as tf:
                for name in top_entries:
                    tf.add(stage_dir / name, arcname=name)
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
        return
    if tar_bin:
        res = subprocess.run(
            [tar_bin, "--zstd", "-cf", str(tmp_path), "-C", str(stage_dir), *top_entries],
            capture_output=True, text=True, check=False,
        )
        if res.returncode != 0:
            raise PartitionArchiveError(
                f"tar --zstd failed (exit {res.returncode}) for {output_path}: {res.stderr.strip()}"
            )
        return
    raise PartitionArchiveError("neither `zstd` nor `tar` is available to compress archive")


def write_filtered_archive(
    *,
    unpacked_dir: Path,
    output_path: Path,
    dropped_paths: set[str],
    filtered_metadata_bytes: bytes,
    zstd_level: int,
    zstd_threads: int = 1,
    zstd_bin: str | None = None,
    require_drops: bool = False,
) -> tuple[int, int]:
    """Write a filtered `.tar.zst` (or `.tar`) archive from an extracted archive directory."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = output_path.with_name(f".{output_path.name}.tmp.{os.getpid()}")
    dropped_count = 0
    try:
        with _make_stage_dir(unpacked_dir.parent) as stage_raw:
            stage_dir = Path(stage_raw)
            wrote_metadata = False
            for root, dirs, files in os.walk(unpacked_dir):
                dirs.sort()
                files.sort()
                root_path = Path(root)
                kept_dirs: list[str] = []
                for dname in dirs:
                    full_dir = root_path / dname
                    rel = full_dir.relative_to(unpacked_dir).as_posix()
                    if rel in dropped_paths:
                        dropped_count += 1
                        continue
                    if full_dir.is_symlink():
                        _stage_entry(full_dir, stage_dir / rel)
                    else:
                        kept_dirs.append(dname)
                dirs[:] = kept_dirs
                for fname in files:
                    full_path = root_path / fname
                    rel = full_path.relative_to(unpacked_dir).as_posix()
                    if rel == BINARIES_METADATA_REL:
                        dest = stage_dir / rel
                        dest.parent.mkdir(parents=True, exist_ok=True)
                        dest.write_bytes(filtered_metadata_bytes)
                        wrote_metadata = True
                        continue
                    if rel in dropped_paths:
                        dropped_count += 1
                        continue
                    _stage_entry(full_path, stage_dir / rel)
            if not wrote_metadata:
                meta_dest = stage_dir / BINARIES_METADATA_REL
                meta_dest.parent.mkdir(parents=True, exist_ok=True)
                meta_dest.write_bytes(filtered_metadata_bytes)
            _check_required_drops(output_path, dropped_paths, dropped_count, require_drops)
            _compress_staged_dir(
                stage_dir, tmp_path, output_path,
                zstd_level=zstd_level, zstd_threads=zstd_threads, zstd_bin=zstd_bin,
            )
        os.replace(tmp_path, output_path)
        return output_path.stat().st_size, dropped_count
    finally:
        if tmp_path.exists():
            tmp_path.unlink(missing_ok=True)


def write_target_slice_archive(
    *,
    target_dir: Path,
    cargo_metadata_path: Path,
    output_path: Path,
    kept_paths: Sequence[str],
    dropped_paths: set[str],
    filtered_metadata_bytes: bytes,
    zstd_level: int,
    zstd_threads: int = 1,
    zstd_bin: str | None = None,
    require_drops: bool = False,
) -> tuple[int, int]:
    """Stage kept binaries and metadata directly from `target_dir` and write a shard archive."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = output_path.with_name(f".{output_path.name}.tmp.{os.getpid()}")
    dropped_count = sum(
        1 for rel in dropped_paths if resolve_source_path(target_dir, rel, is_target_dir=True).exists()
    )
    try:
        _check_required_drops(output_path, dropped_paths, dropped_count, require_drops)
        with _make_stage_dir(target_dir) as stage_raw:
            stage_dir = Path(stage_raw)
            _stage_entry(cargo_metadata_path, stage_dir / CARGO_METADATA_REL)
            meta_dest = stage_dir / BINARIES_METADATA_REL
            meta_dest.parent.mkdir(parents=True, exist_ok=True)
            meta_dest.write_bytes(filtered_metadata_bytes)
            staged: set[str] = set()
            for rel in sorted(set(kept_paths)):
                for cand in companion_paths(rel):
                    if cand in staged:
                        continue
                    src = resolve_source_path(target_dir, cand, is_target_dir=True)
                    if src.exists() or src.is_symlink():
                        _stage_entry(src, stage_dir / cand)
                        staged.add(cand)
            _compress_staged_dir(
                stage_dir, tmp_path, output_path,
                zstd_level=zstd_level, zstd_threads=zstd_threads, zstd_bin=zstd_bin,
            )
        os.replace(tmp_path, output_path)
        return output_path.stat().st_size, dropped_count
    finally:
        if tmp_path.exists():
            tmp_path.unlink(missing_ok=True)
