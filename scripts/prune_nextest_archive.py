#!/usr/bin/env python3
"""Prune unreferenced non-test binaries from a cargo-nextest .tar.zst archive.

Removes only allowlisted non-test binaries that have zero CARGO_BIN_EXE_* /
NEXTEST_BIN_EXE_* references in `crates/`, updates
`target/nextest/binaries-metadata.json` non-test entries accordingly, and
recompresses with multi-threaded `zstd -T0 -6`.

Test binaries (including `#[cfg(test)]` harnesses for binary targets) and all
test-referenced `CARGO_BIN_EXE_*` binaries are never removed.
"""

from __future__ import annotations

import argparse
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path
from typing import Any, BinaryIO, Iterable

DEFAULT_PRUNE_BINARIES: tuple[str, ...] = (
    "pqvcs-bench-compare",
    "pqvcs-m8-production-adapter",
    "pqvcs-m8-production-service",
)

BINARIES_METADATA_MEMBER = "target/nextest/binaries-metadata.json"

_BIN_EXE_PATTERN = re.compile(r"\b(?:CARGO|NEXTEST)_BIN_EXE_([A-Za-z0-9_-]+)\b")


def normalize_tar_path(name: str) -> str:
    """Normalize a tar member path for comparison."""
    normalized = name.replace("\\", "/")
    while normalized.startswith("./"):
        normalized = normalized[2:]
    return normalized.lstrip("/")


def find_referenced_binaries(repo_root: Path) -> set[str]:
    """Scan `crates/**/*.rs` for literal CARGO_BIN_EXE_* and NEXTEST_BIN_EXE_* names."""
    crates_dir = repo_root / "crates"
    if not crates_dir.is_dir():
        return set()
    referenced: set[str] = set()
    for dirpath, _, filenames in os.walk(crates_dir):
        for filename in filenames:
            if not filename.endswith(".rs"):
                continue
            rs_path = os.path.join(dirpath, filename)
            try:
                with open(rs_path, "rb") as handle:
                    raw = handle.read()
            except OSError:
                continue
            if b"_BIN_EXE_" not in raw:
                continue
            text = raw.decode("utf-8", errors="replace")
            for match in _BIN_EXE_PATTERN.finditer(text):
                referenced.add(match.group(1))
    return referenced


def select_prune_targets(
    allowlist: Iterable[str],
    repo_root: Path | None,
    referenced: set[str] | None = None,
) -> tuple[set[str], set[str]]:
    """Return `(to_prune, kept_due_to_references)` from `allowlist`.

    If a future test adds a `CARGO_BIN_EXE_*` or `NEXTEST_BIN_EXE_*` reference
    to an allowlisted binary, drop it from the prune set so tests never fail
    with a missing executable.
    """
    candidates = set(allowlist)
    if referenced is None:
        if repo_root is None:
            return candidates, set()
        referenced = find_referenced_binaries(repo_root)
    referenced_norm = {name.replace("-", "_") for name in referenced}
    kept: set[str] = set()
    for name in candidates:
        if name in referenced or name.replace("-", "_") in referenced_norm:
            kept.add(name)
    return candidates - kept, kept


def prune_binaries_metadata(
    metadata: dict[str, Any],
    prune_names: set[str],
) -> tuple[dict[str, Any], set[str], list[str]]:
    """Remove `prune_names` from `rust-build-meta.non-test-binaries`.

    Never modifies `rust-binaries` (test harnesses). Returns
    `(updated_metadata, tar_paths_to_remove, removed_binary_names)`.
    """
    updated = json.loads(json.dumps(metadata))
    build_meta = updated.get("rust-build-meta")
    if not isinstance(build_meta, dict):
        return updated, set(), []
    non_test = build_meta.get("non-test-binaries")
    if not isinstance(non_test, dict):
        return updated, set(), []

    tar_paths_to_remove: set[str] = set()
    removed_names: list[str] = []

    for pkg_id in list(non_test.keys()):
        entries = non_test.get(pkg_id)
        if not isinstance(entries, list):
            continue
        kept_entries = []
        for entry in entries:
            name = entry.get("name") if isinstance(entry, dict) else None
            rel_path = entry.get("path") if isinstance(entry, dict) else None
            if isinstance(name, str) and name in prune_names:
                removed_names.append(name)
                if isinstance(rel_path, str) and rel_path:
                    tar_paths_to_remove.add(
                        normalize_tar_path(f"target/{rel_path}")
                    )
            else:
                kept_entries.append(entry)
        if kept_entries:
            non_test[pkg_id] = kept_entries
        else:
            del non_test[pkg_id]

    return updated, tar_paths_to_remove, sorted(removed_names)


def _read_metadata_from_stream(src_stream: BinaryIO) -> dict[str, Any]:
    with tarfile.open(fileobj=src_stream, mode="r|") as tar:
        for member in tar:
            if normalize_tar_path(member.name) == BINARIES_METADATA_MEMBER:
                extracted = tar.extractfile(member)
                if extracted is None:
                    raise ValueError(
                        f"{BINARIES_METADATA_MEMBER} is not a regular file"
                    )
                return json.loads(extracted.read().decode("utf-8"))
    raise ValueError(f"{BINARIES_METADATA_MEMBER} not found in archive")


def _rewrite_tar_stream(
    src_stream: BinaryIO,
    dst_stream: BinaryIO,
    updated_metadata_bytes: bytes,
    tar_paths_to_remove: set[str],
) -> list[str]:
    removed_members: list[str] = []
    with (
        tarfile.open(fileobj=src_stream, mode="r|") as src_tar,
        tarfile.open(fileobj=dst_stream, mode="w|") as dst_tar,
    ):
        for member in src_tar:
            norm = normalize_tar_path(member.name)
            if norm in tar_paths_to_remove:
                removed_members.append(norm)
                continue
            if norm == BINARIES_METADATA_MEMBER:
                new_info = tarfile.TarInfo(name=member.name)
                new_info.size = len(updated_metadata_bytes)
                new_info.mtime = member.mtime
                new_info.mode = member.mode
                new_info.uid = member.uid
                new_info.gid = member.gid
                new_info.uname = member.uname
                new_info.gname = member.gname
                dst_tar.addfile(new_info, io.BytesIO(updated_metadata_bytes))
                continue
            if member.isfile():
                fileobj = src_tar.extractfile(member)
                dst_tar.addfile(member, fileobj)
            else:
                dst_tar.addfile(member)
    return sorted(removed_members)


def prune_tar_file(
    src_path: Path,
    dst_path: Path,
    prune_names: set[str],
) -> tuple[list[str], list[str]]:
    """Prune an uncompressed tar archive and return `(removed_names, removed_members)`."""
    with src_path.open("rb") as f:
        metadata = _read_metadata_from_stream(f)
    updated_meta, tar_paths_to_remove, removed_names = prune_binaries_metadata(
        metadata, prune_names
    )
    updated_bytes = (json.dumps(updated_meta, indent=2) + "\n").encode("utf-8")
    with src_path.open("rb") as src_f, dst_path.open("wb") as dst_f:
        removed_members = _rewrite_tar_stream(
            src_f, dst_f, updated_bytes, tar_paths_to_remove
        )
    return removed_names, removed_members


def _run_zstd_decompress(archive_path: Path) -> subprocess.Popen[bytes]:
    return subprocess.Popen(
        ["zstd", "-d", "-c", str(archive_path)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )


def _finish_process(proc: subprocess.Popen[bytes], label: str) -> None:
    if proc.stdout is not None:
        proc.stdout.close()
    stderr_bytes = proc.stderr.read() if proc.stderr is not None else b""
    if proc.stderr is not None:
        proc.stderr.close()
    rc = proc.wait()
    if rc != 0:
        detail = stderr_bytes.decode("utf-8", errors="replace").strip()
        raise RuntimeError(f"{label} failed with exit code {rc}: {detail}")


def prune_zstd_archive(
    archive_path: Path,
    prune_names: set[str],
    zstd_level: int = 6,
) -> tuple[list[str], list[str]]:
    """Prune a `.tar.zst` archive in place using multi-threaded `zstd -T0 -<level>`."""
    if shutil.which("zstd") is None:
        raise RuntimeError("zstd CLI is required to prune .tar.zst archives")

    # Pass 1: read binaries-metadata.json from the tar stream.
    decomp1 = _run_zstd_decompress(archive_path)
    assert decomp1.stdout is not None
    try:
        metadata = _read_metadata_from_stream(decomp1.stdout)
    finally:
        # Stop early once metadata is read; ignore broken-pipe exit from zstd
        # if we didn't consume the entire stream.
        decomp1.stdout.close()
        if decomp1.stderr is not None:
            decomp1.stderr.close()
        decomp1.wait()

    updated_meta, tar_paths_to_remove, removed_names = prune_binaries_metadata(
        metadata, prune_names
    )
    updated_bytes = (json.dumps(updated_meta, indent=2) + "\n").encode("utf-8")

    # Pass 2: stream-filter tar members directly into multi-threaded zstd.
    fd, tmp_name = tempfile.mkstemp(
        prefix=f".{archive_path.name}.",
        suffix=".tmp",
        dir=str(archive_path.parent),
    )
    os.close(fd)
    tmp_path = Path(tmp_name)
    try:
        decomp2 = _run_zstd_decompress(archive_path)
        comp = subprocess.Popen(
            ["zstd", "-T0", f"-{zstd_level}", "-f", "-q", "-o", str(tmp_path)],
            stdin=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        assert decomp2.stdout is not None
        assert comp.stdin is not None
        try:
            removed_members = _rewrite_tar_stream(
                decomp2.stdout, comp.stdin, updated_bytes, tar_paths_to_remove
            )
        finally:
            comp.stdin.close()
        _finish_process(decomp2, "zstd decompress")
        _finish_process(comp, "zstd compress")
        os.replace(tmp_path, archive_path)
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise

    return removed_names, removed_members


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "Prune unreferenced non-test binaries from a cargo-nextest archive "
            "and recompress with multi-threaded zstd."
        )
    )
    parser.add_argument(
        "--archive",
        required=True,
        type=Path,
        help="Path to the nextest .tar.zst archive to prune in place.",
    )
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=Path(__file__).resolve().parent.parent,
        help="Repository root used to verify CARGO_BIN_EXE_* / NEXTEST_BIN_EXE_* references.",
    )
    parser.add_argument(
        "--zstd-level",
        type=int,
        default=6,
        help="zstd compression level for the rewritten archive (default: 6).",
    )
    parser.add_argument(
        "--prune",
        action="append",
        dest="prune_binaries",
        help="Override non-test binary name(s) to prune (repeatable).",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    allowlist = (
        tuple(args.prune_binaries)
        if args.prune_binaries
        else DEFAULT_PRUNE_BINARIES
    )
    prune_names, kept_due_to_refs = select_prune_targets(
        allowlist, args.repo_root
    )
    if kept_due_to_refs:
        print(
            "prune_nextest_archive: keeping test-referenced binaries: "
            + ", ".join(sorted(kept_due_to_refs)),
            file=sys.stderr,
        )

    before_size = args.archive.stat().st_size
    removed_names, removed_members = prune_zstd_archive(
        args.archive, prune_names, zstd_level=args.zstd_level
    )
    after_size = args.archive.stat().st_size
    print(
        f"pruned {len(removed_members)} archive binaries "
        f"({', '.join(removed_names) if removed_names else 'none'}); "
        f"size {before_size} -> {after_size} bytes"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
