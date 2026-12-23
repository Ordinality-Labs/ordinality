#!/usr/bin/env python3
"""Run `rustfmt --check` in parallel across workspace `.rs` files.

Discovers workspace member packages and their Rust editions via
`cargo metadata --no-deps --format-version 1`, walks each member directory
(skipping `target/`), groups unique relative `.rs` paths by edition, balances
files into size-weighted LPT buckets across CPU cores, splits any bucket whose
command line would exceed 24,000 characters (for Windows CreateProcessW
headroom), and runs `rustfmt --edition <ed> --check --config skip_children=true`
concurrently.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import json
import os
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

DEFAULT_MAX_CMD_CHARS = 24_000


@dataclass(frozen=True)
class MemberPackage:
    name: str
    edition: str
    directory: Path


@dataclass(frozen=True)
class RustfmtJobResult:
    index: int
    command: list[str]
    returncode: int
    stdout: str
    stderr: str


def load_workspace_packages(
    workspace_dir: Path,
    metadata_path: Path | None = None,
) -> tuple[Path, list[MemberPackage]]:
    """Query Cargo metadata (or read a precomputed JSON file) for `[workspace].members`."""
    if metadata_path is not None:
        try:
            raw_metadata = metadata_path.read_text(encoding="utf-8")
        except FileNotFoundError:
            raise
        except (OSError, UnicodeDecodeError) as exc:
            raise RuntimeError(
                f"failed to read metadata file {metadata_path}: {exc}"
            ) from exc
    else:
        proc = subprocess.run(
            ["cargo", "metadata", "--no-deps", "--format-version", "1"],
            cwd=workspace_dir,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
        if proc.returncode != 0:
            if proc.stderr:
                sys.stderr.write(proc.stderr)
            raise RuntimeError(
                f"cargo metadata failed with exit code {proc.returncode}"
            )
        raw_metadata = proc.stdout

    try:
        metadata = json.loads(raw_metadata)
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"invalid cargo metadata JSON: {exc}") from exc

    if not isinstance(metadata, dict):
        raise RuntimeError("invalid cargo metadata JSON: root must be an object")

    raw_root = metadata.get("workspace_root")
    raw_members = metadata.get("workspace_members")
    raw_packages = metadata.get("packages")
    if (
        not isinstance(raw_root, str)
        or not raw_root
        or not isinstance(raw_members, list)
        or not isinstance(raw_packages, list)
    ):
        raise RuntimeError(
            "invalid cargo metadata JSON: missing required workspace_root, workspace_members, or packages"
        )

    workspace_root = Path(raw_root).resolve()
    member_ids = set(raw_members)

    members: list[MemberPackage] = []
    for pkg in raw_packages:
        if not isinstance(pkg, dict) or pkg.get("id") not in member_ids:
            continue
        manifest_path = Path(pkg["manifest_path"]).resolve()
        members.append(
            MemberPackage(
                name=str(pkg["name"]),
                edition=str(pkg["edition"]),
                directory=manifest_path.parent,
            )
        )
    return workspace_root, members


def _find_owning_member(
    resolved_file: Path,
    ordered_members: list[MemberPackage],
) -> MemberPackage | None:
    """Return the deepest workspace member containing `resolved_file`, if any."""
    for member in ordered_members:
        pkg_dir = member.directory.resolve()
        try:
            rel_to_member = resolved_file.relative_to(pkg_dir)
        except ValueError:
            continue
        if "target" in rel_to_member.parts:
            return None
        return member
    return None


def discover_rust_files(
    workspace_root: Path,
    members: list[MemberPackage],
    paths: list[str] | None = None,
) -> dict[str, list[tuple[str, int]]]:
    """Walk workspace member directories (or explicit paths) and collect unique `.rs` files by edition.

    Returns a mapping `{edition: [(rel_path_str, size_bytes), ...]}` where each
    relative path is relative to `workspace_root` using forward slashes.
    """
    resolved_root = workspace_root.resolve()
    # Visit deepest member directories first so nested members (if any) claim
    # their own files with their own edition before a parent package walk.
    ordered_members = sorted(
        members,
        key=lambda m: (-len(m.directory.resolve().parts), m.directory.as_posix()),
    )

    seen_paths: set[str] = set()
    files_by_edition: dict[str, list[tuple[str, int]]] = {}

    if paths:
        for raw in paths:
            candidate = Path(raw)
            if not candidate.is_absolute():
                candidate = resolved_root / candidate
            if not candidate.exists():
                raise FileNotFoundError(f"path not found: {raw}")

            if candidate.is_file():
                if candidate.suffix != ".rs":
                    continue
                resolved_file = candidate.resolve()
                member = _find_owning_member(resolved_file, ordered_members)
                if member is None:
                    continue
                try:
                    rel_path = resolved_file.relative_to(resolved_root).as_posix()
                except ValueError:
                    continue
                if rel_path in seen_paths:
                    continue
                seen_paths.add(rel_path)
                size_bytes = resolved_file.stat().st_size
                files_by_edition.setdefault(member.edition, []).append(
                    (rel_path, size_bytes)
                )
            elif candidate.is_dir():
                for dirpath, dirnames, filenames in os.walk(candidate):
                    dirnames[:] = sorted(d for d in dirnames if d != "target")
                    for filename in sorted(filenames):
                        if not filename.endswith(".rs"):
                            continue
                        resolved_file = (Path(dirpath) / filename).resolve()
                        member = _find_owning_member(resolved_file, ordered_members)
                        if member is None:
                            continue
                        try:
                            rel_path = resolved_file.relative_to(resolved_root).as_posix()
                        except ValueError:
                            continue
                        if rel_path in seen_paths:
                            continue
                        seen_paths.add(rel_path)
                        size_bytes = resolved_file.stat().st_size
                        files_by_edition.setdefault(member.edition, []).append(
                            (rel_path, size_bytes)
                        )
    else:
        for member in ordered_members:
            pkg_dir = member.directory.resolve()
            if not pkg_dir.is_dir():
                continue
            for dirpath, dirnames, filenames in os.walk(pkg_dir):
                dirnames[:] = sorted(d for d in dirnames if d != "target")
                for filename in sorted(filenames):
                    if not filename.endswith(".rs"):
                        continue
                    full_path = Path(dirpath) / filename
                    rel_path = full_path.resolve().relative_to(resolved_root).as_posix()
                    if rel_path in seen_paths:
                        continue
                    seen_paths.add(rel_path)
                    size_bytes = full_path.stat().st_size
                    files_by_edition.setdefault(member.edition, []).append(
                        (rel_path, size_bytes)
                    )

    for edition in files_by_edition:
        files_by_edition[edition].sort(key=lambda item: item[0])

    return files_by_edition


def discover_workspace_rust_files(
    workspace_dir: Path,
    paths: list[str] | None = None,
    metadata_path: Path | None = None,
) -> tuple[Path, dict[str, list[tuple[str, int]]]]:
    """Load Cargo metadata and discover workspace `.rs` files grouped by edition."""
    workspace_root, members = load_workspace_packages(
        workspace_dir, metadata_path=metadata_path
    )
    files_by_edition = discover_rust_files(workspace_root, members, paths=paths)
    return workspace_root, files_by_edition


def balance_buckets(
    files_with_sizes: list[tuple[str, int]],
    bucket_count: int,
) -> list[list[str]]:
    """Assign files to size-balanced buckets using LPT (largest-first) scheduling."""
    if not files_with_sizes:
        return []
    num_buckets = max(1, min(bucket_count, len(files_with_sizes)))
    ordered = sorted(files_with_sizes, key=lambda item: (-item[1], item[0]))

    buckets: list[list[str]] = [[] for _ in range(num_buckets)]
    loads = [0] * num_buckets

    for rel_path, size_bytes in ordered:
        lightest_idx = min(range(num_buckets), key=lambda idx: (loads[idx], idx))
        buckets[lightest_idx].append(rel_path)
        loads[lightest_idx] += size_bytes

    return [bucket for bucket in buckets if bucket]


def _arg_cmd_len(arg: str) -> int:
    # Account for separating space and potential quoting on Windows.
    return len(arg) + 3


def estimate_command_length(cmd: list[str]) -> int:
    """Conservatively estimate command-line character length for a subprocess call."""
    return sum(_arg_cmd_len(arg) for arg in cmd)


def chunk_bucket(
    base_cmd: list[str],
    files: list[str],
    max_cmd_chars: int = DEFAULT_MAX_CMD_CHARS,
) -> list[list[str]]:
    """Split a bucket's file list so each command stays within `max_cmd_chars`."""
    if not files:
        return []
    base_len = estimate_command_length(base_cmd)
    chunks: list[list[str]] = []
    current_chunk: list[str] = []
    current_len = base_len

    for rel_path in files:
        arg_len = _arg_cmd_len(rel_path)
        if current_chunk and current_len + arg_len > max_cmd_chars:
            chunks.append(current_chunk)
            current_chunk = [rel_path]
            current_len = base_len + arg_len
        else:
            current_chunk.append(rel_path)
            current_len += arg_len

    if current_chunk:
        chunks.append(current_chunk)
    return chunks


def build_rustfmt_commands(
    files_by_edition: dict[str, list[tuple[str, int]]],
    workers: int,
    max_cmd_chars: int = DEFAULT_MAX_CMD_CHARS,
) -> list[list[str]]:
    """Build deterministic `rustfmt` commands across editions, LPT buckets, and chunks."""
    commands: list[list[str]] = []
    for edition in sorted(files_by_edition):
        base_cmd = [
            "rustfmt",
            "--edition",
            edition,
            "--check",
            "--config",
            "skip_children=true",
        ]
        buckets = balance_buckets(files_by_edition[edition], workers)
        for bucket in buckets:
            for chunk in chunk_bucket(base_cmd, bucket, max_cmd_chars=max_cmd_chars):
                commands.append(base_cmd + chunk)
    return commands


def _run_one_command(
    index: int,
    command: list[str],
    workspace_root: Path,
) -> RustfmtJobResult:
    proc = subprocess.run(
        command,
        cwd=workspace_root,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    return RustfmtJobResult(
        index=index,
        command=command,
        returncode=proc.returncode,
        stdout=proc.stdout,
        stderr=proc.stderr,
    )


def run_rustfmt_checks(
    workspace_root: Path,
    commands: list[list[str]],
    workers: int,
) -> int:
    """Execute all `rustfmt` commands concurrently and emit deterministic output."""
    if not commands:
        return 0

    max_workers = max(1, min(workers, len(commands)))
    results: list[RustfmtJobResult | None] = [None] * len(commands)

    with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as executor:
        futures = [
            executor.submit(_run_one_command, idx, cmd, workspace_root)
            for idx, cmd in enumerate(commands)
        ]
        # Wait for every active worker so no diffs or errors are dropped.
        for future in concurrent.futures.as_completed(futures):
            result = future.result()
            results[result.index] = result

    exit_code = 0
    for result in results:
        assert result is not None
        if result.stdout:
            sys.stdout.write(result.stdout)
        if result.stderr:
            sys.stderr.write(result.stderr)
        if result.returncode != 0 and exit_code == 0:
            exit_code = result.returncode

    sys.stdout.flush()
    sys.stderr.flush()
    return exit_code


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Run parallel rustfmt --check across workspace .rs files."
    )
    parser.add_argument(
        "--workspace-root",
        type=Path,
        default=Path.cwd(),
        help="Workspace directory to inspect with cargo metadata (default: cwd).",
    )
    parser.add_argument(
        "--metadata-path",
        type=Path,
        default=None,
        help="Optional precomputed cargo metadata JSON file (skips invoking cargo metadata).",
    )
    parser.add_argument(
        "--workers",
        type=int,
        default=os.cpu_count() or 1,
        help="Maximum parallel rustfmt worker processes (default: os.cpu_count()).",
    )
    parser.add_argument(
        "--max-cmd-chars",
        type=int,
        default=DEFAULT_MAX_CMD_CHARS,
        help=f"Maximum command-line length per rustfmt call (default: {DEFAULT_MAX_CMD_CHARS}).",
    )
    parser.add_argument(
        "paths",
        nargs="*",
        metavar="path",
        help="Optional .rs files or crate directories to check (default: all workspace members).",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    if args.workers < 1:
        sys.stderr.write("--workers must be >= 1\n")
        return 2
    if args.max_cmd_chars < 1:
        sys.stderr.write("--max-cmd-chars must be >= 1\n")
        return 2

    try:
        workspace_root, files_by_edition = discover_workspace_rust_files(
            args.workspace_root,
            paths=args.paths or None,
            metadata_path=args.metadata_path,
        )
        commands = build_rustfmt_commands(
            files_by_edition,
            workers=args.workers,
            max_cmd_chars=args.max_cmd_chars,
        )
        return run_rustfmt_checks(
            workspace_root,
            commands,
            workers=args.workers,
        )
    except FileNotFoundError as exc:
        sys.stderr.write(f"check_fmt.py failed: {exc}\n")
        return 1
    except RuntimeError as exc:
        sys.stderr.write(f"check_fmt.py failed: {exc}\n")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
