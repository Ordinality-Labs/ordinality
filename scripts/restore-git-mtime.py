#!/usr/bin/env python3
"""Restore tracked workspace file modification times from git commit history.

Sets each clean tracked file's (atime, mtime) to the committer timestamp of the
latest first-parent commit that modified it. Designed to run after
`actions/checkout` (with `fetch-depth: 0` and `filter: blob:none`) and before
`Swatinem/rust-cache` restores `target/`, so Cargo can reuse cached workspace
crate artifacts for unchanged crates across commits.

Usage:
    python3 scripts/restore-git-mtime.py [--repo PATH]
"""

from __future__ import annotations

import argparse
import os
import subprocess
import sys
import time
from pathlib import Path

COMMIT_PREFIX = b"COMMIT:"


def run_git(repo: Path, *args: str) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True,
        check=False,
    )


def parse_git_log_mtimes(log_output: bytes, remaining: set[bytes]) -> dict[bytes, int]:
    """Parse NUL-delimited `git log` output into latest commit timestamps per path.

    Expects output produced by:
        git log -m --first-parent --format=tformat:COMMIT:%ct --name-only --no-renames -z HEAD
    """
    mtimes: dict[bytes, int] = {}
    if not remaining or not log_output:
        return mtimes

    current_ts: int | None = None
    expect_first_file = False

    for token in log_output.split(b"\x00"):
        if not token:
            continue

        if expect_first_file and token.startswith(b"\n"):
            rel_path = token[1:]
            expect_first_file = False
            if current_ts is not None and rel_path in remaining:
                mtimes[rel_path] = current_ts
                remaining.remove(rel_path)
                if not remaining:
                    break
            continue

        if token.startswith(COMMIT_PREFIX):
            raw_ts = token[len(COMMIT_PREFIX) :]
            if raw_ts.isdigit():
                current_ts = int(raw_ts)
                expect_first_file = True
                continue

        expect_first_file = False
        if current_ts is not None and token in remaining:
            mtimes[token] = current_ts
            remaining.remove(token)
            if not remaining:
                break

    return mtimes


def restore_mtimes(repo: Path) -> int:
    start = time.monotonic()

    top_proc = run_git(repo, "rev-parse", "--show-toplevel")
    if top_proc.returncode != 0:
        err = top_proc.stderr.decode("utf-8", errors="replace").strip()
        print(
            f"restore-git-mtime: warning: not a git repository ({err}); skipping.",
            file=sys.stderr,
        )
        return 0

    repo_root = Path(os.fsdecode(top_proc.stdout.rstrip(b"\r\n")))

    head_proc = run_git(repo_root, "rev-parse", "--verify", "HEAD")
    if head_proc.returncode != 0:
        print(
            "restore-git-mtime: warning: HEAD is unborn or invalid; skipping.",
            file=sys.stderr,
        )
        return 0

    shallow_proc = run_git(repo_root, "rev-parse", "--is-shallow-repository")
    if shallow_proc.returncode == 0 and shallow_proc.stdout.strip() == b"true":
        print(
            "restore-git-mtime: warning: shallow repository detected; "
            "file timestamps may be clamped to the shallow boundary commit.",
            file=sys.stderr,
        )

    ls_proc = run_git(repo_root, "ls-files", "-z")
    if ls_proc.returncode != 0:
        err = ls_proc.stderr.decode("utf-8", errors="replace").strip()
        print(
            f"restore-git-mtime: warning: git ls-files failed ({err}); skipping.",
            file=sys.stderr,
        )
        return 0

    tracked = {entry for entry in ls_proc.stdout.split(b"\x00") if entry}
    total_tracked = len(tracked)
    if total_tracked == 0:
        print("restore-git-mtime: no tracked files to update.")
        return 0

    # Skip files with uncommitted local modifications so local invocations do
    # not rewind a developer's in-progress edits.
    dirty: set[bytes] = set()
    diff_proc = run_git(repo_root, "diff", "--name-only", "--no-renames", "-z", "HEAD")
    if diff_proc.returncode == 0:
        dirty = {entry for entry in diff_proc.stdout.split(b"\x00") if entry}

    remaining = tracked - dirty

    log_proc = run_git(
        repo_root,
        "log",
        "-m",
        "--first-parent",
        "--format=tformat:COMMIT:%ct",
        "--name-only",
        "--no-renames",
        "-z",
        "HEAD",
    )
    if log_proc.returncode != 0:
        err = log_proc.stderr.decode("utf-8", errors="replace").strip()
        print(
            f"restore-git-mtime: warning: git log failed ({err}); skipping.",
            file=sys.stderr,
        )
        return 0

    mtimes = parse_git_log_mtimes(log_proc.stdout, remaining)

    updated = 0
    skipped = len(dirty)
    errors = 0

    for raw_rel, ts in mtimes.items():
        rel_str = os.fsdecode(raw_rel)
        path = repo_root.joinpath(*rel_str.split("/"))
        try:
            if path.is_symlink() or not path.is_file():
                skipped += 1
                continue
            os.utime(path, (ts, ts))
            updated += 1
        except OSError as exc:
            errors += 1
            print(
                f"restore-git-mtime: warning: failed to update {rel_str}: {exc}",
                file=sys.stderr,
            )

    elapsed = time.monotonic() - start
    extra = []
    if skipped:
        extra.append(f"{skipped} skipped")
    if remaining:
        extra.append(f"{len(remaining)} unmatched")
    if errors:
        extra.append(f"{errors} errors")
    suffix = f" ({', '.join(extra)})" if extra else ""
    print(
        f"restore-git-mtime: updated {updated}/{total_tracked} tracked files "
        f"in {elapsed:.2f}s{suffix}"
    )
    return 0


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(
        description="Restore tracked file modification times from git commit history."
    )
    parser.add_argument(
        "--repo",
        type=Path,
        default=Path.cwd(),
        help="Path inside the git repository (defaults to current working directory).",
    )
    args = parser.parse_args(argv)
    return restore_mtimes(args.repo)


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
