"""Shared Git subprocess and staged-index helpers for repository guard scripts."""

from __future__ import annotations

import subprocess
from collections.abc import Callable
from pathlib import Path


def git_run(
    args: list[str],
    cwd: Path | None = None,
    check: bool = True,
    input_bytes: bytes | None = None,
) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(
        ["git", *args],
        cwd=str(cwd) if cwd is not None else None,
        check=check,
        input=input_bytes,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )


def resolve_repo_root(cwd: Path | None = None) -> Path:
    proc = git_run(["rev-parse", "--show-toplevel"], cwd=cwd, check=False)
    if proc.returncode == 0:
        top = proc.stdout.decode("utf-8", errors="surrogateescape").strip()
        if top:
            return Path(top)
    return cwd if cwd is not None else Path.cwd()


def list_staged_files(
    repo_root: Path,
    normalize: Callable[[str], str] | None = None,
) -> list[str]:
    proc = git_run(
        ["diff", "--cached", "--name-only", "-z", "--diff-filter=ACMR"],
        cwd=repo_root,
        check=True,
    )
    raw = proc.stdout.decode("utf-8", errors="surrogateescape")
    entries = [entry for entry in raw.split("\x00") if entry]
    if normalize is not None:
        return [normalize(entry) for entry in entries]
    return entries


def read_staged_blob(repo_root: Path, rel_path: str) -> bytes | None:
    proc = git_run(["show", f":{rel_path}"], cwd=repo_root, check=False)
    if proc.returncode != 0:
        return None
    return proc.stdout
