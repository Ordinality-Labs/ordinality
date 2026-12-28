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


def normalize_rel_path(rel_path: str) -> str:
    return rel_path.replace("\\", "/")


def read_staged_blob(repo_root: Path, rel_path: str) -> bytes | None:
    proc = git_run(["show", f":{rel_path}"], cwd=repo_root, check=False)
    if proc.returncode != 0:
        return None
    return proc.stdout


def list_commit_files(repo_root: Path, rev: str) -> list[str] | None:
    proc = git_run(
        ["ls-tree", "-r", "-z", "--name-only", rev],
        cwd=repo_root,
        check=False,
    )
    if proc.returncode != 0:
        return None
    raw = proc.stdout.decode("utf-8", errors="surrogateescape")
    return [normalize_rel_path(entry) for entry in raw.split("\x00") if entry]


def list_tracked_files(repo_root: Path) -> list[str]:
    files = list_commit_files(repo_root, "HEAD")
    return files if files is not None else []


def resolve_range_tip(repo_root: Path, rev_range: str) -> str | None:
    if not rev_range or rev_range.startswith("-"):
        return None
    if "..." in rev_range:
        left, right = rev_range.split("...", 1)
    elif ".." in rev_range:
        left, right = rev_range.split("..", 1)
    else:
        return None
    if not left.strip():
        return None
    tip = right.strip() or "HEAD"
    proc = git_run(
        ["rev-parse", "--verify", "--quiet", f"{tip}^{{commit}}"],
        cwd=repo_root,
        check=False,
    )
    if proc.returncode != 0:
        return None
    resolved = proc.stdout.decode("utf-8", errors="replace").strip()
    return resolved or None


def collect_diff_targets(
    repo_root: Path,
    rev_ranges: list[str],
) -> list[tuple[str, str]] | None:
    if not rev_ranges:
        return None
    targets: list[tuple[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for rev_range in rev_ranges:
        tip_sha = resolve_range_tip(repo_root, rev_range)
        if tip_sha is None:
            return None
        proc = git_run(
            ["diff", "--name-only", "-z", "--diff-filter=ACMR", rev_range, "--"],
            cwd=repo_root,
            check=False,
        )
        if proc.returncode != 0:
            return None
        raw = proc.stdout.decode("utf-8", errors="surrogateescape")
        for entry in raw.split("\x00"):
            if not entry:
                continue
            rel_path = normalize_rel_path(entry)
            key = (tip_sha, rel_path)
            if key not in seen:
                seen.add(key)
                targets.append(key)
    return targets


def collect_deleted_targets(
    repo_root: Path,
    rev_ranges: list[str],
) -> list[tuple[str, str]] | None:
    if not rev_ranges:
        return None
    deleted: list[tuple[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for rev_range in rev_ranges:
        tip_sha = resolve_range_tip(repo_root, rev_range)
        if tip_sha is None:
            return None
        proc = git_run(
            ["diff", "--name-only", "-z", "--no-renames", "--diff-filter=D", rev_range, "--"],
            cwd=repo_root,
            check=False,
        )
        if proc.returncode != 0:
            return None
        raw = proc.stdout.decode("utf-8", errors="surrogateescape")
        for entry in raw.split("\x00"):
            if not entry:
                continue
            rel_path = normalize_rel_path(entry)
            key = (tip_sha, rel_path)
            if key not in seen:
                seen.add(key)
                deleted.append(key)
    return deleted


def collect_deleted_paths(
    repo_root: Path,
    rev_ranges: list[str],
) -> list[str] | None:
    targets = collect_deleted_targets(repo_root, rev_ranges)
    if targets is None:
        return None
    return list(dict.fromkeys(rel_path for _, rel_path in targets))


def read_commit_blob(repo_root: Path, rev: str, rel_path: str) -> bytes | None:
    proc = git_run(["show", f"{rev}:{rel_path}"], cwd=repo_root, check=False)
    if proc.returncode != 0:
        return None
    return proc.stdout


def read_commit_blobs_batch(
    repo_root: Path,
    targets: list[tuple[str, str]],
) -> dict[tuple[str, str], bytes]:
    blobs: dict[tuple[str, str], bytes] = {}
    batch_items: list[tuple[tuple[str, str], bytes]] = []
    for tip_sha, rel_path in targets:
        if "\n" in rel_path or "\r" in rel_path:
            raw = read_commit_blob(repo_root, tip_sha, rel_path)
            if raw is not None:
                blobs[(tip_sha, rel_path)] = raw
            continue
        spec_bytes = f"{tip_sha}:{rel_path}".encode("utf-8", errors="surrogateescape")
        batch_items.append(((tip_sha, rel_path), spec_bytes))

    if not batch_items:
        return blobs

    stdin_payload = b"".join(spec + b"\n" for _, spec in batch_items)
    proc = git_run(
        ["cat-file", "--batch"],
        cwd=repo_root,
        check=False,
        input_bytes=stdin_payload,
    )
    if proc.returncode != 0:
        for key, _ in batch_items:
            raw = read_commit_blob(repo_root, key[0], key[1])
            if raw is not None:
                blobs[key] = raw
        return blobs

    stdout = proc.stdout
    pos = 0
    total_len = len(stdout)
    for key, spec_bytes in batch_items:
        if pos >= total_len:
            break
        nl_idx = stdout.find(b"\n", pos)
        if nl_idx == -1:
            break
        header = stdout[pos:nl_idx]
        pos = nl_idx + 1
        if (
            header == spec_bytes + b" missing"
            or header == spec_bytes + b" ambiguous"
            or header.endswith(b" missing")
        ):
            continue
        parts = header.decode("utf-8", errors="replace").split()
        if len(parts) != 3:
            break
        _, obj_type, size_str = parts
        try:
            size = int(size_str)
        except ValueError:
            break
        if pos + size > total_len:
            break
        raw = stdout[pos : pos + size]
        pos += size
        if pos < total_len and stdout[pos : pos + 1] == b"\n":
            pos += 1
        if obj_type == "blob":
            blobs[key] = raw

    return blobs
