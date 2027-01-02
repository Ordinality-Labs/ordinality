#!/usr/bin/env python3
"""Diff-scoped analyzer for `Cargo.lock` edits.

Inspects base and head `Cargo.lock` blobs via `git cat-file --batch` and parses
both with `tomllib`. Returns `fail_closed=false` with the sorted list of
touched workspace crate names only when:
  - Both blobs parse as valid TOML with identical `version` and allowed
    top-level keys (`version`, `package`).
  - Every external `[[package]]` entry (containing `source` or `checksum`) is
    structurally identical between base and head.
  - At least one internal `[[package]]` entry (no `source` or `checksum`)
    changed, and every changed internal entry belongs to a known workspace
    member.

Any git lookup failure, shallow-clone missing blob, TOML parse error, lockfile
version change, unknown key, external dependency edit, or unknown internal
crate fails closed (`fail_closed=true`).
"""

from __future__ import annotations

import argparse
import os
import subprocess
import tomllib
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

DEFAULT_LOCK_PATH = "Cargo.lock"
ALLOWED_TOP_LEVEL_KEYS = frozenset({"version", "package"})
ALLOWED_INTERNAL_PACKAGE_KEYS = frozenset({"name", "version", "dependencies"})


@dataclass(frozen=True)
class LockDiffResult:
    fail_closed: bool
    touched_crates: tuple[str, ...] = ()
    reason: str = ""


def _is_valid_oid(value: str) -> bool:
    return len(value) in (40, 64) and all(c in "0123456789abcdefABCDEF" for c in value)


def _run_git(
    repo_root: Path,
    args: Sequence[str],
    *,
    env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", *args],
        cwd=repo_root,
        env=env,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="strict",
        check=False,
    )


def _read_git_blobs_batch(
    repo_root: Path,
    specs: Sequence[str],
    *,
    env: dict[str, str] | None = None,
) -> list[str] | None:
    """Read multiple git blobs in a single `git cat-file --batch` subprocess."""
    payload = "".join(f"{spec}\n" for spec in specs).encode("utf-8")
    proc = subprocess.run(
        ["git", "cat-file", "--batch"],
        cwd=repo_root,
        env=env,
        input=payload,
        capture_output=True,
        check=False,
    )
    if proc.returncode != 0:
        return None
    raw = proc.stdout
    pos = 0
    total = len(raw)
    blobs: list[str] = []
    for _ in specs:
        nl = raw.find(b"\n", pos)
        if nl < 0:
            return None
        parts = raw[pos:nl].split()
        if len(parts) != 3 or parts[1] != b"blob":
            return None
        try:
            size = int(parts[2])
        except ValueError:
            return None
        start = nl + 1
        end = start + size
        if size < 0 or end >= total or raw[end : end + 1] != b"\n":
            return None
        blob_bytes = raw[start:end]
        if b"\x00" in blob_bytes:
            return None
        blobs.append(blob_bytes.decode("utf-8", errors="strict"))
        pos = end + 1
    if pos != total:
        return None
    return blobs


def load_workspace_member_names(repo_root: Path) -> frozenset[str]:
    """Load the set of workspace member package names from `Cargo.toml`."""
    root_path = repo_root / "Cargo.toml"
    with root_path.open("rb") as handle:
        root_manifest = tomllib.load(handle)
    if not isinstance(root_manifest, dict):
        raise ValueError("Expected TOML table in root Cargo.toml")
    workspace = root_manifest.get("workspace")
    if not isinstance(workspace, dict):
        raise ValueError("Missing [workspace] table in root Cargo.toml")
    raw_members = workspace.get("members")
    if not isinstance(raw_members, list) or not raw_members:
        raise ValueError("Missing or empty workspace.members in root Cargo.toml")

    names: set[str] = set()
    for raw_member in raw_members:
        if not isinstance(raw_member, str) or not raw_member.strip():
            raise ValueError(f"Invalid workspace member entry: {raw_member!r}")
        member_rel = Path(raw_member).as_posix().strip("/")
        manifest_path = repo_root / member_rel / "Cargo.toml"
        with manifest_path.open("rb") as handle:
            manifest = tomllib.load(handle)
        if not isinstance(manifest, dict):
            raise ValueError(f"Expected TOML table in {manifest_path}")
        pkg = manifest.get("package")
        if not isinstance(pkg, dict) or not isinstance(pkg.get("name"), str) or not pkg["name"].strip():
            raise ValueError(f"Missing package.name in {manifest_path}")
        names.add(pkg["name"])
    return frozenset(names)


def _parse_lockfile(text: str, label: str) -> tuple[int, list[dict[str, Any]]] | str:
    try:
        doc = tomllib.loads(text)
    except (tomllib.TOMLDecodeError, ValueError) as exc:
        return f"Malformed {label} Cargo.lock TOML: {exc}"
    if not isinstance(doc, dict):
        return f"{label} Cargo.lock root is not a TOML table"
    keys = set(doc.keys())
    unknown_keys = keys - ALLOWED_TOP_LEVEL_KEYS
    if unknown_keys:
        return f"Unknown top-level keys in {label} Cargo.lock: {', '.join(sorted(unknown_keys))}"
    version = doc.get("version")
    if isinstance(version, bool) or not isinstance(version, int):
        return f"Missing or non-integer version in {label} Cargo.lock"
    packages = doc.get("package")
    if not isinstance(packages, list) or not all(isinstance(p, dict) for p in packages):
        return f"Missing or invalid [[package]] array in {label} Cargo.lock"
    return version, packages


def _partition_packages(
    packages: list[dict[str, Any]],
    label: str,
) -> tuple[list[dict[str, Any]], dict[str, dict[str, Any]]] | str:
    external: list[dict[str, Any]] = []
    internal: dict[str, dict[str, Any]] = {}
    for pkg in packages:
        name = pkg.get("name")
        version = pkg.get("version")
        if not isinstance(name, str) or not name.strip():
            return f"Invalid package.name in {label} Cargo.lock"
        if not isinstance(version, str) or not version.strip():
            return f"Invalid package.version for {name!r} in {label} Cargo.lock"
        if "source" in pkg or "checksum" in pkg:
            external.append(pkg)
        else:
            extra_keys = set(pkg.keys()) - ALLOWED_INTERNAL_PACKAGE_KEYS
            if extra_keys:
                return (
                    f"Unexpected keys in internal package {name!r} ({label}): "
                    f"{', '.join(sorted(extra_keys))}"
                )
            deps = pkg.get("dependencies")
            if deps is not None and (not isinstance(deps, list) or not all(isinstance(d, str) for d in deps)):
                return f"Invalid dependencies list for internal package {name!r} ({label})"
            if name in internal:
                return f"Duplicate internal package {name!r} in {label} Cargo.lock"
            internal[name] = pkg
    external.sort(
        key=lambda p: (
            str(p.get("name", "")),
            str(p.get("version", "")),
            str(p.get("source", "")),
            str(p.get("checksum", "")),
        )
    )
    return external, internal


def classify_lock_diff_texts(
    base_text: str,
    head_text: str,
    *,
    workspace_members: Iterable[str],
) -> LockDiffResult:
    """Classify two `Cargo.lock` texts against known `workspace_members`."""
    known_members = frozenset(m.strip() for m in workspace_members if isinstance(m, str) and m.strip())
    if not known_members:
        return LockDiffResult(fail_closed=True, reason="Empty workspace member set")

    base_parsed = _parse_lockfile(base_text, "base")
    if isinstance(base_parsed, str):
        return LockDiffResult(fail_closed=True, reason=base_parsed)
    head_parsed = _parse_lockfile(head_text, "head")
    if isinstance(head_parsed, str):
        return LockDiffResult(fail_closed=True, reason=head_parsed)

    base_version, base_packages = base_parsed
    head_version, head_packages = head_parsed
    if base_version != head_version:
        return LockDiffResult(
            fail_closed=True,
            reason=f"Cargo.lock version changed ({base_version} -> {head_version})",
        )

    base_part = _partition_packages(base_packages, "base")
    if isinstance(base_part, str):
        return LockDiffResult(fail_closed=True, reason=base_part)
    head_part = _partition_packages(head_packages, "head")
    if isinstance(head_part, str):
        return LockDiffResult(fail_closed=True, reason=head_part)

    base_external, base_internal = base_part
    head_external, head_internal = head_part

    if base_external != head_external:
        return LockDiffResult(
            fail_closed=True,
            reason="External [[package]] entries changed in Cargo.lock",
        )

    touched: list[str] = []
    for name in sorted(set(base_internal) | set(head_internal)):
        if base_internal.get(name) != head_internal.get(name):
            if name not in known_members:
                return LockDiffResult(
                    fail_closed=True,
                    reason=f"Modified internal package {name!r} is not a known workspace member",
                )
            touched.append(name)

    if not touched:
        return LockDiffResult(
            fail_closed=True,
            reason="Cargo.lock changed without modifying any workspace [[package]] entry",
        )

    return LockDiffResult(fail_closed=False, touched_crates=tuple(touched))


def _resolve_workspace_members(
    repo_root: Path,
    workspace_members: Iterable[str] | None,
) -> frozenset[str] | LockDiffResult:
    if workspace_members is not None:
        return frozenset(workspace_members)
    try:
        return load_workspace_member_names(repo_root)
    except (OSError, ValueError, tomllib.TOMLDecodeError) as exc:
        return LockDiffResult(fail_closed=True, reason=f"Unable to load workspace members: {exc}")


def classify_staged_lock_diff(
    repo_root: Path,
    *,
    lock_path: str = DEFAULT_LOCK_PATH,
    git_index_file: str | None = None,
    workspace_members: Iterable[str] | None = None,
) -> LockDiffResult:
    """Inspect the staged git diff for `Cargo.lock` (`HEAD:Cargo.lock` vs `:Cargo.lock`)."""
    members = _resolve_workspace_members(repo_root, workspace_members)
    if isinstance(members, LockDiffResult):
        return members

    git_env: dict[str, str] | None = None
    if git_index_file is not None:
        git_env = {k: v for k, v in os.environ.items() if k != "GIT_INDEX_FILE"}
        if git_index_file:
            git_env["GIT_INDEX_FILE"] = git_index_file

    try:
        head_check = _run_git(repo_root, ["rev-parse", "--verify", "-q", "HEAD"], env=git_env)
        if head_check.returncode != 0:
            return LockDiffResult(fail_closed=True, reason="Unable to resolve HEAD for staged lock diff")
        blobs = _read_git_blobs_batch(
            repo_root,
            (f"HEAD:{lock_path}", f":{lock_path}"),
            env=git_env,
        )
    except (OSError, UnicodeDecodeError) as exc:
        return LockDiffResult(fail_closed=True, reason=f"Git read error: {exc}")

    if blobs is None:
        return LockDiffResult(fail_closed=True, reason="Git cat-file batch read failed for staged lock diff")

    return classify_lock_diff_texts(blobs[0], blobs[1], workspace_members=members)


def classify_git_lock_diff(
    repo_root: Path,
    base_sha: str,
    head_sha: str,
    event_name: str | None = None,
    *,
    diff_mode: str | None = None,
    lock_path: str = DEFAULT_LOCK_PATH,
    workspace_members: Iterable[str] | None = None,
) -> LockDiffResult:
    """Inspect a git diff for `Cargo.lock` between `base_sha` and `head_sha`."""
    if not _is_valid_oid(base_sha) or not _is_valid_oid(head_sha):
        return LockDiffResult(fail_closed=True, reason="Invalid base or head SHA")

    members = _resolve_workspace_members(repo_root, workspace_members)
    if isinstance(members, LockDiffResult):
        return members

    if diff_mode is not None:
        if diff_mode == "three-dot":
            mb = _run_git(repo_root, ["merge-base", base_sha, head_sha])
            effective_base = mb.stdout.strip()
            if mb.returncode != 0 or not _is_valid_oid(effective_base):
                return LockDiffResult(fail_closed=True, reason="Unable to resolve merge-base for three-dot diff")
        elif diff_mode == "two-dot":
            effective_base = base_sha
        else:
            return LockDiffResult(fail_closed=True, reason=f"Unsupported diff_mode {diff_mode!r}")
    elif event_name == "pull_request":
        mb = _run_git(repo_root, ["merge-base", base_sha, head_sha])
        effective_base = mb.stdout.strip()
        if mb.returncode != 0 or not _is_valid_oid(effective_base):
            return LockDiffResult(fail_closed=True, reason="Unable to resolve merge-base for pull_request diff")
    elif event_name == "push":
        anc = _run_git(repo_root, ["merge-base", "--is-ancestor", base_sha, head_sha])
        if anc.returncode != 0:
            return LockDiffResult(fail_closed=True, reason="base_sha is not an ancestor of head_sha for push diff")
        effective_base = base_sha
    else:
        return LockDiffResult(fail_closed=True, reason=f"Unsupported event_name {event_name!r}")

    try:
        blobs = _read_git_blobs_batch(
            repo_root,
            (f"{effective_base}:{lock_path}", f"{head_sha}:{lock_path}"),
        )
    except (OSError, UnicodeDecodeError) as exc:
        return LockDiffResult(fail_closed=True, reason=f"Git read error: {exc}")

    if blobs is None:
        return LockDiffResult(fail_closed=True, reason="Git cat-file batch read failed")

    return classify_lock_diff_texts(blobs[0], blobs[1], workspace_members=members)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Classify whether a Cargo.lock diff only modifies internal workspace crate edges."
    )
    parser.add_argument("--repo-root", default=".", help="Path to git repository root.")
    parser.add_argument(
        "--staged",
        action="store_true",
        help="Diff HEAD:Cargo.lock against the staged :Cargo.lock blob (preserving GIT_INDEX_FILE).",
    )
    parser.add_argument("--base-sha", default=None, help="Base commit SHA.")
    parser.add_argument("--head-sha", default=None, help="Head commit SHA.")
    parser.add_argument("--event-name", default=None, help="GitHub Actions event name (pull_request or push).")
    parser.add_argument(
        "--diff-mode",
        choices=("two-dot", "three-dot"),
        default=None,
        help="Commit-range diff mode (two-dot for base..head, three-dot for base...head).",
    )
    parser.add_argument(
        "--lock-path",
        default=DEFAULT_LOCK_PATH,
        help=f"Repo-relative lockfile path (default: {DEFAULT_LOCK_PATH}).",
    )
    args = parser.parse_args(argv)

    if args.staged:
        if any(v is not None for v in (args.base_sha, args.head_sha, args.event_name, args.diff_mode)):
            parser.error("--staged cannot be combined with --base-sha, --head-sha, --event-name, or --diff-mode")
        result = classify_staged_lock_diff(Path(args.repo_root), lock_path=args.lock_path)
    else:
        if not args.base_sha or not args.head_sha:
            parser.error("--base-sha and --head-sha are required unless --staged is set")
        if args.diff_mode is None and args.event_name is None:
            parser.error("either --diff-mode or --event-name is required unless --staged is set")
        if args.diff_mode is not None and args.event_name is not None:
            parser.error("--diff-mode and --event-name cannot both be set")
        result = classify_git_lock_diff(
            Path(args.repo_root),
            args.base_sha,
            args.head_sha,
            args.event_name,
            diff_mode=args.diff_mode,
            lock_path=args.lock_path,
        )

    if result.fail_closed:
        print("fail_closed=true")
        return 0

    print("fail_closed=false")
    print(f"touched_crates={','.join(result.touched_crates)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
