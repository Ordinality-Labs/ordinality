#!/usr/bin/env python3
"""Prune superseded `rust-target-*` GitHub Actions cache entries on `main`.

Queries the GitHub Actions Caches API via `gh api`, groups `rust-target-*`
entries by lane (`rust-target-<lane>-<os>-<arch>`) for the target git ref
(default: `refs/heads/main`), keeps the newest `--keep` entry/entries per lane,
and deletes all older superseded entries.

Non-`rust-target-*` caches (such as `cargo-registry-*`, `mold-*`,
`cargo-deny-*`, and `codeql-*`) are never modified.

Usage:
    python3 scripts/prune-gha-target-caches.py [--repo OWNER/REPO] [--ref refs/heads/main] [--keep 1] [--dry-run]
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from collections import defaultdict
from typing import Any

LANE_KEY_RE = re.compile(r"^(rust-target-[^-]+-[^-]+-[^-]+)-")


def extract_lane_key(cache_key: str) -> str | None:
    """Extract `rust-target-<lane>-<os>-<arch>` from a full target cache key."""
    match = LANE_KEY_RE.match(cache_key)
    return match.group(1) if match else None


def select_superseded_caches(
    caches: list[dict[str, Any]],
    *,
    target_ref: str = "refs/heads/main",
    keep: int = 1,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Partition matching `rust-target-*` caches on `target_ref` into (kept, delete).

    Entries within each lane are sorted newest-first by `(created_at,
    last_accessed_at, id)`.
    """
    by_lane: dict[str, list[dict[str, Any]]] = defaultdict(list)

    for entry in caches:
        key = entry.get("key")
        ref = entry.get("ref")
        if not isinstance(key, str) or not key.startswith("rust-target-"):
            continue
        if target_ref and ref != target_ref:
            continue
        lane = extract_lane_key(key)
        if lane is None:
            continue
        by_lane[lane].append(entry)

    kept: list[dict[str, Any]] = []
    to_delete: list[dict[str, Any]] = []

    for lane in sorted(by_lane):
        entries = sorted(
            by_lane[lane],
            key=lambda c: (
                str(c.get("created_at") or ""),
                str(c.get("last_accessed_at") or ""),
                int(c.get("id") or 0),
            ),
            reverse=True,
        )
        kept.extend(entries[:keep])
        to_delete.extend(entries[keep:])

    return kept, to_delete


def list_caches(repo: str) -> list[dict[str, Any]]:
    proc = subprocess.run(
        [
            "gh",
            "api",
            "--paginate",
            f"repos/{repo}/actions/caches?per_page=100",
            "--jq",
            ".actions_caches[]",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        err = proc.stderr.strip() or proc.stdout.strip()
        raise RuntimeError(f"failed to list caches for {repo}: {err}")

    caches: list[dict[str, Any]] = []
    for line in proc.stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        caches.append(json.loads(line))
    return caches


def delete_cache(repo: str, cache_id: int) -> tuple[bool, str]:
    proc = subprocess.run(
        [
            "gh",
            "api",
            "--method",
            "DELETE",
            f"repos/{repo}/actions/caches/{cache_id}",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode == 0:
        return True, ""
    err = proc.stderr.strip() or proc.stdout.strip()
    if "404" in err or "Not Found" in err:
        return False, "already deleted (404)"
    raise RuntimeError(f"failed to delete cache {cache_id} in {repo}: {err}")


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(
        description="Delete superseded rust-target-* GitHub Actions caches on main."
    )
    parser.add_argument(
        "--repo",
        default=os.environ.get("GH_REPO") or os.environ.get("GITHUB_REPOSITORY") or "",
        help="GitHub repository in OWNER/REPO format (defaults to GH_REPO or GITHUB_REPOSITORY).",
    )
    parser.add_argument(
        "--ref",
        default="refs/heads/main",
        help="Git ref whose rust-target-* caches should be pruned (default: refs/heads/main).",
    )
    parser.add_argument(
        "--keep",
        type=int,
        default=1,
        help="Number of newest cache entries to retain per lane (default: 1).",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Print planned deletions without calling DELETE.",
    )
    args = parser.parse_args(argv)

    if not args.repo:
        print(
            "prune-gha-target-caches: error: --repo or GITHUB_REPOSITORY is required.",
            file=sys.stderr,
        )
        return 2
    if args.keep < 1:
        print("prune-gha-target-caches: error: --keep must be >= 1.", file=sys.stderr)
        return 2

    try:
        caches = list_caches(args.repo)
    except RuntimeError as exc:
        print(f"prune-gha-target-caches: error: {exc}", file=sys.stderr)
        return 1

    kept, to_delete = select_superseded_caches(caches, target_ref=args.ref, keep=args.keep)
    kept_bytes = sum(int(c.get("size_in_bytes") or 0) for c in kept)
    delete_bytes = sum(int(c.get("size_in_bytes") or 0) for c in to_delete)

    print(
        f"prune-gha-target-caches: found {len(caches)} total caches; "
        f"keeping {len(kept)} ({kept_bytes / (1024 * 1024):.1f} MiB) and "
        f"pruning {len(to_delete)} ({delete_bytes / (1024 * 1024):.1f} MiB) "
        f"rust-target-* entries on {args.ref}."
    )

    deleted = 0
    skipped = 0
    for entry in to_delete:
        cache_id = int(entry["id"])
        key = entry.get("key", "<unknown>")
        size_mib = int(entry.get("size_in_bytes") or 0) / (1024 * 1024)
        if args.dry_run:
            print(f"  [dry-run] would delete id={cache_id} ({size_mib:.1f} MiB) key={key}")
            continue
        try:
            ok, reason = delete_cache(args.repo, cache_id)
        except RuntimeError as exc:
            print(f"prune-gha-target-caches: error: {exc}", file=sys.stderr)
            return 1
        if ok:
            deleted += 1
            print(f"  deleted id={cache_id} ({size_mib:.1f} MiB) key={key}")
        else:
            skipped += 1
            print(f"  skipped id={cache_id} ({reason}) key={key}")

    if not args.dry_run:
        print(
            f"prune-gha-target-caches: deleted {deleted} superseded cache(s)"
            + (f" ({skipped} already removed)" if skipped else "")
            + "."
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
