#!/usr/bin/env python3
"""Prune superseded GitHub Actions cache entries on `main` and stale PR refs.

Queries the GitHub Actions Caches API via `gh api`, groups managed entries on
the target git ref (default: `refs/heads/main`) across three cache families:
  - `rust-target-<lane>-<os>-<arch>-*`
  - `v0-rust-<prefix>-<os>[-<arch>]-*` (`cargo-registry`, `shard`, `codeql`, `bench`)
  - `codeql-rust-target-<os>-<arch>-*`

Keeps the newest `--keep` entry/entries per lane or prefix (default: 1) and
deletes all older superseded entries. Also prunes managed-family caches on
`refs/pull/*/merge` when their pull request is closed or exceeds the
configurable inactivity threshold (`--pr-max-age-days`, default: 3).

Pinned tool and toolchain caches (`rust-toolchain-*`, `mold-*`, `cargo-deny-*`,
`gitleaks-cache-*`, `cargo-nextest-*`) are never modified.

Usage:
    python3 scripts/prune-gha-target-caches.py [--repo OWNER/REPO] [--ref refs/heads/main] [--keep 1] [--pr-max-age-days 3] [--dry-run]
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

LANE_KEY_RE = re.compile(r"^(rust-target-[^-]+-[^-]+-[^-]+)-")
V0_RUST_KEY_RE = re.compile(
    r"^(v0-rust-.+?-(?:Linux|Windows|macOS)(?:-(?:X64|X86|ARM64|ARM))?)-",
    re.IGNORECASE,
)
CODEQL_TARGET_KEY_RE = re.compile(r"^(codeql-rust-target-[^-]+-[^-]+)-")
PR_REF_RE = re.compile(r"^refs/pull/(\d+)/merge$")

FAMILY_ORDER = ("rust-target", "v0-rust", "codeql-rust-target", "stale-pr")


@dataclass(frozen=True)
class PruneAction:
    entry: dict[str, Any]
    family: str
    reason: str


@dataclass(frozen=True)
class FamilyStats:
    kept_count: int = 0
    kept_bytes: int = 0
    delete_count: int = 0
    delete_bytes: int = 0


@dataclass(frozen=True)
class PrunePlan:
    kept: list[dict[str, Any]]
    to_delete: list[PruneAction]
    family_stats: dict[str, FamilyStats]


def extract_lane_key(cache_key: str) -> str | None:
    """Extract `rust-target-<lane>-<os>-<arch>` from a full target cache key."""
    match = LANE_KEY_RE.match(cache_key)
    return match.group(1) if match else None


def classify_cache_key(cache_key: str) -> tuple[str, str] | None:
    """Classify a managed cache key into `(family, group_key)` or `None`.

    Returns `None` for unmanaged keys such as pinned tool/toolchain caches
    (`rust-toolchain-*`, `mold-*`, `cargo-deny-*`, `gitleaks-cache-*`,
    `cargo-nextest-*`).
    """
    if cache_key.startswith("rust-target-"):
        match = LANE_KEY_RE.match(cache_key)
        return ("rust-target", match.group(1)) if match else None
    if cache_key.startswith("v0-rust-"):
        match = V0_RUST_KEY_RE.match(cache_key)
        return ("v0-rust", match.group(1)) if match else None
    if cache_key.startswith("codeql-rust-target-"):
        match = CODEQL_TARGET_KEY_RE.match(cache_key)
        return ("codeql-rust-target", match.group(1)) if match else None
    return None


def extract_pr_number(ref: Any) -> int | None:
    """Extract the pull request number from `refs/pull/<N>/merge`, if matching."""
    if not isinstance(ref, str):
        return None
    match = PR_REF_RE.match(ref)
    return int(match.group(1)) if match else None


def parse_iso_timestamp(raw: Any) -> datetime | None:
    """Parse an ISO-8601 UTC timestamp string into an aware `datetime`."""
    if not isinstance(raw, str) or not raw.strip():
        return None
    text = raw.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _entry_sort_key(entry: dict[str, Any]) -> tuple[str, str, int]:
    return (
        str(entry.get("created_at") or ""),
        str(entry.get("last_accessed_at") or ""),
        int(entry.get("id") or 0),
    )


def plan_cache_pruning(
    caches: list[dict[str, Any]],
    *,
    target_ref: str = "refs/heads/main",
    keep: int = 1,
    pr_states: dict[int, str | None] | None = None,
    pr_max_age_days: int = 3,
    prune_stale_prs: bool = True,
    now: datetime | None = None,
) -> PrunePlan:
    """Partition managed caches on `target_ref` and stale PR refs into a plan."""
    current_time = now if now is not None else datetime.now(timezone.utc)
    if current_time.tzinfo is None:
        current_time = current_time.replace(tzinfo=timezone.utc)
    max_age = timedelta(days=pr_max_age_days)
    states = pr_states or {}

    by_group: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    pr_entries: list[tuple[int, dict[str, Any]]] = []

    for entry in caches:
        key = entry.get("key")
        ref = entry.get("ref")
        if not isinstance(key, str):
            continue
        classified = classify_cache_key(key)
        if classified is None:
            continue
        family, group_key = classified
        if target_ref and ref == target_ref:
            by_group[(family, group_key)].append(entry)
        elif not target_ref:
            by_group[(family, group_key)].append(entry)
        elif prune_stale_prs:
            pr_number = extract_pr_number(ref)
            if pr_number is not None:
                pr_entries.append((pr_number, entry))

    kept: list[dict[str, Any]] = []
    to_delete: list[PruneAction] = []
    stats_accum: dict[str, list[int]] = {
        family: [0, 0, 0, 0] for family in FAMILY_ORDER
    }

    for family, group_key in sorted(by_group):
        entries = sorted(by_group[(family, group_key)], key=_entry_sort_key, reverse=True)
        group_kept = entries[:keep]
        group_delete = entries[keep:]
        kept.extend(group_kept)
        stats_accum[family][0] += len(group_kept)
        stats_accum[family][1] += sum(int(c.get("size_in_bytes") or 0) for c in group_kept)
        for entry in group_delete:
            to_delete.append(PruneAction(entry=entry, family=family, reason=f"superseded in {group_key}"))
            stats_accum[family][2] += 1
            stats_accum[family][3] += int(entry.get("size_in_bytes") or 0)

    if prune_stale_prs:
        pr_entries.sort(key=lambda item: (item[0], _entry_sort_key(item[1])))
        for pr_number, entry in pr_entries:
            state = states.get(pr_number)
            reason: str | None = None
            if state == "closed":
                reason = f"closed PR #{pr_number}"
            else:
                last_activity = parse_iso_timestamp(entry.get("last_accessed_at")) or parse_iso_timestamp(
                    entry.get("created_at")
                )
                if last_activity is not None and (current_time - last_activity) > max_age:
                    age_days = (current_time - last_activity).total_seconds() / 86400.0
                    reason = f"inactive PR #{pr_number} ({age_days:.1f}d > {pr_max_age_days}d)"

            size_bytes = int(entry.get("size_in_bytes") or 0)
            if reason is not None:
                to_delete.append(PruneAction(entry=entry, family="stale-pr", reason=reason))
                stats_accum["stale-pr"][2] += 1
                stats_accum["stale-pr"][3] += size_bytes
            else:
                kept.append(entry)
                stats_accum["stale-pr"][0] += 1
                stats_accum["stale-pr"][1] += size_bytes

    family_stats = {
        family: FamilyStats(
            kept_count=vals[0],
            kept_bytes=vals[1],
            delete_count=vals[2],
            delete_bytes=vals[3],
        )
        for family, vals in stats_accum.items()
        if vals[0] > 0 or vals[2] > 0
    }
    return PrunePlan(kept=kept, to_delete=to_delete, family_stats=family_stats)


def select_superseded_caches(
    caches: list[dict[str, Any]],
    *,
    target_ref: str = "refs/heads/main",
    keep: int = 1,
    pr_states: dict[int, str | None] | None = None,
    pr_max_age_days: int = 3,
    prune_stale_prs: bool = True,
    now: datetime | None = None,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Partition matching managed caches into `(kept, to_delete)`."""
    plan = plan_cache_pruning(
        caches,
        target_ref=target_ref,
        keep=keep,
        pr_states=pr_states,
        pr_max_age_days=pr_max_age_days,
        prune_stale_prs=prune_stale_prs,
        now=now,
    )
    return plan.kept, [action.entry for action in plan.to_delete]


def _gh_bin() -> str:
    return shutil.which("gh") or "gh"


def list_caches(repo: str) -> list[dict[str, Any]]:
    proc = subprocess.run(
        [
            _gh_bin(),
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


def get_pr_state(repo: str, pr_number: int) -> str | None:
    """Query GitHub API for pull request state (`open`, `closed`, or `None` on unknown)."""
    proc = subprocess.run(
        [
            _gh_bin(),
            "api",
            f"repos/{repo}/pulls/{pr_number}",
            "--jq",
            ".state",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        err = proc.stderr.strip() or proc.stdout.strip()
        if "404" in err or "Not Found" in err:
            return "closed"
        return None
    state = proc.stdout.strip().lower()
    if state in ("open", "closed"):
        return state
    return None


def delete_cache(repo: str, cache_id: int) -> tuple[bool, str]:
    proc = subprocess.run(
        [
            _gh_bin(),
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
        description=(
            "Delete superseded rust-target-*, v0-rust-*, and codeql-rust-target-* "
            "GitHub Actions caches on main, plus stale PR caches."
        )
    )
    parser.add_argument(
        "--repo",
        default=os.environ.get("GH_REPO") or os.environ.get("GITHUB_REPOSITORY") or "",
        help="GitHub repository in OWNER/REPO format (defaults to GH_REPO or GITHUB_REPOSITORY).",
    )
    parser.add_argument(
        "--ref",
        default="refs/heads/main",
        help="Git ref whose managed caches should be pruned (default: refs/heads/main).",
    )
    parser.add_argument(
        "--keep",
        type=int,
        default=1,
        help="Number of newest cache entries to retain per lane/prefix (default: 1).",
    )
    parser.add_argument(
        "--pr-max-age-days",
        type=int,
        default=3,
        help="Delete open PR caches inactive longer than this many days (default: 3).",
    )
    parser.add_argument(
        "--no-prune-stale-prs",
        action="store_true",
        help="Disable pruning of closed or inactive refs/pull/*/merge caches.",
    )
    parser.add_argument(
        "--now",
        default="",
        help="Optional ISO-8601 UTC timestamp override for inactivity checks (testing).",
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
    if args.pr_max_age_days < 0:
        print("prune-gha-target-caches: error: --pr-max-age-days must be >= 0.", file=sys.stderr)
        return 2

    now_dt: datetime | None = None
    if args.now:
        now_dt = parse_iso_timestamp(args.now)
        if now_dt is None:
            print(f"prune-gha-target-caches: error: invalid --now timestamp: {args.now}", file=sys.stderr)
            return 2

    try:
        caches = list_caches(args.repo)
    except RuntimeError as exc:
        print(f"prune-gha-target-caches: error: {exc}", file=sys.stderr)
        return 1

    prune_stale_prs = not args.no_prune_stale_prs
    pr_states: dict[int, str | None] = {}
    if prune_stale_prs and args.ref:
        pr_numbers = sorted(
            {
                pr_num
                for entry in caches
                if isinstance(entry.get("key"), str)
                and classify_cache_key(entry["key"]) is not None
                and entry.get("ref") != args.ref
                and (pr_num := extract_pr_number(entry.get("ref"))) is not None
            }
        )
        for pr_num in pr_numbers:
            pr_states[pr_num] = get_pr_state(args.repo, pr_num)

    plan = plan_cache_pruning(
        caches,
        target_ref=args.ref,
        keep=args.keep,
        pr_states=pr_states,
        pr_max_age_days=args.pr_max_age_days,
        prune_stale_prs=prune_stale_prs,
        now=now_dt,
    )
    kept_bytes = sum(int(c.get("size_in_bytes") or 0) for c in plan.kept)
    delete_bytes = sum(int(a.entry.get("size_in_bytes") or 0) for a in plan.to_delete)

    print(
        f"prune-gha-target-caches: found {len(caches)} total caches; "
        f"keeping {len(plan.kept)} ({kept_bytes / (1024 * 1024):.1f} MiB) and "
        f"pruning {len(plan.to_delete)} ({delete_bytes / (1024 * 1024):.1f} MiB) "
        f"managed entries on {args.ref}"
        + (" and stale PR refs." if prune_stale_prs else ".")
    )
    for family in FAMILY_ORDER:
        stats = plan.family_stats.get(family)
        if stats is None:
            continue
        print(
            f"  family={family}: keeping {stats.kept_count} ({stats.kept_bytes / (1024 * 1024):.1f} MiB), "
            f"pruning {stats.delete_count} ({stats.delete_bytes / (1024 * 1024):.1f} MiB)"
        )

    deleted = 0
    skipped = 0
    for action in plan.to_delete:
        entry = action.entry
        cache_id = int(entry["id"])
        key = entry.get("key", "<unknown>")
        ref = entry.get("ref", "<unknown>")
        size_mib = int(entry.get("size_in_bytes") or 0) / (1024 * 1024)
        if args.dry_run:
            print(
                f"  [dry-run] would delete id={cache_id} ({size_mib:.1f} MiB) "
                f"family={action.family} ref={ref} reason={action.reason!r} key={key}"
            )
            continue
        try:
            ok, reason = delete_cache(args.repo, cache_id)
        except RuntimeError as exc:
            print(f"prune-gha-target-caches: error: {exc}", file=sys.stderr)
            return 1
        if ok:
            deleted += 1
            print(
                f"  deleted id={cache_id} ({size_mib:.1f} MiB) "
                f"family={action.family} ref={ref} reason={action.reason!r} key={key}"
            )
        else:
            skipped += 1
            print(
                f"  skipped id={cache_id} ({reason}) "
                f"family={action.family} ref={ref} key={key}"
            )

    if not args.dry_run:
        print(
            f"prune-gha-target-caches: deleted {deleted} superseded cache(s)"
            + (f" ({skipped} already removed)" if skipped else "")
            + "."
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
