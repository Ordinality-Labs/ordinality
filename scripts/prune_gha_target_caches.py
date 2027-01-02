#!/usr/bin/env python3
"""Prune superseded GitHub Actions cache entries on `main` and stale PR refs.

Queries the GitHub Actions Caches API via `gh api`, groups managed entries on
the target git ref (default: `refs/heads/main`) across managed cache families
(`rust-target-*`, `v0-rust-*`, `cargo-registry-packed-*`, `codeql-rust-target-*`,
`scip-cargo-target-*`, `scip-artifact-*`, `scip-ts-node-modules-*`, `scip-python-cli-*`, `scip-typescript-cli-*`,
`spannercg-cli-*`, `action-build`, `cargo-deny-advisory-db-*`, `sentry-sidecar`,
`ord-tui-target-*`, `ord-mcp-target-*`, `aws-lc-prefix-*`,
`aws-lc-primitive-boundary-*`, `appliance-builder-base-*`, `node-cache-*`,
`rust-toolchain-*`, `playwright-chromium-*`, `playwright-venv-*`, `ci-tools-*`,
`homebrew-bash-*`, `neovim-*`, `sccache-gha-*`, `buildkit-index`, `buildkit-gha`
[purged by default when `--buildkit-max-mib 0`]), keeps `--keep` newest per
group, expires aged entries (skipping `--main-max-age-days` for superseded-only
pinned tool/runtime families), and prunes closed/stale PR caches.

Usage:
    python3 scripts/prune-gha-target-caches.py [--repo OWNER/REPO] [--ref refs/heads/main] [--expected-head SHA] [--keep 1] [--main-max-age-days 5] [--sccache-max-mib 256] [--sccache-max-entries 150] [--buildkit-max-mib 0] [--pr-max-age-days 3] [--pr-max-mib 512] [--max-workers 2] [--delete-delay-ms 250] [--max-deletes 500] [--dry-run]
"""

from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

try:
    from scripts.prune_gha_api import (
        COMMIT_SHA_RE, DEFAULT_DELETE_DELAY_MS, RateLimitCoordinator, RetryPolicy,
        _delete_cache_result, _gh_bin, _git_ref_api_path, delete_cache, fetch_pr_states,
        get_pr_state, get_ref_head_sha, is_retryable_gh_error, list_caches_raw,
        list_open_pr_numbers, parse_gh_api_response, parse_retry_after_secs, run_gh_api_with_retry,
    )
except ModuleNotFoundError:
    from prune_gha_api import (
        COMMIT_SHA_RE, DEFAULT_DELETE_DELAY_MS, RateLimitCoordinator, RetryPolicy,
        _delete_cache_result, _gh_bin, _git_ref_api_path, delete_cache, fetch_pr_states,
        get_pr_state, get_ref_head_sha, is_retryable_gh_error, list_caches_raw,
        list_open_pr_numbers, parse_gh_api_response, parse_retry_after_secs, run_gh_api_with_retry,
    )

DEFAULT_MAX_WORKERS = 2
DEFAULT_MAX_DELETES = 500
DEFAULT_SCCACHE_MAX_MIB = 256
DEFAULT_SCCACHE_MAX_ENTRIES = 150
DEFAULT_STALE_HEAD_GRACE_MINUTES = 10
DEFAULT_STALE_HEAD_HIGH_WATER_MIB = 8704

LANE_KEY_RE = re.compile(r"^(rust-target-[^-]+-[^-]+-[^-]+)-")
V0_RUST_KEY_RE = re.compile(r"^(v0-rust-.+?-(?:Linux|Windows|macOS)(?:-(?:X64|X86|ARM64|ARM))?)-", re.IGNORECASE)
CARGO_REGISTRY_PACKED_KEY_RE = re.compile(r"^(cargo-registry-packed-[^-]+-[^-]+)-")
CODEQL_TARGET_KEY_RE = re.compile(r"^(codeql-rust-target-[^-]+-[^-]+)-")
SCIP_CARGO_TARGET_KEY_RE = re.compile(r"^(scip-cargo-target-[^-]+(?:-[^-]+)*-(?:Linux|Windows|macOS)-[^-]+)-.+$", re.IGNORECASE)
SCIP_ARTIFACT_KEY_RE = re.compile(r"^(scip-artifact-[^-]+(?:-[^-]+)*-(?:Linux|Windows|macOS)-[^-]+)-.+$", re.IGNORECASE)
SCIP_TS_NODE_MODULES_KEY_RE = re.compile(r"^(scip-ts-node-modules-[^-]+(?:-[^-]+)*-(?:Linux|Windows|macOS)-[^-]+)-.+$", re.IGNORECASE)
SCIP_CLI_KEY_RE = re.compile(r"^((?:scip-python-cli|scip-typescript-cli|spannercg-cli)-(?:Linux|Windows|macOS)-[^-]+)-.+$", re.IGNORECASE)
ACTION_BUILD_KEY_RE = re.compile(r"^((?:ord-verify-proof-build|ord-verify-proof-deps|ord-verify-proof-target|ord-verify-provenance-build|ord-verify-provenance-deps|ord-verify-provenance-target|pqvcs-sign-build|pqvcs-sign-deps|pqvcs-sign-target|pqvcs-build-firewall)-[^-]+-[^-]+)-")
ADVISORY_DB_KEY_RE = re.compile(r"^(cargo-deny-advisory-db-[^-]+-[^-]+)-")
SENTRY_SIDECAR_KEY_RE = re.compile(r"^(sentry-sidecar-(?:target|cargo-registry-packed|cargo-registry)-(?:Linux|Windows|macOS)-[^-]+)-", re.IGNORECASE)
ORD_TUI_TARGET_KEY_RE = re.compile(r"^(ord-tui-target-(?:Linux|Windows|macOS)-[^-]+)-", re.IGNORECASE)
ORD_MCP_TARGET_KEY_RE = re.compile(r"^(ord-mcp-target-(?:Linux|Windows|macOS)-[^-]+)-", re.IGNORECASE)
ORD_REPLAY_KEY_RE = re.compile(r"^(ord-replay-(?:Linux|Windows|macOS)-[^-]+)-", re.IGNORECASE)
AWS_LC_PREFIX_KEY_RE = re.compile(r"^(aws-lc-prefix|zstd-prefix)-(?:v\d+-)?((?:Linux|Windows|macOS)-[^-]+)-([^-]+)-.+$", re.IGNORECASE)
AWS_LC_PRIMITIVE_BOUNDARY_KEY_RE = re.compile(r"^(aws-lc-primitive-boundary-(?:Linux|Windows|macOS)-[^-]+)-.+$", re.IGNORECASE)
SIMPLE_OS_ARCH_FAMILIES = ("playwright-chromium", "playwright-venv", "ci-tools", "homebrew-bash", "neovim")
SIMPLE_OS_ARCH_KEY_RE = re.compile(r"^((?:playwright-chromium|playwright-venv|ci-tools|homebrew-bash|neovim)-(?:Linux|Windows|macOS)-[^-]+)-.+$", re.IGNORECASE)
APPLIANCE_BUILDER_BASE_KEY_RE = re.compile(r"^(appliance-builder-base-(?:Linux|Windows|macOS)-[^-]+)-.+$", re.IGNORECASE)
NODE_CACHE_KEY_RE = re.compile(r"^(node-cache-(?:Linux|Windows|macOS)-[^-]+-[^-]+(?:-[^-]+)*)-[^-]+$", re.IGNORECASE)
RUST_TOOLCHAIN_KEY_RE = re.compile(r"^rust-toolchain-((?:Linux|Windows|macOS)-[^-]+)-[^-]+(?:-([^-]+(?:-[^-]+)*))?$", re.IGNORECASE)
SCCACHE_GHA_KEY_RE = re.compile(r"^(sccache-gha-[^-]+-[^-]+)-")
DEFAULT_BUILDKIT_MAX_MIB = 0
BUILDKIT_INDEX_KEY_RE = re.compile(r"^index-(.+?)-v?\d+(?:-[^-#]+(?:#\d+)?|#\d+)?$")
BUILDKIT_INDEX_V2_KEY_RE = re.compile(r"^index-(.+?)(?:-[0-9a-f]{8,})?#\d+$|^index-(.+?)-[0-9a-f]{8,}$")
BUILDKIT_INDEX_KNOWN_SCOPES = frozenset({"appliance-container", "buildkit"})
BUILDKIT_BLOB_KEY_RE = re.compile(r"^(?:(?:blob|appliance-container|buildkit)(?:-[^:]+)?-)?(?:sha256:[0-9a-f]{64}|sha384:[0-9a-f]{96}|sha512:[0-9a-f]{128})$")
PR_REF_RE = re.compile(r"^refs/pull/(\d+)/merge$")

# Cache families that store many distinct compilation-unit or layer-blob entries
# under one prefix and must be expired by inactivity age rather than `--keep N`.
AGE_ONLY_FAMILIES = frozenset({"sccache-gha", "buildkit-gha"})

# Retired cache families whose existing entries are unconditionally purged.
RETIRED_FAMILIES = frozenset({"appliance-builder-base"})

# Pinned tool/runtime cache families that retain `--keep` newest entries per
# group indefinitely (deleting only superseded entries, skipping `--main-max-age-days`).
SUPERSEDED_ONLY_FAMILIES = frozenset({"rust-toolchain", "playwright-chromium", "playwright-venv", "ci-tools", "homebrew-bash", "neovim"})

# PR cache key prefixes that are always purged on `refs/pull/*/merge` regardless
# of whether the pull request is open or closed.
PR_ACTION_BUILD_PURGE_PREFIXES = ("ord-verify-proof-build-", "ord-verify-proof-deps-", "ord-verify-provenance-build-", "ord-verify-provenance-deps-", "pqvcs-sign-build-", "pqvcs-sign-deps-")
PR_IMMEDIATE_PURGE_PREFIXES = ("sccache/", "ord-replay-", "appliance-builder-base-", *PR_ACTION_BUILD_PURGE_PREFIXES)


def _is_immediate_pr_purge_key(key: Any) -> bool:
    return isinstance(key, str) and key.startswith(PR_IMMEDIATE_PURGE_PREFIXES)

FAMILY_ORDER = (
    "rust-target", "v0-rust", "cargo-registry-packed", "codeql-rust-target",
    "scip-cargo-target", "scip-artifact", "scip-ts-node-modules", "scip-cli", "action-build", "cargo-deny-advisory-db",
    "sentry-sidecar", "ord-tui-target", "ord-mcp-target", "ord-replay",
    "aws-lc-prefix", "zstd-prefix", "aws-lc-primitive-boundary", "appliance-builder-base",
    "node-cache", "rust-toolchain", "playwright-chromium", "playwright-venv",
    "ci-tools", "homebrew-bash", "neovim", "sccache-gha", "buildkit-index", "buildkit-gha",
    "stale-pr",
)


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
    unclassified_count: int = 0
    unclassified_bytes: int = 0


_PREFIX_KEY_MATCHERS: tuple[tuple[str | tuple[str, ...], str, re.Pattern[str]], ...] = (
    ("rust-target-", "rust-target", LANE_KEY_RE),
    ("v0-rust-", "v0-rust", V0_RUST_KEY_RE),
    ("cargo-registry-packed-", "cargo-registry-packed", CARGO_REGISTRY_PACKED_KEY_RE),
    ("codeql-rust-target-", "codeql-rust-target", CODEQL_TARGET_KEY_RE),
    ("scip-cargo-target-", "scip-cargo-target", SCIP_CARGO_TARGET_KEY_RE),
    ("scip-artifact-", "scip-artifact", SCIP_ARTIFACT_KEY_RE),
    ("scip-ts-node-modules-", "scip-ts-node-modules", SCIP_TS_NODE_MODULES_KEY_RE),
    (("scip-python-cli-", "scip-typescript-cli-", "spannercg-cli-"), "scip-cli", SCIP_CLI_KEY_RE),
    ((*PR_ACTION_BUILD_PURGE_PREFIXES, "ord-verify-proof-target-", "ord-verify-provenance-target-", "pqvcs-sign-target-", "pqvcs-build-firewall-"), "action-build", ACTION_BUILD_KEY_RE),
    ("cargo-deny-advisory-db-", "cargo-deny-advisory-db", ADVISORY_DB_KEY_RE),
    (("sentry-sidecar-target-", "sentry-sidecar-cargo-registry-"), "sentry-sidecar", SENTRY_SIDECAR_KEY_RE),
    ("ord-tui-target-", "ord-tui-target", ORD_TUI_TARGET_KEY_RE),
    ("ord-mcp-target-", "ord-mcp-target", ORD_MCP_TARGET_KEY_RE),
    ("ord-replay-", "ord-replay", ORD_REPLAY_KEY_RE),
    ("aws-lc-primitive-boundary-", "aws-lc-primitive-boundary", AWS_LC_PRIMITIVE_BOUNDARY_KEY_RE),
    ("appliance-builder-base-", "appliance-builder-base", APPLIANCE_BUILDER_BASE_KEY_RE),
    ("node-cache-", "node-cache", NODE_CACHE_KEY_RE),
    ("sccache-gha-", "sccache-gha", SCCACHE_GHA_KEY_RE),
)


def classify_cache_key(cache_key: str) -> tuple[str, str] | None:
    """Classify a managed cache key into `(family, group_key)` or `None`.

    Returns `None` for excluded/legacy unmanaged keys (`ord-verify-proof-toolchain-*`,
    `ord-verify-provenance-toolchain-*`, `mold-*`, `cargo-deny-*`, `gitleaks-cache-*`,
    `cargo-nextest-*`).
    """
    for prefix, family, pattern in _PREFIX_KEY_MATCHERS:
        if cache_key.startswith(prefix):
            match = pattern.match(cache_key)
            return (family, match.group(1)) if match else None
    for family in SIMPLE_OS_ARCH_FAMILIES:
        if cache_key.startswith(f"{family}-"):
            match = SIMPLE_OS_ARCH_KEY_RE.match(cache_key)
            return (family, match.group(1)) if match else None
    if cache_key.startswith("rust-toolchain-"):
        match = RUST_TOOLCHAIN_KEY_RE.match(cache_key)
        if not match:
            return None
        extra = match.group(2)
        return ("rust-toolchain", f"rust-toolchain-{match.group(1)}-{extra}" if extra else f"rust-toolchain-{match.group(1)}")
    if cache_key.startswith(("aws-lc-prefix-", "zstd-prefix-")):
        match = AWS_LC_PREFIX_KEY_RE.match(cache_key)
        return (match.group(1), f"{match.group(1)}-{match.group(2)}-{match.group(3)}") if match else None
    if cache_key.startswith("sccache/"):
        return ("sccache-gha", "sccache/")
    if cache_key.startswith("index-"):
        match = BUILDKIT_INDEX_KEY_RE.match(cache_key)
        if match:
            return ("buildkit-index", f"index-{match.group(1)}")
        v2_match = BUILDKIT_INDEX_V2_KEY_RE.match(cache_key)
        if v2_match:
            return ("buildkit-index", f"index-{v2_match.group(1) or v2_match.group(2)}")
        scope = cache_key[len("index-") :]
        return ("buildkit-index", f"index-{scope}") if scope in BUILDKIT_INDEX_KNOWN_SCOPES else None
    if (cache_key.startswith("buildkit-") and len(cache_key) > len("buildkit-")) or BUILDKIT_BLOB_KEY_RE.match(cache_key):
        return ("buildkit-gha", "buildkit-")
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
        return parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


def _entry_sort_key(entry: dict[str, Any]) -> tuple[str, str, int]:
    return (
        str(entry.get("created_at") or ""),
        str(entry.get("last_accessed_at") or ""),
        int(entry.get("id") or 0),
    )


def _lru_sort_key(entry: dict[str, Any]) -> tuple[datetime, datetime, int]:
    epoch_min = datetime.min.replace(tzinfo=UTC)
    created = parse_iso_timestamp(entry.get("created_at")) or epoch_min
    last_activity = parse_iso_timestamp(entry.get("last_accessed_at")) or created
    return (last_activity, created, int(entry.get("id") or 0))


def _sccache_eviction_sort_key(entry: dict[str, Any]) -> tuple[int, datetime, datetime, int]:
    """Order never-reused entries oldest-first before reused entries ordered by LRU."""
    epoch_min = datetime.min.replace(tzinfo=UTC)
    created = parse_iso_timestamp(entry.get("created_at"))
    last_accessed = parse_iso_timestamp(entry.get("last_accessed_at"))
    created_dt = created or epoch_min
    entry_id = int(entry.get("id") or 0)
    if last_accessed is None or (created is not None and last_accessed <= created):
        return (0, created_dt, last_accessed or created_dt, entry_id)
    return (1, last_accessed, created_dt, entry_id)


def _dedupe_caches_by_id(caches: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Deduplicate cache records by integer `id`, keeping the highest `_entry_sort_key()`."""
    by_id: dict[int, int] = {}
    deduped: list[dict[str, Any]] = []
    for entry in caches:
        raw_id = entry.get("id")
        if raw_id is None or isinstance(raw_id, bool):
            deduped.append(entry)
            continue
        try:
            cache_id = int(raw_id)
        except (TypeError, ValueError):
            deduped.append(entry)
            continue
        existing_idx = by_id.get(cache_id)
        if existing_idx is None:
            by_id[cache_id] = len(deduped)
            deduped.append(entry)
        elif _entry_sort_key(entry) > _entry_sort_key(deduped[existing_idx]):
            deduped[existing_idx] = entry
    return deduped


def plan_cache_pruning(
    caches: list[dict[str, Any]],
    *,
    target_ref: str = "refs/heads/main",
    keep: int = 1,
    main_max_age_days: int = 5,
    sccache_max_mib: int = DEFAULT_SCCACHE_MAX_MIB,
    sccache_max_entries: int = DEFAULT_SCCACHE_MAX_ENTRIES,
    buildkit_max_mib: int = DEFAULT_BUILDKIT_MAX_MIB,
    pr_states: dict[int, str | None] | None = None,
    pr_max_age_days: int = 3,
    pr_max_mib: int = 512,
    prune_stale_prs: bool = True,
    now: datetime | None = None,
) -> PrunePlan:
    """Partition managed caches on `target_ref` and all caches on stale PR refs into a plan."""
    current_time = now if now is not None else datetime.now(UTC)
    if current_time.tzinfo is None:
        current_time = current_time.replace(tzinfo=UTC)
    main_max_age = timedelta(days=main_max_age_days) if main_max_age_days > 0 else None
    max_age = timedelta(days=pr_max_age_days)
    states = pr_states or {}

    by_group: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    pr_entries: list[tuple[int, dict[str, Any]]] = []
    unclassified_count = 0
    unclassified_bytes = 0

    for entry in _dedupe_caches_by_id(caches):
        key = entry.get("key")
        ref = entry.get("ref")
        if not isinstance(key, str):
            continue
        if target_ref and ref != target_ref:
            if prune_stale_prs:
                pr_number = extract_pr_number(ref)
                if pr_number is not None:
                    pr_entries.append((pr_number, entry))
            continue
        classified = classify_cache_key(key)
        if classified is None:
            unclassified_count += 1
            unclassified_bytes += int(entry.get("size_in_bytes") or 0)
            continue
        family, group_key = classified
        by_group[(family, group_key)].append(entry)

    kept: list[dict[str, Any]] = []
    to_delete: list[PruneAction] = []
    retained_sccache: list[tuple[str, dict[str, Any]]] = []
    retained_buildkit: list[tuple[str, dict[str, Any]]] = []
    stats_accum: dict[str, list[int]] = {
        family: [0, 0, 0, 0] for family in FAMILY_ORDER
    }

    for family, group_key in sorted(by_group):
        entries = sorted(by_group[(family, group_key)], key=_entry_sort_key, reverse=True)
        if family in RETIRED_FAMILIES:
            for entry in entries:
                to_delete.append(
                    PruneAction(
                        entry=entry,
                        family=family,
                        reason=f"retired {family} cache family (migrated to GHCR)",
                    )
                )
                stats_accum[family][2] += 1
                stats_accum[family][3] += int(entry.get("size_in_bytes") or 0)
            continue
        if family in ("buildkit-gha", "buildkit-index") and buildkit_max_mib == 0:
            for entry in entries:
                to_delete.append(
                    PruneAction(
                        entry=entry,
                        family=family,
                        reason="retired buildkit cache family (buildkit_max_mib=0)",
                    )
                )
                stats_accum[family][2] += 1
                stats_accum[family][3] += int(entry.get("size_in_bytes") or 0)
            continue
        if family in AGE_ONLY_FAMILIES:
            group_kept = entries
            group_delete = []
        else:
            group_kept = entries[:keep]
            group_delete = entries[keep:]
        for entry in group_kept:
            size_bytes = int(entry.get("size_in_bytes") or 0)
            expired_reason: str | None = None
            if main_max_age is not None and family not in SUPERSEDED_ONLY_FAMILIES:
                last_activity = parse_iso_timestamp(entry.get("last_accessed_at")) or parse_iso_timestamp(
                    entry.get("created_at")
                )
                if last_activity is not None and (current_time - last_activity) > main_max_age:
                    age_days = (current_time - last_activity).total_seconds() / 86400.0
                    expired_reason = (
                        f"stale main cache in {group_key} ({age_days:.1f}d > {main_max_age_days}d)"
                    )
            if expired_reason is not None:
                to_delete.append(PruneAction(entry=entry, family=family, reason=expired_reason))
                stats_accum[family][2] += 1
                stats_accum[family][3] += size_bytes
            elif family == "sccache-gha":
                retained_sccache.append((group_key, entry))
            elif family == "buildkit-gha":
                retained_buildkit.append((group_key, entry))
            else:
                kept.append(entry)
                stats_accum[family][0] += 1
                stats_accum[family][1] += size_bytes
        for entry in group_delete:
            to_delete.append(PruneAction(entry=entry, family=family, reason=f"superseded in {group_key}"))
            stats_accum[family][2] += 1
            stats_accum[family][3] += int(entry.get("size_in_bytes") or 0)

    for family, retained_entries, max_mib, max_entries, sort_key_fn, label in (
        ("sccache-gha", retained_sccache, sccache_max_mib, sccache_max_entries, _sccache_eviction_sort_key, "sccache"),
        ("buildkit-gha", retained_buildkit, buildkit_max_mib, 0, _lru_sort_key, "buildkit"),
    ):
        if not retained_entries:
            continue
        budget_bytes = max_mib * 1024 * 1024 if max_mib > 0 else None
        entry_limit = max_entries if max_entries > 0 else None
        total_bytes = sum(int(entry.get("size_in_bytes") or 0) for _, entry in retained_entries)
        remaining_count = len(retained_entries)
        evicted_objs: set[int] = set()
        if (budget_bytes is not None and total_bytes > budget_bytes) or (
            entry_limit is not None and remaining_count > entry_limit
        ):
            for group_key, entry in sorted(retained_entries, key=lambda item: sort_key_fn(item[1])):
                over_bytes = budget_bytes is not None and total_bytes > budget_bytes
                over_entries = entry_limit is not None and remaining_count > entry_limit
                if not over_bytes and not over_entries:
                    break
                size_bytes = int(entry.get("size_in_bytes") or 0)
                total_bytes -= size_bytes
                remaining_count -= 1
                evicted_objs.add(id(entry))
                if over_entries and over_bytes:
                    reason = f"{label} entry cap and budget exceeded in {group_key} (> {entry_limit} entries, > {max_mib} MiB)"
                elif over_entries:
                    reason = f"{label} entry cap exceeded in {group_key} (> {entry_limit} entries)"
                else:
                    reason = f"{label} budget exceeded in {group_key} (> {max_mib} MiB)"
                to_delete.append(PruneAction(entry=entry, family=family, reason=reason))
                stats_accum[family][2] += 1
                stats_accum[family][3] += size_bytes
        for _, entry in retained_entries:
            if id(entry) in evicted_objs:
                continue
            size_bytes = int(entry.get("size_in_bytes") or 0)
            kept.append(entry)
            stats_accum[family][0] += 1
            stats_accum[family][1] += size_bytes

    if prune_stale_prs:
        pr_entries.sort(key=lambda item: (item[0], _entry_sort_key(item[1])))
        open_pr_managed_groups: dict[tuple[int, str, str], list[dict[str, Any]]] = defaultdict(list)
        retained_open_pr: list[tuple[int, dict[str, Any]]] = []
        for pr_number, entry in pr_entries:
            key = entry.get("key")
            state = states.get(pr_number)
            reason: str | None = None
            if isinstance(key, str) and key.startswith("sccache/"):
                reason = f"PR sccache entry on PR #{pr_number}"
            elif isinstance(key, str) and key.startswith("ord-replay-"):
                reason = f"PR ord-replay entry on PR #{pr_number}"
            elif isinstance(key, str) and key.startswith("appliance-builder-base-"):
                reason = f"retired appliance-builder-base entry on PR #{pr_number}"
            elif isinstance(key, str) and key.startswith(PR_ACTION_BUILD_PURGE_PREFIXES):
                reason = f"PR action-build entry on PR #{pr_number}"
            elif state == "closed":
                reason = f"closed PR #{pr_number}"
            else:
                last_activity = parse_iso_timestamp(entry.get("last_accessed_at")) or parse_iso_timestamp(entry.get("created_at"))
                if last_activity is not None and (current_time - last_activity) > max_age:
                    age_days = (current_time - last_activity).total_seconds() / 86400.0
                    reason = f"inactive PR #{pr_number} ({age_days:.1f}d > {pr_max_age_days}d)"

            size_bytes = int(entry.get("size_in_bytes") or 0)
            if reason is not None:
                to_delete.append(PruneAction(entry=entry, family="stale-pr", reason=reason))
                stats_accum["stale-pr"][2] += 1
                stats_accum["stale-pr"][3] += size_bytes
                continue

            classified = classify_cache_key(str(entry["key"]))
            if classified is not None and classified[0] not in AGE_ONLY_FAMILIES:
                family, group_key = classified
                open_pr_managed_groups[(pr_number, family, group_key)].append(entry)
            else:
                retained_open_pr.append((pr_number, entry))

        for pr_number, family, group_key in sorted(open_pr_managed_groups):
            entries = sorted(open_pr_managed_groups[(pr_number, family, group_key)], key=_entry_sort_key, reverse=True)
            group_kept = entries[:keep]
            group_delete = entries[keep:]
            for entry in group_kept:
                retained_open_pr.append((pr_number, entry))
            for entry in group_delete:
                to_delete.append(PruneAction(entry=entry, family="stale-pr", reason=f"superseded on PR #{pr_number} in {group_key}"))
                stats_accum["stale-pr"][2] += 1
                stats_accum["stale-pr"][3] += int(entry.get("size_in_bytes") or 0)

        if retained_open_pr:
            pr_budget_bytes = pr_max_mib * 1024 * 1024 if pr_max_mib > 0 else None
            total_pr_bytes = sum(int(entry.get("size_in_bytes") or 0) for _, entry in retained_open_pr)
            evicted_pr_objs: set[int] = set()
            if pr_budget_bytes is not None and total_pr_bytes > pr_budget_bytes:
                for pr_number, entry in sorted(retained_open_pr, key=lambda item: _lru_sort_key(item[1])):
                    if total_pr_bytes <= pr_budget_bytes:
                        break
                    size_bytes = int(entry.get("size_in_bytes") or 0)
                    total_pr_bytes -= size_bytes
                    evicted_pr_objs.add(id(entry))
                    to_delete.append(PruneAction(entry=entry, family="stale-pr", reason=f"PR cache budget exceeded on PR #{pr_number} (> {pr_max_mib} MiB)"))
                    stats_accum["stale-pr"][2] += 1
                    stats_accum["stale-pr"][3] += size_bytes
            for _, entry in retained_open_pr:
                if id(entry) in evicted_pr_objs:
                    continue
                size_bytes = int(entry.get("size_in_bytes") or 0)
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
    return PrunePlan(kept=kept, to_delete=to_delete, family_stats=family_stats, unclassified_count=unclassified_count, unclassified_bytes=unclassified_bytes)


def list_caches(
    repo: str,
    *,
    coordinator: RateLimitCoordinator | None = None,
) -> list[dict[str, Any]]:
    return _dedupe_caches_by_id(list_caches_raw(repo, coordinator=coordinator))


def filter_stale_head_plan(
    plan: PrunePlan,
    caches: list[dict[str, Any]],
    *,
    grace_minutes: int = DEFAULT_STALE_HEAD_GRACE_MINUTES,
    high_water_mib: int = DEFAULT_STALE_HEAD_HIGH_WATER_MIB,
    now: datetime | None = None,
) -> tuple[PrunePlan, bool, int]:
    """Restrict a prune plan for a stale `--expected-head` run to safe superseded deletions."""
    current_time = now if now is not None else datetime.now(UTC)
    if current_time.tzinfo is None:
        current_time = current_time.replace(tzinfo=UTC)
    grace_delta = timedelta(minutes=grace_minutes)
    total_repo_bytes = sum(int(c.get("size_in_bytes") or 0) for c in _dedupe_caches_by_id(caches))
    high_water_triggered = high_water_mib > 0 and total_repo_bytes > (high_water_mib * 1024 * 1024)

    kept = list(plan.kept)
    to_delete: list[PruneAction] = []
    protected_recent = 0
    stats_accum: dict[str, list[int]] = {
        family: [fs.kept_count, fs.kept_bytes, 0, 0] for family, fs in plan.family_stats.items()
    }
    for action in plan.to_delete:
        size_bytes = int(action.entry.get("size_in_bytes") or 0)
        stats = stats_accum.setdefault(action.family, [0, 0, 0, 0])
        is_superseded = action.family != "stale-pr" and action.reason.startswith("superseded in ")
        allow_delete = False
        if is_superseded:
            if high_water_triggered:
                allow_delete = True
            else:
                created_at = parse_iso_timestamp(action.entry.get("created_at")) or parse_iso_timestamp(
                    action.entry.get("last_accessed_at")
                )
                if created_at is not None and (current_time - created_at) > grace_delta:
                    allow_delete = True
                else:
                    protected_recent += 1
        if allow_delete:
            to_delete.append(action)
            stats[2] += 1
            stats[3] += size_bytes
        else:
            kept.append(action.entry)
            stats[0] += 1
            stats[1] += size_bytes

    family_stats = {
        family: FamilyStats(kept_count=v[0], kept_bytes=v[1], delete_count=v[2], delete_bytes=v[3])
        for family, v in stats_accum.items()
        if v[0] > 0 or v[2] > 0
    }
    filtered_plan = PrunePlan(kept=kept, to_delete=to_delete, family_stats=family_stats, unclassified_count=plan.unclassified_count, unclassified_bytes=plan.unclassified_bytes)
    return filtered_plan, high_water_triggered, protected_recent


def select_deletions_for_run(
    actions: list[PruneAction],
    max_deletes: int,
) -> tuple[list[PruneAction], list[PruneAction]]:
    """Cap planned deletions to `max_deletes` (0 = unlimited), prioritizing largest then oldest."""
    if max_deletes <= 0 or len(actions) <= max_deletes:
        return list(actions), []

    ranked = sorted(
        actions,
        key=lambda action: (
            -int(action.entry.get("size_in_bytes") or 0),
            _lru_sort_key(action.entry),
        ),
    )
    return ranked[:max_deletes], ranked[max_deletes:]


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Delete superseded or stale rust-target-*, v0-rust-*, cargo-registry-packed-*, codeql-rust-target-*, "
            "scip-cargo-target-*, scip-artifact-*, scip-ts-node-modules-*, scip-python-cli-*, scip-typescript-cli-*, spannercg-cli-*, ord-verify-proof-build-*, "
            "ord-verify-provenance-build-*, pqvcs-sign-build-*, pqvcs-build-firewall-*, cargo-deny-advisory-db-*, "
            "sentry-sidecar-target-*, sentry-sidecar-cargo-registry-*, ord-tui-target-*, aws-lc-prefix-*, "
            "aws-lc-primitive-boundary-*, appliance-builder-base-*, node-cache-*, rust-toolchain-*, "
            "playwright-chromium-*, playwright-venv-*, ci-tools-*, homebrew-bash-*, neovim-*, "
            "sccache-gha-*, index-<scope>-*, and buildkit-* "
            "GitHub Actions caches on main, plus all caches on stale PR refs."
        )
    )
    parser.add_argument("--repo", default=os.environ.get("GH_REPO") or os.environ.get("GITHUB_REPOSITORY") or "", help="GitHub repository in OWNER/REPO format (defaults to GH_REPO or GITHUB_REPOSITORY).")
    parser.add_argument("--ref", default="refs/heads/main", help="Git ref whose managed caches should be pruned (default: refs/heads/main).")
    parser.add_argument("--expected-head", default="", help="Optional 40-char commit SHA expected at --ref; if the remote ref head differs, restrict pruning to safe superseded entries.")
    parser.add_argument("--stale-head-grace-minutes", type=int, default=DEFAULT_STALE_HEAD_GRACE_MINUTES, help=f"Protect superseded caches created within this many minutes during stale-head runs (default: {DEFAULT_STALE_HEAD_GRACE_MINUTES}).")
    parser.add_argument("--stale-head-high-water-mib", type=int, default=DEFAULT_STALE_HEAD_HIGH_WATER_MIB, help=f"Total repo cache MiB threshold above which stale-head runs prune superseded entries regardless of grace window (0 to disable; default: {DEFAULT_STALE_HEAD_HIGH_WATER_MIB}).")
    parser.add_argument("--keep", type=int, default=1, help="Number of newest cache entries to retain per lane/prefix (default: 1).")
    parser.add_argument("--main-max-age-days", type=int, default=5, help="Delete managed target-ref caches inactive longer than this many days (0 to disable; default: 5).")
    parser.add_argument("--sccache-max-mib", type=int, default=DEFAULT_SCCACHE_MAX_MIB, help=f"Maximum retained MiB for target-ref sccache/ caches after age expiry (0 to disable; default: {DEFAULT_SCCACHE_MAX_MIB}).")
    parser.add_argument("--sccache-max-entries", type=int, default=DEFAULT_SCCACHE_MAX_ENTRIES, help=f"Maximum retained target-ref sccache/ cache entries after age expiry (0 to disable; default: {DEFAULT_SCCACHE_MAX_ENTRIES}).")
    parser.add_argument("--buildkit-max-mib", type=int, default=DEFAULT_BUILDKIT_MAX_MIB, help=f"Maximum retained MiB for target-ref BuildKit GHA caches after age expiry (0 purges all buildkit-gha and buildkit-index entries; default: {DEFAULT_BUILDKIT_MAX_MIB}).")
    parser.add_argument("--pr-max-age-days", type=int, default=3, help="Delete open PR caches inactive longer than this many days (default: 3).")
    parser.add_argument("--pr-max-mib", type=int, default=512, help="Maximum retained MiB across remaining open-PR caches after age/dedupe pruning (0 to disable; default: 512).")
    parser.add_argument("--max-workers", type=int, default=DEFAULT_MAX_WORKERS, help=f"Maximum concurrent gh api worker threads for PR lookups and deletions (default: {DEFAULT_MAX_WORKERS}).")
    parser.add_argument("--delete-delay-ms", type=int, default=DEFAULT_DELETE_DELAY_MS, help=f"Minimum delay in milliseconds between DELETE API requests across workers (0 to disable; default: {DEFAULT_DELETE_DELAY_MS}).")
    parser.add_argument("--max-deletes", type=int, default=DEFAULT_MAX_DELETES, help=f"Maximum cache deletions to perform in a single run, prioritizing largest then oldest entries and deferring any remainder with exit code 0 (0 for unlimited; default: {DEFAULT_MAX_DELETES}).")
    parser.add_argument("--no-prune-stale-prs", action="store_true", help="Disable pruning of closed or inactive refs/pull/*/merge caches.")
    parser.add_argument("--now", default="", help="Optional ISO-8601 UTC timestamp override for inactivity checks (testing).")
    parser.add_argument("--dry-run", action="store_true", help="Print planned deletions without calling DELETE.")
    args = parser.parse_args(argv)

    if not args.repo:
        print("prune-gha-target-caches: error: --repo or GITHUB_REPOSITORY is required.", file=sys.stderr)
        return 2
    for flag, val, minimum in (
        ("--keep", args.keep, 1),
        ("--main-max-age-days", args.main_max_age_days, 0),
        ("--sccache-max-mib", args.sccache_max_mib, 0),
        ("--sccache-max-entries", args.sccache_max_entries, 0),
        ("--buildkit-max-mib", args.buildkit_max_mib, 0),
        ("--pr-max-age-days", args.pr_max_age_days, 0),
        ("--pr-max-mib", args.pr_max_mib, 0),
        ("--max-workers", args.max_workers, 1),
        ("--delete-delay-ms", args.delete_delay_ms, 0),
        ("--max-deletes", args.max_deletes, 0),
        ("--stale-head-grace-minutes", args.stale_head_grace_minutes, 0),
        ("--stale-head-high-water-mib", args.stale_head_high_water_mib, 0),
    ):
        if val < minimum:
            print(f"prune-gha-target-caches: error: {flag} must be >= {minimum}.", file=sys.stderr)
            return 2

    coordinator = RateLimitCoordinator(delete_delay_secs=args.delete_delay_ms / 1000.0)

    now_dt: datetime | None = None
    if args.now:
        now_dt = parse_iso_timestamp(args.now)
        if now_dt is None:
            print(f"prune-gha-target-caches: error: invalid --now timestamp: {args.now}", file=sys.stderr)
            return 2
    effective_now = now_dt if now_dt is not None else datetime.now(UTC)

    stale_head = False
    expected_head = args.expected_head.strip().lower()
    if expected_head:
        if not args.ref:
            print("prune-gha-target-caches: error: --expected-head requires --ref.", file=sys.stderr)
            return 2
        if not COMMIT_SHA_RE.fullmatch(expected_head):
            print(f"prune-gha-target-caches: error: invalid --expected-head SHA: {args.expected_head}", file=sys.stderr)
            return 2
        try:
            current_head = get_ref_head_sha(args.repo, args.ref, coordinator=coordinator)
        except RuntimeError as exc:
            print(f"prune-gha-target-caches: error: {exc}", file=sys.stderr)
            return 1
        if current_head != expected_head:
            stale_head = True
            print(
                f"prune-gha-target-caches: {args.ref} is at {current_head} (expected {expected_head}); "
                f"restricting pruning to superseded caches (grace={args.stale_head_grace_minutes}m, "
                f"high-water={args.stale_head_high_water_mib} MiB)."
            )

    try:
        caches = list_caches(args.repo, coordinator=coordinator)
    except RuntimeError as exc:
        print(f"prune-gha-target-caches: error: {exc}", file=sys.stderr)
        return 1

    prune_stale_prs = (not args.no_prune_stale_prs) and (not stale_head)
    pr_states: dict[int, str | None] = {}
    if prune_stale_prs and args.ref:
        pr_numbers = sorted(
            {
                pr_num
                for entry in caches
                if isinstance(entry.get("key"), str)
                and not _is_immediate_pr_purge_key(entry["key"])
                and entry.get("ref") != args.ref
                and (pr_num := extract_pr_number(entry.get("ref"))) is not None
            }
        )
        pr_states = fetch_pr_states(
            args.repo,
            pr_numbers,
            max_workers=args.max_workers,
            coordinator=coordinator,
        )

    plan = plan_cache_pruning(
        caches,
        target_ref=args.ref,
        keep=args.keep,
        main_max_age_days=args.main_max_age_days,
        sccache_max_mib=args.sccache_max_mib,
        sccache_max_entries=args.sccache_max_entries,
        buildkit_max_mib=args.buildkit_max_mib,
        pr_states=pr_states,
        pr_max_age_days=args.pr_max_age_days,
        pr_max_mib=args.pr_max_mib,
        prune_stale_prs=prune_stale_prs,
        now=effective_now,
    )
    if stale_head:
        plan, high_water_triggered, protected_recent = filter_stale_head_plan(
            plan,
            caches,
            grace_minutes=args.stale_head_grace_minutes,
            high_water_mib=args.stale_head_high_water_mib,
            now=effective_now,
        )
        if high_water_triggered:
            total_mib = sum(int(c.get("size_in_bytes") or 0) for c in caches) / (1024 * 1024)
            print(
                f"prune-gha-target-caches: high-water threshold exceeded "
                f"({total_mib:.1f} MiB > {args.stale_head_high_water_mib} MiB); "
                "pruning all superseded target-ref caches."
            )
        elif protected_recent:
            print(
                f"prune-gha-target-caches: protected {protected_recent} recent superseded cache(s) "
                f"within the {args.stale_head_grace_minutes}m stale-head grace window."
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
    print(
        f"  unclassified on {args.ref or 'all refs'}: "
        f"{plan.unclassified_count} ({plan.unclassified_bytes / (1024 * 1024):.1f} MiB)"
    )

    selected_deletes, deferred_deletes = select_deletions_for_run(plan.to_delete, args.max_deletes)
    if deferred_deletes:
        deferred_bytes = sum(int(a.entry.get("size_in_bytes") or 0) for a in deferred_deletes)
        print(
            f"prune-gha-target-caches: deferring {len(deferred_deletes)} planned deletion(s) "
            f"({deferred_bytes / (1024 * 1024):.1f} MiB) to the next run (--max-deletes={args.max_deletes})."
        )

    if args.dry_run:
        for action in selected_deletes:
            entry = action.entry
            cache_id = int(entry["id"])
            key = entry.get("key", "<unknown>")
            ref = entry.get("ref", "<unknown>")
            size_mib = int(entry.get("size_in_bytes") or 0) / (1024 * 1024)
            print(
                f"  [dry-run] would delete id={cache_id} ({size_mib:.1f} MiB) "
                f"family={action.family} ref={ref} reason={action.reason!r} key={key}"
            )
        return 0

    deleted = 0
    skipped = 0
    errors: list[str] = []
    if selected_deletes:
        worker_count = min(args.max_workers, len(selected_deletes))
        if worker_count == 1:
            results = [
                (
                    action,
                    _delete_cache_result(args.repo, int(action.entry["id"]), coordinator=coordinator),
                )
                for action in selected_deletes
            ]
        else:
            with ThreadPoolExecutor(max_workers=worker_count) as executor:
                submitted = [
                    (
                        action,
                        executor.submit(
                            _delete_cache_result,
                            args.repo,
                            int(action.entry["id"]),
                            coordinator=coordinator,
                        ),
                    )
                    for action in selected_deletes
                ]
                results = [(action, future.result()) for action, future in submitted]

        for action, (ok, reason, error_msg) in results:
            entry = action.entry
            cache_id = int(entry["id"])
            key = entry.get("key", "<unknown>")
            ref = entry.get("ref", "<unknown>")
            size_mib = int(entry.get("size_in_bytes") or 0) / (1024 * 1024)
            if error_msg is not None:
                errors.append(error_msg)
                print(f"prune-gha-target-caches: error: {error_msg}", file=sys.stderr)
            elif ok:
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

    if errors:
        return 1

    print(
        f"prune-gha-target-caches: deleted {deleted} cache(s)"
        + (f" ({skipped} already removed)" if skipped else "")
        + (f", deferred {len(deferred_deletes)} to next run" if deferred_deletes else "")
        + "."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
