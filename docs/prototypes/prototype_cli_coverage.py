#!/usr/bin/env python3
"""Dynamic CLI-family-to-prototype coverage audit backed by load_ord_cli_schema()."""

from __future__ import annotations

from pathlib import Path
import re
from typing import Mapping, Sequence

try:
    from docs.prototypes.prototype_content_audit import (
        CLI_COMMAND_DIRS,
        CLI_RS,
        CLI_SCAN_EXTENSIONS,
        collect_prototype_files,
        load_ord_cli_schema,
    )
except ModuleNotFoundError:
    from prototype_content_audit import (  # type: ignore[import-not-found,no-redef]
        CLI_COMMAND_DIRS,
        CLI_RS,
        CLI_SCAN_EXTENSIONS,
        collect_prototype_files,
        load_ord_cli_schema,
    )

# Explicit, documented exclusion list for multi-subcommand CLI families that are
# non-UI, terminal-first, or low-level utilities not modeled as dedicated panels.
CLI_FAMILY_PROTOTYPE_EXCLUSIONS: dict[str, str] = {
    "bisect": "Interactive binary search over revision history; terminal-first diagnostic command.",
    "bookmark": "Alias family for local pointer management; reflected via Git Bridge ref mappings.",
    "branch": "Local branch CRUD commands; reflected via repository selector and Git Bridge refs.",
    "config": "Local TOML configuration get/set/unset commands; non-UI settings utility.",
    "file": "Low-level file listing, search, and object inspection commands; non-UI utility.",
    "shelve": "Temporary local patch shelf commands; deferred until shelving UX is prioritized.",
    "sparse": "Sparse-checkout working-copy path filter commands; filesystem-level CLI utility.",
    "stash": "Compatibility alias for temporary patch shelving; deferred alongside shelve.",
    "tag": "Release tag CRUD commands; low-level pointer management without a dedicated panel.",
    "workspace": "Multi-worktree directory management commands; filesystem-level CLI utility.",
}


def audit_cli_family_prototype_coverage(
    prototype_dir: Path,
    cli_rs: Path = CLI_RS,
    cli_command_dirs: Path | Sequence[Path] = CLI_COMMAND_DIRS,
    exclusions: Mapping[str, str] | None = None,
) -> dict[str, object]:
    """Compare live multi-subcommand CLI families against prototype references and exclusions."""
    exclusion_map = dict(CLI_FAMILY_PROTOTYPE_EXCLUSIONS if exclusions is None else exclusions)
    _, commands = load_ord_cli_schema(cli_rs, cli_command_dirs)
    live_families = sorted(name for name, spec in commands.items() if spec.subcommands)

    prototype_texts: list[tuple[str, str]] = []
    for path in collect_prototype_files(prototype_dir, CLI_SCAN_EXTENSIONS):
        rel = path.relative_to(prototype_dir).as_posix()
        prototype_texts.append((rel, path.read_text(encoding="utf-8", errors="ignore")))

    covered: list[str] = []
    covered_sources: dict[str, list[str]] = {}
    excluded: dict[str, str] = {}
    uncategorized: list[str] = []

    for family in live_families:
        pattern = re.compile(rf"\bord\s+{re.escape(family)}\b")
        hits = [rel for rel, text in prototype_texts if pattern.search(text)]
        if hits:
            covered.append(family)
            covered_sources[family] = hits
        elif family in exclusion_map:
            excluded[family] = exclusion_map[family]
        else:
            uncategorized.append(family)

    live_set = set(live_families)
    covered_set = set(covered)
    stale_exclusions = sorted(
        fam for fam in exclusion_map if fam not in live_set or fam in covered_set
    )

    total_families = len(live_families)
    covered_count = len(covered)
    excluded_count = len(excluded)
    uncategorized_count = len(uncategorized)
    coverage_percent = round(100.0 * covered_count / total_families, 1) if total_families else 100.0
    categorized_percent = (
        round(100.0 * (covered_count + excluded_count) / total_families, 1)
        if total_families
        else 100.0
    )

    return {
        "passed": uncategorized_count == 0 and len(stale_exclusions) == 0,
        "total_families": total_families,
        "covered_count": covered_count,
        "excluded_count": excluded_count,
        "uncategorized_count": uncategorized_count,
        "coverage_percent": coverage_percent,
        "categorized_percent": categorized_percent,
        "covered": covered,
        "covered_sources": covered_sources,
        "excluded": excluded,
        "uncategorized": uncategorized,
        "stale_exclusions": stale_exclusions,
    }
