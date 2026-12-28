#!/usr/bin/env python3
"""Dynamic CLI-family-to-prototype coverage audit backed by load_ord_cli_schema()."""

from __future__ import annotations

from pathlib import Path
import json
import re
import sys
from collections.abc import Mapping, Sequence

try:
    from docs.prototypes.prototype_content_audit import (
        CLI_COMMAND_DIRS,
        CLI_RS,
        CLI_SCAN_EXTENSIONS,
        audit_cli_commands,
        collect_prototype_files,
        load_ord_cli_schema,
    )
except ModuleNotFoundError:
    from prototype_content_audit import (  # type: ignore[import-not-found,no-redef]
        CLI_COMMAND_DIRS,
        CLI_RS,
        CLI_SCAN_EXTENSIONS,
        audit_cli_commands,
        collect_prototype_files,
        load_ord_cli_schema,
    )

# Explicit, documented exclusion list for multi-subcommand CLI families that are
# non-UI, terminal-first, or low-level utilities not modeled as dedicated panels.
CLI_FAMILY_PROTOTYPE_EXCLUSIONS: dict[str, str] = {
    "bisect": "Interactive binary search over revision history; terminal-first diagnostic command.",
    "bookmark": "Alias family for local pointer management; reflected via Git Bridge ref mappings.",
    "branch": "Local branch CRUD commands; reflected via repository selector and Git Bridge refs.",
    "bundle": "Offline signed history bundle create/verify/import commands; air-gapped CLI transfer utility.",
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


def run_cli_only_audit(
    prototype_dir: Path,
    cli_rs: Path = CLI_RS,
    cli_command_dirs: Path | Sequence[Path] = CLI_COMMAND_DIRS,
    exec_ord_bin: Path | None = None,
    emit_json: bool = False,
) -> int:
    """Run only CLI command syntax and CLI-family coverage audits (fast path for CLI edits)."""
    cli_report = audit_cli_commands(
        prototype_dir, cli_rs, cli_command_dirs, exec_ord_bin=exec_ord_bin
    )
    cli_family_report = audit_cli_family_prototype_coverage(
        prototype_dir, cli_rs, cli_command_dirs
    )
    passed = bool(cli_report["passed"]) and bool(cli_family_report["passed"])
    report: dict[str, object] = {
        "passed": passed,
        "cli_commands": cli_report,
        "cli_family_prototype_coverage": cli_family_report,
        "cli_error_count": cli_report["error_count"],
        "cli_errors": cli_report["errors"],
        "cli_family_uncategorized_count": cli_family_report["uncategorized_count"],
    }
    if emit_json:
        print(json.dumps(report, indent=2))
        return 0 if passed else 1

    print(
        f"CLI AUDIT: commands_checked={cli_report['checked_command_count']}, "
        f"cli_errors={cli_report['error_count']}, "
        f"families={cli_family_report['covered_count']}/{cli_family_report['total_families']} "
        f"({cli_family_report['coverage_percent']}%), "
        f"uncategorized={cli_family_report['uncategorized_count']}, "
        f"stale_exclusions={len(cli_family_report['stale_exclusions'])}"
    )
    for err in cli_report["errors"]:  # type: ignore[union-attr]
        if isinstance(err, dict):
            loc = f"{err.get('file', '<unknown>')}:{err.get('line', '?')}"
            print(f"  FAIL: {loc}: {err.get('error', err)}", file=sys.stderr)
        else:
            print(f"  FAIL: {err}", file=sys.stderr)
    for fam in cli_family_report["uncategorized"]:  # type: ignore[union-attr]
        print(f"  FAIL: uncategorized CLI family `{fam}` missing from prototypes or exclusions", file=sys.stderr)
    for fam in cli_family_report["stale_exclusions"]:  # type: ignore[union-attr]
        print(f"  FAIL: stale CLI family exclusion `{fam}`", file=sys.stderr)
    if not passed:
        print(
            f"AUDIT FAILED: Prototype CLI-only audit failed: "
            f"cli_errors={cli_report['error_count']}, "
            f"uncategorized={cli_family_report['uncategorized_count']}, "
            f"stale_exclusions={len(cli_family_report['stale_exclusions'])}",
            file=sys.stderr,
        )
        return 1
    return 0
