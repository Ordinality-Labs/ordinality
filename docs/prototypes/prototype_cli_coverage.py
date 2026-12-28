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

# Explicit, documented exclusion list for single-verb top-level CLI commands and
# visible aliases that are terminal-only, low-level maintenance utilities, or
# deferred workflows not modeled as dedicated prototype controls.
CLI_SINGLE_VERB_EXCLUSIONS: dict[str, str] = {
    "abandon": "History pruning command to drop revisions and reparent children; terminal-first mutation.",
    "apply": "Raw unified diff patch application to the working copy; terminal-first patch utility.",
    "bugreport": "Read-only diagnostic bundle generator for bug reports; terminal-first support utility.",
    "checkout": "Visible compatibility alias for `ord switch`; terminal-first working-copy switching.",
    "cherry-pick": "Linear revision replay onto the active branch; deferred until multi-revision replay UX is modeled.",
    "completions": "Shell completion script generator for bash, zsh, fish, and PowerShell; terminal-only utility.",
    "describe": "Revision description editor; terminal-first commit message update command.",
    "duplicate": "Revision duplication with new Change_IDs; terminal-first history utility.",
    "gc": "Loose object packing and repository garbage collection; low-level maintenance CLI utility.",
    "merge": "Multi-parent merge revision creation; deferred until multi-parent graph merge UX is modeled.",
    "pick": "Visible compatibility alias for `ord cherry-pick`; deferred alongside cherry-pick.",
    "restore": "File-level restoration from another revision; terminal-first counterpart to per-hunk revert.",
    "show": "Single-revision metadata and diff printer; represented inline by Working Copy and Action Log views.",
    "switch": "Working-copy branch/revision switching; reflected via the repository selector and timeline scrubber.",
}


def audit_cli_family_prototype_coverage(
    prototype_dir: Path,
    cli_rs: Path = CLI_RS,
    cli_command_dirs: Path | Sequence[Path] = CLI_COMMAND_DIRS,
    exclusions: Mapping[str, str] | None = None,
    single_verb_exclusions: Mapping[str, str] | None = None,
) -> dict[str, object]:
    """Compare all live top-level CLI commands (families + single-verb) against prototypes and exclusions."""
    family_exclusion_map = dict(
        CLI_FAMILY_PROTOTYPE_EXCLUSIONS if exclusions is None else exclusions
    )
    single_exclusion_map = dict(
        CLI_SINGLE_VERB_EXCLUSIONS
        if single_verb_exclusions is None
        else single_verb_exclusions
    )
    _, commands = load_ord_cli_schema(cli_rs, cli_command_dirs)
    live_commands = sorted(commands.keys())
    live_families = sorted(name for name, spec in commands.items() if spec.subcommands)
    live_single_verbs = sorted(name for name, spec in commands.items() if not spec.subcommands)
    family_set = set(live_families)
    single_set = set(live_single_verbs)

    prototype_texts: list[tuple[str, str]] = []
    for path in collect_prototype_files(prototype_dir, CLI_SCAN_EXTENSIONS):
        rel = path.relative_to(prototype_dir).as_posix()
        prototype_texts.append((rel, path.read_text(encoding="utf-8", errors="ignore")))

    covered: list[str] = []
    covered_sources: dict[str, list[str]] = {}
    excluded: dict[str, str] = {}
    uncategorized: list[str] = []

    family_covered: list[str] = []
    single_verb_covered: list[str] = []
    single_verb_excluded: dict[str, str] = {}
    single_verb_uncategorized: list[str] = []

    for cmd in live_commands:
        is_family = cmd in family_set
        exclusion_map = family_exclusion_map if is_family else single_exclusion_map
        pattern = re.compile(rf"\bord\s+{re.escape(cmd)}\b")
        hits = [rel for rel, text in prototype_texts if pattern.search(text)]
        if hits:
            covered.append(cmd)
            covered_sources[cmd] = hits
            if is_family:
                family_covered.append(cmd)
            else:
                single_verb_covered.append(cmd)
        elif cmd in exclusion_map:
            excluded[cmd] = exclusion_map[cmd]
            if not is_family:
                single_verb_excluded[cmd] = exclusion_map[cmd]
        else:
            uncategorized.append(cmd)
            if not is_family:
                single_verb_uncategorized.append(cmd)

    covered_set = set(covered)
    stale_family_exclusions = sorted(
        fam for fam in family_exclusion_map if fam not in family_set or fam in covered_set
    )
    stale_single_verb_exclusions = sorted(
        cmd for cmd in single_exclusion_map if cmd not in single_set or cmd in covered_set
    )
    stale_exclusions = sorted(set(stale_family_exclusions) | set(stale_single_verb_exclusions))

    total_commands = len(live_commands)
    total_families = len(live_families)
    single_verb_total = len(live_single_verbs)
    covered_count = len(covered)
    excluded_count = len(excluded)
    uncategorized_count = len(uncategorized)
    coverage_percent = round(100.0 * covered_count / total_commands, 1) if total_commands else 100.0
    categorized_percent = (
        round(100.0 * (covered_count + excluded_count) / total_commands, 1)
        if total_commands
        else 100.0
    )

    return {
        "passed": uncategorized_count == 0 and len(stale_exclusions) == 0,
        "total_commands": total_commands,
        "total_families": total_families,
        "family_covered_count": len(family_covered),
        "single_verb_total": single_verb_total,
        "single_verb_covered_count": len(single_verb_covered),
        "single_verb_excluded_count": len(single_verb_excluded),
        "single_verb_uncategorized_count": len(single_verb_uncategorized),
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
        "single_verb_covered": single_verb_covered,
        "single_verb_excluded": single_verb_excluded,
        "single_verb_uncategorized": single_verb_uncategorized,
        "single_verb_stale_exclusions": stale_single_verb_exclusions,
    }


def run_cli_only_audit(
    prototype_dir: Path,
    cli_rs: Path = CLI_RS,
    cli_command_dirs: Path | Sequence[Path] = CLI_COMMAND_DIRS,
    exec_ord_bin: Path | None = None,
    emit_json: bool = False,
) -> int:
    """Run only CLI command syntax and full top-level CLI coverage audits (fast path for CLI edits)."""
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

    total_commands = cli_family_report.get("total_commands", cli_family_report["total_families"])
    family_covered = cli_family_report.get("family_covered_count", cli_family_report["covered_count"])
    single_covered = cli_family_report.get("single_verb_covered_count", 0)
    single_total = cli_family_report.get("single_verb_total", 0)
    print(
        f"CLI AUDIT: commands_checked={cli_report['checked_command_count']}, "
        f"cli_errors={cli_report['error_count']}, "
        f"top_level={cli_family_report['covered_count']}/{total_commands} "
        f"({cli_family_report['coverage_percent']}%), "
        f"families={family_covered}/{cli_family_report['total_families']}, "
        f"single_verb={single_covered}/{single_total}, "
        f"uncategorized={cli_family_report['uncategorized_count']}, "
        f"stale_exclusions={len(cli_family_report['stale_exclusions'])}"
    )
    for err in cli_report["errors"]:  # type: ignore[union-attr]
        if isinstance(err, dict):
            loc = f"{err.get('file', '<unknown>')}:{err.get('line', '?')}"
            print(f"  FAIL: {loc}: {err.get('error', err)}", file=sys.stderr)
        else:
            print(f"  FAIL: {err}", file=sys.stderr)
    for cmd in cli_family_report["uncategorized"]:  # type: ignore[union-attr]
        print(
            f"  FAIL: uncategorized top-level CLI command `{cmd}` missing from prototypes or exclusions",
            file=sys.stderr,
        )
    for cmd in cli_family_report["stale_exclusions"]:  # type: ignore[union-attr]
        print(f"  FAIL: stale CLI prototype exclusion `{cmd}`", file=sys.stderr)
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
