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
    "bookmark": "Alias family for local pointer management; reflected via Git Bridge ref mappings.",
    "branch": "Local branch CRUD commands; reflected via repository selector and Git Bridge refs.",
    "config": "Local TOML configuration get/set/unset commands; non-UI settings utility.",
    "file": "Low-level file listing, search, and object inspection commands; non-UI utility.",
    "tag": "Release tag CRUD commands; low-level pointer management without a dedicated panel.",
}


# Explicit, documented exclusion list for non-UI or deferred subcommands within
# covered CLI families. Covered families with full UI parity (`key`, `hosted`)
# intentionally have zero subcommand exclusions.
CLI_SUBCOMMAND_PROTOTYPE_EXCLUSIONS: dict[str, str] = {
    "agent checkpoint": "Run-scoped agent checkpoint creation; deferred from Agent Guardrails preview.",
    "agent review": "Interactive agent hunk triage and save promotion; deferred from Agent Guardrails preview.",
    "agent rollback": "Run-scoped agent checkpoint rollback; deferred from Agent Guardrails preview.",
    "git clone": "Initial repository clone setup; terminal-first bootstrap command.",
    "git fetch": "Remote Git fetch transport; non-UI transport sync command.",
    "git lfs": "Git LFS pointer management; filesystem-level CLI utility.",
    "git pull": "Remote Git pull transport; non-UI transport sync command.",
    "git setup-signing": "Local Git GPG/SSH config helper; terminal-first setup command.",
    "git submodule": "Nested Git submodule management; filesystem-level CLI utility.",
    "op restore": "Low-level operation-log state restore; superseded by ord undo/redo in prototype.",
    "pr check": "Forge CLI diagnostic probe; terminal-first utility.",
    "pr checkout": "Local branch checkout of a PR head; terminal-first workspace command.",
    "pr checks": "CI status check polling; terminal-first status utility.",
    "pr close": "PR close mutation; deferred from PR workbench preview.",
    "pr diff": "Terminal unified PR diff output; reflected inline in PR workbench.",
    "pr edit": "PR metadata editing; deferred from PR workbench preview.",
    "pr ready": "Mark draft PR ready for review; deferred from PR workbench preview.",
    "pr reopen": "Reopen closed PR; deferred from PR workbench preview.",
    "pr status": "Terminal PR status summary; reflected inline in PR workbench.",
    "pr sync": "Stacked PR branch push/sync; deferred from PR workbench preview.",
    "proof protect": "Low-level proof policy protection helper; terminal-first utility.",
    "proof warrant": "Standalone agent warrant inspection; reflected via Agent Guardrails.",
    "rehearse package": "Offline rehearsal archive packaging; terminal-first export utility.",
    "rehearse plan": "Integration plan synthesis; deferred from Rehearsal Matrix preview.",
    "shelve apply": "Named shelf apply alias; superseded by ord stash apply in Working Copy workbench preview.",
    "shelve drop": "Named shelf deletion; handled dynamically via prefix in Working Copy workbench preview.",
    "shelve list": "Named shelf listing; reflected inline via Working Copy stash/shelf drawer.",
    "shelve pop": "Named shelf pop alias; superseded by ord stash pop in Working Copy workbench preview.",
    "stash drop": "Individual stash entry deletion; handled dynamically via prefix in Working Copy workbench preview.",
}


def audit_cli_family_prototype_coverage(
    prototype_dir: Path,
    cli_rs: Path = CLI_RS,
    cli_command_dirs: Path | Sequence[Path] = CLI_COMMAND_DIRS,
    exclusions: Mapping[str, str] | None = None,
    subcommand_exclusions: Mapping[str, str] | None = None,
) -> dict[str, object]:
    """Compare live multi-subcommand CLI families and their subcommands against prototypes and exclusions."""
    exclusion_map = dict(CLI_FAMILY_PROTOTYPE_EXCLUSIONS if exclusions is None else exclusions)
    sub_exclusion_map = dict(
        CLI_SUBCOMMAND_PROTOTYPE_EXCLUSIONS
        if subcommand_exclusions is None
        else subcommand_exclusions
    )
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

    subcommand_covered: dict[str, list[str]] = {}
    subcommand_excluded: dict[str, str] = {}
    subcommand_uncategorized: list[str] = []
    live_covered_subcommands: set[str] = set()

    for family in covered:
        subcommands = sorted(commands[family].subcommands.keys())
        covered_subs: list[str] = []
        for sub in subcommands:
            key = f"{family} {sub}"
            live_covered_subcommands.add(key)
            sub_pattern = re.compile(rf"\bord\s+{re.escape(family)}\s+{re.escape(sub)}\b")
            if any(sub_pattern.search(text) for _, text in prototype_texts):
                covered_subs.append(sub)
            elif key in sub_exclusion_map:
                subcommand_excluded[key] = sub_exclusion_map[key]
            else:
                subcommand_uncategorized.append(key)
        subcommand_covered[family] = covered_subs

    covered_sub_keys = {
        f"{family} {sub}"
        for family, subs in subcommand_covered.items()
        for sub in subs
    }
    stale_subcommand_exclusions = sorted(
        key
        for key in sub_exclusion_map
        if (key.split(" ", 1)[0] in covered_set and (key not in live_covered_subcommands or key in covered_sub_keys))
        or key.split(" ", 1)[0] not in live_set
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

    total_subcommands = len(live_covered_subcommands)
    covered_subcommand_count = len(covered_sub_keys)
    excluded_subcommand_count = len(subcommand_excluded)
    uncategorized_subcommand_count = len(subcommand_uncategorized)
    subcommand_coverage_percent = (
        round(100.0 * covered_subcommand_count / total_subcommands, 1)
        if total_subcommands
        else 100.0
    )

    return {
        "passed": (
            uncategorized_count == 0
            and len(stale_exclusions) == 0
            and uncategorized_subcommand_count == 0
            and len(stale_subcommand_exclusions) == 0
        ),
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
        "total_covered_family_subcommands": total_subcommands,
        "covered_subcommand_count": covered_subcommand_count,
        "excluded_subcommand_count": excluded_subcommand_count,
        "uncategorized_subcommand_count": uncategorized_subcommand_count,
        "subcommand_coverage_percent": subcommand_coverage_percent,
        "subcommand_covered": subcommand_covered,
        "subcommand_excluded": subcommand_excluded,
        "subcommand_uncategorized": subcommand_uncategorized,
        "stale_subcommand_exclusions": stale_subcommand_exclusions,
    }


def run_cli_only_audit(
    prototype_dir: Path,
    cli_rs: Path = CLI_RS,
    cli_command_dirs: Path | Sequence[Path] = CLI_COMMAND_DIRS,
    exec_ord_bin: Path | None = None,
    emit_json: bool = False,
) -> int:
    """Run only CLI command syntax and CLI-family/subcommand coverage audits."""
    cli_report = audit_cli_commands(
        prototype_dir, cli_rs, cli_command_dirs, exec_ord_bin=exec_ord_bin
    )
    cli_family_report = audit_cli_family_prototype_coverage(
        prototype_dir, cli_rs, cli_command_dirs
    )
    passed = bool(cli_report["passed"]) and bool(cli_family_report["passed"])
    sub_uncategorized = cli_family_report.get("subcommand_uncategorized", [])
    stale_sub_exclusions = cli_family_report.get("stale_subcommand_exclusions", [])
    sub_uncat_count = cli_family_report.get("uncategorized_subcommand_count", len(sub_uncategorized))  # type: ignore[arg-type]
    report: dict[str, object] = {
        "passed": passed,
        "cli_commands": cli_report,
        "cli_family_prototype_coverage": cli_family_report,
        "cli_error_count": cli_report["error_count"],
        "cli_errors": cli_report["errors"],
        "cli_family_uncategorized_count": cli_family_report["uncategorized_count"],
        "cli_subcommand_uncategorized_count": sub_uncat_count,
    }
    if emit_json:
        print(json.dumps(report, indent=2))
        return 0 if passed else 1

    print(
        f"CLI AUDIT: commands_checked={cli_report['checked_command_count']}, "
        f"cli_errors={cli_report['error_count']}, "
        f"families={cli_family_report['covered_count']}/{cli_family_report['total_families']} "
        f"({cli_family_report['coverage_percent']}%), "
        f"subcommands={cli_family_report.get('covered_subcommand_count', 0)}/"
        f"{cli_family_report.get('total_covered_family_subcommands', 0)} "
        f"({cli_family_report.get('subcommand_coverage_percent', 100.0)}%), "
        f"uncategorized={cli_family_report['uncategorized_count']}, "
        f"uncategorized_subcommands={sub_uncat_count}, "
        f"stale_exclusions={len(cli_family_report['stale_exclusions'])}, "
        f"stale_subcommand_exclusions={len(stale_sub_exclusions)}"  # type: ignore[arg-type]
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
    for sub in sub_uncategorized:  # type: ignore[union-attr]
        print(f"  FAIL: uncategorized CLI subcommand `{sub}` missing from prototypes or exclusions", file=sys.stderr)
    for sub in stale_sub_exclusions:  # type: ignore[union-attr]
        print(f"  FAIL: stale CLI subcommand exclusion `{sub}`", file=sys.stderr)
    if not passed:
        print(
            f"AUDIT FAILED: Prototype CLI-only audit failed: "
            f"cli_errors={cli_report['error_count']}, "
            f"uncategorized={cli_family_report['uncategorized_count']}, "
            f"uncategorized_subcommands={sub_uncat_count}, "
            f"stale_exclusions={len(cli_family_report['stale_exclusions'])}, "
            f"stale_subcommand_exclusions={len(stale_sub_exclusions)}",  # type: ignore[arg-type]
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(
        run_cli_only_audit(
            Path(__file__).resolve().parent,
            emit_json="--json" in sys.argv[1:],
        )
    )
