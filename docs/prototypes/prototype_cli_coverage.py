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

# Static walkthrough/docs and fixture files that must not satisfy interactive CLI coverage alone.
STATIC_DOC_FILENAMES: frozenset[str] = frozenset({"TryIt.html", "HowItWorks.html", "Home.html", "README.md"})


def is_static_or_fixture_file(rel_path: str) -> bool:
    """Return True if a prototype file is static documentation prose or a fixture data module."""
    name = Path(rel_path).name
    lower = name.lower()
    if name in STATIC_DOC_FILENAMES or lower.endswith(".md"):
        return True
    return lower.endswith(".js") and "fixtures" in lower


is_static_prototype_doc = is_static_or_fixture_file


# Explicit, documented exclusion list for multi-subcommand CLI families that are
# non-UI, terminal-first, or low-level utilities not modeled as dedicated panels.
CLI_FAMILY_PROTOTYPE_EXCLUSIONS: dict[str, str] = {
    "bookmark": "Alias family for local pointer management; reflected via Git Bridge ref mappings.",
    "bundle": "Offline signed history bundle create/verify/import commands; air-gapped CLI transfer utility.",
    "config": "Local TOML configuration get/set/unset commands; non-UI settings utility.",
    "file": "Low-level file listing, search, and object inspection commands; non-UI utility.",
}

# Explicit, documented exclusion list for single-verb top-level CLI commands and
# visible aliases that are terminal-only, low-level maintenance utilities, or
# deferred workflows not modeled as dedicated prototype controls.
CLI_SINGLE_VERB_EXCLUSIONS: dict[str, str] = {
    "apply": "Raw unified diff patch application to the working copy; terminal-first patch utility.",
    "archive": "Read-only deterministic `.tar`, `.tar.gz`, and `.zip` source archive exporter; terminal-first export utility.",
    "backout": "Visible compatibility alias for `ord revert`; covered via ord revert.",
    "bugreport": "Read-only diagnostic bundle generator for bug reports; terminal-first support utility.",
    "checkout": "Visible compatibility alias for `ord switch`; covered via ord switch.",
    "clean": "Untracked working-copy file removal utility; terminal-first cleanup command.",
    "completions": "Shell completion script generator for bash, zsh, fish, and PowerShell; terminal-only utility.",
    "context": "Read-only budget-capped repository orientation packet for CLI and MCP agents; terminal-first inspection utility.",
    "duplicate": "Revision duplication with new Change_IDs; terminal-first history utility.",
    "edit": "In-place working-copy editing of an existing revision with automatic descendant replay; terminal-first history editing command.",
    "fetch": "Remote Git fetch transport; non-UI transport sync command.",
    "fix": "Configured code formatter runner across mutable revision stacks; terminal-first formatting utility.",
    "gc": "Loose object packing and repository garbage collection; low-level maintenance CLI utility.",
    "next": "Linear forward stack navigation to descendant revisions; terminal-first counterpart to the timeline scrubber.",
    "pick": "Visible compatibility alias for `ord cherry-pick`; covered via ord cherry-pick.",
    "prev": "Linear backward stack navigation to ancestor revisions; terminal-first counterpart to the timeline scrubber.",
    "push": "Remote Git push transport; covered via ord git push in Git Bridge prototype controls.",
    "show": "Single-revision metadata and diff printer; represented inline by Working Copy and Action Log views.",
}


# Explicit, documented exclusion list for non-UI or deferred subcommands within
# covered CLI families.
CLI_SUBCOMMAND_PROTOTYPE_EXCLUSIONS: dict[str, str] = {
    "branch rename": "Local branch rename utility; terminal-first pointer maintenance command.",
    "branch track": "Upstream tracking configuration in colocated `.git/config`; terminal-first Git config utility.",
    "branch untrack": "Clear upstream tracking in colocated `.git/config`; terminal-first Git config utility.",
    "git clone": "Initial repository clone setup; terminal-first bootstrap command.",
    "git fetch": "Remote Git fetch transport; non-UI transport sync command.",
    "git lfs": "Git LFS pointer management; filesystem-level CLI utility.",
    "git pull": "Remote Git pull transport; non-UI transport sync command.",
    "git remote": "Remote repository URL management; terminal-first configuration utility.",
    "git setup-signing": "Local Git GPG/SSH config helper; terminal-first setup command.",
    "git submodule": "Nested Git submodule management; filesystem-level CLI utility.",
    "hosted logout": "Local hosted credential removal and transport profile cleanup; terminal-first auth lifecycle command.",
    "key backup": "Passphrase-encrypted device signing key backup to file; terminal-first key recovery utility.",
    "key restore": "Passphrase-encrypted device signing key restore from backup file; terminal-first key recovery utility.",
    "op abandon": "Checkpointed operation-log prefix compaction utility; terminal-first maintenance command.",
    "op restore": "Low-level operation-log state restore; superseded by ord undo/redo in prototype.",
    "pr close": "PR close mutation; emitted dynamically via action template in PR workbench preview.",
    "pr reopen": "Reopen closed PR; emitted dynamically via action template in PR workbench preview.",
    "rehearse package": "Offline rehearsal archive packaging; terminal-first export utility.",
    "shelve apply": "Named shelf apply alias; superseded by ord stash apply in Working Copy workbench preview.",
    "shelve drop": "Named shelf deletion; handled dynamically via prefix in Working Copy workbench preview.",
    "shelve list": "Named shelf listing; reflected inline via Working Copy stash/shelf drawer.",
    "shelve pop": "Named shelf pop alias; superseded by ord stash pop in Working Copy workbench preview.",
    "stash drop": "Individual stash entry deletion; handled dynamically via prefix in Working Copy workbench preview.",
    "tag describe": "Read-only nearest-tag distance and version-string lookup; terminal-first release inspection utility.",
    "workspace resolve": "Read-only O(1) workspace path, availability, and staleness lookup for CLI and MCP agents; terminal-first inspection utility.",
}


_ORD_TOKEN_SCAN_RE = re.compile(r"\bord(?=\s+(\w+(?:-\w+)*)(?:\s+(\w+(?:-\w+)*))?)")


def _iter_hyphen_prefixes(token: str) -> tuple[str, ...]:
    """Return all hyphen-delimited prefixes of a command token to preserve `\\b` matching."""
    if "-" not in token:
        return (token,)
    parts = token.split("-")
    prefixes: list[str] = []
    acc = parts[0]
    prefixes.append(acc)
    for part in parts[1:]:
        acc = f"{acc}-{part}"
        prefixes.append(acc)
    return tuple(prefixes)


def _index_ord_commands(text: str) -> tuple[set[str], set[tuple[str, str]]]:
    """Index all `ord <cmd>` and `ord <family> <sub>` tokens in a single regex pass."""
    commands_seen: set[str] = set()
    subcommands_seen: set[tuple[str, str]] = set()
    for match in _ORD_TOKEN_SCAN_RE.finditer(text):
        cmd_token = match.group(1)
        for prefix in _iter_hyphen_prefixes(cmd_token):
            commands_seen.add(prefix)
        sub_token = match.group(2)
        if sub_token is not None:
            for sub_prefix in _iter_hyphen_prefixes(sub_token):
                subcommands_seen.add((cmd_token, sub_prefix))
    return commands_seen, subcommands_seen


def audit_cli_family_prototype_coverage(
    prototype_dir: Path,
    cli_rs: Path = CLI_RS,
    cli_command_dirs: Path | Sequence[Path] = CLI_COMMAND_DIRS,
    exclusions: Mapping[str, str] | None = None,
    single_verb_exclusions: Mapping[str, str] | None = None,
    subcommand_exclusions: Mapping[str, str] | None = None,
) -> dict[str, object]:
    """Compare all live top-level CLI commands (families + single-verb) and covered family subcommands against prototypes and exclusions."""
    family_exclusion_map = dict(
        CLI_FAMILY_PROTOTYPE_EXCLUSIONS if exclusions is None else exclusions
    )
    single_exclusion_map = dict(
        CLI_SINGLE_VERB_EXCLUSIONS
        if single_verb_exclusions is None
        else single_verb_exclusions
    )
    sub_exclusion_map = dict(
        CLI_SUBCOMMAND_PROTOTYPE_EXCLUSIONS
        if subcommand_exclusions is None
        else subcommand_exclusions
    )
    _, commands = load_ord_cli_schema(cli_rs, cli_command_dirs)
    visible_commands = {name: spec for name, spec in commands.items() if not spec.hidden}
    live_commands = sorted(visible_commands.keys())
    live_families = sorted(name for name, spec in visible_commands.items() if spec.subcommands)
    live_single_verbs = sorted(name for name, spec in visible_commands.items() if not spec.subcommands)
    family_set = set(live_families)
    single_set = set(live_single_verbs)

    interactive_file_count = 0
    static_file_count = 0
    interactive_cmd_hits: dict[str, list[str]] = {}
    static_cmd_hits: dict[str, list[str]] = {}
    interactive_sub_covered: set[tuple[str, str]] = set()
    static_sub_hits_index: dict[tuple[str, str], list[str]] = {}
    for path in collect_prototype_files(prototype_dir, CLI_SCAN_EXTENSIONS):
        rel = path.relative_to(prototype_dir).as_posix()
        text = path.read_text(encoding="utf-8", errors="ignore")
        cmds_seen, subs_seen = _index_ord_commands(text)
        if is_static_or_fixture_file(rel):
            static_file_count += 1
            for cmd_token in cmds_seen:
                static_cmd_hits.setdefault(cmd_token, []).append(rel)
            for sub_pair in subs_seen:
                static_sub_hits_index.setdefault(sub_pair, []).append(rel)
        else:
            interactive_file_count += 1
            for cmd_token in cmds_seen:
                interactive_cmd_hits.setdefault(cmd_token, []).append(rel)
            interactive_sub_covered.update(subs_seen)

    covered: list[str] = []
    covered_sources: dict[str, list[str]] = {}
    static_only_commands: dict[str, list[str]] = {}
    doc_only_commands: list[str] = []
    doc_only_sources: dict[str, list[str]] = {}
    excluded: dict[str, str] = {}
    uncategorized: list[str] = []

    family_covered: list[str] = []
    single_verb_covered: list[str] = []
    single_verb_excluded: dict[str, str] = {}
    single_verb_uncategorized: list[str] = []

    for cmd in live_commands:
        is_family = cmd in family_set
        exclusion_map = family_exclusion_map if is_family else single_exclusion_map
        hits = list(interactive_cmd_hits.get(cmd, ()))
        static_hits = list(static_cmd_hits.get(cmd, ()))
        if hits:
            covered.append(cmd)
            covered_sources[cmd] = hits
            if is_family:
                family_covered.append(cmd)
            else:
                single_verb_covered.append(cmd)
        else:
            if static_hits:
                doc_only_commands.append(cmd)
                doc_only_sources[cmd] = static_hits
            if cmd in exclusion_map:
                excluded[cmd] = exclusion_map[cmd]
                if not is_family:
                    single_verb_excluded[cmd] = exclusion_map[cmd]
            else:
                if static_hits:
                    static_only_commands[cmd] = static_hits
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

    subcommand_covered: dict[str, list[str]] = {}
    subcommand_excluded: dict[str, str] = {}
    subcommand_uncategorized: list[str] = []
    static_only_subcommands: dict[str, list[str]] = {}
    doc_only_subcommands: list[str] = []
    doc_only_subcommand_sources: dict[str, list[str]] = {}
    live_covered_subcommands: set[str] = set()
    family_covered_set = set(family_covered)

    for family in family_covered:
        subcommands = sorted(
            sub_name
            for sub_name, sub_spec in commands[family].subcommands.items()
            if not sub_spec.hidden
        )
        covered_subs: list[str] = []
        for sub in subcommands:
            key = f"{family} {sub}"
            live_covered_subcommands.add(key)
            if (family, sub) in interactive_sub_covered:
                covered_subs.append(sub)
            else:
                static_sub_hits = list(static_sub_hits_index.get((family, sub), ()))
                if static_sub_hits:
                    doc_only_subcommands.append(key)
                    doc_only_subcommand_sources[key] = static_sub_hits
                if key in sub_exclusion_map:
                    subcommand_excluded[key] = sub_exclusion_map[key]
                else:
                    if static_sub_hits:
                        static_only_subcommands[key] = static_sub_hits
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
        if (
            key.split(" ", 1)[0] in family_covered_set
            and (key not in live_covered_subcommands or key in covered_sub_keys)
        )
        or key.split(" ", 1)[0] not in family_set
    )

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
        "static_only_commands": static_only_commands,
        "static_only_subcommands": static_only_subcommands,
        "interactive_file_count": interactive_file_count,
        "static_file_count": static_file_count,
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
        "single_verb_covered": single_verb_covered,
        "single_verb_excluded": single_verb_excluded,
        "single_verb_uncategorized": single_verb_uncategorized,
        "single_verb_stale_exclusions": stale_single_verb_exclusions,
        "doc_only_commands": doc_only_commands,
        "doc_only_sources": doc_only_sources,
        "doc_only_subcommands": doc_only_subcommands,
        "doc_only_subcommand_sources": doc_only_subcommand_sources,
    }


def run_cli_only_audit(
    prototype_dir: Path,
    cli_rs: Path = CLI_RS,
    cli_command_dirs: Path | Sequence[Path] = CLI_COMMAND_DIRS,
    exec_ord_bin: Path | None = None,
    emit_json: bool = False,
    repo_root: Path | None = None,
) -> int:
    """Run only CLI command syntax and full top-level/subcommand CLI coverage audits (fast path for CLI edits)."""
    resolved_root = (
        repo_root
        if repo_root is not None
        else (cli_rs.resolve().parents[3] if len(cli_rs.resolve().parents) >= 4 else prototype_dir.resolve().parents[1])
    )
    cli_report = audit_cli_commands(
        prototype_dir, cli_rs, cli_command_dirs, exec_ord_bin=exec_ord_bin, repo_root=resolved_root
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
    for cmd in cli_family_report["uncategorized"]:  # type: ignore[union-attr]
        print(
            f"  FAIL: uncategorized top-level CLI command `{cmd}` missing from prototypes or exclusions",
            file=sys.stderr,
        )
    for cmd in cli_family_report["stale_exclusions"]:  # type: ignore[union-attr]
        print(f"  FAIL: stale CLI prototype exclusion `{cmd}`", file=sys.stderr)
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
