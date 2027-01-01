//! Manual `clap` trait implementations for `resolve`.

use super::{ArgGroup, ConflictSideArg, ResolveArgs};

impl clap::Args for ResolveArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.group(ArgGroup::new("mode").required(false).args([
            "list",
            "show",
            "extract",
            "take",
            "mark_resolved",
            "tool",
            "cache_list",
            "cache_clear",
            "cache_export",
            "cache_import",
        ]));
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("revision")
                .short('r')
                .long("revision")
                .value_name("REV")
                .help("Target revision to inspect or resolve (defaults to the working copy `@`)"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("list")
                .long("list")
                .conflicts_with_all([
                    "show",
                    "extract",
                    "side",
                    "take",
                    "mark_resolved",
                    "tool",
                    "all",
                    "paths",
                    "cache_list",
                    "cache_clear",
                    "cache_export",
                    "cache_import",
                ])
                .help("List all conflicted paths with their conflict kind, hunk counts, and sides"),
        );
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::flag("show").long("show").conflicts_with_all(["list", "extract", "side", "take", "mark_resolved", "tool", "cache_list", "cache_clear", "cache_export", "cache_import"]).help("Show bounded inline diff3 conflict hunks (or non-text summaries) for conflicted paths"));
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::path("extract").long("extract").value_name("DEST").conflicts_with_all(["list", "show", "take", "mark_resolved", "tool", "all", "cache_list", "cache_clear", "cache_export", "cache_import"]).requires("side").help("Write one side of a conflicted path to this destination without changing repository state"));
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::parsed::<ConflictSideArg>("side").long("side").value_name("SIDE").requires("extract").help("Which conflict side to extract (used with --extract): current/ours, after/base, before/theirs, side-<N>, or base-<N>"));
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::parsed::<ConflictSideArg>("take").long("take").value_name("SIDE").conflicts_with_all(["list", "show", "extract", "side", "mark_resolved", "tool", "cache_list", "cache_clear", "cache_export", "cache_import"]).help("Resolve the given conflicted paths by taking this side (current/ours, after/base, before/theirs, side-<N>, or base-<N>)"));
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::usize_arg("hunk").long("hunk").value_name("N").conflicts_with_all(["list", "show", "extract", "side", "mark_resolved", "tool", "cache_list", "cache_clear", "cache_export", "cache_import"]).requires("take").help("Resolve only the Nth conflict hunk (1-based) in a working-copy text conflict (requires --take)"));
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("mark_resolved")
                .long("mark-resolved")
                .conflicts_with_all([
                    "list",
                    "show",
                    "extract",
                    "side",
                    "take",
                    "tool",
                    "cache_list",
                    "cache_clear",
                    "cache_export",
                    "cache_import",
                ])
                .help("Resolve the given conflicted paths using their current on-disk state"),
        );
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::flag("allow_markers").long("allow-markers").requires("mark_resolved").help("Allow --mark-resolved when a text file still contains Ordinality conflict markers"));
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::string("tool").long("tool").value_name("TOOL").num_args(0..=1).default_missing_value("").conflicts_with_all(["list", "show", "extract", "side", "take", "mark_resolved", "json", "cache_list", "cache_clear", "cache_export", "cache_import"]).help("Launch an external 3-way merge tool (defaults to configured mergetool, $ORD_MERGETOOL, or installed preset in PATH)"));
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::flag("cache_list").long("cache-list").conflicts_with_all(["revision", "list", "show", "extract", "side", "take", "mark_resolved", "tool", "all", "paths", "dry_run", "cache_clear", "cache_export", "cache_import"]).help("List locally cached conflict resolutions stored under `.ord/resolution-cache/`"));
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("cache_clear")
                .long("cache-clear")
                .conflicts_with_all([
                    "revision",
                    "list",
                    "show",
                    "extract",
                    "side",
                    "take",
                    "mark_resolved",
                    "tool",
                    "all",
                    "paths",
                    "dry_run",
                    "cache_list",
                    "cache_export",
                    "cache_import",
                ])
                .help(
                    "Clear all locally cached conflict resolutions under `.ord/resolution-cache/`",
                ),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::path("cache_export")
                .long("cache-export")
                .value_name("PATH")
                .conflicts_with_all([
                    "revision",
                    "list",
                    "show",
                    "extract",
                    "side",
                    "take",
                    "hunk",
                    "mark_resolved",
                    "allow_markers",
                    "tool",
                    "all",
                    "dry_run",
                    "cache_list",
                    "cache_clear",
                    "cache_import",
                    "overwrite",
                ])
                .help("Export valid, non-expired entries from `.ord/resolution-cache/` and their canonical objects to a digest-verified JSON bundle"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::path("cache_import")
                .long("cache-import")
                .value_name("PATH")
                .conflicts_with_all([
                    "revision",
                    "list",
                    "show",
                    "extract",
                    "side",
                    "take",
                    "hunk",
                    "mark_resolved",
                    "allow_markers",
                    "tool",
                    "all",
                    "paths",
                    "cache_list",
                    "cache_clear",
                    "cache_export",
                    "cache_keys",
                ])
                .help("Verify and import a resolution cache bundle into the local object store and `.ord/resolution-cache/`"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::strings("cache_keys")
                .long("cache-key")
                .value_name("KEY")
                .requires("cache_export")
                .help("Filter `--cache-export` to entries matching this cache key or prefix (may be repeated)"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("overwrite")
                .long("overwrite")
                .requires("cache_import")
                .help("Overwrite existing local resolution cache entries during `--cache-import`"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("all")
                .long("all")
                .conflicts_with_all(["list", "extract", "side", "paths"])
                .help("Target all conflicted paths in the targeted revision"),
        );
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::flag("force").short('f').long("force").help("Allow resolve during an active Git operation (overrides the Git-operation guard)"));
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::flag("dry_run").long("dry-run").conflicts_with_all(["list", "show", "extract", "side", "tool", "cache_list", "cache_clear", "cache_export"]).help("Preview conflict resolution, descendant replays, or `--cache-import` without mutating `.ord/` or the working copy"));
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::paths("paths")
                .num_args(0..)
                .value_name("PATHS")
                .help("Conflicted paths to inspect or resolve (or path hints to filter `--cache-export`)"),
        );
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for ResolveArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            revision: pqvcs_cli_runtime::cli_args::take_opt(matches, "revision")?,
            list: pqvcs_cli_runtime::cli_args::take_flag(matches, "list"),
            show: pqvcs_cli_runtime::cli_args::take_flag(matches, "show"),
            extract: pqvcs_cli_runtime::cli_args::take_opt(matches, "extract")?,
            side: pqvcs_cli_runtime::cli_args::take_opt(matches, "side")?,
            take: pqvcs_cli_runtime::cli_args::take_opt(matches, "take")?,
            hunk: pqvcs_cli_runtime::cli_args::take_opt(matches, "hunk")?,
            mark_resolved: pqvcs_cli_runtime::cli_args::take_flag(matches, "mark_resolved"),
            allow_markers: pqvcs_cli_runtime::cli_args::take_flag(matches, "allow_markers"),
            tool: pqvcs_cli_runtime::cli_args::take_opt(matches, "tool")?,
            cache_list: pqvcs_cli_runtime::cli_args::take_flag(matches, "cache_list"),
            cache_clear: pqvcs_cli_runtime::cli_args::take_flag(matches, "cache_clear"),
            cache_export: pqvcs_cli_runtime::cli_args::take_opt(matches, "cache_export")?,
            cache_import: pqvcs_cli_runtime::cli_args::take_opt(matches, "cache_import")?,
            cache_keys: pqvcs_cli_runtime::cli_args::take_vec(matches, "cache_keys")?,
            overwrite: pqvcs_cli_runtime::cli_args::take_flag(matches, "overwrite"),
            all: pqvcs_cli_runtime::cli_args::take_flag(matches, "all"),
            force: pqvcs_cli_runtime::cli_args::take_flag(matches, "force"),
            dry_run: pqvcs_cli_runtime::cli_args::take_flag(matches, "dry_run"),
            paths: pqvcs_cli_runtime::cli_args::take_vec(matches, "paths")?,
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}
