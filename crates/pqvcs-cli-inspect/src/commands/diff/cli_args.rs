//! Manual `clap` trait implementations for `ord diff` arguments.

use super::{DiffArgs, DiffWhitespaceArgs, OverflowChoice, SyntaxChoice};

impl clap::ValueEnum for SyntaxChoice {
    fn value_variants<'a>() -> &'a [Self] {
        &[Self::Auto, Self::Always, Self::Never]
    }

    fn to_possible_value(&self) -> Option<clap::builder::PossibleValue> {
        Some(match self {
            Self::Auto => clap::builder::PossibleValue::new("auto")
                .help("Highlight syntax automatically when terminal color is active"),
            Self::Always => clap::builder::PossibleValue::new("always")
                .help("Highlight syntax whenever ANSI styling is active"),
            Self::Never => clap::builder::PossibleValue::new("never")
                .help("Disable syntax highlighting even when terminal color is active"),
        })
    }
}

impl clap::ValueEnum for OverflowChoice {
    fn value_variants<'a>() -> &'a [Self] {
        &[Self::Wrap, Self::Truncate]
    }

    fn to_possible_value(&self) -> Option<clap::builder::PossibleValue> {
        Some(match self {
            Self::Wrap => clap::builder::PossibleValue::new("wrap")
                .help("Wrap long lines across aligned continuation rows"),
            Self::Truncate => clap::builder::PossibleValue::new("truncate")
                .help("Clip long lines at the pane edge with a visible overflow marker"),
        })
    }
}

impl clap::Args for DiffWhitespaceArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("ignore_all_space")
                .short('w')
                .long("ignore-all-space")
                .help("Ignore all whitespace when comparing lines"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("ignore_space_change")
                .short('b')
                .long("ignore-space-change")
                .help("Ignore changes in the amount of whitespace"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("ignore_blank_lines")
                .long("ignore-blank-lines")
                .help("Ignore changes whose lines are all blank"),
        );
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for DiffWhitespaceArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            ignore_all_space: pqvcs_cli_runtime::cli_args::take_flag(matches, "ignore_all_space"),
            ignore_space_change: pqvcs_cli_runtime::cli_args::take_flag(
                matches,
                "ignore_space_change",
            ),
            ignore_blank_lines: pqvcs_cli_runtime::cli_args::take_flag(
                matches,
                "ignore_blank_lines",
            ),
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

impl clap::Args for DiffArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::string("revision").short('r').long("revision").value_name("REV").conflicts_with_all(["from", "to"]).help("Show changes introduced by a single revision (compared against its first parent)"));
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::string("from").long("from").value_name("REV").help("Starting revision for a comparison (defaults to `@-`, or empty tree if `@` has no parent)"));
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("to")
                .long("to")
                .value_name("REV")
                .help("Ending revision for a comparison (defaults to `@`)"),
        );
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::usize_arg("context").short('U').long("context").value_name("N").help("Number of unchanged context lines around each unified diff hunk (defaults to `diff.context` or 3)"));
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("stat")
                .long("stat")
                .conflicts_with_all(["name_only", "name_status"])
                .help("Show per-file change kinds and line counts instead of unified hunks"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("name_only")
                .long("name-only")
                .conflicts_with_all(["stat", "name_status", "word_diff", "tool"])
                .help("Show only the paths of changed files instead of unified hunks"),
        );
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::flag("name_status").long("name-status").conflicts_with_all(["stat", "name_only", "word_diff", "tool"]).help("Show changed file paths with their status codes (A/M/D/R/C) instead of unified hunks"));
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::flag("word_diff").long("word-diff").conflicts_with_all(["stat", "name_only", "name_status"]).help("Show inline word-level diffs (`[-removed-]{+added+}`) instead of whole-line hunks"));
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::value_enum::<SyntaxChoice>("syntax").long("syntax").value_name("MODE").help("Control built-in syntax highlighting on terminal diffs (`auto`, `always`, or `never`; defaults to `diff.syntax` or `auto`)"));
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::flag("side_by_side").short('y').long("side-by-side").conflicts_with_all(["unified", "stat", "name_only", "name_status", "word_diff", "tool"]).help("Show changes in a built-in two-column side-by-side layout (falls back to unified below 60 columns)"));
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::flag("unified").long("unified").conflicts_with_all(["side_by_side", "stat", "name_only", "name_status", "word_diff", "tool"]).help("Show changes in single-column unified layout (overrides `diff.layout=side-by-side`)"));
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::usize_arg("width").long("width").value_name("COLS").conflicts_with_all(["unified", "stat", "name_only", "name_status", "word_diff", "tool"]).help("Target terminal width in columns for side-by-side output (defaults to `COLUMNS`, terminal width, or 80)"));
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::value_enum::<OverflowChoice>("overflow").long("overflow").value_name("MODE").conflicts_with_all(["unified", "stat", "name_only", "name_status", "word_diff", "tool"]).help("Control how long lines overflow side-by-side panes (`wrap` or `truncate`; defaults to `diff.side_by_side_overflow` or `wrap`)"));
        cmd = cmd.arg(
            clap::Arg::new("find_renames")
                .value_parser(clap::builder::RangedU64ValueParser::<u8>::new().range(0..=100))
                .short('M')
                .long("find-renames")
                .value_name("PERCENT")
                .num_args(0..=1)
                .default_missing_value("50")
                .help("Detect renamed files (optional similarity percentage 0..=100, default 50)"),
        );
        cmd = cmd.arg(clap::Arg::new("find_copies").value_parser(clap::builder::RangedU64ValueParser::<u8>::new().range(0..=100)).short('c').long("find-copies").value_name("PERCENT").num_args(0..=1).default_missing_value("50").help("Detect copied files as well as renames (optional similarity percentage 0..=100, default 50)"));
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::string("tool").long("tool").value_name("TOOL").conflicts_with_all(["stat", "name_only", "name_status", "json", "word_diff"]).help("Launch an external 2-way diff tool (`vimdiff`, `meld`, `kdiff3`, `code`, `smerge`, `opendiff`, `custom`, or `env`)"));
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("exit_code")
                .long("exit-code")
                .conflicts_with_all(["tool"])
                .help("Exit with status 1 if effective differences exist, 0 otherwise"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("check")
                .long("check")
                .conflicts_with_all([
                    "tool",
                    "stat",
                    "name_only",
                    "name_status",
                    "word_diff",
                    "side_by_side",
                ])
                .help("Check added lines for trailing whitespace, space-before-tab indentation, and conflict markers (exits with status 2 on findings)"),
        );
        cmd = <DiffWhitespaceArgs as clap::Args>::augment_args(cmd);
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::paths("paths")
                .num_args(0..)
                .value_name("PATH")
                .help("Limit diff output to these file or directory paths"),
        );
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for DiffArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            revision: pqvcs_cli_runtime::cli_args::take_opt(matches, "revision")?,
            from: pqvcs_cli_runtime::cli_args::take_opt(matches, "from")?,
            to: pqvcs_cli_runtime::cli_args::take_opt(matches, "to")?,
            context: pqvcs_cli_runtime::cli_args::take_opt(matches, "context")?,
            stat: pqvcs_cli_runtime::cli_args::take_flag(matches, "stat"),
            name_only: pqvcs_cli_runtime::cli_args::take_flag(matches, "name_only"),
            name_status: pqvcs_cli_runtime::cli_args::take_flag(matches, "name_status"),
            word_diff: pqvcs_cli_runtime::cli_args::take_flag(matches, "word_diff"),
            syntax: pqvcs_cli_runtime::cli_args::take_opt(matches, "syntax")?,
            side_by_side: pqvcs_cli_runtime::cli_args::take_flag(matches, "side_by_side"),
            unified: pqvcs_cli_runtime::cli_args::take_flag(matches, "unified"),
            width: pqvcs_cli_runtime::cli_args::take_opt(matches, "width")?,
            overflow: pqvcs_cli_runtime::cli_args::take_opt(matches, "overflow")?,
            find_renames: pqvcs_cli_runtime::cli_args::take_opt(matches, "find_renames")?,
            find_copies: pqvcs_cli_runtime::cli_args::take_opt(matches, "find_copies")?,
            tool: pqvcs_cli_runtime::cli_args::take_opt(matches, "tool")?,
            exit_code: pqvcs_cli_runtime::cli_args::take_flag(matches, "exit_code"),
            check: pqvcs_cli_runtime::cli_args::take_flag(matches, "check"),
            whitespace: <DiffWhitespaceArgs as clap::FromArgMatches>::from_arg_matches_mut(
                matches,
            )?,
            paths: pqvcs_cli_runtime::cli_args::take_vec(matches, "paths")?,
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}
