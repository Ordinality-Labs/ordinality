//! Manual `clap` trait implementations for `file`.

use super::super::diff::SyntaxChoice;
use super::{
    FileAnnotateArgs, FileCheckIgnoreArgs, FileCommand, FileListArgs, FileSearchArgs, FileShowArgs,
    FileTrackArgs, FileUntrackArgs,
};

impl clap::Subcommand for FileCommand {
    fn augment_subcommands(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.subcommand(<FileAnnotateArgs as clap::Args>::augment_args(
            clap::Command::new("annotate")
                .about("Attribute each line of a file to its originating revision and signer"),
        ));
        cmd = cmd.subcommand(<FileShowArgs as clap::Args>::augment_args(
            clap::Command::new("show").about(
                "Print the raw contents of a file at a revision without modifying the working copy",
            ),
        ));
        cmd = cmd.subcommand(<FileListArgs as clap::Args>::augment_args(
            clap::Command::new("list")
                .about("List tracked files in a revision tree in sorted order"),
        ));
        cmd = cmd.subcommand(<FileSearchArgs as clap::Args>::augment_args(
            clap::Command::new("search")
                .about("Search tracked text files in a revision tree for a pattern"),
        ));
        cmd = cmd.subcommand(<FileUntrackArgs as clap::Args>::augment_args(
            clap::Command::new("untrack")
                .about("Stop tracking ignored files in `@` while keeping them on disk"),
        ));
        cmd = cmd.subcommand(<FileTrackArgs as clap::Args>::augment_args(
            clap::Command::new("track")
                .about("Snapshot untracked or oversized files into `@` without running `ord save`"),
        ));
        cmd = cmd.subcommand(<FileCheckIgnoreArgs as clap::Args>::augment_args(
            clap::Command::new("check-ignore").about(
                "Check which ignore rule matches a path and whether it is tracked (read-only)",
            ),
        ));
        cmd
    }

    fn augment_subcommands_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_subcommands(cmd)
    }

    fn has_subcommand(name: &str) -> bool {
        matches!(
            name,
            "annotate" | "show" | "list" | "search" | "untrack" | "track" | "check-ignore"
        )
    }
}

impl clap::FromArgMatches for FileCommand {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        let Some((name, mut sub_matches)) = matches.remove_subcommand() else {
            return Err(pqvcs_cli_runtime::cli_args::missing_subcommand());
        };
        let _ = &mut sub_matches;
        match name.as_str() {
            "annotate" => Ok(Self::Annotate(
                <FileAnnotateArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "show" => Ok(Self::Show(
                <FileShowArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "list" => Ok(Self::List(
                <FileListArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "search" => Ok(Self::Search(
                <FileSearchArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "untrack" => Ok(Self::Untrack(
                <FileUntrackArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "track" => Ok(Self::Track(
                <FileTrackArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "check-ignore" => Ok(Self::CheckIgnore(
                <FileCheckIgnoreArgs as clap::FromArgMatches>::from_arg_matches_mut(
                    &mut sub_matches,
                )?,
            )),
            _ => Err(pqvcs_cli_runtime::cli_args::unknown_subcommand(&name)),
        }
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

impl clap::Args for FileAnnotateArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("revision")
                .short('r')
                .long("revision")
                .value_name("REV")
                .help("Revision to inspect (default `@`)"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("lines")
                .short('L')
                .value_name("START,END")
                .help("Restrict output to an inclusive 1-based line range `START,END`"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("ignore_all_space")
                .short('w')
                .long("ignore-all-space")
                .help("Ignore all whitespace when comparing lines across revisions"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::strings("ignore_revs")
                .long("ignore-rev")
                .value_name("REV")
                .help(
                    "Ignore edits introduced by `<REV>` (repeatable; accepts revsets or Git SHAs)",
                ),
        );
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::os_string("ignore_revs_file").long("ignore-revs-file").value_name("FILE").help("Read revisions to ignore from `<FILE>` (pass `\"\"` to disable `blame.ignoreRevsFile`)"));
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("no_follow")
                .long("no-follow")
                .conflicts_with("find_renames")
                .help("Do not follow file renames when attributing lines"),
        );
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
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::value_enum::<SyntaxChoice>("syntax")
                .long("syntax")
                .value_name("MODE")
                .help("Control built-in syntax highlighting on annotated lines (`auto`, `always`, or `never`; defaults to `diff.syntax` or `auto`)"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::path("path")
                .required(true)
                .value_name("PATH")
                .help("Path to the file to annotate"),
        );
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for FileAnnotateArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            revision: pqvcs_cli_runtime::cli_args::take_opt(matches, "revision")?,
            lines: pqvcs_cli_runtime::cli_args::take_opt(matches, "lines")?,
            ignore_all_space: pqvcs_cli_runtime::cli_args::take_flag(matches, "ignore_all_space"),
            ignore_revs: pqvcs_cli_runtime::cli_args::take_vec(matches, "ignore_revs")?,
            ignore_revs_file: pqvcs_cli_runtime::cli_args::take_opt(matches, "ignore_revs_file")?,
            no_follow: pqvcs_cli_runtime::cli_args::take_flag(matches, "no_follow"),
            find_renames: pqvcs_cli_runtime::cli_args::take_opt(matches, "find_renames")?,
            syntax: pqvcs_cli_runtime::cli_args::take_opt(matches, "syntax")?,
            path: pqvcs_cli_runtime::cli_args::take_req(matches, "path")?,
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

impl clap::Args for FileShowArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("revision")
                .short('r')
                .long("revision")
                .value_name("REV")
                .help("Revision to read from (default `@`)"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::usize_arg("max_bytes")
                .long("max-bytes")
                .value_name("BYTES")
                .help("Maximum number of file bytes to return (capped in `--json` mode)"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::path("path")
                .required(true)
                .value_name("PATH")
                .help("Path to the file to print"),
        );
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for FileShowArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            revision: pqvcs_cli_runtime::cli_args::take_opt(matches, "revision")?,
            max_bytes: pqvcs_cli_runtime::cli_args::take_opt(matches, "max_bytes")?,
            path: pqvcs_cli_runtime::cli_args::take_req(matches, "path")?,
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

impl clap::Args for FileListArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("revision")
                .short('r')
                .long("revision")
                .value_name("REV")
                .help("Revision to list (default `@`)"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::paths("paths")
                .num_args(0..)
                .value_name("PATH")
                .help("Optional path prefixes to filter listed files"),
        );
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for FileListArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            revision: pqvcs_cli_runtime::cli_args::take_opt(matches, "revision")?,
            paths: pqvcs_cli_runtime::cli_args::take_vec(matches, "paths")?,
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

impl clap::Args for FileSearchArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("revision")
                .short('r')
                .long("revision")
                .value_name("REV")
                .help("Revision to search (default `@`)"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("fixed_strings")
                .short('F')
                .long("fixed-strings")
                .help("Interpret `<PATTERN>` as a literal string rather than a regular expression"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("ignore_case")
                .short('i')
                .long("ignore-case")
                .help("Perform case-insensitive matching"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::usize_arg("context")
                .short('C')
                .long("context")
                .value_name("N")
                .help("Print `N` lines of leading and trailing context around each match"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::usize_arg("after_context")
                .short('A')
                .long("after-context")
                .value_name("N")
                .help("Print `N` lines of trailing context after each match (overrides `-C`)"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::usize_arg("before_context")
                .short('B')
                .long("before-context")
                .value_name("N")
                .help("Print `N` lines of leading context before each match (overrides `-C`)"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("files_with_matches")
                .short('l')
                .long("files-with-matches")
                .conflicts_with_all(["count", "context", "before_context", "after_context"])
                .help("Print only the paths of files with at least one matching line"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("count")
                .short('c')
                .long("count")
                .conflicts_with_all([
                    "files_with_matches",
                    "context",
                    "before_context",
                    "after_context",
                ])
                .help("Print only the matching line count for each matching file"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("pattern")
                .required(true)
                .value_name("PATTERN")
                .help("Regular expression (or literal string with `-F`) to search for"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::paths("paths")
                .num_args(0..)
                .value_name("PATH")
                .help("Optional path prefixes to restrict the search"),
        );
        cmd = cmd.arg(
            clap::Arg::new("change_dir")
                .long("ord-internal-shadow-change-dir")
                .hide(true)
                .action(clap::ArgAction::Append)
                .value_parser(clap::builder::ValueParser::path_buf()),
        );
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for FileSearchArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            revision: pqvcs_cli_runtime::cli_args::take_opt(matches, "revision")?,
            fixed_strings: pqvcs_cli_runtime::cli_args::take_flag(matches, "fixed_strings"),
            ignore_case: pqvcs_cli_runtime::cli_args::take_flag(matches, "ignore_case"),
            context: pqvcs_cli_runtime::cli_args::take_opt(matches, "context")?,
            after_context: pqvcs_cli_runtime::cli_args::take_opt(matches, "after_context")?,
            before_context: pqvcs_cli_runtime::cli_args::take_opt(matches, "before_context")?,
            files_with_matches: pqvcs_cli_runtime::cli_args::take_flag(
                matches,
                "files_with_matches",
            ),
            count: pqvcs_cli_runtime::cli_args::take_flag(matches, "count"),
            pattern: pqvcs_cli_runtime::cli_args::take_req(matches, "pattern")?,
            paths: pqvcs_cli_runtime::cli_args::take_vec(matches, "paths")?,
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}
