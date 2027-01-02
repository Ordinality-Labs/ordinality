//! Manual `clap` trait implementations for `op`.

use super::{
    LogFormat, OpAbandonArgs, OpCommand, OpDiffArgs, OpLogArgs, OpRestoreArgs, OpShowArgs,
};

impl clap::Subcommand for OpCommand {
    fn augment_subcommands(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.subcommand(<OpLogArgs as clap::Args>::augment_args(
            clap::Command::new("log").about("List operations newest first"),
        ));
        cmd = cmd.subcommand(<OpShowArgs as clap::Args>::augment_args(clap::Command::new("show").about("Show metadata, created revisions, working-copy change, and branch deltas for one operation")));
        cmd = cmd.subcommand(<OpDiffArgs as clap::Args>::augment_args(
            clap::Command::new("diff").about("Compare repository state between two operations"),
        ));
        cmd = cmd.subcommand(<OpRestoreArgs as clap::Args>::augment_args(
            clap::Command::new("restore").about(
                "Restore the repository and working copy to a past operation's output state",
            ),
        ));
        cmd = cmd.subcommand(<OpAbandonArgs as clap::Args>::augment_args(
            clap::Command::new("abandon").about(
                "Compact `.ord/oplog` by abandoning old prefix operations into a signed checkpoint",
            ),
        ));
        cmd
    }

    fn augment_subcommands_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_subcommands(cmd)
    }

    fn has_subcommand(name: &str) -> bool {
        matches!(name, "log" | "show" | "diff" | "restore" | "abandon")
    }
}

impl clap::FromArgMatches for OpCommand {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        let Some((name, mut sub_matches)) = matches.remove_subcommand() else {
            return Err(pqvcs_cli_runtime::cli_args::missing_subcommand());
        };
        let _ = &mut sub_matches;
        match name.as_str() {
            "log" => Ok(Self::Log(
                <OpLogArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "show" => Ok(Self::Show(
                <OpShowArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "diff" => Ok(Self::Diff(
                <OpDiffArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "restore" => Ok(Self::Restore(
                <OpRestoreArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "abandon" => Ok(Self::Abandon(
                <OpAbandonArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            _ => Err(pqvcs_cli_runtime::cli_args::unknown_subcommand(&name)),
        }
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

impl clap::Args for OpAbandonArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("range")
                .value_name("RANGE")
                .help("Operation range to abandon (prefix before `<OP>`, `..<OP>`, or through `..=<OP>`)"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("before")
                .long("before")
                .value_name("DATE")
                .help("Abandon operations strictly older than this UTC date/time or relative duration (e.g. `2026-12-01`, `30d`)"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::usize_arg("keep")
                .long("keep")
                .value_name("COUNT")
                .help("Keep at most the most recent `COUNT` operations, abandoning older ones"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("dry_run")
                .short('n')
                .long("dry-run")
                .help("Preview which operations would be pruned without acquiring a write lock or modifying `.ord/oplog`"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("force")
                .long("force")
                .help("Override open agent run, active stash, and blocking orphan guards (human-only; refused inside `ord agent` runs)"),
        );
        cmd = cmd.group(
            clap::ArgGroup::new("selector")
                .required(true)
                .args(["range", "before", "keep"]),
        );
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for OpAbandonArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            range: pqvcs_cli_runtime::cli_args::take_opt(matches, "range")?,
            before: pqvcs_cli_runtime::cli_args::take_opt(matches, "before")?,
            keep: pqvcs_cli_runtime::cli_args::take_opt(matches, "keep")?,
            dry_run: pqvcs_cli_runtime::cli_args::take_flag(matches, "dry_run"),
            force: pqvcs_cli_runtime::cli_args::take_flag(matches, "force"),
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

impl clap::Args for OpLogArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::u64_arg("count")
                .short('n')
                .value_name("COUNT")
                .help("Show at most this many operations"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("op_type")
                .long("op-type")
                .value_name("TYPE")
                .help("Show only operations of this type (e.g. `rebase`, `save`, `run start`)"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("author")
                .long("author")
                .value_name("TEXT")
                .help("Show only operations whose signer (or agent run ID) contains TEXT"),
        );
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::string("since").long("since").value_name("DATE").help("Show only operations at or after this UTC date/time or relative duration (e.g. `2026-12-01`, `7d`)"));
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("until")
                .long("until")
                .value_name("DATE")
                .help("Show only operations at or before this UTC date/time or relative duration"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("reverse")
                .long("reverse")
                .help("Reverse output order (oldest first)"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::value_enum::<LogFormat>("format")
                .long("format")
                .value_name("FORMAT")
                .conflicts_with("json")
                .default_value({
                    static DEFAULT: std::sync::OnceLock<String> = std::sync::OnceLock::new();
                    DEFAULT
                        .get_or_init(|| {
                            clap::ValueEnum::to_possible_value(&(LogFormat::Text))
                                .map(|v| v.get_name().to_owned())
                                .unwrap_or_default()
                        })
                        .as_str()
                })
                .help("Output format (`text`, `dot`, `mermaid`, or `html`)"),
        );
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for OpLogArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            count: pqvcs_cli_runtime::cli_args::take_opt(matches, "count")?,
            op_type: pqvcs_cli_runtime::cli_args::take_opt(matches, "op_type")?,
            author: pqvcs_cli_runtime::cli_args::take_opt(matches, "author")?,
            since: pqvcs_cli_runtime::cli_args::take_opt(matches, "since")?,
            until: pqvcs_cli_runtime::cli_args::take_opt(matches, "until")?,
            reverse: pqvcs_cli_runtime::cli_args::take_flag(matches, "reverse"),
            format: pqvcs_cli_runtime::cli_args::take_req(matches, "format")?,
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

impl clap::Args for OpShowArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::string("op").required(true).value_name("OP").help("Operation to inspect (`Op_ID` hex prefix, optional `<alg>:` prefix, or `@` for latest)"));
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("stat")
                .long("stat")
                .help("Show working-copy paths changed by this operation"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("patch")
                .short('p')
                .long("patch")
                .help("Show unified diff patches for working-copy changes in this operation"),
        );
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for OpShowArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            op: pqvcs_cli_runtime::cli_args::take_req(matches, "op")?,
            stat: pqvcs_cli_runtime::cli_args::take_flag(matches, "stat"),
            patch: pqvcs_cli_runtime::cli_args::take_flag(matches, "patch"),
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

impl clap::Args for OpDiffArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("from")
                .long("from")
                .required(true)
                .value_name("OP1")
                .help("Starting operation (`Op_ID` prefix or `@`)"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("to")
                .long("to")
                .value_name("OP2")
                .help("Ending operation (`Op_ID` prefix or `@`; defaults to `@`)"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("stat")
                .long("stat")
                .help("Show working-copy paths changed between the two operations"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("patch")
                .short('p')
                .long("patch")
                .help(
                    "Show unified diff patches for working-copy changes between the two operations",
                ),
        );
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for OpDiffArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            from: pqvcs_cli_runtime::cli_args::take_req(matches, "from")?,
            to: pqvcs_cli_runtime::cli_args::take_opt(matches, "to")?,
            stat: pqvcs_cli_runtime::cli_args::take_flag(matches, "stat"),
            patch: pqvcs_cli_runtime::cli_args::take_flag(matches, "patch"),
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

impl clap::Args for OpRestoreArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("op")
                .required_unless_present("interactive")
                .conflicts_with("interactive")
                .value_name("OP")
                .help("Operation to restore (`Op_ID` hex prefix, optional `<alg>:` prefix, or `@` for latest)"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("interactive")
                .short('i')
                .long("interactive")
                .required_unless_present("op")
                .conflicts_with_all(["op", "dry_run", "json"])
                .help("Interactively pick an operation from the operation log to restore"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("yes")
                .short('y')
                .long("yes")
                .help("Apply the restore without prompting for confirmation"),
        );
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::flag("dry_run").short('n').long("dry-run").help("Show what restoring this operation would change without modifying the repository or working copy"));
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("force")
                .long("force")
                .help(
                "Allow restore during an active Git operation (overrides the Git-operation guard)",
            ),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("stat")
                .long("stat")
                .help("Show per-file diffstat for the restore preview or summary"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("patch")
                .short('p')
                .long("patch")
                .help("Show unified diff patches for the restore preview or summary"),
        );
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for OpRestoreArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            op: pqvcs_cli_runtime::cli_args::take_opt(matches, "op")?,
            interactive: pqvcs_cli_runtime::cli_args::take_flag(matches, "interactive"),
            yes: pqvcs_cli_runtime::cli_args::take_flag(matches, "yes"),
            dry_run: pqvcs_cli_runtime::cli_args::take_flag(matches, "dry_run"),
            force: pqvcs_cli_runtime::cli_args::take_flag(matches, "force"),
            stat: pqvcs_cli_runtime::cli_args::take_flag(matches, "stat"),
            patch: pqvcs_cli_runtime::cli_args::take_flag(matches, "patch"),
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}
