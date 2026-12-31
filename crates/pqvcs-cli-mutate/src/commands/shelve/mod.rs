//! `ord shelve {push, list, show, apply, pop, drop}`: compatibility alias over
//! the unified signed `ord stash` store, with non-destructive read, show,
//! apply, pop, and drop support for legacy `.ord/shelves/<name>.json` files.

use std::path::PathBuf;

use super::stash::{
    self, StashArgs, StashCommand, StashDropArgs, StashListArgs, StashPushArgs, StashShowArgs,
};
use super::RunContext;
use crate::error::CliError;

pub use super::shelve_store::collect_gc_roots;

/// Subcommands of `ord shelve` (compatibility alias for `ord stash`).
#[derive(Debug)]
pub enum ShelveCommand {
    /// Snapshot uncommitted edits into a named signed stash and restore the working copy to `@-`.
    Push(ShelvePushArgs),
    /// List active signed stashes and any legacy local shelves.
    List(ShelveListArgs),
    /// Show the diff stored in a named stash or legacy shelf.
    Show(ShelveShowArgs),
    /// Reapply a named stash or legacy shelf onto the working copy using 3-way merge (keeping it).
    Apply(ShelveApplyArgs),
    /// Reapply a named stash or legacy shelf using 3-way merge and drop it.
    Pop(ShelvePopArgs),
    /// Drop a named stash or legacy shelf.
    Drop(ShelveDropArgs),
}

/// Arguments of `ord shelve push`.
#[derive(Debug)]
pub struct ShelvePushArgs {
    /// Name for the new stash entry.
    pub(crate) name: String,
    /// Optional human-readable description for the stash.
    pub(crate) message: Option<String>,
    /// Allow shelving during an active Git operation (overrides the Git-operation guard).
    pub(crate) force: bool,
    /// Preview what would be shelved without modifying the repository or working copy.
    pub(crate) dry_run: bool,
    /// Optional paths to shelve (default: all modified paths).
    pub(crate) paths: Vec<PathBuf>,
}

/// Arguments of `ord shelve list`.
#[derive(Debug)]
pub struct ShelveListArgs {}

/// Arguments of `ord shelve show`.
#[derive(Debug)]
pub struct ShelveShowArgs {
    /// Name of the stash or legacy shelf to inspect.
    pub(crate) name: String,
    /// Show per-file change kinds and line counts instead of unified hunks.
    pub(crate) stat: bool,
    /// Number of unchanged context lines around each unified diff hunk (defaults to `diff.context` or 3).
    pub(crate) context: Option<usize>,
}

/// Arguments of `ord shelve apply`.
#[derive(Debug)]
pub struct ShelveApplyArgs {
    /// Name of the stash or legacy shelf to apply.
    pub(crate) name: String,
    /// Allow applying during an active Git operation (overrides the Git-operation guard).
    pub(crate) force: bool,
    /// Preview the 3-way merge without modifying the repository or working copy.
    pub(crate) dry_run: bool,
}

/// Arguments of `ord shelve pop`.
#[derive(Debug)]
pub struct ShelvePopArgs {
    /// Name of the stash or legacy shelf to pop.
    pub(crate) name: String,
    /// Allow popping during an active Git operation (overrides the Git-operation guard).
    pub(crate) force: bool,
    /// Preview the 3-way merge without modifying the repository, working copy, or stash.
    pub(crate) dry_run: bool,
}

/// Arguments of `ord shelve drop`.
#[derive(Debug)]
pub struct ShelveDropArgs {
    /// Name of the stash or legacy shelf to delete.
    pub(crate) name: String,
    /// Allow dropping during an active Git operation (overrides the Git-operation guard).
    pub(crate) force: bool,
    /// Preview dropping the stash without modifying the repository.
    pub(crate) dry_run: bool,
}

/// Dispatches an `ord shelve` subcommand onto the unified signed `ord stash` backend.
pub fn shelve(command: &ShelveCommand, ctx: &RunContext) -> Result<(), CliError> {
    match command {
        ShelveCommand::Push(args) => stash::stash(
            &StashArgs {
                subcommand: Some(StashCommand::Push(StashPushArgs {
                    name: Some(args.name.clone()),
                    message: args.message.clone(),
                    patch: false,
                    force: args.force,
                    dry_run: args.dry_run,
                    paths: args.paths.clone(),
                })),
            },
            ctx,
        ),
        ShelveCommand::List(_) => stash::stash(
            &StashArgs {
                subcommand: Some(StashCommand::List(StashListArgs {})),
            },
            ctx,
        ),
        ShelveCommand::Show(args) => stash::show(
            &StashShowArgs {
                stash: Some(args.name.clone()),
                stat: args.stat,
                context: args.context,
            },
            ctx,
        ),
        ShelveCommand::Apply(args) => {
            stash::apply_or_pop(Some(&args.name), args.force, args.dry_run, false, ctx)
        }
        ShelveCommand::Pop(args) => {
            stash::apply_or_pop(Some(&args.name), args.force, args.dry_run, true, ctx)
        }
        ShelveCommand::Drop(args) => stash::drop_stash(
            &StashDropArgs {
                stash: Some(args.name.clone()),
                force: args.force,
                dry_run: args.dry_run,
            },
            ctx,
        ),
    }
}

impl clap::Subcommand for ShelveCommand {
    fn augment_subcommands(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.subcommand(<ShelvePushArgs as clap::Args>::augment_args(clap::Command::new("push").about("Snapshot uncommitted edits into a named signed stash and restore the working copy to `@-`")));
        cmd = cmd.subcommand(<ShelveListArgs as clap::Args>::augment_args(
            clap::Command::new("list")
                .about("List active signed stashes and any legacy local shelves"),
        ));
        cmd = cmd.subcommand(<ShelveShowArgs as clap::Args>::augment_args(
            clap::Command::new("show")
                .about("Show the diff stored in a named stash or legacy shelf"),
        ));
        cmd = cmd.subcommand(<ShelveApplyArgs as clap::Args>::augment_args(clap::Command::new("apply").about("Reapply a named stash or legacy shelf onto the working copy using 3-way merge (keeping it)")));
        cmd = cmd.subcommand(<ShelvePopArgs as clap::Args>::augment_args(
            clap::Command::new("pop")
                .about("Reapply a named stash or legacy shelf using 3-way merge and drop it"),
        ));
        cmd = cmd.subcommand(<ShelveDropArgs as clap::Args>::augment_args(
            clap::Command::new("drop").about("Drop a named stash or legacy shelf"),
        ));
        cmd
    }

    fn augment_subcommands_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_subcommands(cmd)
    }

    fn has_subcommand(name: &str) -> bool {
        matches!(name, "push" | "list" | "show" | "apply" | "pop" | "drop")
    }
}

impl clap::FromArgMatches for ShelveCommand {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        let Some((name, mut sub_matches)) = matches.remove_subcommand() else {
            return Err(pqvcs_cli_runtime::cli_args::missing_subcommand());
        };
        let _ = &mut sub_matches;
        match name.as_str() {
            "push" => Ok(Self::Push(
                <ShelvePushArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "list" => Ok(Self::List(
                <ShelveListArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "show" => Ok(Self::Show(
                <ShelveShowArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "apply" => Ok(Self::Apply(
                <ShelveApplyArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "pop" => Ok(Self::Pop(
                <ShelvePopArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "drop" => Ok(Self::Drop(
                <ShelveDropArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            _ => Err(pqvcs_cli_runtime::cli_args::unknown_subcommand(&name)),
        }
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

impl clap::Args for ShelvePushArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("name")
                .required(true)
                .value_name("NAME")
                .help("Name for the new stash entry"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("message")
                .short('m')
                .long("message")
                .value_name("TEXT")
                .help("Optional human-readable description for the stash"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("force")
                .long("force")
                .help(
                "Allow shelving during an active Git operation (overrides the Git-operation guard)",
            ),
        );
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::flag("dry_run").short('n').long("dry-run").help("Preview what would be shelved without modifying the repository or working copy"));
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::paths("paths")
                .num_args(0..)
                .value_name("PATH")
                .help("Optional paths to shelve (default: all modified paths)"),
        );
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for ShelvePushArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            name: pqvcs_cli_runtime::cli_args::take_req(matches, "name")?,
            message: pqvcs_cli_runtime::cli_args::take_opt(matches, "message")?,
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

impl clap::Args for ShelveListArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for ShelveListArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(_matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {})
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

impl clap::Args for ShelveShowArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("name")
                .required(true)
                .value_name("NAME")
                .help("Name of the stash or legacy shelf to inspect"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("stat")
                .long("stat")
                .help("Show per-file change kinds and line counts instead of unified hunks"),
        );
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::usize_arg("context").short('U').long("context").value_name("N").help("Number of unchanged context lines around each unified diff hunk (defaults to `diff.context` or 3)"));
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for ShelveShowArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            name: pqvcs_cli_runtime::cli_args::take_req(matches, "name")?,
            stat: pqvcs_cli_runtime::cli_args::take_flag(matches, "stat"),
            context: pqvcs_cli_runtime::cli_args::take_opt(matches, "context")?,
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

impl clap::Args for ShelveApplyArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("name")
                .required(true)
                .value_name("NAME")
                .help("Name of the stash or legacy shelf to apply"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("force")
                .long("force")
                .help(
                "Allow applying during an active Git operation (overrides the Git-operation guard)",
            ),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("dry_run")
                .short('n')
                .long("dry-run")
                .help("Preview the 3-way merge without modifying the repository or working copy"),
        );
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for ShelveApplyArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            name: pqvcs_cli_runtime::cli_args::take_req(matches, "name")?,
            force: pqvcs_cli_runtime::cli_args::take_flag(matches, "force"),
            dry_run: pqvcs_cli_runtime::cli_args::take_flag(matches, "dry_run"),
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

impl clap::Args for ShelvePopArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("name")
                .required(true)
                .value_name("NAME")
                .help("Name of the stash or legacy shelf to pop"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("force")
                .long("force")
                .help(
                "Allow popping during an active Git operation (overrides the Git-operation guard)",
            ),
        );
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::flag("dry_run").short('n').long("dry-run").help("Preview the 3-way merge without modifying the repository, working copy, or stash"));
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for ShelvePopArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            name: pqvcs_cli_runtime::cli_args::take_req(matches, "name")?,
            force: pqvcs_cli_runtime::cli_args::take_flag(matches, "force"),
            dry_run: pqvcs_cli_runtime::cli_args::take_flag(matches, "dry_run"),
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

impl clap::Args for ShelveDropArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("name")
                .required(true)
                .value_name("NAME")
                .help("Name of the stash or legacy shelf to delete"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("force")
                .long("force")
                .help(
                "Allow dropping during an active Git operation (overrides the Git-operation guard)",
            ),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("dry_run")
                .short('n')
                .long("dry-run")
                .help("Preview dropping the stash without modifying the repository"),
        );
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for ShelveDropArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            name: pqvcs_cli_runtime::cli_args::take_req(matches, "name")?,
            force: pqvcs_cli_runtime::cli_args::take_flag(matches, "force"),
            dry_run: pqvcs_cli_runtime::cli_args::take_flag(matches, "dry_run"),
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}
