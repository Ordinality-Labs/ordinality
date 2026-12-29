//! Two-stage lazy `clap` subcommand dispatch for `ord`.
//!
//! Stage one scans `expanded_args` past leading global flags to identify the
//! top-level subcommand (including visible aliases `bookmark` and `checkout`,
//! `help <cmd>`, `help <group> <child>`, `<group> help <child>`, and optional
//! nested child subcommand for subcommand groups). Stage two builds a scoped
//! `clap::Command` containing only [`GlobalArgs`] and the selected subcommand.
//! Top-level help requests (`ord`, `-h`, `--help`, bare `help`, and valid
//! leading global flags followed by `-h`/`--help`/`help`) render from a shallow
//! top-level command without nested subcommands or subcommand-specific
//! arguments, and flagged `-V`/`--version` requests validate leading global
//! flags against a zero-subcommand root command, falling back to full
//! [`Cli::try_parse_from`] only for unknown flags, unknown subcommands, or
//! post-separator tokens.

use std::ffi::OsString;

use clap::error::ErrorKind;
use clap::{Args, Command as ClapCommand, FromArgMatches};

mod nested;
mod nested_extract;
mod nested_shallow;
mod stage_one;
mod timeout;

pub(super) use nested::NestedChild;
use stage_one::is_top_level_help_subcommand_at;
pub(super) use stage_one::{
    is_help_all_at, is_top_level_help_request, is_version_request, scan_leading_global_flags,
    scan_stage_one, HelpLevel, LeadingScan, StageOneMatch,
};
pub(super) use timeout::parse_lock_timeout;

use super::color::{apply_clap_color, resolve_clap_color_choice};
use super::help::{
    with_cached_categorized_help, CLI_ABOUT, CLI_LONG_ABOUT, HOSTED_ABOUT, HOSTED_LONG_ABOUT,
};
use super::{Cli, Command, GlobalArgs};
use crate::commands::abandon::AbandonArgs;
use crate::commands::agent::AgentArgs;
use crate::commands::apply::ApplyArgs;
use crate::commands::bisect::BisectCommand;
use crate::commands::branch::BranchArgs;
use crate::commands::bugreport::BugreportArgs;
use crate::commands::bundle::BundleCommand;
use crate::commands::cherry_pick::CherryPickArgs;
use crate::commands::clean::CleanArgs;
use crate::commands::completions::CompletionsArgs;
use crate::commands::config::ConfigCommand;
use crate::commands::describe::DescribeArgs;
use crate::commands::diff::DiffArgs;
use crate::commands::doctor::DoctorArgs;
use crate::commands::duplicate::DuplicateArgs;
use crate::commands::evolog::EvologArgs;
use crate::commands::file::{FileAnnotateArgs, FileCommand};
use crate::commands::gc::GcArgs;
use crate::commands::git::{CloneArgs, FetchArgs, GitCommand, PullArgs, PushArgs};
use crate::commands::hosted::HostedCommand;
use crate::commands::init::InitArgs;
use crate::commands::key::KeyCommand;
use crate::commands::log::LogArgs;
use crate::commands::merge::MergeArgs;
use crate::commands::op::OpCommand;
use crate::commands::pr::PrCommand;
use crate::commands::proof_show::ProofCommand;
use crate::commands::provenance::ProvenanceArgs;
use crate::commands::range_diff::RangeDiffArgs;
use crate::commands::rebase::RebaseArgs;
use crate::commands::redo::RedoArgs;
use crate::commands::rehearse::RehearseCommand;
use crate::commands::resolve::ResolveArgs;
use crate::commands::restore::RestoreArgs;
use crate::commands::revert::RevertArgs;
use crate::commands::save::SaveArgs;
use crate::commands::shelve::ShelveCommand;
use crate::commands::show::ShowArgs;
use crate::commands::sparse::SparseCommand;
use crate::commands::split::SplitArgs;
use crate::commands::squash::SquashArgs;
use crate::commands::stash::StashArgs;
use crate::commands::status::StatusArgs;
use crate::commands::step::StepArgs;
use crate::commands::switch::SwitchArgs;
use crate::commands::tag::TagCommand;
use crate::commands::undo::UndoArgs;
use crate::commands::verify::VerifyArgs;
use crate::commands::version::{self, VersionArgs};
use crate::commands::who::WhoArgs;
use crate::commands::workspace::WorkspaceCommand;
use pqvcs_cli_mutate::commands::absorb::AbsorbArgs;
use pqvcs_cli_mutate::commands::fix::FixArgs;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum TopCommand {
    Init,
    Clone,
    Fetch,
    Pull,
    Push,
    Status,
    Diff,
    Show,
    RangeDiff,
    Save,
    Branch,
    Switch,
    Next,
    Prev,
    Stash,
    Describe,
    Squash,
    Absorb,
    Fix,
    Split,
    Abandon,
    Rebase,
    Merge,
    Duplicate,
    CherryPick,
    Revert,
    Resolve,
    Restore,
    Clean,
    Shelve,
    Apply,
    Undo,
    Redo,
    Log,
    Evolog,
    Op,
    Who,
    Verify,
    Provenance,
    Gc,
    Doctor,
    Config,
    Proof,
    Bundle,
    Version,
    Agent,
    Hosted,
    Git,
    Sparse,
    Pr,
    File,
    Blame,
    Tag,
    Key,
    Rehearse,
    Bisect,
    Workspace,
    Completions,
    Bugreport,
}

impl TopCommand {
    /// All top-level commands in exact [`Command`] enum declaration order.
    pub(super) const ALL: [Self; 59] = [
        Self::Init,
        Self::Clone,
        Self::Fetch,
        Self::Pull,
        Self::Push,
        Self::Status,
        Self::Diff,
        Self::Show,
        Self::RangeDiff,
        Self::Save,
        Self::Branch,
        Self::Switch,
        Self::Next,
        Self::Prev,
        Self::Stash,
        Self::Describe,
        Self::Squash,
        Self::Absorb,
        Self::Fix,
        Self::Split,
        Self::Abandon,
        Self::Rebase,
        Self::Merge,
        Self::Duplicate,
        Self::CherryPick,
        Self::Revert,
        Self::Resolve,
        Self::Restore,
        Self::Clean,
        Self::Shelve,
        Self::Apply,
        Self::Undo,
        Self::Redo,
        Self::Log,
        Self::Evolog,
        Self::Op,
        Self::Who,
        Self::Verify,
        Self::Provenance,
        Self::Gc,
        Self::Doctor,
        Self::Config,
        Self::Proof,
        Self::Bundle,
        Self::Version,
        Self::Agent,
        Self::Hosted,
        Self::Git,
        Self::Sparse,
        Self::Pr,
        Self::File,
        Self::Blame,
        Self::Tag,
        Self::Key,
        Self::Rehearse,
        Self::Bisect,
        Self::Workspace,
        Self::Completions,
        Self::Bugreport,
    ];

    pub(super) fn from_name(name: &str) -> Option<Self> {
        match name {
            "init" => Some(Self::Init),
            "clone" => Some(Self::Clone),
            "fetch" => Some(Self::Fetch),
            "pull" => Some(Self::Pull),
            "push" => Some(Self::Push),
            "status" => Some(Self::Status),
            "diff" => Some(Self::Diff),
            "show" => Some(Self::Show),
            "range-diff" => Some(Self::RangeDiff),
            "save" => Some(Self::Save),
            "branch" | "bookmark" => Some(Self::Branch),
            "switch" | "checkout" => Some(Self::Switch),
            "next" => Some(Self::Next),
            "prev" => Some(Self::Prev),
            "stash" => Some(Self::Stash),
            "describe" => Some(Self::Describe),
            "squash" => Some(Self::Squash),
            "absorb" => Some(Self::Absorb),
            "fix" => Some(Self::Fix),
            "split" => Some(Self::Split),
            "abandon" => Some(Self::Abandon),
            "rebase" => Some(Self::Rebase),
            "merge" => Some(Self::Merge),
            "duplicate" => Some(Self::Duplicate),
            "cherry-pick" | "pick" => Some(Self::CherryPick),
            "revert" | "backout" => Some(Self::Revert),
            "resolve" => Some(Self::Resolve),
            "restore" => Some(Self::Restore),
            "clean" => Some(Self::Clean),
            "shelve" => Some(Self::Shelve),
            "apply" => Some(Self::Apply),
            "undo" => Some(Self::Undo),
            "redo" => Some(Self::Redo),
            "log" => Some(Self::Log),
            "evolog" => Some(Self::Evolog),
            "op" => Some(Self::Op),
            "who" => Some(Self::Who),
            "verify" => Some(Self::Verify),
            "provenance" => Some(Self::Provenance),
            "gc" => Some(Self::Gc),
            "doctor" => Some(Self::Doctor),
            "config" => Some(Self::Config),
            "proof" => Some(Self::Proof),
            "bundle" => Some(Self::Bundle),
            "version" => Some(Self::Version),
            "agent" => Some(Self::Agent),
            "hosted" => Some(Self::Hosted),
            "git" => Some(Self::Git),
            "sparse" => Some(Self::Sparse),
            "pr" => Some(Self::Pr),
            "file" => Some(Self::File),
            "blame" => Some(Self::Blame),
            "tag" => Some(Self::Tag),
            "key" => Some(Self::Key),
            "rehearse" => Some(Self::Rehearse),
            "bisect" => Some(Self::Bisect),
            "workspace" => Some(Self::Workspace),
            "completions" => Some(Self::Completions),
            "bugreport" => Some(Self::Bugreport),
            _ => None,
        }
    }

    pub(super) fn cli_name(self) -> &'static str {
        match self {
            Self::Init => "init",
            Self::Clone => "clone",
            Self::Fetch => "fetch",
            Self::Pull => "pull",
            Self::Push => "push",
            Self::Status => "status",
            Self::Diff => "diff",
            Self::Show => "show",
            Self::RangeDiff => "range-diff",
            Self::Save => "save",
            Self::Branch => "branch",
            Self::Switch => "switch",
            Self::Next => "next",
            Self::Prev => "prev",
            Self::Stash => "stash",
            Self::Describe => "describe",
            Self::Squash => "squash",
            Self::Absorb => "absorb",
            Self::Fix => "fix",
            Self::Split => "split",
            Self::Abandon => "abandon",
            Self::Rebase => "rebase",
            Self::Merge => "merge",
            Self::Duplicate => "duplicate",
            Self::CherryPick => "cherry-pick",
            Self::Revert => "revert",
            Self::Resolve => "resolve",
            Self::Restore => "restore",
            Self::Clean => "clean",
            Self::Shelve => "shelve",
            Self::Apply => "apply",
            Self::Undo => "undo",
            Self::Redo => "redo",
            Self::Log => "log",
            Self::Evolog => "evolog",
            Self::Op => "op",
            Self::Who => "who",
            Self::Verify => "verify",
            Self::Provenance => "provenance",
            Self::Gc => "gc",
            Self::Doctor => "doctor",
            Self::Config => "config",
            Self::Proof => "proof",
            Self::Bundle => "bundle",
            Self::Version => "version",
            Self::Agent => "agent",
            Self::Hosted => "hosted",
            Self::Git => "git",
            Self::Sparse => "sparse",
            Self::Pr => "pr",
            Self::File => "file",
            Self::Blame => "blame",
            Self::Tag => "tag",
            Self::Key => "key",
            Self::Rehearse => "rehearse",
            Self::Bisect => "bisect",
            Self::Workspace => "workspace",
            Self::Completions => "completions",
            Self::Bugreport => "bugreport",
        }
    }

    pub(super) fn is_hidden(self) -> bool {
        match self {
            Self::Sparse => true,
            #[cfg(not(feature = "hosted-client"))]
            Self::Hosted => true,
            _ => false,
        }
    }

    pub(super) fn is_group(self) -> bool {
        matches!(
            self,
            Self::Op
                | Self::Shelve
                | Self::Config
                | Self::Proof
                | Self::Bundle
                | Self::Hosted
                | Self::Git
                | Self::Sparse
                | Self::Pr
                | Self::File
                | Self::Tag
                | Self::Key
                | Self::Rehearse
                | Self::Bisect
                | Self::Workspace
        )
    }

    pub(super) fn is_hybrid_group(self) -> bool {
        matches!(self, Self::Agent | Self::Branch | Self::Stash)
    }

    pub(super) fn has_subcommands(self) -> bool {
        self.is_group() || self.is_hybrid_group()
    }

    pub(super) const fn about(self) -> &'static str {
        match self {
            Self::Init => "Create a repository in the current or target directory",
            Self::Clone => "Clone a Git repository and initialize Ordinality colocation in one step",
            Self::Fetch => {
                "Fetch from a Git remote and immediately sync remote-tracking refs into Ordinality"
            }
            Self::Pull => {
                "Fetch from a Git remote and integrate upstream commits into the active branch (`--ff-only` by default; pass `--rebase` or `--merge` when diverged)"
            }
            Self::Push => {
                "Export local changes, push to a Git remote, and sync updated remote-tracking refs"
            }
            Self::Status => "Show what changed in the working copy",
            Self::Diff => "Show line-level changes in the working copy or between revisions",
            Self::Show => "Show revision metadata, signer provenance, and diff output",
            Self::RangeDiff => {
                "Compare two revision ranges or a revision against its predecessor using Change_IDs"
            }
            Self::Save => "Describe the current change and start a new one",
            Self::Branch => "List, create, move, or delete named branches",
            Self::Switch => "Switch the working copy onto a branch or revision",
            Self::Next => "Step the working-copy parent forward to a child revision",
            Self::Prev => "Step the working-copy parent backward to a parent revision",
            Self::Stash => "Stash, list, pop, or drop uncommitted working-copy edits",
            Self::Describe => "Update the description of a revision",
            Self::Squash => "Fold changes from one revision into another",
            Self::Absorb => {
                "Conservatively fold unambiguous hunks into their originating ancestor revisions"
            }
            Self::Fix => "Format matching files across mutable revisions in one signed operation",
            Self::Split => "Partition a revision into two sequential revisions by path",
            Self::Abandon => {
                "Remove revisions from the active history and reparent their children"
            }
            Self::Rebase => "Rebase revisions onto a new destination, preserving conflicts",
            Self::Merge => "Merge two or more revisions into a multi-parent change",
            Self::Duplicate => {
                "Copy revisions with new Change_IDs, optionally onto a new destination"
            }
            Self::CherryPick => "Replay revisions linearly onto the active branch or working copy",
            Self::Revert => "Create inverse commits that undo the changes of one or more revisions",
            Self::Resolve => "Inspect and resolve working-copy conflicts",
            Self::Restore => "Take files back from another revision",
            Self::Clean => {
                "Preview or remove ignored and oversized untracked artifacts from the working copy"
            }
            Self::Shelve => {
                "Park and reapply uncommitted working-copy edits as named local shelves"
            }
            Self::Apply => "Apply unified diff patches to the working copy",
            Self::Undo => "Take back the last step, files included",
            Self::Redo => "Redo the last undone step, files included",
            Self::Log => "List revisions or operations",
            Self::Evolog => "Show the predecessor evolution history of a change",
            Self::Op => {
                "Inspect signed operations and compare repository views between operations"
            }
            Self::Who => "Show this computer's key, or who changed a path",
            Self::Verify => "Check the whole repository offline",
            Self::Provenance => {
                "Summarize signed human and agent provenance for a revision range (Git metadata is advisory until verified offline)"
            }
            Self::Gc => "Pack loose objects into compressed packfiles and clean up stale files",
            Self::Doctor => {
                "Check local environment, repository health, stranded work, and stale locks (read-only by default; supports --fix)"
            }
            Self::Config => "Inspect or update repository configuration in `.ord/config`",
            Self::Proof => "Create, warrant, verify, protect, or show proof bundles",
            Self::Bundle => "Create, verify, or import signed offline history bundles",
            Self::Version => "Identify this Ordinality binary",
            Self::Agent => "Run a command (a coding agent) under its own key",
            Self::Hosted => HOSTED_ABOUT,
            Self::Git => {
                "Set up, sync, fetch, push, or inspect commit mappings for a colocated Git repository"
            }
            Self::Sparse => "Manage Git sparse-checkout patterns in a colocated repository",
            Self::Pr => {
                "Check readiness, list, view, create, review, or merge pull/merge requests across GitHub and GitLab"
            }
            Self::File => "Inspect files at any revision without modifying the working copy",
            Self::Blame => {
                "Attribute each line of a file to its originating revision and signer (alias for `ord file annotate`)"
            }
            Self::Tag => "Create, list, or delete lightweight tags",
            Self::Key => "Export, list, label, and manage local trust for signer keys",
            Self::Rehearse => "Rehearse integrating several candidates without changing anything",
            Self::Bisect => {
                "Binary-search revision history to isolate a regression without recording operations"
            }
            Self::Workspace => {
                "Add, list, forget, or update linked workspaces sharing this repository"
            }
            Self::Completions => {
                "Generate shell completion scripts for bash, zsh, fish, or powershell"
            }
            Self::Bugreport => {
                "Generate a sanitized diagnostic bundle for bug reports (read-only)"
            }
        }
    }

    pub(super) const fn visible_aliases(self) -> &'static [&'static str] {
        match self {
            Self::Branch => &["bookmark"],
            Self::Switch => &["checkout"],
            Self::CherryPick => &["pick"],
            Self::Revert => &["backout"],
            _ => &[],
        }
    }

    fn apply_about(self, cmd: ClapCommand) -> ClapCommand {
        let mut cmd = cmd.about(self.about()).long_about(None);
        if self == Self::Hosted {
            cmd = cmd.long_about(HOSTED_LONG_ABOUT);
        }
        for &alias in self.visible_aliases() {
            cmd = cmd.visible_alias(alias);
        }
        cmd
    }
}

fn build_top_subcommand(
    top: TopCommand,
    child: Option<NestedChild>,
    help_level: HelpLevel,
) -> ClapCommand {
    let base = ClapCommand::new(top.cli_name());
    let cmd = if let Some(nested) = child {
        let nested_cmd = nested.build_command();
        let nested_has_subcommands = nested_cmd.has_subcommands();
        let mut group = base
            .subcommand_required(true)
            .arg_required_else_help(true)
            .subcommand(nested_cmd);
        if help_level != HelpLevel::Group && !nested_has_subcommands {
            group = group.disable_help_subcommand(true);
        }
        group
    } else if top.is_group() {
        let mut group = base.subcommand_required(true).arg_required_else_help(true);
        for &nested in NestedChild::children_for_group(top) {
            group = group.subcommand(nested.build_shallow_command());
        }
        group
    } else {
        match top {
            TopCommand::Init => InitArgs::augment_args(base),
            TopCommand::Clone => CloneArgs::augment_args(base),
            TopCommand::Fetch => FetchArgs::augment_args(base),
            TopCommand::Pull => PullArgs::augment_args(base),
            TopCommand::Push => PushArgs::augment_args(base),
            TopCommand::Status => StatusArgs::augment_args(base),
            TopCommand::Diff => DiffArgs::augment_args(base),
            TopCommand::Show => ShowArgs::augment_args(base),
            TopCommand::RangeDiff => RangeDiffArgs::augment_args(base),
            TopCommand::Save => SaveArgs::augment_args(base),
            TopCommand::Branch => BranchArgs::augment_args(base),
            TopCommand::Switch => SwitchArgs::augment_args(base),
            TopCommand::Next => StepArgs::augment_args(base),
            TopCommand::Prev => StepArgs::augment_args(base),
            TopCommand::Stash => StashArgs::augment_args(base),
            TopCommand::Describe => DescribeArgs::augment_args(base),
            TopCommand::Squash => SquashArgs::augment_args(base),
            TopCommand::Absorb => AbsorbArgs::augment_args(base),
            TopCommand::Fix => FixArgs::augment_args(base),
            TopCommand::Split => SplitArgs::augment_args(base),
            TopCommand::Abandon => AbandonArgs::augment_args(base),
            TopCommand::Rebase => RebaseArgs::augment_args(base),
            TopCommand::Merge => MergeArgs::augment_args(base),
            TopCommand::Duplicate => DuplicateArgs::augment_args(base),
            TopCommand::CherryPick => CherryPickArgs::augment_args(base),
            TopCommand::Revert => RevertArgs::augment_args(base),
            TopCommand::Resolve => ResolveArgs::augment_args(base),
            TopCommand::Restore => RestoreArgs::augment_args(base),
            TopCommand::Clean => CleanArgs::augment_args(base),
            TopCommand::Apply => ApplyArgs::augment_args(base),
            TopCommand::Undo => UndoArgs::augment_args(base),
            TopCommand::Redo => RedoArgs::augment_args(base),
            TopCommand::Log => LogArgs::augment_args(base),
            TopCommand::Evolog => EvologArgs::augment_args(base),
            TopCommand::Who => WhoArgs::augment_args(base),
            TopCommand::Verify => VerifyArgs::augment_args(base),
            TopCommand::Provenance => ProvenanceArgs::augment_args(base),
            TopCommand::Gc => GcArgs::augment_args(base),
            TopCommand::Doctor => DoctorArgs::augment_args(base),
            TopCommand::Version => VersionArgs::augment_args(base),
            TopCommand::Agent => AgentArgs::augment_args(base),
            TopCommand::Blame => FileAnnotateArgs::augment_args(base),
            TopCommand::Completions => CompletionsArgs::augment_args(base),
            TopCommand::Bugreport => BugreportArgs::augment_args(base),
            TopCommand::Shelve
            | TopCommand::Op
            | TopCommand::Config
            | TopCommand::Proof
            | TopCommand::Bundle
            | TopCommand::Hosted
            | TopCommand::Git
            | TopCommand::Sparse
            | TopCommand::Pr
            | TopCommand::File
            | TopCommand::Tag
            | TopCommand::Key
            | TopCommand::Rehearse
            | TopCommand::Bisect
            | TopCommand::Workspace => unreachable!("pure groups handled above"),
        }
    };
    top.apply_about(cmd)
}

pub(super) fn build_shallow_top_level_command() -> ClapCommand {
    build_shallow_top_level_command_inner(false)
}

fn build_shallow_top_level_command_inner(show_all: bool) -> ClapCommand {
    let literal = *clap::builder::Styles::default().get_literal();
    let usage =
        clap::builder::StyledStr::from(format!("{literal}ord{literal:#} [OPTIONS] <COMMAND>"));
    let root = GlobalArgs::augment_args(ClapCommand::new("ord"))
        .about(CLI_ABOUT)
        .long_about(CLI_LONG_ABOUT)
        .version(version::CLAP_VERSION)
        .override_usage(usage)
        .arg_required_else_help(true);
    if show_all {
        super::help::with_cached_all_categorized_help(root)
    } else {
        with_cached_categorized_help(root)
    }
}

pub(super) fn build_version_command() -> ClapCommand {
    GlobalArgs::augment_args(ClapCommand::new("ord"))
        .version(version::CLAP_VERSION)
        .disable_help_subcommand(true)
        .subcommand_required(true)
        .override_usage("ord [OPTIONS] <COMMAND>")
}

#[cfg(test)]
pub(super) fn build_root_error_command(color: clap::ColorChoice) -> ClapCommand {
    apply_clap_color(
        ClapCommand::new("ord").override_usage("ord [OPTIONS] <COMMAND>"),
        color,
    )
}

pub(super) fn build_shallow_error_command() -> ClapCommand {
    let mut root = GlobalArgs::augment_args(ClapCommand::new("ord"))
        .mut_args(|arg| arg.global(false))
        .version(version::CLAP_VERSION)
        .arg_required_else_help(true)
        .subcommand_required(true);
    for top in TopCommand::ALL {
        let mut sub = ClapCommand::new(top.cli_name()).disable_help_flag(true);
        for &alias in top.visible_aliases() {
            sub = sub.visible_alias(alias);
        }
        root = root.subcommand(sub);
    }
    root
}

fn has_help_for_known_command(args: &[OsString]) -> bool {
    args.get(1..).unwrap_or_default().windows(2).any(|pair| {
        pair.first().and_then(|arg| arg.to_str()) == Some("help")
            && pair
                .get(1)
                .and_then(|arg| arg.to_str())
                .and_then(TopCommand::from_name)
                .is_some()
    })
}

pub(super) fn build_scoped_command(stage_one: StageOneMatch) -> ClapCommand {
    let top_cmd = build_top_subcommand(stage_one.top, stage_one.child, stage_one.help_level);
    let child_has_subcommands = stage_one
        .child
        .is_some_and(|_| top_cmd.get_subcommands().any(|sub| sub.has_subcommands()));
    let mut root = ClapCommand::new("ord")
        .version(version::CLAP_VERSION)
        .arg_required_else_help(true)
        .subcommand_required(true);
    let can_disable_help_subcommand = stage_one.help_level == HelpLevel::None
        && !child_has_subcommands
        && (stage_one.child.is_some() || !stage_one.top.has_subcommands());
    if can_disable_help_subcommand {
        root = root.disable_help_subcommand(true);
    }
    let root = GlobalArgs::augment_args(root);
    root.subcommand(top_cmd)
}

fn extract_top_command(
    stage_one: StageOneMatch,
    sub_matches: &clap::ArgMatches,
) -> Result<Option<Command>, clap::Error> {
    if let Some(nested) = stage_one.child {
        let Some((_, child_matches)) = sub_matches.subcommand() else {
            return Ok(None);
        };
        return nested.extract(child_matches).map(Some);
    }
    let command = match stage_one.top {
        TopCommand::Init => Command::Init(InitArgs::from_arg_matches(sub_matches)?),
        TopCommand::Clone => Command::Clone(CloneArgs::from_arg_matches(sub_matches)?),
        TopCommand::Fetch => Command::Fetch(FetchArgs::from_arg_matches(sub_matches)?),
        TopCommand::Pull => Command::Pull(PullArgs::from_arg_matches(sub_matches)?),
        TopCommand::Push => Command::Push(PushArgs::from_arg_matches(sub_matches)?),
        TopCommand::Status => Command::Status(StatusArgs::from_arg_matches(sub_matches)?),
        TopCommand::Diff => Command::Diff(DiffArgs::from_arg_matches(sub_matches)?),
        TopCommand::Show => Command::Show(ShowArgs::from_arg_matches(sub_matches)?),
        TopCommand::RangeDiff => Command::RangeDiff(RangeDiffArgs::from_arg_matches(sub_matches)?),
        TopCommand::Save => Command::Save(SaveArgs::from_arg_matches(sub_matches)?),
        TopCommand::Branch => Command::Branch(BranchArgs::from_arg_matches(sub_matches)?),
        TopCommand::Switch => Command::Switch(SwitchArgs::from_arg_matches(sub_matches)?),
        TopCommand::Next => Command::Next(StepArgs::from_arg_matches(sub_matches)?),
        TopCommand::Prev => Command::Prev(StepArgs::from_arg_matches(sub_matches)?),
        TopCommand::Stash => Command::Stash(StashArgs::from_arg_matches(sub_matches)?),
        TopCommand::Describe => Command::Describe(DescribeArgs::from_arg_matches(sub_matches)?),
        TopCommand::Squash => Command::Squash(SquashArgs::from_arg_matches(sub_matches)?),
        TopCommand::Absorb => Command::Absorb(AbsorbArgs::from_arg_matches(sub_matches)?),
        TopCommand::Fix => Command::Fix(FixArgs::from_arg_matches(sub_matches)?),
        TopCommand::Split => Command::Split(SplitArgs::from_arg_matches(sub_matches)?),
        TopCommand::Abandon => Command::Abandon(AbandonArgs::from_arg_matches(sub_matches)?),
        TopCommand::Rebase => Command::Rebase(RebaseArgs::from_arg_matches(sub_matches)?),
        TopCommand::Merge => Command::Merge(MergeArgs::from_arg_matches(sub_matches)?),
        TopCommand::Duplicate => Command::Duplicate(DuplicateArgs::from_arg_matches(sub_matches)?),
        TopCommand::CherryPick => {
            Command::CherryPick(CherryPickArgs::from_arg_matches(sub_matches)?)
        }
        TopCommand::Revert => Command::Revert(RevertArgs::from_arg_matches(sub_matches)?),
        TopCommand::Resolve => Command::Resolve(ResolveArgs::from_arg_matches(sub_matches)?),
        TopCommand::Restore => Command::Restore(RestoreArgs::from_arg_matches(sub_matches)?),
        TopCommand::Clean => Command::Clean(CleanArgs::from_arg_matches(sub_matches)?),
        TopCommand::Shelve => Command::Shelve(ShelveCommand::from_arg_matches(sub_matches)?),
        TopCommand::Apply => Command::Apply(ApplyArgs::from_arg_matches(sub_matches)?),
        TopCommand::Undo => Command::Undo(UndoArgs::from_arg_matches(sub_matches)?),
        TopCommand::Redo => Command::Redo(RedoArgs::from_arg_matches(sub_matches)?),
        TopCommand::Log => Command::Log(LogArgs::from_arg_matches(sub_matches)?),
        TopCommand::Evolog => Command::Evolog(EvologArgs::from_arg_matches(sub_matches)?),
        TopCommand::Op => Command::Op(OpCommand::from_arg_matches(sub_matches)?),
        TopCommand::Who => Command::Who(WhoArgs::from_arg_matches(sub_matches)?),
        TopCommand::Verify => Command::Verify(VerifyArgs::from_arg_matches(sub_matches)?),
        TopCommand::Provenance => {
            Command::Provenance(ProvenanceArgs::from_arg_matches(sub_matches)?)
        }
        TopCommand::Gc => Command::Gc(GcArgs::from_arg_matches(sub_matches)?),
        TopCommand::Doctor => Command::Doctor(DoctorArgs::from_arg_matches(sub_matches)?),
        TopCommand::Config => Command::Config(ConfigCommand::from_arg_matches(sub_matches)?),
        TopCommand::Proof => Command::Proof(ProofCommand::from_arg_matches(sub_matches)?),
        TopCommand::Bundle => Command::Bundle(BundleCommand::from_arg_matches(sub_matches)?),
        TopCommand::Version => Command::Version(VersionArgs::from_arg_matches(sub_matches)?),
        TopCommand::Agent => Command::Agent(AgentArgs::from_arg_matches(sub_matches)?),
        TopCommand::Hosted => {
            Command::Hosted(Box::new(HostedCommand::from_arg_matches(sub_matches)?))
        }
        TopCommand::Git => Command::Git(GitCommand::from_arg_matches(sub_matches)?),
        TopCommand::Sparse => Command::Sparse(SparseCommand::from_arg_matches(sub_matches)?),
        TopCommand::Pr => Command::Pr(PrCommand::from_arg_matches(sub_matches)?),
        TopCommand::File => Command::File(FileCommand::from_arg_matches(sub_matches)?),
        TopCommand::Blame => Command::Blame(FileAnnotateArgs::from_arg_matches(sub_matches)?),
        TopCommand::Tag => Command::Tag(TagCommand::from_arg_matches(sub_matches)?),
        TopCommand::Key => Command::Key(KeyCommand::from_arg_matches(sub_matches)?),
        TopCommand::Rehearse => Command::Rehearse(RehearseCommand::from_arg_matches(sub_matches)?),
        TopCommand::Bisect => Command::Bisect(BisectCommand::from_arg_matches(sub_matches)?),
        TopCommand::Workspace => {
            Command::Workspace(WorkspaceCommand::from_arg_matches(sub_matches)?)
        }
        TopCommand::Completions => {
            Command::Completions(CompletionsArgs::from_arg_matches(sub_matches)?)
        }
        TopCommand::Bugreport => Command::Bugreport(BugreportArgs::from_arg_matches(sub_matches)?),
    };
    Ok(Some(command))
}

pub(super) fn targets_proof_verify(args: &[OsString]) -> bool {
    matches!(
        scan_stage_one(args),
        Some(StageOneMatch {
            top: TopCommand::Proof,
            child: Some(NestedChild::ProofVerify),
            help_level: HelpLevel::None,
        })
    )
}

pub(super) fn parse_cli_from(args: &[OsString]) -> Result<Cli, clap::Error> {
    let clap_color = resolve_clap_color_choice(args);
    if let Some(stage_one) = scan_stage_one(args) {
        let cmd = apply_clap_color(build_scoped_command(stage_one), clap_color);
        let matches = cmd.try_get_matches_from(args)?;
        let global = GlobalArgs::from_arg_matches(&matches)?;
        if !(stage_one.top.is_group() && stage_one.child.is_none())
            && let Some((_, sub_matches)) = matches.subcommand()
            && let Some(command) = extract_top_command(stage_one, sub_matches)?
        {
            return Ok(Cli { global, command });
        }
    }
    if is_version_request(args) {
        let cmd = apply_clap_color(build_version_command(), clap_color);
        let _matches = cmd.try_get_matches_from(args)?;
    }
    if is_top_level_help_request(args) {
        if let LeadingScan::Token(help_idx) = scan_leading_global_flags(args, 1)
            && is_top_level_help_subcommand_at(args, help_idx)
            && let Some(prefix) = args.get(..help_idx)
        {
            let cmd = apply_clap_color(
                build_shallow_top_level_command_inner(is_help_all_at(args, help_idx)),
                clap_color,
            );
            let mut effective = Vec::with_capacity(help_idx.saturating_add(1));
            effective.extend_from_slice(prefix);
            effective.push(OsString::from("--help"));
            let _matches = cmd.try_get_matches_from(&effective)?;
        } else {
            let cmd = apply_clap_color(build_shallow_top_level_command(), clap_color);
            let _matches = cmd.try_get_matches_from(args)?;
        }
    }
    let shallow_err_cmd = apply_clap_color(build_shallow_error_command(), clap_color);
    match shallow_err_cmd.try_get_matches_from(args) {
        Ok(_) => {}
        Err(err)
            if matches!(
                err.kind(),
                ErrorKind::DisplayHelp | ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand
            ) || (err.kind() == ErrorKind::InvalidSubcommand
                && has_help_for_known_command(args)) => {}
        Err(err) => return Err(err),
    }
    let matches =
        apply_clap_color(super::build_cli_command(), clap_color).try_get_matches_from(args)?;
    Cli::from_arg_matches(&matches)
}
