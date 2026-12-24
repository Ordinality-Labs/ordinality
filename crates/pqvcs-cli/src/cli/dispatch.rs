//! Two-stage lazy `clap` subcommand dispatch for `ord`.
//!
//! Stage one scans `expanded_args` past leading global flags to identify the
//! top-level subcommand (and optional nested child subcommand for the 10
//! subcommand groups). Stage two builds a scoped `clap::Command` containing
//! only [`GlobalArgs`] and the selected subcommand, falling back to full
//! [`Cli::try_parse_from`] whenever top-level help/version, unknown flags, or
//! unknown subcommands are encountered.

use std::ffi::{OsStr, OsString};

use clap::{Args, Command as ClapCommand, FromArgMatches, Parser, Subcommand};

use super::{Cli, Command, GlobalArgs};
use crate::commands::abandon::AbandonArgs;
use crate::commands::agent::AgentArgs;
use crate::commands::apply::ApplyArgs;
use crate::commands::branch::{BranchCommand, BranchDeleteArgs, BranchListArgs, BranchSetArgs};
use crate::commands::bugreport::BugreportArgs;
use crate::commands::completions::CompletionsArgs;
use crate::commands::config::{
    ConfigCommand, ConfigGetArgs, ConfigListArgs, ConfigPathArgs, ConfigSetArgs, ConfigUnsetArgs,
};
use crate::commands::describe::DescribeArgs;
use crate::commands::diff::DiffArgs;
use crate::commands::doctor::DoctorArgs;
use crate::commands::duplicate::DuplicateArgs;
use crate::commands::evolog::EvologArgs;
use crate::commands::file::{
    FileAnnotateArgs, FileCommand, FileListArgs, FileSearchArgs, FileShowArgs,
};
use crate::commands::gc::GcArgs;
use crate::commands::git::{
    ColocateArgs, FetchArgs, GitCommand, LfsArgs, MappingArgs, PushArgs, SubmoduleArgs, SyncArgs,
};
use crate::commands::hosted::{
    EnrollArgs, HostedCommand, PolicyImportArgs, PreviewArgs, StatusArgs as HostedStatusArgs,
    TrustPublisherArgs, UnenrollArgs,
};
#[cfg(feature = "hosted-client")]
use crate::commands::hosted::{PolicyPullArgs, ProofPushArgs, SyncStatusArgs};
use crate::commands::init::InitArgs;
use crate::commands::key::{
    KeyCommand, KeyExportArgs, KeyLabelArgs, KeyListArgs, KeyTrustArgs, KeyUntrustArgs,
};
use crate::commands::log::LogArgs;
use crate::commands::merge::MergeArgs;
use crate::commands::op::{OpCommand, OpDiffArgs, OpLogArgs, OpRestoreArgs, OpShowArgs};
use crate::commands::proof_create::{ProofCreateArgs, ProofWarrantArgs};
use crate::commands::proof_protect::ProofProtectArgs;
use crate::commands::proof_show::{ProofCommand, ShowArgs as ProofShowArgs};
use crate::commands::proof_verify::ProofVerifyArgs;
use crate::commands::provenance::ProvenanceArgs;
use crate::commands::range_diff::RangeDiffArgs;
use crate::commands::rebase::RebaseArgs;
use crate::commands::redo::RedoArgs;
use crate::commands::rehearse::{
    InventoryArgs, PackageArgs, PairsArgs, PlanArgs, PrArgs, RehearseCommand,
};
use crate::commands::resolve::ResolveArgs;
use crate::commands::restore::RestoreArgs;
use crate::commands::save::SaveArgs;
use crate::commands::shelve::{
    ShelveApplyArgs, ShelveCommand, ShelveDropArgs, ShelveListArgs, ShelvePopArgs, ShelvePushArgs,
    ShelveShowArgs,
};
use crate::commands::show::ShowArgs;
use crate::commands::split::SplitArgs;
use crate::commands::squash::SquashArgs;
use crate::commands::status::StatusArgs;
use crate::commands::switch::SwitchArgs;
use crate::commands::tag::{TagCommand, TagDeleteArgs, TagListArgs, TagSetArgs};
use crate::commands::undo::UndoArgs;
use crate::commands::verify::VerifyArgs;
use crate::commands::version::{self, VersionArgs};
use crate::commands::who::WhoArgs;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum TopCommand {
    Init,
    Status,
    Diff,
    Show,
    RangeDiff,
    Save,
    Describe,
    Squash,
    Split,
    Abandon,
    Rebase,
    Merge,
    Duplicate,
    Resolve,
    Restore,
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
    Version,
    Agent,
    Hosted,
    Git,
    File,
    Blame,
    Branch,
    Switch,
    Tag,
    Key,
    Rehearse,
    Completions,
    Bugreport,
}

impl TopCommand {
    pub(super) fn from_name(name: &str) -> Option<Self> {
        match name {
            "init" => Some(Self::Init),
            "status" => Some(Self::Status),
            "diff" => Some(Self::Diff),
            "show" => Some(Self::Show),
            "range-diff" => Some(Self::RangeDiff),
            "save" => Some(Self::Save),
            "describe" => Some(Self::Describe),
            "squash" => Some(Self::Squash),
            "split" => Some(Self::Split),
            "abandon" => Some(Self::Abandon),
            "rebase" => Some(Self::Rebase),
            "merge" => Some(Self::Merge),
            "duplicate" => Some(Self::Duplicate),
            "resolve" => Some(Self::Resolve),
            "restore" => Some(Self::Restore),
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
            "version" => Some(Self::Version),
            "agent" => Some(Self::Agent),
            "hosted" => Some(Self::Hosted),
            "git" => Some(Self::Git),
            "file" => Some(Self::File),
            "blame" => Some(Self::Blame),
            "branch" => Some(Self::Branch),
            "switch" => Some(Self::Switch),
            "tag" => Some(Self::Tag),
            "key" => Some(Self::Key),
            "rehearse" => Some(Self::Rehearse),
            "completions" => Some(Self::Completions),
            "bugreport" => Some(Self::Bugreport),
            _ => None,
        }
    }

    pub(super) fn cli_name(self) -> &'static str {
        match self {
            Self::Init => "init",
            Self::Status => "status",
            Self::Diff => "diff",
            Self::Show => "show",
            Self::RangeDiff => "range-diff",
            Self::Save => "save",
            Self::Describe => "describe",
            Self::Squash => "squash",
            Self::Split => "split",
            Self::Abandon => "abandon",
            Self::Rebase => "rebase",
            Self::Merge => "merge",
            Self::Duplicate => "duplicate",
            Self::Resolve => "resolve",
            Self::Restore => "restore",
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
            Self::Version => "version",
            Self::Agent => "agent",
            Self::Hosted => "hosted",
            Self::Git => "git",
            Self::File => "file",
            Self::Blame => "blame",
            Self::Branch => "branch",
            Self::Switch => "switch",
            Self::Tag => "tag",
            Self::Key => "key",
            Self::Rehearse => "rehearse",
            Self::Completions => "completions",
            Self::Bugreport => "bugreport",
        }
    }

    pub(super) fn is_group(self) -> bool {
        matches!(
            self,
            Self::Op
                | Self::Shelve
                | Self::Config
                | Self::Proof
                | Self::Hosted
                | Self::Git
                | Self::File
                | Self::Branch
                | Self::Tag
                | Self::Key
                | Self::Rehearse
        )
    }

    fn apply_about(self, cmd: ClapCommand) -> ClapCommand {
        match self {
            Self::Init => cmd
                .about("Create a repository in the current or target directory")
                .long_about(None),
            Self::Status => cmd
                .about("Show what changed in the working copy")
                .long_about(None),
            Self::Diff => cmd
                .about("Show line-level changes in the working copy or between revisions")
                .long_about(None),
            Self::Show => cmd
                .about("Show revision metadata, signer provenance, and diff output")
                .long_about(None),
            Self::RangeDiff => cmd
                .about("Compare two revision ranges or a revision against its predecessor using Change_IDs")
                .long_about(None),
            Self::Save => cmd
                .about("Describe the current change and start a new one")
                .long_about(None),
            Self::Describe => cmd
                .about("Update the description of a revision")
                .long_about(None),
            Self::Squash => cmd
                .about("Fold changes from one revision into another")
                .long_about(None),
            Self::Split => cmd
                .about("Partition a revision into two sequential revisions by path")
                .long_about(None),
            Self::Abandon => cmd
                .about("Remove revisions from the active history and reparent their children")
                .long_about(None),
            Self::Rebase => cmd
                .about("Rebase revisions onto a new destination, preserving conflicts")
                .long_about(None),
            Self::Merge => cmd
                .about("Merge two or more revisions into a multi-parent change")
                .long_about(None),
            Self::Duplicate => cmd
                .about("Copy revisions with new Change_IDs, optionally onto a new destination")
                .long_about(None),
            Self::Resolve => cmd
                .about("Inspect and resolve working-copy conflicts")
                .long_about(None),
            Self::Restore => cmd
                .about("Take files back from another revision")
                .long_about(None),
            Self::Shelve => cmd
                .about("Park and reapply uncommitted working-copy edits as named local shelves")
                .long_about(None),
            Self::Apply => cmd
                .about("Apply unified diff patches to the working copy")
                .long_about(None),
            Self::Undo => cmd
                .about("Take back the last step, files included")
                .long_about(None),
            Self::Redo => cmd
                .about("Redo the last undone step, files included")
                .long_about(None),
            Self::Log => cmd.about("List revisions or operations").long_about(None),
            Self::Evolog => cmd
                .about("Show the predecessor evolution history of a change")
                .long_about(None),
            Self::Op => cmd
                .about("Inspect signed operations and compare repository views between operations")
                .long_about(None),
            Self::Who => cmd
                .about("Show this computer's key, or who changed a path")
                .long_about(None),
            Self::Verify => cmd
                .about("Check the whole repository offline")
                .long_about(None),
            Self::Provenance => cmd
                .about("Summarize signed human and agent provenance for a revision range (Git metadata is advisory until verified offline)")
                .long_about(None),
            Self::Gc => cmd
                .about("Pack loose objects into compressed packfiles and clean up stale files")
                .long_about(None),
            Self::Doctor => cmd
                .about("Check local environment, repository health, stranded work, and stale locks (read-only)")
                .long_about(None),
            Self::Config => cmd
                .about("Inspect or update repository configuration in `.ord/config`")
                .long_about(None),
            Self::Proof => cmd
                .about("Create, warrant, verify, protect, or show proof bundles")
                .long_about(None),
            Self::Version => cmd
                .about("Identify this Ordinality binary")
                .long_about(None),
            Self::Agent => cmd
                .about("Run a command (a coding agent) under its own key")
                .long_about(None),
            Self::Hosted => cmd
                .about("Manage local-only enrollment pins, signed policies, and sync gates (no remote server)")
                .long_about("Manage local-only enrollment pins, signed policies, and sync gates (no remote server).\n\nThese subcommands manage local pins and policy state and never contact a remote host."),
            Self::Git => cmd
                .about("Set up, sync, fetch, push, or inspect commit mappings for a colocated Git repository")
                .long_about(None),
            Self::File => cmd
                .about("Inspect files at any revision without modifying the working copy")
                .long_about(None),
            Self::Blame => cmd
                .about("Attribute each line of a file to its originating revision and signer (alias for `ord file annotate`)")
                .long_about(None),
            Self::Branch => cmd
                .about("Create, list, move, or delete local branches")
                .long_about(None),
            Self::Switch => cmd
                .about("Switch branches or detach HEAD at a revision")
                .long_about(None),
            Self::Tag => cmd
                .about("Create, list, or delete lightweight tags")
                .long_about(None),
            Self::Key => cmd
                .about("Export, list, label, and manage local trust for signer keys")
                .long_about(None),
            Self::Rehearse => cmd
                .about("Rehearse integrating several candidates without changing anything")
                .long_about(None),
            Self::Completions => cmd
                .about("Generate shell completion scripts for bash, zsh, fish, or powershell")
                .long_about(None),
            Self::Bugreport => cmd
                .about("Generate a sanitized diagnostic bundle for bug reports (read-only)")
                .long_about(None),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum NestedChild {
    OpLog,
    OpShow,
    OpDiff,
    OpRestore,
    ConfigList,
    ConfigGet,
    ConfigSet,
    ConfigUnset,
    ConfigPath,
    ProofCreate,
    ProofWarrant,
    ProofVerify,
    ProofProtect,
    ProofShow,
    HostedPreview,
    HostedEnroll,
    HostedUnenroll,
    HostedStatus,
    HostedTrustPublisher,
    HostedPolicyImport,
    HostedDisableSync,
    HostedEnableSync,
    #[cfg(feature = "hosted-client")]
    HostedPolicyPull,
    #[cfg(feature = "hosted-client")]
    HostedProofPush,
    #[cfg(feature = "hosted-client")]
    HostedSyncStatus,
    GitColocate,
    GitSync,
    GitFetch,
    GitPush,
    GitLfs,
    GitSubmodule,
    GitMapping,
    FileAnnotate,
    FileShow,
    FileList,
    FileSearch,
    BranchList,
    BranchSet,
    BranchDelete,
    TagList,
    TagSet,
    TagDelete,
    KeyExport,
    KeyList,
    KeyLabel,
    KeyTrust,
    KeyUntrust,
    RehearseInventory,
    RehearsePairs,
    RehearsePlan,
    RehearsePackage,
    RehearsePr,
    ShelvePush,
    ShelveList,
    ShelveShow,
    ShelveApply,
    ShelvePop,
    ShelveDrop,
}

impl NestedChild {
    pub(super) fn from_group_and_name(top: TopCommand, name: &str) -> Option<Self> {
        match (top, name) {
            (TopCommand::Op, "log") => Some(Self::OpLog),
            (TopCommand::Op, "show") => Some(Self::OpShow),
            (TopCommand::Op, "diff") => Some(Self::OpDiff),
            (TopCommand::Op, "restore") => Some(Self::OpRestore),
            (TopCommand::Config, "list") => Some(Self::ConfigList),
            (TopCommand::Config, "get") => Some(Self::ConfigGet),
            (TopCommand::Config, "set") => Some(Self::ConfigSet),
            (TopCommand::Config, "unset") => Some(Self::ConfigUnset),
            (TopCommand::Config, "path") => Some(Self::ConfigPath),
            (TopCommand::Proof, "create") => Some(Self::ProofCreate),
            (TopCommand::Proof, "warrant") => Some(Self::ProofWarrant),
            (TopCommand::Proof, "verify") => Some(Self::ProofVerify),
            (TopCommand::Proof, "protect") => Some(Self::ProofProtect),
            (TopCommand::Proof, "show") => Some(Self::ProofShow),
            (TopCommand::Hosted, "preview") => Some(Self::HostedPreview),
            (TopCommand::Hosted, "enroll") => Some(Self::HostedEnroll),
            (TopCommand::Hosted, "unenroll") => Some(Self::HostedUnenroll),
            (TopCommand::Hosted, "status") => Some(Self::HostedStatus),
            (TopCommand::Hosted, "trust-publisher") => Some(Self::HostedTrustPublisher),
            (TopCommand::Hosted, "policy-import") => Some(Self::HostedPolicyImport),
            (TopCommand::Hosted, "disable-sync") => Some(Self::HostedDisableSync),
            (TopCommand::Hosted, "enable-sync") => Some(Self::HostedEnableSync),
            #[cfg(feature = "hosted-client")]
            (TopCommand::Hosted, "policy-pull") => Some(Self::HostedPolicyPull),
            #[cfg(feature = "hosted-client")]
            (TopCommand::Hosted, "proof-push") => Some(Self::HostedProofPush),
            #[cfg(feature = "hosted-client")]
            (TopCommand::Hosted, "sync-status") => Some(Self::HostedSyncStatus),
            (TopCommand::Git, "colocate") => Some(Self::GitColocate),
            (TopCommand::Git, "sync") => Some(Self::GitSync),
            (TopCommand::Git, "fetch") => Some(Self::GitFetch),
            (TopCommand::Git, "push") => Some(Self::GitPush),
            (TopCommand::Git, "lfs") => Some(Self::GitLfs),
            (TopCommand::Git, "submodule") => Some(Self::GitSubmodule),
            (TopCommand::Git, "mapping") => Some(Self::GitMapping),
            (TopCommand::File, "annotate") => Some(Self::FileAnnotate),
            (TopCommand::File, "show") => Some(Self::FileShow),
            (TopCommand::File, "list") => Some(Self::FileList),
            (TopCommand::File, "search") => Some(Self::FileSearch),
            (TopCommand::Branch, "list") => Some(Self::BranchList),
            (TopCommand::Branch, "set") => Some(Self::BranchSet),
            (TopCommand::Branch, "delete") => Some(Self::BranchDelete),
            (TopCommand::Tag, "list") => Some(Self::TagList),
            (TopCommand::Tag, "set") => Some(Self::TagSet),
            (TopCommand::Tag, "delete") => Some(Self::TagDelete),
            (TopCommand::Key, "export") => Some(Self::KeyExport),
            (TopCommand::Key, "list") => Some(Self::KeyList),
            (TopCommand::Key, "label") => Some(Self::KeyLabel),
            (TopCommand::Key, "trust") => Some(Self::KeyTrust),
            (TopCommand::Key, "untrust") => Some(Self::KeyUntrust),
            (TopCommand::Rehearse, "inventory") => Some(Self::RehearseInventory),
            (TopCommand::Rehearse, "pairs") => Some(Self::RehearsePairs),
            (TopCommand::Rehearse, "plan") => Some(Self::RehearsePlan),
            (TopCommand::Rehearse, "package") => Some(Self::RehearsePackage),
            (TopCommand::Rehearse, "pr") => Some(Self::RehearsePr),
            (TopCommand::Shelve, "push") => Some(Self::ShelvePush),
            (TopCommand::Shelve, "list") => Some(Self::ShelveList),
            (TopCommand::Shelve, "show") => Some(Self::ShelveShow),
            (TopCommand::Shelve, "apply") => Some(Self::ShelveApply),
            (TopCommand::Shelve, "pop") => Some(Self::ShelvePop),
            (TopCommand::Shelve, "drop") => Some(Self::ShelveDrop),
            _ => None,
        }
    }

    fn build_command(self) -> ClapCommand {
        match self {
            Self::OpLog => OpLogArgs::augment_args(ClapCommand::new("log")),
            Self::OpShow => OpShowArgs::augment_args(ClapCommand::new("show")),
            Self::OpDiff => OpDiffArgs::augment_args(ClapCommand::new("diff")),
            Self::OpRestore => OpRestoreArgs::augment_args(ClapCommand::new("restore")),
            Self::ConfigList => ConfigListArgs::augment_args(ClapCommand::new("list")),
            Self::ConfigGet => ConfigGetArgs::augment_args(ClapCommand::new("get")),
            Self::ConfigSet => ConfigSetArgs::augment_args(ClapCommand::new("set")),
            Self::ConfigUnset => ConfigUnsetArgs::augment_args(ClapCommand::new("unset")),
            Self::ConfigPath => ConfigPathArgs::augment_args(ClapCommand::new("path")),
            Self::ProofCreate => ProofCreateArgs::augment_args(ClapCommand::new("create")),
            Self::ProofWarrant => ProofWarrantArgs::augment_args(ClapCommand::new("warrant")),
            Self::ProofVerify => ProofVerifyArgs::augment_args(ClapCommand::new("verify")),
            Self::ProofProtect => ProofProtectArgs::augment_args(ClapCommand::new("protect")),
            Self::ProofShow => ProofShowArgs::augment_args(ClapCommand::new("show")),
            Self::HostedPreview => PreviewArgs::augment_args(ClapCommand::new("preview")),
            Self::HostedEnroll => EnrollArgs::augment_args(ClapCommand::new("enroll")),
            Self::HostedUnenroll => UnenrollArgs::augment_args(ClapCommand::new("unenroll")),
            Self::HostedStatus => HostedStatusArgs::augment_args(ClapCommand::new("status")),
            Self::HostedTrustPublisher => {
                TrustPublisherArgs::augment_args(ClapCommand::new("trust-publisher"))
            }
            Self::HostedPolicyImport => {
                PolicyImportArgs::augment_args(ClapCommand::new("policy-import"))
            }
            Self::HostedDisableSync => ClapCommand::new("disable-sync"),
            Self::HostedEnableSync => ClapCommand::new("enable-sync"),
            #[cfg(feature = "hosted-client")]
            Self::HostedPolicyPull => PolicyPullArgs::augment_args(ClapCommand::new("policy-pull")),
            #[cfg(feature = "hosted-client")]
            Self::HostedProofPush => ProofPushArgs::augment_args(ClapCommand::new("proof-push")),
            #[cfg(feature = "hosted-client")]
            Self::HostedSyncStatus => SyncStatusArgs::augment_args(ClapCommand::new("sync-status")),
            Self::GitColocate => ColocateArgs::augment_args(ClapCommand::new("colocate")),
            Self::GitSync => SyncArgs::augment_args(ClapCommand::new("sync")),
            Self::GitFetch => FetchArgs::augment_args(ClapCommand::new("fetch")),
            Self::GitPush => PushArgs::augment_args(ClapCommand::new("push")),
            Self::GitLfs => LfsArgs::augment_args(ClapCommand::new("lfs")),
            Self::GitSubmodule => SubmoduleArgs::augment_args(ClapCommand::new("submodule")),
            Self::GitMapping => MappingArgs::augment_args(ClapCommand::new("mapping")),
            Self::FileAnnotate => FileAnnotateArgs::augment_args(ClapCommand::new("annotate")),
            Self::FileShow => FileShowArgs::augment_args(ClapCommand::new("show")),
            Self::FileList => FileListArgs::augment_args(ClapCommand::new("list")),
            Self::FileSearch => FileSearchArgs::augment_args(ClapCommand::new("search")),
            Self::BranchList => BranchListArgs::augment_args(ClapCommand::new("list")),
            Self::BranchSet => BranchSetArgs::augment_args(ClapCommand::new("set")),
            Self::BranchDelete => BranchDeleteArgs::augment_args(ClapCommand::new("delete")),
            Self::TagList => TagListArgs::augment_args(ClapCommand::new("list")),
            Self::TagSet => TagSetArgs::augment_args(ClapCommand::new("set")),
            Self::TagDelete => TagDeleteArgs::augment_args(ClapCommand::new("delete")),
            Self::KeyExport => KeyExportArgs::augment_args(ClapCommand::new("export")),
            Self::KeyList => KeyListArgs::augment_args(ClapCommand::new("list")),
            Self::KeyLabel => KeyLabelArgs::augment_args(ClapCommand::new("label")),
            Self::KeyTrust => KeyTrustArgs::augment_args(ClapCommand::new("trust")),
            Self::KeyUntrust => KeyUntrustArgs::augment_args(ClapCommand::new("untrust")),
            Self::RehearseInventory => InventoryArgs::augment_args(ClapCommand::new("inventory")),
            Self::RehearsePairs => PairsArgs::augment_args(ClapCommand::new("pairs")),
            Self::RehearsePlan => PlanArgs::augment_args(ClapCommand::new("plan")),
            Self::RehearsePackage => PackageArgs::augment_args(ClapCommand::new("package")),
            Self::RehearsePr => PrArgs::augment_args(ClapCommand::new("pr")),
            Self::ShelvePush => ShelvePushArgs::augment_args(ClapCommand::new("push")),
            Self::ShelveList => ShelveListArgs::augment_args(ClapCommand::new("list")),
            Self::ShelveShow => ShelveShowArgs::augment_args(ClapCommand::new("show")),
            Self::ShelveApply => ShelveApplyArgs::augment_args(ClapCommand::new("apply")),
            Self::ShelvePop => ShelvePopArgs::augment_args(ClapCommand::new("pop")),
            Self::ShelveDrop => ShelveDropArgs::augment_args(ClapCommand::new("drop")),
        }
    }

    fn extract(self, matches: &clap::ArgMatches) -> Result<Command, clap::Error> {
        Ok(match self {
            Self::OpLog => Command::Op(OpCommand::Log(OpLogArgs::from_arg_matches(matches)?)),
            Self::OpShow => Command::Op(OpCommand::Show(OpShowArgs::from_arg_matches(matches)?)),
            Self::OpDiff => Command::Op(OpCommand::Diff(OpDiffArgs::from_arg_matches(matches)?)),
            Self::OpRestore => Command::Op(OpCommand::Restore(OpRestoreArgs::from_arg_matches(
                matches,
            )?)),
            Self::ConfigList => Command::Config(ConfigCommand::List(
                ConfigListArgs::from_arg_matches(matches)?,
            )),
            Self::ConfigGet => Command::Config(ConfigCommand::Get(
                ConfigGetArgs::from_arg_matches(matches)?,
            )),
            Self::ConfigSet => Command::Config(ConfigCommand::Set(
                ConfigSetArgs::from_arg_matches(matches)?,
            )),
            Self::ConfigUnset => Command::Config(ConfigCommand::Unset(
                ConfigUnsetArgs::from_arg_matches(matches)?,
            )),
            Self::ConfigPath => Command::Config(ConfigCommand::Path(
                ConfigPathArgs::from_arg_matches(matches)?,
            )),
            Self::ProofCreate => Command::Proof(ProofCommand::Create(
                ProofCreateArgs::from_arg_matches(matches)?,
            )),
            Self::ProofWarrant => Command::Proof(ProofCommand::Warrant(
                ProofWarrantArgs::from_arg_matches(matches)?,
            )),
            Self::ProofVerify => Command::Proof(ProofCommand::Verify(
                ProofVerifyArgs::from_arg_matches(matches)?,
            )),
            Self::ProofProtect => Command::Proof(ProofCommand::Protect(
                ProofProtectArgs::from_arg_matches(matches)?,
            )),
            Self::ProofShow => Command::Proof(ProofCommand::Show(ProofShowArgs::from_arg_matches(
                matches,
            )?)),
            Self::HostedPreview => Command::Hosted(Box::new(HostedCommand::Preview(
                PreviewArgs::from_arg_matches(matches)?,
            ))),
            Self::HostedEnroll => Command::Hosted(Box::new(HostedCommand::Enroll(
                EnrollArgs::from_arg_matches(matches)?,
            ))),
            Self::HostedUnenroll => Command::Hosted(Box::new(HostedCommand::Unenroll(
                UnenrollArgs::from_arg_matches(matches)?,
            ))),
            Self::HostedStatus => Command::Hosted(Box::new(HostedCommand::Status(
                HostedStatusArgs::from_arg_matches(matches)?,
            ))),
            Self::HostedTrustPublisher => Command::Hosted(Box::new(HostedCommand::TrustPublisher(
                TrustPublisherArgs::from_arg_matches(matches)?,
            ))),
            Self::HostedPolicyImport => Command::Hosted(Box::new(HostedCommand::PolicyImport(
                PolicyImportArgs::from_arg_matches(matches)?,
            ))),
            Self::HostedDisableSync => Command::Hosted(Box::new(HostedCommand::DisableSync)),
            Self::HostedEnableSync => Command::Hosted(Box::new(HostedCommand::EnableSync)),
            #[cfg(feature = "hosted-client")]
            Self::HostedPolicyPull => Command::Hosted(Box::new(HostedCommand::PolicyPull(
                PolicyPullArgs::from_arg_matches(matches)?,
            ))),
            #[cfg(feature = "hosted-client")]
            Self::HostedProofPush => Command::Hosted(Box::new(HostedCommand::ProofPush(
                ProofPushArgs::from_arg_matches(matches)?,
            ))),
            #[cfg(feature = "hosted-client")]
            Self::HostedSyncStatus => Command::Hosted(Box::new(HostedCommand::SyncStatus(
                SyncStatusArgs::from_arg_matches(matches)?,
            ))),
            Self::GitColocate => Command::Git(GitCommand::Colocate(
                ColocateArgs::from_arg_matches(matches)?,
            )),
            Self::GitSync => Command::Git(GitCommand::Sync(SyncArgs::from_arg_matches(matches)?)),
            Self::GitFetch => {
                Command::Git(GitCommand::Fetch(FetchArgs::from_arg_matches(matches)?))
            }
            Self::GitPush => Command::Git(GitCommand::Push(PushArgs::from_arg_matches(matches)?)),
            Self::GitLfs => Command::Git(GitCommand::Lfs(LfsArgs::from_arg_matches(matches)?)),
            Self::GitSubmodule => Command::Git(GitCommand::Submodule(
                SubmoduleArgs::from_arg_matches(matches)?,
            )),
            Self::GitMapping => {
                Command::Git(GitCommand::Mapping(MappingArgs::from_arg_matches(matches)?))
            }
            Self::FileAnnotate => Command::File(FileCommand::Annotate(
                FileAnnotateArgs::from_arg_matches(matches)?,
            )),
            Self::FileShow => {
                Command::File(FileCommand::Show(FileShowArgs::from_arg_matches(matches)?))
            }
            Self::FileList => {
                Command::File(FileCommand::List(FileListArgs::from_arg_matches(matches)?))
            }
            Self::FileSearch => Command::File(FileCommand::Search(
                FileSearchArgs::from_arg_matches(matches)?,
            )),
            Self::BranchList => Command::Branch(BranchCommand::List(
                BranchListArgs::from_arg_matches(matches)?,
            )),
            Self::BranchSet => Command::Branch(BranchCommand::Set(
                BranchSetArgs::from_arg_matches(matches)?,
            )),
            Self::BranchDelete => Command::Branch(BranchCommand::Delete(
                BranchDeleteArgs::from_arg_matches(matches)?,
            )),
            Self::TagList => {
                Command::Tag(TagCommand::List(TagListArgs::from_arg_matches(matches)?))
            }
            Self::TagSet => Command::Tag(TagCommand::Set(TagSetArgs::from_arg_matches(matches)?)),
            Self::TagDelete => Command::Tag(TagCommand::Delete(TagDeleteArgs::from_arg_matches(
                matches,
            )?)),
            Self::KeyExport => Command::Key(KeyCommand::Export(KeyExportArgs::from_arg_matches(
                matches,
            )?)),
            Self::KeyList => {
                Command::Key(KeyCommand::List(KeyListArgs::from_arg_matches(matches)?))
            }
            Self::KeyLabel => {
                Command::Key(KeyCommand::Label(KeyLabelArgs::from_arg_matches(matches)?))
            }
            Self::KeyTrust => {
                Command::Key(KeyCommand::Trust(KeyTrustArgs::from_arg_matches(matches)?))
            }
            Self::KeyUntrust => Command::Key(KeyCommand::Untrust(
                KeyUntrustArgs::from_arg_matches(matches)?,
            )),
            Self::RehearseInventory => Command::Rehearse(RehearseCommand::Inventory(
                InventoryArgs::from_arg_matches(matches)?,
            )),
            Self::RehearsePairs => Command::Rehearse(RehearseCommand::Pairs(
                PairsArgs::from_arg_matches(matches)?,
            )),
            Self::RehearsePlan => {
                Command::Rehearse(RehearseCommand::Plan(PlanArgs::from_arg_matches(matches)?))
            }
            Self::RehearsePackage => Command::Rehearse(RehearseCommand::Package(
                PackageArgs::from_arg_matches(matches)?,
            )),
            Self::RehearsePr => {
                Command::Rehearse(RehearseCommand::Pr(PrArgs::from_arg_matches(matches)?))
            }
            Self::ShelvePush => Command::Shelve(ShelveCommand::Push(
                ShelvePushArgs::from_arg_matches(matches)?,
            )),
            Self::ShelveList => Command::Shelve(ShelveCommand::List(
                ShelveListArgs::from_arg_matches(matches)?,
            )),
            Self::ShelveShow => Command::Shelve(ShelveCommand::Show(
                ShelveShowArgs::from_arg_matches(matches)?,
            )),
            Self::ShelveApply => Command::Shelve(ShelveCommand::Apply(
                ShelveApplyArgs::from_arg_matches(matches)?,
            )),
            Self::ShelvePop => Command::Shelve(ShelveCommand::Pop(
                ShelvePopArgs::from_arg_matches(matches)?,
            )),
            Self::ShelveDrop => Command::Shelve(ShelveCommand::Drop(
                ShelveDropArgs::from_arg_matches(matches)?,
            )),
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct StageOneMatch {
    top: TopCommand,
    child: Option<NestedChild>,
}

fn is_hyphen_prefixed(arg: &OsStr) -> bool {
    arg.as_encoded_bytes().first() == Some(&b'-')
}

/// Skip leading global flags starting at `idx`, returning the index of the
/// first non-flag token if all skipped flags are well-formed known global
/// flags, or `None` to fall back to a broader parser.
fn skip_global_flags(args: &[OsString], mut idx: usize) -> Option<usize> {
    while let Some(arg) = args.get(idx) {
        let text = arg.to_str()?;
        if text == "--" || text == "-h" || text == "--help" || text == "-V" || text == "--version" {
            return None;
        }
        if matches!(text, "--no-pager" | "-q" | "--quiet" | "-v" | "--verbose") {
            idx = idx.saturating_add(1);
            continue;
        }
        if matches!(text, "-C" | "-R" | "--repository" | "--color" | "--time") {
            let next = args.get(idx.saturating_add(1))?;
            if is_hyphen_prefixed(next) {
                return None;
            }
            idx = idx.saturating_add(2);
            continue;
        }
        if let Some(rest) = text
            .strip_prefix("--repository=")
            .or_else(|| text.strip_prefix("--color="))
            .or_else(|| text.strip_prefix("--time="))
        {
            let _ = rest;
            idx = idx.saturating_add(1);
            continue;
        }
        if let Some(rest) = text.strip_prefix("-C").or_else(|| text.strip_prefix("-R")) {
            if !rest.is_empty() {
                idx = idx.saturating_add(1);
                continue;
            }
        }
        if text.starts_with('-') {
            return None;
        }
        return Some(idx);
    }
    None
}

fn has_help_flag_before_separator(args: &[OsString]) -> bool {
    for arg in args {
        if arg == OsStr::new("--") {
            return false;
        }
        if arg == OsStr::new("-h") || arg == OsStr::new("--help") {
            return true;
        }
    }
    false
}

pub(super) fn scan_stage_one(args: &[OsString]) -> Option<StageOneMatch> {
    let top_idx = skip_global_flags(args, 1)?;
    let top_name = args.get(top_idx)?.to_str()?;
    let top = TopCommand::from_name(top_name)?;

    if !top.is_group() {
        return Some(StageOneMatch { top, child: None });
    }

    let after_top = args.get(top_idx.saturating_add(1)..).unwrap_or_default();
    if has_help_flag_before_separator(after_top) {
        return Some(StageOneMatch { top, child: None });
    }

    let child = skip_global_flags(args, top_idx.saturating_add(1))
        .and_then(|child_idx| args.get(child_idx))
        .and_then(|arg| arg.to_str())
        .and_then(|child_name| NestedChild::from_group_and_name(top, child_name));

    Some(StageOneMatch { top, child })
}

fn build_top_subcommand(top: TopCommand, child: Option<NestedChild>) -> ClapCommand {
    let base = ClapCommand::new(top.cli_name());
    let cmd = if let Some(nested) = child {
        base.subcommand_required(true)
            .arg_required_else_help(true)
            .disable_help_subcommand(true)
            .subcommand(nested.build_command())
    } else {
        match top {
            TopCommand::Init => InitArgs::augment_args(base),
            TopCommand::Status => StatusArgs::augment_args(base),
            TopCommand::Diff => DiffArgs::augment_args(base),
            TopCommand::Show => ShowArgs::augment_args(base),
            TopCommand::RangeDiff => RangeDiffArgs::augment_args(base),
            TopCommand::Save => SaveArgs::augment_args(base),
            TopCommand::Describe => DescribeArgs::augment_args(base),
            TopCommand::Squash => SquashArgs::augment_args(base),
            TopCommand::Split => SplitArgs::augment_args(base),
            TopCommand::Abandon => AbandonArgs::augment_args(base),
            TopCommand::Rebase => RebaseArgs::augment_args(base),
            TopCommand::Merge => MergeArgs::augment_args(base),
            TopCommand::Duplicate => DuplicateArgs::augment_args(base),
            TopCommand::Resolve => ResolveArgs::augment_args(base),
            TopCommand::Restore => RestoreArgs::augment_args(base),
            TopCommand::Shelve => ShelveCommand::augment_subcommands(
                base.subcommand_required(true).arg_required_else_help(true),
            ),
            TopCommand::Apply => ApplyArgs::augment_args(base),
            TopCommand::Undo => UndoArgs::augment_args(base),
            TopCommand::Redo => RedoArgs::augment_args(base),
            TopCommand::Log => LogArgs::augment_args(base),
            TopCommand::Evolog => EvologArgs::augment_args(base),
            TopCommand::Op => OpCommand::augment_subcommands(
                base.subcommand_required(true).arg_required_else_help(true),
            ),
            TopCommand::Who => WhoArgs::augment_args(base),
            TopCommand::Verify => VerifyArgs::augment_args(base),
            TopCommand::Provenance => ProvenanceArgs::augment_args(base),
            TopCommand::Gc => GcArgs::augment_args(base),
            TopCommand::Doctor => DoctorArgs::augment_args(base),
            TopCommand::Config => ConfigCommand::augment_subcommands(
                base.subcommand_required(true).arg_required_else_help(true),
            ),
            TopCommand::Proof => ProofCommand::augment_subcommands(
                base.subcommand_required(true).arg_required_else_help(true),
            ),
            TopCommand::Version => VersionArgs::augment_args(base),
            TopCommand::Agent => AgentArgs::augment_args(base),
            TopCommand::Hosted => HostedCommand::augment_subcommands(
                base.subcommand_required(true).arg_required_else_help(true),
            ),
            TopCommand::Git => GitCommand::augment_subcommands(
                base.subcommand_required(true).arg_required_else_help(true),
            ),
            TopCommand::File => FileCommand::augment_subcommands(
                base.subcommand_required(true).arg_required_else_help(true),
            ),
            TopCommand::Blame => FileAnnotateArgs::augment_args(base),
            TopCommand::Branch => BranchCommand::augment_subcommands(
                base.subcommand_required(true).arg_required_else_help(true),
            ),
            TopCommand::Switch => SwitchArgs::augment_args(base),
            TopCommand::Tag => TagCommand::augment_subcommands(
                base.subcommand_required(true).arg_required_else_help(true),
            ),
            TopCommand::Key => KeyCommand::augment_subcommands(
                base.subcommand_required(true).arg_required_else_help(true),
            ),
            TopCommand::Rehearse => RehearseCommand::augment_subcommands(
                base.subcommand_required(true).arg_required_else_help(true),
            ),
            TopCommand::Completions => CompletionsArgs::augment_args(base),
            TopCommand::Bugreport => BugreportArgs::augment_args(base),
        }
    };
    top.apply_about(cmd)
}

pub(super) fn build_scoped_command(stage_one: StageOneMatch) -> ClapCommand {
    let mut root = ClapCommand::new("ord")
        .version(version::CLAP_VERSION)
        .arg_required_else_help(true)
        .subcommand_required(true);
    let can_disable_help_subcommand = stage_one.child.is_some()
        || (!stage_one.top.is_group() && stage_one.top != TopCommand::Agent);
    if can_disable_help_subcommand {
        root = root.disable_help_subcommand(true);
    }
    let root = GlobalArgs::augment_args(root);
    root.subcommand(build_top_subcommand(stage_one.top, stage_one.child))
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
        TopCommand::Status => Command::Status(StatusArgs::from_arg_matches(sub_matches)?),
        TopCommand::Diff => Command::Diff(DiffArgs::from_arg_matches(sub_matches)?),
        TopCommand::Show => Command::Show(ShowArgs::from_arg_matches(sub_matches)?),
        TopCommand::RangeDiff => Command::RangeDiff(RangeDiffArgs::from_arg_matches(sub_matches)?),
        TopCommand::Save => Command::Save(SaveArgs::from_arg_matches(sub_matches)?),
        TopCommand::Describe => Command::Describe(DescribeArgs::from_arg_matches(sub_matches)?),
        TopCommand::Squash => Command::Squash(SquashArgs::from_arg_matches(sub_matches)?),
        TopCommand::Split => Command::Split(SplitArgs::from_arg_matches(sub_matches)?),
        TopCommand::Abandon => Command::Abandon(AbandonArgs::from_arg_matches(sub_matches)?),
        TopCommand::Rebase => Command::Rebase(RebaseArgs::from_arg_matches(sub_matches)?),
        TopCommand::Merge => Command::Merge(MergeArgs::from_arg_matches(sub_matches)?),
        TopCommand::Duplicate => Command::Duplicate(DuplicateArgs::from_arg_matches(sub_matches)?),
        TopCommand::Resolve => Command::Resolve(ResolveArgs::from_arg_matches(sub_matches)?),
        TopCommand::Restore => Command::Restore(RestoreArgs::from_arg_matches(sub_matches)?),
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
        TopCommand::Version => Command::Version(VersionArgs::from_arg_matches(sub_matches)?),
        TopCommand::Agent => Command::Agent(AgentArgs::from_arg_matches(sub_matches)?),
        TopCommand::Hosted => {
            Command::Hosted(Box::new(HostedCommand::from_arg_matches(sub_matches)?))
        }
        TopCommand::Git => Command::Git(GitCommand::from_arg_matches(sub_matches)?),
        TopCommand::File => Command::File(FileCommand::from_arg_matches(sub_matches)?),
        TopCommand::Blame => Command::Blame(FileAnnotateArgs::from_arg_matches(sub_matches)?),
        TopCommand::Branch => Command::Branch(BranchCommand::from_arg_matches(sub_matches)?),
        TopCommand::Switch => Command::Switch(SwitchArgs::from_arg_matches(sub_matches)?),
        TopCommand::Tag => Command::Tag(TagCommand::from_arg_matches(sub_matches)?),
        TopCommand::Key => Command::Key(KeyCommand::from_arg_matches(sub_matches)?),
        TopCommand::Rehearse => Command::Rehearse(RehearseCommand::from_arg_matches(sub_matches)?),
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
        })
    )
}

pub(super) fn parse_cli_from(args: &[OsString]) -> Result<Cli, clap::Error> {
    if let Some(stage_one) = scan_stage_one(args) {
        let cmd = build_scoped_command(stage_one);
        let matches = cmd.try_get_matches_from(args)?;
        let global = GlobalArgs::from_arg_matches(&matches)?;
        if let Some((_, sub_matches)) = matches.subcommand() {
            if let Some(command) = extract_top_command(stage_one, sub_matches)? {
                return Ok(Cli { global, command });
            }
        }
    }
    Cli::try_parse_from(args)
}
