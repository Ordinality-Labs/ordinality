//! Argument parsing and top-level command dispatch shared by the `ord` and
//! `ord-fault` binaries.

use std::ffi::{OsStr, OsString};
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{ArgAction, Args, Command as ClapCommand, FromArgMatches, Parser, Subcommand};

use crate::commands::agent::{self, AgentArgs, AgentCommand};
use crate::commands::apply::{self, ApplyArgs};
use crate::commands::config::{
    self, ConfigCommand, ConfigGetArgs, ConfigListArgs, ConfigPathArgs, ConfigSetArgs,
    ConfigUnsetArgs,
};
use crate::commands::diff::{self, DiffArgs};
use crate::commands::duplicate::{self, DuplicateArgs};
use crate::commands::evolog::{self, EvologArgs};
use crate::commands::file::{
    self, FileAnnotateArgs, FileCommand, FileListArgs, FileSearchArgs, FileShowArgs,
};
use crate::commands::gc::{self, GcArgs};
use crate::commands::git::{self, FetchArgs, GitCommand, MappingArgs, PushArgs};
use crate::commands::hosted::{
    self, EnrollArgs, HostedCommand, PolicyImportArgs, PreviewArgs, StatusArgs as HostedStatusArgs,
    TrustPublisherArgs, UnenrollArgs,
};
use crate::commands::init::{self, InitArgs};
use crate::commands::key::{
    self, KeyCommand, KeyExportArgs, KeyLabelArgs, KeyListArgs, KeyTrustArgs, KeyUntrustArgs,
};
use crate::commands::log::{self, LogArgs};
use crate::commands::merge::{self, MergeArgs};
use crate::commands::op::{self, OpCommand, OpDiffArgs, OpLogArgs, OpShowArgs};
use crate::commands::proof_create::{ProofCreateArgs, ProofWarrantArgs};
use crate::commands::proof_protect::ProofProtectArgs;
use crate::commands::proof_show::{self, ProofCommand, ShowArgs as ProofShowArgs};
use crate::commands::proof_verify::ProofVerifyArgs;
use crate::commands::provenance::{self, ProvenanceArgs, ProvenanceFormat};
use crate::commands::rebase::{self, RebaseArgs};
use crate::commands::redo::{self, RedoArgs};
use crate::commands::rehearse::{self, InventoryArgs, PairsArgs, RehearseCommand};
use crate::commands::resolve::{self, ResolveArgs};
use crate::commands::restore::{self, RestoreArgs};
use crate::commands::save::{self, SaveArgs};
use crate::commands::status::{self, StatusArgs};
use crate::commands::tag::{self, TagCommand, TagDeleteArgs, TagListArgs, TagSetArgs};
use crate::commands::undo::{self, UndoArgs};
use crate::commands::verify::VerifyArgs;
use crate::commands::version::{self, VersionArgs};
use crate::commands::who::{self, WhoArgs};
use crate::commands::{undo_run, verify, RunContext};
use crate::prefs::{self, LayeredPreferences};
use crate::repo::Repo;
use crate::term::{ColorChoice, Presentation, TimeChoice};
use crate::CliError;

#[derive(Debug, Args)]
struct GlobalArgs {
    /// Run as if ord was started in <PATH> instead of the current directory.
    /// May be repeated; each path is resolved relative to the previous one.
    #[arg(
        short = 'C',
        value_name = "PATH",
        global = true,
        action = ArgAction::Append,
        conflicts_with = "repository"
    )]
    change_dir: Vec<PathBuf>,
    /// Path to the repository to operate on without changing external path resolution.
    #[arg(
        short = 'R',
        long = "repository",
        value_name = "PATH",
        global = true,
        conflicts_with = "change_dir"
    )]
    repository: Option<PathBuf>,
    /// When to emit ANSI color in human-readable output.
    #[arg(
        long = "color",
        value_enum,
        default_value_t = ColorChoice::Auto,
        value_name = "WHEN",
        global = true
    )]
    color: ColorChoice,
    /// Write output directly to standard output without spawning a pager.
    #[arg(long = "no-pager", global = true)]
    no_pager: bool,
    /// Timestamp format for human-readable output (defaults to relative on interactive terminals).
    #[arg(long = "time", value_enum, value_name = "FORMAT", global = true)]
    time: Option<TimeChoice>,
}

/// Local-first signed, undoable version control with Git colocation,
/// coding-agent attribution, and offline proof verification.
///
/// Early developer preview: runs locally with no remote server or daemon,
/// contacting the network only for `ord git fetch`, `ord git push`, and
/// `ord rehearse --github`. Every change is recorded as a signed operation,
/// and `ord undo` takes it back.
#[derive(Debug, Parser)]
#[command(name = "ord", version = version::CLAP_VERSION, arg_required_else_help = true)]
struct Cli {
    #[command(flatten)]
    global: GlobalArgs,
    #[command(subcommand)]
    command: Command,
}

macro_rules! apply_docs {
    ($cmd:expr, $about:expr) => {
        $cmd.about($about).long_about(None)
    };
    ($cmd:expr, $about:expr, $long_about:expr) => {
        $cmd.about($about).long_about($long_about)
    };
}

macro_rules! define_top_commands {
    (
        $(
            $(#[$meta:meta])*
            @about($about:literal $(, $long_about:literal)?)
            @kind($kind:ident)
            $variant:ident($ty:ty) => $cli_name:literal
        ),* $(,)?
    ) => {
        #[derive(Debug, Subcommand)]
        enum Command {
            $(
                #[command(about = $about, long_about = define_top_commands!(@long_about $($long_about)?))]
                $(#[$meta])*
                $variant($ty),
            )*
        }

        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        enum TopCommand {
            $(
                $variant,
            )*
        }

        impl TopCommand {
            fn from_name(name: &str) -> Option<Self> {
                match name {
                    $(
                        $cli_name => Some(Self::$variant),
                    )*
                    _ => None,
                }
            }

            fn cli_name(self) -> &'static str {
                match self {
                    $(
                        Self::$variant => $cli_name,
                    )*
                }
            }

            fn is_group(self) -> bool {
                match self {
                    $(
                        Self::$variant => define_top_commands!(@is_group $kind),
                    )*
                }
            }

            fn apply_about(self, cmd: ClapCommand) -> ClapCommand {
                match self {
                    $(
                        Self::$variant => apply_docs!(cmd, $about $(, $long_about)?),
                    )*
                }
            }
        }
    };
    (@long_about) => { None::<&str> };
    (@long_about $long_about:literal) => { $long_about };
    (@is_group leaf) => { false };
    (@is_group group) => { true };
    (@is_group boxed_group) => { true };
}

define_top_commands! {
    @about("Create a repository in the current or target directory")
    @kind(leaf)
    Init(InitArgs) => "init",

    @about("Show what changed in the working copy")
    @kind(leaf)
    Status(StatusArgs) => "status",

    @about("Show line-level changes in the working copy or between revisions")
    @kind(leaf)
    Diff(DiffArgs) => "diff",

    @about("Describe the current change and start a new one")
    @kind(leaf)
    Save(SaveArgs) => "save",

    @about("Rebase revisions onto a new destination, preserving conflicts")
    @kind(leaf)
    Rebase(RebaseArgs) => "rebase",

    @about("Merge two or more revisions into a multi-parent change")
    @kind(leaf)
    Merge(MergeArgs) => "merge",

    @about("Copy revisions with new Change_IDs, optionally onto a new destination")
    @kind(leaf)
    Duplicate(DuplicateArgs) => "duplicate",

    @about("Inspect and resolve working-copy conflicts")
    @kind(leaf)
    Resolve(ResolveArgs) => "resolve",

    @about("Take files back from another revision")
    @kind(leaf)
    Restore(RestoreArgs) => "restore",

    @about("Apply unified diff patches to the working copy")
    @kind(leaf)
    Apply(ApplyArgs) => "apply",

    @about("Take back the last step, files included")
    @kind(leaf)
    Undo(UndoArgs) => "undo",

    @about("Redo the last undone step, files included")
    @kind(leaf)
    Redo(RedoArgs) => "redo",

    @about("List revisions or operations")
    @kind(leaf)
    Log(LogArgs) => "log",

    @about("Show the predecessor evolution history of a change")
    @kind(leaf)
    Evolog(EvologArgs) => "evolog",

    #[command(subcommand)]
    @about("Inspect signed operations and compare repository views between operations")
    @kind(group)
    Op(OpCommand) => "op",

    @about("Show this computer's key, or who changed a path")
    @kind(leaf)
    Who(WhoArgs) => "who",

    @about("Check the whole repository offline")
    @kind(leaf)
    Verify(VerifyArgs) => "verify",

    @about("Summarize signed human and agent provenance for a revision range (Git metadata is advisory until verified offline)")
    @kind(leaf)
    Provenance(ProvenanceArgs) => "provenance",

    @about("Pack loose objects into compressed packfiles and clean up stale files")
    @kind(leaf)
    Gc(GcArgs) => "gc",

    #[command(subcommand)]
    @about("Inspect or update repository configuration in `.ord/config`")
    @kind(group)
    Config(ConfigCommand) => "config",

    #[command(subcommand)]
    @about("Create, warrant, verify, protect, or show proof bundles")
    @kind(group)
    Proof(ProofCommand) => "proof",

    @about("Identify this Ordinality binary")
    @kind(leaf)
    Version(VersionArgs) => "version",

    @about("Run a command (a coding agent) under its own key")
    @kind(leaf)
    Agent(AgentArgs) => "agent",

    #[command(subcommand)]
    @about(
        "Manage local-only enrollment pins, signed policies, and sync gates (no remote server)",
        "Manage local-only enrollment pins, signed policies, and sync gates (no remote server).\n\nThese subcommands manage local pins and policy state and never contact a remote host."
    )
    @kind(boxed_group)
    Hosted(Box<HostedCommand>) => "hosted",

    #[command(subcommand)]
    @about("Set up, sync, fetch, push, or inspect commit mappings for a colocated Git repository")
    @kind(group)
    Git(GitCommand) => "git",

    #[command(subcommand)]
    @about("Inspect files at any revision without modifying the working copy")
    @kind(group)
    File(FileCommand) => "file",

    @about("Attribute each line of a file to its originating revision and signer (alias for `ord file annotate`)")
    @kind(leaf)
    Blame(FileAnnotateArgs) => "blame",

    #[command(subcommand)]
    @about("Create, list, or delete lightweight tags")
    @kind(group)
    Tag(TagCommand) => "tag",

    #[command(subcommand)]
    @about("Export, list, label, and manage local trust for signer keys")
    @kind(group)
    Key(KeyCommand) => "key",

    #[command(subcommand)]
    @about("Rehearse integrating several candidates without changing anything")
    @kind(group)
    Rehearse(RehearseCommand) => "rehearse",
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NestedChild {
    OpLog,
    OpShow,
    OpDiff,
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
    GitColocate,
    GitSync,
    GitFetch,
    GitPush,
    GitMapping,
    FileAnnotate,
    FileShow,
    FileList,
    FileSearch,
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
}

impl NestedChild {
    fn from_group_and_name(top: TopCommand, name: &str) -> Option<Self> {
        match (top, name) {
            (TopCommand::Op, "log") => Some(Self::OpLog),
            (TopCommand::Op, "show") => Some(Self::OpShow),
            (TopCommand::Op, "diff") => Some(Self::OpDiff),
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
            (TopCommand::Git, "colocate") => Some(Self::GitColocate),
            (TopCommand::Git, "sync") => Some(Self::GitSync),
            (TopCommand::Git, "fetch") => Some(Self::GitFetch),
            (TopCommand::Git, "push") => Some(Self::GitPush),
            (TopCommand::Git, "mapping") => Some(Self::GitMapping),
            (TopCommand::File, "annotate") => Some(Self::FileAnnotate),
            (TopCommand::File, "show") => Some(Self::FileShow),
            (TopCommand::File, "list") => Some(Self::FileList),
            (TopCommand::File, "search") => Some(Self::FileSearch),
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
            _ => None,
        }
    }

    fn build_command(self) -> ClapCommand {
        match self {
            Self::OpLog => OpLogArgs::augment_args(ClapCommand::new("log")),
            Self::OpShow => OpShowArgs::augment_args(ClapCommand::new("show")),
            Self::OpDiff => OpDiffArgs::augment_args(ClapCommand::new("diff")),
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
            Self::GitColocate => ClapCommand::new("colocate"),
            Self::GitSync => ClapCommand::new("sync"),
            Self::GitFetch => FetchArgs::augment_args(ClapCommand::new("fetch")),
            Self::GitPush => PushArgs::augment_args(ClapCommand::new("push")),
            Self::GitMapping => MappingArgs::augment_args(ClapCommand::new("mapping")),
            Self::FileAnnotate => FileAnnotateArgs::augment_args(ClapCommand::new("annotate")),
            Self::FileShow => FileShowArgs::augment_args(ClapCommand::new("show")),
            Self::FileList => FileListArgs::augment_args(ClapCommand::new("list")),
            Self::FileSearch => FileSearchArgs::augment_args(ClapCommand::new("search")),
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
        }
    }

    fn extract(self, matches: &clap::ArgMatches) -> Result<Command, clap::Error> {
        Ok(match self {
            Self::OpLog => Command::Op(OpCommand::Log(OpLogArgs::from_arg_matches(matches)?)),
            Self::OpShow => Command::Op(OpCommand::Show(OpShowArgs::from_arg_matches(matches)?)),
            Self::OpDiff => Command::Op(OpCommand::Diff(OpDiffArgs::from_arg_matches(matches)?)),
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
            Self::GitColocate => Command::Git(GitCommand::Colocate),
            Self::GitSync => Command::Git(GitCommand::Sync),
            Self::GitFetch => {
                Command::Git(GitCommand::Fetch(FetchArgs::from_arg_matches(matches)?))
            }
            Self::GitPush => Command::Git(GitCommand::Push(PushArgs::from_arg_matches(matches)?)),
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
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct StageOneMatch {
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
        if text == "--no-pager" {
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

fn scan_stage_one(args: &[OsString]) -> Option<StageOneMatch> {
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
            TopCommand::Save => SaveArgs::augment_args(base),
            TopCommand::Rebase => RebaseArgs::augment_args(base),
            TopCommand::Merge => MergeArgs::augment_args(base),
            TopCommand::Duplicate => DuplicateArgs::augment_args(base),
            TopCommand::Resolve => ResolveArgs::augment_args(base),
            TopCommand::Restore => RestoreArgs::augment_args(base),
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
            TopCommand::Tag => TagCommand::augment_subcommands(
                base.subcommand_required(true).arg_required_else_help(true),
            ),
            TopCommand::Key => KeyCommand::augment_subcommands(
                base.subcommand_required(true).arg_required_else_help(true),
            ),
            TopCommand::Rehearse => RehearseCommand::augment_subcommands(
                base.subcommand_required(true).arg_required_else_help(true),
            ),
        }
    };
    top.apply_about(cmd)
}

fn build_scoped_command(stage_one: StageOneMatch) -> ClapCommand {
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
        TopCommand::Save => Command::Save(SaveArgs::from_arg_matches(sub_matches)?),
        TopCommand::Rebase => Command::Rebase(RebaseArgs::from_arg_matches(sub_matches)?),
        TopCommand::Merge => Command::Merge(MergeArgs::from_arg_matches(sub_matches)?),
        TopCommand::Duplicate => Command::Duplicate(DuplicateArgs::from_arg_matches(sub_matches)?),
        TopCommand::Resolve => Command::Resolve(ResolveArgs::from_arg_matches(sub_matches)?),
        TopCommand::Restore => Command::Restore(RestoreArgs::from_arg_matches(sub_matches)?),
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
        TopCommand::Tag => Command::Tag(TagCommand::from_arg_matches(sub_matches)?),
        TopCommand::Key => Command::Key(KeyCommand::from_arg_matches(sub_matches)?),
        TopCommand::Rehearse => Command::Rehearse(RehearseCommand::from_arg_matches(sub_matches)?),
    };
    Ok(Some(command))
}

fn parse_cli_from(args: &[OsString]) -> Result<Cli, clap::Error> {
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FastPath {
    Version { json: bool },
    Status,
    ConfigList { json: bool },
    ConfigPath { json: bool },
}

fn match_fast_path(args: &[OsString]) -> Option<FastPath> {
    match args {
        [a] if a.as_os_str() == OsStr::new("version")
            || a.as_os_str() == OsStr::new("--version")
            || a.as_os_str() == OsStr::new("-V") =>
        {
            Some(FastPath::Version { json: false })
        }
        [a, b]
            if a.as_os_str() == OsStr::new("version") && b.as_os_str() == OsStr::new("--json") =>
        {
            Some(FastPath::Version { json: true })
        }
        [a] if a.as_os_str() == OsStr::new("status") => Some(FastPath::Status),
        [a, b] if a.as_os_str() == OsStr::new("config") && b.as_os_str() == OsStr::new("list") => {
            Some(FastPath::ConfigList { json: false })
        }
        [a, b, c]
            if a.as_os_str() == OsStr::new("config")
                && b.as_os_str() == OsStr::new("list")
                && c.as_os_str() == OsStr::new("--json") =>
        {
            Some(FastPath::ConfigList { json: true })
        }
        [a, b] if a.as_os_str() == OsStr::new("config") && b.as_os_str() == OsStr::new("path") => {
            Some(FastPath::ConfigPath { json: false })
        }
        [a, b, c]
            if a.as_os_str() == OsStr::new("config")
                && b.as_os_str() == OsStr::new("path")
                && c.as_os_str() == OsStr::new("--json") =>
        {
            Some(FastPath::ConfigPath { json: true })
        }
        _ => None,
    }
}

fn run_fast_path(fast: FastPath) -> (Result<(), CliError>, Option<&'static str>) {
    match fast {
        FastPath::Version { json } => (
            version::version(&VersionArgs { json }),
            json.then_some("version"),
        ),
        FastPath::Status => (
            RunContext::current().and_then(|ctx| {
                let presentation = Presentation::resolve(ColorChoice::Auto, false, None, false);
                status::status(&StatusArgs::default(), &ctx.with_presentation(presentation))
            }),
            None,
        ),
        FastPath::ConfigList { json } => (
            RunContext::current().and_then(|ctx| {
                config::config(
                    &ConfigCommand::List(ConfigListArgs {
                        global: false,
                        local: false,
                        json,
                    }),
                    &ctx,
                )
            }),
            json.then_some("config list"),
        ),
        FastPath::ConfigPath { json } => (
            RunContext::current().and_then(|ctx| {
                config::config(
                    &ConfigCommand::Path(ConfigPathArgs {
                        global: false,
                        local: false,
                        json,
                    }),
                    &ctx,
                )
            }),
            json.then_some("config path"),
        ),
    }
}

fn run(cli: &Cli) -> Result<(), CliError> {
    if let Command::Version(a) = &cli.command {
        if cli.global.change_dir.is_empty() && cli.global.repository.is_none() {
            return version::version(a);
        }
    }
    let presentation = Presentation::resolve(
        cli.global.color,
        cli.global.no_pager,
        cli.global.time,
        json_command(&cli.command).is_some(),
    );
    let ctx = RunContext::resolve(&cli.global.change_dir, cli.global.repository.as_deref())?
        .with_presentation(presentation);
    match &cli.command {
        Command::Init(a) => init::init(a, &ctx),
        Command::Status(a) => status::status(a, &ctx),
        Command::Diff(a) => diff::diff(a, &ctx),
        Command::Save(a) => save::save(a, &ctx),
        Command::Rebase(a) => rebase::rebase(a, &ctx),
        Command::Merge(a) => merge::merge(a, &ctx),
        Command::Duplicate(a) => duplicate::duplicate(a, &ctx),
        Command::Resolve(a) => resolve::resolve(a, &ctx),
        Command::Restore(a) => restore::restore(a, &ctx),
        Command::Apply(a) => apply::apply(a, &ctx),
        Command::Undo(a) if a.run.is_some() => undo_run::undo_run(a, &ctx),
        Command::Undo(a) => undo::undo(a, &ctx),
        Command::Redo(a) => redo::redo(a, &ctx),
        Command::Log(a) => log::log(a, &ctx),
        Command::Evolog(a) => evolog::evolog(a, &ctx),
        Command::Op(command) => op::op(command, &ctx),
        Command::Who(a) => who::who(a, &ctx),
        Command::Verify(a) => verify::verify(a, &ctx),
        Command::Provenance(a) => provenance::provenance(a, &ctx),
        Command::Gc(a) => gc::gc(a, &ctx),
        Command::Config(command) => config::config(command, &ctx),
        Command::Proof(command) => proof_show::proof(command, &ctx),
        Command::Version(a) => version::version(a),
        Command::Agent(a) => agent::agent(a, &ctx),
        Command::Hosted(command) => hosted::hosted(command, &ctx),
        Command::Git(command) => git::git(command, &ctx),
        Command::File(command) => file::file(command, &ctx),
        Command::Blame(a) => file::annotate(a, &ctx),
        Command::Tag(command) => tag::tag(command, &ctx),
        Command::Key(command) => key::key(command, &ctx),
        Command::Rehearse(command) => rehearse::rehearse(command, &ctx),
    }
}

fn json_command(command: &Command) -> Option<&'static str> {
    match command {
        Command::Apply(args) if args.json => Some("apply"),
        Command::Status(args) if args.json => Some("status"),
        Command::Diff(args) if args.json => Some("diff"),
        Command::Evolog(args) if args.json => Some("evolog"),
        Command::Op(command) => match command {
            OpCommand::Log(args) if args.json => Some("op log"),
            OpCommand::Show(args) if args.json => Some("op show"),
            OpCommand::Diff(args) if args.json => Some("op diff"),
            _ => None,
        },
        Command::Version(args) if args.json => Some("version"),
        Command::Verify(args) if args.json => Some("verify"),
        Command::Provenance(args) if args.format == ProvenanceFormat::Json => Some("provenance"),
        Command::Gc(args) if args.json => Some("gc"),
        Command::Config(command) => match command {
            ConfigCommand::List(args) if args.json => Some("config list"),
            ConfigCommand::Get(args) if args.json => Some("config get"),
            ConfigCommand::Set(args) if args.json => Some("config set"),
            ConfigCommand::Unset(args) if args.json => Some("config unset"),
            ConfigCommand::Path(args) if args.json => Some("config path"),
            _ => None,
        },
        Command::Proof(ProofCommand::Create(args)) if args.json => Some("proof create"),
        Command::Proof(ProofCommand::Warrant(args)) if args.json => Some("proof warrant"),
        Command::Proof(ProofCommand::Verify(args)) if args.json => Some("proof verify"),
        Command::Proof(ProofCommand::Show(args)) if args.json => Some("proof show"),
        Command::Hosted(command) => match &**command {
            HostedCommand::Preview(args) if args.json => Some("hosted preview"),
            HostedCommand::Status(args) if args.json => Some("hosted status"),
            HostedCommand::PolicyImport(args) if args.json => Some("hosted policy-import"),
            _ => None,
        },
        Command::Git(GitCommand::Mapping(args)) if args.json => Some("git mapping"),
        Command::File(command) => match command {
            FileCommand::Annotate(args) if args.json => Some("file annotate"),
            FileCommand::List(args) if args.json => Some("file list"),
            FileCommand::Search(args) if args.json => Some("file search"),
            _ => None,
        },
        Command::Blame(args) if args.json => Some("file annotate"),
        Command::Tag(TagCommand::List(args)) if args.json => Some("tag list"),
        Command::Key(KeyCommand::List(args)) if args.json => Some("key list"),
        Command::Rehearse(RehearseCommand::Inventory(args)) if args.json => {
            Some("rehearse inventory")
        }
        Command::Rehearse(RehearseCommand::Pairs(args)) if args.json => Some("rehearse pairs"),
        Command::Agent(args) => match &args.subcommand {
            Some(AgentCommand::List(list_args)) if list_args.json => Some("agent list"),
            Some(AgentCommand::Show(show_args)) if show_args.json => Some("agent show"),
            Some(AgentCommand::Diff(diff_args)) if diff_args.json => Some("agent diff"),
            Some(AgentCommand::Policy(policy_args)) if policy_args.json => Some("agent policy"),
            Some(AgentCommand::Close(close_args)) if close_args.json => Some("agent close"),
            _ => None,
        },
        _ => None,
    }
}

fn expand_cli_aliases(raw_args: Vec<OsString>) -> Result<Vec<OsString>, CliError> {
    let mut change_dir: Vec<PathBuf> = Vec::new();
    let mut repository: Option<PathBuf> = None;
    let mut idx: usize = 1;

    while let Some(arg) = raw_args.get(idx) {
        let Some(text) = arg.to_str() else {
            break;
        };
        if text == "--" || text == "-h" || text == "--help" || text == "-V" || text == "--version" {
            return Ok(raw_args);
        }
        if text == "-C" {
            if let Some(dir) = raw_args.get(idx.saturating_add(1)) {
                change_dir.push(PathBuf::from(dir));
                idx = idx.saturating_add(2);
                continue;
            }
            return Ok(raw_args);
        }
        if let Some(rest) = text.strip_prefix("-C") {
            if !rest.is_empty() {
                change_dir.push(PathBuf::from(rest));
                idx = idx.saturating_add(1);
                continue;
            }
        }
        if text == "-R" || text == "--repository" {
            if let Some(dir) = raw_args.get(idx.saturating_add(1)) {
                repository = Some(PathBuf::from(dir));
                idx = idx.saturating_add(2);
                continue;
            }
            return Ok(raw_args);
        }
        if let Some(rest) = text.strip_prefix("--repository=") {
            repository = Some(PathBuf::from(rest));
            idx = idx.saturating_add(1);
            continue;
        }
        if let Some(rest) = text.strip_prefix("-R") {
            if !rest.is_empty() {
                repository = Some(PathBuf::from(rest));
                idx = idx.saturating_add(1);
                continue;
            }
        }
        if text.starts_with('-') {
            return Ok(raw_args);
        }
        // Found candidate subcommand token at `idx`.
        if prefs::is_builtin_command(text) {
            return Ok(raw_args);
        }
        let repo_dir = if !change_dir.is_empty() && repository.is_some() {
            // Let clap report the conflict between -C and -R.
            return Ok(raw_args);
        } else {
            match RunContext::resolve(&change_dir, repository.as_deref()) {
                Ok(ctx) => Repo::discover_dir(ctx.repo_dir()).ok().flatten(),
                Err(_) => None,
            }
        };
        let layered = LayeredPreferences::load(repo_dir.as_deref())?;
        let aliases = layered.command_aliases();
        let Some(expanded) = prefs::expand_command_alias(text, &aliases)? else {
            return Ok(raw_args);
        };

        let mut out = Vec::with_capacity(
            raw_args
                .len()
                .saturating_sub(1)
                .saturating_add(expanded.len()),
        );
        if let Some(head) = raw_args.get(..idx) {
            out.extend_from_slice(head);
        }
        out.extend(expanded.into_iter().map(OsString::from));
        if let Some(tail) = raw_args.get(idx.saturating_add(1)..) {
            out.extend_from_slice(tail);
        }
        return Ok(out);
    }

    Ok(raw_args)
}

fn finish_exit(
    result: Result<(), CliError>,
    json_cmd: Option<&'static str>,
    is_proof_verify: bool,
) -> ExitCode {
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            if let CliError::ProofCreate { exit_code } = &e {
                return ExitCode::from(*exit_code);
            }
            if let CliError::ProofVerify { output, exit_code } = &e {
                print!("{output}");
                return ExitCode::from(*exit_code);
            }
            if is_proof_verify && matches!(e, CliError::Io { .. }) {
                eprintln!("ord: {e}");
                return ExitCode::from(74);
            }
            if let Some(command) = json_cmd {
                eprintln!("{}", crate::json::error(command, &e).trim_end());
            } else {
                eprintln!("ord: {e}");
            }
            ExitCode::FAILURE
        }
    }
}

/// Parse command-line arguments and execute the requested `ord` subcommand,
/// returning the process exit code (0 success, 1 failure, 2 usage error).
pub fn run_binary() -> ExitCode {
    let raw_args: Vec<OsString> = std::env::args_os().collect();
    if let Some(rest) = raw_args.get(1..) {
        if let Some(fast) = match_fast_path(rest) {
            let (result, json_cmd) = run_fast_path(fast);
            return finish_exit(result, json_cmd, false);
        }
    }

    let expanded_args = match expand_cli_aliases(raw_args) {
        Ok(args) => args,
        Err(e) => {
            eprintln!("ord: {e}");
            return ExitCode::FAILURE;
        }
    };
    let cli = match parse_cli_from(&expanded_args) {
        Ok(cli) => cli,
        Err(err) => err.exit(),
    };
    let is_proof_verify = matches!(&cli.command, Command::Proof(ProofCommand::Verify(_)));
    let json_cmd = json_command(&cli.command);
    finish_exit(run(&cli), json_cmd, is_proof_verify)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn os_args(items: &[&str]) -> Vec<OsString> {
        items.iter().map(OsString::from).collect()
    }

    #[test]
    fn fast_path_matches_exact_commands() {
        assert_eq!(
            match_fast_path(&os_args(&["version"])),
            Some(FastPath::Version { json: false })
        );
        assert_eq!(
            match_fast_path(&os_args(&["--version"])),
            Some(FastPath::Version { json: false })
        );
        assert_eq!(
            match_fast_path(&os_args(&["-V"])),
            Some(FastPath::Version { json: false })
        );
        assert_eq!(
            match_fast_path(&os_args(&["version", "--json"])),
            Some(FastPath::Version { json: true })
        );
        assert_eq!(
            match_fast_path(&os_args(&["status"])),
            Some(FastPath::Status)
        );
        assert_eq!(
            match_fast_path(&os_args(&["config", "list"])),
            Some(FastPath::ConfigList { json: false })
        );
        assert_eq!(
            match_fast_path(&os_args(&["config", "list", "--json"])),
            Some(FastPath::ConfigList { json: true })
        );
        assert_eq!(
            match_fast_path(&os_args(&["config", "path"])),
            Some(FastPath::ConfigPath { json: false })
        );
        assert_eq!(
            match_fast_path(&os_args(&["config", "path", "--json"])),
            Some(FastPath::ConfigPath { json: true })
        );
    }

    #[test]
    fn fast_path_falls_through_for_flags_help_and_extra_args() {
        for args in [
            &[][..],
            &["-h"],
            &["--help"],
            &["version", "--help"],
            &["version", "-h"],
            &["version", "--json", "--json"],
            &["--json", "version"],
            &["-C", ".", "version"],
            &["-C", ".", "--version"],
            &["-C", ".", "-V"],
            &["--version", "--extra"],
            &["-V", "--extra"],
            &["-R", ".", "version"],
            &["--repository", ".", "version"],
            &["status", "--help"],
            &["status", "--json"],
            &["-C", ".", "status"],
            &["-R", ".", "status"],
            &["config"],
            &["config", "--help"],
            &["config", "list", "--help"],
            &["config", "list", "--json", "--extra"],
            &["config", "path", "--help"],
            &["config", "get", "format"],
            &["save", "-m", "hi"],
        ] {
            assert_eq!(match_fast_path(&os_args(args)), None, "args={args:?}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn fast_path_rejects_non_utf8_trailing_arg() {
        use std::os::unix::ffi::OsStrExt;
        let bad = OsStr::from_bytes(b"\xff").to_os_string();
        assert_eq!(
            match_fast_path(&[OsString::from("version"), bad.clone()]),
            None
        );
        assert_eq!(
            match_fast_path(&[OsString::from("config"), OsString::from("list"), bad]),
            None
        );
    }

    fn count_subcommands(cmd: &ClapCommand) -> usize {
        cmd.get_subcommands()
            .map(|sub| 1 + count_subcommands(sub))
            .sum()
    }

    fn assert_parse_matches_full_cli(args: &[&str]) {
        let mut full_args = Vec::with_capacity(args.len() + 1);
        full_args.push(OsString::from("ord"));
        full_args.extend(args.iter().map(OsString::from));

        let expected = Cli::try_parse_from(&full_args);
        let actual = parse_cli_from(&full_args);

        match (expected, actual) {
            (Ok(exp), Ok(act)) => {
                assert_eq!(
                    format!("{exp:?}"),
                    format!("{act:?}"),
                    "parsed Cli mismatch for args={args:?}"
                );
            }
            (Err(exp), Err(act)) => {
                assert_eq!(
                    exp.kind(),
                    act.kind(),
                    "clap error kind mismatch for args={args:?}\nexpected:\n{}\nactual:\n{}",
                    exp.render(),
                    act.render(),
                );
                assert_eq!(
                    exp.exit_code(),
                    act.exit_code(),
                    "exit code mismatch for args={args:?}"
                );
                assert_eq!(
                    exp.render().to_string(),
                    act.render().to_string(),
                    "rendered output mismatch for args={args:?}"
                );
            }
            (Ok(exp), Err(act)) => {
                panic!(
                    "expected Ok({exp:?}) for args={args:?}, got Err:\n{}",
                    act.render()
                );
            }
            (Err(exp), Ok(act)) => {
                panic!(
                    "expected Err({}) for args={args:?}, got Ok({act:?})",
                    exp.render()
                );
            }
        }
    }

    #[test]
    fn two_stage_registry_covers_every_top_and_nested_subcommand() {
        use clap::CommandFactory;
        let full = Cli::command();
        let total = count_subcommands(&full);
        assert!(
            total >= 70,
            "expected full Cli tree to have >= 70 subcommands, got {total}"
        );

        for top_sub in full.get_subcommands() {
            let top_name = top_sub.get_name();
            if top_name == "help" {
                continue;
            }
            let top = TopCommand::from_name(top_name)
                .unwrap_or_else(|| panic!("TopCommand missing top-level subcommand {top_name:?}"));
            assert_eq!(top.cli_name(), top_name);

            if top.is_group() {
                for child_sub in top_sub.get_subcommands() {
                    let child_name = child_sub.get_name();
                    if child_name == "help" {
                        continue;
                    }
                    assert!(
                        NestedChild::from_group_and_name(top, child_name).is_some(),
                        "NestedChild missing {top_name} {child_name}"
                    );
                }
            }
        }
    }

    #[test]
    fn differential_all_top_and_nested_help_and_errors() {
        use clap::CommandFactory;
        let full = Cli::command();

        for top_sub in full.get_subcommands() {
            let top_name = top_sub.get_name();
            if top_name == "help" {
                continue;
            }
            assert_parse_matches_full_cli(&[top_name, "--help"]);
            assert_parse_matches_full_cli(&[top_name, "-h"]);
            assert_parse_matches_full_cli(&[top_name, "--no-such-flag-xyz"]);
            assert_parse_matches_full_cli(&[top_name, "-V"]);
            assert_parse_matches_full_cli(&["-C", ".", top_name, "--help"]);

            if top_sub.has_subcommands() {
                assert_parse_matches_full_cli(&[top_name]);
                assert_parse_matches_full_cli(&[top_name, "help"]);
                assert_parse_matches_full_cli(&[top_name, "no-such-child"]);
                for child_sub in top_sub.get_subcommands() {
                    let child_name = child_sub.get_name();
                    if child_name == "help" {
                        continue;
                    }
                    assert_parse_matches_full_cli(&[top_name, child_name, "--help"]);
                    assert_parse_matches_full_cli(&[top_name, child_name, "-h"]);
                    assert_parse_matches_full_cli(&[top_name, child_name, "--no-such-flag-xyz"]);
                    assert_parse_matches_full_cli(&[top_name, child_name, "-V"]);
                    assert_parse_matches_full_cli(&[top_name, "help", child_name]);
                }
            }
        }
    }

    #[test]
    fn differential_global_flags_conflicts_fallbacks_and_valid_commands() {
        for args in [
            // Fallbacks and top-level help/version
            &[][..],
            &["-h"],
            &["--help"],
            &["-V"],
            &["--version"],
            &["help"],
            &["help", "status"],
            &["help", "config", "get"],
            &["no-such-command"],
            &["--", "status"],
            &["-C"],
            &["-R"],
            &["--repository"],
            &["--color"],
            &["--time"],
            &["-C", "-h", "status"],
            &["-C", "--help", "status"],
            &["--no-pager=true", "status"],
            &["--unknown-global", "status"],
            // Global flags before, after, and between subcommands
            &["-C", ".", "version"],
            &["-C.", "version", "--json"],
            &["-C", "a", "-C", "b", "status", "--json"],
            &["status", "-C", ".", "--json"],
            &["-R", ".", "status"],
            &["-R.", "status"],
            &["--repository", ".", "status"],
            &["--repository=.", "status"],
            &["--color", "never", "--no-pager", "--time", "iso", "status"],
            &["--color=always", "--time=relative", "status", "--no-pager"],
            &["config", "-C", ".", "get", "format"],
            &["-C", ".", "config", "get", "format", "--json"],
            &["config", "get", "format", "-C", "."],
            &["config", "set", "ui.color", "never"],
            &["config", "unset", "ui.color"],
            &["config", "list", "--global", "--json"],
            &["config", "path", "--local"],
            // -C / -R conflicts in all positions
            &["-C", ".", "-R", ".", "status"],
            &["status", "-C", ".", "-R", "."],
            &["-C", ".", "status", "--repository", "."],
            &["config", "-C", ".", "get", "-R", ".", "format"],
            &["-C", ".", "config", "get", "format", "--repository=."],
            // Nested groups (including unit variants and kebab-case children)
            &["op", "log", "-n", "5", "--json"],
            &["op", "show", "@", "--stat"],
            &["op", "diff", "--from", "@-"],
            &["proof", "show", "bundle.ocp", "--json"],
            &["proof", "verify", "bundle.ocp", "--json"],
            &["hosted", "status", "--json"],
            &["hosted", "disable-sync"],
            &["hosted", "enable-sync"],
            &["git", "colocate"],
            &["git", "sync"],
            &["git", "fetch", "--all"],
            &["git", "mapping", "--json"],
            &["file", "list", "--json"],
            &["file", "show", "README.md"],
            &["file", "annotate", "README.md"],
            &["file", "search", "pattern"],
            &["blame", "README.md"],
            &["tag", "list", "--json"],
            &["tag", "set", "v1"],
            &["tag", "delete", "v1"],
            &["key", "list", "--json"],
            &["key", "export"],
            &["rehearse", "inventory", "--json"],
            &["rehearse", "pairs", "--json"],
            // Agent (optional subcommand + trailing command after --)
            &["agent", "--name", "bot", "--hours", "2", "--", "true"],
            &["agent", "list", "--json"],
            &["agent", "show", "abcd", "--stat"],
            &["agent", "diff", "abcd"],
            &["agent", "policy", "--json"],
            &["agent", "close", "--all", "--json"],
            // Usage errors from cli_usage.rs
            &["status", "--no-such-flag"],
            &["undo", "--op", "a", "--run", "b"],
            &["undo", "--yes"],
            &["agent", "--hours", "x", "--", "true"],
            &["agent", "--name", "a"],
            &["log", "--ops", "-r", "main"],
            &["log", "--ops", "a.txt"],
            &["who", "-r", "main"],
            &["who", "-n", "1"],
            &["config", "get"],
        ] {
            assert_parse_matches_full_cli(args);
        }
    }

    #[test]
    fn non_fast_path_commands_build_scoped_tree_not_full_tree() {
        use clap::CommandFactory;
        let full_count = count_subcommands(&Cli::command());
        assert!(full_count >= 70, "full_count={full_count}");

        for (args, expected_subcommands) in [
            (&["ord", "-C", ".", "version"][..], 1usize),
            (&["ord", "status", "--json"], 1),
            (&["ord", "-C", ".", "status"], 1),
            (&["ord", "config", "get", "format"], 2),
            (&["ord", "-C", ".", "config", "get", "format"], 2),
            (&["ord", "hosted", "disable-sync"], 2),
            (&["ord", "git", "sync"], 2),
            (&["ord", "op", "log", "-n", "5"], 2),
        ] {
            let os = os_args(args);
            let stage_one = scan_stage_one(&os)
                .unwrap_or_else(|| panic!("expected stage_one match for {args:?}"));
            let scoped = build_scoped_command(stage_one);
            let scoped_count = count_subcommands(&scoped);
            assert_eq!(
                scoped_count, expected_subcommands,
                "expected scoped tree of {expected_subcommands} subcommands for {args:?}, got {scoped_count} (full={full_count})"
            );
        }
    }
}
