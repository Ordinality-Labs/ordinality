//! Scoped `--json` flag attachment, parse-time validation, and exhaustive
//! `supports_json` classification for `ord` commands.

use clap::error::ErrorKind;
use clap::{ArgAction, Command as ClapCommand};

use super::{command_name, Cli, Command};
use crate::commands::agent::AgentCommand;
use crate::commands::bisect::BisectCommand;
use crate::commands::branch::BranchCommand;
use crate::commands::config::ConfigCommand;
use crate::commands::file::FileCommand;
use crate::commands::git::{GitCommand, LfsCommand, SubmoduleCommand};
use crate::commands::hosted::HostedCommand;
use crate::commands::key::KeyCommand;
use crate::commands::op::OpCommand;
use crate::commands::pr::PrCommand;
use crate::commands::proof_show::ProofCommand;
use crate::commands::provenance::ProvenanceFormat;
use crate::commands::rehearse::RehearseCommand;
use crate::commands::shelve::ShelveCommand;
use crate::commands::sparse::SparseCommand;
use crate::commands::stash::StashCommand;
use crate::commands::tag::TagCommand;
use crate::commands::workspace::WorkspaceCommand;

fn json_arg() -> clap::Arg {
    clap::Arg::new("json")
        .long("json")
        .action(ArgAction::SetTrue)
        .help("Write one minified JSON envelope (`ordinality.cli.v1`) instead of human prose")
        .help_heading("Global Options")
}

fn attach_json_recursive(cmd: ClapCommand) -> ClapCommand {
    cmd.arg(json_arg()).mut_subcommands(attach_json_recursive)
}

/// Attaches `--json` to a single top-level subcommand (or its JSON-supporting
/// children) so raw-stream and interactive passthrough commands never advertise
/// or accept `--json`.
pub(super) fn apply_scoped_json_args_to_subcommand(sub: ClapCommand) -> ClapCommand {
    match sub.get_name() {
        "completions" => sub,
        "file" => sub.mut_subcommands(|child| match child.get_name() {
            "annotate" | "list" | "search" => child.arg(json_arg()),
            _ => child,
        }),
        "agent" => sub.mut_subcommands(|child| match child.get_name() {
            "list" | "show" | "diff" | "policy" | "close" => child.arg(json_arg()),
            _ => child,
        }),
        "git" => sub.mut_subcommands(|child| match child.get_name() {
            "colocate" | "sync" | "clone" | "fetch" | "pull" | "push" | "mapping"
            | "setup-signing" => child.arg(json_arg()),
            _ => child,
        }),
        "op" | "config" | "proof" | "hosted" | "pr" | "tag" | "key" | "rehearse" | "bisect"
        | "workspace" | "shelve" | "branch" | "stash" | "sparse" => attach_json_recursive(sub),
        _ => sub.arg(json_arg()),
    }
}

pub(super) fn apply_scoped_json_args(cmd: ClapCommand) -> ClapCommand {
    cmd.mut_subcommands(apply_scoped_json_args_to_subcommand)
}

fn count_nested_json_flags(matches: &clap::ArgMatches) -> usize {
    let mut count = 0usize;
    let mut current = matches.subcommand().map(|(_, m)| m);
    while let Some(sub) = current {
        if sub.try_get_one::<bool>("json").ok().flatten().copied() == Some(true) {
            count = count.saturating_add(1);
        }
        current = sub.subcommand().map(|(_, m)| m);
    }
    count
}

fn leaf_arg_explicit(matches: &clap::ArgMatches, arg_id: &str) -> bool {
    let mut current = matches;
    while let Some((_, sub)) = current.subcommand() {
        current = sub;
    }
    current.value_source(arg_id) == Some(clap::parser::ValueSource::CommandLine)
}

/// Reconciles `--json` from root and nested `ArgMatches`, rejecting duplicate
/// flags, root-vs-subcommand conflicts, and `--json` on unsupported commands at
/// argument parse time (exit code 2).
pub(super) fn finalize_cli_from_matches(
    cmd: &mut ClapCommand,
    matches: &clap::ArgMatches,
    mut cli: Cli,
) -> Result<Cli, clap::Error> {
    let root_json = cli.global.json;
    let nested_count = count_nested_json_flags(matches);
    let total_json = usize::from(root_json).saturating_add(nested_count);
    if total_json > 1 {
        return Err(cmd.error(
            ErrorKind::ArgumentConflict,
            "the argument '--json' cannot be used multiple times",
        ));
    }
    cli.global.json = total_json == 1;
    if root_json {
        let conflicting_arg: Option<(&str, &str)> = match &cli.command {
            Command::Provenance(_)
            | Command::Evolog(_)
            | Command::Rehearse(RehearseCommand::Pairs(_)) => Some(("format", "--format <FORMAT>")),
            Command::Diff(_) | Command::Resolve(_) => Some(("tool", "--tool <TOOL>")),
            Command::Log(_) => {
                if leaf_arg_explicit(matches, "graph_style") {
                    Some(("graph_style", "--graph-style <STYLE>"))
                } else if leaf_arg_explicit(matches, "template") {
                    Some(("template", "--template <TEMPLATE>"))
                } else {
                    None
                }
            }
            _ => None,
        };
        if let Some((arg_id, display)) = conflicting_arg
            && leaf_arg_explicit(matches, arg_id)
        {
            return Err(cmd.error(
                ErrorKind::ArgumentConflict,
                format!("the argument '--json' cannot be used with '{display}'"),
            ));
        }
    }
    if cli.global.json && !supports_json(&cli.command) {
        return Err(cmd.error(
            ErrorKind::UnknownArgument,
            format!(
                "unexpected argument '--json' found: 'ord {}' does not support '--json'",
                command_name(&cli.command)
            ),
        ));
    }
    Ok(cli)
}

pub(super) fn is_json_mode(cli: &Cli) -> bool {
    cli.global.json
        || matches!(
            &cli.command,
            Command::Provenance(args) if args.format == ProvenanceFormat::Json
        )
}

pub(super) fn json_command(cli: &Cli) -> Option<&'static str> {
    is_json_mode(cli).then(|| command_name(&cli.command))
}

pub(super) fn supports_json(command: &Command) -> bool {
    match command {
        Command::Init(_)
        | Command::Clone(_)
        | Command::Pull(_)
        | Command::Status(_)
        | Command::Diff(_)
        | Command::Show(_)
        | Command::RangeDiff(_)
        | Command::Save(_)
        | Command::Switch(_)
        | Command::Describe(_)
        | Command::Squash(_)
        | Command::Absorb(_)
        | Command::Split(_)
        | Command::Abandon(_)
        | Command::Rebase(_)
        | Command::Merge(_)
        | Command::CherryPick(_)
        | Command::Duplicate(_)
        | Command::Resolve(_)
        | Command::Restore(_)
        | Command::Apply(_)
        | Command::Undo(_)
        | Command::Redo(_)
        | Command::Log(_)
        | Command::Evolog(_)
        | Command::Who(_)
        | Command::Verify(_)
        | Command::Provenance(_)
        | Command::Gc(_)
        | Command::Doctor(_)
        | Command::Version(_)
        | Command::Blame(_)
        | Command::Bugreport(_) => true,
        Command::Completions(_) => false,
        Command::Branch(args) => match &args.subcommand {
            None
            | Some(
                BranchCommand::List(_)
                | BranchCommand::Create(_)
                | BranchCommand::Set(_)
                | BranchCommand::Delete(_),
            ) => true,
        },
        Command::Stash(args) => match &args.subcommand {
            None
            | Some(
                StashCommand::List(_)
                | StashCommand::Show(_)
                | StashCommand::Push(_)
                | StashCommand::Apply(_)
                | StashCommand::Pop(_)
                | StashCommand::Drop(_)
                | StashCommand::Clear(_),
            ) => true,
        },
        Command::Shelve(cmd) => match cmd {
            ShelveCommand::Push(_)
            | ShelveCommand::List(_)
            | ShelveCommand::Show(_)
            | ShelveCommand::Apply(_)
            | ShelveCommand::Pop(_)
            | ShelveCommand::Drop(_) => true,
        },
        Command::Op(cmd) => match cmd {
            OpCommand::Log(_) | OpCommand::Show(_) | OpCommand::Diff(_) | OpCommand::Restore(_) => {
                true
            }
        },
        Command::Config(cmd) => match cmd {
            ConfigCommand::List(_)
            | ConfigCommand::Get(_)
            | ConfigCommand::Set(_)
            | ConfigCommand::Unset(_)
            | ConfigCommand::Path(_) => true,
        },
        Command::Proof(cmd) => match cmd {
            ProofCommand::Create(_)
            | ProofCommand::Warrant(_)
            | ProofCommand::Verify(_)
            | ProofCommand::Protect(_)
            | ProofCommand::Show(_) => true,
        },
        Command::Agent(args) => match &args.subcommand {
            None => false,
            Some(
                AgentCommand::List(_)
                | AgentCommand::Show(_)
                | AgentCommand::Diff(_)
                | AgentCommand::Policy(_)
                | AgentCommand::Close(_),
            ) => true,
        },
        Command::Hosted(cmd) => match &**cmd {
            HostedCommand::Preview(_)
            | HostedCommand::Enroll(_)
            | HostedCommand::Unenroll(_)
            | HostedCommand::Status(_)
            | HostedCommand::TrustPublisher(_)
            | HostedCommand::PolicyImport(_)
            | HostedCommand::DisableSync
            | HostedCommand::EnableSync => true,
            #[cfg(feature = "hosted-client")]
            HostedCommand::Login(_)
            | HostedCommand::PolicyPull(_)
            | HostedCommand::ProofPush(_)
            | HostedCommand::SyncStatus(_) => true,
        },
        Command::Git(cmd) => match cmd {
            GitCommand::Colocate(_)
            | GitCommand::Sync(_)
            | GitCommand::Clone(_)
            | GitCommand::Fetch(_)
            | GitCommand::Pull(_)
            | GitCommand::Push(_)
            | GitCommand::Mapping(_)
            | GitCommand::SetupSigning(_) => true,
            GitCommand::Lfs(lfs) => match &lfs.command {
                LfsCommand::Pull(_)
                | LfsCommand::Fetch(_)
                | LfsCommand::Push(_)
                | LfsCommand::Checkout(_)
                | LfsCommand::Status(_) => false,
            },
            GitCommand::Submodule(sub) => match &sub.command {
                SubmoduleCommand::Init(_)
                | SubmoduleCommand::Update(_)
                | SubmoduleCommand::Sync(_)
                | SubmoduleCommand::Status(_)
                | SubmoduleCommand::Add(_) => false,
            },
        },
        Command::Sparse(cmd) => match cmd {
            SparseCommand::Init(_)
            | SparseCommand::Set(_)
            | SparseCommand::Add(_)
            | SparseCommand::List(_)
            | SparseCommand::Disable(_) => true,
        },
        Command::Pr(cmd) => match cmd {
            PrCommand::Check(_)
            | PrCommand::List(_)
            | PrCommand::View(_)
            | PrCommand::Create(_)
            | PrCommand::Sync(_)
            | PrCommand::Checkout(_)
            | PrCommand::Checks(_)
            | PrCommand::Edit(_)
            | PrCommand::Close(_)
            | PrCommand::Reopen(_)
            | PrCommand::Ready(_)
            | PrCommand::Diff(_)
            | PrCommand::Status(_)
            | PrCommand::Review(_)
            | PrCommand::Merge(_) => true,
        },
        Command::File(cmd) => match cmd {
            FileCommand::Annotate(_) | FileCommand::List(_) | FileCommand::Search(_) => true,
            FileCommand::Show(_) => false,
        },
        Command::Tag(cmd) => match cmd {
            TagCommand::List(_) | TagCommand::Set(_) | TagCommand::Delete(_) => true,
        },
        Command::Key(cmd) => match cmd {
            KeyCommand::Export(_)
            | KeyCommand::ExportManifest(_)
            | KeyCommand::Import(_)
            | KeyCommand::Rotate(_)
            | KeyCommand::Revoke(_)
            | KeyCommand::List(_)
            | KeyCommand::Label(_)
            | KeyCommand::Trust(_)
            | KeyCommand::Untrust(_) => true,
        },
        Command::Rehearse(cmd) => match cmd {
            RehearseCommand::Inventory(_)
            | RehearseCommand::Pairs(_)
            | RehearseCommand::Plan(_)
            | RehearseCommand::Package(_)
            | RehearseCommand::Pr(_) => true,
        },
        Command::Bisect(cmd) => match cmd {
            BisectCommand::Start(_)
            | BisectCommand::Good(_)
            | BisectCommand::Bad(_)
            | BisectCommand::Skip(_)
            | BisectCommand::Run(_)
            | BisectCommand::Status(_)
            | BisectCommand::Reset(_) => true,
        },
        Command::Workspace(cmd) => match cmd {
            WorkspaceCommand::Add(_)
            | WorkspaceCommand::List(_)
            | WorkspaceCommand::Forget(_)
            | WorkspaceCommand::UpdateStale(_) => true,
        },
    }
}
