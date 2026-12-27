//! Command name, label, and JSON-mode metadata helpers for top-level CLI dispatch.

use crate::commands::agent::AgentCommand;
use crate::commands::bisect::BisectCommand;
use crate::commands::branch::BranchCommand;
use crate::commands::config::ConfigCommand;
use crate::commands::file::FileCommand;
use crate::commands::git::GitCommand;
use crate::commands::hosted::HostedCommand;
use crate::commands::key::KeyCommand;
use crate::commands::op::OpCommand;
use crate::commands::pr::PrCommand;
use crate::commands::proof_show::ProofCommand;
use crate::commands::rehearse::RehearseCommand;
use crate::commands::shelve::ShelveCommand;
use crate::commands::stash::StashCommand;
use crate::commands::tag::TagCommand;
use crate::commands::workspace::WorkspaceCommand;

use super::Command;

pub(super) fn command_name(command: &Command) -> &'static str {
    match command {
        Command::Init(_) => "init",
        Command::Clone(_) => "clone",
        Command::Pull(_) => "pull",
        Command::Status(_) => "status",
        Command::Diff(_) => "diff",
        Command::Show(_) => "show",
        Command::RangeDiff(_) => "range-diff",
        Command::Save(_) => "save",
        Command::Describe(_) => "describe",
        Command::Squash(_) => "squash",
        Command::Absorb(_) => "absorb",
        Command::Split(_) => "split",
        Command::Abandon(_) => "abandon",
        Command::Rebase(_) => "rebase",
        Command::Merge(_) => "merge",
        Command::Duplicate(_) => "duplicate",
        Command::CherryPick(_) => "cherry-pick",
        Command::Resolve(_) => "resolve",
        Command::Restore(_) => "restore",
        Command::Shelve(cmd) => match cmd {
            ShelveCommand::Push(_) => "shelve push",
            ShelveCommand::List(_) => "shelve list",
            ShelveCommand::Show(_) => "shelve show",
            ShelveCommand::Apply(_) => "shelve apply",
            ShelveCommand::Pop(_) => "shelve pop",
            ShelveCommand::Drop(_) => "shelve drop",
        },
        Command::Apply(_) => "apply",
        Command::Undo(_) => "undo",
        Command::Redo(_) => "redo",
        Command::Log(_) => "log",
        Command::Evolog(_) => "evolog",
        Command::Op(cmd) => match cmd {
            OpCommand::Log(_) => "op log",
            OpCommand::Show(_) => "op show",
            OpCommand::Diff(_) => "op diff",
            OpCommand::Restore(_) => "op restore",
        },
        Command::Who(_) => "who",
        Command::Verify(_) => "verify",
        Command::Provenance(_) => "provenance",
        Command::Gc(_) => "gc",
        Command::Doctor(_) => "doctor",
        Command::Config(cmd) => match cmd {
            ConfigCommand::List(_) => "config list",
            ConfigCommand::Get(_) => "config get",
            ConfigCommand::Set(_) => "config set",
            ConfigCommand::Unset(_) => "config unset",
            ConfigCommand::Path(_) => "config path",
        },
        Command::Proof(cmd) => match cmd {
            ProofCommand::Create(_) => "proof create",
            ProofCommand::Warrant(_) => "proof warrant",
            ProofCommand::Verify(_) => "proof verify",
            ProofCommand::Protect(_) => "proof protect",
            ProofCommand::Show(_) => "proof show",
        },
        Command::Version(_) => "version",
        Command::Agent(args) => match &args.subcommand {
            Some(AgentCommand::List(_)) => "agent list",
            Some(AgentCommand::Show(_)) => "agent show",
            Some(AgentCommand::Diff(_)) => "agent diff",
            Some(AgentCommand::Policy(_)) => "agent policy",
            Some(AgentCommand::Close(_)) => "agent close",
            None => "agent",
        },
        Command::Hosted(cmd) => match &**cmd {
            HostedCommand::Preview(_) => "hosted preview",
            HostedCommand::Enroll(_) => "hosted enroll",
            HostedCommand::Unenroll(_) => "hosted unenroll",
            HostedCommand::Status(_) => "hosted status",
            HostedCommand::TrustPublisher(_) => "hosted trust-publisher",
            HostedCommand::PolicyImport(_) => "hosted policy-import",
            HostedCommand::DisableSync => "hosted disable-sync",
            HostedCommand::EnableSync => "hosted enable-sync",
            #[cfg(feature = "hosted-client")]
            HostedCommand::PolicyPull(_) => "hosted policy-pull",
            #[cfg(feature = "hosted-client")]
            HostedCommand::ProofPush(_) => "hosted proof-push",
            #[cfg(feature = "hosted-client")]
            HostedCommand::SyncStatus(_) => "hosted sync-status",
        },
        Command::Git(cmd) => match cmd {
            GitCommand::Colocate(_) => "git colocate",
            GitCommand::Sync(_) => "git sync",
            GitCommand::Clone(_) => "git clone",
            GitCommand::Fetch(_) => "git fetch",
            GitCommand::Pull(_) => "git pull",
            GitCommand::Push(_) => "git push",
            GitCommand::Lfs(_) => "git lfs",
            GitCommand::Submodule(_) => "git submodule",
            GitCommand::Mapping(_) => "git mapping",
        },
        Command::Pr(cmd) => match cmd {
            PrCommand::Check(_) => "pr check",
            PrCommand::List(_) => "pr list",
            PrCommand::View(_) => "pr view",
            PrCommand::Create(_) => "pr create",
            PrCommand::Sync(_) => "pr sync",
            PrCommand::Checkout(_) => "pr checkout",
            PrCommand::Checks(_) => "pr checks",
            PrCommand::Edit(_) => "pr edit",
            PrCommand::Close(_) => "pr close",
            PrCommand::Reopen(_) => "pr reopen",
            PrCommand::Ready(_) => "pr ready",
            PrCommand::Diff(_) => "pr diff",
            PrCommand::Status(_) => "pr status",
            PrCommand::Review(_) => "pr review",
            PrCommand::Merge(_) => "pr merge",
        },
        Command::File(cmd) => match cmd {
            FileCommand::Annotate(_) => "file annotate",
            FileCommand::Show(_) => "file show",
            FileCommand::List(_) => "file list",
            FileCommand::Search(_) => "file search",
        },
        Command::Blame(_) => "file annotate",
        Command::Branch(args) => match &args.subcommand {
            None | Some(BranchCommand::List(_)) => "branch list",
            Some(BranchCommand::Create(_)) => "branch create",
            Some(BranchCommand::Set(_)) => "branch set",
            Some(BranchCommand::Delete(_)) => "branch delete",
        },
        Command::Switch(_) => "switch",
        Command::Stash(args) => match &args.subcommand {
            None | Some(StashCommand::List(_)) => "stash list",
            Some(StashCommand::Push(_)) => "stash push",
            Some(StashCommand::Pop(_)) => "stash pop",
            Some(StashCommand::Show(_)) => "stash show",
            Some(StashCommand::Drop(_)) => "stash drop",
        },
        Command::Tag(cmd) => match cmd {
            TagCommand::List(_) => "tag list",
            TagCommand::Set(_) => "tag set",
            TagCommand::Delete(_) => "tag delete",
        },
        Command::Key(cmd) => match cmd {
            KeyCommand::Export(_) => "key export",
            KeyCommand::ExportManifest(_) => "key export-manifest",
            KeyCommand::Import(_) => "key import",
            KeyCommand::Rotate(_) => "key rotate",
            KeyCommand::Revoke(_) => "key revoke",
            KeyCommand::List(_) => "key list",
            KeyCommand::Label(_) => "key label",
            KeyCommand::Trust(_) => "key trust",
            KeyCommand::Untrust(_) => "key untrust",
        },
        Command::Rehearse(cmd) => match cmd {
            RehearseCommand::Inventory(_) => "rehearse inventory",
            RehearseCommand::Pairs(_) => "rehearse pairs",
            RehearseCommand::Plan(_) => "rehearse plan",
            RehearseCommand::Package(_) => "rehearse package",
            RehearseCommand::Pr(_) => "rehearse pr",
        },
        Command::Bisect(cmd) => match cmd {
            BisectCommand::Start(_) => "bisect start",
            BisectCommand::Good(_) => "bisect good",
            BisectCommand::Bad(_) => "bisect bad",
            BisectCommand::Skip(_) => "bisect skip",
            BisectCommand::Run(_) => "bisect run",
            BisectCommand::Status(_) => "bisect status",
            BisectCommand::Reset(_) => "bisect reset",
        },
        Command::Workspace(cmd) => match cmd {
            WorkspaceCommand::Add(_) => "workspace add",
            WorkspaceCommand::List(_) => "workspace list",
            WorkspaceCommand::Forget(_) => "workspace forget",
            WorkspaceCommand::UpdateStale(_) => "workspace update-stale",
        },
        Command::Completions(_) => "completions",
        Command::Bugreport(_) => "bugreport",
    }
}

pub(super) fn supports_json(command: &Command) -> bool {
    match command {
        Command::Describe(_) | Command::Squash(_) | Command::Split(_) | Command::Abandon(_) => {
            false
        }
        Command::File(FileCommand::Show(_)) | Command::Completions(_) => false,
        Command::Agent(args) if args.subcommand.is_none() => false,
        Command::Op(OpCommand::Restore(_)) => false,
        Command::Git(GitCommand::Lfs(_) | GitCommand::Submodule(_)) => false,
        Command::Stash(args) => matches!(
            args.subcommand,
            None | Some(StashCommand::List(_) | StashCommand::Show(_))
        ),
        Command::Proof(ProofCommand::Protect(_)) => false,
        Command::Hosted(cmd) => match &**cmd {
            HostedCommand::Preview(_)
            | HostedCommand::Status(_)
            | HostedCommand::PolicyImport(_) => true,
            #[cfg(feature = "hosted-client")]
            HostedCommand::PolicyPull(_)
            | HostedCommand::ProofPush(_)
            | HostedCommand::SyncStatus(_) => true,
            HostedCommand::Enroll(_)
            | HostedCommand::Unenroll(_)
            | HostedCommand::TrustPublisher(_)
            | HostedCommand::DisableSync
            | HostedCommand::EnableSync => false,
        },
        Command::Tag(_) => true,
        Command::Key(cmd) => matches!(cmd, KeyCommand::List(_)),
        _ => true,
    }
}

pub(super) fn command_label(command: &Command) -> &'static str {
    match command {
        Command::Init(_) => "init",
        Command::Clone(_) => "clone",
        Command::Pull(_) => "pull",
        Command::Status(_) => "status",
        Command::Diff(_) => "diff",
        Command::Show(_) => "show",
        Command::RangeDiff(_) => "range-diff",
        Command::Save(_) => "save",
        Command::Describe(_) => "describe",
        Command::Squash(_) => "squash",
        Command::Absorb(_) => "absorb",
        Command::Split(_) => "split",
        Command::Abandon(_) => "abandon",
        Command::Rebase(_) => "rebase",
        Command::Merge(_) => "merge",
        Command::Duplicate(_) => "duplicate",
        Command::CherryPick(_) => "cherry-pick",
        Command::Resolve(_) => "resolve",
        Command::Restore(_) => "restore",
        Command::Apply(_) => "apply",
        Command::Undo(_) => "undo",
        Command::Redo(_) => "redo",
        Command::Log(_) => "log",
        Command::Evolog(_) => "evolog",
        Command::Op(_) => "op",
        Command::Who(_) => "who",
        Command::Verify(_) => "verify",
        Command::Provenance(_) => "provenance",
        Command::Gc(_) => "gc",
        Command::Config(_) => "config",
        Command::Proof(_) => "proof",
        Command::Version(_) => "version",
        Command::Agent(_) => "agent",
        Command::Hosted(_) => "hosted",
        Command::Git(_) => "git",
        Command::Pr(_) => "pr",
        Command::File(_) => "file",
        Command::Blame(_) => "blame",
        Command::Branch(_) => "branch",
        Command::Switch(_) => "switch",
        Command::Stash(_) => "stash",
        Command::Tag(_) => "tag",
        Command::Key(_) => "key",
        Command::Rehearse(_) => "rehearse",
        Command::Bisect(_) => "bisect",
        Command::Workspace(_) => "workspace",
        Command::Shelve(_) => "shelve",
        Command::Doctor(_) => "doctor",
        Command::Completions(_) => "completions",
        Command::Bugreport(_) => "bugreport",
    }
}
