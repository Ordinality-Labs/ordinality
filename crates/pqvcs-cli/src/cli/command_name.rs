//! Canonical command names for `ord` top-level and nested subcommands.

use crate::commands::agent::AgentCommand;
use crate::commands::bisect::BisectCommand;
use crate::commands::branch::BranchCommand;
use crate::commands::bundle::BundleCommand;
use crate::commands::config::ConfigCommand;
use crate::commands::file::FileCommand;
use crate::commands::git::{GitCommand, RemoteCommand};
use crate::commands::hosted::HostedCommand;
use crate::commands::key::KeyCommand;
use crate::commands::op::OpCommand;
use crate::commands::pr::PrCommand;
use crate::commands::proof_show::ProofCommand;
use crate::commands::rehearse::RehearseCommand;
use crate::commands::shelve::ShelveCommand;
use crate::commands::sparse::SparseCommand;
use crate::commands::stash::StashCommand;
use crate::commands::tag::TagCommand;
use crate::commands::workspace::WorkspaceCommand;

use super::Command;

pub(super) fn command_name(command: &Command) -> &'static str {
    match command {
        Command::Init(_) => "init",
        Command::Clone(_) => "clone",
        Command::Fetch(_) => "fetch",
        Command::Pull(_) => "pull",
        Command::Push(_) => "push",
        Command::Status(_) => "status",
        Command::Context(_) => "context",
        Command::Diff(_) => "diff",
        Command::Show(_) => "show",
        Command::RangeDiff(_) => "range-diff",
        Command::Save(_) => "save",
        Command::Describe(_) => "describe",
        Command::Squash(_) => "squash",
        Command::Absorb(_) => "absorb",
        Command::Fix(_) => "fix",
        Command::Split(_) => "split",
        Command::Abandon(_) => "abandon",
        Command::Rebase(_) => "rebase",
        Command::Merge(_) => "merge",
        Command::Duplicate(_) => "duplicate",
        Command::CherryPick(_) => "cherry-pick",
        Command::Revert(_) => "revert",
        Command::Resolve(_) => "resolve",
        Command::Restore(_) => "restore",
        Command::Clean(_) => "clean",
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
            OpCommand::Abandon(_) => "op abandon",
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
        Command::Bundle(cmd) => match cmd {
            BundleCommand::Create(_) => "bundle create",
            BundleCommand::Verify(_) => "bundle verify",
            BundleCommand::ListRefs(_) => "bundle list-refs",
            BundleCommand::Import(_) => "bundle import",
        },
        Command::Version(_) => "version",
        Command::Agent(args) => match &args.subcommand {
            Some(AgentCommand::List(_)) => "agent list",
            Some(AgentCommand::Show(_)) => "agent show",
            Some(AgentCommand::Diff(_)) => "agent diff",
            Some(AgentCommand::Policy(_)) => "agent policy",
            Some(AgentCommand::Close(_)) => "agent close",
            Some(AgentCommand::Watch(_)) => "agent watch",
            Some(AgentCommand::Review(_)) => "agent review",
            Some(AgentCommand::Checkpoint(cp)) => match &cp.subcommand {
                Some(pqvcs_cli_agent::commands::agent::AgentCheckpointCommand::List(_)) => {
                    "agent checkpoint list"
                }
                Some(pqvcs_cli_agent::commands::agent::AgentCheckpointCommand::Show(_)) => {
                    "agent checkpoint show"
                }
                Some(pqvcs_cli_agent::commands::agent::AgentCheckpointCommand::Diff(_)) => {
                    "agent checkpoint diff"
                }
                None => "agent checkpoint",
            },
            Some(AgentCommand::Rollback(_)) => "agent rollback",
            Some(AgentCommand::Compare(_)) => "agent compare",
            Some(AgentCommand::Promote(_)) => "agent promote",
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
            HostedCommand::Logout(_) => "hosted logout",
            #[cfg(feature = "hosted-client")]
            HostedCommand::Login(_) => "hosted login",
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
            GitCommand::Remote(args) => match &args.command {
                None => "git remote",
                Some(RemoteCommand::List(_)) => "git remote list",
                Some(RemoteCommand::Add(_)) => "git remote add",
                Some(RemoteCommand::Remove(_)) => "git remote remove",
                Some(RemoteCommand::Rename(_)) => "git remote rename",
                Some(RemoteCommand::SetUrl(_)) => "git remote set-url",
                Some(RemoteCommand::Show(_)) => "git remote show",
            },
            GitCommand::Lfs(_) => "git lfs",
            GitCommand::Submodule(_) => "git submodule",
            GitCommand::Sparse(args) => match &args.command {
                SparseCommand::Init(_) => "git sparse init",
                SparseCommand::Set(_) => "git sparse set",
                SparseCommand::Add(_) => "git sparse add",
                SparseCommand::List(_) => "git sparse list",
                SparseCommand::Disable(_) => "git sparse disable",
            },
            GitCommand::Mapping(_) => "git mapping",
            GitCommand::SetupSigning(_) => "git setup-signing",
        },
        Command::Sparse(cmd) => match cmd {
            SparseCommand::Init(_) => "sparse init",
            SparseCommand::Set(_) => "sparse set",
            SparseCommand::Add(_) => "sparse add",
            SparseCommand::List(_) => "sparse list",
            SparseCommand::Disable(_) => "sparse disable",
        },
        Command::Pr(cmd) => match cmd {
            PrCommand::Check(_) => "pr check",
            PrCommand::List(_) => "pr list",
            PrCommand::View(_) => "pr view",
            PrCommand::Comments(_) => "pr comments",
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
            PrCommand::Reply(_) => "pr reply",
            PrCommand::ResolveThread(_) => "pr resolve-thread",
            PrCommand::Merge(_) => "pr merge",
        },
        Command::File(cmd) => match cmd {
            FileCommand::Annotate(_) => "file annotate",
            FileCommand::Show(_) => "file show",
            FileCommand::List(_) => "file list",
            FileCommand::Search(_) => "file search",
            FileCommand::Untrack(_) => "file untrack",
            FileCommand::Track(_) => "file track",
            FileCommand::CheckIgnore(_) => "file check-ignore",
        },
        Command::Blame(_) => "file annotate",
        Command::Archive(_) => "archive",
        Command::Branch(args) => match &args.subcommand {
            None | Some(BranchCommand::List(_)) => "branch list",
            Some(BranchCommand::Create(_)) => "branch create",
            Some(BranchCommand::Set(_)) => "branch set",
            Some(BranchCommand::Rename(_)) => "branch rename",
            Some(BranchCommand::Track(_)) => "branch track",
            Some(BranchCommand::Untrack(_)) => "branch untrack",
            Some(BranchCommand::Delete(_)) => "branch delete",
        },
        Command::Switch(_) => "switch",
        Command::Edit(_) => "edit",
        Command::Next(_) => "next",
        Command::Prev(_) => "prev",
        Command::Stash(args) => match &args.subcommand {
            None | Some(StashCommand::List(_)) => "stash list",
            Some(StashCommand::Push(_)) => "stash push",
            Some(StashCommand::Show(_)) => "stash show",
            Some(StashCommand::Apply(_)) => "stash apply",
            Some(StashCommand::Pop(_)) => "stash pop",
            Some(StashCommand::Drop(_)) => "stash drop",
            Some(StashCommand::Clear(_)) => "stash clear",
        },
        Command::Tag(cmd) => match cmd {
            TagCommand::List(_) => "tag list",
            TagCommand::Describe(_) => "tag describe",
            TagCommand::Set(_) => "tag set",
            TagCommand::Show { .. } => "tag show",
            TagCommand::Verify { .. } => "tag verify",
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
            KeyCommand::Backup(_) => "key backup",
            KeyCommand::Restore(_) => "key restore",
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
            WorkspaceCommand::Root(_) => "workspace root",
            WorkspaceCommand::Resolve(_) => "workspace resolve",
            WorkspaceCommand::Rename(_) => "workspace rename",
            WorkspaceCommand::Remove(_) => "workspace remove",
            WorkspaceCommand::Forget(_) => "workspace forget",
            WorkspaceCommand::Prune(_) => "workspace prune",
            WorkspaceCommand::UpdateStale(_) => "workspace update-stale",
        },
        Command::Completions(_) => "completions",
        Command::Bugreport(_) => "bugreport",
    }
}
