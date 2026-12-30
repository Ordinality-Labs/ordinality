//! Command label and JSON-mode metadata helpers for top-level CLI dispatch.

use crate::commands::file::FileCommand;
use crate::commands::git::GitCommand;
use crate::commands::hosted::HostedCommand;
use crate::commands::key::KeyCommand;
use crate::commands::proof_show::ProofCommand;

use super::Command;

pub(super) fn supports_json(command: &Command) -> bool {
    match command {
        Command::Split(args) => !args.patch,
        Command::File(FileCommand::Show(_)) | Command::Completions(_) => false,
        Command::Agent(args) if args.subcommand.is_none() => false,
        Command::Git(GitCommand::Lfs(_) | GitCommand::Submodule(_)) => false,
        Command::Proof(ProofCommand::Protect(_)) => false,
        Command::Hosted(cmd) => match &**cmd {
            HostedCommand::Preview(_)
            | HostedCommand::Status(_)
            | HostedCommand::PolicyImport(_) => true,
            #[cfg(feature = "hosted-client")]
            HostedCommand::Login(_)
            | HostedCommand::PolicyPull(_)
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
        Command::Bundle(_) => "bundle",
        Command::Version(_) => "version",
        Command::Agent(_) => "agent",
        Command::Hosted(_) => "hosted",
        Command::Git(_) => "git",
        Command::Sparse(_) => "sparse",
        Command::Pr(_) => "pr",
        Command::File(_) => "file",
        Command::Blame(_) => "blame",
        Command::Branch(_) => "branch",
        Command::Switch(_) => "switch",
        Command::Edit(_) => "edit",
        Command::Next(_) => "next",
        Command::Prev(_) => "prev",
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
