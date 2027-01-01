//! Extraction of parsed `clap::ArgMatches` into [`Command`] for [`NestedChild`].

use clap::FromArgMatches;

use super::NestedChild;
use crate::cli::Command;
use crate::commands::bisect::{
    BisectCommand, BisectMarkArgs, BisectResetArgs, BisectRunArgs, BisectSkipArgs, BisectStartArgs,
    BisectStatusArgs,
};
use crate::commands::branch::{
    BranchArgs, BranchCommand, BranchCreateArgs, BranchDeleteArgs, BranchListArgs,
    BranchRenameArgs, BranchSetArgs, BranchTrackArgs, BranchUntrackArgs,
};
use crate::commands::bundle::{
    BundleCommand, BundleCreateArgs, BundleImportArgs, BundleListRefsArgs, BundleVerifyArgs,
};
use crate::commands::config::{
    ConfigCommand, ConfigGetArgs, ConfigListArgs, ConfigPathArgs, ConfigSetArgs, ConfigUnsetArgs,
};
use crate::commands::file::{
    FileAnnotateArgs, FileCheckIgnoreArgs, FileCommand, FileListArgs, FileSearchArgs, FileShowArgs,
    FileTrackArgs, FileUntrackArgs,
};
use crate::commands::git::{
    CloneArgs, ColocateArgs, FetchArgs, GitCommand, LfsArgs, MappingArgs, PullArgs, PushArgs,
    RemoteArgs, SparseArgs as GitSparseArgs, SubmoduleArgs, SyncArgs,
};
use crate::commands::hosted::{
    EnrollArgs, HostedCommand, LogoutArgs, PolicyImportArgs, PreviewArgs,
    StatusArgs as HostedStatusArgs, TrustPublisherArgs, UnenrollArgs,
};
use crate::commands::op::{
    OpAbandonArgs, OpCommand, OpDiffArgs, OpLogArgs, OpRestoreArgs, OpShowArgs,
};
use crate::commands::proof_create::{ProofCreateArgs, ProofWarrantArgs};
use crate::commands::proof_protect::ProofProtectArgs;
use crate::commands::proof_show::{ProofCommand, ShowArgs as ProofShowArgs};
use crate::commands::proof_verify::ProofVerifyArgs;
use crate::commands::rehearse::{
    InventoryArgs, PackageArgs, PairsArgs, PlanArgs, PrArgs, RehearseCommand,
};
use crate::commands::shelve::{
    ShelveApplyArgs, ShelveCommand, ShelveDropArgs, ShelveListArgs, ShelvePopArgs, ShelvePushArgs,
    ShelveShowArgs,
};
use crate::commands::tag::{TagCommand, TagDeleteArgs, TagDescribeArgs, TagListArgs, TagSetArgs};
use crate::commands::workspace::{
    WorkspaceAddArgs, WorkspaceCommand, WorkspaceForgetArgs, WorkspaceListArgs, WorkspacePruneArgs,
    WorkspaceRemoveArgs, WorkspaceRenameArgs, WorkspaceResolveArgs, WorkspaceRootArgs,
    WorkspaceUpdateStaleArgs,
};
use pqvcs_cli_agent::commands::agent::{
    AgentArgs, AgentCheckpointArgs, AgentCloseArgs, AgentCommand, AgentCompareArgs, AgentDiffArgs,
    AgentListArgs, AgentPolicyArgs, AgentPromoteArgs, AgentReviewArgs, AgentRollbackArgs,
    AgentShowArgs, AgentWatchArgs,
};
#[cfg(feature = "hosted-client")]
use pqvcs_cli_hosted::hosted::{LoginArgs, PolicyPullArgs, ProofPushArgs, SyncStatusArgs};
use pqvcs_cli_inspect::commands::key::{
    KeyBackupArgs, KeyCommand, KeyExportArgs, KeyExportManifestArgs, KeyImportArgs, KeyLabelArgs,
    KeyListArgs, KeyRestoreArgs, KeyRevokeArgs, KeyRotateArgs, KeyTrustArgs, KeyUntrustArgs,
};
use pqvcs_cli_mutate::commands::git::SetupSigningArgs;
use pqvcs_cli_mutate::commands::sparse::{
    SparseAddArgs, SparseCommand, SparseDisableArgs, SparseInitArgs, SparseListArgs, SparseSetArgs,
};
use pqvcs_cli_mutate::commands::stash::{
    StashApplyArgs, StashArgs, StashClearArgs, StashCommand, StashDropArgs, StashListArgs,
    StashPopArgs, StashPushArgs, StashShowArgs,
};
use pqvcs_cli_rehearse::commands::pr::{
    PrCheckArgs, PrCheckoutArgs, PrChecksArgs, PrCloseArgs, PrCommand, PrCommentsArgs,
    PrCreateArgs, PrDiffArgs, PrEditArgs, PrListArgs, PrMergeArgs, PrReadyArgs, PrReopenArgs,
    PrReplyArgs, PrResolveThreadArgs, PrReviewArgs, PrStatusArgs, PrSyncArgs, PrViewArgs,
};

impl NestedChild {
    pub(super) fn extract(self, matches: &clap::ArgMatches) -> Result<Command, clap::Error> {
        Ok(match self {
            Self::OpLog => Command::Op(OpCommand::Log(OpLogArgs::from_arg_matches(matches)?)),
            Self::OpShow => Command::Op(OpCommand::Show(OpShowArgs::from_arg_matches(matches)?)),
            Self::OpDiff => Command::Op(OpCommand::Diff(OpDiffArgs::from_arg_matches(matches)?)),
            Self::OpRestore => Command::Op(OpCommand::Restore(OpRestoreArgs::from_arg_matches(
                matches,
            )?)),
            Self::OpAbandon => Command::Op(OpCommand::Abandon(OpAbandonArgs::from_arg_matches(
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
            Self::BundleCreate => Command::Bundle(BundleCommand::Create(
                BundleCreateArgs::from_arg_matches(matches)?,
            )),
            Self::BundleVerify => Command::Bundle(BundleCommand::Verify(
                BundleVerifyArgs::from_arg_matches(matches)?,
            )),
            Self::BundleListRefs => Command::Bundle(BundleCommand::ListRefs(
                BundleListRefsArgs::from_arg_matches(matches)?,
            )),
            Self::BundleImport => Command::Bundle(BundleCommand::Import(
                BundleImportArgs::from_arg_matches(matches)?,
            )),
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
            Self::HostedLogout => Command::Hosted(Box::new(HostedCommand::Logout(
                LogoutArgs::from_arg_matches(matches)?,
            ))),
            #[cfg(feature = "hosted-client")]
            Self::HostedLogin => Command::Hosted(Box::new(HostedCommand::Login(
                LoginArgs::from_arg_matches(matches)?,
            ))),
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
            Self::GitClone => {
                Command::Git(GitCommand::Clone(CloneArgs::from_arg_matches(matches)?))
            }
            Self::GitFetch => {
                Command::Git(GitCommand::Fetch(FetchArgs::from_arg_matches(matches)?))
            }
            Self::GitPull => Command::Git(GitCommand::Pull(PullArgs::from_arg_matches(matches)?)),
            Self::GitPush => Command::Git(GitCommand::Push(PushArgs::from_arg_matches(matches)?)),
            Self::GitRemote => {
                Command::Git(GitCommand::Remote(RemoteArgs::from_arg_matches(matches)?))
            }
            Self::GitLfs => Command::Git(GitCommand::Lfs(LfsArgs::from_arg_matches(matches)?)),
            Self::GitSubmodule => Command::Git(GitCommand::Submodule(
                SubmoduleArgs::from_arg_matches(matches)?,
            )),
            Self::GitSparse => Command::Git(GitCommand::Sparse(GitSparseArgs::from_arg_matches(
                matches,
            )?)),
            Self::GitMapping => {
                Command::Git(GitCommand::Mapping(MappingArgs::from_arg_matches(matches)?))
            }
            Self::GitSetupSigning => Command::Git(GitCommand::SetupSigning(
                SetupSigningArgs::from_arg_matches(matches)?,
            )),
            Self::PrCheck => Command::Pr(PrCommand::Check(PrCheckArgs::from_arg_matches(matches)?)),
            Self::PrList => Command::Pr(PrCommand::List(PrListArgs::from_arg_matches(matches)?)),
            Self::PrView => Command::Pr(PrCommand::View(PrViewArgs::from_arg_matches(matches)?)),
            Self::PrComments => Command::Pr(PrCommand::Comments(PrCommentsArgs::from_arg_matches(
                matches,
            )?)),
            Self::PrCreate => {
                Command::Pr(PrCommand::Create(PrCreateArgs::from_arg_matches(matches)?))
            }
            Self::PrSync => Command::Pr(PrCommand::Sync(PrSyncArgs::from_arg_matches(matches)?)),
            Self::PrCheckout => Command::Pr(PrCommand::Checkout(PrCheckoutArgs::from_arg_matches(
                matches,
            )?)),
            Self::PrChecks => {
                Command::Pr(PrCommand::Checks(PrChecksArgs::from_arg_matches(matches)?))
            }
            Self::PrEdit => Command::Pr(PrCommand::Edit(PrEditArgs::from_arg_matches(matches)?)),
            Self::PrClose => Command::Pr(PrCommand::Close(PrCloseArgs::from_arg_matches(matches)?)),
            Self::PrReopen => {
                Command::Pr(PrCommand::Reopen(PrReopenArgs::from_arg_matches(matches)?))
            }
            Self::PrReady => Command::Pr(PrCommand::Ready(PrReadyArgs::from_arg_matches(matches)?)),
            Self::PrDiff => Command::Pr(PrCommand::Diff(PrDiffArgs::from_arg_matches(matches)?)),
            Self::PrStatus => {
                Command::Pr(PrCommand::Status(PrStatusArgs::from_arg_matches(matches)?))
            }
            Self::PrReview => {
                Command::Pr(PrCommand::Review(PrReviewArgs::from_arg_matches(matches)?))
            }
            Self::PrReply => Command::Pr(PrCommand::Reply(PrReplyArgs::from_arg_matches(matches)?)),
            Self::PrResolveThread => Command::Pr(PrCommand::ResolveThread(
                PrResolveThreadArgs::from_arg_matches(matches)?,
            )),
            Self::PrMerge => Command::Pr(PrCommand::Merge(PrMergeArgs::from_arg_matches(matches)?)),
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
            Self::FileUntrack => Command::File(FileCommand::Untrack(
                FileUntrackArgs::from_arg_matches(matches)?,
            )),
            Self::FileTrack => Command::File(FileCommand::Track(FileTrackArgs::from_arg_matches(
                matches,
            )?)),
            Self::FileCheckIgnore => Command::File(FileCommand::CheckIgnore(
                FileCheckIgnoreArgs::from_arg_matches(matches)?,
            )),
            Self::TagList => {
                Command::Tag(TagCommand::List(TagListArgs::from_arg_matches(matches)?))
            }
            Self::TagDescribe => Command::Tag(TagCommand::Describe(
                TagDescribeArgs::from_arg_matches(matches)?,
            )),
            Self::TagSet => Command::Tag(TagCommand::Set(TagSetArgs::from_arg_matches(matches)?)),
            Self::TagDelete => Command::Tag(TagCommand::Delete(TagDeleteArgs::from_arg_matches(
                matches,
            )?)),
            Self::TagShow => Command::Tag(TagCommand::Show {
                name: matches
                    .get_one::<String>("name")
                    .cloned()
                    .unwrap_or_default(),
            }),
            Self::TagVerify => Command::Tag(TagCommand::Verify {
                name: matches
                    .get_one::<String>("name")
                    .cloned()
                    .unwrap_or_default(),
            }),
            Self::KeyExport => Command::Key(KeyCommand::Export(KeyExportArgs::from_arg_matches(
                matches,
            )?)),
            Self::KeyExportManifest => Command::Key(KeyCommand::ExportManifest(
                KeyExportManifestArgs::from_arg_matches(matches)?,
            )),
            Self::KeyImport => Command::Key(KeyCommand::Import(KeyImportArgs::from_arg_matches(
                matches,
            )?)),
            Self::KeyRotate => Command::Key(KeyCommand::Rotate(KeyRotateArgs::from_arg_matches(
                matches,
            )?)),
            Self::KeyRevoke => Command::Key(KeyCommand::Revoke(KeyRevokeArgs::from_arg_matches(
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
            Self::KeyBackup => Command::Key(KeyCommand::Backup(KeyBackupArgs::from_arg_matches(
                matches,
            )?)),
            Self::KeyRestore => Command::Key(KeyCommand::Restore(
                KeyRestoreArgs::from_arg_matches(matches)?,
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
            Self::WorkspaceAdd => Command::Workspace(WorkspaceCommand::Add(
                WorkspaceAddArgs::from_arg_matches(matches)?,
            )),
            Self::WorkspaceList => Command::Workspace(WorkspaceCommand::List(
                WorkspaceListArgs::from_arg_matches(matches)?,
            )),
            Self::WorkspaceRoot => Command::Workspace(WorkspaceCommand::Root(
                WorkspaceRootArgs::from_arg_matches(matches)?,
            )),
            Self::WorkspaceResolve => Command::Workspace(WorkspaceCommand::Resolve(
                WorkspaceResolveArgs::from_arg_matches(matches)?,
            )),
            Self::WorkspaceRename => Command::Workspace(WorkspaceCommand::Rename(
                WorkspaceRenameArgs::from_arg_matches(matches)?,
            )),
            Self::WorkspaceRemove => Command::Workspace(WorkspaceCommand::Remove(
                WorkspaceRemoveArgs::from_arg_matches(matches)?,
            )),
            Self::WorkspaceForget => Command::Workspace(WorkspaceCommand::Forget(
                WorkspaceForgetArgs::from_arg_matches(matches)?,
            )),
            Self::WorkspacePrune => Command::Workspace(WorkspaceCommand::Prune(
                WorkspacePruneArgs::from_arg_matches(matches)?,
            )),
            Self::WorkspaceUpdateStale => Command::Workspace(WorkspaceCommand::UpdateStale(
                WorkspaceUpdateStaleArgs::from_arg_matches(matches)?,
            )),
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
            Self::BisectStart => Command::Bisect(BisectCommand::Start(
                BisectStartArgs::from_arg_matches(matches)?,
            )),
            Self::BisectGood => Command::Bisect(BisectCommand::Good(
                BisectMarkArgs::from_arg_matches(matches)?,
            )),
            Self::BisectBad => Command::Bisect(BisectCommand::Bad(
                BisectMarkArgs::from_arg_matches(matches)?,
            )),
            Self::BisectSkip => Command::Bisect(BisectCommand::Skip(
                BisectSkipArgs::from_arg_matches(matches)?,
            )),
            Self::BisectRun => Command::Bisect(BisectCommand::Run(
                BisectRunArgs::from_arg_matches(matches)?,
            )),
            Self::BisectStatus => Command::Bisect(BisectCommand::Status(
                BisectStatusArgs::from_arg_matches(matches)?,
            )),
            Self::BisectReset => Command::Bisect(BisectCommand::Reset(
                BisectResetArgs::from_arg_matches(matches)?,
            )),
            Self::AgentList => agent_subcommand(AgentCommand::List(
                AgentListArgs::from_arg_matches(matches)?,
            )),
            Self::AgentShow => agent_subcommand(AgentCommand::Show(
                AgentShowArgs::from_arg_matches(matches)?,
            )),
            Self::AgentDiff => agent_subcommand(AgentCommand::Diff(
                AgentDiffArgs::from_arg_matches(matches)?,
            )),
            Self::AgentPolicy => agent_subcommand(AgentCommand::Policy(
                AgentPolicyArgs::from_arg_matches(matches)?,
            )),
            Self::AgentClose => agent_subcommand(AgentCommand::Close(
                AgentCloseArgs::from_arg_matches(matches)?,
            )),
            Self::AgentWatch => agent_subcommand(AgentCommand::Watch(
                AgentWatchArgs::from_arg_matches(matches)?,
            )),
            Self::AgentReview => agent_subcommand(AgentCommand::Review(
                AgentReviewArgs::from_arg_matches(matches)?,
            )),
            Self::AgentCheckpoint => agent_subcommand(AgentCommand::Checkpoint(
                AgentCheckpointArgs::from_arg_matches(matches)?,
            )),
            Self::AgentRollback => agent_subcommand(AgentCommand::Rollback(
                AgentRollbackArgs::from_arg_matches(matches)?,
            )),
            Self::AgentCompare => agent_subcommand(AgentCommand::Compare(
                AgentCompareArgs::from_arg_matches(matches)?,
            )),
            Self::AgentPromote => agent_subcommand(AgentCommand::Promote(
                AgentPromoteArgs::from_arg_matches(matches)?,
            )),
            Self::BranchList => Command::Branch(BranchArgs {
                subcommand: Some(BranchCommand::List(BranchListArgs::from_arg_matches(
                    matches,
                )?)),
            }),
            Self::BranchCreate => Command::Branch(BranchArgs {
                subcommand: Some(BranchCommand::Create(BranchCreateArgs::from_arg_matches(
                    matches,
                )?)),
            }),
            Self::BranchSet => Command::Branch(BranchArgs {
                subcommand: Some(BranchCommand::Set(BranchSetArgs::from_arg_matches(
                    matches,
                )?)),
            }),
            Self::BranchRename => Command::Branch(BranchArgs {
                subcommand: Some(BranchCommand::Rename(BranchRenameArgs::from_arg_matches(
                    matches,
                )?)),
            }),
            Self::BranchTrack => Command::Branch(BranchArgs {
                subcommand: Some(BranchCommand::Track(BranchTrackArgs::from_arg_matches(
                    matches,
                )?)),
            }),
            Self::BranchUntrack => Command::Branch(BranchArgs {
                subcommand: Some(BranchCommand::Untrack(BranchUntrackArgs::from_arg_matches(
                    matches,
                )?)),
            }),
            Self::BranchDelete => Command::Branch(BranchArgs {
                subcommand: Some(BranchCommand::Delete(BranchDeleteArgs::from_arg_matches(
                    matches,
                )?)),
            }),
            Self::StashPush => Command::Stash(StashArgs {
                subcommand: Some(StashCommand::Push(StashPushArgs::from_arg_matches(
                    matches,
                )?)),
            }),
            Self::StashShow => Command::Stash(StashArgs {
                subcommand: Some(StashCommand::Show(StashShowArgs::from_arg_matches(
                    matches,
                )?)),
            }),
            Self::StashApply => Command::Stash(StashArgs {
                subcommand: Some(StashCommand::Apply(StashApplyArgs::from_arg_matches(
                    matches,
                )?)),
            }),
            Self::StashPop => Command::Stash(StashArgs {
                subcommand: Some(StashCommand::Pop(StashPopArgs::from_arg_matches(matches)?)),
            }),
            Self::StashList => Command::Stash(StashArgs {
                subcommand: Some(StashCommand::List(StashListArgs::from_arg_matches(
                    matches,
                )?)),
            }),
            Self::StashDrop => Command::Stash(StashArgs {
                subcommand: Some(StashCommand::Drop(StashDropArgs::from_arg_matches(
                    matches,
                )?)),
            }),
            Self::StashClear => Command::Stash(StashArgs {
                subcommand: Some(StashCommand::Clear(StashClearArgs::from_arg_matches(
                    matches,
                )?)),
            }),
            Self::SparseInit => Command::Sparse(SparseCommand::Init(
                SparseInitArgs::from_arg_matches(matches)?,
            )),
            Self::SparseSet => Command::Sparse(SparseCommand::Set(
                SparseSetArgs::from_arg_matches(matches)?,
            )),
            Self::SparseAdd => Command::Sparse(SparseCommand::Add(
                SparseAddArgs::from_arg_matches(matches)?,
            )),
            Self::SparseList => Command::Sparse(SparseCommand::List(
                SparseListArgs::from_arg_matches(matches)?,
            )),
            Self::SparseDisable => Command::Sparse(SparseCommand::Disable(
                SparseDisableArgs::from_arg_matches(matches)?,
            )),
        })
    }
}

fn agent_subcommand(subcommand: AgentCommand) -> Command {
    Command::Agent(Box::new(AgentArgs {
        subcommand: Some(subcommand),
        ..AgentArgs::for_command(Vec::new())
    }))
}
