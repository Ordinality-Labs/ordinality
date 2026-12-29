//! Nested child subcommand dispatch for grouped `ord` commands.

use clap::{Args, Command as ClapCommand, FromArgMatches};

use super::TopCommand;
use crate::cli::Command;
use crate::commands::bisect::{
    BisectCommand, BisectMarkArgs, BisectResetArgs, BisectRunArgs, BisectSkipArgs, BisectStartArgs,
    BisectStatusArgs,
};
use crate::commands::branch::{
    BranchArgs, BranchCommand, BranchCreateArgs, BranchDeleteArgs, BranchListArgs, BranchSetArgs,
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
    SparseArgs as GitSparseArgs, SubmoduleArgs, SyncArgs,
};
use crate::commands::hosted::{
    EnrollArgs, HostedCommand, PolicyImportArgs, PreviewArgs, StatusArgs as HostedStatusArgs,
    TrustPublisherArgs, UnenrollArgs,
};
use crate::commands::op::{OpCommand, OpDiffArgs, OpLogArgs, OpRestoreArgs, OpShowArgs};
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
use crate::commands::tag::{TagCommand, TagDeleteArgs, TagListArgs, TagSetArgs};
use crate::commands::workspace::{
    WorkspaceAddArgs, WorkspaceCommand, WorkspaceForgetArgs, WorkspaceListArgs, WorkspacePruneArgs,
    WorkspaceRemoveArgs, WorkspaceRenameArgs, WorkspaceRootArgs, WorkspaceUpdateStaleArgs,
};
use pqvcs_cli_agent::commands::agent::{
    AgentArgs, AgentCheckpointArgs, AgentCloseArgs, AgentCommand, AgentDiffArgs, AgentListArgs,
    AgentPolicyArgs, AgentReviewArgs, AgentRollbackArgs, AgentShowArgs, AgentWatchArgs,
};
#[cfg(feature = "hosted-client")]
use pqvcs_cli_hosted::hosted::{LoginArgs, PolicyPullArgs, ProofPushArgs, SyncStatusArgs};
use pqvcs_cli_inspect::commands::key::{
    KeyCommand, KeyExportArgs, KeyExportManifestArgs, KeyImportArgs, KeyLabelArgs, KeyListArgs,
    KeyRevokeArgs, KeyRotateArgs, KeyTrustArgs, KeyUntrustArgs,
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
    PrReviewArgs, PrStatusArgs, PrSyncArgs, PrViewArgs,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::cli) enum NestedChild {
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
    HostedLogin,
    #[cfg(feature = "hosted-client")]
    HostedPolicyPull,
    #[cfg(feature = "hosted-client")]
    HostedProofPush,
    #[cfg(feature = "hosted-client")]
    HostedSyncStatus,
    GitColocate,
    GitSync,
    GitClone,
    GitFetch,
    GitPull,
    GitPush,
    GitLfs,
    GitSubmodule,
    GitSparse,
    GitMapping,
    GitSetupSigning,
    PrCheck,
    PrList,
    PrView,
    PrComments,
    PrCreate,
    PrSync,
    PrCheckout,
    PrChecks,
    PrEdit,
    PrClose,
    PrReopen,
    PrReady,
    PrDiff,
    PrStatus,
    PrReview,
    PrMerge,
    FileAnnotate,
    FileShow,
    FileList,
    FileSearch,
    FileUntrack,
    FileTrack,
    FileCheckIgnore,
    TagList,
    TagSet,
    TagDelete,
    TagShow,
    TagVerify,
    KeyExport,
    KeyExportManifest,
    KeyImport,
    KeyRotate,
    KeyRevoke,
    KeyList,
    KeyLabel,
    KeyTrust,
    KeyUntrust,
    RehearseInventory,
    RehearsePairs,
    RehearsePlan,
    RehearsePackage,
    RehearsePr,
    WorkspaceAdd,
    WorkspaceList,
    WorkspaceRoot,
    WorkspaceRename,
    WorkspaceRemove,
    WorkspaceForget,
    WorkspacePrune,
    WorkspaceUpdateStale,
    ShelvePush,
    ShelveList,
    ShelveShow,
    ShelveApply,
    ShelvePop,
    ShelveDrop,
    BisectStart,
    BisectGood,
    BisectBad,
    BisectSkip,
    BisectRun,
    BisectStatus,
    BisectReset,
    AgentList,
    AgentShow,
    AgentDiff,
    AgentPolicy,
    AgentClose,
    AgentWatch,
    AgentReview,
    AgentCheckpoint,
    AgentRollback,
    BranchList,
    BranchCreate,
    BranchSet,
    BranchDelete,
    StashPush,
    StashShow,
    StashApply,
    StashPop,
    StashList,
    StashDrop,
    StashClear,
    SparseInit,
    SparseSet,
    SparseAdd,
    SparseList,
    SparseDisable,
}

impl NestedChild {
    pub(in crate::cli) fn from_group_and_name(top: TopCommand, name: &str) -> Option<Self> {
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
            (TopCommand::Hosted, "login") => Some(Self::HostedLogin),
            #[cfg(feature = "hosted-client")]
            (TopCommand::Hosted, "policy-pull") => Some(Self::HostedPolicyPull),
            #[cfg(feature = "hosted-client")]
            (TopCommand::Hosted, "proof-push") => Some(Self::HostedProofPush),
            #[cfg(feature = "hosted-client")]
            (TopCommand::Hosted, "sync-status") => Some(Self::HostedSyncStatus),
            (TopCommand::Git, "colocate") => Some(Self::GitColocate),
            (TopCommand::Git, "sync") => Some(Self::GitSync),
            (TopCommand::Git, "clone") => Some(Self::GitClone),
            (TopCommand::Git, "fetch") => Some(Self::GitFetch),
            (TopCommand::Git, "pull") => Some(Self::GitPull),
            (TopCommand::Git, "push") => Some(Self::GitPush),
            (TopCommand::Git, "lfs") => Some(Self::GitLfs),
            (TopCommand::Git, "submodule") => Some(Self::GitSubmodule),
            (TopCommand::Git, "sparse") => Some(Self::GitSparse),
            (TopCommand::Git, "mapping") => Some(Self::GitMapping),
            (TopCommand::Git, "setup-signing") => Some(Self::GitSetupSigning),
            (TopCommand::Pr, "check") => Some(Self::PrCheck),
            (TopCommand::Pr, "list") => Some(Self::PrList),
            (TopCommand::Pr, "view") => Some(Self::PrView),
            (TopCommand::Pr, "comments") => Some(Self::PrComments),
            (TopCommand::Pr, "create") => Some(Self::PrCreate),
            (TopCommand::Pr, "sync") => Some(Self::PrSync),
            (TopCommand::Pr, "checkout") => Some(Self::PrCheckout),
            (TopCommand::Pr, "checks") => Some(Self::PrChecks),
            (TopCommand::Pr, "edit") => Some(Self::PrEdit),
            (TopCommand::Pr, "close") => Some(Self::PrClose),
            (TopCommand::Pr, "reopen") => Some(Self::PrReopen),
            (TopCommand::Pr, "ready") => Some(Self::PrReady),
            (TopCommand::Pr, "diff") => Some(Self::PrDiff),
            (TopCommand::Pr, "status") => Some(Self::PrStatus),
            (TopCommand::Pr, "review") => Some(Self::PrReview),
            (TopCommand::Pr, "merge") => Some(Self::PrMerge),
            (TopCommand::File, "annotate") => Some(Self::FileAnnotate),
            (TopCommand::File, "show") => Some(Self::FileShow),
            (TopCommand::File, "list") => Some(Self::FileList),
            (TopCommand::File, "search") => Some(Self::FileSearch),
            (TopCommand::File, "untrack") => Some(Self::FileUntrack),
            (TopCommand::File, "track") => Some(Self::FileTrack),
            (TopCommand::File, "check-ignore") => Some(Self::FileCheckIgnore),
            (TopCommand::Tag, "list") => Some(Self::TagList),
            (TopCommand::Tag, "set") => Some(Self::TagSet),
            (TopCommand::Tag, "delete") => Some(Self::TagDelete),
            (TopCommand::Tag, "show") => Some(Self::TagShow),
            (TopCommand::Tag, "verify") => Some(Self::TagVerify),
            (TopCommand::Key, "export") => Some(Self::KeyExport),
            (TopCommand::Key, "export-manifest") => Some(Self::KeyExportManifest),
            (TopCommand::Key, "import") => Some(Self::KeyImport),
            (TopCommand::Key, "rotate") => Some(Self::KeyRotate),
            (TopCommand::Key, "revoke") => Some(Self::KeyRevoke),
            (TopCommand::Key, "list") => Some(Self::KeyList),
            (TopCommand::Key, "label") => Some(Self::KeyLabel),
            (TopCommand::Key, "trust") => Some(Self::KeyTrust),
            (TopCommand::Key, "untrust") => Some(Self::KeyUntrust),
            (TopCommand::Rehearse, "inventory") => Some(Self::RehearseInventory),
            (TopCommand::Rehearse, "pairs") => Some(Self::RehearsePairs),
            (TopCommand::Rehearse, "plan") => Some(Self::RehearsePlan),
            (TopCommand::Rehearse, "package") => Some(Self::RehearsePackage),
            (TopCommand::Rehearse, "pr") => Some(Self::RehearsePr),
            (TopCommand::Workspace, "add") => Some(Self::WorkspaceAdd),
            (TopCommand::Workspace, "list") => Some(Self::WorkspaceList),
            (TopCommand::Workspace, "root") => Some(Self::WorkspaceRoot),
            (TopCommand::Workspace, "rename") => Some(Self::WorkspaceRename),
            (TopCommand::Workspace, "remove") => Some(Self::WorkspaceRemove),
            (TopCommand::Workspace, "forget") => Some(Self::WorkspaceForget),
            (TopCommand::Workspace, "prune") => Some(Self::WorkspacePrune),
            (TopCommand::Workspace, "update-stale") => Some(Self::WorkspaceUpdateStale),
            (TopCommand::Shelve, "push") => Some(Self::ShelvePush),
            (TopCommand::Shelve, "list") => Some(Self::ShelveList),
            (TopCommand::Shelve, "show") => Some(Self::ShelveShow),
            (TopCommand::Shelve, "apply") => Some(Self::ShelveApply),
            (TopCommand::Shelve, "pop") => Some(Self::ShelvePop),
            (TopCommand::Shelve, "drop") => Some(Self::ShelveDrop),
            (TopCommand::Bisect, "start") => Some(Self::BisectStart),
            (TopCommand::Bisect, "good") => Some(Self::BisectGood),
            (TopCommand::Bisect, "bad") => Some(Self::BisectBad),
            (TopCommand::Bisect, "skip") => Some(Self::BisectSkip),
            (TopCommand::Bisect, "run") => Some(Self::BisectRun),
            (TopCommand::Bisect, "status") => Some(Self::BisectStatus),
            (TopCommand::Bisect, "reset") => Some(Self::BisectReset),
            (TopCommand::Agent, "list") => Some(Self::AgentList),
            (TopCommand::Agent, "show") => Some(Self::AgentShow),
            (TopCommand::Agent, "diff") => Some(Self::AgentDiff),
            (TopCommand::Agent, "policy") => Some(Self::AgentPolicy),
            (TopCommand::Agent, "close") => Some(Self::AgentClose),
            (TopCommand::Agent, "watch") => Some(Self::AgentWatch),
            (TopCommand::Agent, "review") => Some(Self::AgentReview),
            (TopCommand::Agent, "checkpoint") => Some(Self::AgentCheckpoint),
            (TopCommand::Agent, "rollback") => Some(Self::AgentRollback),
            (TopCommand::Branch, "list") => Some(Self::BranchList),
            (TopCommand::Branch, "create") => Some(Self::BranchCreate),
            (TopCommand::Branch, "set") => Some(Self::BranchSet),
            (TopCommand::Branch, "delete") => Some(Self::BranchDelete),
            (TopCommand::Stash, "push") => Some(Self::StashPush),
            (TopCommand::Stash, "show") => Some(Self::StashShow),
            (TopCommand::Stash, "apply") => Some(Self::StashApply),
            (TopCommand::Stash, "pop") => Some(Self::StashPop),
            (TopCommand::Stash, "list") => Some(Self::StashList),
            (TopCommand::Stash, "drop") => Some(Self::StashDrop),
            (TopCommand::Stash, "clear") => Some(Self::StashClear),
            (TopCommand::Sparse, "init") => Some(Self::SparseInit),
            (TopCommand::Sparse, "set") => Some(Self::SparseSet),
            (TopCommand::Sparse, "add") => Some(Self::SparseAdd),
            (TopCommand::Sparse, "list") => Some(Self::SparseList),
            (TopCommand::Sparse, "disable") => Some(Self::SparseDisable),
            _ => None,
        }
    }

    pub(super) fn build_command(self) -> ClapCommand {
        let cmd = match self {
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
            Self::HostedLogin => LoginArgs::augment_args(ClapCommand::new("login")),
            #[cfg(feature = "hosted-client")]
            Self::HostedPolicyPull => PolicyPullArgs::augment_args(ClapCommand::new("policy-pull")),
            #[cfg(feature = "hosted-client")]
            Self::HostedProofPush => ProofPushArgs::augment_args(ClapCommand::new("proof-push")),
            #[cfg(feature = "hosted-client")]
            Self::HostedSyncStatus => SyncStatusArgs::augment_args(ClapCommand::new("sync-status")),
            Self::GitColocate => ColocateArgs::augment_args(ClapCommand::new("colocate")),
            Self::GitSync => SyncArgs::augment_args(ClapCommand::new("sync")),
            Self::GitClone => CloneArgs::augment_args(ClapCommand::new("clone")),
            Self::GitFetch => FetchArgs::augment_args(ClapCommand::new("fetch")),
            Self::GitPull => PullArgs::augment_args(ClapCommand::new("pull")),
            Self::GitPush => PushArgs::augment_args(ClapCommand::new("push")),
            Self::GitLfs => LfsArgs::augment_args(ClapCommand::new("lfs")),
            Self::GitSubmodule => SubmoduleArgs::augment_args(ClapCommand::new("submodule")),
            Self::GitSparse => GitSparseArgs::augment_args(ClapCommand::new("sparse")),
            Self::GitMapping => MappingArgs::augment_args(ClapCommand::new("mapping")),
            Self::GitSetupSigning => {
                SetupSigningArgs::augment_args(ClapCommand::new("setup-signing"))
            }
            Self::PrCheck => PrCheckArgs::augment_args(ClapCommand::new("check")),
            Self::PrList => PrListArgs::augment_args(ClapCommand::new("list")),
            Self::PrView => PrViewArgs::augment_args(ClapCommand::new("view")),
            Self::PrComments => PrCommentsArgs::augment_args(ClapCommand::new("comments")),
            Self::PrCreate => PrCreateArgs::augment_args(ClapCommand::new("create")),
            Self::PrSync => PrSyncArgs::augment_args(ClapCommand::new("sync")),
            Self::PrCheckout => PrCheckoutArgs::augment_args(ClapCommand::new("checkout")),
            Self::PrChecks => PrChecksArgs::augment_args(ClapCommand::new("checks")),
            Self::PrEdit => PrEditArgs::augment_args(ClapCommand::new("edit")),
            Self::PrClose => PrCloseArgs::augment_args(ClapCommand::new("close")),
            Self::PrReopen => PrReopenArgs::augment_args(ClapCommand::new("reopen")),
            Self::PrReady => PrReadyArgs::augment_args(ClapCommand::new("ready")),
            Self::PrDiff => PrDiffArgs::augment_args(ClapCommand::new("diff")),
            Self::PrStatus => PrStatusArgs::augment_args(ClapCommand::new("status")),
            Self::PrReview => PrReviewArgs::augment_args(ClapCommand::new("review")),
            Self::PrMerge => PrMergeArgs::augment_args(ClapCommand::new("merge")),
            Self::FileAnnotate => FileAnnotateArgs::augment_args(ClapCommand::new("annotate")),
            Self::FileShow => FileShowArgs::augment_args(ClapCommand::new("show")),
            Self::FileList => FileListArgs::augment_args(ClapCommand::new("list")),
            Self::FileSearch => FileSearchArgs::augment_args(ClapCommand::new("search")),
            Self::FileUntrack => FileUntrackArgs::augment_args(ClapCommand::new("untrack")),
            Self::FileTrack => FileTrackArgs::augment_args(ClapCommand::new("track")),
            Self::FileCheckIgnore => {
                FileCheckIgnoreArgs::augment_args(ClapCommand::new("check-ignore"))
            }
            Self::TagList => TagListArgs::augment_args(ClapCommand::new("list")),
            Self::TagSet => TagSetArgs::augment_args(ClapCommand::new("set")),
            Self::TagDelete => TagDeleteArgs::augment_args(ClapCommand::new("delete")),
            Self::TagShow => ClapCommand::new("show").arg(
                clap::Arg::new("name")
                    .value_name("NAME")
                    .required(true)
                    .help("Name of the tag to show"),
            ),
            Self::TagVerify => ClapCommand::new("verify").arg(
                clap::Arg::new("name")
                    .value_name("NAME")
                    .required(true)
                    .help("Name of the tag to verify"),
            ),
            Self::KeyExport => KeyExportArgs::augment_args(ClapCommand::new("export")),
            Self::KeyExportManifest => {
                KeyExportManifestArgs::augment_args(ClapCommand::new("export-manifest"))
            }
            Self::KeyImport => KeyImportArgs::augment_args(ClapCommand::new("import")),
            Self::KeyRotate => KeyRotateArgs::augment_args(ClapCommand::new("rotate")),
            Self::KeyRevoke => KeyRevokeArgs::augment_args(ClapCommand::new("revoke")),
            Self::KeyList => KeyListArgs::augment_args(ClapCommand::new("list")),
            Self::KeyLabel => KeyLabelArgs::augment_args(ClapCommand::new("label")),
            Self::KeyTrust => KeyTrustArgs::augment_args(ClapCommand::new("trust")),
            Self::KeyUntrust => KeyUntrustArgs::augment_args(ClapCommand::new("untrust")),
            Self::RehearseInventory => InventoryArgs::augment_args(ClapCommand::new("inventory")),
            Self::RehearsePairs => PairsArgs::augment_args(ClapCommand::new("pairs")),
            Self::RehearsePlan => PlanArgs::augment_args(ClapCommand::new("plan")),
            Self::RehearsePackage => PackageArgs::augment_args(ClapCommand::new("package")),
            Self::RehearsePr => PrArgs::augment_args(ClapCommand::new("pr")),
            Self::WorkspaceAdd => WorkspaceAddArgs::augment_args(ClapCommand::new("add")),
            Self::WorkspaceList => WorkspaceListArgs::augment_args(ClapCommand::new("list")),
            Self::WorkspaceRoot => WorkspaceRootArgs::augment_args(ClapCommand::new("root")),
            Self::WorkspaceRename => WorkspaceRenameArgs::augment_args(ClapCommand::new("rename")),
            Self::WorkspaceRemove => WorkspaceRemoveArgs::augment_args(ClapCommand::new("remove")),
            Self::WorkspaceForget => WorkspaceForgetArgs::augment_args(ClapCommand::new("forget")),
            Self::WorkspacePrune => WorkspacePruneArgs::augment_args(ClapCommand::new("prune")),
            Self::WorkspaceUpdateStale => {
                WorkspaceUpdateStaleArgs::augment_args(ClapCommand::new("update-stale"))
            }
            Self::ShelvePush => ShelvePushArgs::augment_args(ClapCommand::new("push")),
            Self::ShelveList => ShelveListArgs::augment_args(ClapCommand::new("list")),
            Self::ShelveShow => ShelveShowArgs::augment_args(ClapCommand::new("show")),
            Self::ShelveApply => ShelveApplyArgs::augment_args(ClapCommand::new("apply")),
            Self::ShelvePop => ShelvePopArgs::augment_args(ClapCommand::new("pop")),
            Self::ShelveDrop => ShelveDropArgs::augment_args(ClapCommand::new("drop")),
            Self::BisectStart => BisectStartArgs::augment_args(ClapCommand::new("start")),
            Self::BisectGood => BisectMarkArgs::augment_args(ClapCommand::new("good")),
            Self::BisectBad => BisectMarkArgs::augment_args(ClapCommand::new("bad")),
            Self::BisectSkip => BisectSkipArgs::augment_args(ClapCommand::new("skip")),
            Self::BisectRun => BisectRunArgs::augment_args(ClapCommand::new("run")),
            Self::BisectStatus => BisectStatusArgs::augment_args(ClapCommand::new("status")),
            Self::BisectReset => BisectResetArgs::augment_args(ClapCommand::new("reset")),
            Self::AgentList => AgentListArgs::augment_args(ClapCommand::new("list")),
            Self::AgentShow => AgentShowArgs::augment_args(ClapCommand::new("show")),
            Self::AgentDiff => AgentDiffArgs::augment_args(ClapCommand::new("diff")),
            Self::AgentPolicy => AgentPolicyArgs::augment_args(ClapCommand::new("policy")),
            Self::AgentClose => AgentCloseArgs::augment_args(ClapCommand::new("close")),
            Self::AgentWatch => AgentWatchArgs::augment_args(ClapCommand::new("watch")),
            Self::AgentReview => AgentReviewArgs::augment_args(ClapCommand::new("review")),
            Self::AgentCheckpoint => {
                AgentCheckpointArgs::augment_args(ClapCommand::new("checkpoint"))
            }
            Self::AgentRollback => AgentRollbackArgs::augment_args(ClapCommand::new("rollback")),
            Self::BranchList => BranchListArgs::augment_args(ClapCommand::new("list")),
            Self::BranchCreate => BranchCreateArgs::augment_args(ClapCommand::new("create")),
            Self::BranchSet => BranchSetArgs::augment_args(ClapCommand::new("set")),
            Self::BranchDelete => BranchDeleteArgs::augment_args(ClapCommand::new("delete")),
            Self::StashPush => StashPushArgs::augment_args(ClapCommand::new("push")),
            Self::StashShow => StashShowArgs::augment_args(ClapCommand::new("show")),
            Self::StashApply => StashApplyArgs::augment_args(ClapCommand::new("apply")),
            Self::StashPop => StashPopArgs::augment_args(ClapCommand::new("pop")),
            Self::StashList => StashListArgs::augment_args(ClapCommand::new("list")),
            Self::StashDrop => StashDropArgs::augment_args(ClapCommand::new("drop")),
            Self::StashClear => StashClearArgs::augment_args(ClapCommand::new("clear")),
            Self::SparseInit => SparseInitArgs::augment_args(ClapCommand::new("init")),
            Self::SparseSet => SparseSetArgs::augment_args(ClapCommand::new("set")),
            Self::SparseAdd => SparseAddArgs::augment_args(ClapCommand::new("add")),
            Self::SparseList => SparseListArgs::augment_args(ClapCommand::new("list")),
            Self::SparseDisable => SparseDisableArgs::augment_args(ClapCommand::new("disable")),
        };
        cmd.about(self.about()).long_about(None)
    }

    pub(super) fn extract(self, matches: &clap::ArgMatches) -> Result<Command, clap::Error> {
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
    Command::Agent(AgentArgs {
        subcommand: Some(subcommand),
        ..AgentArgs::for_command(Vec::new())
    })
}
