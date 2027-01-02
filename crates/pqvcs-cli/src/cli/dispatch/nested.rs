//! Nested child subcommand dispatch for grouped `ord` commands.

use clap::{Args, Command as ClapCommand};

use super::TopCommand;
use crate::commands::bisect::{
    BisectMarkArgs, BisectResetArgs, BisectRunArgs, BisectSkipArgs, BisectStartArgs,
    BisectStatusArgs,
};
use crate::commands::branch::{
    BranchCreateArgs, BranchDeleteArgs, BranchListArgs, BranchRenameArgs, BranchSetArgs,
    BranchTrackArgs, BranchUntrackArgs,
};
use crate::commands::bundle::{
    BundleCreateArgs, BundleImportArgs, BundleListRefsArgs, BundleVerifyArgs,
};
use crate::commands::config::{
    ConfigGetArgs, ConfigListArgs, ConfigPathArgs, ConfigSetArgs, ConfigUnsetArgs,
};
use crate::commands::file::{
    FileAnnotateArgs, FileCheckIgnoreArgs, FileListArgs, FileSearchArgs, FileShowArgs,
    FileTrackArgs, FileUntrackArgs,
};
use crate::commands::git::{
    CloneArgs, ColocateArgs, FetchArgs, LfsArgs, MappingArgs, PullArgs, PushArgs, RemoteArgs,
    SparseArgs as GitSparseArgs, SubmoduleArgs, SyncArgs,
};
use crate::commands::hosted::{
    EnrollArgs, LogoutArgs, PolicyImportArgs, PreviewArgs, StatusArgs as HostedStatusArgs,
    TrustPublisherArgs, UnenrollArgs,
};
use crate::commands::op::{OpAbandonArgs, OpDiffArgs, OpLogArgs, OpRestoreArgs, OpShowArgs};
use crate::commands::proof_create::{ProofCreateArgs, ProofWarrantArgs};
use crate::commands::proof_protect::ProofProtectArgs;
use crate::commands::proof_show::ShowArgs as ProofShowArgs;
use crate::commands::proof_verify::ProofVerifyArgs;
use crate::commands::rehearse::{InventoryArgs, PackageArgs, PairsArgs, PlanArgs, PrArgs};
use crate::commands::shelve::{
    ShelveApplyArgs, ShelveDropArgs, ShelveListArgs, ShelvePopArgs, ShelvePushArgs, ShelveShowArgs,
};
use crate::commands::tag::{TagDeleteArgs, TagDescribeArgs, TagListArgs, TagSetArgs};
use crate::commands::workspace::{
    WorkspaceAddArgs, WorkspaceForgetArgs, WorkspaceListArgs, WorkspacePruneArgs,
    WorkspaceRemoveArgs, WorkspaceRenameArgs, WorkspaceResolveArgs, WorkspaceRootArgs,
    WorkspaceUpdateStaleArgs,
};
use pqvcs_cli_agent::commands::agent::{
    AgentCheckpointArgs, AgentCloseArgs, AgentCompareArgs, AgentDiffArgs, AgentListArgs,
    AgentPolicyArgs, AgentPromoteArgs, AgentReviewArgs, AgentRollbackArgs, AgentShowArgs,
    AgentWatchArgs,
};
#[cfg(feature = "hosted-client")]
use pqvcs_cli_hosted::hosted::{LoginArgs, PolicyPullArgs, ProofPushArgs, SyncStatusArgs};
use pqvcs_cli_inspect::commands::key::{
    KeyBackupArgs, KeyExportArgs, KeyExportManifestArgs, KeyImportArgs, KeyLabelArgs, KeyListArgs,
    KeyRestoreArgs, KeyRevokeArgs, KeyRotateArgs, KeyTrustArgs, KeyUntrustArgs,
};
use pqvcs_cli_mutate::commands::git::SetupSigningArgs;
use pqvcs_cli_mutate::commands::sparse::{
    SparseAddArgs, SparseDisableArgs, SparseInitArgs, SparseListArgs, SparseSetArgs,
};
use pqvcs_cli_mutate::commands::stash::{
    StashApplyArgs, StashClearArgs, StashDropArgs, StashListArgs, StashPopArgs, StashPushArgs,
    StashShowArgs,
};
use pqvcs_cli_rehearse::commands::pr::{
    PrCheckArgs, PrCheckoutArgs, PrChecksArgs, PrCloseArgs, PrCommentsArgs, PrCreateArgs,
    PrDiffArgs, PrEditArgs, PrListArgs, PrMergeArgs, PrReadyArgs, PrReopenArgs, PrReplyArgs,
    PrResolveThreadArgs, PrReviewArgs, PrStatusArgs, PrSyncArgs, PrViewArgs,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::cli) enum NestedChild {
    OpLog,
    OpShow,
    OpDiff,
    OpRestore,
    OpAbandon,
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
    BundleCreate,
    BundleVerify,
    BundleListRefs,
    BundleImport,
    HostedPreview,
    HostedEnroll,
    HostedUnenroll,
    HostedStatus,
    HostedTrustPublisher,
    HostedPolicyImport,
    HostedDisableSync,
    HostedEnableSync,
    HostedLogout,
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
    GitRemote,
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
    PrReply,
    PrResolveThread,
    PrMerge,
    FileAnnotate,
    FileShow,
    FileList,
    FileSearch,
    FileUntrack,
    FileTrack,
    FileCheckIgnore,
    TagList,
    TagDescribe,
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
    KeyBackup,
    KeyRestore,
    RehearseInventory,
    RehearsePairs,
    RehearsePlan,
    RehearsePackage,
    RehearsePr,
    WorkspaceAdd,
    WorkspaceList,
    WorkspaceRoot,
    WorkspaceResolve,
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
    AgentCompare,
    AgentPromote,
    BranchList,
    BranchCreate,
    BranchSet,
    BranchRename,
    BranchTrack,
    BranchUntrack,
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
            (TopCommand::Op, "abandon") => Some(Self::OpAbandon),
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
            (TopCommand::Bundle, "create") => Some(Self::BundleCreate),
            (TopCommand::Bundle, "verify") => Some(Self::BundleVerify),
            (TopCommand::Bundle, "list-refs") => Some(Self::BundleListRefs),
            (TopCommand::Bundle, "import") => Some(Self::BundleImport),
            (TopCommand::Hosted, "preview") => Some(Self::HostedPreview),
            (TopCommand::Hosted, "enroll") => Some(Self::HostedEnroll),
            (TopCommand::Hosted, "unenroll") => Some(Self::HostedUnenroll),
            (TopCommand::Hosted, "status") => Some(Self::HostedStatus),
            (TopCommand::Hosted, "trust-publisher") => Some(Self::HostedTrustPublisher),
            (TopCommand::Hosted, "policy-import") => Some(Self::HostedPolicyImport),
            (TopCommand::Hosted, "disable-sync") => Some(Self::HostedDisableSync),
            (TopCommand::Hosted, "enable-sync") => Some(Self::HostedEnableSync),
            (TopCommand::Hosted, "logout") => Some(Self::HostedLogout),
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
            (TopCommand::Git, "remote") => Some(Self::GitRemote),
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
            (TopCommand::Pr, "reply") => Some(Self::PrReply),
            (TopCommand::Pr, "resolve-thread") => Some(Self::PrResolveThread),
            (TopCommand::Pr, "merge") => Some(Self::PrMerge),
            (TopCommand::File, "annotate") => Some(Self::FileAnnotate),
            (TopCommand::File, "show") => Some(Self::FileShow),
            (TopCommand::File, "list") => Some(Self::FileList),
            (TopCommand::File, "search") => Some(Self::FileSearch),
            (TopCommand::File, "untrack") => Some(Self::FileUntrack),
            (TopCommand::File, "track") => Some(Self::FileTrack),
            (TopCommand::File, "check-ignore") => Some(Self::FileCheckIgnore),
            (TopCommand::Tag, "list") => Some(Self::TagList),
            (TopCommand::Tag, "describe") => Some(Self::TagDescribe),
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
            (TopCommand::Key, "backup") => Some(Self::KeyBackup),
            (TopCommand::Key, "restore") => Some(Self::KeyRestore),
            (TopCommand::Rehearse, "inventory") => Some(Self::RehearseInventory),
            (TopCommand::Rehearse, "pairs") => Some(Self::RehearsePairs),
            (TopCommand::Rehearse, "plan") => Some(Self::RehearsePlan),
            (TopCommand::Rehearse, "package") => Some(Self::RehearsePackage),
            (TopCommand::Rehearse, "pr") => Some(Self::RehearsePr),
            (TopCommand::Workspace, "add") => Some(Self::WorkspaceAdd),
            (TopCommand::Workspace, "list") => Some(Self::WorkspaceList),
            (TopCommand::Workspace, "root") => Some(Self::WorkspaceRoot),
            (TopCommand::Workspace, "resolve") => Some(Self::WorkspaceResolve),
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
            (TopCommand::Agent, "compare") => Some(Self::AgentCompare),
            (TopCommand::Agent, "promote") => Some(Self::AgentPromote),
            (TopCommand::Branch, "list") => Some(Self::BranchList),
            (TopCommand::Branch, "create") => Some(Self::BranchCreate),
            (TopCommand::Branch, "set") => Some(Self::BranchSet),
            (TopCommand::Branch, "rename") => Some(Self::BranchRename),
            (TopCommand::Branch, "track") => Some(Self::BranchTrack),
            (TopCommand::Branch, "untrack") => Some(Self::BranchUntrack),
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
            Self::OpAbandon => OpAbandonArgs::augment_args(ClapCommand::new("abandon")),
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
            Self::BundleCreate => BundleCreateArgs::augment_args(ClapCommand::new("create")),
            Self::BundleVerify => BundleVerifyArgs::augment_args(ClapCommand::new("verify")),
            Self::BundleListRefs => BundleListRefsArgs::augment_args(ClapCommand::new("list-refs")),
            Self::BundleImport => BundleImportArgs::augment_args(ClapCommand::new("import")),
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
            Self::HostedLogout => LogoutArgs::augment_args(ClapCommand::new("logout")),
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
            Self::GitRemote => RemoteArgs::augment_args(ClapCommand::new("remote")),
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
            Self::PrReply => PrReplyArgs::augment_args(ClapCommand::new("reply")),
            Self::PrResolveThread => {
                PrResolveThreadArgs::augment_args(ClapCommand::new("resolve-thread"))
            }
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
            Self::TagDescribe => TagDescribeArgs::augment_args(ClapCommand::new("describe")),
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
            Self::KeyBackup => KeyBackupArgs::augment_args(ClapCommand::new("backup")),
            Self::KeyRestore => KeyRestoreArgs::augment_args(ClapCommand::new("restore")),
            Self::RehearseInventory => InventoryArgs::augment_args(ClapCommand::new("inventory")),
            Self::RehearsePairs => PairsArgs::augment_args(ClapCommand::new("pairs")),
            Self::RehearsePlan => PlanArgs::augment_args(ClapCommand::new("plan")),
            Self::RehearsePackage => PackageArgs::augment_args(ClapCommand::new("package")),
            Self::RehearsePr => PrArgs::augment_args(ClapCommand::new("pr")),
            Self::WorkspaceAdd => WorkspaceAddArgs::augment_args(ClapCommand::new("add")),
            Self::WorkspaceList => WorkspaceListArgs::augment_args(ClapCommand::new("list")),
            Self::WorkspaceRoot => WorkspaceRootArgs::augment_args(ClapCommand::new("root")),
            Self::WorkspaceResolve => {
                WorkspaceResolveArgs::augment_args(ClapCommand::new("resolve"))
            }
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
            Self::AgentCompare => AgentCompareArgs::augment_args(ClapCommand::new("compare")),
            Self::AgentPromote => AgentPromoteArgs::augment_args(ClapCommand::new("promote")),
            Self::BranchList => BranchListArgs::augment_args(ClapCommand::new("list")),
            Self::BranchCreate => BranchCreateArgs::augment_args(ClapCommand::new("create")),
            Self::BranchSet => BranchSetArgs::augment_args(ClapCommand::new("set")),
            Self::BranchRename => BranchRenameArgs::augment_args(ClapCommand::new("rename")),
            Self::BranchTrack => BranchTrackArgs::augment_args(ClapCommand::new("track")),
            Self::BranchUntrack => BranchUntrackArgs::augment_args(ClapCommand::new("untrack")),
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

    pub(super) fn about(self) -> &'static str {
        match self {
            Self::OpLog => "List operations newest first",
            Self::OpShow => "Show metadata, created revisions, working-copy change, and branch deltas for one operation",
            Self::OpDiff => "Compare repository state between two operations",
            Self::OpRestore => "Restore the repository and working copy to a past operation's output state",
            Self::OpAbandon => "Compact `.ord/oplog` by abandoning old prefix operations into a signed checkpoint",
            Self::ConfigList => "List configuration keys and values",
            Self::ConfigGet => "Read one configuration or preference key",
            Self::ConfigSet => "Update a mutable configuration or preference key",
            Self::ConfigUnset => "Reset a mutable configuration key or remove a preference key",
            Self::ConfigPath => "Print the path to the configuration or preferences file",
            Self::ProofCreate => "Create a proof-carrying change from the working copy",
            Self::ProofWarrant => "Issue a device-signed agent change warrant for an active agent run",
            Self::ProofVerify => "Verify one portable proof bundle offline (with optional local `--repo` or `--object-root` lookups)",
            Self::ProofProtect => "Compose a protected proof from explicit local evidence",
            Self::ProofShow => "Show IDs and producer-reported evidence without verifying acceptance",
            Self::BundleCreate => "Export a signed, self-contained revision range to an `.ordb` bundle file",
            Self::BundleVerify => "Verify a signed `.ordb` bundle offline without modifying the repository",
            Self::BundleListRefs => "List branches, tags, and tips packaged inside a signed `.ordb` bundle offline",
            Self::BundleImport => "Verify and import an `.ordb` bundle into the local repository",
            Self::HostedPreview => "Preview the exact enrollment scope and pin digest without writing anything",
            Self::HostedEnroll => "Install the previewed pin after repeating its digest",
            Self::HostedUnenroll => "Remove the local enrollment pin while keeping local proofs and staged policies",
            Self::HostedStatus => "Show the installed enrollment pin and sync state",
            Self::HostedTrustPublisher => "Validate and install a trusted policy publisher public key into `.ord/signers/`",
            Self::HostedPolicyImport => "Verify and activate a signed policy release from a local file",
            Self::HostedDisableSync => "Disable the offline local transfer gate without contacting a host or changing policy or local proofs",
            Self::HostedEnableSync => "Re-enable the offline local transfer gate for the pinned enrollment without contacting a host",
            Self::HostedLogout => "Remove local hosted credentials and clear credentials_path from `.ord/hosted-transport`",
            #[cfg(feature = "hosted-client")]
            Self::HostedLogin => "Authenticate via OIDC and obtain short-lived per-user mTLS credentials from the pinned appliance",
            #[cfg(feature = "hosted-client")]
            Self::HostedPolicyPull => "Fetch, verify, and activate the latest signed policy release from the pinned appliance over TLS",
            #[cfg(feature = "hosted-client")]
            Self::HostedProofPush => "Push a local `.ocp` change proof bundle to the pinned appliance over TLS",
            #[cfg(feature = "hosted-client")]
            Self::HostedSyncStatus => "Query remote policy sync status from the pinned appliance over TLS",
            Self::GitColocate => "Set up colocation with Git",
            Self::GitSync => "Import from and export to colocated Git",
            Self::GitClone => "Clone a Git repository and initialize Ordinality colocation in one step",
            Self::GitFetch => "Fetch from a Git remote and immediately sync remote-tracking refs into Ordinality",
            Self::GitPull => {
                "Fetch from a Git remote and integrate upstream commits into the active branch (`--ff-only` by default; pass `--rebase` or `--merge` when diverged)"
            }
            Self::GitPush => "Export local changes, push to a Git remote, and sync updated remote-tracking refs",
            Self::GitRemote => "List, add, remove, rename, update URLs, or inspect Git remotes in a colocated repository",
            Self::GitLfs => "Delegate Git LFS operations and keep Ordinality synchronized",
            Self::GitSubmodule => "Delegate Git submodule operations and keep Ordinality synchronized",
            Self::GitSparse => "Manage Git sparse-checkout patterns in a colocated repository",
            Self::GitMapping => "List every Git commit the Repository records, with its Revision",
            Self::GitSetupSigning => {
                "Configure forge-compatible SSH (or dual SSH + .pqsig) Git commit and tag signing"
            }
            Self::PrCheck => "Run local read-only readiness checks (verify, provenance, rehearsal, proof)",
            Self::PrList => "List pull requests or merge requests on the detected forge",
            Self::PrView => "View metadata and diff for a pull request or merge request",
            Self::PrComments => {
                "Inspect review decisions, top-level comments, and inline review threads"
            }
            Self::PrCreate => "Create a single or stacked pull request / merge request",
            Self::PrSync => "Sync a local PR/MR stack after upstream merges (fetch, prune, rebase, push, retarget)",
            Self::PrCheckout => "Check out a pull request or merge request branch locally",
            Self::PrChecks => "Show CI check or pipeline statuses for a pull request or merge request",
            Self::PrEdit => "Edit title, body, base branch, or labels on a pull request or merge request",
            Self::PrClose => "Close an open pull request or merge request",
            Self::PrReopen => "Reopen a closed pull request or merge request",
            Self::PrReady => "Mark a draft pull request or merge request ready for review (or convert back to draft)",
            Self::PrDiff => "Print the unified diff for a pull request or merge request",
            Self::PrStatus => "Show pull/merge request status for the current branch and authenticated user",
            Self::PrReview => "Submit a review (approve, comment, request changes, or inline comment) on a request",
            Self::PrReply => "Reply to an existing inline review thread",
            Self::PrResolveThread => "Resolve or unresolve an existing inline review thread",
            Self::PrMerge => "Merge a pull request or merge request",
            Self::FileAnnotate => "Attribute each line of a file to its originating revision and signer",
            Self::FileShow => "Print the raw contents of a file at a revision without modifying the working copy",
            Self::FileList => "List tracked files in a revision tree in sorted order",
            Self::FileSearch => "Search tracked text files in a revision tree for a pattern",
            Self::FileUntrack => "Stop tracking ignored files in `@` while keeping them on disk",
            Self::FileTrack => "Snapshot untracked or oversized files into `@` without running `ord save`",
            Self::FileCheckIgnore => {
                "Check which ignore rule matches a path and whether it is tracked (read-only)"
            }
            Self::TagList => "List tags in the current view",
            Self::TagDescribe => "Describe a revision using the nearest reachable tag",
            Self::TagSet => "Create or move a tag pointing to a saved revision",
            Self::TagShow => "Show metadata and message for a tag",
            Self::TagVerify => "Verify the signature of a signed tag",
            Self::TagDelete => "Delete a tag from the current view",
            Self::KeyExport => "Export the current device public key (or a repository signer) in pqvcs/publickey/v1 format",
            Self::KeyExportManifest => "Export or update a plain-text team signer manifest for the active device key or repository signers",
            Self::KeyImport => "Import a team signer manifest into the local or user-global trust store",
            Self::KeyRotate => "Archive the current device key and generate a fresh device keypair for the active profile",
            Self::KeyRevoke => "Mark a signer Key_ID as revoked in the trust store without deleting repository signer files",
            Self::KeyList => "List the active device key, repository signers, and local trust store entries",
            Self::KeyLabel => "Assign a human-readable label to a signer Key_ID",
            Self::KeyTrust => "Mark a signer key (by public key file or Key_ID) as locally trusted",
            Self::KeyUntrust => "Clear local trust for a signer Key_ID without deleting repository signer files",
            Self::KeyBackup => "Write a passphrase-encrypted backup of the active device signing key",
            Self::KeyRestore => "Restore a device signing key from a passphrase-encrypted backup after verifying its Key_ID",
            Self::RehearseInventory => "List integration candidates and their availability. Writes nothing",
            Self::RehearsePairs => "Merge every candidate onto one base, then every pair, in memory. Writes nothing",
            Self::RehearsePlan => "Run the full read-only rehearsal pipeline (pairs, bounded groups, conflict graph, and verified repair waves) in one in-memory overlay",
            Self::RehearsePackage => "Emit a digest-bound, advice-only repair package for one conflicted candidate (`pqvcs/repair-package/v1` JSON or plain text)",
            Self::RehearsePr => "Inspect one pull request or merge request's metadata and diff via `gh`, `glab`, `tea`, or `az` (read-only)",
            Self::WorkspaceAdd => "Add a new secondary workspace (and linked Git worktree when colocated)",
            Self::WorkspaceList => "List workspaces tracked in the repository View",
            Self::WorkspaceRoot => "Print the root directory path of the current or named workspace",
            Self::WorkspaceResolve => "Resolve a single workspace's path, availability, and staleness in O(1) (read-only)",
            Self::WorkspaceRename => "Rename a secondary workspace in the View, local registry, and workspace pointer",
            Self::WorkspaceRemove => "Remove a secondary workspace directory, registry entry, and View entry",
            Self::WorkspaceForget => "Stop tracking a secondary workspace in the repository View",
            Self::WorkspacePrune => "Prune stale secondary workspaces whose directories no longer exist on disk",
            Self::WorkspaceUpdateStale => "Update a stale workspace working copy to match its current revision in the View",
            Self::ShelvePush => "Snapshot uncommitted edits into a named signed stash and restore the working copy to `@-`",
            Self::ShelveList => "List active signed stashes and any legacy local shelves",
            Self::ShelveShow => "Show the diff stored in a named stash or legacy shelf",
            Self::ShelveApply => "Reapply a named stash or legacy shelf onto the working copy using 3-way merge (keeping it)",
            Self::ShelvePop => "Reapply a named stash or legacy shelf using 3-way merge and drop it",
            Self::ShelveDrop => "Drop a named stash or legacy shelf",
            Self::BisectStart => "Start a bisect session between known good and bad revisions",
            Self::BisectGood => "Mark the current (or specified) revision as good",
            Self::BisectBad => "Mark the current (or specified) revision as bad",
            Self::BisectSkip => "Skip the current (or specified) revision(s)",
            Self::BisectRun => "Run a command automatically on candidate revisions to isolate the culprit",
            Self::BisectStatus => "Show the current bisect session bounds, progress, and step history",
            Self::BisectReset => "End the bisect session and restore the original working-copy tree",
            Self::AgentList => "List recorded agent runs",
            Self::AgentShow => "Show metadata and changed files for one agent run",
            Self::AgentDiff => "Show unified diffs or file stats for one agent run",
            Self::AgentPolicy => "Show the resolved effective agent guardrails and their source layers",
            Self::AgentClose => "Explicitly close one or all dead agent runs",
            Self::AgentWatch => {
                "Watch an active agent run and stream live read-only working-copy changes"
            }
            Self::AgentReview => {
                "Interactively review hunks from a finished agent run and optionally save"
            }
            Self::AgentCheckpoint => "Create, list, show, or diff named checkpoints for an agent run",
            Self::AgentRollback => "Roll back an agent run to a named checkpoint or run start",
            Self::AgentCompare => "Compare two or more recorded agent runs side by side",
            Self::AgentPromote => "Promote a finished winning agent run into the current workspace",
            Self::BranchList => "List local branches in the current view",
            Self::BranchCreate => "Create a new local branch pointing to a saved revision",
            Self::BranchSet => "Create or move a local branch pointing to a saved revision",
            Self::BranchRename => {
                "Rename a local branch (defaults to the active branch when `<old>` is omitted)"
            }
            Self::BranchTrack => {
                "Configure upstream tracking for a local branch in colocated `.git/config`"
            }
            Self::BranchUntrack => {
                "Clear upstream tracking for a local branch in colocated `.git/config`"
            }
            Self::BranchDelete => "Delete a local branch from the current view",
            Self::StashPush => "Stash uncommitted working-copy edits and reset the working copy to `@-`",
            Self::StashPop => "Apply a stashed change onto the working copy and remove it from the stash stack",
            Self::StashApply => "Apply a stashed change onto the working copy without removing it from the stash stack",
            Self::StashShow => "Show the diff stored in a stash entry",
            Self::StashList => "List active stashes (and any legacy shelves), newest first",
            Self::StashDrop => {
                "Remove a stashed entry from the active stash stack without applying it"
            }
            Self::StashClear => "Drop all active signed stashes from the stash stack",
            Self::SparseInit => "Initialize Git sparse-checkout in a colocated repository",
            Self::SparseSet => "Replace the active sparse-checkout patterns or cone directories",
            Self::SparseAdd => "Add patterns or cone directories to the active sparse-checkout list",
            Self::SparseList => "List active sparse-checkout patterns and skip-worktree index entries",
            Self::SparseDisable => "Disable sparse-checkout and materialize the full working tree",
        }
    }
}
