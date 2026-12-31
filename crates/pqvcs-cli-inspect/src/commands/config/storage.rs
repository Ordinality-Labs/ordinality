//! Repository storage configuration keys (`.ord/config`) and formatting helpers.

use pqvcs_kernel::crypto::keys::Profile;

use crate::json::{JsonObject, JsonSink};
use crate::prefs::PrefScope;
use crate::repo::Config;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ConfigKey {
    Format,
    Repository,
    Hash,
    Profile,
    CaseInsensitive,
    Normalization,
    MaxNewFileSize,
    GitProvenanceTrailers,
    Mergetool,
    PreSaveHook,
    CommitMsgHook,
    PostSaveHook,
    PrePushHook,
    AllowTrackedPreSaveHook,
    AllowTrackedHooks,
    GitPreCommitHook,
    GitHooks,
    GitPrePushHook,
    HookTimeoutSeconds,
    LockTimeoutMs,
    AutoPackLooseObjects,
    AutoPackLooseBytes,
}

pub(super) const ALL_STORAGE_KEYS: [ConfigKey; 22] = [
    ConfigKey::Format,
    ConfigKey::Repository,
    ConfigKey::Hash,
    ConfigKey::Profile,
    ConfigKey::CaseInsensitive,
    ConfigKey::Normalization,
    ConfigKey::MaxNewFileSize,
    ConfigKey::GitProvenanceTrailers,
    ConfigKey::Mergetool,
    ConfigKey::PreSaveHook,
    ConfigKey::CommitMsgHook,
    ConfigKey::PostSaveHook,
    ConfigKey::PrePushHook,
    ConfigKey::AllowTrackedPreSaveHook,
    ConfigKey::AllowTrackedHooks,
    ConfigKey::GitPreCommitHook,
    ConfigKey::GitHooks,
    ConfigKey::GitPrePushHook,
    ConfigKey::HookTimeoutSeconds,
    ConfigKey::LockTimeoutMs,
    ConfigKey::AutoPackLooseObjects,
    ConfigKey::AutoPackLooseBytes,
];

/// Returns all repository storage configuration key names with their mutability
/// flag (`true` if mutable via `ord config set`, `false` if fixed at init).
pub fn storage_key_catalog() -> Vec<(&'static str, bool)> {
    ALL_STORAGE_KEYS
        .iter()
        .map(|key| (key.as_str(), key.is_mutable()))
        .collect()
}

impl ConfigKey {
    pub(super) fn parse(key: &str) -> Option<Self> {
        match key {
            "format" => Some(Self::Format),
            "repository" => Some(Self::Repository),
            "hash" => Some(Self::Hash),
            "profile" => Some(Self::Profile),
            "case_insensitive" => Some(Self::CaseInsensitive),
            "normalization" => Some(Self::Normalization),
            "max_new_file_size" => Some(Self::MaxNewFileSize),
            "git_provenance_trailers" => Some(Self::GitProvenanceTrailers),
            "mergetool" => Some(Self::Mergetool),
            "pre_save_hook" => Some(Self::PreSaveHook),
            "commit_msg_hook" => Some(Self::CommitMsgHook),
            "post_save_hook" => Some(Self::PostSaveHook),
            "pre_push_hook" => Some(Self::PrePushHook),
            "allow_tracked_pre_save_hook" => Some(Self::AllowTrackedPreSaveHook),
            "allow_tracked_hooks" => Some(Self::AllowTrackedHooks),
            "git_pre_commit_hook" => Some(Self::GitPreCommitHook),
            "git_hooks" => Some(Self::GitHooks),
            "git_pre_push_hook" => Some(Self::GitPrePushHook),
            "hook_timeout_seconds" => Some(Self::HookTimeoutSeconds),
            "lock_timeout_ms" => Some(Self::LockTimeoutMs),
            "auto_pack_loose_objects" => Some(Self::AutoPackLooseObjects),
            "auto_pack_loose_bytes" => Some(Self::AutoPackLooseBytes),
            _ => None,
        }
    }

    pub(super) fn as_str(self) -> &'static str {
        match self {
            Self::Format => "format",
            Self::Repository => "repository",
            Self::Hash => "hash",
            Self::Profile => "profile",
            Self::CaseInsensitive => "case_insensitive",
            Self::Normalization => "normalization",
            Self::MaxNewFileSize => "max_new_file_size",
            Self::GitProvenanceTrailers => "git_provenance_trailers",
            Self::Mergetool => "mergetool",
            Self::PreSaveHook => "pre_save_hook",
            Self::CommitMsgHook => "commit_msg_hook",
            Self::PostSaveHook => "post_save_hook",
            Self::PrePushHook => "pre_push_hook",
            Self::AllowTrackedPreSaveHook => "allow_tracked_pre_save_hook",
            Self::AllowTrackedHooks => "allow_tracked_hooks",
            Self::GitPreCommitHook => "git_pre_commit_hook",
            Self::GitHooks => "git_hooks",
            Self::GitPrePushHook => "git_pre_push_hook",
            Self::HookTimeoutSeconds => "hook_timeout_seconds",
            Self::LockTimeoutMs => "lock_timeout_ms",
            Self::AutoPackLooseObjects => "auto_pack_loose_objects",
            Self::AutoPackLooseBytes => "auto_pack_loose_bytes",
        }
    }

    pub(super) fn is_mutable(self) -> bool {
        matches!(
            self,
            Self::MaxNewFileSize
                | Self::GitProvenanceTrailers
                | Self::Mergetool
                | Self::PreSaveHook
                | Self::CommitMsgHook
                | Self::PostSaveHook
                | Self::PrePushHook
                | Self::AllowTrackedPreSaveHook
                | Self::AllowTrackedHooks
                | Self::GitPreCommitHook
                | Self::GitHooks
                | Self::GitPrePushHook
                | Self::HookTimeoutSeconds
                | Self::LockTimeoutMs
                | Self::AutoPackLooseObjects
                | Self::AutoPackLooseBytes
        )
    }

    pub(super) fn immutability_reason(self) -> Option<&'static str> {
        match self {
            Self::Format => Some("repository format version is fixed when the repository is created"),
            Self::Repository => {
                Some("repository identity is bound into signed operations and delegations")
            }
            Self::Hash => {
                Some("object IDs and the operation log depend on the repository hash algorithm")
            }
            Self::Profile => Some("signature profile is fixed for repository verification"),
            Self::CaseInsensitive => {
                Some("filesystem case folding is probed from the working copy disk at initialization")
            }
            Self::Normalization => Some(
                "filesystem Unicode normalization is probed from the working copy disk at initialization",
            ),
            Self::MaxNewFileSize
            | Self::GitProvenanceTrailers
            | Self::Mergetool
            | Self::PreSaveHook
            | Self::CommitMsgHook
            | Self::PostSaveHook
            | Self::PrePushHook
            | Self::AllowTrackedPreSaveHook
            | Self::AllowTrackedHooks
            | Self::GitPreCommitHook
            | Self::GitHooks
            | Self::GitPrePushHook
            | Self::HookTimeoutSeconds
            | Self::LockTimeoutMs
            | Self::AutoPackLooseObjects
            | Self::AutoPackLooseBytes => None,
        }
    }

    pub(super) fn format_value(self, config: &Config) -> String {
        match self {
            Self::Format => config.format.to_string(),
            Self::Repository => hex::encode(config.repository),
            Self::Hash => config.hash.name().to_owned(),
            Self::Profile => profile_name(config.profile).to_owned(),
            Self::CaseInsensitive => config.case_insensitive.to_string(),
            Self::Normalization => config.normalization.as_str().to_owned(),
            Self::MaxNewFileSize => config.max_new_file_size.to_string(),
            Self::GitProvenanceTrailers => config.git_provenance_trailers.to_string(),
            Self::Mergetool => config.mergetool.clone().unwrap_or_default(),
            Self::PreSaveHook => config.pre_save_hook.clone().unwrap_or_default(),
            Self::CommitMsgHook => config.commit_msg_hook.clone().unwrap_or_default(),
            Self::PostSaveHook => config.post_save_hook.clone().unwrap_or_default(),
            Self::PrePushHook => config.pre_push_hook.clone().unwrap_or_default(),
            Self::AllowTrackedPreSaveHook => config.allow_tracked_pre_save_hook.to_string(),
            Self::AllowTrackedHooks => config.allow_tracked_hooks.to_string(),
            Self::GitPreCommitHook => config.git_pre_commit_hook.to_string(),
            Self::GitHooks => config.git_hooks.to_string(),
            Self::GitPrePushHook => config.git_pre_push_hook.to_string(),
            Self::HookTimeoutSeconds => config.hook_timeout_seconds.to_string(),
            Self::LockTimeoutMs => config
                .lock_timeout_ms
                .map(|ms| ms.to_string())
                .unwrap_or_default(),
            Self::AutoPackLooseObjects => config.auto_pack_loose_objects.to_string(),
            Self::AutoPackLooseBytes => config.auto_pack_loose_bytes.to_string(),
        }
    }

    pub(super) fn write_json_field<S: JsonSink>(
        self,
        obj: &mut JsonObject<'_, S>,
        name: &str,
        config: &Config,
    ) {
        match self {
            Self::Format => obj.field_u64(name, config.format),
            Self::Repository => obj.field_str(name, &hex::encode(config.repository)),
            Self::Hash => obj.field_str(name, config.hash.name()),
            Self::Profile => obj.field_str(name, profile_name(config.profile)),
            Self::CaseInsensitive => obj.field_bool(name, config.case_insensitive),
            Self::Normalization => obj.field_str(name, config.normalization.as_str()),
            Self::MaxNewFileSize => obj.field_u64(name, config.max_new_file_size),
            Self::GitProvenanceTrailers => obj.field_bool(name, config.git_provenance_trailers),
            Self::Mergetool => obj.field_opt_str(name, config.mergetool.as_deref()),
            Self::PreSaveHook => obj.field_opt_str(name, config.pre_save_hook.as_deref()),
            Self::CommitMsgHook => obj.field_opt_str(name, config.commit_msg_hook.as_deref()),
            Self::PostSaveHook => obj.field_opt_str(name, config.post_save_hook.as_deref()),
            Self::PrePushHook => obj.field_opt_str(name, config.pre_push_hook.as_deref()),
            Self::AllowTrackedPreSaveHook => {
                obj.field_bool(name, config.allow_tracked_pre_save_hook);
            }
            Self::AllowTrackedHooks => obj.field_bool(name, config.allow_tracked_hooks),
            Self::GitPreCommitHook => obj.field_bool(name, config.git_pre_commit_hook),
            Self::GitHooks => obj.field_bool(name, config.git_hooks),
            Self::GitPrePushHook => obj.field_bool(name, config.git_pre_push_hook),
            Self::HookTimeoutSeconds => obj.field_u64(name, config.hook_timeout_seconds),
            Self::LockTimeoutMs => obj.field_opt_u64(name, config.lock_timeout_ms),
            Self::AutoPackLooseObjects => obj.field_u64(name, config.auto_pack_loose_objects),
            Self::AutoPackLooseBytes => obj.field_u64(name, config.auto_pack_loose_bytes),
        }
    }
}

fn profile_name(profile: Profile) -> &'static str {
    match profile {
        Profile::Default => "default",
        Profile::Strict => "strict",
    }
}

pub(super) fn write_storage_entry<S: JsonSink>(
    obj: &mut JsonObject<'_, S>,
    key: ConfigKey,
    config: &Config,
) {
    obj.field_str("key", key.as_str());
    key.write_json_field(obj, "value", config);
    obj.field_bool("mutable", key.is_mutable());
    obj.field_str("scope", PrefScope::Repo.as_str());
}

pub(super) fn write_storage_fields<S: JsonSink>(obj: &mut JsonObject<'_, S>, cfg: &Config) {
    for key in ALL_STORAGE_KEYS {
        key.write_json_field(obj, key.as_str(), cfg);
    }
}
