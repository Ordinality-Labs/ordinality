//! `ord config`: inspect and safely update `.ord/config` and layered user /
//! repository preferences.
//!
//! Repository storage configuration in `.ord/config` remains strict: only the
//! initialization and hook keys are accepted and only `max_new_file_size`,
//! `git_provenance_trailers`, `mergetool`, `pre_save_hook`,
//! `allow_tracked_pre_save_hook`, and `git_pre_commit_hook` are mutable. User
//! preferences (`core.editor`, `user.name`, `user.email`, `merge.tool`,
//! `merge.tool_cmd`, `log.default_revset`, `log.template`, `agent.default_name`,
//! `agent.default_hours`, `agent.default_scope`, `agent.deny_paths`,
//! `agent.profile.<name>.<name|hours|scope|deny_paths>`,
//! `alias.<name>`, `revset-alias.<name>`) live in separate user-global and
//! repository-local preference files written atomically.

use clap::{Args, Subcommand};
use pqvcs_kernel::crypto::keys::Profile;

use crate::commands::{editor, mergetool, RunContext};
use crate::error::CliError;
use crate::json::{self, JsonObject, JsonSink};
use crate::prefs::{
    global_preferences_path, local_preferences_path, read_preferences_if_exists,
    read_tracked_preferences_if_exists, tokenize_alias_value, tracked_preferences_path,
    validate_agent_pref_value, validate_tracked_key, write_preferences, write_tracked_preferences,
    LayeredPreferences, LogTemplate, PrefKey, PrefScope, Preferences,
};
use crate::repo::{
    bad, parse_bool_setting, parse_hook_command, parse_size, Config, LockMode, Repo,
    DEFAULT_AUTO_PACK_LOOSE_BYTES, DEFAULT_AUTO_PACK_LOOSE_OBJECTS,
    DEFAULT_GIT_PROVENANCE_TRAILERS, DEFAULT_HOOK_TIMEOUT_SECONDS, DEFAULT_MAX_NEW_FILE_SIZE,
};

/// Subcommands of `ord config`.
#[derive(Debug, Subcommand)]
pub enum ConfigCommand {
    /// List configuration keys and values.
    List(ConfigListArgs),
    /// Read one configuration or preference key.
    Get(ConfigGetArgs),
    /// Update a mutable configuration or preference key.
    Set(ConfigSetArgs),
    /// Reset a mutable configuration key or remove a preference key.
    Unset(ConfigUnsetArgs),
    /// Print the path to the configuration or preferences file.
    Path(ConfigPathArgs),
}

/// Scope selection shared across `ord config` subcommands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ConfigScope {
    Auto,
    Tracked,
    Global,
    Local,
}

impl ConfigScope {
    fn from_flags(global: bool, local: bool, tracked: bool) -> Self {
        if tracked {
            Self::Tracked
        } else if global {
            Self::Global
        } else if local {
            Self::Local
        } else {
            Self::Auto
        }
    }
}

/// Arguments of `ord config list`.
#[derive(Debug, Args)]
pub struct ConfigListArgs {
    /// Operate on user-global preferences (works outside a repository).
    #[arg(long, conflicts_with_all = ["local", "tracked"])]
    pub global: bool,
    /// Operate on repository-local configuration and preferences.
    #[arg(long, conflicts_with_all = ["global", "tracked"])]
    pub local: bool,
    /// Operate on tracked repository preferences (`.ordconfig`).
    #[arg(long, conflicts_with_all = ["global", "local"])]
    pub tracked: bool,
}

/// Arguments of `ord config get`.
#[derive(Debug, Args)]
pub struct ConfigGetArgs {
    /// Configuration or preference key to read.
    pub key: String,
    /// Operate on user-global preferences (works outside a repository).
    #[arg(long, conflicts_with_all = ["local", "tracked"])]
    pub global: bool,
    /// Operate on repository-local configuration and preferences.
    #[arg(long, conflicts_with_all = ["global", "tracked"])]
    pub local: bool,
    /// Operate on tracked repository preferences (`.ordconfig`).
    #[arg(long, conflicts_with_all = ["global", "local"])]
    pub tracked: bool,
}

/// Arguments of `ord config set`.
#[derive(Debug, Args)]
pub struct ConfigSetArgs {
    /// Configuration or preference key to update.
    pub key: String,
    /// New value for the key.
    #[arg(allow_hyphen_values = true)]
    pub value: String,
    /// Write to user-global preferences (works outside a repository).
    #[arg(long, conflicts_with_all = ["local", "tracked"])]
    pub global: bool,
    /// Write to repository-local configuration or preferences.
    #[arg(long, conflicts_with_all = ["global", "tracked"])]
    pub local: bool,
    /// Write to tracked repository preferences (`.ordconfig`).
    #[arg(long, conflicts_with_all = ["global", "local"])]
    pub tracked: bool,
}

/// Arguments of `ord config unset`.
#[derive(Debug, Args)]
pub struct ConfigUnsetArgs {
    /// Configuration key to reset or preference key to remove.
    pub key: String,
    /// Remove from user-global preferences (works outside a repository).
    #[arg(long, conflicts_with_all = ["local", "tracked"])]
    pub global: bool,
    /// Remove from repository-local configuration or preferences.
    #[arg(long, conflicts_with_all = ["global", "tracked"])]
    pub local: bool,
    /// Remove from tracked repository preferences (`.ordconfig`).
    #[arg(long, conflicts_with_all = ["global", "local"])]
    pub tracked: bool,
}

/// Arguments of `ord config path`.
#[derive(Debug, Args)]
pub struct ConfigPathArgs {
    /// Print the user-global preferences file path (works outside a repository).
    #[arg(long, conflicts_with_all = ["local", "tracked"])]
    pub global: bool,
    /// Print the repository-local preferences file path.
    #[arg(long, conflicts_with_all = ["global", "tracked"])]
    pub local: bool,
    /// Print the tracked repository preferences file path (`.ordconfig`).
    #[arg(long, conflicts_with_all = ["global", "local"])]
    pub tracked: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ConfigKey {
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

const ALL_STORAGE_KEYS: [ConfigKey; 22] = [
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

impl ConfigKey {
    fn parse(key: &str) -> Option<Self> {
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

    fn as_str(self) -> &'static str {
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

    fn is_mutable(self) -> bool {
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

    fn immutability_reason(self) -> Option<&'static str> {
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

    fn format_value(self, config: &Config) -> String {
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

    fn write_json_field<S: JsonSink>(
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

/// Dispatches `ord config`.
pub fn config(command: &ConfigCommand, ctx: &RunContext) -> Result<(), CliError> {
    match command {
        ConfigCommand::List(args) => list(args, ctx),
        ConfigCommand::Get(args) => get(args, ctx),
        ConfigCommand::Set(args) => set(args, ctx),
        ConfigCommand::Unset(args) => unset(args, ctx),
        ConfigCommand::Path(args) => path(args, ctx),
    }
}

fn write_storage_entry<S: JsonSink>(obj: &mut JsonObject<'_, S>, key: ConfigKey, config: &Config) {
    obj.field_str("key", key.as_str());
    key.write_json_field(obj, "value", config);
    obj.field_bool("mutable", key.is_mutable());
    obj.field_str("scope", PrefScope::Repo.as_str());
}

fn write_text_entry<S: JsonSink>(
    obj: &mut JsonObject<'_, S>,
    key: &str,
    value: &str,
    mutable: bool,
    scope: PrefScope,
) {
    obj.field_str("key", key);
    obj.field_str("value", value);
    obj.field_bool("mutable", mutable);
    obj.field_str("scope", scope.as_str());
}

fn write_storage_fields<S: JsonSink>(obj: &mut JsonObject<'_, S>, cfg: &Config) {
    for key in ALL_STORAGE_KEYS {
        key.write_json_field(obj, key.as_str(), cfg);
    }
}

fn discover_tracked_path(ctx: &RunContext) -> Result<std::path::PathBuf, CliError> {
    let repo_dir = Repo::discover_dir(ctx.repo_dir())?.ok_or(CliError::NoRepository)?;
    let repo_root = repo_dir.parent().ok_or(CliError::NoRepository)?;
    Ok(tracked_preferences_path(repo_root))
}

fn list(args: &ConfigListArgs, ctx: &RunContext) -> Result<(), CliError> {
    let scope = ConfigScope::from_flags(args.global, args.local, args.tracked);
    match scope {
        ConfigScope::Tracked => {
            let tracked_path = discover_tracked_path(ctx)?;
            let prefs = read_tracked_preferences_if_exists(&tracked_path)?;
            if ctx.is_json() {
                json::print_success_stream(ctx, "config list", |w| {
                    w.object(|obj| {
                        obj.field_array("entries", |arr| {
                            for (k, v) in prefs.iter() {
                                arr.object(|entry| {
                                    write_text_entry(
                                        entry,
                                        &k.as_key_string(),
                                        v,
                                        true,
                                        PrefScope::Tracked,
                                    );
                                });
                            }
                        });
                        obj.field_str("scope", PrefScope::Tracked.as_str());
                    });
                })
            } else {
                super::log::print(&prefs.render(), ctx)
            }
        }
        ConfigScope::Global => {
            let global_path = global_preferences_path()?;
            let prefs = read_preferences_if_exists(&global_path)?;
            if ctx.is_json() {
                json::print_success_stream(ctx, "config list", |w| {
                    w.object(|obj| {
                        obj.field_array("entries", |arr| {
                            for (k, v) in prefs.iter() {
                                arr.object(|entry| {
                                    write_text_entry(
                                        entry,
                                        &k.as_key_string(),
                                        v,
                                        true,
                                        PrefScope::Global,
                                    );
                                });
                            }
                        });
                        obj.field_str("scope", PrefScope::Global.as_str());
                    });
                })
            } else {
                super::log::print(&prefs.render(), ctx)
            }
        }
        ConfigScope::Local => {
            let repo = ctx.open_repo_without_oplog_check(LockMode::Read)?;
            let cfg = repo.config();
            let local_prefs = read_preferences_if_exists(&local_preferences_path(repo.dir()))?;
            if ctx.is_json() {
                json::print_success_stream(ctx, "config list", |w| {
                    w.object(|obj| {
                        write_storage_fields(obj, cfg);
                        obj.field_array("entries", |arr| {
                            for key in ALL_STORAGE_KEYS {
                                arr.object(|entry| write_storage_entry(entry, key, cfg));
                            }
                            for (key, value) in local_prefs.iter() {
                                arr.object(|entry| {
                                    write_text_entry(
                                        entry,
                                        &key.as_key_string(),
                                        value,
                                        true,
                                        PrefScope::Local,
                                    );
                                });
                            }
                        });
                        obj.field_str("scope", PrefScope::Local.as_str());
                    });
                })
            } else {
                let mut out = cfg.render();
                out.push_str(&local_prefs.render());
                super::log::print(&out, ctx)
            }
        }
        ConfigScope::Auto => {
            let repo = ctx.open_repo_without_oplog_check(LockMode::Read)?;
            let cfg = repo.config();
            let layered = LayeredPreferences::load(Some(repo.dir()))?;
            let pref_entries = layered.effective_entries();
            if ctx.is_json() {
                json::print_success_stream(ctx, "config list", |w| {
                    w.object(|obj| {
                        write_storage_fields(obj, cfg);
                        obj.field_array("entries", |arr| {
                            for key in ALL_STORAGE_KEYS {
                                arr.object(|entry| write_storage_entry(entry, key, cfg));
                            }
                            for (key, value, src_scope) in &pref_entries {
                                arr.object(|entry| {
                                    write_text_entry(entry, key, value, true, *src_scope);
                                });
                            }
                        });
                        obj.field_str("scope", "merged");
                    });
                })
            } else {
                let mut out = cfg.render();
                for (key, value, _) in pref_entries {
                    out.push_str(&key);
                    out.push_str(" = ");
                    out.push_str(&value);
                    out.push('\n');
                }
                super::log::print(&out, ctx)
            }
        }
    }
}

fn get(args: &ConfigGetArgs, ctx: &RunContext) -> Result<(), CliError> {
    let scope = ConfigScope::from_flags(args.global, args.local, args.tracked);
    if let Some(key) = ConfigKey::parse(&args.key) {
        if scope == ConfigScope::Global {
            return Err(bad(
                key.as_str(),
                "repository storage config keys are not available in --global scope",
            ));
        }
        if scope == ConfigScope::Tracked {
            return Err(bad(
                key.as_str(),
                "repository storage config keys are not available in --tracked scope",
            ));
        }
        let repo = ctx.open_repo_without_oplog_check(LockMode::Read)?;
        let cfg = repo.config();
        if ctx.is_json() {
            return json::print_success_stream(ctx, "config get", |w| {
                w.object(|obj| {
                    obj.field_str("key", key.as_str());
                    key.write_json_field(obj, "value", cfg);
                    obj.field_bool("mutable", key.is_mutable());
                    if scope == ConfigScope::Local {
                        obj.field_str("scope", PrefScope::Repo.as_str());
                    }
                });
            });
        }
        let line = format!("{}\n", key.format_value(cfg));
        return super::log::print(&line, ctx);
    }

    let pref_key = PrefKey::parse(&args.key)?;
    let (value, active_scope) = match scope {
        ConfigScope::Tracked => {
            validate_tracked_key(&pref_key)?;
            let tracked_path = discover_tracked_path(ctx)?;
            let prefs = read_tracked_preferences_if_exists(&tracked_path)?;
            let value = prefs
                .get(&pref_key)
                .ok_or_else(|| bad(&args.key, "not set"))?
                .to_owned();
            (value, PrefScope::Tracked)
        }
        ConfigScope::Global => {
            let global_path = global_preferences_path()?;
            let prefs = read_preferences_if_exists(&global_path)?;
            let value = prefs
                .get(&pref_key)
                .ok_or_else(|| bad(&args.key, "not set"))?
                .to_owned();
            (value, PrefScope::Global)
        }
        ConfigScope::Local => {
            let repo_dir = Repo::discover_dir(ctx.repo_dir())?.ok_or(CliError::NoRepository)?;
            let prefs = read_preferences_if_exists(&local_preferences_path(&repo_dir))?;
            let value = prefs
                .get(&pref_key)
                .ok_or_else(|| bad(&args.key, "not set"))?
                .to_owned();
            (value, PrefScope::Local)
        }
        ConfigScope::Auto => {
            let repo_dir = Repo::discover_dir(ctx.repo_dir())?;
            let layered = LayeredPreferences::load(repo_dir.as_deref())?;
            layered
                .effective_get(&pref_key)
                .ok_or_else(|| bad(&args.key, "not set"))?
        }
    };

    if ctx.is_json() {
        json::print_success_stream(ctx, "config get", |w| {
            w.object(|obj| {
                write_text_entry(obj, &pref_key.as_key_string(), &value, true, active_scope);
            });
        })
    } else {
        let line = format!("{value}\n");
        super::log::print(&line, ctx)
    }
}

enum ParsedUpdate {
    MaxNewFileSize(u64),
    GitProvenanceTrailers(bool),
    Mergetool(String),
    PreSaveHook(String),
    CommitMsgHook(String),
    PostSaveHook(String),
    PrePushHook(String),
    AllowTrackedPreSaveHook(bool),
    AllowTrackedHooks(bool),
    GitPreCommitHook(bool),
    GitHooks(bool),
    GitPrePushHook(bool),
    HookTimeoutSeconds(u64),
    LockTimeoutMs(u64),
    AutoPackLooseObjects(u64),
    AutoPackLooseBytes(u64),
}

fn validate_pref_value(
    key: &PrefKey,
    value: &str,
    existing_tool_cmd: Option<&str>,
) -> Result<(), CliError> {
    let key_str = key.as_key_string();
    crate::prefs::validate_raw_value(&key_str, value)?;
    match key {
        PrefKey::CoreEditor => editor::validate_editor_value(value),
        PrefKey::UserName | PrefKey::UserEmail => {
            if value.trim().is_empty() {
                return Err(bad(&key_str, "value cannot be empty or whitespace-only"));
            }
            Ok(())
        }
        PrefKey::MergeTool => mergetool::validate_tool(value, existing_tool_cmd),
        PrefKey::MergeToolCmd => mergetool::validate_tool_cmd(value),
        PrefKey::LogDefaultRevset => {
            if value.trim().is_empty() {
                return Err(bad("log.default_revset", "revset cannot be empty"));
            }
            Ok(())
        }
        PrefKey::LogTemplate => {
            let _ = LogTemplate::parse(value)?;
            Ok(())
        }
        PrefKey::AgentDefaultName
        | PrefKey::AgentDefaultHours
        | PrefKey::AgentDefaultScope
        | PrefKey::AgentDenyPaths
        | PrefKey::AgentProfile { .. } => validate_agent_pref_value(key, value),
        PrefKey::Alias(_) => {
            let _ = tokenize_alias_value(value)?;
            Ok(())
        }
        PrefKey::RevsetAlias(_) => {
            if value.trim().is_empty() {
                return Err(bad(&key_str, "revset alias target cannot be empty"));
            }
            Ok(())
        }
    }
}

fn set(args: &ConfigSetArgs, ctx: &RunContext) -> Result<(), CliError> {
    let scope = ConfigScope::from_flags(args.global, args.local, args.tracked);
    if let Some(key) = ConfigKey::parse(&args.key) {
        if scope == ConfigScope::Global {
            return Err(bad(
                key.as_str(),
                "repository storage config keys cannot be set in --global scope",
            ));
        }
        if scope == ConfigScope::Tracked {
            return Err(bad(
                key.as_str(),
                "repository storage config keys cannot be set in --tracked scope",
            ));
        }
        if let Some(reason) = key.immutability_reason() {
            return Err(CliError::ConfigImmutable {
                key: key.as_str(),
                reason,
            });
        }
        let update = match key {
            ConfigKey::MaxNewFileSize => ParsedUpdate::MaxNewFileSize(
                parse_size(&args.value).ok_or_else(|| bad(key.as_str(), &args.value))?,
            ),
            ConfigKey::GitProvenanceTrailers => ParsedUpdate::GitProvenanceTrailers(
                parse_bool_setting(&args.value).ok_or_else(|| bad(key.as_str(), &args.value))?,
            ),
            ConfigKey::Mergetool => {
                if !super::mergetool::is_valid_tool_selector(&args.value) {
                    return Err(bad(key.as_str(), &args.value));
                }
                ParsedUpdate::Mergetool(args.value.clone())
            }
            ConfigKey::PreSaveHook => ParsedUpdate::PreSaveHook(
                parse_hook_command(&args.value).ok_or_else(|| bad(key.as_str(), &args.value))?,
            ),
            ConfigKey::CommitMsgHook => ParsedUpdate::CommitMsgHook(
                parse_hook_command(&args.value).ok_or_else(|| bad(key.as_str(), &args.value))?,
            ),
            ConfigKey::PostSaveHook => ParsedUpdate::PostSaveHook(
                parse_hook_command(&args.value).ok_or_else(|| bad(key.as_str(), &args.value))?,
            ),
            ConfigKey::PrePushHook => ParsedUpdate::PrePushHook(
                parse_hook_command(&args.value).ok_or_else(|| bad(key.as_str(), &args.value))?,
            ),
            ConfigKey::AllowTrackedPreSaveHook => ParsedUpdate::AllowTrackedPreSaveHook(
                parse_bool_setting(&args.value).ok_or_else(|| bad(key.as_str(), &args.value))?,
            ),
            ConfigKey::AllowTrackedHooks => ParsedUpdate::AllowTrackedHooks(
                parse_bool_setting(&args.value).ok_or_else(|| bad(key.as_str(), &args.value))?,
            ),
            ConfigKey::GitPreCommitHook => ParsedUpdate::GitPreCommitHook(
                parse_bool_setting(&args.value).ok_or_else(|| bad(key.as_str(), &args.value))?,
            ),
            ConfigKey::GitHooks => ParsedUpdate::GitHooks(
                parse_bool_setting(&args.value).ok_or_else(|| bad(key.as_str(), &args.value))?,
            ),
            ConfigKey::GitPrePushHook => ParsedUpdate::GitPrePushHook(
                parse_bool_setting(&args.value).ok_or_else(|| bad(key.as_str(), &args.value))?,
            ),
            ConfigKey::HookTimeoutSeconds => ParsedUpdate::HookTimeoutSeconds(
                parse_size(&args.value).ok_or_else(|| bad(key.as_str(), &args.value))?,
            ),
            ConfigKey::LockTimeoutMs => ParsedUpdate::LockTimeoutMs(
                parse_size(&args.value).ok_or_else(|| bad(key.as_str(), &args.value))?,
            ),
            ConfigKey::AutoPackLooseObjects => ParsedUpdate::AutoPackLooseObjects(
                parse_size(&args.value).ok_or_else(|| bad(key.as_str(), &args.value))?,
            ),
            ConfigKey::AutoPackLooseBytes => ParsedUpdate::AutoPackLooseBytes(
                parse_size(&args.value).ok_or_else(|| bad(key.as_str(), &args.value))?,
            ),
            _ => {
                return Err(CliError::ConfigImmutable {
                    key: key.as_str(),
                    reason: "this key cannot be changed after repository initialization",
                });
            }
        };

        let mut repo = ctx.open_repo_without_oplog_check(LockMode::Write)?;
        let mut updated = repo.config().clone();
        match update {
            ParsedUpdate::MaxNewFileSize(size) => updated.max_new_file_size = size,
            ParsedUpdate::GitProvenanceTrailers(enabled) => {
                updated.git_provenance_trailers = enabled
            }
            ParsedUpdate::Mergetool(tool) => updated.mergetool = Some(tool),
            ParsedUpdate::PreSaveHook(command) => updated.pre_save_hook = Some(command),
            ParsedUpdate::CommitMsgHook(command) => updated.commit_msg_hook = Some(command),
            ParsedUpdate::PostSaveHook(command) => updated.post_save_hook = Some(command),
            ParsedUpdate::PrePushHook(command) => updated.pre_push_hook = Some(command),
            ParsedUpdate::AllowTrackedPreSaveHook(enabled) => {
                updated.allow_tracked_pre_save_hook = enabled
            }
            ParsedUpdate::AllowTrackedHooks(enabled) => updated.allow_tracked_hooks = enabled,
            ParsedUpdate::GitPreCommitHook(enabled) => updated.git_pre_commit_hook = enabled,
            ParsedUpdate::GitHooks(enabled) => updated.git_hooks = enabled,
            ParsedUpdate::GitPrePushHook(enabled) => updated.git_pre_push_hook = enabled,
            ParsedUpdate::HookTimeoutSeconds(seconds) => updated.hook_timeout_seconds = seconds,
            ParsedUpdate::LockTimeoutMs(ms) => updated.lock_timeout_ms = Some(ms),
            ParsedUpdate::AutoPackLooseObjects(count) => updated.auto_pack_loose_objects = count,
            ParsedUpdate::AutoPackLooseBytes(bytes) => updated.auto_pack_loose_bytes = bytes,
        }
        repo.write_config(updated)?;

        if ctx.is_json() {
            return json::print_success_stream(ctx, "config set", |w| {
                w.object(|obj| {
                    obj.field_str("key", key.as_str());
                    key.write_json_field(obj, "value", repo.config());
                    obj.field_bool("mutable", true);
                    obj.field_str("scope", PrefScope::Repo.as_str());
                });
            });
        }
        let line = format!("{} = {}\n", key.as_str(), key.format_value(repo.config()));
        return super::log::print(&line, ctx);
    }

    let pref_key = PrefKey::parse(&args.key)?;
    let (target_scope, saved_value) = match scope {
        ConfigScope::Tracked => {
            validate_tracked_key(&pref_key)?;
            let repo = ctx.open_repo_without_oplog_check(LockMode::Write)?;
            let path = tracked_preferences_path(repo.root());
            let mut prefs = read_tracked_preferences_if_exists(&path)?;
            validate_pref_value(&pref_key, &args.value, None)?;
            prefs.set(pref_key.clone(), args.value.clone())?;
            write_tracked_preferences(&path, &prefs)?;
            (PrefScope::Tracked, args.value.clone())
        }
        ConfigScope::Global => {
            let path = global_preferences_path()?;
            let mut prefs = read_preferences_if_exists(&path)?;
            let existing_cmd = prefs.get(&PrefKey::MergeToolCmd).map(str::to_owned);
            validate_pref_value(&pref_key, &args.value, existing_cmd.as_deref())?;
            prefs.set(pref_key.clone(), args.value.clone())?;
            write_preferences(&path, &prefs)?;
            (PrefScope::Global, args.value.clone())
        }
        ConfigScope::Local | ConfigScope::Auto => {
            let repo = ctx.open_repo_without_oplog_check(LockMode::Write)?;
            let path = local_preferences_path(repo.dir());
            let mut prefs = read_preferences_if_exists(&path)?;
            let existing_cmd = if pref_key == PrefKey::MergeTool {
                if let Some(cmd) = prefs.get(&PrefKey::MergeToolCmd) {
                    Some(cmd.to_owned())
                } else {
                    match global_preferences_path() {
                        Ok(global_path) => read_preferences_if_exists(&global_path)?
                            .get(&PrefKey::MergeToolCmd)
                            .map(str::to_owned),
                        Err(_) => None,
                    }
                }
            } else {
                None
            };
            validate_pref_value(&pref_key, &args.value, existing_cmd.as_deref())?;
            prefs.set(pref_key.clone(), args.value.clone())?;
            write_preferences(&path, &prefs)?;
            (PrefScope::Local, args.value.clone())
        }
    };

    if ctx.is_json() {
        json::print_success_stream(ctx, "config set", |w| {
            w.object(|obj| {
                write_text_entry(
                    obj,
                    &pref_key.as_key_string(),
                    &saved_value,
                    true,
                    target_scope,
                );
            });
        })
    } else {
        let line = format!("{} = {}\n", pref_key.as_key_string(), saved_value);
        super::log::print(&line, ctx)
    }
}

fn unset(args: &ConfigUnsetArgs, ctx: &RunContext) -> Result<(), CliError> {
    let scope = ConfigScope::from_flags(args.global, args.local, args.tracked);
    if let Some(key) = ConfigKey::parse(&args.key) {
        if scope == ConfigScope::Global {
            return Err(bad(
                key.as_str(),
                "repository storage config keys cannot be unset in --global scope",
            ));
        }
        if scope == ConfigScope::Tracked {
            return Err(bad(
                key.as_str(),
                "repository storage config keys cannot be unset in --tracked scope",
            ));
        }
        if let Some(reason) = key.immutability_reason() {
            return Err(CliError::ConfigImmutable {
                key: key.as_str(),
                reason,
            });
        }

        let mut repo = ctx.open_repo_without_oplog_check(LockMode::Write)?;
        let mut updated = repo.config().clone();
        match key {
            ConfigKey::MaxNewFileSize => updated.max_new_file_size = DEFAULT_MAX_NEW_FILE_SIZE,
            ConfigKey::GitProvenanceTrailers => {
                updated.git_provenance_trailers = DEFAULT_GIT_PROVENANCE_TRAILERS;
            }
            ConfigKey::Mergetool => updated.mergetool = None,
            ConfigKey::PreSaveHook => updated.pre_save_hook = None,
            ConfigKey::CommitMsgHook => updated.commit_msg_hook = None,
            ConfigKey::PostSaveHook => updated.post_save_hook = None,
            ConfigKey::PrePushHook => updated.pre_push_hook = None,
            ConfigKey::AllowTrackedPreSaveHook => updated.allow_tracked_pre_save_hook = false,
            ConfigKey::AllowTrackedHooks => updated.allow_tracked_hooks = false,
            ConfigKey::GitPreCommitHook => updated.git_pre_commit_hook = false,
            ConfigKey::GitHooks => updated.git_hooks = false,
            ConfigKey::GitPrePushHook => updated.git_pre_push_hook = false,
            ConfigKey::HookTimeoutSeconds => {
                updated.hook_timeout_seconds = DEFAULT_HOOK_TIMEOUT_SECONDS;
            }
            ConfigKey::LockTimeoutMs => updated.lock_timeout_ms = None,
            ConfigKey::AutoPackLooseObjects => {
                updated.auto_pack_loose_objects = DEFAULT_AUTO_PACK_LOOSE_OBJECTS;
            }
            ConfigKey::AutoPackLooseBytes => {
                updated.auto_pack_loose_bytes = DEFAULT_AUTO_PACK_LOOSE_BYTES;
            }
            _ => {}
        }
        repo.write_config(updated)?;

        if ctx.is_json() {
            return json::print_success_stream(ctx, "config unset", |w| {
                w.object(|obj| {
                    obj.field_str("key", key.as_str());
                    key.write_json_field(obj, "value", repo.config());
                    obj.field_bool("mutable", true);
                    obj.field_str("scope", PrefScope::Repo.as_str());
                });
            });
        }
        let line = format!("{} = {}\n", key.as_str(), key.format_value(repo.config()));
        return super::log::print(&line, ctx);
    }

    let pref_key = PrefKey::parse(&args.key)?;
    let target_scope = match scope {
        ConfigScope::Tracked => {
            validate_tracked_key(&pref_key)?;
            let repo = ctx.open_repo_without_oplog_check(LockMode::Write)?;
            let path = tracked_preferences_path(repo.root());
            let mut prefs = read_tracked_preferences_if_exists(&path)?;
            if prefs.unset(&pref_key).is_some() {
                write_tracked_preferences(&path, &prefs)?;
            }
            PrefScope::Tracked
        }
        ConfigScope::Global => {
            let path = global_preferences_path()?;
            let mut prefs: Preferences = read_preferences_if_exists(&path)?;
            if prefs.unset(&pref_key).is_some() {
                write_preferences(&path, &prefs)?;
            }
            PrefScope::Global
        }
        ConfigScope::Local | ConfigScope::Auto => {
            let repo = ctx.open_repo_without_oplog_check(LockMode::Write)?;
            let path = local_preferences_path(repo.dir());
            let mut prefs = read_preferences_if_exists(&path)?;
            if prefs.unset(&pref_key).is_some() {
                write_preferences(&path, &prefs)?;
            }
            PrefScope::Local
        }
    };

    if ctx.is_json() {
        json::print_success_stream(ctx, "config unset", |w| {
            w.object(|obj| {
                obj.field_str("key", &pref_key.as_key_string());
                obj.field_null("value");
                obj.field_bool("mutable", true);
                obj.field_str("scope", target_scope.as_str());
            });
        })
    } else {
        let line = format!("unset {}\n", pref_key.as_key_string());
        super::log::print(&line, ctx)
    }
}

fn path(args: &ConfigPathArgs, ctx: &RunContext) -> Result<(), CliError> {
    let scope = ConfigScope::from_flags(args.global, args.local, args.tracked);
    let (target_path, active_scope) = match scope {
        ConfigScope::Tracked => (discover_tracked_path(ctx)?, PrefScope::Tracked),
        ConfigScope::Global => (global_preferences_path()?, PrefScope::Global),
        ConfigScope::Local => {
            let repo_dir = Repo::discover_dir(ctx.repo_dir())?.ok_or(CliError::NoRepository)?;
            (local_preferences_path(&repo_dir), PrefScope::Local)
        }
        ConfigScope::Auto => {
            let repo_dir = Repo::discover_dir(ctx.repo_dir())?.ok_or(CliError::NoRepository)?;
            (repo_dir.join("config"), PrefScope::Repo)
        }
    };
    let display = target_path.display().to_string();
    if ctx.is_json() {
        json::print_success_stream(ctx, "config path", |w| {
            w.object(|obj| {
                obj.field_str("path", &display);
                obj.field_str("scope", active_scope.as_str());
            });
        })
    } else {
        let line = format!("{display}\n");
        super::log::print(&line, ctx)
    }
}
