//! `ord config`: inspect and safely update `.ord/config` and layered user /
//! repository preferences.
//!
//! Repository storage configuration in `.ord/config` remains strict: only the
//! initialization and hook keys are accepted and only `max_new_file_size`,
//! `git_provenance_trailers`, `mergetool`, `pre_save_hook`,
//! `allow_tracked_pre_save_hook`, and `git_pre_commit_hook` are mutable. User
//! preferences (`core.editor`, `merge.tool`, `merge.tool_cmd`,
//! `log.default_revset`, `log.template`, `agent.default_name`,
//! `agent.default_hours`, `agent.default_scope`, `agent.deny_paths`,
//! `agent.profile.<name>.<name|hours|scope|deny_paths>`,
//! `alias.<name>`, `revset-alias.<name>`) live in separate user-global and
//! repository-local preference files written atomically.

use clap::{Args, Subcommand};
use pqvcs_kernel::crypto::keys::Profile;

use crate::commands::{editor, mergetool, RunContext};
use crate::error::CliError;
use crate::json::{self, Json};
use crate::prefs::{
    global_preferences_path, local_preferences_path, read_preferences_if_exists,
    tokenize_alias_value, validate_agent_pref_value, write_preferences, LayeredPreferences,
    LogTemplate, PrefKey, PrefScope, Preferences,
};
use crate::repo::{
    bad, parse_bool_setting, parse_hook_command, parse_size, Config, LockMode, Repo,
    DEFAULT_GIT_PROVENANCE_TRAILERS, DEFAULT_MAX_NEW_FILE_SIZE,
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
    Global,
    Local,
}

impl ConfigScope {
    fn from_flags(global: bool, local: bool) -> Self {
        if global {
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
    #[arg(long, conflicts_with = "local")]
    pub global: bool,
    /// Operate on repository-local configuration and preferences.
    #[arg(long, conflicts_with = "global")]
    pub local: bool,
    /// Write the stable JSON envelope instead of human-readable text.
    #[arg(long)]
    pub json: bool,
}

/// Arguments of `ord config get`.
#[derive(Debug, Args)]
pub struct ConfigGetArgs {
    /// Configuration or preference key to read.
    pub key: String,
    /// Operate on user-global preferences (works outside a repository).
    #[arg(long, conflicts_with = "local")]
    pub global: bool,
    /// Operate on repository-local configuration and preferences.
    #[arg(long, conflicts_with = "global")]
    pub local: bool,
    /// Write the stable JSON envelope instead of human-readable text.
    #[arg(long)]
    pub json: bool,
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
    #[arg(long, conflicts_with = "local")]
    pub global: bool,
    /// Write to repository-local configuration or preferences.
    #[arg(long, conflicts_with = "global")]
    pub local: bool,
    /// Write the stable JSON envelope instead of human-readable text.
    #[arg(long)]
    pub json: bool,
}

/// Arguments of `ord config unset`.
#[derive(Debug, Args)]
pub struct ConfigUnsetArgs {
    /// Configuration key to reset or preference key to remove.
    pub key: String,
    /// Remove from user-global preferences (works outside a repository).
    #[arg(long, conflicts_with = "local")]
    pub global: bool,
    /// Remove from repository-local configuration or preferences.
    #[arg(long, conflicts_with = "global")]
    pub local: bool,
    /// Write the stable JSON envelope instead of human-readable text.
    #[arg(long)]
    pub json: bool,
}

/// Arguments of `ord config path`.
#[derive(Debug, Args)]
pub struct ConfigPathArgs {
    /// Print the user-global preferences file path (works outside a repository).
    #[arg(long, conflicts_with = "local")]
    pub global: bool,
    /// Print the repository-local preferences file path.
    #[arg(long, conflicts_with = "global")]
    pub local: bool,
    /// Write the stable JSON envelope instead of human-readable text.
    #[arg(long)]
    pub json: bool,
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
    AllowTrackedPreSaveHook,
    GitPreCommitHook,
    GitHooks,
    GitPrePushHook,
    LockTimeoutMs,
}

const ALL_STORAGE_KEYS: [ConfigKey; 15] = [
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
    ConfigKey::AllowTrackedPreSaveHook,
    ConfigKey::GitPreCommitHook,
    ConfigKey::GitHooks,
    ConfigKey::GitPrePushHook,
    ConfigKey::LockTimeoutMs,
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
            "allow_tracked_pre_save_hook" => Some(Self::AllowTrackedPreSaveHook),
            "git_pre_commit_hook" => Some(Self::GitPreCommitHook),
            "git_hooks" => Some(Self::GitHooks),
            "git_pre_push_hook" => Some(Self::GitPrePushHook),
            "lock_timeout_ms" => Some(Self::LockTimeoutMs),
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
            Self::AllowTrackedPreSaveHook => "allow_tracked_pre_save_hook",
            Self::GitPreCommitHook => "git_pre_commit_hook",
            Self::GitHooks => "git_hooks",
            Self::GitPrePushHook => "git_pre_push_hook",
            Self::LockTimeoutMs => "lock_timeout_ms",
        }
    }

    fn is_mutable(self) -> bool {
        matches!(
            self,
            Self::MaxNewFileSize
                | Self::GitProvenanceTrailers
                | Self::Mergetool
                | Self::PreSaveHook
                | Self::AllowTrackedPreSaveHook
                | Self::GitPreCommitHook
                | Self::GitHooks
                | Self::GitPrePushHook
                | Self::LockTimeoutMs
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
            | Self::AllowTrackedPreSaveHook
            | Self::GitPreCommitHook
            | Self::GitHooks
            | Self::GitPrePushHook
            | Self::LockTimeoutMs => None,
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
            Self::AllowTrackedPreSaveHook => config.allow_tracked_pre_save_hook.to_string(),
            Self::GitPreCommitHook => config.git_pre_commit_hook.to_string(),
            Self::GitHooks => config.git_hooks.to_string(),
            Self::GitPrePushHook => config.git_pre_push_hook.to_string(),
            Self::LockTimeoutMs => config
                .lock_timeout_ms
                .map(|ms| ms.to_string())
                .unwrap_or_default(),
        }
    }

    fn json_value(self, config: &Config) -> Json {
        match self {
            Self::Format => Json::Number(config.format),
            Self::Repository => Json::text(hex::encode(config.repository)),
            Self::Hash => Json::text(config.hash.name()),
            Self::Profile => Json::text(profile_name(config.profile)),
            Self::CaseInsensitive => Json::Bool(config.case_insensitive),
            Self::Normalization => Json::text(config.normalization.as_str()),
            Self::MaxNewFileSize => Json::Number(config.max_new_file_size),
            Self::GitProvenanceTrailers => Json::Bool(config.git_provenance_trailers),
            Self::Mergetool => Json::opt_text(config.mergetool.as_deref()),
            Self::PreSaveHook => Json::opt_text(config.pre_save_hook.as_deref()),
            Self::AllowTrackedPreSaveHook => Json::Bool(config.allow_tracked_pre_save_hook),
            Self::GitPreCommitHook => Json::Bool(config.git_pre_commit_hook),
            Self::GitHooks => Json::Bool(config.git_hooks),
            Self::GitPrePushHook => Json::Bool(config.git_pre_push_hook),
            Self::LockTimeoutMs => config.lock_timeout_ms.map_or(Json::Null, Json::Number),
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

fn entry_json(key: String, value: Json, mutable: bool, scope: PrefScope) -> Json {
    Json::Object(vec![
        ("key", Json::text(key)),
        ("value", value),
        ("mutable", Json::Bool(mutable)),
        ("scope", Json::text(scope.as_str())),
    ])
}

fn list(args: &ConfigListArgs, ctx: &RunContext) -> Result<(), CliError> {
    let scope = ConfigScope::from_flags(args.global, args.local);
    match scope {
        ConfigScope::Global => {
            let global_path = global_preferences_path()?;
            let prefs = read_preferences_if_exists(&global_path)?;
            if args.json {
                let entries: Vec<Json> = prefs
                    .iter()
                    .map(|(k, v)| {
                        entry_json(k.as_key_string(), Json::text(v), true, PrefScope::Global)
                    })
                    .collect();
                let data = Json::Object(vec![
                    ("entries", Json::Array(entries)),
                    ("scope", Json::text(PrefScope::Global.as_str())),
                ]);
                super::log::print(&json::success("config list", data))
            } else {
                super::log::print(&prefs.render())
            }
        }
        ConfigScope::Local => {
            let repo = ctx.open_repo(LockMode::Read)?;
            let cfg = repo.config();
            let local_prefs = read_preferences_if_exists(&local_preferences_path(repo.dir()))?;
            if args.json {
                let mut entries = Vec::new();
                for key in ALL_STORAGE_KEYS {
                    entries.push(entry_json(
                        key.as_str().to_owned(),
                        key.json_value(cfg),
                        key.is_mutable(),
                        PrefScope::Repo,
                    ));
                }
                for (key, value) in local_prefs.iter() {
                    entries.push(entry_json(
                        key.as_key_string(),
                        Json::text(value),
                        true,
                        PrefScope::Local,
                    ));
                }
                let data = Json::Object(vec![
                    ("format", ConfigKey::Format.json_value(cfg)),
                    ("repository", ConfigKey::Repository.json_value(cfg)),
                    ("hash", ConfigKey::Hash.json_value(cfg)),
                    ("profile", ConfigKey::Profile.json_value(cfg)),
                    (
                        "case_insensitive",
                        ConfigKey::CaseInsensitive.json_value(cfg),
                    ),
                    ("normalization", ConfigKey::Normalization.json_value(cfg)),
                    (
                        "max_new_file_size",
                        ConfigKey::MaxNewFileSize.json_value(cfg),
                    ),
                    (
                        "git_provenance_trailers",
                        ConfigKey::GitProvenanceTrailers.json_value(cfg),
                    ),
                    ("mergetool", ConfigKey::Mergetool.json_value(cfg)),
                    ("pre_save_hook", ConfigKey::PreSaveHook.json_value(cfg)),
                    (
                        "allow_tracked_pre_save_hook",
                        ConfigKey::AllowTrackedPreSaveHook.json_value(cfg),
                    ),
                    (
                        "git_pre_commit_hook",
                        ConfigKey::GitPreCommitHook.json_value(cfg),
                    ),
                    ("git_hooks", ConfigKey::GitHooks.json_value(cfg)),
                    (
                        "git_pre_push_hook",
                        ConfigKey::GitPrePushHook.json_value(cfg),
                    ),
                    ("lock_timeout_ms", ConfigKey::LockTimeoutMs.json_value(cfg)),
                    ("entries", Json::Array(entries)),
                    ("scope", Json::text(PrefScope::Local.as_str())),
                ]);
                super::log::print(&json::success("config list", data))
            } else {
                let mut out = cfg.render();
                out.push_str(&local_prefs.render());
                super::log::print(&out)
            }
        }
        ConfigScope::Auto => {
            let repo = ctx.open_repo(LockMode::Read)?;
            let cfg = repo.config();
            let layered = LayeredPreferences::load(Some(repo.dir()))?;
            let pref_entries = layered.effective_entries();
            if args.json {
                let mut entries = Vec::new();
                for key in ALL_STORAGE_KEYS {
                    entries.push(entry_json(
                        key.as_str().to_owned(),
                        key.json_value(cfg),
                        key.is_mutable(),
                        PrefScope::Repo,
                    ));
                }
                for (key, value, src_scope) in &pref_entries {
                    entries.push(entry_json(
                        key.clone(),
                        Json::text(value.clone()),
                        true,
                        *src_scope,
                    ));
                }
                let data = Json::Object(vec![
                    ("format", ConfigKey::Format.json_value(cfg)),
                    ("repository", ConfigKey::Repository.json_value(cfg)),
                    ("hash", ConfigKey::Hash.json_value(cfg)),
                    ("profile", ConfigKey::Profile.json_value(cfg)),
                    (
                        "case_insensitive",
                        ConfigKey::CaseInsensitive.json_value(cfg),
                    ),
                    ("normalization", ConfigKey::Normalization.json_value(cfg)),
                    (
                        "max_new_file_size",
                        ConfigKey::MaxNewFileSize.json_value(cfg),
                    ),
                    (
                        "git_provenance_trailers",
                        ConfigKey::GitProvenanceTrailers.json_value(cfg),
                    ),
                    ("mergetool", ConfigKey::Mergetool.json_value(cfg)),
                    ("pre_save_hook", ConfigKey::PreSaveHook.json_value(cfg)),
                    (
                        "allow_tracked_pre_save_hook",
                        ConfigKey::AllowTrackedPreSaveHook.json_value(cfg),
                    ),
                    (
                        "git_pre_commit_hook",
                        ConfigKey::GitPreCommitHook.json_value(cfg),
                    ),
                    ("git_hooks", ConfigKey::GitHooks.json_value(cfg)),
                    (
                        "git_pre_push_hook",
                        ConfigKey::GitPrePushHook.json_value(cfg),
                    ),
                    ("lock_timeout_ms", ConfigKey::LockTimeoutMs.json_value(cfg)),
                    ("entries", Json::Array(entries)),
                    ("scope", Json::text("merged")),
                ]);
                super::log::print(&json::success("config list", data))
            } else {
                let mut out = cfg.render();
                for (key, value, _) in pref_entries {
                    out.push_str(&key);
                    out.push_str(" = ");
                    out.push_str(&value);
                    out.push('\n');
                }
                super::log::print(&out)
            }
        }
    }
}

fn get(args: &ConfigGetArgs, ctx: &RunContext) -> Result<(), CliError> {
    let scope = ConfigScope::from_flags(args.global, args.local);
    if let Some(key) = ConfigKey::parse(&args.key) {
        if scope == ConfigScope::Global {
            return Err(bad(
                key.as_str(),
                "repository storage config keys are not available in --global scope",
            ));
        }
        let repo = ctx.open_repo(LockMode::Read)?;
        let cfg = repo.config();
        if args.json {
            let data = if scope == ConfigScope::Local {
                Json::Object(vec![
                    ("key", Json::text(key.as_str())),
                    ("value", key.json_value(cfg)),
                    ("mutable", Json::Bool(key.is_mutable())),
                    ("scope", Json::text(PrefScope::Repo.as_str())),
                ])
            } else {
                Json::Object(vec![
                    ("key", Json::text(key.as_str())),
                    ("value", key.json_value(cfg)),
                    ("mutable", Json::Bool(key.is_mutable())),
                ])
            };
            return super::log::print(&json::success("config get", data));
        }
        let line = format!("{}\n", key.format_value(cfg));
        return super::log::print(&line);
    }

    let pref_key = PrefKey::parse(&args.key)?;
    let (value, active_scope) = match scope {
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

    if args.json {
        let data = Json::Object(vec![
            ("key", Json::text(pref_key.as_key_string())),
            ("value", Json::text(value)),
            ("mutable", Json::Bool(true)),
            ("scope", Json::text(active_scope.as_str())),
        ]);
        super::log::print(&json::success("config get", data))
    } else {
        let line = format!("{value}\n");
        super::log::print(&line)
    }
}

enum ParsedUpdate {
    MaxNewFileSize(u64),
    GitProvenanceTrailers(bool),
    Mergetool(String),
    PreSaveHook(String),
    AllowTrackedPreSaveHook(bool),
    GitPreCommitHook(bool),
    GitHooks(bool),
    GitPrePushHook(bool),
    LockTimeoutMs(u64),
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
    let scope = ConfigScope::from_flags(args.global, args.local);
    if let Some(key) = ConfigKey::parse(&args.key) {
        if scope == ConfigScope::Global {
            return Err(bad(
                key.as_str(),
                "repository storage config keys cannot be set in --global scope",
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
            ConfigKey::AllowTrackedPreSaveHook => ParsedUpdate::AllowTrackedPreSaveHook(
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
            ConfigKey::LockTimeoutMs => ParsedUpdate::LockTimeoutMs(
                parse_size(&args.value).ok_or_else(|| bad(key.as_str(), &args.value))?,
            ),
            _ => {
                return Err(CliError::ConfigImmutable {
                    key: key.as_str(),
                    reason: "this key cannot be changed after repository initialization",
                });
            }
        };

        let mut repo = ctx.open_repo(LockMode::Write)?;
        let mut updated = repo.config().clone();
        match update {
            ParsedUpdate::MaxNewFileSize(size) => updated.max_new_file_size = size,
            ParsedUpdate::GitProvenanceTrailers(enabled) => {
                updated.git_provenance_trailers = enabled
            }
            ParsedUpdate::Mergetool(tool) => updated.mergetool = Some(tool),
            ParsedUpdate::PreSaveHook(command) => updated.pre_save_hook = Some(command),
            ParsedUpdate::AllowTrackedPreSaveHook(enabled) => {
                updated.allow_tracked_pre_save_hook = enabled
            }
            ParsedUpdate::GitPreCommitHook(enabled) => updated.git_pre_commit_hook = enabled,
            ParsedUpdate::GitHooks(enabled) => updated.git_hooks = enabled,
            ParsedUpdate::GitPrePushHook(enabled) => updated.git_pre_push_hook = enabled,
            ParsedUpdate::LockTimeoutMs(ms) => updated.lock_timeout_ms = Some(ms),
        }
        repo.write_config(updated)?;

        if args.json {
            let data = Json::Object(vec![
                ("key", Json::text(key.as_str())),
                ("value", key.json_value(repo.config())),
                ("mutable", Json::Bool(true)),
                ("scope", Json::text(PrefScope::Repo.as_str())),
            ]);
            return super::log::print(&json::success("config set", data));
        }
        let line = format!("{} = {}\n", key.as_str(), key.format_value(repo.config()));
        return super::log::print(&line);
    }

    let pref_key = PrefKey::parse(&args.key)?;
    let (target_scope, saved_value) = match scope {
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
            let repo = ctx.open_repo(LockMode::Write)?;
            let path = local_preferences_path(repo.dir());
            let mut prefs = read_preferences_if_exists(&path)?;
            let global = match global_preferences_path() {
                Ok(global_path) => read_preferences_if_exists(&global_path)?,
                Err(_) => Preferences::new(),
            };
            let layered = LayeredPreferences::from_layers(global, prefs.clone());
            let existing_cmd = layered
                .configured_get(&PrefKey::MergeToolCmd)
                .map(|(v, _)| v.to_owned());
            validate_pref_value(&pref_key, &args.value, existing_cmd.as_deref())?;
            prefs.set(pref_key.clone(), args.value.clone())?;
            write_preferences(&path, &prefs)?;
            (PrefScope::Local, args.value.clone())
        }
    };

    if args.json {
        let data = Json::Object(vec![
            ("key", Json::text(pref_key.as_key_string())),
            ("value", Json::text(saved_value)),
            ("mutable", Json::Bool(true)),
            ("scope", Json::text(target_scope.as_str())),
        ]);
        super::log::print(&json::success("config set", data))
    } else {
        let line = format!("{} = {}\n", pref_key.as_key_string(), saved_value);
        super::log::print(&line)
    }
}

fn unset(args: &ConfigUnsetArgs, ctx: &RunContext) -> Result<(), CliError> {
    let scope = ConfigScope::from_flags(args.global, args.local);
    if let Some(key) = ConfigKey::parse(&args.key) {
        if scope == ConfigScope::Global {
            return Err(bad(
                key.as_str(),
                "repository storage config keys cannot be unset in --global scope",
            ));
        }
        if let Some(reason) = key.immutability_reason() {
            return Err(CliError::ConfigImmutable {
                key: key.as_str(),
                reason,
            });
        }

        let mut repo = ctx.open_repo(LockMode::Write)?;
        let mut updated = repo.config().clone();
        match key {
            ConfigKey::MaxNewFileSize => updated.max_new_file_size = DEFAULT_MAX_NEW_FILE_SIZE,
            ConfigKey::GitProvenanceTrailers => {
                updated.git_provenance_trailers = DEFAULT_GIT_PROVENANCE_TRAILERS;
            }
            ConfigKey::Mergetool => updated.mergetool = None,
            ConfigKey::PreSaveHook => updated.pre_save_hook = None,
            ConfigKey::AllowTrackedPreSaveHook => updated.allow_tracked_pre_save_hook = false,
            ConfigKey::GitPreCommitHook => updated.git_pre_commit_hook = false,
            ConfigKey::GitHooks => updated.git_hooks = false,
            ConfigKey::GitPrePushHook => updated.git_pre_push_hook = false,
            ConfigKey::LockTimeoutMs => updated.lock_timeout_ms = None,
            _ => {}
        }
        repo.write_config(updated)?;

        if args.json {
            let data = Json::Object(vec![
                ("key", Json::text(key.as_str())),
                ("value", key.json_value(repo.config())),
                ("mutable", Json::Bool(true)),
                ("scope", Json::text(PrefScope::Repo.as_str())),
            ]);
            return super::log::print(&json::success("config unset", data));
        }
        let line = format!("{} = {}\n", key.as_str(), key.format_value(repo.config()));
        return super::log::print(&line);
    }

    let pref_key = PrefKey::parse(&args.key)?;
    let target_scope = match scope {
        ConfigScope::Global => {
            let path = global_preferences_path()?;
            let mut prefs: Preferences = read_preferences_if_exists(&path)?;
            if prefs.unset(&pref_key).is_some() {
                write_preferences(&path, &prefs)?;
            }
            PrefScope::Global
        }
        ConfigScope::Local | ConfigScope::Auto => {
            let repo = ctx.open_repo(LockMode::Write)?;
            let path = local_preferences_path(repo.dir());
            let mut prefs = read_preferences_if_exists(&path)?;
            if prefs.unset(&pref_key).is_some() {
                write_preferences(&path, &prefs)?;
            }
            PrefScope::Local
        }
    };

    if args.json {
        let data = Json::Object(vec![
            ("key", Json::text(pref_key.as_key_string())),
            ("value", Json::Null),
            ("mutable", Json::Bool(true)),
            ("scope", Json::text(target_scope.as_str())),
        ]);
        super::log::print(&json::success("config unset", data))
    } else {
        let line = format!("unset {}\n", pref_key.as_key_string());
        super::log::print(&line)
    }
}

fn path(args: &ConfigPathArgs, ctx: &RunContext) -> Result<(), CliError> {
    let scope = ConfigScope::from_flags(args.global, args.local);
    let (target_path, active_scope) = match scope {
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
    if args.json {
        let data = Json::Object(vec![
            ("path", Json::text(display)),
            ("scope", Json::text(active_scope.as_str())),
        ]);
        super::log::print(&json::success("config path", data))
    } else {
        let line = format!("{display}\n");
        super::log::print(&line)
    }
}
